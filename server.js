// Load environment variables from .env file
require("dotenv").config();

const path = require("path");
const fs = require("fs");
const express = require("express");
const http = require("http");
const bodyParser = require("body-parser");
const cors = require("cors");
const { Server } = require("socket.io");
const {
  SNSClient,
  PublishCommand,
  SubscribeCommand,
} = require("@aws-sdk/client-sns");
const auth = require("./auth");

// Clinic Departments / Services configuration
const CLINIC_SERVICES = [
  {
    id: "GEN",
    name: "General Medicine",
    prefix: "G",
    color: "#2563eb",
    icon: "🩺",
    description: "General checkup & consultation",
  },
  {
    id: "PED",
    name: "Pediatrics & Child Care",
    prefix: "P",
    color: "#ec4899",
    icon: "👶",
    description: "Children health & vaccination",
  },
  {
    id: "LAB",
    name: "Diagnostics & Laboratory",
    prefix: "L",
    color: "#8b5cf6",
    icon: "🔬",
    description: "Blood tests, scans & reports",
  },
  {
    id: "PHARM",
    name: "Pharmacy & Billing",
    prefix: "B",
    color: "#10b981",
    icon: "💊",
    description: "Prescription pickup & cashier",
  },
];

// Available Clinic Counters / Stations
const DEFAULT_COUNTERS = [
  { id: "C1", name: "Counter 1", cabin: "Room 101 - Primary Consultation" },
  { id: "C2", name: "Counter 2", cabin: "Room 102 - Pediatrics" },
  { id: "C3", name: "Counter 3", cabin: "Room 103 - Lab & Sampling" },
  { id: "C4", name: "Counter 4", cabin: "Desk A - Pharmacy & Checkout" },
];

const DATA_DIR = path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "queue.json");

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(DATA_FILE))
  fs.writeFileSync(
    DATA_FILE,
    JSON.stringify({ lastToken: 0, entries: [] }, null, 2)
  );

function readData() {
  try {
    return JSON.parse(fs.readFileSync(DATA_FILE));
  } catch (e) {
    return { lastToken: 0, entries: [] };
  }
}

function writeData(data) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
}

const app = express();
app.use(cors());
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, "public")));

const server = http.createServer(app);
const io = new Server(server);

// MQTT configuration and client for AWS IoT Core integration
let mqttClient = null;
let mqttConnected = false;
const IOT_ENDPOINT = process.env.IOT_ENDPOINT || null;
const IOT_CERT_PATH = process.env.IOT_CERT_PATH || null;
const IOT_KEY_PATH = process.env.IOT_KEY_PATH || null;
const IOT_CA_PATH = process.env.IOT_CA_PATH || null;
const IOT_TOPIC_PREFIX =
  process.env.IOT_TOPIC_PREFIX ||
  `queue/clinic/${process.env.CLINIC_ID || "default"}/`;
const MQTT_CLIENT_ID = process.env.MQTT_CLIENT_ID || `server-${Date.now()}`;

// DynamoDB client setup
let DYNAMO_TABLE = process.env.DYNAMODB_TABLE || "QueueEntries";
let CLINIC_ID = process.env.CLINIC_ID || null;
const CLINIC_ID_FILE = path.join(DATA_DIR, "clinic_id.txt");
if (!CLINIC_ID) {
  try {
    if (fs.existsSync(CLINIC_ID_FILE))
      CLINIC_ID = fs.readFileSync(CLINIC_ID_FILE, "utf8").trim();
    if (!CLINIC_ID) {
      CLINIC_ID =
        typeof crypto !== "undefined" && crypto.randomUUID
          ? crypto.randomUUID()
          : require("crypto").randomBytes(8).toString("hex");
      fs.writeFileSync(CLINIC_ID_FILE, CLINIC_ID, "utf8");
      console.log("Generated new CLINIC_ID and saved to", CLINIC_ID_FILE);
    }
  } catch (e) {
    console.warn(
      "Failed to read/write clinic id file, falling back to default-clinic",
      e.message
    );
    CLINIC_ID = CLINIC_ID || "default-clinic";
  }
}

const _dynamoEnableRaw = String(process.env.DYNAMO_ENABLE || "").toLowerCase();
const DYNAMO_ENABLE =
  _dynamoEnableRaw === "true" ||
  _dynamoEnableRaw === "1" ||
  _dynamoEnableRaw === "yes";
if (DYNAMO_ENABLE && !DYNAMO_TABLE) {
  DYNAMO_TABLE = `clinic_${CLINIC_ID}`;
}

let dynamoClient = null;
let ddbMapper = null;

// SNS client for notifications
const SNS_TOPIC_ARN = process.env.SNS_TOPIC_ARN || null;
let snsClient = null;
if (SNS_TOPIC_ARN || process.env.AWS_REGION) {
  try {
    snsClient = new SNSClient({ region: process.env.AWS_REGION || "us-east-1" });
    if (SNS_TOPIC_ARN) {
      console.log("SNS email/SMS notifications enabled for topic:", SNS_TOPIC_ARN);
    }
  } catch (snsErr) {
    console.warn("SNS initialization notice:", snsErr.message);
  }
}

// Token creation policy flags
const ADMIN_SECRET = process.env.SECRET_ADMIN_TOKEN || null;
const ALLOW_WEB_TOKENS =
  String(process.env.ALLOW_WEB_TOKENS || "true").toLowerCase() === "true";

const DEFAULT_AVG_SERVICE_SECONDS = process.env.AVG_SERVICE_SECONDS
  ? parseInt(process.env.AVG_SERVICE_SECONDS, 10)
  : 180;

function isTokenCreationAllowed(req) {
  try {
    if (ALLOW_WEB_TOKENS) return true;
    if (ADMIN_SECRET) {
      const provided =
        req.headers["x-admin-token"] || req.headers["x-admin-secret"] || null;
      return provided && provided === ADMIN_SECRET;
    }
  } catch (e) {}
  return false;
}

if (DYNAMO_TABLE) {
  const { DynamoDBClient, ListTablesCommand } = require("@aws-sdk/client-dynamodb");
  const { DynamoDBDocumentClient } = require("@aws-sdk/lib-dynamodb");
  dynamoClient = new DynamoDBClient({ region: process.env.AWS_REGION || "us-east-1" });
  ddbMapper = DynamoDBDocumentClient.from(dynamoClient);
  console.log("DynamoDB sync configured for table:", DYNAMO_TABLE);

  (async () => {
    try {
      await dynamoClient.send(new ListTablesCommand({ Limit: 1 }));
      console.log("DynamoDB connectivity check: OK");
    } catch (e) {
      console.warn(
        "DynamoDB check notice (running locally without DynamoDB):",
        e && e.message ? e.message : String(e)
      );
      ddbMapper = null;
      dynamoClient = null;
    }
  })();
}

// Load items from DynamoDB into local store
async function loadFromDynamo() {
  if (!ddbMapper || !DYNAMO_TABLE) return;
  try {
    const { ScanCommand } = require("@aws-sdk/lib-dynamodb");
    const resp = await ddbMapper.send(
      new ScanCommand({ TableName: DYNAMO_TABLE })
    );
    const items = resp.Items || [];
    const entries = items
      .map((it) => {
        const token = it.token
          ? parseInt(it.token, 10)
          : it.tokenId
          ? parseInt(it.tokenId.replace(/[^0-9]/g, ""), 10)
          : null;
        const service = CLINIC_SERVICES.find((s) => s.id === it.serviceId) || CLINIC_SERVICES[0];
        return {
          token: token || null,
          tokenId: it.tokenId || (it.token ? it.token.toString() : null),
          displayToken: it.displayToken || (service ? `${service.prefix}-${token}` : `#${token}`),
          serviceId: it.serviceId || service.id,
          serviceName: it.serviceName || service.name,
          color: it.color || service.color,
          counterId: it.counterId || null,
          counterName: it.counterName || null,
          calledAt: it.calledAt || null,
          clinicId: it.clinicId || CLINIC_ID,
          clinicName: it.clinicName || null,
          name: it.personName || it.name || null,
          phoneNumber: it.phoneNumber || null,
          email: it.email || null,
          timestamp:
            it.tokenTakenAt ||
            it.timestamp ||
            it.createdAt ||
            new Date().toISOString(),
          status: it.status || "waiting",
          arrivedAt: it.arrivedAt || null,
          servedAt: it.servedAt || null,
          cancelledAt: it.cancelledAt || null,
          waitingTime: it.waitingTime || null,
        };
      })
      .filter((e) => e.token !== null);

    const lastToken = entries.length
      ? Math.max(...entries.map((e) => e.token))
      : 0;
    const data = {
      lastToken,
      entries: entries.sort((a, b) => a.token - b.token),
    };
    writeData(data);
    console.log(`Loaded ${entries.length} items from DynamoDB into local store`);
    broadcastQueue();
  } catch (e) {
    console.warn("Failed to load from DynamoDB:", e.message);
  }
}

// AWS IoT Core MQTT setup
async function initializeMQTT() {
  if (!IOT_ENDPOINT) {
    return;
  }
  try {
    const mqtt = require("mqtt");
    const options = {
      clientId: MQTT_CLIENT_ID,
      reconnectPeriod: 5000,
      clean: true,
    };
    if (IOT_CERT_PATH && IOT_KEY_PATH && fs.existsSync(IOT_CERT_PATH) && fs.existsSync(IOT_KEY_PATH)) {
      options.cert = fs.readFileSync(IOT_CERT_PATH);
      options.key = fs.readFileSync(IOT_KEY_PATH);
      if (IOT_CA_PATH && fs.existsSync(IOT_CA_PATH)) {
        options.ca = fs.readFileSync(IOT_CA_PATH);
      }
      options.protocol = "mqtts";
      options.port = 8883;
    } else {
      options.protocol = "wss";
      options.port = 443;
    }
    const brokerUrl = `${options.protocol}://${IOT_ENDPOINT}:${options.port}`;
    mqttClient = mqtt.connect(brokerUrl, options);

    mqttClient.on("connect", () => {
      console.log("MQTT: Connected to AWS IoT Core");
      mqttConnected = true;
      const incomingTopic = `${IOT_TOPIC_PREFIX}incoming/+`;
      mqttClient.subscribe(incomingTopic, () => {});
    });

    mqttClient.on("message", (topic, message) => {
      try {
        const payload = JSON.parse(message.toString());
        io.emit("mqtt_message", { topic, payload });
      } catch (e) {}
    });

    mqttClient.on("error", () => {
      mqttConnected = false;
    });
    mqttClient.on("close", () => {
      mqttConnected = false;
    });
  } catch (e) {
    console.warn("MQTT initialization notice:", e.message);
  }
}

// Compute average service time
function computeAvgServiceSeconds(data) {
  const N = 50;
  const served = (data.entries || [])
    .filter((e) => e.status === "served" && e.servedAt)
    .sort((a, b) => new Date(b.servedAt) - new Date(a.servedAt))
    .slice(0, N);
  if (!served.length) return DEFAULT_AVG_SERVICE_SECONDS;
  const durations = [];
  for (const e of served) {
    try {
      if (e.arrivedAt && e.servedAt) {
        const d = (new Date(e.servedAt) - new Date(e.arrivedAt)) / 1000;
        if (isFinite(d) && d >= 0) durations.push(d);
      } else if (e.timestamp && e.servedAt) {
        const d = (new Date(e.servedAt) - new Date(e.timestamp)) / 1000;
        if (isFinite(d) && d >= 0) durations.push(d);
      }
    } catch (err) {}
  }
  if (!durations.length) return DEFAULT_AVG_SERVICE_SECONDS;
  durations.sort((a, b) => a - b);
  const mid = Math.floor(durations.length / 2);
  const median =
    durations.length % 2 === 1
      ? durations[mid]
      : (durations[mid - 1] + durations[mid]) / 2;
  return Math.max(5, Math.round(median));
}

function formatDuration(sec) {
  if (sec === null || typeof sec === "undefined" || sec === "") return "-";
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  if (s < 1) return "<1s";
  const hours = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  const parts = [];
  if (hours > 0) parts.push(`${hours}h`);
  if (mins > 0) parts.push(`${mins}m`);
  if (secs > 0 || parts.length === 0) parts.push(`${secs}s`);
  return parts.join(" ");
}

function formatTime(isoTimestamp) {
  if (!isoTimestamp) return null;
  try {
    const date = new Date(isoTimestamp);
    const hours = date.getHours();
    const minutes = date.getMinutes();
    const ampm = hours >= 12 ? "pm" : "am";
    const displayHours = hours % 12 || 12;
    const paddedMinutes = String(minutes).padStart(2, "0");
    return `${displayHours}:${paddedMinutes}${ampm}`;
  } catch (e) {
    return null;
  }
}

function formatDateTime(isoTimestamp) {
  if (!isoTimestamp) return null;
  try {
    const date = new Date(isoTimestamp);
    const month = date.getMonth() + 1;
    const day = date.getDate();
    const year = date.getFullYear();
    const hours = date.getHours();
    const minutes = date.getMinutes();
    const ampm = hours >= 12 ? "pm" : "am";
    const displayHours = hours % 12 || 12;
    const paddedMinutes = String(minutes).padStart(2, "0");
    return `${month}/${day}/${year} ${displayHours}:${paddedMinutes}${ampm}`;
  } catch (e) {
    return null;
  }
}

// Recompute estimated wait for waiting tokens
function recomputeEstimates(data) {
  const avg = computeAvgServiceSeconds(data);
  const entries = (data.entries || []).slice().sort((a, b) => a.token - b.token);
  entries.forEach((entry) => {
    if (entry.status === "waiting") {
      const ahead = entries.filter(
        (e) => (e.status === "waiting" || e.status === "calling") && e.token < entry.token
      ).length;
      entry.estimatedWaitSeconds = Math.round(ahead * avg);
      entry.aheadCount = ahead;
    }
  });
}

// Broadcast queue update to all web and IoT clients
function broadcastQueue() {
  const data = readData();
  const avgServiceSeconds = computeAvgServiceSeconds(data);

  const payload = Object.assign({}, data, { avgServiceSeconds });
  payload.services = CLINIC_SERVICES;
  payload.counters = DEFAULT_COUNTERS;
  payload.entries = (payload.entries || []).map((e) => {
    const copy = Object.assign({}, e);
    copy.waitedSeconds = copy.waitingTime || 0;
    copy.waitingTimeHuman = formatDuration(copy.waitingTime);
    return copy;
  });

  io.emit("queue_update", payload);

  if (mqttConnected && mqttClient) {
    try {
      const topic = `${IOT_TOPIC_PREFIX}updates`;
      mqttClient.publish(topic, JSON.stringify(payload), { qos: 1 });
    } catch (e) {}
  }
}

// Sync single entry to AWS DynamoDB
async function syncToDynamo(entry) {
  if (!ddbMapper || !DYNAMO_TABLE) return;
  try {
    const item = Object.assign({}, entry);
    if (!item.clinicId) item.clinicId = CLINIC_ID;
    if (!item.tokenId) {
      item.tokenId = item.token ? item.token.toString() : `t-${Date.now()}`;
    }
    const putItem = {
      clinicId: item.clinicId,
      tokenId: item.tokenId,
      date: item.timestamp || new Date().toISOString(),
      dateFormatted: formatDateTime(item.timestamp || new Date().toISOString()),
      status: item.status || "",
    };

    if (item.displayToken) putItem.displayToken = item.displayToken;
    if (item.serviceId) putItem.serviceId = item.serviceId;
    if (item.serviceName) putItem.serviceName = item.serviceName;
    if (item.counterId) putItem.counterId = item.counterId;
    if (item.counterName) putItem.counterName = item.counterName;
    if (item.personName || item.name) putItem.personName = item.personName || item.name;
    if (item.phoneNumber) putItem.phoneNumber = item.phoneNumber;
    if (item.email) putItem.email = item.email;

    if (item.timestamp) {
      putItem.tokenTakenAt = item.timestamp;
      putItem.tokenTakenAtFormatted = formatTime(item.timestamp);
    }
    if (item.calledAt) {
      putItem.calledAt = item.calledAt;
      putItem.calledAtFormatted = formatTime(item.calledAt);
    }
    if (item.arrivedAt) {
      putItem.arrivedAt = item.arrivedAt;
      putItem.arrivedAtFormatted = formatTime(item.arrivedAt);
    }
    if (item.cancelledAt) {
      putItem.cancelledAt = item.cancelledAt;
      putItem.cancelledAtFormatted = formatTime(item.cancelledAt);
    }
    if (item.servedAt) {
      putItem.servedAt = item.servedAt;
      putItem.servedAtFormatted = formatTime(item.servedAt);
    }

    putItem.waitingTime = String(Math.max(0, Number(item.waitingTime) || 0));

    const { PutCommand } = require("@aws-sdk/lib-dynamodb");
    await ddbMapper.send(new PutCommand({ TableName: DYNAMO_TABLE, Item: putItem }));
  } catch (e) {
    console.warn("DynamoDB sync notice:", e.message);
  }
}

// Notification helpers via AWS SNS
async function sendEmailNotification(email, subject, message) {
  if (!snsClient || !SNS_TOPIC_ARN || !email) return;
  try {
    try {
      await snsClient.send(
        new SubscribeCommand({
          TopicArn: SNS_TOPIC_ARN,
          Protocol: "email",
          Endpoint: email,
        })
      );
    } catch (subError) {}

    await snsClient.send(
      new PublishCommand({
        TopicArn: SNS_TOPIC_ARN,
        Message: message,
        Subject: subject,
        MessageAttributes: {
          email: { DataType: "String", StringValue: email },
        },
      })
    );
    console.log(`[SNS] Email dispatched to ${email}: ${subject}`);
  } catch (e) {
    console.warn(`[SNS] Email dispatch notice for ${email}:`, e.message);
  }
}

async function sendSmsNotification(phone, message) {
  if (!snsClient || !phone) return;
  try {
    let cleanPhone = String(phone).replace(/[^0-9+]/g, "");
    if (!cleanPhone.startsWith("+")) {
      cleanPhone = `+1${cleanPhone}`;
    }
    await snsClient.send(
      new PublishCommand({
        PhoneNumber: cleanPhone,
        Message: message,
      })
    );
    console.log(`[SNS] SMS sent to ${cleanPhone}`);
  } catch (e) {
    console.warn(`[SNS] SMS notice for ${phone}:`, e.message);
  }
}

async function notifyTokenCreated(entry) {
  const tokenStr = entry.displayToken || `#${entry.token}`;
  const subject = `Queue Ticket ${tokenStr} - Clinic Check-in`;
  const message = `Hello ${entry.name || "Patient"},\n\nYour digital token is ${tokenStr} for ${entry.serviceName || "General Consultation"}.\n\nYou can track your live waiting status online.\nEstimated wait: ~${formatDuration(entry.estimatedWaitSeconds)}.\n\nThank you for choosing our clinic!`;
  if (entry.email) await sendEmailNotification(entry.email, subject, message);
  if (entry.phoneNumber) await sendSmsNotification(entry.phoneNumber, message);
}

async function notifyApproachingTurn(entry, nowServing) {
  const tokenStr = entry.displayToken || `#${entry.token}`;
  const subject = `Attention: Your Token ${tokenStr} is Next!`;
  const message = `Hello ${entry.name || "Patient"},\n\nYour token ${tokenStr} is approaching! There is only 1 patient ahead of you.\nCurrently serving: ${nowServing}.\n\nPlease proceed near the waiting area now.`;
  if (entry.email) await sendEmailNotification(entry.email, subject, message);
  if (entry.phoneNumber) await sendSmsNotification(entry.phoneNumber, message);
}

async function notifyTokenCalled(entry, counterName) {
  const tokenStr = entry.displayToken || `#${entry.token}`;
  const subject = `Now Calling: ${tokenStr} to ${counterName}!`;
  const message = `Hello ${entry.name || "Patient"},\n\nYour token ${tokenStr} is now being called to ${counterName}.\n\nPlease proceed to the desk immediately.\n\nThank you!`;
  if (entry.email) await sendEmailNotification(entry.email, subject, message);
  if (entry.phoneNumber) await sendSmsNotification(entry.phoneNumber, message);
}

// Proximity alert check when queue progresses
function checkProximityAlerts(data) {
  const waiting = (data.entries || [])
    .filter((e) => e.status === "waiting")
    .sort((a, b) => a.token - b.token);
  if (waiting.length >= 2) {
    const nextEntry = waiting[1]; // 2nd in line
    if (!nextEntry.proximityNotified) {
      nextEntry.proximityNotified = true;
      const current = (data.entries || []).find((e) => e.status === "calling" || e.status === "served");
      const currentLabel = current ? current.displayToken || `#${current.token}` : "In Progress";
      notifyApproachingTurn(nextEntry, currentLabel).catch(() => {});
    }
  }
}

// Helper to create token
async function createTokenEntry(profile, origin) {
  const data = readData();
  const token = data.lastToken + 1;
  const name = profile && profile.name ? String(profile.name).trim() : null;
  const phoneNumber =
    profile && profile.phoneNumber ? String(profile.phoneNumber).trim() : null;
  const email = profile && profile.email ? String(profile.email).trim() : null;

  // Resolve service category
  const serviceId = profile && profile.serviceId ? profile.serviceId : "GEN";
  const service =
    CLINIC_SERVICES.find((s) => s.id === serviceId) || CLINIC_SERVICES[0];
  const displayToken = `${service.prefix}-${token}`;

  const avg = computeAvgServiceSeconds(data);
  const waiting = (data.entries || []).filter((e) => e.status === "waiting");
  const estimatedWaitSeconds = Math.round(waiting.length * avg);

  const entry = {
    token,
    tokenId: token.toString(),
    displayToken,
    serviceId: service.id,
    serviceName: service.name,
    color: service.color,
    timestamp: new Date().toISOString(),
    status: "waiting",
    name,
    estimatedWaitSeconds,
    phoneNumber,
    email,
    waitingTime: 0,
    clinicId: CLINIC_ID,
  };

  data.lastToken = token;
  data.entries.push(entry);
  recomputeEstimates(data);
  writeData(data);

  syncToDynamo(entry).catch(() => {});
  notifyTokenCreated(entry).catch(() => {});
  broadcastQueue();
  console.log(`Created token ${displayToken} (#${token}) via ${origin || "web"}`);
  return entry;
}

// Call token to a specific counter
function callToken(tokenNum, counterId, counterName, staffName) {
  const data = readData();
  const idx = data.entries.findIndex((e) => e.token === tokenNum);
  if (idx === -1) return null;

  const entry = data.entries[idx];
  entry.status = "calling";
  entry.calledAt = new Date().toISOString();
  entry.counterId = counterId || "C1";
  entry.counterName = counterName || "Counter 1";
  entry.staffName = staffName || null;

  writeData(data);
  recomputeEstimates(data);
  syncToDynamo(entry).catch(() => {});
  broadcastQueue();

  // Broadcast dedicated event for TV display board & patient devices
  io.emit("token_called", {
    token: entry.token,
    displayToken: entry.displayToken || `#${entry.token}`,
    serviceId: entry.serviceId,
    serviceName: entry.serviceName,
    counterId: entry.counterId,
    counterName: entry.counterName,
    name: entry.name,
    calledAt: entry.calledAt,
  });

  notifyTokenCalled(entry, entry.counterName).catch(() => {});
  checkProximityAlerts(data);
  return entry;
}

// Socket.io handlers
io.on("connection", (socket) => {
  const fullData = readData();
  recomputeEstimates(fullData);
  socket.emit("queue_update", {
    ...fullData,
    services: CLINIC_SERVICES,
    counters: DEFAULT_COUNTERS,
    avgServiceSeconds: computeAvgServiceSeconds(fullData),
  });

  socket.on("call_token", (payload) => {
    try {
      if (!payload || !payload.token) return;
      callToken(
        Number(payload.token),
        payload.counterId,
        payload.counterName,
        payload.staffName
      );
    } catch (e) {}
  });

  socket.on("admin_action", (payload) => {
    try {
      const data = readData();
      const idx = data.entries.findIndex((e) => e.token === Number(payload.token));
      if (idx !== -1) {
        data.entries[idx].status =
          payload.action === "serve" ? "served" : "skipped";
        data.entries[idx].servedAt = new Date().toISOString();
        writeData(data);
        recomputeEstimates(data);
        syncToDynamo(data.entries[idx]).catch(() => {});
        broadcastQueue();
        checkProximityAlerts(data);
      }
    } catch (e) {}
  });

  socket.kiosk = false;
  socket.on("register", (payload) => {
    try {
      if (payload && payload.role === "kiosk") {
        socket.kiosk = true;
        socket.clientId = payload.clientId || null;
        socket.emit("registered", { ok: true, clientId: socket.clientId });
      }
    } catch (e) {}
  });

  socket.on("request_token", (payload) => {
    try {
      const sockets = Array.from(io.sockets.sockets.values());
      const kioskSocket = sockets.find((s) => s.kiosk === true);
      const reqId =
        (payload && payload.requestId) ||
        String(Date.now()) + "-" + Math.floor(Math.random() * 1000);
      if (kioskSocket) {
        kioskSocket.emit("request_token", {
          requestId: reqId,
          profile: payload,
        });
        socket.emit("request_sent", { requestId: reqId });
      } else {
        // Automatically issue token if no physical kiosk connected
        createTokenEntry(payload, "web").then((entry) => {
          socket.emit("request_sent", { requestId: reqId });
          socket.emit("token_issued", {
            token: entry.token,
            displayToken: entry.displayToken,
            profile: entry,
          });
        });
      }
    } catch (e) {
      socket.emit("request_failed", { error: e.message });
    }
  });

  socket.on("kiosk_create", async (payload) => {
    try {
      if (!socket.kiosk)
        return socket.emit("kiosk_create_failed", { error: "not_registered" });
      const profile = (payload && payload.profile) || {};
      const entry = await createTokenEntry(profile, "kiosk");
      socket.emit("kiosk_create_ack", { success: true, token: entry.token });
      io.emit("token_issued", {
        token: entry.token,
        displayToken: entry.displayToken,
        profile: entry,
      });
    } catch (e) {
      socket.emit("kiosk_create_failed", { error: e.message });
    }
  });

  socket.on("update_elapsed_time", async (payload) => {
    try {
      if (!payload || !payload.token) return;
      const data = readData();
      const entry = (data.entries || []).find((e) => e.token === Number(payload.token));
      if (!entry) return;
      entry.waitingTime = Math.max(
        0,
        Math.floor(Number(payload.elapsedTime) || 0)
      );
      writeData(data);

      if (ddbMapper && DYNAMO_TABLE) {
        try {
          const { UpdateCommand } = require("@aws-sdk/lib-dynamodb");
          await ddbMapper.send(
            new UpdateCommand({
              TableName: DYNAMO_TABLE,
              Key: {
                clinicId: CLINIC_ID,
                tokenId: entry.tokenId || entry.token.toString(),
              },
              UpdateExpression: "SET waitingTime = :wt",
              ExpressionAttributeValues: { ":wt": String(entry.waitingTime) },
            })
          );
        } catch (err) {}
      }
      broadcastQueue();
    } catch (e) {}
  });

  socket.on("subscribe_mqtt", () => {
    socket.join("mqtt-subscribers");
  });
});

// REST API Endpoints

// Public service & counter metadata
app.get("/api/services", (req, res) => {
  res.json({ success: true, services: CLINIC_SERVICES });
});

app.get("/api/counters", (req, res) => {
  res.json({ success: true, counters: DEFAULT_COUNTERS });
});

// Authentication Routes
app.post("/api/auth/login", async (req, res) => {
  try {
    const { username, password } = req.body || {};
    const result = await auth.authenticateUser(username, password);
    res.json(result);
  } catch (err) {
    res.status(401).json({ success: false, error: err.message });
  }
});

app.get("/api/auth/me", auth.requireAuth, (req, res) => {
  res.json({ success: true, user: req.user });
});

// Queue state
app.get("/api/queue", (req, res) => {
  const data = readData();
  const avgServiceSeconds = computeAvgServiceSeconds(data);
  const out = Object.assign({}, data, {
    avgServiceSeconds,
    services: CLINIC_SERVICES,
    counters: DEFAULT_COUNTERS,
  });
  out.entries = (out.entries || []).map((e) => {
    const copy = Object.assign({}, e);
    copy.waitingTimeHuman = formatDuration(copy.waitingTime);
    return copy;
  });
  res.json(out);
});

// Take Token (Web & Kiosk)
app.post("/api/take", async (req, res) => {
  if (!isTokenCreationAllowed(req)) {
    return res.status(403).json({
      success: false,
      error: "token creation disabled via web",
    });
  }
  try {
    const profile = {
      name: req.body && req.body.name,
      phoneNumber: req.body && req.body.phoneNumber,
      email: req.body && req.body.email,
      serviceId: req.body && (req.body.serviceId || req.body.service),
    };
    const entry = await createTokenEntry(profile, "web-api");
    res.json({
      success: true,
      token: entry.token,
      displayToken: entry.displayToken,
      entry,
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.post("/api/token", (req, res, next) => {
  req.url = "/api/take";
  app.handle(req, res, next);
});

// Call token to counter (protected)
app.post("/api/call_token", auth.requireAuth, (req, res) => {
  const { token, counterId, counterName } = req.body || {};
  if (!token) {
    return res.status(400).json({ success: false, error: "token required" });
  }
  const entry = callToken(
    Number(token),
    counterId,
    counterName,
    req.user ? req.user.name : null
  );
  if (!entry) {
    return res.status(404).json({ success: false, error: "token not found" });
  }
  res.json({ success: true, entry });
});

// Mark Arrived
app.post("/api/arrive", (req, res) => {
  const { token, elapsedTime } = req.body || {};
  if (!token)
    return res.status(400).json({ success: false, error: "token required" });
  const data = readData();
  const idx = data.entries.findIndex(
    (e) => (e.token === Number(token) || e.displayToken === token) && (e.status === "waiting" || e.status === "calling")
  );
  if (idx === -1)
    return res.status(404).json({ success: false, error: "token not found or not active" });

  data.entries[idx].status = "arrived";
  data.entries[idx].arrivedAt = new Date().toISOString();
  if (elapsedTime !== undefined && elapsedTime !== null) {
    data.entries[idx].waitingTime = Math.max(0, Math.floor(Number(elapsedTime) || 0));
  }
  writeData(data);
  syncToDynamo(data.entries[idx]).catch(() => {});
  broadcastQueue();
  res.json({ success: true, waitingTime: data.entries[idx].waitingTime });
});

// Cancel Token
app.post("/api/cancel", (req, res) => {
  const { token } = req.body;
  if (!token)
    return res.status(400).json({ success: false, error: "token required" });
  const data = readData();
  const idx = data.entries.findIndex(
    (e) => (e.token === Number(token) || e.displayToken === token) && (e.status === "waiting" || e.status === "calling")
  );
  if (idx === -1)
    return res.status(404).json({ success: false, error: "token not found or not active" });

  data.entries[idx].status = "cancelled";
  data.entries[idx].cancelledAt = new Date().toISOString();
  recomputeEstimates(data);
  writeData(data);
  syncToDynamo(data.entries[idx]).catch(() => {});
  broadcastQueue();
  res.json({ success: true });
});

// Admin serve / skip action
app.post("/api/admin_action", (req, res) => {
  // Allow if authenticated or has valid admin token
  const authHeader = req.headers.authorization;
  if (authHeader) {
    const user = auth.verifyToken(authHeader.replace("Bearer ", ""));
    if (!user) {
      return res.status(401).json({ success: false, error: "Unauthorized" });
    }
  }

  const { action, token } = req.body || {};
  if (!action || !token)
    return res.status(400).json({ success: false, error: "action and token required" });
  const data = readData();
  const idx = data.entries.findIndex((e) => e.token === Number(token));
  if (idx === -1)
    return res.status(404).json({ success: false, error: "token not found" });

  if (action === "serve") data.entries[idx].status = "served";
  else if (action === "skip") data.entries[idx].status = "skipped";
  else return res.status(400).json({ success: false, error: "unknown action" });

  data.entries[idx].servedAt = new Date().toISOString();
  if (!data.entries[idx].waitedSeconds && data.entries[idx].arrivedAt) {
    try {
      const taken = new Date(data.entries[idx].timestamp);
      data.entries[idx].waitedSeconds = Math.max(
        0,
        Math.round((new Date(data.entries[idx].arrivedAt) - taken) / 1000)
      );
    } catch (e) {}
  }
  writeData(data);
  recomputeEstimates(data);
  syncToDynamo(data.entries[idx]).catch(() => {});
  broadcastQueue();
  checkProximityAlerts(data);
  return res.json({ success: true, entry: data.entries[idx] });
});

// Reset Queue (Admin role required if auth is used)
app.post("/api/reset", (req, res) => {
  const authHeader = req.headers.authorization;
  if (authHeader) {
    const user = auth.verifyToken(authHeader.replace("Bearer ", ""));
    if (!user || user.role !== "admin") {
      return res.status(403).json({ success: false, error: "Admin role required" });
    }
  }
  writeData({ lastToken: 0, entries: [] });
  broadcastQueue();
  res.json({ success: true, message: "Queue reset successfully" });
});

// Real-Time Analytics Endpoint
app.get("/api/analytics", (req, res) => {
  const data = readData();
  const entries = data.entries || [];
  const waiting = entries.filter((e) => e.status === "waiting");
  const calling = entries.filter((e) => e.status === "calling");
  const served = entries.filter((e) => e.status === "served");
  const skipped = entries.filter((e) => e.status === "skipped");
  const cancelled = entries.filter((e) => e.status === "cancelled");

  const avgWait = computeAvgServiceSeconds(data);

  const byDepartment = {};
  CLINIC_SERVICES.forEach((s) => {
    byDepartment[s.id] = {
      name: s.name,
      prefix: s.prefix,
      color: s.color,
      total: entries.filter((e) => e.serviceId === s.id).length,
      waiting: waiting.filter((e) => e.serviceId === s.id).length,
      served: served.filter((e) => e.serviceId === s.id).length,
    };
  });

  res.json({
    success: true,
    stats: {
      totalTokens: entries.length,
      currentlyWaiting: waiting.length,
      currentlyCalling: calling.length,
      totalServed: served.length,
      totalSkipped: skipped.length,
      totalCancelled: cancelled.length,
      avgWaitSeconds: avgWait,
      avgWaitHuman: formatDuration(avgWait),
      byDepartment,
    },
  });
});

// Export Queue History to CSV
app.get("/api/export_csv", (req, res) => {
  const data = readData();
  const entries = data.entries || [];
  const headers = [
    "Token",
    "Ticket Number",
    "Department",
    "Patient Name",
    "Phone",
    "Email",
    "Status",
    "Counter",
    "Taken At",
    "Called At",
    "Arrived At",
    "Served At",
    "Wait Duration (s)",
  ];
  const rows = entries.map((e) => [
    e.token,
    `"${e.displayToken || e.token}"`,
    `"${e.serviceName || "General"}"`,
    `"${e.name || ""}"`,
    `"${e.phoneNumber || ""}"`,
    `"${e.email || ""}"`,
    `"${e.status || ""}"`,
    `"${e.counterName || ""}"`,
    `"${e.timestamp || ""}"`,
    `"${e.calledAt || ""}"`,
    `"${e.arrivedAt || ""}"`,
    `"${e.servedAt || ""}"`,
    e.waitingTime || e.waitedSeconds || 0,
  ]);
  const csv = [headers.join(","), ...rows.map((r) => r.join(","))].join("\n");
  res.setHeader("Content-Type", "text/csv");
  res.setHeader(
    "Content-Disposition",
    `attachment; filename="clinic_queue_${new Date().toISOString().slice(0, 10)}.csv"`
  );
  res.send(csv);
});

// ETA endpoint
app.get("/api/eta", (req, res) => {
  const token = parseInt(req.query.token, 10);
  if (!token)
    return res.status(400).json({ success: false, error: "token query required" });
  const data = readData();
  const avg = computeAvgServiceSeconds(data);
  const waiting = data.entries
    .filter((e) => e.status === "waiting")
    .sort((a, b) => a.token - b.token);
  const ahead = waiting.filter((e) => e.token < token).length;
  const etaSeconds = ahead * avg;
  res.json({
    success: true,
    token,
    etaSeconds,
    etaHuman: formatDuration(etaSeconds),
    avgServiceSeconds: avg,
    ahead,
  });
});

app.get("/api/debug", (req, res) => {
  res.json({
    success: true,
    info: {
      DYNAMODB_TABLE: DYNAMO_TABLE || null,
      AWS_REGION: process.env.AWS_REGION || null,
      dynamoEnabled: !!ddbMapper,
      cognitoConfigured: auth.isCognitoConfigured,
      mqttConnected,
      servicesCount: CLINIC_SERVICES.length,
      countersCount: DEFAULT_COUNTERS.length,
    },
  });
});

app.get("/api/kiosks", (req, res) => {
  const sockets = Array.from(io.sockets.sockets.values());
  const kiosks = sockets
    .filter((s) => s.kiosk)
    .map((s) => ({ id: s.id, clientId: s.clientId || null }));
  res.json({ success: true, kiosks });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
  console.log(`  - Patient Portal:  http://localhost:${PORT}/`);
  console.log(`  - Staff & Admin:   http://localhost:${PORT}/admin.html`);
  console.log(`  - Public TV Screen: http://localhost:${PORT}/display.html`);
  console.log(`  - Kiosk Simulator: http://localhost:${PORT}/simulate.html`);
});

if (DYNAMO_TABLE) {
  (async () => {
    await loadFromDynamo();
    const pollSeconds = parseInt(process.env.DYNAMO_POLL_SECONDS || "30", 10);
    setInterval(() => {
      loadFromDynamo().catch(() => {});
    }, Math.max(1, pollSeconds) * 1000);
  })();
}

initializeMQTT().catch(() => {});

/**
 * Authentication Module for Clinic Queue System
 * Supports AWS Cognito User Pools with local development fallback.
 */

const {
  CognitoIdentityProviderClient,
  InitiateAuthCommand,
  GetUserCommand,
  SignUpCommand,
  AdminInitiateAuthCommand,
} = require("@aws-sdk/client-cognito-identity-provider");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

// Configuration from environment
const AWS_REGION = process.env.AWS_REGION || "us-east-1";
const COGNITO_USER_POOL_ID = process.env.COGNITO_USER_POOL_ID || null;
const COGNITO_CLIENT_ID = process.env.COGNITO_CLIENT_ID || null;
const COGNITO_CLIENT_SECRET = process.env.COGNITO_CLIENT_SECRET || null;
const JWT_SECRET =
  process.env.JWT_SECRET ||
  process.env.SECRET_ADMIN_TOKEN ||
  "smart-queue-secret-key-default-2026";

// Built-in demo accounts for offline / local testing before Cognito pool is provisioned
const DEMO_USERS = {
  admin: {
    username: "admin",
    password: process.env.ADMIN_PASSWORD || "admin123",
    role: "admin",
    name: "Dr. Admin (Director)",
    counterId: "Counter 1",
    counterName: "Cabin 101 - Primary Consultation",
  },
  staff1: {
    username: "staff1",
    password: process.env.STAFF_PASSWORD || "staff123",
    role: "staff",
    name: "Nurse Sarah",
    counterId: "Counter 2",
    counterName: "Cabin 102 - Pediatrics",
  },
  staff2: {
    username: "staff2",
    password: process.env.STAFF_PASSWORD || "staff123",
    role: "staff",
    name: "Reception Desk",
    counterId: "Counter 3",
    counterName: "Desk 1 - Lab & Diagnostics",
  },
};

let cognitoClient = null;
const isCognitoConfigured = Boolean(COGNITO_USER_POOL_ID && COGNITO_CLIENT_ID);

if (isCognitoConfigured) {
  cognitoClient = new CognitoIdentityProviderClient({ region: AWS_REGION });
  console.log(
    `[Auth] AWS Cognito configured (User Pool: ${COGNITO_USER_POOL_ID}, Client: ${COGNITO_CLIENT_ID})`
  );
} else {
  console.log(
    "[Auth] AWS Cognito not fully configured in .env. Running in Hybrid Demo Mode (Built-in users: admin/admin123, staff1/staff123)."
  );
}

/**
 * Calculates Cognito SecretHash if Client Secret is configured
 */
function calculateSecretHash(username) {
  if (!COGNITO_CLIENT_SECRET) return undefined;
  return crypto
    .createHmac("SHA256", COGNITO_CLIENT_SECRET)
    .update(username + COGNITO_CLIENT_ID)
    .digest("base64");
}

/**
 * Authenticate a user via AWS Cognito or Local Demo Fallback
 */
async function authenticateUser(username, password) {
  const cleanUsername = String(username || "").trim();
  const cleanPassword = String(password || "");

  if (!cleanUsername || !cleanPassword) {
    throw new Error("Username and password are required");
  }

  // 1. Attempt AWS Cognito authentication if configured
  if (isCognitoConfigured && cognitoClient) {
    try {
      const authParams = {
        AuthFlow: "USER_PASSWORD_AUTH",
        ClientId: COGNITO_CLIENT_ID,
        AuthParameters: {
          USERNAME: cleanUsername,
          PASSWORD: cleanPassword,
        },
      };

      const secretHash = calculateSecretHash(cleanUsername);
      if (secretHash) {
        authParams.AuthParameters.SECRET_HASH = secretHash;
      }

      const command = new InitiateAuthCommand(authParams);
      const response = await cognitoClient.send(command);

      if (response.AuthenticationResult) {
        const idToken = response.AuthenticationResult.IdToken;
        const accessToken = response.AuthenticationResult.AccessToken;
        const refreshToken = response.AuthenticationResult.RefreshToken;

        // Decode ID token to extract user info and groups
        const decoded = jwt.decode(idToken) || {};
        const cognitoGroups = decoded["cognito:groups"] || [];
        const role = cognitoGroups.includes("Admin")
          ? "admin"
          : cognitoGroups.includes("Staff")
          ? "staff"
          : "staff";

        return {
          success: true,
          provider: "cognito",
          token: idToken,
          accessToken,
          refreshToken,
          user: {
            username: cleanUsername,
            role,
            name: decoded.name || decoded["cognito:username"] || cleanUsername,
            email: decoded.email || null,
          },
        };
      }
    } catch (cognitoErr) {
      console.warn(
        `[Auth] Cognito login failed for ${cleanUsername}:`,
        cognitoErr.message
      );
      // If Cognito fails but user exists in DEMO_USERS, fallback gracefully for dev testing
      if (!DEMO_USERS[cleanUsername]) {
        throw new Error(cognitoErr.message || "Invalid credentials");
      }
    }
  }

  // 2. Demo fallback authentication
  const demoUser = DEMO_USERS[cleanUsername];
  if (demoUser && demoUser.password === cleanPassword) {
    const tokenPayload = {
      username: demoUser.username,
      role: demoUser.role,
      name: demoUser.name,
      counterId: demoUser.counterId,
      counterName: demoUser.counterName,
    };

    const token = jwt.sign(tokenPayload, JWT_SECRET, { expiresIn: "24h" });

    return {
      success: true,
      provider: "local-demo",
      token,
      user: tokenPayload,
    };
  }

  throw new Error("Invalid username or password");
}

/**
 * Verify JWT token from Cognito or Local Demo
 */
function verifyToken(token) {
  if (!token) return null;

  try {
    // First, try standard local JWT verification
    return jwt.verify(token, JWT_SECRET);
  } catch (err) {
    // If not signed with local secret, check if it's a Cognito token
    try {
      const decoded = jwt.decode(token);
      if (decoded && decoded.exp && decoded.exp * 1000 > Date.now()) {
        const cognitoGroups = decoded["cognito:groups"] || [];
        const role = cognitoGroups.includes("Admin")
          ? "admin"
          : cognitoGroups.includes("Staff")
          ? "staff"
          : "staff";
        return {
          username: decoded["cognito:username"] || decoded.sub,
          name: decoded.name || decoded["cognito:username"],
          email: decoded.email,
          role,
          cognito: true,
        };
      }
    } catch (e) {
      return null;
    }
  }
  return null;
}

/**
 * Express Middleware for Protected HTTP Endpoints
 */
function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || req.headers["x-auth-token"];
  let token = null;

  if (authHeader) {
    if (authHeader.startsWith("Bearer ")) {
      token = authHeader.substring(7);
    } else {
      token = authHeader;
    }
  }

  if (!token) {
    return res.status(401).json({
      success: false,
      error: "Authentication required. Please log in.",
    });
  }

  const user = verifyToken(token);
  if (!user) {
    return res.status(401).json({
      success: false,
      error: "Invalid or expired session. Please log in again.",
    });
  }

  req.user = user;
  next();
}

/**
 * Express Middleware to require specific role (e.g. 'admin')
 */
function requireRole(role) {
  return (req, res, next) => {
    if (!req.user || req.user.role !== role) {
      return res.status(403).json({
        success: false,
        error: `Forbidden: requires ${role} privileges`,
      });
    }
    next();
  };
}

module.exports = {
  authenticateUser,
  verifyToken,
  requireAuth,
  requireRole,
  isCognitoConfigured,
  DEMO_USERS,
};

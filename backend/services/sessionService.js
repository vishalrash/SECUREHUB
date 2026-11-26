const crypto = require('node:crypto');
const session = require('express-session');
const MongoStore = require('connect-mongo');
const mongoose = require('mongoose');

const DEFAULT_IDLE_TIMEOUT_MS = 30 * 60 * 1000; // 30 minutes
const DEFAULT_ABSOLUTE_TIMEOUT_MS = 12 * 60 * 60 * 1000; // 12 hours

function getSessionConfig(options = {}) {
  const isProd = (options.nodeEnv ?? process.env.NODE_ENV) === 'production';
  const sessionSecret = options.sessionSecret ?? process.env.SESSION_SECRET;
  const idleTimeoutMs = Number(
    options.idleTimeoutMs ?? process.env.SESSION_IDLE_TIMEOUT_MS ?? DEFAULT_IDLE_TIMEOUT_MS
  );
  const absoluteTimeoutMs = Number(
    options.absoluteTimeoutMs ??
      process.env.SESSION_ABSOLUTE_TIMEOUT_MS ??
      DEFAULT_ABSOLUTE_TIMEOUT_MS
  );

  if (!sessionSecret || sessionSecret.length < 32) {
    throw new Error(
      'SESSION_SECRET must be set and at least 32 characters long.'
    );
  }

  // __Host- prefix requires Secure=true, Path=/, and no Domain attribute.
  // Used in production (HTTPS) when deployment requirements permit.
  const cookieName = isProd ? '__Host-securehub.sid' : 'securehub.sid';

  const cookieOptions = {
    httpOnly: true,
    secure: isProd,
    sameSite: 'lax',
    path: '/',
    maxAge: idleTimeoutMs,
  };

  return {
    isProd,
    sessionSecret,
    idleTimeoutMs,
    absoluteTimeoutMs,
    cookieName,
    cookieOptions,
  };
}

/**
 * Computes a one-way opaque 32-hex-char session key so session listing/revocation
 * never exposes raw session IDs to the frontend or logs.
 */
function computeOpaqueSessionKey(sessionId, sessionSecret) {
  return crypto
    .createHmac('sha256', sessionSecret)
    .update(String(sessionId))
    .digest('hex')
    .slice(0, 32);
}

function summarizeUserAgent(req) {
  const ua =
    typeof req?.get === 'function'
      ? req.get('user-agent')
      : req?.headers?.['user-agent'];
  if (!ua || typeof ua !== 'string') {
    return 'Unknown client';
  }
  return ua.replace(/[\u0000-\u001F\u007F]/g, '').slice(0, 120);
}

function maskIpAddress(ip) {
  if (!ip || typeof ip !== 'string') return 'unknown';
  const normalized = ip.replace(/^::ffff:/, '');
  if (normalized.includes('.')) {
    const parts = normalized.split('.');
    if (parts.length === 4) {
      return `${parts[0]}.${parts[1]}.${parts[2]}.0`;
    }
  }
  if (normalized.includes(':')) {
    const parts = normalized.split(':').filter(Boolean);
    return `${parts.slice(0, 3).join(':')}::`;
  }
  return 'masked';
}

/**
 * Builds the express-session middleware backed by MongoDB (Connect-Mongo).
 * Never falls back to the in-memory MemoryStore.
 */
function createSessionMiddleware(options = {}) {
  const config = getSessionConfig(options);

  const client = options.mongoClient ?? mongoose.connection.getClient();
  if (!client) {
    throw new Error('MongoDB client must be connected before initializing session store.');
  }

  const store = MongoStore.create({
    client,
    collectionName: 'sessions',
    ttl: Math.ceil(config.absoluteTimeoutMs / 1000),
    autoRemove: 'native',
    stringify: false, // Stores session data as BSON so userId queries can list/revoke sessions
  });

  const middleware = session({
    name: config.cookieName,
    secret: config.sessionSecret,
    store,
    resave: false,
    saveUninitialized: false, // Do not issue session cookies to unauthenticated visitors
    rolling: true, // Refresh idle expiration cookie & store TTL on active requests
    proxy: options.trustProxy ?? process.env.TRUST_PROXY === 'true',
    cookie: config.cookieOptions,
  });

  return { middleware, store, config };
}

/**
 * Regenerates the session ID to prevent session fixation attacks after login or MFA elevation.
 */
function regenerateSession(req) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((err) => {
      if (err) return reject(err);
      return resolve();
    });
  });
}

function saveSession(req) {
  return new Promise((resolve, reject) => {
    req.session.save((err) => {
      if (err) return reject(err);
      return resolve();
    });
  });
}

/**
 * Populates an authenticated session after password (+ optional MFA) succeeds.
 */
async function establishAuthenticatedSession(req, user, sessionConfig) {
  await regenerateSession(req);
  const now = Date.now();
  req.session.userId = String(user._id);
  req.session.role = user.role;
  req.session.sessionKey = computeOpaqueSessionKey(
    req.session.id,
    sessionConfig.sessionSecret
  );
  req.session.userAgentSummary = summarizeUserAgent(req);
  req.session.maskedIp = maskIpAddress(req.ip);
  req.session.createdAt = now;
  req.session.lastActivityAt = now;
  req.session.absoluteExpiresAt = now + sessionConfig.absoluteTimeoutMs;
  delete req.session.mfaPendingUserId;
  delete req.session.mfaPendingCreatedAt;
  delete req.session.mfaPendingExpiresAt;
  await saveSession(req);
}

/**
 * Destroys the server-side session in MongoDB and clears the session cookie
 * with matching cookie attributes.
 */
function destroySession(req, res, config) {
  return new Promise((resolve, reject) => {
    const clearOptions = {
      httpOnly: config.cookieOptions.httpOnly,
      secure: config.cookieOptions.secure,
      sameSite: config.cookieOptions.sameSite,
      path: config.cookieOptions.path,
    };

    if (!req.session) {
      res.clearCookie(config.cookieName, clearOptions);
      return resolve();
    }

    req.session.destroy((err) => {
      res.clearCookie(config.cookieName, clearOptions);
      if (err) return reject(err);
      return resolve();
    });
  });
}

/**
 * Lists sanitized active session summaries for the given user (never raw session IDs).
 */
async function listUserSessions(userId, currentSessionKey) {
  const db = mongoose.connection.db;
  if (!db) return [];

  const now = Date.now();
  const docs = await db
    .collection('sessions')
    .find({
      'session.userId': String(userId),
      expires: { $gt: new Date(now) },
    })
    .project({ _id: 0, session: 1 })
    .toArray();

  return docs
    .map((doc) => doc.session)
    .filter(
      (s) => s && (!s.absoluteExpiresAt || s.absoluteExpiresAt > now)
    )
    .map((s) => ({
      sessionKey: s.sessionKey,
      createdAt: s.createdAt,
      lastActivityAt: s.lastActivityAt,
      absoluteExpiresAt: s.absoluteExpiresAt,
      userAgent: s.userAgentSummary || 'Unknown client',
      maskedIp: s.maskedIp || 'masked',
      isCurrent: Boolean(currentSessionKey && s.sessionKey === currentSessionKey),
    }))
    .sort((a, b) => (b.lastActivityAt || 0) - (a.lastActivityAt || 0));
}

/**
 * Revokes a single session owned by userId using its opaque sessionKey.
 */
async function revokeSessionByKey(userId, sessionKey) {
  const db = mongoose.connection.db;
  if (!db) return 0;
  const result = await db.collection('sessions').deleteOne({
    'session.userId': String(userId),
    'session.sessionKey': String(sessionKey),
  });
  return result.deletedCount || 0;
}

/**
 * Revokes all sessions for userId except the current sessionKey.
 */
async function revokeOtherUserSessions(userId, currentSessionKey) {
  const db = mongoose.connection.db;
  if (!db) return 0;
  const result = await db.collection('sessions').deleteMany({
    'session.userId': String(userId),
    'session.sessionKey': { $ne: String(currentSessionKey) },
  });
  return result.deletedCount || 0;
}

/**
 * Revokes all active sessions for a given user ID (e.g., after password change).
 */
async function revokeUserSessions(userId) {
  const db = mongoose.connection.db;
  if (!db) return 0;
  const result = await db.collection('sessions').deleteMany({
    'session.userId': String(userId),
  });
  return result.deletedCount || 0;
}

module.exports = {
  DEFAULT_IDLE_TIMEOUT_MS,
  DEFAULT_ABSOLUTE_TIMEOUT_MS,
  getSessionConfig,
  computeOpaqueSessionKey,
  createSessionMiddleware,
  regenerateSession,
  saveSession,
  establishAuthenticatedSession,
  destroySession,
  listUserSessions,
  revokeSessionByKey,
  revokeOtherUserSessions,
  revokeUserSessions,
};

const { AuditLog } = require('../models/AuditLog');

const SENSITIVE_KEY_PATTERN =
  /password|hash|secret|token|cookie|sessionid|sid|mfa|recovery|uri|authorization|otpauth/i;

function sanitizeControlChars(str, maxLength = 200) {
  if (typeof str !== 'string') return '';
  return str.replace(/[\u0000-\u001F\u007F]/g, '').slice(0, maxLength);
}

/**
 * Strips any potentially sensitive fields before persisting audit metadata.
 */
function sanitizeAuditDetails(input, depth = 0) {
  if (depth > 3 || input === null || input === undefined) {
    return undefined;
  }

  if (typeof input === 'string') {
    return sanitizeControlChars(input, 200);
  }

  if (typeof input === 'number' || typeof input === 'boolean') {
    return input;
  }

  if (Array.isArray(input)) {
    return input
      .slice(0, 20)
      .map((item) => sanitizeAuditDetails(item, depth + 1))
      .filter((item) => item !== undefined);
  }

  if (typeof input === 'object') {
    const clean = {};
    for (const key of Object.keys(input).slice(0, 25)) {
      if (SENSITIVE_KEY_PATTERN.test(key)) {
        clean[key] = '[REDACTED]';
        continue;
      }
      const val = sanitizeAuditDetails(input[key], depth + 1);
      if (val !== undefined) {
        clean[key] = val;
      }
    }
    return clean;
  }

  return undefined;
}

function extractClientMetadata(req) {
  if (!req) {
    return { ip: 'system', userAgent: 'system' };
  }
  const rawIp = req.ip || req.socket?.remoteAddress || 'unknown';
  const rawUa =
    typeof req.get === 'function'
      ? req.get('user-agent') || 'unknown'
      : req.headers?.['user-agent'] || 'unknown';

  return {
    ip: sanitizeControlChars(String(rawIp), 64),
    userAgent: sanitizeControlChars(String(rawUa), 256),
  };
}

/**
 * Records a security audit event non-destructively.
 * Never throws or blocks authentication if audit storage encounters an error.
 */
async function recordAuditEvent({
  eventType,
  userId = null,
  status = 'success',
  req = null,
  details = {},
}) {
  try {
    const { ip, userAgent } = extractClientMetadata(req);
    const safeDetails = sanitizeAuditDetails(details) || {};

    return await AuditLog.create({
      eventType,
      userId: userId || null,
      status,
      ip,
      userAgent,
      details: safeDetails,
    });
  } catch (err) {
    console.error('[SecureHub Audit Error]', {
      eventType,
      message: err.message,
    });
    return null;
  }
}

module.exports = {
  recordAuditEvent,
  sanitizeAuditDetails,
  extractClientMetadata,
};

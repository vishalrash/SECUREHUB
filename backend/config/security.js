const crypto = require('node:crypto');

const PLACEHOLDER_MARKERS = [
  'replace_with_',
  '<db_username>',
  '<db_password>',
  '<cluster-url>',
  'changeme',
];

function isPlaceholder(value) {
  if (!value || typeof value !== 'string') return true;
  const lower = value.toLowerCase();
  return PLACEHOLDER_MARKERS.some((marker) => lower.includes(marker));
}

/**
 * Validates required environment variables and enforces production secret hygiene.
 */
function validateEnvironment(env = process.env) {
  const isProd = env.NODE_ENV === 'production';
  const required = ['MONGODB_URI', 'SESSION_SECRET', 'CSRF_SECRET', 'FRONTEND_URL'];
  const missing = required.filter((key) => !env[key]);

  if (missing.length > 0) {
    throw new Error(`Missing required environment variables: ${missing.join(', ')}`);
  }

  if (env.SESSION_SECRET.length < 32) {
    throw new Error('SESSION_SECRET must be at least 32 characters long.');
  }

  if (env.CSRF_SECRET.length < 32) {
    throw new Error('CSRF_SECRET must be at least 32 characters long.');
  }

  if (env.SESSION_SECRET === env.CSRF_SECRET) {
    throw new Error('SESSION_SECRET and CSRF_SECRET must be distinct values.');
  }

  if (isProd) {
    for (const key of ['MONGODB_URI', 'SESSION_SECRET', 'CSRF_SECRET']) {
      if (isPlaceholder(env[key])) {
        throw new Error(`${key} cannot use placeholder values in production.`);
      }
    }

    if (
      env.MFA_ENCRYPTION_KEY &&
      !/^[0-9a-fA-F]{64}$/.test(env.MFA_ENCRYPTION_KEY)
    ) {
      throw new Error(
        'MFA_ENCRYPTION_KEY must be a 64-character hex string (32 bytes).'
      );
    }

    if (!env.MONGODB_URI.includes('tls=true') && !env.MONGODB_URI.startsWith('mongodb+srv://')) {
      throw new Error('Production MONGODB_URI must enforce TLS.');
    }
  }
}

/**
 * Derives or validates the 32-byte AES-256-GCM key used to encrypt TOTP MFA secrets at rest.
 * In production, an explicit 64-hex-char MFA_ENCRYPTION_KEY is strongly recommended.
 */
function resolveMfaEncryptionKey(options = {}, env = process.env) {
  const explicit = options.mfaEncryptionKey ?? env.MFA_ENCRYPTION_KEY;
  if (explicit) {
    if (!/^[0-9a-fA-F]{64}$/.test(explicit)) {
      throw new Error(
        'MFA_ENCRYPTION_KEY must be a 64-character hex string (32 bytes).'
      );
    }
    return Buffer.from(explicit, 'hex');
  }

  const isProd = (options.nodeEnv ?? env.NODE_ENV) === 'production';
  if (isProd) {
    throw new Error('MFA_ENCRYPTION_KEY is required in production.');
  }

  // Development/test fallback derived via HKDF-style domain separation from SESSION_SECRET
  const sessionSecret = options.sessionSecret ?? env.SESSION_SECRET;
  if (!sessionSecret || sessionSecret.length < 32) {
    throw new Error('SESSION_SECRET must be set to derive development MFA key.');
  }
  return crypto
    .createHmac('sha256', sessionSecret)
    .update('securehub-mfa-secret-encryption-v1')
    .digest();
}

function getSecurityConfig(options = {}, env = process.env) {
  return {
    isProd: (options.nodeEnv ?? env.NODE_ENV) === 'production',
    requireMfaPolicy:
      options.requireMfaPolicy ?? env.REQUIRE_MFA === 'true',
    mfaPendingTimeoutMs: Number(
      options.mfaPendingTimeoutMs ?? env.MFA_PENDING_TIMEOUT_MS ?? 5 * 60 * 1000
    ),
    auditRetentionDays: Number(
      options.auditRetentionDays ?? env.AUDIT_RETENTION_DAYS ?? 90
    ),
    mfaEncryptionKey: resolveMfaEncryptionKey(options, env),
  };
}

module.exports = {
  isPlaceholder,
  validateEnvironment,
  resolveMfaEncryptionKey,
  getSecurityConfig,
};

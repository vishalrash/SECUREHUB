const crypto = require('node:crypto');
const OTPAuth = require('otpauth');
const QRCode = require('qrcode');

const AES_ALGORITHM = 'aes-256-gcm';

function encryptSecret(plaintext, keyBuffer) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(AES_ALGORITHM, keyBuffer, iv);
  const encrypted = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decryptSecret(payload, keyBuffer) {
  if (!payload || typeof payload !== 'string') {
    throw new Error('Encrypted MFA secret is missing.');
  }
  const parts = payload.split(':');
  if (parts.length !== 3) {
    throw new Error('Malformed encrypted MFA secret.');
  }
  const [ivHex, tagHex, dataHex] = parts;
  const iv = Buffer.from(ivHex, 'hex');
  const authTag = Buffer.from(tagHex, 'hex');
  const encrypted = Buffer.from(dataHex, 'hex');

  const decipher = crypto.createDecipheriv(AES_ALGORITHM, keyBuffer, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([
    decipher.update(encrypted),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

/**
 * Generates a new TOTP secret, QR code data URL, and AES-256-GCM encrypted secret.
 */
async function generateMfaEnrollment(email, encryptionKey) {
  const secret = new OTPAuth.Secret({ size: 20 });
  const totp = new OTPAuth.TOTP({
    issuer: 'SecureHub',
    label: email,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret,
  });

  const otpauthUri = totp.toString();
  const qrCodeDataUrl = await QRCode.toDataURL(otpauthUri, {
    errorCorrectionLevel: 'M',
    margin: 2,
    width: 220,
  });

  return {
    encryptedSecret: encryptSecret(secret.base32, encryptionKey),
    qrCodeDataUrl,
    manualEntryKey: secret.base32,
  };
}

/**
 * Verifies a 6-digit TOTP token and prevents replay of already-used time steps.
 */
function verifyTotpCode({
  encryptedSecret,
  code,
  encryptionKey,
  afterCounter = null,
  timestamp = Date.now(),
}) {
  const base32Secret = decryptSecret(encryptedSecret, encryptionKey);
  const totp = new OTPAuth.TOTP({
    issuer: 'SecureHub',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(base32Secret),
  });

  const currentCounter = totp.counter({ timestamp });
  const delta = totp.validate({
    token: String(code).trim(),
    timestamp,
    window: 1,
    afterCounter,
  });

  if (delta === null) {
    return { valid: false, matchedCounter: null };
  }

  return { valid: true, matchedCounter: currentCounter + delta };
}

function normalizeRecoveryCode(code) {
  return String(code || '')
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
}

function hashRecoveryCode(normalizedCode, encryptionKey) {
  const salt = crypto.randomBytes(16).toString('hex');
  const digest = crypto
    .createHmac('sha256', encryptionKey)
    .update(`${salt}:${normalizedCode}`)
    .digest('hex');
  return `${salt}:${digest}`;
}

/**
 * Generates single-use 64-bit recovery codes and their salted HMAC-SHA256 hashes.
 * Only the hashes are persisted in MongoDB.
 */
function generateRecoveryCodes(encryptionKey, count = 8) {
  const plainCodes = [];
  const hashedCodes = [];

  for (let i = 0; i < count; i += 1) {
    const rawHex = crypto.randomBytes(8).toString('hex').toUpperCase();
    const formatted = `${rawHex.slice(0, 4)}-${rawHex.slice(4, 8)}-${rawHex.slice(8, 12)}-${rawHex.slice(12, 16)}`;
    plainCodes.push(formatted);
    hashedCodes.push(hashRecoveryCode(rawHex, encryptionKey));
  }

  return { plainCodes, hashedCodes };
}

/**
 * Verifies a recovery code in constant time and removes it from storedHashes if matched.
 */
function verifyAndConsumeRecoveryCode(inputCode, storedHashes = [], encryptionKey) {
  const normalized = normalizeRecoveryCode(inputCode);
  if (normalized.length !== 16 || !Array.isArray(storedHashes)) {
    return { valid: false, remainingHashes: storedHashes };
  }

  let matchedIndex = -1;

  for (let i = 0; i < storedHashes.length; i += 1) {
    const entry = storedHashes[i];
    if (typeof entry !== 'string' || !entry.includes(':')) continue;
    const [salt, expectedHex] = entry.split(':');
    const actualDigest = crypto
      .createHmac('sha256', encryptionKey)
      .update(`${salt}:${normalized}`)
      .digest();
    const expectedBuf = Buffer.from(expectedHex, 'hex');

    if (
      actualDigest.length === expectedBuf.length &&
      crypto.timingSafeEqual(actualDigest, expectedBuf) &&
      matchedIndex === -1
    ) {
      matchedIndex = i;
    }
  }

  if (matchedIndex === -1) {
    return { valid: false, remainingHashes: storedHashes };
  }

  const remainingHashes = storedHashes.filter((_, idx) => idx !== matchedIndex);
  return { valid: true, remainingHashes };
}

module.exports = {
  encryptSecret,
  decryptSecret,
  generateMfaEnrollment,
  verifyTotpCode,
  generateRecoveryCodes,
  verifyAndConsumeRecoveryCode,
};

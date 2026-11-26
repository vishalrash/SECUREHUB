const crypto = require('node:crypto');
const argon2 = require('argon2');

/**
 * OWASP-aligned Argon2id hashing parameters (starting baseline: 64 MiB, t=3, p=1).
 * Argon2 automatically generates a cryptographically secure random salt per hash.
 */
const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 65536, // 64 MiB
  timeCost: 3,
  parallelism: 1,
};

let cachedDummyHash = null;
let dummyInitPromise = null;

/**
 * Generates and caches a genuine Argon2id hash using the exact ARGON2_OPTIONS
 * so nonexistent-user login verification executes identical memory-hard work.
 */
async function initializeDummyHash() {
  if (cachedDummyHash) {
    return cachedDummyHash;
  }
  if (!dummyInitPromise) {
    const randomInput = crypto.randomBytes(32).toString('hex');
    dummyInitPromise = argon2.hash(randomInput, ARGON2_OPTIONS).then((hash) => {
      cachedDummyHash = hash;
      dummyInitPromise = null;
      return hash;
    });
  }
  return dummyInitPromise;
}

/**
 * Hash a plaintext password with Argon2id and a unique random salt.
 */
async function hashPassword(plainPassword) {
  return argon2.hash(plainPassword, ARGON2_OPTIONS);
}

/**
 * Verify a plaintext password against a stored Argon2id hash.
 */
async function verifyPassword(storedHash, plainPassword) {
  if (!storedHash || !plainPassword) {
    return false;
  }
  return argon2.verify(storedHash, plainPassword);
}

/**
 * Performs genuine Argon2id verification against the runtime-generated dummy hash
 * to equalize timing on nonexistent-email login attempts.
 */
async function verifyDummyPassword(plainPassword) {
  const dummyHash = await initializeDummyHash();
  return argon2.verify(dummyHash, plainPassword || 'dummy-placeholder');
}

/**
 * Check whether an existing hash should be rehashed due to upgraded parameters.
 */
function needsRehash(storedHash) {
  if (!storedHash) {
    return false;
  }
  return argon2.needsRehash(storedHash, ARGON2_OPTIONS);
}

module.exports = {
  ARGON2_OPTIONS,
  initializeDummyHash,
  hashPassword,
  verifyPassword,
  verifyDummyPassword,
  needsRehash,
};

const { rateLimit, ipKeyGenerator } = require('express-rate-limit');
const { RedisStore } = require('rate-limit-redis');

function buildStore(redisClient, prefix) {
  if (!redisClient) {
    return undefined;
  }
  return new RedisStore({
    prefix,
    sendCommand: (...args) => redisClient.call(...args),
  });
}

function normalizedEmailKey(req) {
  return typeof req.body?.email === 'string'
    ? req.body.email.trim().toLowerCase()
    : 'unknown';
}

/**
 * General API rate limiter to protect against automated abuse and DoS.
 */
function createApiRateLimiter(options = {}) {
  const { redisClient, onLimitExceeded, ...rest } = options;
  return rateLimit({
    windowMs: rest.windowMs ?? 15 * 60 * 1000,
    max: rest.max ?? 100,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    store: buildStore(redisClient, 'rl:api:'),
    handler: (req, res, _next, opts) => {
      if (onLimitExceeded) {
        onLimitExceeded(req, 'api_rate_limit');
      }
      res.status(opts.statusCode).json(opts.message);
    },
    message: {
      error: 'Too many requests from this client. Please try again later.',
    },
  });
}

/**
 * Per-IP login rate limiter to defend against credential stuffing across many accounts.
 */
function createLoginIpRateLimiter(options = {}) {
  const { redisClient, onLimitExceeded, ...rest } = options;
  return rateLimit({
    windowMs: rest.windowMs ?? 15 * 60 * 1000,
    max: rest.max ?? 20,
    skipSuccessfulRequests: true,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    store: buildStore(redisClient, 'rl:login-ip:'),
    keyGenerator: (req) => ipKeyGenerator(req.ip || '127.0.0.1'),
    handler: (req, res, _next, opts) => {
      if (onLimitExceeded) {
        onLimitExceeded(req, 'login_ip_rate_limit');
      }
      res.status(opts.statusCode).json(opts.message);
    },
    message: {
      error: 'Too many login attempts from this network. Please wait before trying again.',
    },
  });
}

/**
 * Per-account + IP rate limiter to defend against targeted brute-force attacks.
 * Uses temporary sliding windows rather than permanent account lockouts to prevent DoS.
 */
function createLoginRateLimiter(options = {}) {
  const { redisClient, onLimitExceeded, ...rest } = options;
  return rateLimit({
    windowMs: rest.windowMs ?? 15 * 60 * 1000,
    max: rest.max ?? 5,
    skipSuccessfulRequests: true,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    store: buildStore(redisClient, 'rl:login-acct:'),
    keyGenerator: (req) =>
      `${ipKeyGenerator(req.ip || '127.0.0.1')}:${normalizedEmailKey(req)}`,
    handler: (req, res, _next, opts) => {
      if (onLimitExceeded) {
        onLimitExceeded(req, 'login_account_rate_limit');
      }
      res.status(opts.statusCode).json(opts.message);
    },
    message: {
      error: 'Too many failed login attempts. Please wait 15 minutes before trying again.',
    },
  });
}

/**
 * Per-account-only login limiter to mitigate distributed brute force across rotating IPs.
 */
function createLoginGlobalAccountRateLimiter(options = {}) {
  const { redisClient, onLimitExceeded, ...rest } = options;
  return rateLimit({
    windowMs: rest.windowMs ?? 15 * 60 * 1000,
    max: rest.max ?? 15,
    skipSuccessfulRequests: true,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    store: buildStore(redisClient, 'rl:login-global-acct:'),
    keyGenerator: (req) => normalizedEmailKey(req),
    handler: (req, res, _next, opts) => {
      if (onLimitExceeded) {
        onLimitExceeded(req, 'login_distributed_rate_limit');
      }
      res.status(opts.statusCode).json(opts.message);
    },
    message: {
      error: 'Too many failed login attempts. Please wait 15 minutes before trying again.',
    },
  });
}

/**
 * Rate limiter for registration to prevent spam account creation.
 */
function createRegisterRateLimiter(options = {}) {
  const { redisClient, onLimitExceeded, ...rest } = options;
  return rateLimit({
    windowMs: rest.windowMs ?? 60 * 60 * 1000,
    max: rest.max ?? 10,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    store: buildStore(redisClient, 'rl:register:'),
    handler: (req, res, _next, opts) => {
      if (onLimitExceeded) {
        onLimitExceeded(req, 'register_rate_limit');
      }
      res.status(opts.statusCode).json(opts.message);
    },
    message: {
      error: 'Too many registration attempts. Please try again later.',
    },
  });
}

/**
 * Rate limiter for MFA verification endpoints to stop 6-digit TOTP brute forcing.
 */
function createMfaRateLimiter(options = {}) {
  const { redisClient, onLimitExceeded, ...rest } = options;
  return rateLimit({
    windowMs: rest.windowMs ?? 15 * 60 * 1000,
    max: rest.max ?? 5,
    skipSuccessfulRequests: true,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    store: buildStore(redisClient, 'rl:mfa:'),
    keyGenerator: (req) => {
      const pendingId =
        req.session?.mfaPendingUserId || req.session?.userId || 'anon';
      return `${ipKeyGenerator(req.ip || '127.0.0.1')}:${pendingId}`;
    },
    handler: (req, res, _next, opts) => {
      if (onLimitExceeded) {
        onLimitExceeded(req, 'mfa_rate_limit');
      }
      res.status(opts.statusCode).json(opts.message);
    },
    message: {
      error: 'Too many failed verification attempts. Please wait before trying again.',
    },
  });
}

/**
 * Progressive delay tracker for repeated failed logins.
 * Uses Redis when provided, otherwise an automatically pruned bounded in-memory map.
 */
function createProgressiveLoginDelay(options = {}) {
  const baseDelayMs = options.baseDelayMs ?? 400;
  const maxDelayMs = options.maxDelayMs ?? 4000;
  const windowMs = options.windowMs ?? 15 * 60 * 1000;
  const redisClient = options.redisClient || null;
  const failureMap = new Map();

  function getKey(req) {
    return `${ipKeyGenerator(req.ip || '127.0.0.1')}:${normalizedEmailKey(req)}`;
  }

  async function getFailureCount(key) {
    if (redisClient) {
      const val = await redisClient.get(`rl:prog:${key}`);
      return val ? Number(val) : 0;
    }
    const entry = failureMap.get(key);
    if (!entry) return 0;
    if (Date.now() > entry.expiresAt) {
      failureMap.delete(key);
      return 0;
    }
    return entry.count;
  }

  async function recordFailure(req) {
    const key = getKey(req);
    if (redisClient) {
      const redisKey = `rl:prog:${key}`;
      const count = await redisClient.incr(redisKey);
      if (count === 1) {
        await redisClient.pexpire(redisKey, windowMs);
      }
      return count;
    }

    if (failureMap.size > 5000) {
      const now = Date.now();
      for (const [k, v] of failureMap.entries()) {
        if (now > v.expiresAt) failureMap.delete(k);
      }
    }

    const existing = failureMap.get(key);
    const nextCount =
      existing && Date.now() <= existing.expiresAt ? existing.count + 1 : 1;
    failureMap.set(key, {
      count: nextCount,
      expiresAt: Date.now() + windowMs,
    });
    return nextCount;
  }

  async function clearFailures(req) {
    const key = getKey(req);
    if (redisClient) {
      await redisClient.del(`rl:prog:${key}`);
      return;
    }
    failureMap.delete(key);
  }

  async function middleware(req, _res, next) {
    try {
      const failures = await getFailureCount(getKey(req));
      if (failures > 1 && baseDelayMs > 0) {
        const delayMs = Math.min(
          maxDelayMs,
          baseDelayMs * 2 ** (failures - 2)
        );
        req.progressiveDelayMs = delayMs;
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      } else {
        req.progressiveDelayMs = 0;
      }
      return next();
    } catch {
      return next();
    }
  }

  return {
    middleware,
    recordFailure,
    clearFailures,
    getFailureCount: (req) => getFailureCount(getKey(req)),
  };
}

module.exports = {
  createApiRateLimiter,
  createLoginIpRateLimiter,
  createLoginRateLimiter,
  createLoginGlobalAccountRateLimiter,
  createRegisterRateLimiter,
  createMfaRateLimiter,
  createProgressiveLoginDelay,
};

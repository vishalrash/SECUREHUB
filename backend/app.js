const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const cookieParser = require('cookie-parser');

const { getSecurityConfig } = require('./config/security');
const { createSessionMiddleware } = require('./services/sessionService');
const { recordAuditEvent } = require('./services/auditService');
const { createNotificationService } = require('./services/notificationService');
const { createSecurityMonitor } = require('./middleware/securityMonitoring');
const { createAuthMiddleware } = require('./middleware/authenticate');
const {
  createCsrfProtection,
  createOriginCheck,
} = require('./middleware/csrf');
const { blockNoSqlInjection } = require('./middleware/validate');
const {
  createApiRateLimiter,
  createLoginIpRateLimiter,
  createLoginRateLimiter,
  createLoginGlobalAccountRateLimiter,
  createRegisterRateLimiter,
  createMfaRateLimiter,
  createProgressiveLoginDelay,
} = require('./middleware/rateLimiter');
const {
  AppError,
  notFoundHandler,
  createErrorHandler,
} = require('./middleware/errorHandler');
const { createAuthRouter } = require('./routes/authRoutes');
const { createUserRouter } = require('./routes/userRoutes');
const { createAdminRouter } = require('./routes/adminRoutes');

function parseAllowedOrigins(frontendUrl) {
  const raw = frontendUrl ?? process.env.FRONTEND_URL ?? 'http://localhost:5173';
  const origins = raw
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);

  if (origins.includes('*')) {
    throw new Error('Wildcard (*) CORS origin is prohibited.');
  }

  return origins;
}

/**
 * Builds and configures the Express application with layered defense-in-depth security controls.
 */
function createApp(options = {}) {
  const app = express();
  const securityConfig = getSecurityConfig(options);
  const isProd = securityConfig.isProd;
  const trustProxy = options.trustProxy ?? process.env.TRUST_PROXY === 'true';
  const allowedOrigins = parseAllowedOrigins(options.frontendUrl);
  const redisClient = options.redisClient || null;
  const auditRecorder = options.recordAuditEvent ?? recordAuditEvent;

  const notificationService =
    options.notificationService ?? createNotificationService(options.notificationOptions);

  const securityMonitor =
    options.securityMonitor ??
    createSecurityMonitor({
      recordAuditEvent: auditRecorder,
      notificationService,
      thresholds: options.monitoringThresholds,
    });

  app.locals.securityMonitor = securityMonitor;

  // Disable server fingerprint header
  app.disable('x-powered-by');

  if (trustProxy) {
    app.set('trust proxy', 1);
  }

  // Enforce HTTPS in production when behind a TLS-terminating proxy
  if (isProd && options.enforceHttps !== false) {
    app.use((req, res, next) => {
      if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
        return next();
      }
      return res.status(403).json({
        error: 'HTTPS is required in production.',
      });
    });
  }

  // 1. Strict HTTP security headers via Helmet
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:'],
          connectSrc: ["'self'", ...allowedOrigins],
          objectSrc: ["'none'"],
          frameAncestors: ["'none'"],
          baseUri: ["'self'"],
          formAction: ["'self'"],
        },
      },
      crossOriginEmbedderPolicy: false,
      referrerPolicy: { policy: 'no-referrer' },
      hsts: isProd
        ? { maxAge: 31536000, includeSubDomains: true, preload: true }
        : false,
    })
  );

  // 2. Strict CORS configuration with explicit origin whitelist
  app.use(
    cors({
      origin(origin, callback) {
        if (!origin) {
          return callback(null, true);
        }
        if (allowedOrigins.includes(origin)) {
          return callback(null, true);
        }
        return callback(
          new AppError('Origin not allowed by CORS policy.', 403, 'CORS_REJECTED')
        );
      },
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'x-csrf-token'],
    })
  );

  // 3. Body size limits to mitigate oversized payload DoS
  app.use(express.json({ limit: '16kb' }));
  app.use(express.urlencoded({ extended: false, limit: '16kb' }));

  // 4. Block NoSQL operator injection ($...) and prototype pollution keys
  app.use(blockNoSqlInjection);

  // 5. Layered rate limiting (supports optional shared Redis store in production)
  const onLimitExceeded = (req, limiterName) => {
    securityMonitor.handleRateLimitExceeded(req, limiterName).catch(() => {});
  };

  const apiRateLimiter =
    options.apiRateLimiter ??
    createApiRateLimiter({
      redisClient,
      onLimitExceeded,
      ...options.apiRateLimitOptions,
    });
  const loginIpRateLimiter =
    options.loginIpRateLimiter ??
    createLoginIpRateLimiter({
      redisClient,
      onLimitExceeded,
      ...options.loginIpRateLimitOptions,
    });
  const loginRateLimiter =
    options.loginRateLimiter ??
    createLoginRateLimiter({
      redisClient,
      onLimitExceeded,
      ...options.loginRateLimitOptions,
    });
  const loginGlobalAccountRateLimiter =
    options.loginGlobalAccountRateLimiter ??
    createLoginGlobalAccountRateLimiter({
      redisClient,
      onLimitExceeded,
      ...options.loginGlobalAccountRateLimitOptions,
    });
  const registerRateLimiter =
    options.registerRateLimiter ??
    createRegisterRateLimiter({
      redisClient,
      onLimitExceeded,
      ...options.registerRateLimitOptions,
    });
  const mfaRateLimiter =
    options.mfaRateLimiter ??
    createMfaRateLimiter({
      redisClient,
      onLimitExceeded,
      ...options.mfaRateLimitOptions,
    });
  const progressiveLoginDelay =
    options.progressiveLoginDelay ??
    createProgressiveLoginDelay({
      redisClient,
      ...options.progressiveDelayOptions,
    });

  app.use('/api', apiRateLimiter);

  // 6. Server-side session middleware backed by MongoDB (Connect-Mongo)
  const { middleware: sessionMiddleware, config: sessionConfig } =
    createSessionMiddleware(options);
  app.use(sessionMiddleware);

  // 7. Register cookie-parser AFTER express-session as required by csrf-csrf
  app.use(cookieParser());

  // 8. Origin check + signed Double Submit Cookie CSRF protection
  app.use(
    '/api',
    createOriginCheck(allowedOrigins, (req, reason) => {
      securityMonitor.handleCsrfFailure(req, reason).catch(() => {});
    })
  );
  const csrf = createCsrfProtection(options);

  const authenticate = createAuthMiddleware(sessionConfig, {
    recordAuditEvent: auditRecorder,
    securityMonitor,
  });

  // Health endpoint (non-sensitive status only)
  app.get('/api/health', (_req, res) => {
    res.status(200).json({ status: 'ok' });
  });

  // Security endpoint: issue CSRF token + HttpOnly CSRF cookie
  app.get('/api/security/csrf-token', (req, res) => {
    res.set('Cache-Control', 'no-store');
    const csrfToken = csrf.generateCsrfToken(req, res, { overwrite: true });
    res.status(200).json({ csrfToken });
  });

  // Authentication, user profile/MFA/sessions, and admin audit routes
  app.use(
    '/api/auth',
    createAuthRouter({
      sessionConfig,
      securityConfig,
      authenticate,
      csrfProtection: csrf.doubleCsrfProtection,
      loginIpRateLimiter,
      loginRateLimiter,
      loginGlobalAccountRateLimiter,
      progressiveLoginDelay,
      registerRateLimiter,
      mfaRateLimiter,
      recordAuditEvent: auditRecorder,
      securityMonitor,
      notificationService,
    })
  );

  app.use(
    '/api/user',
    createUserRouter({
      sessionConfig,
      securityConfig,
      authenticate,
      csrfProtection: csrf.doubleCsrfProtection,
      mfaRateLimiter,
      recordAuditEvent: auditRecorder,
      notificationService,
    })
  );

  app.use('/api/admin', createAdminRouter({ authenticate }));

  app.use(notFoundHandler);
  app.use(
    createErrorHandler({
      onCsrfFailure: (req, reason) => {
        securityMonitor.handleCsrfFailure(req, reason).catch(() => {});
      },
    })
  );

  return {
    app,
    sessionConfig,
    securityConfig,
    csrf,
    securityMonitor,
  };
}

module.exports = {
  createApp,
  parseAllowedOrigins,
};

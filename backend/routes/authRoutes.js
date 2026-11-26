const express = require('express');
const { createAuthController } = require('../controllers/authController');
const {
  registerSchema,
  loginSchema,
  mfaVerifySchema,
  validateBody,
} = require('../middleware/validate');

function createAuthRouter({
  sessionConfig,
  securityConfig,
  authenticate,
  csrfProtection,
  loginIpRateLimiter,
  loginRateLimiter,
  loginGlobalAccountRateLimiter,
  progressiveLoginDelay,
  registerRateLimiter,
  mfaRateLimiter,
  recordAuditEvent,
  securityMonitor,
  notificationService,
}) {
  const router = express.Router();
  const authController = createAuthController({
    sessionConfig,
    securityConfig,
    progressiveLoginDelay,
    recordAuditEvent,
    securityMonitor,
    notificationService,
  });

  // Prevent browser or proxy caching of authentication responses
  router.use((_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  router.post(
    '/register',
    registerRateLimiter,
    csrfProtection,
    validateBody(registerSchema),
    authController.register
  );

  router.post(
    '/login',
    csrfProtection,
    validateBody(loginSchema),
    loginIpRateLimiter,
    loginRateLimiter,
    loginGlobalAccountRateLimiter,
    progressiveLoginDelay.middleware,
    authController.login
  );

  router.post(
    '/mfa/verify',
    mfaRateLimiter,
    csrfProtection,
    validateBody(mfaVerifySchema),
    authController.verifyMfa
  );

  router.get('/me', authenticate, authController.me);

  router.post('/logout', authenticate, csrfProtection, authController.logout);

  return router;
}

module.exports = {
  createAuthRouter,
};

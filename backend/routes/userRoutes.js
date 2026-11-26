const express = require('express');
const { createUserController } = require('../controllers/userController');
const {
  updateProfileSchema,
  changePasswordSchema,
  mfaEnableSchema,
  mfaDisableSchema,
  sessionIdParamSchema,
  validateBody,
  validateParams,
} = require('../middleware/validate');

function createUserRouter({
  sessionConfig,
  securityConfig,
  authenticate,
  csrfProtection,
  mfaRateLimiter,
  recordAuditEvent,
  notificationService,
}) {
  const router = express.Router();
  const userController = createUserController({
    sessionConfig,
    securityConfig,
    recordAuditEvent,
    notificationService,
  });

  router.use((_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  router.get('/profile', authenticate, userController.getProfile);

  router.put(
    '/profile',
    authenticate,
    csrfProtection,
    validateBody(updateProfileSchema),
    userController.updateProfile
  );

  router.put(
    '/password',
    authenticate,
    csrfProtection,
    validateBody(changePasswordSchema),
    userController.changePassword
  );

  // TOTP Multi-Factor Authentication management
  router.post('/mfa/setup', authenticate, csrfProtection, userController.setupMfa);

  router.post(
    '/mfa/enable',
    authenticate,
    mfaRateLimiter,
    csrfProtection,
    validateBody(mfaEnableSchema),
    userController.enableMfa
  );

  router.post(
    '/mfa/disable',
    authenticate,
    mfaRateLimiter,
    csrfProtection,
    validateBody(mfaDisableSchema),
    userController.disableMfa
  );

  router.post(
    '/mfa/recovery-codes',
    authenticate,
    csrfProtection,
    validateBody(mfaDisableSchema),
    userController.regenerateRecoveryCodes
  );

  // Concurrent session visibility and revocation
  router.get('/sessions', authenticate, userController.getSessions);

  router.delete(
    '/sessions/:sessionKey',
    authenticate,
    csrfProtection,
    validateParams(sessionIdParamSchema),
    userController.revokeSession
  );

  router.post(
    '/sessions/revoke-others',
    authenticate,
    csrfProtection,
    userController.revokeOtherSessions
  );

  router.post(
    '/sessions/revoke-all',
    authenticate,
    csrfProtection,
    userController.revokeAllSessions
  );

  return router;
}

module.exports = {
  createUserRouter,
};

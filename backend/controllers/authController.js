const User = require('../models/User');
const {
  hashPassword,
  verifyPassword,
  verifyDummyPassword,
  needsRehash,
} = require('../services/passwordService');
const {
  regenerateSession,
  saveSession,
  establishAuthenticatedSession,
  destroySession,
} = require('../services/sessionService');
const {
  verifyTotpCode,
  verifyAndConsumeRecoveryCode,
} = require('../services/mfaService');

function sanitizeUser(user) {
  return {
    id: String(user._id),
    name: user.name,
    email: user.email,
    role: user.role,
    isActive: user.isActive,
    mfaEnabled: Boolean(user.mfaEnabled),
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
  };
}

function createAuthController({
  sessionConfig,
  securityConfig,
  progressiveLoginDelay,
  recordAuditEvent,
  securityMonitor,
  notificationService,
}) {
  async function register(req, res, next) {
    try {
      const { name, email, password } = req.body;

      const existingUser = await User.findOne({ email }).select('_id').lean();
      if (existingUser) {
        if (recordAuditEvent) {
          await recordAuditEvent({
            eventType: 'REGISTER_FAILURE',
            userId: null,
            status: 'failure',
            req,
            details: { reason: 'duplicate_email' },
          });
        }
        return res.status(409).json({
          error: 'An account with this email address already exists.',
        });
      }

      const passwordHash = await hashPassword(password);

      // Explicitly assign safe fields and default role on the backend.
      const user = await User.create({
        name,
        email,
        passwordHash,
        role: 'user',
        isActive: true,
      });

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'REGISTER_SUCCESS',
          userId: user._id,
          status: 'success',
          req,
          details: { role: user.role },
        });
      }

      return res.status(201).json({
        message: 'Account created successfully. Please log in.',
        user: sanitizeUser(user),
      });
    } catch (err) {
      return next(err);
    }
  }

  async function login(req, res, next) {
    try {
      const { email, password } = req.body;

      // Explicitly select passwordHash only for credential verification.
      const user = await User.findOne({ email }).select('+passwordHash');

      if (!user) {
        // Genuine full-cost Argon2id verification to equalize timing and avoid user enumeration.
        await verifyDummyPassword(password);
        if (progressiveLoginDelay) {
          await progressiveLoginDelay.recordFailure(req);
        }
        if (securityMonitor) {
          await securityMonitor.handleFailedLogin({
            req,
            email,
            user: null,
            reason: 'invalid_credentials',
          });
        }
        return res.status(401).json({
          error: 'Invalid email or password.',
        });
      }

      const passwordMatches = await verifyPassword(user.passwordHash, password);

      // Return identical generic error for invalid password or disabled account.
      if (!passwordMatches || !user.isActive) {
        if (progressiveLoginDelay) {
          await progressiveLoginDelay.recordFailure(req);
        }
        if (securityMonitor) {
          await securityMonitor.handleFailedLogin({
            req,
            email,
            user,
            reason: !user.isActive ? 'account_disabled' : 'invalid_password',
          });
        }
        return res.status(401).json({
          error: 'Invalid email or password.',
        });
      }

      // Transparently upgrade password hash if Argon2id parameters changed.
      if (needsRehash(user.passwordHash)) {
        user.passwordHash = await hashPassword(password);
        await user.save();
      }

      if (progressiveLoginDelay) {
        await progressiveLoginDelay.clearFailures(req);
      }
      if (securityMonitor) {
        await securityMonitor.handleSuccessfulLogin({ req, user });
      }

      // If TOTP MFA is enabled, establish ONLY a short-lived pre-MFA pending state.
      // Full session (userId) is NOT created until MFA verification succeeds.
      if (user.mfaEnabled) {
        await regenerateSession(req);
        const now = Date.now();
        req.session.mfaPendingUserId = String(user._id);
        req.session.mfaPendingCreatedAt = now;
        req.session.mfaPendingExpiresAt =
          now + (securityConfig?.mfaPendingTimeoutMs ?? 5 * 60 * 1000);
        await saveSession(req);

        return res.status(200).json({
          mfaRequired: true,
          message: 'Two-factor authentication verification required.',
        });
      }

      await establishAuthenticatedSession(req, user, sessionConfig);

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'LOGIN_SUCCESS',
          userId: user._id,
          status: 'success',
          req,
          details: { mfaUsed: false },
        });
        await recordAuditEvent({
          eventType: 'SESSION_CREATED',
          userId: user._id,
          status: 'success',
          req,
          details: { sessionKey: req.session.sessionKey },
        });
      }

      if (notificationService) {
        await notificationService.sendSecurityAlert({
          to: user.email,
          name: user.name,
          event: 'new_login',
        });
      }

      return res.status(200).json({
        message: 'Login successful.',
        user: sanitizeUser(user),
      });
    } catch (err) {
      return next(err);
    }
  }

  async function verifyMfa(req, res, next) {
    try {
      const { code } = req.body;
      const pendingUserId = req.session?.mfaPendingUserId;
      const pendingExpiresAt = req.session?.mfaPendingExpiresAt;

      if (!pendingUserId || !pendingExpiresAt || Date.now() > pendingExpiresAt) {
        await destroySession(req, res, sessionConfig);
        return res.status(401).json({
          error: 'MFA verification session expired. Please log in again.',
        });
      }

      const user = await User.findById(pendingUserId).select(
        '+mfaSecretEncrypted +mfaLastUsedStep +mfaRecoveryCodeHashes'
      );

      if (!user || !user.isActive || !user.mfaEnabled || !user.mfaSecretEncrypted) {
        await destroySession(req, res, sessionConfig);
        return res.status(401).json({
          error: 'Authentication failed. Please log in again.',
        });
      }

      const trimmedCode = String(code).trim();
      let verified = false;
      let usedRecoveryCode = false;

      if (/^\d{6}$/.test(trimmedCode)) {
        const result = verifyTotpCode({
          encryptedSecret: user.mfaSecretEncrypted,
          code: trimmedCode,
          encryptionKey: securityConfig.mfaEncryptionKey,
          afterCounter: user.mfaLastUsedStep,
        });
        if (result.valid) {
          verified = true;
          user.mfaLastUsedStep = result.matchedCounter;
          await user.save();
        }
      } else {
        const recoveryResult = verifyAndConsumeRecoveryCode(
          trimmedCode,
          user.mfaRecoveryCodeHashes,
          securityConfig.mfaEncryptionKey
        );
        if (recoveryResult.valid) {
          verified = true;
          usedRecoveryCode = true;
          user.mfaRecoveryCodeHashes = recoveryResult.remainingHashes;
          await user.save();
        }
      }

      if (!verified) {
        let failures = 1;
        if (securityMonitor) {
          failures = await securityMonitor.handleMfaFailure({
            req,
            user,
            reason: 'invalid_mfa_code',
          });
        }
        if (failures >= 5) {
          await destroySession(req, res, sessionConfig);
          return res.status(401).json({
            error: 'Too many invalid MFA attempts. Please log in again.',
          });
        }
        return res.status(401).json({
          error: 'Invalid verification code.',
        });
      }

      // Regenerate session ID again when elevating from pre-MFA pending state to full session
      await establishAuthenticatedSession(req, user, sessionConfig);

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'MFA_SUCCESS',
          userId: user._id,
          status: 'success',
          req,
          details: { usedRecoveryCode },
        });
        await recordAuditEvent({
          eventType: 'LOGIN_SUCCESS',
          userId: user._id,
          status: 'success',
          req,
          details: { mfaUsed: true },
        });
        await recordAuditEvent({
          eventType: 'SESSION_CREATED',
          userId: user._id,
          status: 'success',
          req,
          details: { sessionKey: req.session.sessionKey },
        });
      }

      if (notificationService) {
        await notificationService.sendSecurityAlert({
          to: user.email,
          name: user.name,
          event: 'new_login',
        });
      }

      return res.status(200).json({
        message: 'Login successful.',
        user: sanitizeUser(user),
      });
    } catch (err) {
      return next(err);
    }
  }

  async function me(req, res) {
    return res.status(200).json({
      user: sanitizeUser(req.user),
    });
  }

  async function logout(req, res, next) {
    try {
      const userId = req.user?._id || req.session?.userId || null;
      const sessionKey = req.session?.sessionKey;
      await destroySession(req, res, sessionConfig);

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'LOGOUT',
          userId,
          status: 'success',
          req,
          details: { sessionKey },
        });
      }

      return res.status(200).json({
        message: 'Logged out successfully.',
      });
    } catch (err) {
      return next(err);
    }
  }

  return {
    register,
    login,
    verifyMfa,
    me,
    logout,
  };
}

module.exports = {
  createAuthController,
  sanitizeUser,
};

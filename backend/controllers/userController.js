const User = require('../models/User');
const { sanitizeUser } = require('./authController');
const { hashPassword, verifyPassword } = require('../services/passwordService');
const {
  destroySession,
  listUserSessions,
  revokeSessionByKey,
  revokeOtherUserSessions,
  revokeUserSessions,
} = require('../services/sessionService');
const {
  generateMfaEnrollment,
  verifyTotpCode,
  generateRecoveryCodes,
} = require('../services/mfaService');

function createUserController({
  sessionConfig,
  securityConfig,
  recordAuditEvent,
  notificationService,
}) {
  /**
   * Returns only the authenticated user's own profile (never trusts client-supplied user IDs).
   */
  async function getProfile(req, res) {
    return res.status(200).json({
      user: sanitizeUser(req.user),
    });
  }

  /**
   * Updates only permitted fields (name) for the currently authenticated user.
   * Role, email, isActive, and _id cannot be modified here.
   */
  async function updateProfile(req, res, next) {
    try {
      const { name } = req.body;

      const updatedUser = await User.findByIdAndUpdate(
        req.session.userId,
        { $set: { name } },
        { new: true, runValidators: true }
      );

      if (!updatedUser) {
        return res.status(404).json({ error: 'User account not found.' });
      }

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'PROFILE_UPDATED',
          userId: updatedUser._id,
          status: 'success',
          req,
          details: { updatedFields: ['name'] },
        });
      }

      return res.status(200).json({
        message: 'Profile updated successfully.',
        user: sanitizeUser(updatedUser),
      });
    } catch (err) {
      return next(err);
    }
  }

  /**
   * Changes the user's password and revokes all active sessions so stolen or old
   * session identifiers cannot continue to be used.
   */
  async function changePassword(req, res, next) {
    try {
      const { currentPassword, newPassword } = req.body;

      const user = await User.findById(req.session.userId).select('+passwordHash');
      if (!user || !user.isActive) {
        return res.status(401).json({ error: 'Authentication required.' });
      }

      const validCurrent = await verifyPassword(
        user.passwordHash,
        currentPassword
      );
      if (!validCurrent) {
        return res.status(401).json({
          error: 'Current password is incorrect.',
        });
      }

      user.passwordHash = await hashPassword(newPassword);
      user.passwordChangedAt = new Date();
      await user.save();

      await revokeUserSessions(user._id);
      await destroySession(req, res, sessionConfig);

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'PASSWORD_CHANGED',
          userId: user._id,
          status: 'success',
          req,
          details: { revokedAllSessions: true },
        });
      }

      if (notificationService) {
        await notificationService.sendSecurityAlert({
          to: user.email,
          name: user.name,
          event: 'password_changed',
        });
      }

      return res.status(200).json({
        message: 'Password changed successfully. Please log in again.',
      });
    } catch (err) {
      return next(err);
    }
  }

  /**
   * Starts TOTP MFA enrollment by generating an encrypted pending secret and QR code.
   */
  async function setupMfa(req, res, next) {
    try {
      const user = await User.findById(req.session.userId);
      if (!user || !user.isActive) {
        return res.status(401).json({ error: 'Authentication required.' });
      }
      if (user.mfaEnabled) {
        return res.status(400).json({
          error: 'Two-factor authentication is already enabled.',
        });
      }

      const enrollment = await generateMfaEnrollment(
        user.email,
        securityConfig.mfaEncryptionKey
      );

      user.mfaPendingSecretEncrypted = enrollment.encryptedSecret;
      await user.save();

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'MFA_ENROLL_STARTED',
          userId: user._id,
          status: 'success',
          req,
        });
      }

      return res.status(200).json({
        qrCodeDataUrl: enrollment.qrCodeDataUrl,
        manualEntryKey: enrollment.manualEntryKey,
      });
    } catch (err) {
      return next(err);
    }
  }

  /**
   * Confirms the initial TOTP code, enables MFA, and returns single-use recovery codes once.
   */
  async function enableMfa(req, res, next) {
    try {
      const { code } = req.body;
      const user = await User.findById(req.session.userId).select(
        '+mfaPendingSecretEncrypted'
      );

      if (!user || !user.isActive) {
        return res.status(401).json({ error: 'Authentication required.' });
      }
      if (user.mfaEnabled) {
        return res.status(400).json({
          error: 'Two-factor authentication is already enabled.',
        });
      }
      if (!user.mfaPendingSecretEncrypted) {
        return res.status(400).json({
          error: 'No MFA setup in progress. Start setup first.',
        });
      }

      const verification = verifyTotpCode({
        encryptedSecret: user.mfaPendingSecretEncrypted,
        code,
        encryptionKey: securityConfig.mfaEncryptionKey,
      });

      if (!verification.valid) {
        return res.status(400).json({
          error: 'Invalid authenticator code. Please verify and try again.',
        });
      }

      const { plainCodes, hashedCodes } = generateRecoveryCodes(
        securityConfig.mfaEncryptionKey
      );

      user.mfaSecretEncrypted = user.mfaPendingSecretEncrypted;
      user.mfaPendingSecretEncrypted = null;
      user.mfaEnabled = true;
      user.mfaLastUsedStep = verification.matchedCounter;
      user.mfaRecoveryCodeHashes = hashedCodes;
      await user.save();

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'MFA_ENABLED',
          userId: user._id,
          status: 'success',
          req,
        });
      }

      if (notificationService) {
        await notificationService.sendSecurityAlert({
          to: user.email,
          name: user.name,
          event: 'mfa_enabled',
        });
      }

      return res.status(200).json({
        message: 'Two-factor authentication enabled successfully.',
        user: sanitizeUser(user),
        recoveryCodes: plainCodes,
      });
    } catch (err) {
      return next(err);
    }
  }

  /**
   * Disables TOTP MFA only after password reauthentication (and optional TOTP verification).
   */
  async function disableMfa(req, res, next) {
    try {
      const { password, code } = req.body;
      const user = await User.findById(req.session.userId).select(
        '+passwordHash +mfaSecretEncrypted +mfaLastUsedStep'
      );

      if (!user || !user.isActive) {
        return res.status(401).json({ error: 'Authentication required.' });
      }
      if (!user.mfaEnabled) {
        return res.status(400).json({
          error: 'Two-factor authentication is not enabled.',
        });
      }

      const validPassword = await verifyPassword(user.passwordHash, password);
      if (!validPassword) {
        return res.status(401).json({
          error: 'Current password is incorrect.',
        });
      }

      if (code && user.mfaSecretEncrypted) {
        const totpResult = verifyTotpCode({
          encryptedSecret: user.mfaSecretEncrypted,
          code,
          encryptionKey: securityConfig.mfaEncryptionKey,
          afterCounter: user.mfaLastUsedStep,
        });
        if (!totpResult.valid) {
          return res.status(400).json({
            error: 'Invalid authenticator code.',
          });
        }
      }

      user.mfaEnabled = false;
      user.mfaSecretEncrypted = null;
      user.mfaPendingSecretEncrypted = null;
      user.mfaLastUsedStep = null;
      user.mfaRecoveryCodeHashes = [];
      await user.save();

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'MFA_DISABLED',
          userId: user._id,
          status: 'success',
          req,
        });
      }

      if (notificationService) {
        await notificationService.sendSecurityAlert({
          to: user.email,
          name: user.name,
          event: 'mfa_disabled',
        });
      }

      return res.status(200).json({
        message: 'Two-factor authentication has been disabled.',
        user: sanitizeUser(user),
      });
    } catch (err) {
      return next(err);
    }
  }

  /**
   * Regenerates recovery codes after password reauthentication.
   */
  async function regenerateRecoveryCodes(req, res, next) {
    try {
      const { password } = req.body;
      const user = await User.findById(req.session.userId).select('+passwordHash');

      if (!user || !user.isActive) {
        return res.status(401).json({ error: 'Authentication required.' });
      }
      if (!user.mfaEnabled) {
        return res.status(400).json({
          error: 'Enable two-factor authentication before regenerating recovery codes.',
        });
      }

      const validPassword = await verifyPassword(user.passwordHash, password);
      if (!validPassword) {
        return res.status(401).json({
          error: 'Current password is incorrect.',
        });
      }

      const { plainCodes, hashedCodes } = generateRecoveryCodes(
        securityConfig.mfaEncryptionKey
      );
      user.mfaRecoveryCodeHashes = hashedCodes;
      await user.save();

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'RECOVERY_CODES_REGENERATED',
          userId: user._id,
          status: 'success',
          req,
        });
      }

      return res.status(200).json({
        message: 'New recovery codes generated. Store them safely.',
        recoveryCodes: plainCodes,
      });
    } catch (err) {
      return next(err);
    }
  }

  /**
   * Lists sanitized active sessions belonging exclusively to the authenticated user.
   */
  async function getSessions(req, res, next) {
    try {
      const sessions = await listUserSessions(
        req.session.userId,
        req.session.sessionKey
      );
      return res.status(200).json({ sessions });
    } catch (err) {
      return next(err);
    }
  }

  /**
   * Revokes a specific session owned by the authenticated user.
   */
  async function revokeSession(req, res, next) {
    try {
      const { sessionKey } = req.params;
      const isCurrent = sessionKey === req.session.sessionKey;

      const deletedCount = await revokeSessionByKey(
        req.session.userId,
        sessionKey
      );

      if (deletedCount === 0 && !isCurrent) {
        return res.status(404).json({ error: 'Session not found.' });
      }

      if (isCurrent) {
        await destroySession(req, res, sessionConfig);
      }

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'SESSION_REVOKED',
          userId: req.session?.userId || req.user._id,
          status: 'success',
          req,
          details: { revokedSelf: isCurrent },
        });
      }

      return res.status(200).json({
        message: 'Session revoked successfully.',
        revokedCurrent: isCurrent,
      });
    } catch (err) {
      return next(err);
    }
  }

  /**
   * Revokes all other active sessions except the current one.
   */
  async function revokeOtherSessions(req, res, next) {
    try {
      const deletedCount = await revokeOtherUserSessions(
        req.session.userId,
        req.session.sessionKey
      );

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'ALL_SESSIONS_REVOKED',
          userId: req.user._id,
          status: 'success',
          req,
          details: { scope: 'other_sessions', count: deletedCount },
        });
      }

      return res.status(200).json({
        message: 'All other sessions revoked successfully.',
        revokedCount: deletedCount,
      });
    } catch (err) {
      return next(err);
    }
  }

  /**
   * Revokes ALL active sessions including the current session.
   */
  async function revokeAllSessions(req, res, next) {
    try {
      const userId = req.user._id;
      const userEmail = req.user.email;
      const userName = req.user.name;

      const deletedCount = await revokeUserSessions(userId);
      await destroySession(req, res, sessionConfig);

      if (recordAuditEvent) {
        await recordAuditEvent({
          eventType: 'ALL_SESSIONS_REVOKED',
          userId,
          status: 'success',
          req,
          details: { scope: 'all_sessions', count: deletedCount },
        });
      }

      if (notificationService) {
        await notificationService.sendSecurityAlert({
          to: userEmail,
          name: userName,
          event: 'sessions_revoked',
        });
      }

      return res.status(200).json({
        message: 'All sessions have been revoked. Please log in again.',
      });
    } catch (err) {
      return next(err);
    }
  }

  return {
    getProfile,
    updateProfile,
    changePassword,
    setupMfa,
    enableMfa,
    disableMfa,
    regenerateRecoveryCodes,
    getSessions,
    revokeSession,
    revokeOtherSessions,
    revokeAllSessions,
  };
}

module.exports = {
  createUserController,
};

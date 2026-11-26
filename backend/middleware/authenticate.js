const User = require('../models/User');
const { destroySession } = require('../services/sessionService');

/**
 * Authentication and session validation middleware.
 * Security checks performed on every protected request:
 * 1. Verifies an authenticated session exists with a valid userId (pending MFA sessions are rejected).
 * 2. Enforces both idle timeout and absolute session lifetime.
 * 3. Loads the user fresh from MongoDB (never trusts client-supplied user data/roles).
 * 4. Rejects disabled accounts (isActive === false).
 * 5. Invalidates sessions created before the user's last password change.
 * 6. Records unauthorized/expired session events via audit/monitoring hooks.
 */
function createAuthMiddleware(
  sessionConfig,
  { recordAuditEvent, securityMonitor } = {}
) {
  async function rejectUnauthenticated(req, res, reason) {
    if (securityMonitor) {
      await securityMonitor.handleUnauthorizedAccess(req, 401, reason);
    } else if (recordAuditEvent) {
      await recordAuditEvent({
        eventType: 'UNAUTHORIZED_ACCESS',
        userId: null,
        status: 'failure',
        req,
        details: { reason },
      });
    }
    return res.status(401).json({
      error: 'Authentication required. Please log in.',
    });
  }

  return async function authenticate(req, res, next) {
    try {
      // A pending MFA login does NOT grant access to protected endpoints.
      if (!req.session || !req.session.userId) {
        return rejectUnauthenticated(
          req,
          res,
          req.session?.mfaPendingUserId ? 'mfa_pending' : 'missing_session'
        );
      }

      const now = Date.now();
      const sessionUserId = req.session.userId;

      // Enforce absolute session expiration regardless of recent activity
      if (
        req.session.absoluteExpiresAt &&
        now > req.session.absoluteExpiresAt
      ) {
        await destroySession(req, res, sessionConfig);
        if (recordAuditEvent) {
          await recordAuditEvent({
            eventType: 'SESSION_EXPIRED',
            userId: sessionUserId,
            status: 'failure',
            req,
            details: { reason: 'absolute_timeout' },
          });
        }
        return res.status(401).json({
          error: 'Your session has expired. Please log in again.',
        });
      }

      // Enforce idle session expiration
      if (
        req.session.lastActivityAt &&
        now - req.session.lastActivityAt > sessionConfig.idleTimeoutMs
      ) {
        await destroySession(req, res, sessionConfig);
        if (recordAuditEvent) {
          await recordAuditEvent({
            eventType: 'SESSION_EXPIRED',
            userId: sessionUserId,
            status: 'failure',
            req,
            details: { reason: 'idle_timeout' },
          });
        }
        return res.status(401).json({
          error: 'Your session expired due to inactivity. Please log in again.',
        });
      }

      const user = await User.findById(sessionUserId).select(
        '_id name email role isActive mfaEnabled passwordChangedAt createdAt updatedAt'
      );

      if (!user || !user.isActive) {
        await destroySession(req, res, sessionConfig);
        return rejectUnauthenticated(req, res, 'inactive_or_missing_user');
      }

      // Revoke sessions created prior to a password change
      if (
        user.passwordChangedAt &&
        req.session.createdAt &&
        req.session.createdAt < user.passwordChangedAt.getTime()
      ) {
        await destroySession(req, res, sessionConfig);
        if (recordAuditEvent) {
          await recordAuditEvent({
            eventType: 'SESSION_REVOKED',
            userId: user._id,
            status: 'failure',
            req,
            details: { reason: 'password_changed_prior_to_session' },
          });
        }
        return res.status(401).json({
          error: 'Session invalidated after password change. Please log in again.',
        });
      }

      // Refresh idle activity timestamp
      req.session.lastActivityAt = now;
      req.user = user;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

/**
 * Role-based authorization helper for protected administrative operations.
 */
function requireRole(...allowedRoles) {
  return async (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      if (req.app?.locals?.securityMonitor) {
        await req.app.locals.securityMonitor.handleUnauthorizedAccess(
          req,
          403,
          'insufficient_role'
        );
      }
      return res.status(403).json({
        error: 'You do not have permission to perform this action.',
      });
    }
    return next();
  };
}

module.exports = {
  createAuthMiddleware,
  requireRole,
};

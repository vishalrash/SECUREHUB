/**
 * Rule-based security monitoring service.
 * Tracks suspicious patterns (repeated login failures, CSRF failures, unauthorized access,
 * MFA brute-force, session replay) and coordinates audit logging + user alerts without
 * causing false-positive lockouts on legitimate IP changes.
 */
function createSecurityMonitor({
  recordAuditEvent,
  notificationService,
  windowMs = 15 * 60 * 1000,
  thresholds = {},
} = {}) {
  const loginFailureThreshold = thresholds.loginFailure ?? 4;
  const csrfFailureThreshold = thresholds.csrfFailure ?? 3;
  const unauthorizedThreshold = thresholds.unauthorized ?? 5;
  const mfaFailureThreshold = thresholds.mfaFailure ?? 3;

  const counters = new Map();

  function incrementCounter(bucket, key) {
    const mapKey = `${bucket}:${key}`;
    const now = Date.now();

    if (counters.size > 5000) {
      for (const [k, v] of counters.entries()) {
        if (now > v.expiresAt) counters.delete(k);
      }
    }

    const current = counters.get(mapKey);
    if (!current || now > current.expiresAt) {
      const entry = { count: 1, expiresAt: now + windowMs };
      counters.set(mapKey, entry);
      return 1;
    }

    current.count += 1;
    return current.count;
  }

  function resetCounter(bucket, key) {
    counters.delete(`${bucket}:${key}`);
  }

  async function handleFailedLogin({ req, email, user = null, reason }) {
    const ip = req.ip || 'unknown';
    const ipEmailCount = incrementCounter('login-fail', `${ip}:${email}`);
    const acctCount = incrementCounter('login-acct-fail', email);

    await recordAuditEvent({
      eventType: 'LOGIN_FAILURE',
      userId: user?._id || null,
      status: 'failure',
      req,
      details: { reason },
    });

    if (
      ipEmailCount === loginFailureThreshold ||
      acctCount === loginFailureThreshold * 2
    ) {
      await recordAuditEvent({
        eventType: 'SUSPICIOUS_ACTIVITY',
        userId: user?._id || null,
        status: 'alert',
        req,
        details: {
          pattern: 'repeated_failed_logins',
          attemptsInWindow: Math.max(ipEmailCount, acctCount),
        },
      });

      if (user && user.isActive && notificationService) {
        await notificationService.sendSecurityAlert({
          to: user.email,
          name: user.name,
          event: 'suspicious_activity',
        });
      }
    }
  }

  async function handleSuccessfulLogin({ req, user }) {
    const ip = req.ip || 'unknown';
    resetCounter('login-fail', `${ip}:${user.email}`);
    resetCounter('login-acct-fail', user.email);
  }

  async function handleCsrfFailure(req, reason = 'invalid_csrf_token') {
    const ip = req.ip || 'unknown';
    const count = incrementCounter('csrf-fail', ip);

    await recordAuditEvent({
      eventType: reason.includes('origin') || reason.includes('referer')
        ? 'ORIGIN_FAILURE'
        : 'CSRF_FAILURE',
      userId: req.session?.userId || null,
      status: 'failure',
      req,
      details: { reason, method: req.method, path: req.originalUrl },
    });

    if (count === csrfFailureThreshold) {
      await recordAuditEvent({
        eventType: 'SUSPICIOUS_ACTIVITY',
        userId: req.session?.userId || null,
        status: 'alert',
        req,
        details: { pattern: 'repeated_csrf_or_origin_failures', count },
      });
    }
  }

  async function handleUnauthorizedAccess(req, statusCode, reason) {
    const ip = req.ip || 'unknown';
    const key = req.session?.userId ? `user:${req.session.userId}` : `ip:${ip}`;
    const count = incrementCounter('unauth', key);

    await recordAuditEvent({
      eventType: statusCode === 403 ? 'PERMISSION_FAILURE' : 'UNAUTHORIZED_ACCESS',
      userId: req.session?.userId || null,
      status: 'failure',
      req,
      details: { reason, path: req.originalUrl, method: req.method },
    });

    if (count === unauthorizedThreshold) {
      await recordAuditEvent({
        eventType: 'SUSPICIOUS_ACTIVITY',
        userId: req.session?.userId || null,
        status: 'alert',
        req,
        details: { pattern: 'repeated_unauthorized_access', count },
      });
    }
  }

  async function handleMfaFailure({ req, user, reason }) {
    const key = `${req.ip || 'unknown'}:${String(user._id)}`;
    const count = incrementCounter('mfa-fail', key);

    await recordAuditEvent({
      eventType: 'MFA_FAILURE',
      userId: user._id,
      status: 'failure',
      req,
      details: { reason },
    });

    if (count >= mfaFailureThreshold) {
      await recordAuditEvent({
        eventType: 'SUSPICIOUS_ACTIVITY',
        userId: user._id,
        status: 'alert',
        req,
        details: { pattern: 'repeated_mfa_failures', count },
      });
    }

    return count;
  }

  async function handleRateLimitExceeded(req, limiterName) {
    await recordAuditEvent({
      eventType: 'RATE_LIMIT_TRIGGERED',
      userId: req.session?.userId || req.session?.mfaPendingUserId || null,
      status: 'alert',
      req,
      details: { limiter: limiterName, path: req.originalUrl },
    });
  }

  return {
    handleFailedLogin,
    handleSuccessfulLogin,
    handleCsrfFailure,
    handleUnauthorizedAccess,
    handleMfaFailure,
    handleRateLimitExceeded,
  };
}

module.exports = {
  createSecurityMonitor,
};

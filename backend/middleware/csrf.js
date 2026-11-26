const { doubleCsrf } = require('csrf-csrf');

/**
 * Configures signed Double Submit Cookie CSRF protection bound to the user's
 * server-side session when authenticated, plus strict Origin/Referer validation.
 */
function createCsrfProtection(options = {}) {
  const isProd = (options.nodeEnv ?? process.env.NODE_ENV) === 'production';
  const csrfSecret = options.csrfSecret ?? process.env.CSRF_SECRET;

  if (!csrfSecret || csrfSecret.length < 32) {
    throw new Error('CSRF_SECRET must be set and at least 32 characters long.');
  }

  const cookieName = isProd
    ? '__Host-securehub.x-csrf-token'
    : 'securehub.x-csrf-token';

  const { generateCsrfToken, doubleCsrfProtection, invalidCsrfTokenError } =
    doubleCsrf({
      getSecret: () => csrfSecret,
      // Bind CSRF tokens to authenticated session ID or pending MFA session ID; pre-auth uses 'anonymous'.
      getSessionIdentifier: (req) => {
        if (req.session && (req.session.userId || req.session.mfaPendingUserId)) {
          return String(req.session.id);
        }
        return 'anonymous';
      },
      cookieName,
      cookieOptions: {
        sameSite: 'lax',
        path: '/',
        secure: isProd,
        httpOnly: true,
      },
      size: 32,
      ignoredMethods: ['GET', 'HEAD', 'OPTIONS'],
      getCsrfTokenFromRequest: (req) => req.headers['x-csrf-token'],
      errorConfig: {
        statusCode: 403,
        message: 'invalid csrf token',
        code: 'EBADCSRFTOKEN',
      },
    });

  return {
    generateCsrfToken,
    doubleCsrfProtection,
    invalidCsrfTokenError,
    cookieName,
  };
}

/**
 * Defense-in-depth Origin / Referer verification for state-changing requests.
 * Rejects browser requests originating from untrusted origins.
 */
function createOriginCheck(allowedOrigins, onOriginFailure) {
  const safeMethods = new Set(['GET', 'HEAD', 'OPTIONS']);

  return (req, res, next) => {
    if (safeMethods.has(req.method)) {
      return next();
    }

    const origin = req.headers.origin;
    if (origin) {
      if (!allowedOrigins.includes(origin)) {
        if (onOriginFailure) {
          onOriginFailure(req, 'invalid_origin');
        }
        return res.status(403).json({
          error: 'Request origin is not permitted.',
          errorCode: 'ORIGIN_REJECTED',
        });
      }
      return next();
    }

    const referer = req.headers.referer;
    if (referer) {
      try {
        const refererOrigin = new URL(referer).origin;
        if (!allowedOrigins.includes(refererOrigin)) {
          if (onOriginFailure) {
            onOriginFailure(req, 'invalid_referer');
          }
          return res.status(403).json({
            error: 'Request referer is not permitted.',
            errorCode: 'ORIGIN_REJECTED',
          });
        }
      } catch {
        if (onOriginFailure) {
          onOriginFailure(req, 'malformed_referer');
        }
        return res.status(403).json({
          error: 'Invalid request referer header.',
          errorCode: 'ORIGIN_REJECTED',
        });
      }
    }

    return next();
  };
}

module.exports = {
  createCsrfProtection,
  createOriginCheck,
};

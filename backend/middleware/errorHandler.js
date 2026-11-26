/**
 * Custom application error with explicit HTTP status code.
 */
class AppError extends Error {
  constructor(message, statusCode = 500, errorCode = undefined) {
    super(message);
    this.statusCode = statusCode;
    this.errorCode = errorCode;
    this.isOperational = true;
  }
}

/**
 * 404 Not Found handler for unmatched API routes.
 */
function notFoundHandler(_req, res) {
  res.status(404).json({
    error: 'The requested resource was not found.',
  });
}

/**
 * Centralized error handler.
 * Security decisions:
 * - Never leaks stack traces, database details, or internal secrets in responses.
 * - Distinguishes CSRF validation failures from CORS/RBAC 403 errors.
 */
function createErrorHandler(options = {}) {
  const onCsrfFailure = options.onCsrfFailure;

  return function errorHandler(err, req, res, _next) {
    // Handle malformed JSON payloads from express.json()
    if (err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'Malformed JSON request body.' });
    }

    // Handle oversized payloads
    if (err.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Request payload is too large.' });
    }

    // Handle CSRF validation errors specifically without masking CORS/RBAC 403 errors
    if (
      err.code === 'EBADCSRFTOKEN' ||
      err.isCsrfError === true ||
      err.message === 'invalid csrf token'
    ) {
      if (onCsrfFailure) {
        onCsrfFailure(req, 'invalid_csrf_token');
      }
      return res.status(403).json({
        error: 'Invalid or missing CSRF token. Please refresh and try again.',
        errorCode: 'CSRF_INVALID',
      });
    }

    // Handle MongoDB duplicate key errors safely without leaking index internals
    if (err.code === 11000) {
      return res.status(409).json({
        error: 'Unable to complete registration with the provided details.',
      });
    }

    // Handle Mongoose validation errors
    if (err.name === 'ValidationError') {
      return res.status(400).json({
        error: 'Input validation failed.',
      });
    }

    const statusCode = err.statusCode || err.status || 500;
    const isProd = process.env.NODE_ENV === 'production';

    if (statusCode >= 500) {
      console.error('[SecureHub Error]', {
        name: err.name,
        message: isProd ? 'Internal server error' : err.message,
        statusCode,
      });
    }

    return res.status(statusCode).json({
      error:
        statusCode >= 500
          ? 'An unexpected server error occurred.'
          : err.message || 'Request could not be processed.',
      ...(err.errorCode ? { errorCode: err.errorCode } : {}),
    });
  };
}

const errorHandler = createErrorHandler();

module.exports = {
  AppError,
  notFoundHandler,
  createErrorHandler,
  errorHandler,
};

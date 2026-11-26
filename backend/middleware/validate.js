const { z } = require('zod');

/**
 * Normalize email consistently across registration and login.
 */
function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

/**
 * Password policy:
 * - 10 to 128 characters (prevents DoS via huge password strings)
 * - At least one uppercase letter, one lowercase letter, one digit, and one special character
 */
const passwordPolicySchema = z
  .string({ required_error: 'Password is required' })
  .min(10, 'Password must be at least 10 characters long')
  .max(128, 'Password must not exceed 128 characters')
  .regex(/[A-Z]/, 'Password must contain at least one uppercase letter')
  .regex(/[a-z]/, 'Password must contain at least one lowercase letter')
  .regex(/[0-9]/, 'Password must contain at least one number')
  .regex(/[^A-Za-z0-9]/, 'Password must contain at least one special character');

// Reject unsafe HTML delimiters and control characters in display names
const safeNameSchema = z
  .string({ required_error: 'Full name is required' })
  .trim()
  .min(2, 'Full name must be at least 2 characters')
  .max(100, 'Full name must not exceed 100 characters')
  .refine((val) => !/[<>]/.test(val), {
    message: 'Full name must not contain < or > characters',
  })
  .refine((val) => !/[\u0000-\u001F\u007F]/.test(val), {
    message: 'Full name contains invalid control characters',
  });

const emailSchema = z
  .string({ required_error: 'Email address is required' })
  .trim()
  .max(254, 'Email address is too long')
  .email('Please provide a valid email address')
  .transform(normalizeEmail);

const registerSchema = z
  .object({
    name: safeNameSchema,
    email: emailSchema,
    password: passwordPolicySchema,
    confirmPassword: z.string({ required_error: 'Please confirm your password' }),
  })
  .strict()
  .refine((data) => data.password === data.confirmPassword, {
    message: 'Passwords do not match',
    path: ['confirmPassword'],
  });

const loginSchema = z
  .object({
    email: emailSchema,
    password: z
      .string({ required_error: 'Password is required' })
      .min(1, 'Password is required')
      .max(128, 'Password must not exceed 128 characters'),
  })
  .strict();

const updateProfileSchema = z
  .object({
    name: safeNameSchema,
  })
  .strict();

const changePasswordSchema = z
  .object({
    currentPassword: z
      .string({ required_error: 'Current password is required' })
      .min(1, 'Current password is required')
      .max(128),
    newPassword: passwordPolicySchema,
    confirmNewPassword: z.string({ required_error: 'Please confirm your new password' }),
  })
  .strict()
  .refine((data) => data.newPassword === data.confirmNewPassword, {
    message: 'New passwords do not match',
    path: ['confirmNewPassword'],
  })
  .refine((data) => data.currentPassword !== data.newPassword, {
    message: 'New password must be different from your current password',
    path: ['newPassword'],
  });

const totpCodeSchema = z
  .string({ required_error: 'Verification code is required' })
  .trim()
  .regex(/^\d{6}$/, 'Authenticator code must be 6 digits');

const mfaVerifySchema = z
  .object({
    code: z
      .string({ required_error: 'Verification code is required' })
      .trim()
      .min(6, 'Verification code is too short')
      .max(20, 'Verification code is too long')
      .regex(/^[A-Za-z0-9-]+$/, 'Invalid verification code format'),
  })
  .strict();

const mfaEnableSchema = z
  .object({
    code: totpCodeSchema,
  })
  .strict();

const mfaDisableSchema = z
  .object({
    password: z
      .string({ required_error: 'Current password is required' })
      .min(1, 'Current password is required')
      .max(128),
    code: totpCodeSchema.optional(),
  })
  .strict();

const sessionIdParamSchema = z
  .object({
    sessionKey: z
      .string()
      .trim()
      .regex(/^[a-f0-9]{32}$/, 'Invalid session identifier'),
  })
  .strict();

const auditQuerySchema = z
  .object({
    limit: z.coerce.number().int().min(1).max(100).default(25),
    eventType: z
      .string()
      .trim()
      .regex(/^[A-Z0-9_]{2,50}$/)
      .optional(),
  })
  .strict();

/**
 * Recursively detects MongoDB operator keys ($...) or dotted/prototype-polluting keys
 * in untrusted request objects. String values are allowed (e.g., emails or passwords).
 */
function hasUnsafeObjectKeys(value) {
  if (value === null || typeof value !== 'object') {
    return false;
  }

  if (Array.isArray(value)) {
    return value.some(hasUnsafeObjectKeys);
  }

  // Use getOwnPropertyNames so non-enumerable or __proto__ properties are also checked
  for (const key of Object.getOwnPropertyNames(value)) {
    if (
      key.startsWith('$') ||
      key.includes('.') ||
      key === '__proto__' ||
      key === 'constructor' ||
      key === 'prototype'
    ) {
      return true;
    }
    if (hasUnsafeObjectKeys(value[key])) {
      return true;
    }
  }
  return false;
}

/**
 * Express middleware to block NoSQL operator injection and prototype pollution keys.
 */
function blockNoSqlInjection(req, res, next) {
  if (
    hasUnsafeObjectKeys(req.body) ||
    hasUnsafeObjectKeys(req.query) ||
    hasUnsafeObjectKeys(req.params)
  ) {
    return res.status(400).json({
      error: 'Invalid request payload.',
    });
  }
  return next();
}

function formatZodError(error) {
  const details = error.issues.map((issue) => ({
    field: issue.path.join('.') || 'input',
    message: issue.message,
  }));
  return {
    error: details[0]?.message || 'Validation failed.',
    details,
  };
}

/**
 * Validation middleware factory for request bodies.
 */
function validateBody(schema) {
  return (req, res, next) => {
    const result = schema.safeParse(req.body);
    if (!result.success) {
      return res.status(400).json(formatZodError(result.error));
    }
    req.body = result.data;
    return next();
  };
}

/**
 * Validation middleware factory for URL query parameters.
 */
function validateQuery(schema) {
  return (req, res, next) => {
    const result = schema.safeParse(req.query);
    if (!result.success) {
      return res.status(400).json(formatZodError(result.error));
    }
    req.validatedQuery = result.data;
    return next();
  };
}

/**
 * Validation middleware factory for route parameters.
 */
function validateParams(schema) {
  return (req, res, next) => {
    const result = schema.safeParse(req.params);
    if (!result.success) {
      return res.status(400).json(formatZodError(result.error));
    }
    req.params = result.data;
    return next();
  };
}

module.exports = {
  normalizeEmail,
  registerSchema,
  loginSchema,
  updateProfileSchema,
  changePasswordSchema,
  mfaVerifySchema,
  mfaEnableSchema,
  mfaDisableSchema,
  sessionIdParamSchema,
  auditQuerySchema,
  blockNoSqlInjection,
  validateBody,
  validateQuery,
  validateParams,
};

const mongoose = require('mongoose');

const AUDIT_EVENT_TYPES = [
  'REGISTER_SUCCESS',
  'REGISTER_FAILURE',
  'LOGIN_SUCCESS',
  'LOGIN_FAILURE',
  'LOGOUT',
  'MFA_ENROLL_STARTED',
  'MFA_ENABLED',
  'MFA_DISABLED',
  'MFA_SUCCESS',
  'MFA_FAILURE',
  'PASSWORD_CHANGED',
  'RECOVERY_CODES_REGENERATED',
  'SESSION_CREATED',
  'SESSION_EXPIRED',
  'SESSION_REVOKED',
  'ALL_SESSIONS_REVOKED',
  'PROFILE_UPDATED',
  'SUSPICIOUS_ACTIVITY',
  'UNAUTHORIZED_ACCESS',
  'PERMISSION_FAILURE',
  'CSRF_FAILURE',
  'ORIGIN_FAILURE',
  'RATE_LIMIT_TRIGGERED',
  'ACCOUNT_DEACTIVATED',
];

const DEFAULT_RETENTION_SECONDS = 90 * 24 * 60 * 60; // 90 days

const auditLogSchema = new mongoose.Schema(
  {
    eventType: {
      type: String,
      required: true,
      enum: AUDIT_EVENT_TYPES,
      index: true,
    },
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
      index: true,
    },
    status: {
      type: String,
      required: true,
      enum: ['success', 'failure', 'alert'],
    },
    ip: {
      type: String,
      default: 'unknown',
      maxlength: 64,
    },
    userAgent: {
      type: String,
      default: 'unknown',
      maxlength: 256,
    },
    details: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
    },
    createdAt: {
      type: Date,
      default: Date.now,
    },
  },
  {
    versionKey: false,
  }
);

// Automatic retention policy using MongoDB TTL index
auditLogSchema.index(
  { createdAt: 1 },
  { expireAfterSeconds: DEFAULT_RETENTION_SECONDS }
);
auditLogSchema.index({ userId: 1, createdAt: -1 });

const AuditLog = mongoose.model('AuditLog', auditLogSchema);

module.exports = {
  AuditLog,
  AUDIT_EVENT_TYPES,
};

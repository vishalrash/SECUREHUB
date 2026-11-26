const mongoose = require('mongoose');

const userSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: [true, 'Full name is required'],
      trim: true,
      minlength: [2, 'Name must be at least 2 characters'],
      maxlength: [100, 'Name must not exceed 100 characters'],
    },
    email: {
      type: String,
      required: [true, 'Email address is required'],
      lowercase: true,
      trim: true,
      maxlength: [254, 'Email address is too long'],
    },
    // select: false prevents passwordHash from being loaded in normal queries.
    passwordHash: {
      type: String,
      required: true,
      select: false,
    },
    role: {
      type: String,
      enum: ['user', 'admin'],
      default: 'user',
    },
    isActive: {
      type: Boolean,
      default: true,
    },
    // Tracks password changes so older sessions can be invalidated.
    passwordChangedAt: {
      type: Date,
      default: null,
    },
    // Optional TOTP Multi-Factor Authentication fields
    mfaEnabled: {
      type: Boolean,
      default: false,
    },
    mfaSecretEncrypted: {
      type: String,
      default: null,
      select: false,
    },
    mfaPendingSecretEncrypted: {
      type: String,
      default: null,
      select: false,
    },
    mfaLastUsedStep: {
      type: Number,
      default: null,
      select: false,
    },
    mfaRecoveryCodeHashes: {
      type: [String],
      default: [],
      select: false,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform(_doc, ret) {
        delete ret.passwordHash;
        delete ret.mfaSecretEncrypted;
        delete ret.mfaPendingSecretEncrypted;
        delete ret.mfaLastUsedStep;
        delete ret.mfaRecoveryCodeHashes;
        delete ret.__v;
        return ret;
      },
    },
    toObject: {
      transform(_doc, ret) {
        delete ret.passwordHash;
        delete ret.mfaSecretEncrypted;
        delete ret.mfaPendingSecretEncrypted;
        delete ret.mfaLastUsedStep;
        delete ret.mfaRecoveryCodeHashes;
        delete ret.__v;
        return ret;
      },
    },
  }
);

// Explicit unique index to enforce email uniqueness at the database layer.
userSchema.index({ email: 1 }, { unique: true });

const User = mongoose.model('User', userSchema);

module.exports = User;

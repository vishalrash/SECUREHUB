const nodemailer = require('nodemailer');

/**
 * Prevents SMTP header injection by stripping CR/LF/NUL characters.
 */
function stripHeaderNewlines(value) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\r\n\0]/g, '').trim();
}

function isValidEmailAddress(email) {
  return typeof email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function createNotificationService(options = {}) {
  const enabled =
    options.enabled ?? process.env.SECURITY_NOTIFICATIONS_ENABLED === 'true';
  const notifyOnLogin =
    options.notifyOnLogin ?? process.env.NOTIFY_ON_LOGIN === 'true';
  const fromAddress = stripHeaderNewlines(
    options.from ?? process.env.SMTP_FROM ?? 'SecureHub Security <no-reply@securehub.local>'
  );

  let transporter = options.transporter || null;

  if (!transporter && enabled && process.env.SMTP_HOST) {
    transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 587),
      secure: process.env.SMTP_SECURE === 'true',
      auth:
        process.env.SMTP_USER && process.env.SMTP_PASS
          ? {
              user: process.env.SMTP_USER,
              pass: process.env.SMTP_PASS,
            }
          : undefined,
      connectionTimeout: 5000,
      greetingTimeout: 5000,
      socketTimeout: 10000,
    });
  }

  function buildEventMessage(event, name, timestamp) {
    const safeName = stripHeaderNewlines(name || 'User').slice(0, 100);
    const when = timestamp.toISOString();

    switch (event) {
      case 'new_login':
        return {
          subject: 'SecureHub Security Alert: New Sign-In',
          text: `Hello ${safeName},\n\nA new sign-in to your SecureHub account occurred at ${when}.\nIf this was not you, change your password immediately and revoke active sessions.\n\nSecureHub Security`,
        };
      case 'password_changed':
        return {
          subject: 'SecureHub Security Alert: Password Changed',
          text: `Hello ${safeName},\n\nYour SecureHub account password was changed at ${when}, and all active sessions were revoked.\nIf you did not perform this change, contact support immediately.\n\nSecureHub Security`,
        };
      case 'mfa_enabled':
        return {
          subject: 'SecureHub Security Alert: Two-Factor Authentication Enabled',
          text: `Hello ${safeName},\n\nTwo-factor authentication (TOTP) was enabled on your SecureHub account at ${when}.\n\nSecureHub Security`,
        };
      case 'mfa_disabled':
        return {
          subject: 'SecureHub Security Alert: Two-Factor Authentication Disabled',
          text: `Hello ${safeName},\n\nTwo-factor authentication (TOTP) was disabled on your SecureHub account at ${when}.\nIf you did not perform this change, secure your account immediately.\n\nSecureHub Security`,
        };
      case 'suspicious_activity':
        return {
          subject: 'SecureHub Security Alert: Suspicious Account Activity Detected',
          text: `Hello ${safeName},\n\nRepeated suspicious sign-in or security attempts involving your account were detected around ${when}.\nNo action is needed if this was you, though we recommend reviewing active sessions.\n\nSecureHub Security`,
        };
      case 'sessions_revoked':
        return {
          subject: 'SecureHub Security Alert: All Active Sessions Revoked',
          text: `Hello ${safeName},\n\nAll active sessions on your SecureHub account were revoked at ${when}.\n\nSecureHub Security`,
        };
      default:
        return {
          subject: 'SecureHub Account Security Notice',
          text: `Hello ${safeName},\n\nA security event occurred on your SecureHub account at ${when}.\n\nSecureHub Security`,
        };
    }
  }

  /**
   * Sends a security notification email safely.
   * Never includes passwords, hashes, tokens, session IDs, or MFA secrets.
   * Never throws or blocks primary account operations if SMTP is unavailable.
   */
  async function sendSecurityAlert({ to, name, event }) {
    if (!enabled || !transporter) {
      return { sent: false, reason: 'disabled_or_unconfigured' };
    }
    if (event === 'new_login' && !notifyOnLogin) {
      return { sent: false, reason: 'login_notifications_disabled' };
    }

    const cleanRecipient = stripHeaderNewlines(to);
    if (!isValidEmailAddress(cleanRecipient)) {
      return { sent: false, reason: 'invalid_recipient' };
    }

    try {
      const { subject, text } = buildEventMessage(event, name, new Date());
      await transporter.sendMail({
        from: fromAddress,
        to: cleanRecipient,
        subject: stripHeaderNewlines(subject),
        text,
      });
      return { sent: true };
    } catch (err) {
      console.error('[SecureHub Notification Error]', {
        event,
        message: err.message,
      });
      return { sent: false, reason: 'delivery_failed' };
    }
  }

  return {
    sendSecurityAlert,
    isEnabled: () => Boolean(enabled && transporter),
  };
}

module.exports = {
  createNotificationService,
  stripHeaderNewlines,
};

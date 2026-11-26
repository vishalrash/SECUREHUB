
import React, { useState } from 'react';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';

export default function MFASettings() {
  const { user, updateUser } = useAuth();

  const [qrCode, setQrCode] = useState('');
  const [manualKey, setManualKey] = useState('');
  const [code, setCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  const startSetup = async () => {
    setError('');
    setMessage('');
    setLoading(true);

    try {
      const response = await api.post('/user/mfa/setup');

      setQrCode(response.data.qrCodeDataUrl);
      setManualKey(response.data.manualEntryKey);
      setMessage('Scan the QR code using your authenticator app.');
    } catch (err) {
      setError(
        err.response?.data?.error || 'Unable to start MFA setup.'
      );
    } finally {
      setLoading(false);
    }
  };

  const enableMFA = async (e) => {
    e.preventDefault();
    setError('');
    setMessage('');

    if (!/^\d{6}$/.test(code)) {
      setError('Enter a valid six-digit authenticator code.');
      return;
    }

    setLoading(true);

    try {
      const response = await api.post('/user/mfa/enable', { code });

      updateUser(response.data.user);
      setRecoveryCodes(response.data.recoveryCodes || []);
      setQrCode('');
      setManualKey('');
      setCode('');
      setMessage('Multi-factor authentication enabled successfully.');
    } catch (err) {
      setError(
        err.response?.data?.error || 'MFA verification failed.'
      );
    } finally {
      setLoading(false);
    }
  };

  if (user?.mfaEnabled && recoveryCodes.length === 0) {
    return (
      <section className="card">
        <h2 className="card-title">Two-Factor Authentication</h2>
        <p className="field-hint">
          MFA is enabled for your account.
        </p>
      </section>
    );
  }

  return (
    <section className="card">
      <div className="card-header">
        <h2 className="card-title">Two-Factor Authentication</h2>
        <p className="card-subtitle">
          Protect your account using an authenticator application.
        </p>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      {message && (
        <div className="alert alert-success" role="status">
          {message}
        </div>
      )}

      {!qrCode && recoveryCodes.length === 0 && (
        <button
          type="button"
          className="btn btn-primary"
          onClick={startSetup}
          disabled={loading}
        >
          {loading ? 'Preparing...' : 'Enable MFA'}
        </button>
      )}

      {qrCode && (
        <div className="form-stack">
          <h3>Scan this QR code</h3>

          <img
            src={qrCode}
            alt="SecureHub MFA enrollment QR code"
            style={{ width: 220, maxWidth: '100%' }}
          />

          <p className="field-hint">
            If you cannot scan the QR code, enter this key manually
            in your authenticator application.
          </p>

          <code>{manualKey}</code>

          <form onSubmit={enableMFA} className="form-stack">
            <div className="form-group">
              <label htmlFor="mfa-code" className="form-label">
                Six-digit verification code
              </label>

              <input
                id="mfa-code"
                className="form-input"
                value={code}
                onChange={(e) =>
                  setCode(e.target.value.replace(/\D/g, '').slice(0, 6))
                }
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="000000"
                maxLength={6}
                required
              />
            </div>

            <button
              type="submit"
              className="btn btn-primary"
              disabled={loading || code.length !== 6}
            >
              {loading ? 'Verifying...' : 'Verify and Enable MFA'}
            </button>
          </form>
        </div>
      )}

      {recoveryCodes.length > 0 && (
        <div className="form-stack">
          <h3>Save your recovery codes</h3>

          <p className="field-hint">
            Each code can be used only once if you lose access
            to your authenticator. Store these securely.
          </p>

          {recoveryCodes.map((item, index) => (
            <code key={index}>{item}</code>
          ))}

          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => {
              const content = recoveryCodes.join('\n');
              const blob = new Blob([content], {
                type: 'text/plain',
              });
              const url = URL.createObjectURL(blob);
              const link = document.createElement('a');
              link.href = url;
              link.download = 'securehub-recovery-codes.txt';
              link.click();
              URL.revokeObjectURL(url);
            }}
          >
            Download Recovery Codes
          </button>
        </div>
      )}
    </section>
  );
}

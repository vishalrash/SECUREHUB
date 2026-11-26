
import React, { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function MFAVerification() {
  const { verifyMfa } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const redirectTo =
    location.state?.from?.pathname || '/dashboard';

  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    const trimmedCode = code.trim();

    if (!trimmedCode || trimmedCode.length < 6) {
      setError('Enter your authenticator code or recovery code.');
      return;
    }

    setSubmitting(true);

    try {
      await verifyMfa(trimmedCode);
      navigate(redirectTo, { replace: true });
    } catch (err) {
      setError(
        err.response?.data?.error ||
        'MFA verification failed. Please try again.'
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-wrapper">
      <section className="card">
        <div className="card-header">
          <h1 className="card-title">
            Two-Factor Authentication
          </h1>

          <p className="card-subtitle">
            Enter the code from your authenticator app
            to complete your login.
          </p>
        </div>

        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="form-stack">
          <div className="form-group">
            <label htmlFor="mfa-login-code" className="form-label">
              Authenticator or recovery code
            </label>

            <input
              id="mfa-login-code"
              type="text"
              className="form-input"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="Enter your verification code"
              autoComplete="one-time-code"
              autoFocus
              required
            />
          </div>

          <button
            type="submit"
            className="btn btn-primary btn-full"
            disabled={submitting || !code.trim()}
          >
            {submitting ? 'Verifying...' : 'Verify and Continue'}
          </button>
        </form>

        <p className="auth-footer">
          Lost access to your authenticator? Use one of your
          saved recovery codes.
        </p>

        <p className="auth-footer">
          <Link to="/login">Return to login</Link>
        </p>
      </section>
    </div>
  );
}

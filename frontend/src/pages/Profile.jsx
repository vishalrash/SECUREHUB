import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';
import MFASettings from '../components/MFASettings';

export default function Profile() {
  const { updateUser } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  useEffect(() => {
    let active = true;

    async function fetchProfile() {
      try {
        const response = await api.get('/user/profile');
        if (!active) return;
        setName(response.data.user.name);
        setEmail(response.data.user.email);
        updateUser(response.data.user);
      } catch (err) {
        if (!active) return;
        if (err.response?.status === 401) {
          navigate('/login', {
            replace: true,
            state: { message: 'Your session expired. Please log in again.' },
          });
          return;
        }
        setError('Unable to load your profile.');
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    fetchProfile();
    return () => {
      active = false;
    };
  }, [navigate]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSuccess('');

    const trimmed = name.trim();
    if (trimmed.length < 2 || trimmed.length > 100) {
      setError('Full name must be between 2 and 100 characters.');
      return;
    }

    setSaving(true);
    try {
      const response = await api.put('/user/profile', { name: trimmed });
      setName(response.data.user.name);
      updateUser(response.data.user);
      setSuccess('Profile updated successfully.');
    } catch (err) {
      if (err.response?.status === 401) {
        navigate('/login', { replace: true });
        return;
      }
      setError(err.response?.data?.error || 'Unable to update profile.');
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return (
      <div className="loading-state" role="status">
        Loading profile...
      </div>
    );
  }

  return (
    <div className="auth-wrapper">
      <section className="card">
        <div className="card-header">
          <h1 className="card-title">Profile Settings</h1>
          <p className="card-subtitle">
            View your registered email and update your display name.
          </p>
        </div>

        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}

        {success && (
          <div className="alert alert-success" role="status">
            {success}
          </div>
        )}

        <form onSubmit={handleSubmit} className="form-stack" noValidate>
          <div className="form-group">
            <label htmlFor="profile-email" className="form-label">
              Email address
            </label>
            <input
              id="profile-email"
              type="email"
              className="form-input"
              value={email}
              disabled
              readOnly
            />
            <span className="field-hint">
              Email addresses cannot be changed from this page.
            </span>
          </div>

          <div className="form-group">
            <label htmlFor="profile-name" className="form-label">
              Full name
            </label>
            <input
              id="profile-name"
              type="text"
              className="form-input"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
            />
          </div>

          <div className="card-actions">
            <button type="submit" className="btn btn-primary" disabled={saving}>
              {saving ? 'Saving...' : 'Save Changes'}
            </button>
            <Link to="/dashboard" className="btn btn-secondary">
              Back to Dashboard
            </Link>
          </div>
        </form>
      </section>
      <MFASettings />
    </div>
  );
}

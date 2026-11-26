import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';

export default function Dashboard() {
  const { user, updateUser, logout } = useAuth();
  const navigate = useNavigate();

  const [account, setAccount] = useState(user);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  /**
   * Fetch authenticated user details directly from the protected backend API.
   * Never trust user data cached only on the frontend.
   */
  useEffect(() => {
    let active = true;

    async function loadAccount() {
      try {
        const response = await api.get('/auth/me');
        if (!active) return;
        setAccount(response.data.user);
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
        setError('Unable to load your account details.');
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    loadAccount();
    return () => {
      active = false;
    };
  }, [navigate]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleLogout = async () => {
    await logout();
    navigate('/login', { replace: true });
  };

  if (loading) {
    return (
      <div className="loading-state" role="status">
        Loading your dashboard...
      </div>
    );
  }

  return (
    <div className="dashboard-grid">
      <section className="welcome-banner">
        <h1>Welcome to SecureHub, {account?.name}!</h1>
        <p>Your account is protected by our secure authentication system.</p>
      </section>

      <section className="card">
        <div className="card-header">
          <h2 className="card-title">Account Information</h2>
          <p className="card-subtitle">
            Retrieved directly from your verified server-side session.
          </p>
        </div>

        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}

        {account && (
          <div className="info-list">
            <div className="info-item">
              <span className="info-label">Full Name</span>
              <span className="info-value">{account.name}</span>
            </div>
            <div className="info-item">
              <span className="info-label">Email Address</span>
              <span className="info-value">{account.email}</span>
            </div>
            <div className="info-item">
              <span className="info-label">Account Role</span>
              <span className="info-value">{account.role}</span>
            </div>
          </div>
        )}

        <div className="card-actions">
          <Link to="/profile" className="btn btn-primary">
            Manage Profile
          </Link>
          <button
            type="button"
            className="btn btn-danger-outline"
            onClick={handleLogout}
          >
            Logout
          </button>
        </div>
      </section>
    </div>
  );
}

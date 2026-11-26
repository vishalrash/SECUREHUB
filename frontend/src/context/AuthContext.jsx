import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from 'react';
import api, {
  clearCsrfToken,
  ensureCsrfToken,
  registerUnauthorizedHandler,
} from '../services/api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  /**
   * Always verify session state with the backend (/api/auth/me).
   * Never trust client-side state alone for authentication.
   */
  const refreshSession = useCallback(async () => {
    try {
      const response = await api.get('/auth/me');
      setUser(response.data.user);
      return response.data.user;
    } catch {
      setUser(null);
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // Initialize CSRF cookie/token and check active backend session on load
    ensureCsrfToken().catch(() => {});
    refreshSession();

    registerUnauthorizedHandler(() => {
      setUser(null);
      clearCsrfToken();
    });
  }, [refreshSession]);

  const register = async (payload) => {
    const response = await api.post('/auth/register', payload);
    return response.data;
  };

  const login = async (credentials) => {
  const response = await api.post('/auth/login', credentials);

  clearCsrfToken();
  await ensureCsrfToken(true);

  if (response.data.user) {
    setUser(response.data.user);
  }

  return response.data;
};

const verifyMfa = async (code) => {
  const response = await api.post('/auth/mfa/verify', { code });

  clearCsrfToken();
  await ensureCsrfToken(true);

  setUser(response.data.user);

  return response.data;
};

  const logout = async () => {
    try {
      await api.post('/auth/logout');
    } finally {
      setUser(null);
      clearCsrfToken();
      await ensureCsrfToken(true).catch(() => {});
    }
  };

  const updateUser = (updatedUser) => {
    setUser(updatedUser);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        isAuthenticated: Boolean(user),
        register,
        login,
        verifyMfa,
        logout,
        refreshSession,
        updateUser,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used inside an AuthProvider.');
  }
  return context;
}

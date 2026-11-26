import axios from 'axios';

/**
 * Shared Axios instance configured for cookie-based server-side sessions and CSRF protection.
 * Security decisions:
 * - withCredentials: true ensures HttpOnly session and CSRF cookies are sent automatically.
 * - Never stores authentication tokens, session IDs, or credentials in localStorage/sessionStorage.
 * - Keeps the CSRF token strictly in memory and refreshes it automatically when needed.
 */
const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL || 'http://localhost:5000/api',
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 15000,
});

// In-memory CSRF token (never persisted to browser storage)
let csrfToken = null;
let csrfFetchPromise = null;

export function clearCsrfToken() {
  csrfToken = null;
}

export async function ensureCsrfToken(forceRefresh = false) {
  if (csrfToken && !forceRefresh) {
    return csrfToken;
  }
  if (!csrfFetchPromise || forceRefresh) {
    csrfFetchPromise = api
      .get('/security/csrf-token')
      .then((res) => {
        csrfToken = res.data.csrfToken;
        return csrfToken;
      })
      .finally(() => {
        csrfFetchPromise = null;
      });
  }
  return csrfFetchPromise;
}

const STATE_CHANGING_METHODS = new Set(['post', 'put', 'patch', 'delete']);

// Attach CSRF token automatically to every state-changing request
api.interceptors.request.use(async (config) => {
  const method = (config.method || 'get').toLowerCase();
  if (STATE_CHANGING_METHODS.has(method)) {
    const token = await ensureCsrfToken();
    config.headers['x-csrf-token'] = token;
  }
  return config;
});

let unauthorizedHandler = null;

export function registerUnauthorizedHandler(handler) {
  unauthorizedHandler = handler;
}

// Handle expired sessions or stale CSRF tokens cleanly
api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config;
    const status = error.response?.status;

    // Retry once ONLY if the 403 was explicitly caused by a stale/rotated CSRF token
    if (
      status === 403 &&
      error.response?.data?.errorCode === 'CSRF_INVALID' &&
      originalRequest &&
      !originalRequest._csrfRetried &&
      originalRequest.url !== '/security/csrf-token'
    ) {
      originalRequest._csrfRetried = true;
      const freshToken = await ensureCsrfToken(true);
      originalRequest.headers['x-csrf-token'] = freshToken;
      return api(originalRequest);
    }

    // Notify AuthContext when an authenticated endpoint returns 401 (expired/destroyed session)
    if (
      status === 401 &&
      originalRequest &&
      !originalRequest.url?.includes('/auth/login') &&
      !originalRequest.url?.includes('/auth/register') &&
      unauthorizedHandler
    ) {
      unauthorizedHandler();
    }

    return Promise.reject(error);
  }
);

export default api;

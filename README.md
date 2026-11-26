# SecureHub

**SecureHub** is a minimal, security-focused full-stack web application built with **React.js (Vite)**, **Node.js**, **Express.js**, and **MongoDB**. Its purpose is to demonstrate end-to-end application security across the full authentication lifecycle—registration, login, authenticated session usage, profile management, and secure logout—following OWASP recommendations.

---

## 1. Project Overview

SecureHub intentionally keeps visible business functionality minimal so engineering effort focuses on implementing, configuring, and verifying security controls:

- **Registration**: Input validation, email normalization, strong password policy, duplicate prevention, backend-assigned default role, and Argon2id password hashing.
- **Login**: Generic anti-enumeration error responses, login rate limiting, disabled-account enforcement, session ID regeneration, and HttpOnly MongoDB-backed session cookies.
- **Dashboard & Profile**: Protected routes verified directly against backend `/api/auth/me` and `/api/user/profile` endpoints, strict field-level updates, and automatic handling of expired sessions.
- **Logout**: CSRF-protected logout destroying the server-side MongoDB session and clearing session cookies with matching attributes.

---

## 2. Technology Stack

| Layer | Technologies |
| --- | --- |
| **Frontend** | React 19, Vite, React Router DOM, Axios, CSS |
| **Backend** | Node.js, Express.js, Mongoose |
| **Database** | MongoDB Atlas (or local/in-memory MongoDB for automated tests) |
| **Security** | `argon2` (Argon2id), `express-session`, `connect-mongo`, `helmet`, `express-rate-limit`, `zod`, `csrf-csrf`, `cors`, `cookie-parser` |
| **Testing** | Vitest, Supertest, `mongodb-memory-server`, `npm audit`, Postman, OWASP ZAP |

---

## 3. Application Architecture

SecureHub separates the React SPA (`frontend/`) from the Express REST API (`backend/`) and stores both users and sessions in MongoDB:

```text
[ React SPA (Vite) ]
   |  HTTPS + Cookies (withCredentials: true) + x-csrf-token header
   v
[ Express.js API ]
   |-- Helmet (CSP, HSTS, X-Content-Type-Options, Referrer-Policy, no X-Powered-By)
   |-- Strict CORS Origin Whitelist
   |-- JSON Body Limit (16 KB) & NoSQL Operator Injection Guard
   |-- Express Rate Limiter (API, Registration, Login)
   |-- Express Session + Connect-Mongo (MongoDB `sessions` collection)
   |-- Cookie-Parser & csrf-csrf (Signed Double-Submit Cookie + Origin Check)
   |-- Zod Strict Schema Validation
   |-- Argon2id Password Hashing & Transparent Rehash
   v
[ MongoDB Atlas (TLS + Least-Privilege DB User) ]
   |-- `users` collection (unique `email` index, `passwordHash` select: false)
   |-- `sessions` collection (managed by Connect-Mongo with TTL)
```

---

## 4. Folder Structure

```text
securehub/
|-- frontend/
|   |-- src/
|   |   |-- components/
|   |   |   |-- Layout.jsx
|   |   |   |-- ProtectedRoute.jsx
|   |   |-- pages/
|   |   |   |-- Register.jsx
|   |   |   |-- Login.jsx
|   |   |   |-- Dashboard.jsx
|   |   |   |-- Profile.jsx
|   |   |-- context/
|   |   |   |-- AuthContext.jsx
|   |   |-- services/
|   |   |   |-- api.js
|   |   |-- App.jsx
|   |   |-- main.jsx
|   |   |-- styles.css
|   |-- index.html
|   |-- vite.config.js
|   |-- .env.example
|   |-- package.json
|
|-- backend/
|   |-- config/
|   |   |-- database.js
|   |-- models/
|   |   |-- User.js
|   |-- controllers/
|   |   |-- authController.js
|   |   |-- userController.js
|   |-- routes/
|   |   |-- authRoutes.js
|   |   |-- userRoutes.js
|   |-- middleware/
|   |   |-- authenticate.js
|   |   |-- csrf.js
|   |   |-- validate.js
|   |   |-- errorHandler.js
|   |   |-- rateLimiter.js
|   |-- services/
|   |   |-- sessionService.js
|   |   |-- passwordService.js
|   |-- tests/
|   |   |-- security.test.mjs
|   |-- app.js
|   |-- server.js
|   |-- vitest.config.mjs
|   |-- .env.example
|   |-- package.json
|
|-- .gitignore
|-- README.md
```

---

## 5. Installation Instructions

1. Ensure **Node.js 20+** and **npm 10+** are installed.
2. Install backend dependencies:
   ```bash
   cd securehub/backend
   npm install
   ```
3. Install frontend dependencies:
   ```bash
   cd securehub/frontend
   npm install
   ```

---

## 6. Environment Configuration

Never commit `.env` files or secrets to source control. Copy the `.env.example` templates and fill in your values.

### Backend (`backend/.env`)

```env
PORT=5000
NODE_ENV=development
MONGODB_URI=mongodb+srv://<db_username>:<db_password>@<cluster-url>/securehub?retryWrites=true&w=majority&tls=true
SESSION_SECRET=<64-byte-hex-secret>
CSRF_SECRET=<different-64-byte-hex-secret>
FRONTEND_URL=http://localhost:5173
TRUST_PROXY=false
SESSION_IDLE_TIMEOUT_MS=1800000
SESSION_ABSOLUTE_TIMEOUT_MS=43200000
```

Generate strong random secrets with:
```bash
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
```

### Frontend (`frontend/.env`)

```env
VITE_API_URL=http://localhost:5000/api
```

> Never store database credentials, `SESSION_SECRET`, or `CSRF_SECRET` in `VITE_*` variables—Vite embeds all `VITE_*` values into the public client bundle.

---

## 7. MongoDB Atlas Setup

1. Create a MongoDB Atlas cluster with TLS enabled (`tls=true`).
2. Create a dedicated, least-privilege database user with `readWrite` permission scoped only to the `securehub` database (do not use an Atlas admin user).
3. Configure **Network Access** IP allowlists to permit only your development IP or production backend egress IPs (avoid `0.0.0.0/0` in production).
4. Enable Atlas automated backups and encrypt snapshots at rest.
5. Copy the SRV connection string into `backend/.env` as `MONGODB_URI`.

---

## 8. Frontend Startup Instructions

```bash
cd securehub/frontend
npm run dev
```

The Vite development server runs at `http://localhost:5173`.
To build for production:
```bash
npm run build
```

---

## 9. Backend Startup Instructions

```bash
cd securehub/backend
npm run dev
```

For production:
```bash
npm start
```

The backend API listens on `PORT` (default `5000`).

---

## 10. API Endpoint Documentation

All state-changing endpoints (`POST`, `PUT`, `PATCH`, `DELETE`) require a valid `x-csrf-token` header paired with the HttpOnly CSRF cookie issued by `GET /api/security/csrf-token`.

| Method | Endpoint | Auth Required | CSRF Required | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/health` | No | No | Basic health check (`{ status: "ok" }`) |
| `GET` | `/api/security/csrf-token` | No | No | Issues CSRF cookie & returns `{ csrfToken }` |
| `POST` | `/api/auth/register` | No | Yes | Validates input, hashes password with Argon2id, creates user with `role: "user"` |
| `POST` | `/api/auth/login` | No | Yes | Verifies Argon2id hash, regenerates session ID, sets session cookie |
| `GET` | `/api/auth/me` | Yes | No | Returns safe authenticated user object from MongoDB |
| `POST` | `/api/auth/logout` | Yes | Yes | Destroys MongoDB session and clears session cookie |
| `GET` | `/api/user/profile` | Yes | No | Retrieves authenticated user's own profile |
| `PUT` | `/api/user/profile` | Yes | Yes | Updates only permitted fields (`name`) for `req.session.userId` |
| `PUT` | `/api/user/password` | Yes | Yes | Updates password, sets `passwordChangedAt`, and revokes all active sessions |

---

## 11. Authentication Workflow

1. **CSRF Initialization**: Frontend calls `GET /api/security/csrf-token` (`withCredentials: true`) and holds the returned `csrfToken` strictly in memory (never in `localStorage` or `sessionStorage`).
2. **Registration**: `POST /api/auth/register` validates `name`, `email`, `password`, and `confirmPassword` with strict Zod schemas, normalizes email (`trim().toLowerCase()`), hashes with Argon2id, assigns `role: "user"` on the backend, and returns safe user fields (`201`).
3. **Login**: `POST /api/auth/login` verifies password via constant-time Argon2id verification (running a dummy verification when an email is absent to mitigate timing-based enumeration), confirms `isActive === true`, upgrades legacy hashes if needed, calls `req.session.regenerate()`, saves session timestamps, and sets the session cookie.
4. **Authenticated Usage**: `AuthContext` and protected pages verify identity via `GET /api/auth/me` and `GET /api/user/profile` on the server. Any `401` clears frontend memory state and redirects to `/login`.
5. **Logout**: `POST /api/auth/logout` validates session + CSRF, deletes the session from MongoDB, clears the session cookie with matching attributes, clears in-memory CSRF/user state, and redirects to `/login`.

---

## 12. Session Management Explanation

- **Storage**: `express-session` with `connect-mongo` stores sessions persistently in the MongoDB `sessions` collection (`stringify: false`), never using Express's default in-memory `MemoryStore`.
- **Cookie Security**:
  - `HttpOnly: true` prevents JavaScript (`document.cookie`) access.
  - `SameSite: "lax"` mitigates cross-site cookie transmission.
  - `Path: "/"` with no `Domain` attribute scopes cookies strictly to the issuing host.
  - In production (`NODE_ENV=production`), `Secure: true` and the `__Host-` cookie prefix (`__Host-securehub.sid`, `__Host-securehub.x-csrf-token`) are enforced.
- **Idle & Absolute Expiration**:
  - `rolling: true` + `cookie.maxAge` (`SESSION_IDLE_TIMEOUT_MS`, default 30 min) + server-side `lastActivityAt` check enforce idle expiration.
  - `absoluteExpiresAt` (`SESSION_ABSOLUTE_TIMEOUT_MS`, default 12 hours) guarantees sessions cannot be extended indefinitely.
- **Session Fixation & Password Change Revocation**:
  - Session IDs are regenerated on every login (`req.session.regenerate`).
  - Changing a password updates `passwordChangedAt` and deletes all sessions for that `userId` from MongoDB.

---

## 13. Security Mechanisms Implemented

1. **Password Security**: Argon2id (`memoryCost: 65536`, `timeCost: 3`, `parallelism: 1`), unique per-password cryptographic salts, `select: false` on `passwordHash`, `toJSON`/`toObject` hash stripping, transparent rehashing via `argon2.needsRehash`.
2. **Authentication & Anti-Enumeration**: Identical `401 Invalid email or password.` messages for bad password, missing email, and inactive account; dummy Argon2id verification for unknown emails; per-IP+email login rate limiting.
3. **Authorization**: Server-side `authenticate` middleware checks session validity, idle/absolute timeouts, active status, and `passwordChangedAt` on every protected request. Users can read/update only their own `req.session.userId` record; strict Zod schemas reject role/privilege fields.
4. **API & Input Security**: Helmet security headers (strict CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, HSTS in production, `X-Powered-By` disabled), strict CORS origin whitelist (`credentials: true`), 16 KB body size limit, recursive NoSQL operator (`$` / `.`) and prototype-pollution key blocker, `mongoose.set('sanitizeFilter', true)`, centralized non-leaking error handler, and `Cache-Control: no-store` on auth/profile endpoints.
5. **XSS & CSRF**: Safe React JSX rendering (no `dangerouslySetInnerHTML`), strict CSP, rejection of `<` / `>` in display names, signed Double Submit Cookie CSRF tokens bound to authenticated `req.session.id` via `csrf-csrf`, and Origin/Referer verification.

---

## 14. Security Testing Procedures

### Automated Backend Security Tests

The automated Vitest + Supertest suite (`backend/tests/security.test.mjs`) runs against a real MongoDB engine (`mongodb-memory-server`) and tests registration, Argon2id hashing, unique email index, NoSQL injection blocking, anti-enumeration, login rate limiting, session regeneration, idle/absolute timeouts, logout session destruction & replay rejection, password-change revocation, `__Host-` production cookies, CSRF binding, strict CORS, Helmet headers, XSS rejection, malformed JSON, and oversized payloads.

```bash
cd securehub/backend
npm test
```

### Dependency Vulnerability Audit

```bash
cd securehub/backend && npm audit
cd securehub/frontend && npm audit
```

### Manual Testing with Postman

1. Call `GET http://localhost:5000/api/security/csrf-token` and capture `csrfToken` (Postman automatically stores the CSRF cookie in its cookie jar).
2. Send `POST /api/auth/register` and `POST /api/auth/login` with header `x-csrf-token: <token>` and `Origin: http://localhost:5173`.
3. Verify `GET /api/auth/me` works with the session cookie, fails with `401` when cookies are cleared, and fails with `401` if a pre-logout session cookie is replayed after `POST /api/auth/logout`.
4. Verify `PUT /api/user/profile` rejects `{ "name": "Test", "role": "admin" }` with `400` and rejects missing `x-csrf-token` with `403`.

### Dynamic Vulnerability Scanning with OWASP ZAP

1. Start both the backend (`npm run dev`) and frontend (`npm run dev`) in a local environment.
2. Launch OWASP ZAP and configure the **Automated Scan** or **Manual Explore** proxy against `http://localhost:5173` and `http://localhost:5000`.
3. Record an authenticated browser flow (Register -> Login -> Dashboard -> Profile -> Logout) in ZAP's HUD/proxy so ZAP inspects authenticated cookies, CSP headers, CORS headers, and CSRF tokens.
4. Run the **Active Scan** against `http://localhost:5000/api` (temporarily raising rate-limit thresholds only in a dedicated scan profile if needed so ZAP can complete payload probing, then restoring strict production limits).
5. Review ZAP Alerts to verify absence of High/Medium findings (e.g., missing CSP, insecure cookie flags, SQL/NoSQL injection, XSS, or server banner disclosure).

---

## 15. Production Deployment Instructions

1. **HTTPS Everywhere**: Serve both the React frontend and Express backend strictly over HTTPS (e.g., behind Nginx, Caddy, Cloudflare, or managed TLS load balancers). Set `TRUST_PROXY=true` if TLS terminates at a reverse proxy so `req.secure` and `X-Forwarded-Proto: https` are honored.
2. **Environment Variables**:
   - Set `NODE_ENV=production`
   - Set `FRONTEND_URL=https://app.yourdomain.com` (exact HTTPS origin)
   - Use newly generated 64-byte random secrets for `SESSION_SECRET` and `CSRF_SECRET`
   - Set `VITE_API_URL=https://api.yourdomain.com/api` when building the frontend (`npm run build`).
3. **Same-Site / Domain Topology**: Hosting frontend and API under the same site (or behind a single reverse proxy routing `/api` to Express) ensures `__Host-` cookies with `SameSite=Lax` work cleanly across browsers.
4. **MongoDB Atlas Hardening**: Enforce TLS, restricted IP allowlist for your backend host only, and least-privilege DB credentials.
5. **Post-Deployment Verification**:
   - Inspect `Set-Cookie` headers in browser DevTools to confirm `__Host-securehub.sid` and `__Host-securehub.x-csrf-token` include `HttpOnly`, `Secure`, `Path=/`, `SameSite=Lax`, and no `Domain`.
   - Test login, refresh, logout, and old cookie replay over HTTPS.

---

## 16. Known Limitations and Remaining Risks

- **In-Memory Rate Limiting**: `express-rate-limit` uses its default in-memory store. In a horizontally scaled multi-instance deployment, configure a shared store (such as Redis via `rate-limit-redis`) so brute-force limits apply globally across instances.
- **No Email Verification or MFA**: Registration activates accounts immediately without email ownership verification or multi-factor authentication (TOTP/WebAuthn). Production systems with sensitive data should add email verification and MFA.
- **No Password Reset Flow**: Password recovery via time-limited signed tokens is intentionally omitted to keep scope focused on the core Register -> Login -> Dashboard -> Logout lifecycle.
- **Local Development HTTP vs. Production HTTPS**: `__Host-` and `Secure` cookie flags are enabled automatically when `NODE_ENV=production` (HTTPS); local HTTP development uses `secure: false` so `http://localhost` works without local TLS certificates.
- **OWASP ZAP Scan Not Executed Automatically**: Automated unit/integration security tests (`vitest` + `supertest`) and `npm audit` are included and verified, while interactive OWASP ZAP scanning should be run against the live environment prior to production release.

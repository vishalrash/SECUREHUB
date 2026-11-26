import { createRequire } from 'node:module';
import {
  describe,
  it,
  expect,
  beforeAll,
  afterAll,
  beforeEach,
} from 'vitest';

const require = createRequire(import.meta.url);
const request = require('supertest');
const mongoose = require('mongoose');
const argon2 = require('argon2');
const { MongoMemoryServer } = require('mongodb-memory-server');

const { connectDatabase, disconnectDatabase } = require('../config/database');
const { createApp } = require('../app');
const User = require('../models/User');

const TEST_SESSION_SECRET =
  'test-session-secret-0123456789abcdef0123456789abcdef0123456789abcdef';
const TEST_CSRF_SECRET =
  'test-csrf-secret-fedcba9876543210fedcba9876543210fedcba9876543210';
const ALLOWED_ORIGIN = 'http://localhost:5173';
const STRONG_PASSWORD = 'Strong!Password#2026';

let mongoServer;

async function getCsrfToken(agent, extraHeaders = {}) {
  const res = await agent
    .get('/api/security/csrf-token')
    .set(extraHeaders)
    .expect(200);
  return res.body.csrfToken;
}

async function registerAndLogin(agent, overrides = {}) {
  const userPayload = {
    name: overrides.name ?? 'Jane Doe',
    email: overrides.email ?? 'jane@example.com',
    password: overrides.password ?? STRONG_PASSWORD,
    confirmPassword: overrides.confirmPassword ?? STRONG_PASSWORD,
  };

  let csrf = await getCsrfToken(agent);
  const regRes = await agent
    .post('/api/auth/register')
    .set('Origin', ALLOWED_ORIGIN)
    .set('x-csrf-token', csrf)
    .send(userPayload);

  expect(regRes.status).toBe(201);

  csrf = await getCsrfToken(agent);
  const loginRes = await agent
    .post('/api/auth/login')
    .set('Origin', ALLOWED_ORIGIN)
    .set('x-csrf-token', csrf)
    .send({
      email: userPayload.email,
      password: userPayload.password,
    });

  expect(loginRes.status).toBe(200);
  // Refresh CSRF token bound to the newly authenticated session ID
  const authCsrf = await getCsrfToken(agent);
  return { regRes, loginRes, csrfToken: authCsrf };
}

function buildTestApp(overrides = {}) {
  return createApp({
    nodeEnv: 'test',
    sessionSecret: TEST_SESSION_SECRET,
    csrfSecret: TEST_CSRF_SECRET,
    frontendUrl: ALLOWED_ORIGIN,
    apiRateLimitOptions: { max: 500 },
    registerRateLimitOptions: { max: 100 },
    loginRateLimitOptions: { max: 5 },
    ...overrides,
  });
}

describe('SecureHub Comprehensive Security Test Suite', () => {
  let app;

  beforeAll(async () => {
    mongoServer = await MongoMemoryServer.create();
    await connectDatabase(mongoServer.getUri());
    await User.syncIndexes();
    ({ app } = buildTestApp());
  });

  afterAll(async () => {
    await disconnectDatabase();
    if (mongoServer) {
      await mongoServer.stop();
    }
  });

  beforeEach(async () => {
    const db = mongoose.connection.db;
    await db.collection('users').deleteMany({});
    await db.collection('sessions').deleteMany({});
    ({ app } = buildTestApp());
  });

  describe('1. Registration Security', () => {
    it('registers a valid user, assigns default role, hashes with Argon2id, and omits passwordHash', async () => {
      const agent = request.agent(app);
      const csrf = await getCsrfToken(agent);

      const res = await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({
          name: 'Alice Smith',
          email: '  Alice.Smith@Example.COM ',
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
        });

      expect(res.status).toBe(201);
      expect(res.body.user.email).toBe('alice.smith@example.com');
      expect(res.body.user.role).toBe('user');
      expect(res.body.user.passwordHash).toBeUndefined();
      expect(JSON.stringify(res.body)).not.toContain(STRONG_PASSWORD);

      const dbUser = await User.findOne({ email: 'alice.smith@example.com' }).select(
        '+passwordHash'
      );
      expect(dbUser).toBeTruthy();
      expect(dbUser.passwordHash.startsWith('$argon2id$')).toBe(true);
      expect(dbUser.passwordHash).not.toBe(STRONG_PASSWORD);
    });

    it('uses unique salts when two users have the same password', async () => {
      const agent = request.agent(app);
      let csrf = await getCsrfToken(agent);
      await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({
          name: 'User One',
          email: 'u1@example.com',
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
        })
        .expect(201);

      csrf = await getCsrfToken(agent);
      await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({
          name: 'User Two',
          email: 'u2@example.com',
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
        })
        .expect(201);

      const u1 = await User.findOne({ email: 'u1@example.com' }).select('+passwordHash');
      const u2 = await User.findOne({ email: 'u2@example.com' }).select('+passwordHash');
      expect(u1.passwordHash).not.toBe(u2.passwordHash);
    });

    it('prevents duplicate email registration (case-insensitive)', async () => {
      const agent = request.agent(app);
      let csrf = await getCsrfToken(agent);
      await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({
          name: 'First User',
          email: 'dup@example.com',
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
        })
        .expect(201);

      csrf = await getCsrfToken(agent);
      const dupRes = await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({
          name: 'Second User',
          email: 'DUP@Example.com',
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
        });

      expect(dupRes.status).toBe(409);
    });

    it('rejects invalid email, weak passwords, password mismatch, and role injection', async () => {
      const agent = request.agent(app);
      const csrf = await getCsrfToken(agent);

      // Invalid email
      await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({
          name: 'Test User',
          email: 'not-an-email',
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
        })
        .expect(400);

      // Weak password
      await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({
          name: 'Test User',
          email: 'weak@example.com',
          password: 'password123',
          confirmPassword: 'password123',
        })
        .expect(400);

      // Mismatched confirmation
      await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({
          name: 'Test User',
          email: 'mismatch@example.com',
          password: STRONG_PASSWORD,
          confirmPassword: 'Different!Password#2026',
        })
        .expect(400);

      // Role injection attempt
      const roleRes = await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({
          name: 'Privilege Escalator',
          email: 'priv@example.com',
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
          role: 'admin',
        });
      expect(roleRes.status).toBe(400);
    });

    it('blocks NoSQL operator injection attempts in registration and login', async () => {
      const agent = request.agent(app);
      const csrf = await getCsrfToken(agent);

      await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({
          name: 'Attacker',
          email: { $ne: '' },
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
        })
        .expect(400);

      await agent
        .post('/api/auth/login')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({
          email: { $gt: '' },
          password: { $ne: '' },
        })
        .expect(400);
    });
  });

  describe('2. Login, Enumeration, Rate Limiting & Rehash', () => {
    it('returns identical generic error messages for invalid password, nonexistent email, and disabled account', async () => {
      const agent = request.agent(app);
      let csrf = await getCsrfToken(agent);

      await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({
          name: 'Active User',
          email: 'active@example.com',
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
        })
        .expect(201);

      const wrongPassRes = await agent
        .post('/api/auth/login')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({ email: 'active@example.com', password: 'Wrong!Password#1' });

      const missingEmailRes = await agent
        .post('/api/auth/login')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({ email: 'missing@example.com', password: STRONG_PASSWORD });

      await User.updateOne({ email: 'active@example.com' }, { isActive: false });
      const disabledRes = await agent
        .post('/api/auth/login')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({ email: 'active@example.com', password: STRONG_PASSWORD });

      expect(wrongPassRes.status).toBe(401);
      expect(missingEmailRes.status).toBe(401);
      expect(disabledRes.status).toBe(401);
      expect(wrongPassRes.body.error).toBe('Invalid email or password.');
      expect(missingEmailRes.body.error).toBe('Invalid email or password.');
      expect(disabledRes.body.error).toBe('Invalid email or password.');
    });

    it('enforces login rate limiting after repeated failed attempts', async () => {
      const agent = request.agent(app);
      const csrf = await getCsrfToken(agent);

      for (let i = 0; i < 5; i += 1) {
        const res = await agent
          .post('/api/auth/login')
          .set('Origin', ALLOWED_ORIGIN)
          .set('x-csrf-token', csrf)
          .send({ email: 'bruteforce@example.com', password: 'Wrong!Password#1' });
        expect(res.status).toBe(401);
      }

      const blocked = await agent
        .post('/api/auth/login')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({ email: 'bruteforce@example.com', password: 'Wrong!Password#1' });

      expect(blocked.status).toBe(429);
    });

    it('regenerates session ID on login and upgrades legacy Argon2id parameters', async () => {
      const oldHash = await argon2.hash(STRONG_PASSWORD, {
        type: argon2.argon2id,
        memoryCost: 16384,
        timeCost: 2,
        parallelism: 1,
      });

      await User.create({
        name: 'Upgrade User',
        email: 'upgrade@example.com',
        passwordHash: oldHash,
        role: 'user',
        isActive: true,
      });

      const agent = request.agent(app);
      const csrf = await getCsrfToken(agent);
      const firstLogin = await agent
        .post('/api/auth/login')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({ email: 'upgrade@example.com', password: STRONG_PASSWORD });

      expect(firstLogin.status).toBe(200);
      const firstCookie = firstLogin.headers['set-cookie'].find((c) =>
        c.startsWith('securehub.sid=')
      );
      expect(firstCookie).toBeTruthy();

      const updatedUser = await User.findOne({ email: 'upgrade@example.com' }).select(
        '+passwordHash'
      );
      expect(updatedUser.passwordHash).not.toBe(oldHash);
      expect(updatedUser.passwordHash).toContain('m=65536');

      const authCsrf = await getCsrfToken(agent);
      const secondLogin = await agent
        .post('/api/auth/login')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', authCsrf)
        .send({ email: 'upgrade@example.com', password: STRONG_PASSWORD });

      expect(secondLogin.status).toBe(200);
      const secondCookie = secondLogin.headers['set-cookie'].find((c) =>
        c.startsWith('securehub.sid=')
      );
      expect(secondCookie).toBeTruthy();
      expect(secondCookie).not.toBe(firstCookie);
    });
  });

  describe('3. Authorization & Session Lifecycle', () => {
    it('blocks unauthenticated access to protected endpoints', async () => {
      const agent = request.agent(app);
      const csrf = await getCsrfToken(agent);

      await agent.get('/api/auth/me').expect(401);
      await agent.get('/api/user/profile').expect(401);
      await agent
        .put('/api/user/profile')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({ name: 'Hacker' })
        .expect(401);
    });

    it('prevents users from accessing or modifying unauthorized fields/roles', async () => {
      const agent = request.agent(app);
      const { csrfToken } = await registerAndLogin(agent);

      const okUpdate = await agent
        .put('/api/user/profile')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrfToken)
        .send({ name: 'Jane Updated' });
      expect(okUpdate.status).toBe(200);
      expect(okUpdate.body.user.name).toBe('Jane Updated');
      expect(okUpdate.body.user.role).toBe('user');

      const roleAttempt = await agent
        .put('/api/user/profile')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrfToken)
        .send({ name: 'Jane Admin', role: 'admin' });
      expect(roleAttempt.status).toBe(400);

      const userInDb = await User.findOne({ email: 'jane@example.com' });
      expect(userInDb.role).toBe('user');
    });

    it('destroys session on logout and rejects reuse of old session cookie', async () => {
      const agent = request.agent(app);
      const { loginRes, csrfToken } = await registerAndLogin(agent);

      const rawSessionCookie = loginRes.headers['set-cookie']
        .find((c) => c.startsWith('securehub.sid='))
        .split(';')[0];

      const sessionCountBefore = await mongoose.connection.db
        .collection('sessions')
        .countDocuments();
      expect(sessionCountBefore).toBe(1);

      const logoutRes = await agent
        .post('/api/auth/logout')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrfToken);
      expect(logoutRes.status).toBe(200);

      const sessionCountAfter = await mongoose.connection.db
        .collection('sessions')
        .countDocuments();
      expect(sessionCountAfter).toBe(0);

      await request(app)
        .get('/api/auth/me')
        .set('Cookie', rawSessionCookie)
        .expect(401);
    });

    it('revokes all active sessions when password is changed', async () => {
      const agent1 = request.agent(app);
      const { csrfToken: csrf1 } = await registerAndLogin(agent1);

      const agent2 = request.agent(app);
      const csrf2 = await getCsrfToken(agent2);
      await agent2
        .post('/api/auth/login')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf2)
        .send({ email: 'jane@example.com', password: STRONG_PASSWORD })
        .expect(200);

      await agent2.get('/api/auth/me').expect(200);

      const newPassword = 'New!StrongPassword#2026';
      await agent1
        .put('/api/user/password')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf1)
        .send({
          currentPassword: STRONG_PASSWORD,
          newPassword,
          confirmNewPassword: newPassword,
        })
        .expect(200);

      await agent1.get('/api/auth/me').expect(401);
      await agent2.get('/api/auth/me').expect(401);
    });

    it('enforces idle and absolute session expiration', async () => {
      const { app: shortIdleApp } = buildTestApp({
        idleTimeoutMs: 60,
        absoluteTimeoutMs: 5000,
      });

      const agent = request.agent(shortIdleApp);
      await registerAndLogin(agent);

      await new Promise((resolve) => setTimeout(resolve, 100));
      await agent.get('/api/auth/me').expect(401);

      const { app: shortAbsApp } = buildTestApp({
        idleTimeoutMs: 5000,
        absoluteTimeoutMs: 80,
      });
      const agentAbs = request.agent(shortAbsApp);
      const csrf = await getCsrfToken(agentAbs);
      await agentAbs
        .post('/api/auth/login')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrf)
        .send({ email: 'jane@example.com', password: STRONG_PASSWORD })
        .expect(200);

      await new Promise((resolve) => setTimeout(resolve, 120));
      await agentAbs.get('/api/auth/me').expect(401);
    });

    it('sets __Host- secure cookie attributes in production mode over HTTPS', async () => {
      const { app: prodApp } = buildTestApp({
        nodeEnv: 'production',
        trustProxy: true,
        frontendUrl: 'https://securehub.example.com',
      });

      const agent = request.agent(prodApp);
      const csrfRes = await agent
        .get('/api/security/csrf-token')
        .set('X-Forwarded-Proto', 'https')
        .expect(200);

      const csrfCookie = csrfRes.headers['set-cookie'].find((c) =>
        c.startsWith('__Host-securehub.x-csrf-token=')
      );
      expect(csrfCookie).toBeTruthy();
      expect(csrfCookie).toContain('HttpOnly');
      expect(csrfCookie).toContain('Secure');
      expect(csrfCookie).toContain('Path=/');
      expect(csrfCookie).toContain('SameSite=Lax');
      expect(csrfCookie).not.toContain('Domain=');

      const rawCsrfCookie = csrfCookie.split(';')[0];

      await agent
        .post('/api/auth/register')
        .set('X-Forwarded-Proto', 'https')
        .set('Origin', 'https://securehub.example.com')
        .set('Cookie', rawCsrfCookie)
        .set('x-csrf-token', csrfRes.body.csrfToken)
        .send({
          name: 'Prod User',
          email: 'prod@example.com',
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
        })
        .expect(201);

      const loginRes = await agent
        .post('/api/auth/login')
        .set('X-Forwarded-Proto', 'https')
        .set('Origin', 'https://securehub.example.com')
        .set('Cookie', rawCsrfCookie)
        .set('x-csrf-token', csrfRes.body.csrfToken)
        .send({ email: 'prod@example.com', password: STRONG_PASSWORD })
        .expect(200);

      const sidCookie = loginRes.headers['set-cookie'].find((c) =>
        c.startsWith('__Host-securehub.sid=')
      );
      expect(sidCookie).toBeTruthy();
      expect(sidCookie).toContain('HttpOnly');
      expect(sidCookie).toContain('Secure');
      expect(sidCookie).toContain('Path=/');
      expect(sidCookie).toContain('SameSite=Lax');
      expect(sidCookie).not.toContain('Domain=');
    });
  });

  describe('4. API Security Controls (CSRF, CORS, XSS, Headers, Database)', () => {
    it('enforces CSRF tokens and binds authenticated CSRF tokens to session ID', async () => {
      const agent = request.agent(app);
      const preAuthCsrf = await getCsrfToken(agent);

      await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .send({
          name: 'No Csrf',
          email: 'nocsrf@example.com',
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
        })
        .expect(403);

      await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', preAuthCsrf)
        .send({
          name: 'CSRF User',
          email: 'csrf@example.com',
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
        })
        .expect(201);

      await agent
        .post('/api/auth/login')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', preAuthCsrf)
        .send({ email: 'csrf@example.com', password: STRONG_PASSWORD })
        .expect(200);

      await agent
        .put('/api/user/profile')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', preAuthCsrf)
        .send({ name: 'Should Fail' })
        .expect(403);

      const freshCsrf = await getCsrfToken(agent);
      await agent
        .put('/api/user/profile')
        .set('Origin', 'https://evil-attacker.example')
        .set('x-csrf-token', freshCsrf)
        .send({ name: 'Evil Origin' })
        .expect(403);
    });

    it('enforces strict CORS policy and sets security response headers', async () => {
      const allowedRes = await request(app)
        .get('/api/health')
        .set('Origin', ALLOWED_ORIGIN);
      expect(allowedRes.status).toBe(200);
      expect(allowedRes.headers['access-control-allow-origin']).toBe(
        ALLOWED_ORIGIN
      );
      expect(allowedRes.headers['access-control-allow-credentials']).toBe('true');
      expect(allowedRes.headers['x-powered-by']).toBeUndefined();
      expect(allowedRes.headers['x-content-type-options']).toBe('nosniff');
      expect(allowedRes.headers['content-security-policy']).toContain(
        "default-src 'self'"
      );
      expect(allowedRes.headers['referrer-policy']).toBe('no-referrer');

      const blockedRes = await request(app)
        .get('/api/health')
        .set('Origin', 'https://untrusted.example');
      expect(blockedRes.status).toBe(403);
      expect(blockedRes.headers['access-control-allow-origin']).toBeUndefined();
    });

    it('rejects XSS HTML tags in user profile fields, malformed JSON, and oversized payloads', async () => {
      const agent = request.agent(app);
      const { csrfToken } = await registerAndLogin(agent);

      await agent
        .put('/api/user/profile')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrfToken)
        .send({ name: '<script>alert(1)</script>' })
        .expect(400);

      await agent
        .post('/api/auth/login')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrfToken)
        .set('Content-Type', 'application/json')
        .send('{"email": "broken"')
        .expect(400);

      const hugeName = 'A'.repeat(25000);
      await agent
        .post('/api/auth/register')
        .set('Origin', ALLOWED_ORIGIN)
        .set('x-csrf-token', csrfToken)
        .send({
          name: hugeName,
          email: 'big@example.com',
          password: STRONG_PASSWORD,
          confirmPassword: STRONG_PASSWORD,
        })
        .expect(413);
    });

    it('enforces unique email index at the MongoDB database layer', async () => {
      const indexes = await User.collection.indexes();
      const emailIndex = indexes.find((idx) => idx.key && idx.key.email === 1);
      expect(emailIndex).toBeTruthy();
      expect(emailIndex.unique).toBe(true);
    });
  });
});

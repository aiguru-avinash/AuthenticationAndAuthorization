/**
 * SESSION-BASED AUTHENTICATION
 * -----------------------------
 * The traditional web approach. After login, the server creates a session and
 * gives the client a session ID stored in an HTTP-only cookie.
 *
 * HOW IT WORKS:
 * 1. Client POSTs credentials to /session/login.
 * 2. Server validates credentials, creates a session in session storage.
 * 3. Server sets a cookie: Set-Cookie: sessionId=<id>; HttpOnly
 * 4. Client sends cookie automatically on every subsequent request.
 * 5. Server looks up session ID → gets user data → authorizes.
 * 6. On logout, session is deleted from storage.
 *
 * SESSION STORAGE OPTIONS (as covered in the transcript):
 * ┌─────────────────┬──────────────────────────────────────────┐
 * │ Option          │ Notes                                    │
 * ├─────────────────┼──────────────────────────────────────────┤
 * │ In-memory       │ Fast, lost on restart (demo uses this)   │
 * │ Redis           │ ✅ Production go-to: fast + TTL support  │
 * │ Database (SQL)  │ Durable but slower                       │
 * │ File system     │ Rare, not scalable                       │
 * └─────────────────┴──────────────────────────────────────────┘
 *
 * ⚠️  CHALLENGE: STATEFUL
 * The server must remember sessions. Hard to scale horizontally without
 * a shared session store (e.g., Redis). Token-based auth (JWT) solves this.
 *
 * TEST WITH CURL:
 *   # Login:
 *   curl -c cookies.txt -X POST http://localhost:3000/session/login \
 *        -H "Content-Type: application/json" \
 *        -d '{"username":"alice","password":"password123"}'
 *
 *   # Access protected route:
 *   curl -b cookies.txt http://localhost:3000/session/profile
 *
 *   # Logout:
 *   curl -b cookies.txt -c cookies.txt -X POST http://localhost:3000/session/logout
 */

const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const { findUser, validatePassword, safeUser } = require('../shared/userStore');

// ─── In-Memory Session Store ─────────────────────────────────────────────────
// Simulates Redis or a DB sessions table.
// Maps: sessionId → { userId, createdAt, expiresAt, userData }
const sessionStore = new Map();

const SESSION_TTL_MS = 30 * 60 * 1000; // 30 minutes
const COOKIE_NAME = 'sessionId';

// ─── Helpers ──────────────────────────────────────────────────────────────────

function createSession(user) {
  const sessionId = uuidv4();
  const session = {
    userId: user.id,
    username: user.username,
    role: user.role,
    createdAt: new Date().toISOString(),
    expiresAt: Date.now() + SESSION_TTL_MS,
  };
  sessionStore.set(sessionId, session);
  console.log(`[Session] Created session ${sessionId} for user "${user.username}"`);
  return sessionId;
}

function getSession(sessionId) {
  const session = sessionStore.get(sessionId);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    sessionStore.delete(sessionId);
    return null; // expired
  }
  return session;
}

function deleteSession(sessionId) {
  sessionStore.delete(sessionId);
  console.log(`[Session] Deleted session ${sessionId}`);
}

// ─── Middleware ───────────────────────────────────────────────────────────────

function requireSession(req, res, next) {
  const sessionId = req.cookies?.[COOKIE_NAME];

  if (!sessionId) {
    return res.status(401).json({
      error: 'Unauthorized',
      message: 'No session cookie found. Please login first.',
    });
  }

  const session = getSession(sessionId);
  if (!session) {
    res.clearCookie(COOKIE_NAME);
    return res.status(401).json({
      error: 'Unauthorized',
      message: 'Session expired or invalid. Please login again.',
    });
  }

  req.sessionId = sessionId;
  req.session = session;
  next();
}

// ─── Routes ──────────────────────────────────────────────────────────────────

/**
 * POST /session/login
 * Validates credentials and creates a session.
 */
router.post('/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'username and password required' });
  }

  const user = findUser(username);
  if (!user || !(await validatePassword(password, user.passwordHash))) {
    return res.status(401).json({ error: 'Unauthorized', message: 'Invalid credentials' });
  }

  const sessionId = createSession(user);

  // Set session cookie: HttpOnly prevents JS access (XSS protection)
  res.cookie(COOKIE_NAME, sessionId, {
    httpOnly: true,          // cannot be read by client-side JS
    sameSite: 'strict',      // CSRF protection
    maxAge: SESSION_TTL_MS,
    // secure: true,         // uncomment in production (requires HTTPS)
  });

  res.json({
    message: '✅ Login successful! Session created.',
    sessionId,               // shown for educational purposes
    user: safeUser(user),
    sessionDetails: {
      cookie: `${COOKIE_NAME}=${sessionId}; HttpOnly; SameSite=Strict`,
      expiresIn: '30 minutes',
      note: 'The browser stores this cookie and sends it automatically on every request.',
    },
  });
});

/**
 * GET /session/profile
 * Protected route — requires a valid session cookie.
 */
router.get('/profile', requireSession, (req, res) => {
  const user = require('../shared/userStore').findUserById(req.session.userId);

  res.json({
    message: '✅ Session valid! Here is your profile.',
    user: safeUser(user),
    session: {
      sessionId: req.sessionId,
      createdAt: req.session.createdAt,
      expiresAt: new Date(req.session.expiresAt).toISOString(),
    },
    note: 'The server looked up your session in the session store to get this data.',
  });
});

/**
 * POST /session/logout
 * Destroys the session on the server and clears the cookie.
 */
router.post('/logout', requireSession, (req, res) => {
  deleteSession(req.sessionId);
  res.clearCookie(COOKIE_NAME);

  res.json({
    message: '✅ Logged out. Session destroyed on server and cookie cleared.',
    note: 'Unlike JWT, we can instantly invalidate sessions by deleting them server-side.',
  });
});

/**
 * GET /session/store
 * Debug endpoint: shows all active sessions (for educational purposes).
 */
router.get('/store', (req, res) => {
  const sessions = [];
  for (const [id, session] of sessionStore.entries()) {
    sessions.push({
      sessionId: id,
      username: session.username,
      createdAt: session.createdAt,
      expiresAt: new Date(session.expiresAt).toISOString(),
      isExpired: Date.now() > session.expiresAt,
    });
  }
  res.json({
    activeSessions: sessions,
    note: 'In production this would be stored in Redis, not visible here.',
  });
});

module.exports = router;

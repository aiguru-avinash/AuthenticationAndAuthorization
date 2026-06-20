/**
 * BASIC AUTHENTICATION
 * --------------------
 * The simplest form of HTTP authentication.
 *
 * HOW IT WORKS:
 * 1. Client sends: Authorization: Basic <base64(username:password)>
 * 2. Server decodes Base64, splits on ':', looks up user, compares password.
 * 3. Returns 200 OK with data, or 401 Unauthorized.
 *
 * ⚠️  SECURITY NOTE:
 * Base64 is NOT encryption — it is trivially reversible.
 * Basic Auth is only acceptable over HTTPS and mostly used for internal tools.
 * Never use it in production over plain HTTP.
 *
 * TEST WITH CURL:
 *   curl -u alice:password123 http://localhost:3000/basic/data
 *   curl -H "Authorization: Basic YWxpY2U6cGFzc3dvcmQxMjM=" http://localhost:3000/basic/data
 *   (YWxpY2U6cGFzc3dvcmQxMjM= is base64 of "alice:password123")
 */

const express = require('express');
const router = express.Router();
const { findUser, validatePassword, safeUser } = require('../shared/userStore');

// ─── Middleware ──────────────────────────────────────────────────────────────

/**
 * basicAuthMiddleware
 * Reads the Authorization header, decodes Base64, validates credentials.
 * Attaches req.user if valid, otherwise sends 401.
 */
async function basicAuthMiddleware(req, res, next) {
  const authHeader = req.headers['authorization'];

  // Step 1: Header must exist and start with "Basic "
  if (!authHeader || !authHeader.startsWith('Basic ')) {
    res.set('WWW-Authenticate', 'Basic realm="Demo"');
    return res.status(401).json({
      error: 'Unauthorized',
      message: 'No credentials provided. Send: Authorization: Basic <base64(user:pass)>',
    });
  }

  // Step 2: Decode Base64 → "username:password"
  const base64Credentials = authHeader.split(' ')[1];
  const decoded = Buffer.from(base64Credentials, 'base64').toString('utf8');
  const [username, password] = decoded.split(':');

  console.log(`[Basic Auth] Decoded credentials → username: "${username}", password: "${password}"`);

  // Step 3: Look up user and compare password
  const user = findUser(username);
  if (!user) {
    return res.status(401).json({ error: 'Unauthorized', message: 'Invalid credentials' });
  }

  const valid = await validatePassword(password, user.passwordHash);
  if (!valid) {
    return res.status(401).json({ error: 'Unauthorized', message: 'Invalid credentials' });
  }

  // Step 4: Attach user to request and continue
  req.user = safeUser(user);
  next();
}

// ─── Routes ─────────────────────────────────────────────────────────────────

/**
 * GET /basic/data
 * Protected resource — requires Basic Auth credentials.
 */
router.get('/data', basicAuthMiddleware, (req, res) => {
  res.json({
    message: '✅ Basic Auth successful!',
    user: req.user,
    note: 'Your credentials were decoded from Base64 on every request. This is why Basic Auth should only be used over HTTPS.',
  });
});

/**
 * GET /basic/explain
 * Shows how Base64 encoding works (educational endpoint).
 */
router.get('/explain', (req, res) => {
  const example = 'alice:password123';
  const encoded = Buffer.from(example).toString('base64');
  const decoded = Buffer.from(encoded, 'base64').toString('utf8');

  res.json({
    explanation: 'Basic Auth encodes credentials as Base64 — not encryption!',
    original: example,
    base64Encoded: encoded,
    decodedBack: decoded,
    authHeader: `Authorization: Basic ${encoded}`,
    warning: 'Base64 is reversible by anyone. Always use HTTPS with Basic Auth.',
  });
});

module.exports = router;

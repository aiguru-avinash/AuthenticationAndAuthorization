/**
 * DIGEST AUTHENTICATION
 * ----------------------
 * An improvement over Basic Auth that uses MD5 hashing instead of Base64 encoding.
 *
 * HOW IT WORKS:
 * 1. Client requests a resource → server responds with 401 + a "nonce" (random challenge).
 * 2. Client hashes: MD5(MD5(user:realm:password) : nonce : MD5(method:uri))
 * 3. Client sends the hash in the Authorization header.
 * 4. Server recomputes the same hash and compares.
 *
 * WHY IT'S BETTER THAN BASIC:
 * - Password is never sent in plain text (even Base64 encoded).
 * - The nonce prevents replay attacks (each challenge is unique).
 *
 * ⚠️  STILL OUTDATED:
 * MD5 is considered cryptographically weak. Modern systems use bcrypt/Argon2 for passwords.
 * Digest Auth is rarely used today — JWT / OAuth2 are preferred.
 *
 * TEST WITH CURL:
 *   curl --digest -u alice:password123 http://localhost:3000/digest/data
 */

const express = require('express');
const router = express.Router();
const md5 = require('md5');
const { v4: uuidv4 } = require('uuid');
const { findUser } = require('../shared/userStore');

const REALM = 'Demo Realm';

// In-memory nonce store (maps nonce → expiry timestamp)
// In production this would be in Redis with TTL.
const nonceStore = new Map();

// ─── Helpers ─────────────────────────────────────────────────────────────────

/** Generate a fresh nonce valid for 60 seconds */
function generateNonce() {
  const nonce = uuidv4();
  nonceStore.set(nonce, Date.now() + 60_000);
  return nonce;
}

/** Verify nonce exists and hasn't expired */
function validateNonce(nonce) {
  const expiry = nonceStore.get(nonce);
  if (!expiry || Date.now() > expiry) return false;
  nonceStore.delete(nonce); // one-time use
  return true;
}

/**
 * Compute the expected Digest Auth hash.
 * HA1 = MD5(username:realm:password)
 * HA2 = MD5(method:uri)
 * response = MD5(HA1:nonce:HA2)
 */
function computeDigest(username, password, realm, nonce, method, uri) {
  const ha1 = md5(`${username}:${realm}:${password}`);
  const ha2 = md5(`${method}:${uri}`);
  return md5(`${ha1}:${nonce}:${ha2}`);
}

// ─── Middleware ───────────────────────────────────────────────────────────────

async function digestAuthMiddleware(req, res, next) {
  const authHeader = req.headers['authorization'];

  // No header → issue a challenge with a fresh nonce
  if (!authHeader || !authHeader.startsWith('Digest ')) {
    const nonce = generateNonce();
    res.set(
      'WWW-Authenticate',
      `Digest realm="${REALM}", nonce="${nonce}", algorithm=MD5, qop=auth`
    );
    return res.status(401).json({
      error: 'Unauthorized',
      message: 'Send Digest Auth credentials. See WWW-Authenticate header for nonce.',
      nonce, // exposing for educational purposes
    });
  }

  // Parse Digest header fields: username, nonce, uri, response
  const parseField = (field) => {
    const match = authHeader.match(new RegExp(`${field}="?([^",]+)"?`));
    return match ? match[1] : null;
  };

  const username = parseField('username');
  const nonce = parseField('nonce');
  const uri = parseField('uri');
  const clientResponse = parseField('response');

  if (!username || !nonce || !uri || !clientResponse) {
    return res.status(400).json({ error: 'Bad Request', message: 'Malformed Digest Auth header' });
  }

  // Validate nonce (prevents replay attacks)
  if (!validateNonce(nonce)) {
    const freshNonce = generateNonce();
    res.set('WWW-Authenticate', `Digest realm="${REALM}", nonce="${freshNonce}", stale=true`);
    return res.status(401).json({ error: 'Unauthorized', message: 'Nonce expired or already used' });
  }

  // Look up user (we store plain password here just for demo — in real digest auth the server
  // stores HA1 = MD5(user:realm:password) instead of the plain password)
  const user = findUser(username);
  if (!user) {
    return res.status(401).json({ error: 'Unauthorized', message: 'User not found' });
  }

  // For demo purposes we use "password123" as the known password
  const expectedResponse = computeDigest(
    username,
    'password123', // in production: load stored HA1 hash
    REALM,
    nonce,
    req.method,
    uri
  );

  console.log(`[Digest Auth] Expected: ${expectedResponse}`);
  console.log(`[Digest Auth] Received: ${clientResponse}`);

  if (clientResponse !== expectedResponse) {
    return res.status(401).json({ error: 'Unauthorized', message: 'Invalid credentials' });
  }

  const { passwordHash, ...safeUser } = user;
  req.user = safeUser;
  next();
}

// ─── Routes ──────────────────────────────────────────────────────────────────

router.get('/data', digestAuthMiddleware, (req, res) => {
  res.json({
    message: '✅ Digest Auth successful!',
    user: req.user,
    note: 'Your password was never transmitted — only an MD5 hash of user:realm:password was sent.',
  });
});

router.get('/explain', (req, res) => {
  const username = 'alice';
  const password = 'password123';
  const nonce = 'example-nonce-12345';
  const method = 'GET';
  const uri = '/digest/data';

  const ha1 = md5(`${username}:${REALM}:${password}`);
  const ha2 = md5(`${method}:${uri}`);
  const response = md5(`${ha1}:${nonce}:${ha2}`);

  res.json({
    explanation: 'Digest Auth uses MD5 hashing. The password is never sent over the wire.',
    steps: {
      'HA1 = MD5(username:realm:password)': ha1,
      'HA2 = MD5(method:uri)': ha2,
      'response = MD5(HA1:nonce:HA2)': response,
    },
    authHeader: `Authorization: Digest username="${username}", realm="${REALM}", nonce="${nonce}", uri="${uri}", response="${response}"`,
  });
});

module.exports = router;

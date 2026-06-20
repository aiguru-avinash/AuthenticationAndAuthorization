/**
 * API KEY AUTHENTICATION
 * ----------------------
 * Each client (user or service) is issued a unique random key.
 * They attach it to every request — in a header or query param.
 *
 * HOW IT WORKS:
 * 1. Admin generates an API key (random string) for a client.
 * 2. Key is hashed and stored in DB with associated userId and scopes.
 * 3. Client sends: X-API-Key: <key>  OR  Authorization: ApiKey <key>
 * 4. Server hashes the received key and looks it up in the DB.
 * 5. If found + not expired → authorized. Scopes determine what they can do.
 *
 * KEY PROPERTIES:
 * - Stateless on the client (they just send the key).
 * - Stateful on the server (DB lookup required every time).
 * - No embedded info — unlike JWT, you MUST hit the DB to know who owns the key.
 *
 * ⚠️  SECURITY NOTE:
 * - If a key leaks, it must be revoked immediately (no expiry by default).
 * - Always store the HASH of the key, not the key itself (like passwords).
 * - The raw key is shown to the user ONCE at generation time.
 *
 * TEST WITH CURL:
 *   # First generate a key:
 *   curl -X POST http://localhost:3000/apikey/generate \
 *        -H "Content-Type: application/json" \
 *        -d '{"username":"alice","scopes":["read","write"]}'
 *
 *   # Then use it:
 *   curl -H "X-API-Key: <key-from-above>" http://localhost:3000/apikey/data
 */

const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const { findUser, safeUser } = require('../shared/userStore');

// ─── In-Memory API Key Store ──────────────────────────────────────────────────
// Represents a DB table: { keyHash → { userId, scopes, createdAt, expiresAt } }
const apiKeyStore = new Map();

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Generate a cryptographically random API key (hex string) */
function generateRawKey() {
  return crypto.randomBytes(32).toString('hex'); // 64-char hex string
}

/** Hash an API key with SHA-256 before storing */
function hashKey(rawKey) {
  return crypto.createHash('sha256').update(rawKey).digest('hex');
}

// ─── Routes ───────────────────────────────────────────────────────────────────

/**
 * POST /apikey/generate
 * Admin endpoint: creates a new API key for a user.
 *
 * Body: { username: "alice", scopes: ["read", "write"], expiresInDays: 30 }
 *
 * Returns the raw key ONCE — it is never stored in plain text.
 */
router.post('/generate', (req, res) => {
  const { username, scopes = ['read'], expiresInDays = 30 } = req.body;

  const user = findUser(username);
  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }

  const rawKey = generateRawKey();
  const keyHash = hashKey(rawKey);
  const expiresAt = Date.now() + expiresInDays * 24 * 60 * 60 * 1000;

  // Store the HASH (not the raw key)
  apiKeyStore.set(keyHash, {
    userId: user.id,
    scopes,
    createdAt: new Date().toISOString(),
    expiresAt,
  });

  console.log(`[API Key] Generated key for user "${username}" with scopes: [${scopes}]`);
  console.log(`[API Key] Stored hash: ${keyHash}`);

  res.status(201).json({
    message: '✅ API Key generated. Store this key safely — it will NOT be shown again.',
    apiKey: rawKey,        // shown ONCE to the client
    keyHash,               // shown here for educational purposes
    userId: user.id,
    scopes,
    expiresAt: new Date(expiresAt).toISOString(),
    usage: 'Send as header: X-API-Key: <key>',
  });
});

// ─── Middleware ───────────────────────────────────────────────────────────────

/**
 * Optionally require a specific scope (e.g., 'write').
 * Returns a middleware function.
 */
function requireScope(scope) {
  return (req, res, next) => {
    if (!req.apiKeyMeta.scopes.includes(scope)) {
      return res.status(403).json({
        error: 'Forbidden',
        message: `This action requires the "${scope}" scope. Your key has: [${req.apiKeyMeta.scopes}]`,
      });
    }
    next();
  };
}

/**
 * apiKeyMiddleware
 * Reads X-API-Key header, hashes it, looks up in store.
 */
function apiKeyMiddleware(req, res, next) {
  const rawKey = req.headers['x-api-key'] || req.headers['authorization']?.replace('ApiKey ', '');

  if (!rawKey) {
    return res.status(400).json({
      error: 'Bad Request',
      message: 'API key required. Send header: X-API-Key: <your-key>',
    });
  }

  const keyHash = hashKey(rawKey);
  const keyMeta = apiKeyStore.get(keyHash);

  if (!keyMeta) {
    return res.status(401).json({ error: 'Unauthorized', message: 'Invalid API key' });
  }

  if (Date.now() > keyMeta.expiresAt) {
    apiKeyStore.delete(keyHash);
    return res.status(401).json({ error: 'Unauthorized', message: 'API key expired' });
  }

  const user = require('../shared/userStore').findUserById(keyMeta.userId);
  req.user = safeUser(user);
  req.apiKeyMeta = keyMeta;

  console.log(`[API Key] Valid key for user "${user.username}", scopes: [${keyMeta.scopes}]`);
  next();
}

// ─── Protected Routes ─────────────────────────────────────────────────────────

/** GET /apikey/data — requires "read" scope */
router.get('/data', apiKeyMiddleware, requireScope('read'), (req, res) => {
  res.json({
    message: '✅ API Key Auth successful!',
    user: req.user,
    scopes: req.apiKeyMeta.scopes,
    note: 'Unlike JWT, the server had to look up the DB to identify who owns this key.',
  });
});

/** POST /apikey/write — requires "write" scope */
router.post('/write', apiKeyMiddleware, requireScope('write'), (req, res) => {
  res.json({
    message: '✅ Write operation allowed — you have the "write" scope.',
    user: req.user,
  });
});

/** GET /apikey/keys — list all stored key hashes (admin/debug view) */
router.get('/keys', (req, res) => {
  const keys = [];
  for (const [hash, meta] of apiKeyStore.entries()) {
    const user = require('../shared/userStore').findUserById(meta.userId);
    keys.push({
      keyHash: hash.substring(0, 16) + '...', // truncated for display
      username: user?.username,
      scopes: meta.scopes,
      expiresAt: new Date(meta.expiresAt).toISOString(),
    });
  }
  res.json({ keys, note: 'In production, this endpoint would be admin-only.' });
});

module.exports = router;

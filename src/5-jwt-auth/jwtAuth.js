/**
 * BEARER TOKEN & JWT AUTHENTICATION (with Access + Refresh Tokens)
 * -----------------------------------------------------------------
 * Modern, stateless authentication. The token itself carries the user's
 * identity — no DB lookup needed to verify it.
 *
 * JWT STRUCTURE (3 parts separated by dots):
 * ┌───────────────────────────────────────────────────────────────────┐
 * │ Header.Payload.Signature                                          │
 * │ eyJhbGc...  .eyJ1c2VyS...  .SflKxwRJSMeKKF2QT4fwpMeJf36...    │
 * └───────────────────────────────────────────────────────────────────┘
 *
 * HEADER:  { "alg": "HS256", "typ": "JWT" }
 * PAYLOAD: { "userId": "user-001", "role": "admin", "exp": 1234567890 }
 * SIGNATURE: HMAC-SHA256(base64(header) + "." + base64(payload), SECRET)
 *
 * BEARER TOKEN vs JWT:
 * - "Bearer" = whoever holds this token gets access (a pattern, not a format).
 * - JWT = the most common format for bearer tokens (self-contained signed JSON).
 *
 * ACCESS + REFRESH TOKEN PATTERN:
 * ┌─────────────────┬─────────────────────────────────────────────────┐
 * │ Token           │ Purpose & Lifetime                              │
 * ├─────────────────┼─────────────────────────────────────────────────┤
 * │ Access Token    │ Short-lived (15min–1hr). Used for API calls.    │
 * │ Refresh Token   │ Long-lived (days/weeks). Gets new access tokens.│
 * └─────────────────┴─────────────────────────────────────────────────┘
 *
 * STORAGE RULE (from transcript):
 * - Access token → memory (or Authorization header)
 * - Refresh token → HTTP-only cookie (prevents XSS)
 * - NEVER store refresh tokens in localStorage
 *
 * TEST WITH CURL:
 *   # Login:
 *   curl -c cookies.txt -X POST http://localhost:3000/jwt/login \
 *        -H "Content-Type: application/json" \
 *        -d '{"username":"alice","password":"password123"}'
 *
 *   # Use access token:
 *   curl -H "Authorization: Bearer <access_token>" http://localhost:3000/jwt/profile
 *
 *   # Refresh (uses cookie):
 *   curl -b cookies.txt -X POST http://localhost:3000/jwt/refresh
 */

const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');
const { findUser, validatePassword, safeUser } = require('../shared/userStore');

// ─── Config ───────────────────────────────────────────────────────────────────
// In production: load from environment variables, use asymmetric keys (RS256).
const ACCESS_TOKEN_SECRET = 'access-secret-key-demo-only';
const REFRESH_TOKEN_SECRET = 'refresh-secret-key-demo-only';
const ACCESS_TOKEN_EXPIRY = '15m';   // 15 minutes
const REFRESH_TOKEN_EXPIRY = '7d';   // 7 days

// ─── In-Memory Refresh Token Store ───────────────────────────────────────────
// Allows server-side revocation of refresh tokens.
// In production: use Redis with TTL matching the token expiry.
const refreshTokenStore = new Set();

// ─── Helpers ──────────────────────────────────────────────────────────────────

function issueAccessToken(user) {
  return jwt.sign(
    {
      userId: user.id,
      username: user.username,
      role: user.role,
      email: user.email,
    },
    ACCESS_TOKEN_SECRET,
    { expiresIn: ACCESS_TOKEN_EXPIRY }
  );
}

function issueRefreshToken(user) {
  const token = jwt.sign(
    { userId: user.id },
    REFRESH_TOKEN_SECRET,
    { expiresIn: REFRESH_TOKEN_EXPIRY }
  );
  refreshTokenStore.add(token); // store for revocation tracking
  return token;
}

// ─── Middleware ───────────────────────────────────────────────────────────────

/**
 * Extracts and verifies JWT from Authorization: Bearer <token> header.
 * Attaches decoded payload to req.jwtPayload.
 * Stateless — no DB call required!
 */
function requireJwt(req, res, next) {
  const authHeader = req.headers['authorization'];

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      error: 'Unauthorized',
      message: 'Send header: Authorization: Bearer <access_token>',
    });
  }

  const token = authHeader.split(' ')[1];

  try {
    // jwt.verify() checks BOTH the signature AND expiry in one call.
    const payload = jwt.verify(token, ACCESS_TOKEN_SECRET);
    req.jwtPayload = payload;
    console.log(`[JWT] Valid token for user "${payload.username}", role: "${payload.role}"`);
    next();
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({
        error: 'TokenExpired',
        message: 'Access token expired. Use POST /jwt/refresh to get a new one.',
      });
    }
    return res.status(401).json({ error: 'Unauthorized', message: 'Invalid token' });
  }
}

// ─── Routes ──────────────────────────────────────────────────────────────────

/**
 * POST /jwt/login
 * Returns both access token (body) and refresh token (HTTP-only cookie).
 */
router.post('/login', async (req, res) => {
  const { username, password } = req.body;

  const user = findUser(username);
  if (!user || !(await validatePassword(password, user.passwordHash))) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const accessToken = issueAccessToken(user);
  const refreshToken = issueRefreshToken(user);

  // Refresh token → HTTP-only cookie (invisible to JS, XSS-safe)
  res.cookie('refreshToken', refreshToken, {
    httpOnly: true,
    sameSite: 'strict',
    maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days in ms
    // secure: true, // uncomment in production
  });

  // Decode token parts for educational display
  const [header, payload, signature] = accessToken.split('.');

  res.json({
    message: '✅ Login successful! Tokens issued.',
    accessToken,
    tokenType: 'Bearer',
    expiresIn: ACCESS_TOKEN_EXPIRY,
    refreshToken: '(stored in HTTP-only cookie — not accessible to JavaScript)',
    jwtBreakdown: {
      header: JSON.parse(Buffer.from(header, 'base64url').toString()),
      payload: JSON.parse(Buffer.from(payload, 'base64url').toString()),
      signature: signature.substring(0, 20) + '...',
      note: 'Header + Payload are base64url encoded (NOT encrypted). Signature proves authenticity.',
    },
    usage: 'Authorization: Bearer <accessToken>',
  });
});

/**
 * GET /jwt/profile
 * Stateless protected route — verified with local signature check, no DB needed.
 */
router.get('/profile', requireJwt, (req, res) => {
  res.json({
    message: '✅ JWT verified! No database lookup was needed.',
    user: req.jwtPayload,
    note: 'The server verified your identity by checking the JWT signature with its secret key only.',
  });
});

/**
 * POST /jwt/refresh
 * Uses the refresh token cookie to issue a new access token.
 * This is called automatically when the access token expires.
 */
router.post('/refresh', (req, res) => {
  const refreshToken = req.cookies?.refreshToken;

  if (!refreshToken) {
    return res.status(401).json({ error: 'No refresh token cookie found. Please login.' });
  }

  // Check if the token has been revoked
  if (!refreshTokenStore.has(refreshToken)) {
    return res.status(401).json({ error: 'Refresh token revoked or invalid.' });
  }

  try {
    const payload = jwt.verify(refreshToken, REFRESH_TOKEN_SECRET);
    const user = require('../shared/userStore').findUserById(payload.userId);

    if (!user) {
      return res.status(401).json({ error: 'User no longer exists.' });
    }

    const newAccessToken = issueAccessToken(user);

    res.json({
      message: '✅ Access token refreshed! User stays logged in without re-entering credentials.',
      accessToken: newAccessToken,
      expiresIn: ACCESS_TOKEN_EXPIRY,
    });
  } catch (err) {
    refreshTokenStore.delete(refreshToken);
    res.clearCookie('refreshToken');
    return res.status(401).json({ error: 'Refresh token expired. Please login again.' });
  }
});

/**
 * POST /jwt/logout
 * Revokes the refresh token (access token expires naturally after 15 min).
 */
router.post('/logout', (req, res) => {
  const refreshToken = req.cookies?.refreshToken;

  if (refreshToken) {
    refreshTokenStore.delete(refreshToken); // revoke
  }
  res.clearCookie('refreshToken');

  res.json({
    message: '✅ Logged out. Refresh token revoked.',
    note: 'The access token will expire naturally in 15 minutes. For instant revocation, maintain a token blacklist.',
  });
});

/**
 * GET /jwt/decode
 * Educational: decode any JWT without verifying (shows its contents).
 */
router.post('/decode', (req, res) => {
  const { token } = req.body;
  if (!token) return res.status(400).json({ error: 'Send { token: "<jwt>" } in body' });

  try {
    const decoded = jwt.decode(token, { complete: true });
    res.json({
      message: 'JWT decoded (signature NOT verified here — anyone can decode a JWT)',
      header: decoded.header,
      payload: decoded.payload,
      signature: decoded.signature?.substring(0, 20) + '...',
      warning: 'Never trust decoded JWT data without verifying the signature first!',
    });
  } catch (e) {
    res.status(400).json({ error: 'Invalid JWT format' });
  }
});

module.exports = router;

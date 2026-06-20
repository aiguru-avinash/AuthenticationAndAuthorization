/**
 * OAUTH2 & OPENID CONNECT (OIDC) — Simulated Demo
 * -------------------------------------------------
 * OAuth2 is an AUTHORIZATION FRAMEWORK (not an authentication method!).
 * OIDC is an AUTHENTICATION LAYER built on top of OAuth2.
 *
 * KEY DISTINCTION (from the transcript):
 * ┌──────────────────┬────────────────────────────────────────────────┐
 * │ Protocol         │ Answers                                        │
 * ├──────────────────┼────────────────────────────────────────────────┤
 * │ OAuth2           │ "What can this app ACCESS on your behalf?"     │
 * │                  │ → Issues an access token for resource access.  │
 * ├──────────────────┼────────────────────────────────────────────────┤
 * │ OpenID Connect   │ "WHO are you?" (adds identity to OAuth2)       │
 * │                  │ → Issues an ID token (JWT) with user identity. │
 * └──────────────────┴────────────────────────────────────────────────┘
 *
 * OAUTH2 AUTHORIZATION CODE FLOW (simulated):
 * 1. User clicks "Connect App"
 * 2. App redirects user to Authorization Server (e.g., Google) with requested scopes
 * 3. User logs in + consents
 * 4. Auth Server redirects back with authorization code
 * 5. App exchanges code → access token (+ ID token for OIDC)
 * 6. App uses access token to call resource APIs
 *
 * REAL WORLD EXAMPLES:
 * - "Sign in with Google" → OIDC (you get an ID token that says who you are)
 * - "Connect your GitHub to Vercel" → OAuth2 (Vercel gets access to your repos)
 *
 * NOTE: This demo simulates the entire OAuth2 server + client in one service
 * for educational purposes. In reality, the Authorization Server is external
 * (Google, GitHub, Okta, etc.)
 *
 * TEST FLOW:
 * 1. GET  /oauth2/authorize?client_id=demo-app&scope=read:profile,read:drive&response_type=code&redirect_uri=http://localhost:3000/oauth2/callback
 * 2. POST /oauth2/consent  (simulate user approving)
 * 3. POST /oauth2/token    (exchange code for tokens)
 * 4. GET  /oauth2/userinfo (OIDC: get user identity from ID token)
 */

const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const { findUser, validatePassword, safeUser } = require('../shared/userStore');

// ─── Config ───────────────────────────────────────────────────────────────────
const OAUTH_SECRET = 'oauth-secret-demo';

// Registered client applications (in real OAuth2 this is in a DB)
const registeredClients = {
  'demo-app': {
    clientId: 'demo-app',
    clientSecret: 'demo-app-secret',
    name: 'Demo Application',
    redirectUris: ['http://localhost:3000/oauth2/callback'],
    allowedScopes: ['read:profile', 'read:email', 'read:drive', 'openid'],
  },
};

// ─── In-Memory Stores ─────────────────────────────────────────────────────────
const authorizationCodes = new Map(); // code → { userId, scopes, clientId, expiresAt }
const issuedTokens = new Map();       // token → { userId, scopes, clientId }

// ─── Routes ──────────────────────────────────────────────────────────────────

/**
 * STEP 1: GET /oauth2/authorize
 * The "Authorization Endpoint" — where the user is redirected to grant permissions.
 *
 * In real OAuth2, this shows a consent screen UI.
 * Here we return JSON describing what would be shown.
 *
 * Query params:
 *   client_id, response_type=code, scope, redirect_uri, state
 */
router.get('/authorize', (req, res) => {
  const { client_id, response_type, scope, redirect_uri, state } = req.query;

  // Validate client
  const client = registeredClients[client_id];
  if (!client) {
    return res.status(400).json({ error: 'invalid_client', message: 'Unknown client_id' });
  }

  if (response_type !== 'code') {
    return res.status(400).json({ error: 'unsupported_response_type' });
  }

  // Validate scopes
  const requestedScopes = (scope || '').split(',').map(s => s.trim());
  const invalidScopes = requestedScopes.filter(s => !client.allowedScopes.includes(s));
  if (invalidScopes.length) {
    return res.status(400).json({ error: 'invalid_scope', invalidScopes });
  }

  // Generate a temporary "auth request ID" (in real OAuth2 this would be a session)
  const authRequestId = uuidv4();

  res.json({
    message: '📋 Consent Screen (simulated)',
    description: 'In a real app, the user would see this UI and click "Allow" or "Deny".',
    consentScreen: {
      applicationName: client.name,
      requestingPermissions: requestedScopes,
      permissionDescriptions: {
        'read:profile': 'Read your name and username',
        'read:email': 'Read your email address',
        'read:drive': 'Read your Google Drive files',
        'openid': 'Verify your identity (OIDC)',
      },
    },
    nextStep: {
      action: 'POST /oauth2/consent',
      body: {
        authRequestId,
        username: 'alice',
        password: 'password123',
        approved: true,
        clientId: client_id,
        scopes: requestedScopes,
        redirectUri: redirect_uri,
        state,
      },
    },
  });
});

/**
 * STEP 2: POST /oauth2/consent
 * User submits the consent form (approves or denies).
 * Generates a short-lived authorization code.
 */
router.post('/consent', async (req, res) => {
  const { username, password, approved, clientId, scopes, redirectUri, state } = req.body;

  if (!approved) {
    return res.status(200).json({ error: 'access_denied', message: 'User denied access.' });
  }

  const user = findUser(username);
  if (!user || !(await validatePassword(password, user.passwordHash))) {
    return res.status(401).json({ error: 'Invalid user credentials' });
  }

  // Generate a single-use authorization code (valid for 10 minutes)
  const code = uuidv4();
  authorizationCodes.set(code, {
    userId: user.id,
    scopes,
    clientId,
    redirectUri,
    expiresAt: Date.now() + 10 * 60 * 1000,
  });

  console.log(`[OAuth2] Issued authorization code for user "${username}", scopes: [${scopes}]`);

  res.json({
    message: '✅ User approved! Authorization code issued.',
    authorizationCode: code,
    expiresIn: '10 minutes',
    nextStep: {
      action: 'POST /oauth2/token',
      body: {
        grant_type: 'authorization_code',
        code,
        client_id: clientId,
        client_secret: 'demo-app-secret',
        redirect_uri: redirectUri,
      },
    },
    note: 'The authorization code is short-lived and single-use. Exchange it for tokens immediately.',
  });
});

/**
 * STEP 3: POST /oauth2/token
 * Exchange authorization code for access token (OAuth2) + ID token (OIDC).
 */
router.post('/token', (req, res) => {
  const { grant_type, code, client_id, client_secret, redirect_uri } = req.body;

  // Validate client credentials
  const client = registeredClients[client_id];
  if (!client || client.clientSecret !== client_secret) {
    return res.status(401).json({ error: 'invalid_client' });
  }

  if (grant_type !== 'authorization_code') {
    return res.status(400).json({ error: 'unsupported_grant_type' });
  }

  // Validate authorization code
  const codeData = authorizationCodes.get(code);
  if (!codeData) {
    return res.status(400).json({ error: 'invalid_grant', message: 'Authorization code not found or already used' });
  }

  if (Date.now() > codeData.expiresAt) {
    authorizationCodes.delete(code);
    return res.status(400).json({ error: 'invalid_grant', message: 'Authorization code expired' });
  }

  if (codeData.clientId !== client_id || codeData.redirectUri !== redirect_uri) {
    return res.status(400).json({ error: 'invalid_grant', message: 'Client/redirect mismatch' });
  }

  // Code is single-use — delete immediately
  authorizationCodes.delete(code);

  const user = require('../shared/userStore').findUserById(codeData.userId);

  // ── OAuth2 Access Token ──────────────────────────────────────────────────
  // Proves the app can access the user's resources. Does NOT identify the user.
  const accessToken = jwt.sign(
    {
      sub: user.id,
      client_id,
      scopes: codeData.scopes,
      type: 'access_token',
    },
    OAUTH_SECRET,
    { expiresIn: '1h' }
  );

  issuedTokens.set(accessToken, { userId: user.id, scopes: codeData.scopes, clientId: client_id });

  const response = {
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: 3600,
    scope: codeData.scopes.join(' '),
  };

  // ── OIDC ID Token (only if "openid" scope was requested) ─────────────────
  // Identifies WHO the user is. This is what OIDC adds on top of OAuth2.
  if (codeData.scopes.includes('openid')) {
    const idToken = jwt.sign(
      {
        // Standard OIDC claims
        iss: 'http://localhost:3000',   // issuer
        sub: user.id,                   // subject (user ID)
        aud: client_id,                 // audience (client app)
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        // Identity claims
        email: user.email,
        name: user.username,
        role: user.role,
      },
      OAUTH_SECRET,
      { expiresIn: '1h' }
    );

    response.id_token = idToken;
    response.oidc_note = 'ID token is a JWT containing user identity (OIDC addition). Access token is for resource access only.';
  }

  console.log(`[OAuth2/OIDC] Tokens issued for user "${user.username}" to client "${client_id}"`);

  res.json({
    message: '✅ Tokens issued!',
    ...response,
    explanation: {
      access_token: 'OAuth2: Proves the app can access resources. Does NOT tell the app who you are.',
      id_token: 'OIDC: JWT that tells the app your identity (email, name, user ID).',
    },
  });
});

/**
 * GET /oauth2/userinfo
 * OIDC UserInfo endpoint — returns user identity from a valid access token.
 * This is how the app discovers who the logged-in user is.
 */
router.get('/userinfo', (req, res) => {
  const authHeader = req.headers['authorization'];
  if (!authHeader?.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Bearer token required' });
  }

  const token = authHeader.split(' ')[1];

  try {
    const payload = jwt.verify(token, OAUTH_SECRET);
    const user = require('../shared/userStore').findUserById(payload.sub);

    if (!user) return res.status(401).json({ error: 'User not found' });

    const userInfo = { sub: user.id };
    if (payload.scopes?.includes('read:profile')) {
      userInfo.name = user.username;
      userInfo.role = user.role;
    }
    if (payload.scopes?.includes('read:email')) {
      userInfo.email = user.email;
    }

    res.json({
      message: '✅ OIDC UserInfo',
      userInfo,
      note: 'This endpoint returns user identity based on the scopes granted.',
    });
  } catch (e) {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
});

/**
 * GET /oauth2/clients
 * Show registered OAuth2 clients (educational).
 */
router.get('/clients', (req, res) => {
  const clients = Object.values(registeredClients).map(c => ({
    clientId: c.clientId,
    name: c.name,
    redirectUris: c.redirectUris,
    allowedScopes: c.allowedScopes,
  }));
  res.json({ registeredClients: clients });
});

module.exports = router;

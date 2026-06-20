/**
 * AUTH & AUTHORIZATION DEMO SERVER
 * =================================
 * A complete Node.js + Express implementation of every authentication
 * and authorization method covered in the YouTube tutorials.
 *
 * Start: npm install && npm start
 * Dev:   npm run dev
 *
 * Server runs on http://localhost:3000
 */

const express = require('express');
const cookieParser = require('cookie-parser');
const app = express();
const PORT = 3000;

// ─── Global Middleware ────────────────────────────────────────────────────────
app.use(express.json());
app.use(cookieParser());

// ─── Routers ─────────────────────────────────────────────────────────────────
app.use('/basic',    require('./src/1-basic-auth/basicAuth'));
app.use('/digest',   require('./src/2-digest-auth/digestAuth'));
app.use('/apikey',   require('./src/3-api-keys/apiKeyAuth'));
app.use('/session',  require('./src/4-session-auth/sessionAuth'));
app.use('/jwt',      require('./src/5-jwt-auth/jwtAuth'));
app.use('/oauth2',   require('./src/6-oauth2-oidc/oauth2'));
app.use('/authz',    require('./src/7-authorization/authorization'));

// ─── Root: Route Map ─────────────────────────────────────────────────────────
app.get('/', (req, res) => {
  res.json({
    title: '🔐 Authentication & Authorization Demo Server',
    description: 'Every auth method from the YouTube tutorials, implemented and annotated.',
    users: {
      note: 'All users have password: password123',
      alice: { role: 'admin',  department: 'engineering' },
      bob:   { role: 'editor', department: 'hr'          },
      carol: { role: 'viewer', department: 'marketing'   },
    },

    authentication: {
      '1_BasicAuth': {
        description: 'Base64 encoded credentials in Authorization header',
        endpoints: {
          'GET /basic/data':    'Protected resource (send: Authorization: Basic YWxpY2U6cGFzc3dvcmQxMjM=)',
          'GET /basic/explain': 'See how Base64 encoding works',
        },
      },
      '2_DigestAuth': {
        description: 'MD5 hashed credentials — password never sent in plain',
        endpoints: {
          'GET /digest/data':    'Protected resource (use --digest flag in curl)',
          'GET /digest/explain': 'See MD5 hash calculation breakdown',
        },
      },
      '3_APIKeyAuth': {
        description: 'Random key per client, hashed in DB, scoped permissions',
        endpoints: {
          'POST /apikey/generate':  'Generate a new API key (body: {username, scopes})',
          'GET  /apikey/data':      'Read resource (header: X-API-Key: <key>)',
          'POST /apikey/write':     'Write resource — requires "write" scope',
          'GET  /apikey/keys':      'View all key hashes in store',
        },
      },
      '4_SessionAuth': {
        description: 'Server-side sessions with HTTP-only cookie',
        endpoints: {
          'POST /session/login':   'Login and get session cookie',
          'GET  /session/profile': 'View profile (requires session cookie)',
          'POST /session/logout':  'Destroy session server-side',
          'GET  /session/store':   'View active sessions (debug)',
        },
      },
      '5_JWTAuth': {
        description: 'Stateless Bearer tokens: short-lived access + long-lived refresh',
        endpoints: {
          'POST /jwt/login':   'Login → returns accessToken + sets refreshToken cookie',
          'GET  /jwt/profile': 'Stateless protected route (header: Authorization: Bearer <token>)',
          'POST /jwt/refresh': 'Get new access token using refresh cookie',
          'POST /jwt/logout':  'Revoke refresh token',
          'POST /jwt/decode':  'Decode any JWT (educational) — body: {token}',
        },
      },
      '6_OAuth2_OIDC': {
        description: 'OAuth2 authorization code flow + OpenID Connect identity layer',
        flow: [
          '1. GET  /oauth2/authorize?client_id=demo-app&scope=read:profile,openid&response_type=code&redirect_uri=http://localhost:3000/oauth2/callback',
          '2. POST /oauth2/consent  (approve access)',
          '3. POST /oauth2/token    (exchange code for access_token + id_token)',
          '4. GET  /oauth2/userinfo (OIDC: get user identity)',
        ],
        endpoints: {
          'GET  /oauth2/authorize': 'Start OAuth2 flow (consent screen)',
          'POST /oauth2/consent':   'User approves — issues authorization code',
          'POST /oauth2/token':     'Exchange code for access + ID tokens',
          'GET  /oauth2/userinfo':  'OIDC: get user identity from token',
          'GET  /oauth2/clients':   'View registered OAuth2 clients',
        },
      },
    },

    authorization: {
      note: 'Login at POST /jwt/login first, then use Authorization: Bearer <token>',
      '7a_RBAC': {
        description: 'Role-Based Access Control — permissions tied to roles',
        endpoints: {
          'GET    /authz/rbac/articles':    'All roles can read',
          'POST   /authz/rbac/articles':    'Admin + Editor only',
          'DELETE /authz/rbac/articles/:id':'Admin only',
          'GET    /authz/rbac/users':       'Admin only',
          'GET    /authz/rbac/permissions': 'See your role permissions',
        },
      },
      '7b_ABAC': {
        description: 'Attribute-Based Access Control — policies on user + resource attributes',
        endpoints: {
          'GET /authz/abac/documents':       'Documents you can access (policy engine decides)',
          'GET /authz/abac/documents/:docId':'Evaluate ABAC policy for a specific doc',
          'GET /authz/abac/policies':        'View all ABAC policies',
        },
      },
      '7c_ACL': {
        description: 'Access Control Lists — per-file permission lists (like Google Drive)',
        endpoints: {
          'GET    /authz/acl/files':        'Files you appear in the ACL for',
          'GET    /authz/acl/files/:fileId': 'Access a specific file (ACL check)',
          'DELETE /authz/acl/files/:fileId': 'Delete (requires "delete" permission in ACL)',
        },
      },
      '7d_Compare': {
        'GET /authz/compare': 'Side-by-side comparison of RBAC vs ABAC vs ACL',
      },
    },
  });
});

// ─── Start Server ─────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n🔐 Auth & Authorization Demo Server`);
  console.log(`   Running at: http://localhost:${PORT}`);
  console.log(`   Visit GET http://localhost:${PORT}/ for the full endpoint map\n`);
  console.log(`   Users (all passwords: "password123"):`);
  console.log(`     alice → admin  | engineering`);
  console.log(`     bob   → editor | hr`);
  console.log(`     carol → viewer | marketing\n`);
});

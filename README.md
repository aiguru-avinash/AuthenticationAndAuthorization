# 🔐 Authentication & Authorization Demo

A complete, heavily-commented Node.js + Express implementation of **every auth method** from the YouTube tutorials. Each file is a standalone, self-explanatory demo.

---

## Quick Start

```bash
npm install
npm start          # or: npm run dev  (live reload with nodemon)
```

Server runs at **http://localhost:3000**

Visit `GET /` for the full interactive route map.

---

## Test Users

All users have password: **`password123`**

| Username | Role   | Department  |
|----------|--------|-------------|
| alice    | admin  | engineering |
| bob      | editor | hr          |
| carol    | viewer | marketing   |

---

## 🔑 Authentication Methods

### 1. Basic Auth (`/basic`)
Base64-encoded credentials sent on every request. Simplest but least secure.

```bash
# Decode manually: base64("alice:password123") = YWxpY2U6cGFzc3dvcmQxMjM=
curl -u alice:password123 http://localhost:3000/basic/data
curl http://localhost:3000/basic/explain  # see how Base64 works
```

### 2. Digest Auth (`/digest`)
MD5-hashed challenge-response. Password never sent over the wire.

```bash
curl --digest -u alice:password123 http://localhost:3000/digest/data
curl http://localhost:3000/digest/explain  # see MD5 computation
```

### 3. API Key Auth (`/apikey`)
Random keys per client, stored hashed in DB, scoped permissions.

```bash
# Step 1: Generate a key
curl -X POST http://localhost:3000/apikey/generate \
     -H "Content-Type: application/json" \
     -d '{"username":"alice","scopes":["read","write"]}'

# Step 2: Use the key
curl -H "X-API-Key: <key-from-step-1>" http://localhost:3000/apikey/data
curl -X POST -H "X-API-Key: <key>" http://localhost:3000/apikey/write

# View all stored key hashes
curl http://localhost:3000/apikey/keys
```

### 4. Session Auth (`/session`)
Server-side sessions with HTTP-only cookie. Stateful — server must remember sessions.

```bash
# Login
curl -c cookies.txt -X POST http://localhost:3000/session/login \
     -H "Content-Type: application/json" \
     -d '{"username":"alice","password":"password123"}'

# Access protected route (cookie sent automatically)
curl -b cookies.txt http://localhost:3000/session/profile

# Logout (destroys session server-side)
curl -b cookies.txt -c cookies.txt -X POST http://localhost:3000/session/logout

# See all active sessions
curl http://localhost:3000/session/store
```

### 5. JWT / Bearer Token Auth (`/jwt`)
Stateless tokens. Access token (15min) + Refresh token (7 days) in HTTP-only cookie.

```bash
# Login — get access token + refresh cookie
curl -c cookies.txt -X POST http://localhost:3000/jwt/login \
     -H "Content-Type: application/json" \
     -d '{"username":"alice","password":"password123"}'

# Use access token (stateless — no DB needed to verify)
curl -H "Authorization: Bearer <access_token>" http://localhost:3000/jwt/profile

# Refresh when access token expires (uses cookie)
curl -b cookies.txt -X POST http://localhost:3000/jwt/refresh

# Logout (revokes refresh token)
curl -b cookies.txt -X POST http://localhost:3000/jwt/logout

# Decode any JWT (educational)
curl -X POST http://localhost:3000/jwt/decode \
     -H "Content-Type: application/json" \
     -d '{"token":"<any-jwt>"}'
```

### 6. OAuth2 & OpenID Connect (`/oauth2`)
OAuth2 = authorization framework ("what can the app access?")  
OIDC = identity layer on top of OAuth2 ("who are you?")

```bash
# Step 1: Start authorization flow
curl "http://localhost:3000/oauth2/authorize?client_id=demo-app&scope=read:profile,openid&response_type=code&redirect_uri=http://localhost:3000/oauth2/callback"

# Step 2: Approve consent (copy authRequestId from step 1 response)
curl -X POST http://localhost:3000/oauth2/consent \
     -H "Content-Type: application/json" \
     -d '{"username":"alice","password":"password123","approved":true,"clientId":"demo-app","scopes":["read:profile","openid"],"redirectUri":"http://localhost:3000/oauth2/callback"}'

# Step 3: Exchange code for tokens
curl -X POST http://localhost:3000/oauth2/token \
     -H "Content-Type: application/json" \
     -d '{"grant_type":"authorization_code","code":"<code>","client_id":"demo-app","client_secret":"demo-app-secret","redirect_uri":"http://localhost:3000/oauth2/callback"}'

# Step 4: OIDC — get user identity
curl -H "Authorization: Bearer <access_token>" http://localhost:3000/oauth2/userinfo
```

---

## 🛡️ Authorization Models

> All routes below require a JWT. Login first at `POST /jwt/login` and add  
> `Authorization: Bearer <token>` to each request.

### RBAC — Role-Based Access Control (`/authz/rbac`)

```bash
TOKEN="<your-access-token>"

curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/authz/rbac/articles          # all roles
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:3000/authz/rbac/articles  # admin + editor only
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://localhost:3000/authz/rbac/articles/1  # admin only
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/authz/rbac/permissions       # see your permissions
```

### ABAC — Attribute-Based Access Control (`/authz/abac`)

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/authz/abac/documents          # your accessible docs
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/authz/abac/documents/doc-001  # ABAC policy check
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/authz/abac/policies           # view all policies
```

### ACL — Access Control Lists (`/authz/acl`)

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/authz/acl/files              # files in your ACL
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/authz/acl/files/file-001     # access file
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://localhost:3000/authz/acl/files/file-001  # delete (needs permission)
```

### Compare All Models

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/authz/compare
```

---

## Project Structure

```
AuthenticationAndAuthorization/
├── index.js                        ← Main server, wires all routers
├── package.json
└── src/
    ├── shared/
    │   └── userStore.js            ← In-memory "database" with users
    ├── 1-basic-auth/
    │   └── basicAuth.js            ← Basic Authentication
    ├── 2-digest-auth/
    │   └── digestAuth.js           ← Digest Authentication (MD5)
    ├── 3-api-keys/
    │   └── apiKeyAuth.js           ← API Key Authentication
    ├── 4-session-auth/
    │   └── sessionAuth.js          ← Session-Based Authentication
    ├── 5-jwt-auth/
    │   └── jwtAuth.js              ← JWT + Access/Refresh Tokens
    ├── 6-oauth2-oidc/
    │   └── oauth2.js               ← OAuth2 + OpenID Connect
    └── 7-authorization/
        └── authorization.js        ← RBAC, ABAC, ACL
```

---

## Key Concepts Clarified

| Term | What it actually is |
|------|---------------------|
| JWT | A token **format** (not an auth method) |
| Bearer | A token **pattern** — "whoever holds this gets access" |
| OAuth2 | An **authorization framework** (not authentication) |
| OIDC | **Authentication** built on top of OAuth2 |
| SSO | A **user experience pattern** (login once, access many services) |
| SAML | An **identity protocol** (XML-based, common in enterprise) |
| RBAC/ABAC/ACL | **Authorization models** (what you can do, not who you are) |

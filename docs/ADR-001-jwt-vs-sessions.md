# ADR-001: JWT + Refresh Tokens vs Session-Based Authentication

**Status:** Accepted  
**Date:** 2026-06-20  
**Deciders:** Auth & Authorization Demo Project  
**Context:** `/src/4-session-auth/` vs `/src/5-jwt-auth/`

---

## Context

Modern applications need a way to prove a user's identity on every HTTP request after they log in. Two dominant approaches exist: server-side sessions (stateful) and token-based authentication using JWTs (stateless). This ADR documents the trade-offs and explains why most modern APIs choose JWT + refresh tokens, while sessions remain the right choice in specific scenarios.

The force driving this decision is the shift from traditional server-rendered web apps to distributed APIs, mobile clients, and microservices — where sharing session state across servers becomes an operational burden.

---

## Options Considered

### Option A: Session-Based Authentication

The server creates a session record on login and hands the client a session ID cookie. Every subsequent request sends the cookie; the server looks up the session in storage to identify the user.

| Dimension | Assessment |
|-----------|------------|
| Statefulness | Stateful — server must store and look up sessions |
| Scalability | Harder — all servers need access to shared session store |
| Instant revocation | ✅ Yes — delete the session and the user is logged out immediately |
| Storage requirement | Redis / DB for session store |
| Client storage | HTTP-only cookie (XSS-safe by default) |
| CSRF risk | Higher — cookies are sent automatically by browsers |
| Mobile / API friendliness | Low — cookies don't translate naturally to mobile or third-party clients |

**Pros:**
- Immediate logout: delete the session and access stops — no waiting for expiry
- Simple mental model: session ID is opaque, no sensitive data leaks even if intercepted
- Works naturally for traditional server-rendered web apps
- Easier to implement per-device session management

**Cons:**
- Requires a shared session store (usually Redis) for horizontal scaling
- Every authenticated request hits the session store — adds latency and a dependency
- Doesn't work cleanly across domains or for third-party API consumers
- Session store becomes a single point of failure if not replicated

---

### Option B: JWT + Access & Refresh Token Pattern ✅ (chosen)

On login the server issues two tokens: a short-lived **access token** (JWT, 15 min) and a long-lived **refresh token** (7 days). The client sends the access token on API calls; when it expires, it silently exchanges the refresh token for a new access token.

| Dimension | Assessment |
|-----------|------------|
| Statefulness | Stateless — access token is self-contained and verified locally |
| Scalability | ✅ Excellent — no shared state needed across servers |
| Instant revocation | Partial — access token lives until expiry; refresh token can be revoked |
| Storage requirement | Refresh token store only (small, Redis recommended) |
| Client storage | Access token in memory; refresh token in HTTP-only cookie |
| CSRF risk | Lower for access token (not a cookie); managed via SameSite on refresh cookie |
| Mobile / API friendliness | ✅ High — Authorization header works everywhere |

**Pros:**
- Truly stateless for access token verification: no DB call, no cache lookup, no network hop
- Scales horizontally with zero coordination between servers
- Self-contained claims (user ID, role, scopes) reduce DB reads during request handling
- Works across domains, mobile apps, microservices, and third-party API clients
- Short access token TTL (15 min) limits the blast radius of a leaked token

**Cons:**
- Access tokens cannot be instantly revoked — must wait for expiry or maintain a blocklist (re-introduces statefulness)
- More complex to implement correctly (two tokens, two secrets, rotation logic)
- JWT payload is base64-encoded, not encrypted — do not store sensitive data in claims
- Refresh token rotation and revocation need careful implementation to prevent token theft

---

### Option C: Opaque Bearer Tokens (pre-JWT era)

A random string issued on login, stored in a DB, and looked up on every request. Mentioned in the transcript as the approach before JWT.

| Dimension | Assessment |
|-----------|------------|
| Statefulness | Fully stateful — DB lookup required on every request |
| Self-contained | ❌ No embedded information; identity requires a DB call |
| Revocation | ✅ Instant |

**Why not chosen:** Combines the DB overhead of sessions with none of the benefits of JWTs. Superseded by JWT for API-centric systems.

---

## Trade-off Analysis

The core tension is **instant revocation vs. scalability**.

Sessions win on revocation: deleting a session row immediately locks out the user. This matters for high-security systems (banking, healthcare) where you need to terminate access the moment a breach is detected.

JWT wins on scalability and decoupling: a microservice that receives a JWT can verify it with only a public key — no network call to an auth service. At 10K+ RPS this difference is significant.

The **access + refresh token pattern** is a pragmatic middle ground: the short-lived access token (15 min) limits exposure without requiring a central revocation check on every request. The refresh token can be immediately revoked (it's stored server-side), so full logout takes effect within one access token TTL. For most applications this is an acceptable trade-off.

**Storage security matters more than people think.** The transcript's rule — refresh tokens in HTTP-only cookies, never in localStorage — is non-negotiable. localStorage is readable by any JavaScript on the page; a single XSS vulnerability would expose the refresh token and allow an attacker to mint new access tokens indefinitely.

---

## Decision

Use **JWT with the access + refresh token pattern** as the primary authentication mechanism for this project and as the recommended approach for modern REST APIs.

Access tokens (15 min, in-memory on client) handle stateless API authorization. Refresh tokens (7 days, HTTP-only cookie) handle silent renewal. A server-side refresh token store enables revocation on logout.

Session-based authentication is implemented as a parallel demo to illustrate the trade-offs directly, and remains the right choice for traditional server-rendered web applications where horizontal scaling is not a concern.

---

## Consequences

**Becomes easier:**
- Horizontal scaling — add API server instances without coordinating session state
- Microservice auth — services verify JWTs locally without calling a central auth service
- Mobile and third-party API clients — Authorization header works everywhere cookies don't

**Becomes harder:**
- Instant, universal token revocation — requires a blocklist or accepting the TTL window
- Debugging auth issues — need to decode JWTs and trace token lifetimes
- Secret key management — rotating JWT signing keys requires coordinating all services

**Must revisit:**
- If the system handles very high-security data (finance, healthcare), evaluate whether the 15-min revocation window is acceptable or whether a token blocklist / short TTL is needed
- If moving to asymmetric signing (RS256), the public key distribution strategy becomes an architectural concern
- Refresh token rotation (issuing a new refresh token on each use) adds replay protection but requires careful handling of concurrent requests

---

## Action Items

1. [x] Implement session-based auth (`/src/4-session-auth/`) as stateful baseline
2. [x] Implement JWT + access/refresh token auth (`/src/5-jwt-auth/`)
3. [x] Store refresh tokens in HTTP-only cookies (not localStorage)
4. [x] Add refresh token revocation store (in-memory `Set`)
5. [ ] Production upgrade: replace in-memory stores with Redis (TTL-backed)
6. [ ] Production upgrade: switch to RS256 (asymmetric) signing for multi-service deployments
7. [ ] Production upgrade: implement refresh token rotation on each use

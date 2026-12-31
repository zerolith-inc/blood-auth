# Sessions & Cookie Cache

`blood-auth` uses database-backed opaque session tokens by default, paired with an optional short-lived, token-bound AES-256-GCM cookie cache for zero-DB-query read paths.

## 1. Session Tokens & Hashing

- Session tokens are generated with 32 bytes of CSPRNG entropy (`auth.random_token`).
- Only the **SHA-256 hex digest** of the token is stored in `auth_sessions.token_hash`; plaintext tokens are never persisted in the database.
- Clients can authenticate via:
  1. `Authorization: Bearer <token>` header (takes precedence over cookies; immune to browser CSRF).
  2. `X-Api-Key` / `Authorization: ApiKey <key>` (when `api-key` + `LiveApiKeyHook` are enabled).
  3. Session cookie (`__Host-auth.session_token` over HTTPS, or `auth.session_token` when `allow_insecure_http: true` in local dev).

## 2. Token-Bound Encrypted Cookie Cache

When `auth.Config.session_cookie_cache_ttl_ms > 0` (default `300_000` = 5 minutes; set `0` to disable), `blood-auth` also sets `__Host-auth.session_data` containing an AES-256-GCM sealed snapshot of the session and active plugin extension fields.

- **Token binding (AAD)**: The AEAD Associated Authenticated Data includes the SHA-256 digest of the session token. Swapping a `session_data` cookie from another user or session fails AEAD authentication immediately.
- **0-DB-query reads**: `GET /api/auth/session` (and `auth.authenticate_verified_actor(snap, req, true)`) verifies the AEAD tag and TTL without touching the database.
- **Strict DB bypass**: All security-sensitive paths — mutations, session revocations, bans, privilege checks, `StepUp`, `auth.require_signed_in_db`, `auth.require_step_up_db`, and `auth.authenticate_verified_actor(snap, req, false)` — bypass the cookie cache and verify directly against the database.

## 3. Cookie Prefixes & Origin CSRF Defense

- In production (`allow_insecure_http: false`), cookies use the `__Host-` prefix (`Secure; HttpOnly; Path=/; SameSite=Lax`), preventing subdomain cookie injection.
- Every state-changing request (`POST`, `PUT`, `PATCH`, `DELETE`) authenticated by cookies requires an `Origin` header matching `auth.Config.trusted_origins`. Requests with missing or untrusted `Origin` headers fail with `403 csrf_rejected`.
- Requests authenticated via `Authorization: Bearer` bypass cookie CSRF checks because browsers do not attach `Authorization` headers automatically cross-site.

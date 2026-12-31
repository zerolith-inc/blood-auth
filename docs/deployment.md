# Production Deployment Guide

## 1. Master Secret (`BLOOD_AUTH_SECRET`)

`auth.Config.master_secret_hex` defaults to empty and **must** be set to 64 non-zero hexadecimal characters (32 bytes of CSPRNG entropy):

```sh
openssl rand -hex 32
```

Missing, malformed, or all-zero secrets fail closed on startup (`auth.validate_config`), session creation, and HTTP dispatch. `auth.Config.key_epoch` (default `1`) tags AEAD-encrypted fields and cookie cache envelopes with the active key epoch.

## 2. HTTPS, Cookies, and CSRF

- Keep `allow_insecure_http: false` (the default) in production so session and cache cookies enforce the `__Host-` prefix (`Secure; HttpOnly; Path=/; SameSite=Lax`).
- List every frontend origin in `auth.Config.trusted_origins`. Mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) with cookies are rejected unless the `Origin` header matches a trusted origin.
- Set `rp_id` (e.g. `"app.example.com"`) and `rp_origin` (e.g. `"https://app.example.com"`) when `passkey` is enabled.

## 3. Database (PostgreSQL 18 vs SQLite)

`blood-auth` maintains behavioral parity between PostgreSQL 18 (`sql.pg`) and SQLite (`sql.sqlite`):

- **PostgreSQL 18** is recommended for multi-replica production deployments (`sql.pg.Pool.open_url(db_url)` + `sql.pg.Pooled(pool)`).
- **SQLite** works out of the box for single-node deployments, edge services, and local development (`sql.sqlite.Open(path, sql.sqlite.OpenOptions {})`).
- Migrations are recorded with normalized DDL SHA-256 checksums in `auth_migrations` and refuse to proceed if historical migrations were tampered with.

## 4. Encrypted Cookie Cache

When `auth.Config.session_cookie_cache_ttl_ms > 0` (default `300_000`, 5 minutes; set `0` to disable), `blood-auth` issues a short-lived AES-256-GCM cookie (`__Host-auth.session_data`) whose AEAD AAD binds the SHA-256 digest of the session token:

- Read-only session checks (`GET /api/auth/session`) verify the AEAD tag and serve directly in **0 DB queries** (~57 µs end-to-end).
- Security-sensitive operations (mutations, revocations, bans, privilege checks, `StepUp`, and `require_signed_in_db`) strictly bypass the cache and hit the database.

## 5. Custom Mailer, Lifecycle Hooks, and Rate Limiting

- **Mailer (`auth.Mailer`)**: `auth.FileMailer` writes JSONL records for local dev/tests. In production, provide a custom `layer MyMailer: auth.Mailer` calling your transactional email provider over `http.ClientFetch`.
- **Lifecycle Hooks (`auth.AuthHooks`)**: Intercept `before_user_create`, `after_user_create`, `after_session_create`, `before_user_delete`, and `after_user_delete`.
- **Rate Limiting (`auth.RateLimitHook`, `auth.ApiKeyHook`)**: `auth.MemoryRateLimitHook` and `auth.plugins.LiveApiKeyHook` use in-process token buckets (`pkg/ratelimit`). For multi-replica deployments requiring cluster-wide limits, provide custom layers backed by Redis or PostgreSQL.

## 6. Portable / WebAssembly Deployments (No OpenSSL)

Because `pkg/auth` and `pkg/plugins` contain zero FFI and zero `std.Unsafe`, you can deploy without `pkg/openssl`:

1. Omit `auth.openssl` from `package.blood`.
2. Provide `auth.Pbkdf2Hasher` instead of `auth.Argon2idHasher`.
3. Provide platform `crypto.Crypto` and `auth.AsymmetricVerifier` layers (for example, backed by Web Crypto).

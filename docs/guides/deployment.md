# Production Deployment

## 1. Master Secret (`BLOOD_AUTH_SECRET`)

`auth.Config.master_secret_hex` defaults to empty and **must** be set to 64 non-zero hexadecimal characters (32 bytes of CSPRNG entropy):

```sh
openssl rand -hex 32
```

Missing, malformed, or all-zero secrets fail closed on startup (`auth.validate_config`), session creation, and HTTP dispatch. `auth.Config.key_epoch` (default `1`) tags AEAD-encrypted fields and cookie cache envelopes with the active key epoch.

## 2. HTTPS, Cookies, and CSRF

- Keep `allow_insecure_http: false` (the default) in production so session and cache cookies enforce the `__Host-` prefix (`Secure; HttpOnly; Path=/; SameSite=Lax`).
- List every frontend origin in `auth.Config.trusted_origins`. Mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) with cookies are rejected unless `Origin` matches a trusted origin.
- Set `rp_id` and `rp_origin` to your production domain when `passkey` is enabled.

## 3. Database (PostgreSQL 18 vs SQLite)

- **PostgreSQL 18** (`sql.pg.Pool.open_url(db_url)` + `sql.pg.Pooled(pool)`) is recommended for multi-replica production deployments.
- **SQLite** (`sql.sqlite.Open(path, sql.sqlite.OpenOptions {})`) works out of the box for single-node services and local development.
- Migrations record normalized DDL SHA-256 checksums in `auth_migrations` and refuse to proceed if historical migrations were tampered with.

## 4. Encrypted Cookie Cache

When `auth.Config.session_cookie_cache_ttl_ms > 0` (default `300_000`, 5 minutes; set `0` to disable), read-only session checks (`GET /api/auth/session`) verify the token-bound AES-256-GCM cookie cache in **0 DB queries**, while mutations, revocations, bans, `StepUp`, and `require_signed_in_db` always hit the database.

## 5. Custom Mailer, Hooks, and Distributed Rate Limiting

- Replace `auth.FileMailer` with a production `auth.Mailer` layer backed by your transactional email provider.
- Replace `auth.MemoryRateLimitHook` and `auth.plugins.LiveApiKeyHook` with shared-storage layers (e.g., Redis or PostgreSQL) if you run multiple replicas requiring cluster-wide rate-limit counters.

## 6. Portable / WebAssembly Deployments (No OpenSSL)

Because `pkg/auth` and `pkg/plugins` contain zero FFI and zero `std.Unsafe`:

1. Omit `auth.openssl` from `package.blood`.
2. Provide `auth.Pbkdf2Hasher` instead of `auth.Argon2idHasher`.
3. Provide platform `crypto.Crypto` and `auth.AsymmetricVerifier` layers (for example, backed by Web Crypto).

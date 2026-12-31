# Configuration Reference (`auth.Config`)

Provide configuration via `auth.StaticConfig(config)` (or a custom `auth.Settings` layer) and validate on startup with `auth.validate_config(config)?`.

| Field | Type | Default | Description |
|---|---|---|---|
| `base_url` | `str` | `"https://app.example.test"` | Public base URL used to construct OAuth redirect URIs and email callback links |
| `trusted_origins` | `Vec<str>` | `[]` | Allowed `Origin` values for CSRF protection and `return_to` Open Redirect validation |
| `master_secret_hex` | `str` | `""` (**required**) | 64 non-zero hex chars (32 bytes CSPRNG); missing or all-zero fails closed |
| `key_epoch` | `u32` | `1` | Active key epoch tag written into AEAD field-encryption and cookie-cache envelopes |
| `session_ttl_ms` | `i64` | `3_600_000` (1h) | Database session lifetime in milliseconds |
| `session_cookie_cache_ttl_ms` | `i64` | `300_000` (5m) | Encrypted cookie cache TTL in ms; set `0` to disable cookie caching |
| `step_up_max_age_ms` | `i64` | `900_000` (15m) | Validity window for `auth.require_step_up_db` after TOTP or `uv=true` passkey verification |
| `rp_id` | `str` | `"app.example.test"` | WebAuthn Relying Party ID (domain) for `passkey` |
| `rp_origin` | `str` | `"https://app.example.test"` | Expected WebAuthn `clientDataJSON.origin` for `passkey` |
| `mail_outbox_path` | `str` | `""` | JSONL outbox path used by `auth.FileMailer` in dev/tests |
| `hook_log_path` | `str` | `""` | Optional event log path used by `auth.ConfiguredAuthHooks` |
| `trusted_ip_header` | `str` | `""` | Optional proxy header (e.g. `"X-Forwarded-For"`) parsed for `RequestMeta.ip_address` |
| `signup_blocked_domains` | `Vec<str>` | `[]` | Email domains rejected by `auth.ConfiguredAuthHooks` during sign-up |
| `rate_limit_auth_max` | `i64` | `0` (disabled) | Max auth requests per window for `auth.MemoryRateLimitHook` |
| `rate_limit_auth_window_ms` | `i64` | `60_000` (1m) | Rate-limit window in milliseconds |
| `admin_emails` | `Vec<str>` | `[]` | Bootstrap system admin email addresses (`admin` plugin) |
| `admin_user_ids` | `Vec<str>` | `[]` | Bootstrap system admin user IDs (`admin` plugin) |
| `require_email_verification` | `bool` | `false` | Dispatch a verification email via `auth.Mailer` on password sign-up (does not block session issuance on its own) |
| `expose_manifest` | `bool` | `false` | Expose `GET /api/auth/manifest` over HTTP |
| `allow_insecure_http` | `bool` | `false` | Local `http://localhost` development only (relaxes `__Host-` `Secure` cookie prefix) |
| `allow_loopback_http_idp` | `bool` | `false` | Local test IdP flag allowing loopback HTTP in `blood-auth serve` |
| `api_key_prefix` | `str` | `"zrl_"` | Key prefix for `api-key` (`<prefix>ak_<id>_<secret>`) |
| `oauth_providers` | `Vec<OAuthProviderConfig>` | `[]` | Configured OAuth 2.0 / OIDC providers (use `auth.plugins.oauth_*` helpers) |

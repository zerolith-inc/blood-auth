# blood-auth Normative Design Specification

Status: normative

This specification defines the package boundaries, effect and plugin composition contracts, cryptographic and session protocols, declarative database schema IR, HTTP and data contracts for the fourteen official plugins, `AuthManifest` TypeScript SDK code generation, and independent verification harness adapter contracts for `zerolith-inc/blood-auth`.

---

## 1. Package Layout and Dependency Boundaries

The repository is organized as a single Blood workspace (`workspace.blood`, `toolchain: "0.0.26"`) paired with the TypeScript client runtime package (`ts/client`).

| Component | Package / Path | FFI | Responsibilities & Dependency Boundaries |
|---|---|---|---|
| `auth_core` | `auth` (`pkg/auth`) | Forbidden | `User` / `Session` / `Account` / `Verification` models, SHA-256 token digests, AEAD field encryption and cookie cache, CSRF & header-precedence guards, structured `Mailer`, `AuthHooks` & `RateLimitHook` contracts, `Catalog` plugin composition, declarative schema IR & per-plugin migrator, `http.App` mounting & capability guards, `AuthManifest` JSON & TypeScript codegen. Forbidden from depending on `pkg/plugins` or `pkg/openssl`. |
| `auth_plugins` | `auth.plugins` (`pkg/plugins`) | Forbidden | Fourteen official plugins (`email-password`, `oauth`, `magic-link`, `two-factor`, `passkey`, `organization`, `team`, `role`, `api-key`, `sso`, `account`, `email-otp`, `admin`, `anonymous`). Depends exclusively on `pkg/auth` `pub` APIs and official Blood packages (`http`, `sql`, `crypto`, `jwt`, `ratelimit`, `cbor`, `xml`) without accessing `priv` internals of `pkg/auth`. |
| `auth_openssl` | `auth.openssl` (`pkg/openssl`) | `allow_ffi: true` | Capability-free (`caps: []`, zero `std.Unsafe`) C11 bindings to OpenSSL 3.2+ (`libcrypto`) including native RFC 9106 `ARGON2ID` and PKCS#8 NIST P-256 `ES256` signing on Linux and macOS. Provides production `crypto.Crypto` and `auth.openssl.Asymmetric` layers. |
| `auth_cli` | `auth.cli` (`pkg/cli`) | None (root `provide` only) | `blood-auth` CLI (`manifest`, `generate-sql`, `migrate`, `generate-client`, `crypto-probe`, `serve`). |
| `ts_client` | `blood-auth` (`ts/client`) | — | Zero-heavy-dependency `fetch` client transport, `AuthManifest`-driven TypeScript client targets, WebAuthn binary helpers, and reactive session stores for SolidJS (`./solid`) and React (`./react`). |

---

## 2. Effect-Based Plugin Composition and Capability Authorization

### 2.1 `auth.Catalog` Wrapping `layer` and `bundle`

Because Blood intentionally omits `dyn Trait` and environment-capturing stored closures, plugins are implemented as wrapping `layer` definitions over the `auth.Catalog` service and composed statically with `bundle` (or chained `provide` scopes in the CLI).

- The base layer `auth.Core` registers the versioned `core` schema and core endpoints (`GET /api/auth/session`, `POST /api/auth/sign-out`, and optional `GET /api/auth/manifest` when `expose_manifest: true`).
- Each plugin layer `layer <Name>Plugin: auth.Catalog needs { auth.Catalog, ... }` chains its plugin ID, `PluginSchema`, `Vec<PluginEndpoint>`, `ChallengeHandoff` descriptors, `SessionExtColumn` mappings, and HTTP routes onto the inner `auth.Catalog`, handling its own routes and delegating unmatched `route_id`s downstream.
- Inter-plugin dependencies (`team` -> `auth.plugins.OrgService`, `role` -> `auth.plugins.OrgService`, `sso` -> `auth.plugins.OrgService`) and external service dependencies (`magic-link` / `email-otp` / `account` -> `auth.Mailer`, `passkey` / `oauth` -> `auth.AsymmetricVerifier`) are declared in each layer's `needs` clause so missing providers fail at compile time (`missing_provider`).
- Preset bundles in `auth.plugins` (`CoreEpBundle`, `B2bOnlyBundle`, `Full14Bundle`) mount only `/api/auth/*` endpoints and never include demo or test application routes.

### 2.2 Unforgeable Authentication & Authorization Capabilities & Lifecycle Hooks

Constructors for capability proof types (`VerifiedActor`, `SignedInProof`, `StepUpProof`) are `priv` to `pkg/auth` and minted strictly inside authentication guards:

- `auth.ActorContext`: Exposes the verified request `Actor`:
  - `Actor.Anonymous`
  - `Actor.Session { user, session, raw_token, via_cookie, from_cache }` (Cookie-backed requests enforce CSRF validation on state-changing HTTP methods; Bearer sessions do not use cookies)
  - `Actor.ApiKey { key_id, owner_user_id, org_id, scopes }` (authenticated via `X-API-Key`; rejected when `owner_user_id` has `disabled == true`)
- `auth.SignedIn`: Proves a live, database-verified user session (`user.disabled == false`; never satisfied by unverified `pending_2fa` challenges, cached cookies, disabled/banned users, or API keys).
- `auth.StepUp`: Proves a live, database-verified user session (`user.disabled == false` and not impersonated) that completed MFA (`two-factor` TOTP / recovery code or `passkey` with User Verification `uv=true`) within `step_up_max_age_ms` (never satisfied by impersonated sessions or API keys).
- `auth.AuthHooks`: Composable lifecycle service (`before_user_create`, `after_user_create`, `after_session_create`, `before_user_delete`, `after_user_delete`) with default no-op layer `auth.NoAuthHooks`.
- `auth.RateLimitHook`: Composable rate-limiting service (`check(operation, subject_key, now_ms)`) invoked on authentication and challenge endpoints prior to password hashing or mail dispatch, returning `429 rate_limited` on budget exhaustion.
- `auth.Mailer`: Structured transactional mail service `send(msg: MailMessage)` where `MailMessage` carries `kind`, `to`, `token`, pre-assembled `url`, `expires_at_ms`, and typed `MailPayload` (`EmailVerification`, `EmailChangeVerification`, `PasswordReset`, `MagicLink`, `EmailOtp`, `OrganizationInvite`).
- Organization RBAC (`auth.plugins.require_actor_org_permission`): Verifies active membership in `org_id` and evaluates built-in (`owner`, `admin`, `member`) plus per-organization custom roles. When the caller is `Actor.ApiKey`, authorization requires `key.org_id == Some(org_id)` and evaluates the **least-privilege intersection (`key.scopes ∩ owner_member_permissions`)**.

---

## 3. Cryptography, Tokens, Sessions, and CSRF

### 3.1 Cryptographic Abstractions (`PasswordHasher`, `AsymmetricVerifier`, `crypto.Crypto`)

1. **`auth.PasswordHasher` Service**
   - `hash(password: [u8]) -> str fails { auth.CryptoError }`: Produces a PHC string. The default production layer `auth.Argon2idHasher` emits RFC 9106 Argon2id (`$argon2id$v=19$m=65536,t=3,p=4$<b64_salt>$<b64_tag>`, 16-byte CSPRNG salt, 32-byte tag). `auth.Pbkdf2Hasher` (`$pbkdf2-sha256$i=600000$<b64_salt>$<b64_tag>`) is provided for runtimes without Argon2id.
   - `verify(password: [u8], phc: str) -> PasswordVerify fails { auth.CryptoError }`: Constant-time verification returning `Valid`, `NeedsRehash` (when algorithm or cost parameters fall below current floors), or `Invalid`. Passwords exceeding 128 bytes or PHC parameters exceeding DoS ceilings are rejected deterministically.
2. **`auth.AsymmetricVerifier` Service**
   - `verify_es256(pub_key: [u8], msg: [u8], sig: [u8]) -> bool` (NIST P-256 + SHA-256, SEC1 uncompressed/compressed key, DER or P1363 signature)
   - `verify_rs256(n: [u8], e: [u8], msg: [u8], sig: [u8]) -> bool` (RSASSA-PKCS1-v1_5 + SHA-256)
   - `verify_ps256(n: [u8], e: [u8], msg: [u8], sig: [u8]) -> bool` (RSASSA-PSS + SHA-256)
   - `sign_es256_pkcs8(pkcs8_pem: [u8], msg: [u8]) -> [u8; 64] fails { auth.CryptoError }` (NIST P-256 ECDSA + SHA-256 PKCS#8 private-key signing returning 64-byte IEEE P1363 `R || S` for Apple `.p8` `client_secret` JWTs without introducing FFI outside `pkg/openssl`)
   - Ed25519 uses `crypto.Crypto.ed25519_verify`.
3. **Master Secret, Token Hashing, and Field AEAD**
   - `auth.Config.master_secret_hex` defaults to `""` and **must** be configured with 64 valid, non-all-zero hexadecimal characters (32 bytes). Missing, short, non-hex, or all-zero secrets fail closed in `validate_config`, `master_secret_bytes`, session creation, `CatalogApp` HTTP dispatch, and `blood-auth serve`.
   - Session tokens (`ses_tok_...`), API key secrets (`<prefix><id>_<secret>`), magic links, email OTP codes, email verification and email-change tokens, password reset tokens, OAuth `state` and browser-binding hashes, 2FA challenge tokens, 2FA recovery codes, WebAuthn challenges, organization invitation tokens, and SSO domain verification tokens are **never stored in plaintext**; only lowercase 64-character SHA-256 (or HMAC-SHA256 for short 6-digit OTP codes) hex digests are persisted.
   - OAuth `access_token` / `refresh_token`, SSO OIDC `client_secret`, and 2FA TOTP secrets are encrypted with AES-256-GCM (12-byte CSPRNG nonce, `enc:v1:<key_epoch>:<b64url(nonce || ciphertext || tag)>`) using an owner- and purpose-bound AAD (e.g. `blood-auth.totp.v1|<user_id>`) to prevent cross-record ciphertext substitution.

### 3.2 Sessions, Token-Bound Cookie Cache, Precedence, and CSRF

- **Session Cookies**:
  - HTTPS (default): `__Host-auth.session_token` (`HttpOnly; Secure; SameSite=Lax; Path=/`, no `Domain` attribute).
  - Explicit local HTTP development (`allow_insecure_http: true` only): `auth.session_token` (`HttpOnly; SameSite=Lax; Path=/`).
- **Header Precedence (Confused-Deputy Prevention)**:
  - If `X-API-Key` is present, only API-key authentication is attempted; failures return `401` without falling back to `Authorization` or `Cookie`.
  - Else if `Authorization` is present, only Bearer session authentication is attempted; failures return `401` without falling back to `Cookie`.
- **Short-Lived Encrypted Session Cookie Cache (`session_cookie_cache_ttl_ms > 0`, default 300,000 ms = 5 minutes)**:
  - Cookie name: `__Host-auth.session_data` (`auth.session_data` when `allow_insecure_http: true`).
  - Wire format: `v1.<key_epoch>.<base64url_nopad(12B_nonce || ciphertext || 16B_tag)>`.
  - Key derivation: `HMAC-SHA256(master_secret, "blood-auth.session-cache.key.v1|epoch:<key_epoch>")`.
  - **AAD**: `"blood-auth.session-cache.v1|<cookie_name>|<key_epoch>|<session_token_sha256>"`. Stealing `session_data` alone or pairing it with another session's `session_token` always fails AEAD authentication.
  - **Strict Revocation Boundary**: Only non-mutating reads (such as `GET /api/auth/session` without `?fresh=1`) may use an unexpired cache hit. Sign-out, password change/reset, session revocation, account/profile/email mutations, 2FA setup/enable/disable, Passkey registration/deletion, organization/team/role/admin mutations, API-key lifecycle endpoints, and any `StepUp`-guarded route **always bypass the cookie cache and verify live database state**, refreshing or clearing the cache cookie afterward.
- **CSRF Protection**:
  - Cookie-authenticated requests using state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) require an `Origin` header that exactly matches an entry in `trusted_origins` (missing or mismatched `Origin` returns `403 csrf_rejected`). Browser OAuth and SSO OIDC callbacks additionally enforce `__Host-auth.oauth_state` cookie binding (RFC 6749 §10.12; `SameSite=None; Secure; HttpOnly; Path=/` in HTTPS mode strictly when `response_mode == "form_post"`).

---

## 4. Declarative Schema IR, Data Types, and Topological Migrator

### 4.1 Cross-Engine Logical Types

To share identical parameterized SQL queries and `sql.Row` decoders across PostgreSQL 18 and SQLite over `pkg/sql`, the schema IR defines five logical column types:

| Schema IR Type | Blood Type | PostgreSQL Type | SQLite Type | Notes |
|---|---|---|---|---|
| `Id` | `str` | `TEXT` | `TEXT` | Prefixed random identifier (`usr_...`, `ses_...`, `org_...`, `ak_...`) |
| `Text` | `str` | `TEXT` | `TEXT` | UTF-8 string |
| `Int64` | `i64` | `BIGINT` | `INTEGER` | Counters and Unix epoch milliseconds (`*_at_ms`) |
| `Bool` | `bool` | `BOOLEAN` | `INTEGER` | `0`/`1`, decoded uniformly via `sql` |
| `Bytes` | `Vec<u8>` | `BYTEA` | `BLOB` | Raw binary payloads (e.g. WebAuthn COSE public keys) |

### 4.2 Core Tables and Per-Plugin Migration Ledger

- **Migration Ledger**: `auth_migrations (plugin_id TEXT NOT NULL, version BIGINT NOT NULL, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at_ms BIGINT NOT NULL, PRIMARY KEY (plugin_id, version))`
  - Topologically sorts the active plugin dependency DAG (rejecting cycles or missing dependencies) and applies pending `(plugin_id, version)` steps transactionally.
  - Verifies that every previously applied `(plugin_id, version)` matches its normalized DDL SHA-256 `checksum`, failing immediately on tampering or drift.
- **Core Tables (`plugin_id = "core"`, `version = 1` & `version = 2`)**:
  - `auth_users (id TEXT PRIMARY KEY, email TEXT NOT NULL, email_normalized TEXT NOT NULL UNIQUE, email_verified BOOL NOT NULL DEFAULT FALSE, name TEXT NOT NULL, image TEXT, created_at_ms BIGINT NOT NULL, updated_at_ms BIGINT NOT NULL)` plus `version = 2` `disabled BOOL NOT NULL DEFAULT FALSE`. Anonymous and email-less OAuth accounts allocate non-routable internal identifiers (`*@anon.blood-auth.internal` / `*@noemail.blood-auth.internal`) barred from external input, mail dispatch, and email-based auto-linking.
  - `auth_sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE, token_hash TEXT NOT NULL UNIQUE, expires_at_ms BIGINT NOT NULL, ip_address TEXT, user_agent TEXT, mfa_verified_at_ms BIGINT, created_at_ms BIGINT NOT NULL, updated_at_ms BIGINT NOT NULL)` (records `User-Agent` and `trusted_ip_header` when configured).
  - `auth_accounts (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE, provider_id TEXT NOT NULL, account_id TEXT NOT NULL, password_hash TEXT, access_token_enc TEXT, refresh_token_enc TEXT, access_token_expires_at_ms BIGINT, scope TEXT, created_at_ms BIGINT NOT NULL, updated_at_ms BIGINT NOT NULL, UNIQUE(provider_id, account_id))`
  - `auth_verifications (id TEXT PRIMARY KEY, identifier TEXT NOT NULL, kind TEXT NOT NULL, target_id TEXT, token_hash TEXT NOT NULL UNIQUE, payload_json TEXT, expires_at_ms BIGINT NOT NULL, consumed_at_ms BIGINT, created_at_ms BIGINT NOT NULL)`
- **Core Column Extensions**: Plugins extend `auth_users` or `auth_sessions` declaratively via `AlterColumnDef` (`auth_users.two_factor_enabled`, `auth_users.is_admin`, `auth_users.banned_at_ms`, `auth_users.ban_reason`, `auth_users.is_anonymous`, `auth_sessions.org_active_id`, `auth_sessions.team_active_id`, `auth_sessions.impersonated_by`).

---

## 5. Official Fourteen Plugins (`/api/auth/*`)

All endpoints accept and return JSON (except browser OAuth redirect / `form_post` callbacks and SAML HTTP-POST form bindings) and return structured errors `{ "error": { "code": "<snake_case>", "message": "..." } }` with status codes `400`, `401`, `403`, `404`, `405`, `409`, `429`, or `500`.

1. **`email-password`**
   - `POST /email-password/sign-up`: `{ email, password, name }` -> creates User + `credential` Account + Session (sends verification token when `require_email_verification: true`).
   - `POST /email-password/sign-in`: `{ email, password }` -> returns `{ two_factor_required: true, challenge_token }` without issuing a session when `two_factor_enabled` is active; otherwise issues Session + cookies and transparently upgrades `NeedsRehash` password hashes.
   - `POST /email-password/send-verification` & `POST /email-password/verify-email`: single-use verification setting `email_verified = true` (purging pre-verification credentials if reclaiming an unverified pre-registered address).
   - `POST /email-password/forgot-password` & `POST /email-password/reset-password`: single-use token consumption updating the password hash and **revoking all existing sessions for that user**.
   - `POST /email-password/change-password`: live-DB `SignedIn` verification + current password check + rotation of current session and revocation of other sessions.

2. **`oauth`**
   - Supports explicit `mode` (`"oidc"` vs `"oauth2_userinfo"` without downgrade fallback) and seven first-party presets (`google`, `github` with `/user` + `/user/emails` `primary && verified` resolution, `apple` with `response_mode=form_post`, `.p8` PKCS#8 ES256 `client_secret` JWT signing, and initial `user` name JSON, `microsoft` with `{tenantid}` GUID `tid` issuer verification, `discord`, `facebook`, and `x` with Basic client auth and email-less support).
   - `POST /oauth/authorize`: `{ provider, redirect_uri?, scopes?, return_to?, error_return_to? }` -> validates `return_to` / `error_return_to` strictly against single-slash relative paths (`/[^/\\]...`) or exact `trusted_origins` (blocking Open Redirects), persists SHA-256-hashed `state` bound to PKCE `S256` `code_verifier`, OIDC `nonce`, and browser-binding cookie hash; returns `{ authorization_url, state }`.
   - `POST /oauth/link`: `{ provider, redirect_uri?, scopes?, return_to?, error_return_to? }` (`SignedIn`, plus `StepUp` when 2FA is active) -> binds `link_user_id` into AEAD-sealed `StoredOAuthState` to link a secondary provider or upgrade an `anonymous` user in place (`409 Conflict` if already linked to a different user).
   - `POST /oauth/callback` (plus `GET /api/auth/oauth/callback/{provider}` and `POST /api/auth/oauth/callback/{provider}` for `form_post`): single-use `state` consumption, browser state-cookie verification, RFC 6749 form-urlencoded code exchange (`client_secret_post` or `client_secret_basic`) with `code_verifier`, OIDC `id_token` JWS verification (via OIDC Discovery / `jwks_url` or pinned Ed25519 key) checking exact `iss` (or verified Microsoft `{tenantid}`), `aud`, `exp`, and `nonce`, or Bearer `oauth2_userinfo` profile resolution. Automatic linking to an existing email account is **permitted strictly when `email_verified == true`** on both sides (or purges pre-verification state when claiming an unverified account), blocking unverified-email account takeover, hands off to `two-factor` when enabled, and issues `302 Found` when `return_to` was requested (or JSON `200`).

3. **`magic-link`**
   - `POST /magic-link/send`: `{ email, redirect_uri? }` -> returns uniform `200 { sent: true }` to prevent account enumeration and dispatches a single-use token through `auth.Mailer`.
   - `POST /magic-link/verify`: `{ token }` -> atomically consumes the token, marks `email_verified = true`, and issues a session (or hands off to a `two-factor` challenge when enabled).

4. **`two-factor`**
   - Tables: `auth_two_factors (user_id, secret_enc, last_totp_step, enabled_at_ms)`, `auth_recovery_codes (id, user_id, code_hash, used_at_ms)`; extends `auth_users.two_factor_enabled`.
   - `POST /two-factor/setup`: requires `SignedIn` (plus `StepUp` when 2FA is already enabled); stages AES-256-GCM encrypted TOTP secret and 10 hashed recovery codes without overwriting active 2FA credentials until `enable` succeeds, returning `{ secret, otpauth_uri, recovery_codes }` once.
   - `POST /two-factor/enable`: `{ code }` -> verifies initial TOTP code (requiring `StepUp` on re-setup), activates `two_factor_enabled = true`, and records `last_totp_step`.
   - `POST /two-factor/verify-totp`: `{ challenge_token, code }` -> enforces per-challenge (5 attempts) and rolling 5-minute per-user (10 attempts -> `429`) brute-force ceilings, validates RFC 6238 TOTP (`±1` 30s step), **atomically enforces `step > last_totp_step` to reject same-window replay**, and issues an MFA-verified session (`mfa_verified_at_ms = now`).
   - `POST /two-factor/verify-recovery`: `{ challenge_token, recovery_code }` -> atomically consumes one recovery code and issues an MFA-verified session.
   - `POST /two-factor/disable`: requires `SignedIn` + `StepUp`.

5. **`passkey` (WebAuthn)**
   - Table: `auth_passkeys (id, user_id, name, credential_id, public_key_cose, alg, sign_count, backed_up, transports, created_at_ms, last_used_at_ms)`.
   - `POST /passkey/register/options` & `POST /passkey/register/verify`: requires `SignedIn`; consumes single-use challenge, verifies `clientDataJSON` (`type == "webauthn.create"`, exact `origin`, `challenge`), `authenticatorData` (`rpIdHash == SHA256(rp_id)`, `UP` bit), and extracts COSE public keys (`ES256 = -7`, `EdDSA = -8`, `RS256 = -257`).
   - `POST /passkey/authenticate/options` & `POST /passkey/authenticate/verify`: validates `webauthn.get`, `origin`, `challenge`, `rpIdHash`, `UP`, cryptographic signature over `authenticatorData || SHA256(clientDataJSON)`, and **monotonic `sign_count` progression (rejecting cloned authenticators)**; sets `mfa_verified_at_ms = now` (`StepUp`) when `UV` is asserted.
   - `GET /passkey/list` (`SignedIn`) & `POST /passkey/delete` (`SignedIn` + `StepUp`, enforcing the shared last-credential lockout guard).

6. **`organization`**
   - Tables: `auth_organizations`, `auth_members`, `auth_invitations`; extends `auth_sessions.org_active_id`.
   - Endpoints: `POST /organization/create` (registers creator as `owner` and sets active org), `GET /organization/list`, `GET /organization/get`, `POST /organization/update`, `POST /organization/delete` (requires `organization:delete`), `POST /organization/set-active`, `POST /organization/invite`, `GET /organization/invitations`, `POST /organization/cancel-invite`, `POST /organization/resend-invite` (rotates invitation token and dispatches structured `OrganizationInvite` mail), `POST /organization/accept-invite`, `GET /organization/members`, `POST /organization/remove-member` (protects the sole remaining `owner`, enforces owner privilege when removing owners, and cascades team membership and active session state cleanup), and `POST /organization/leave` (protects the sole remaining `owner` of multi-member organizations).

7. **`team`** (depends on `organization`)
   - Tables: `auth_teams`, `auth_team_members`; extends `auth_sessions.team_active_id`.
   - Endpoints: `POST /team/create`, `GET /team/list`, `POST /team/add-member` (**rejects with `403` unless the target user belongs to the same `org_id` in `auth_members`**), `POST /team/remove-member` (verifies `team_id` belongs to `org_id`), `POST /team/set-active`.

8. **`role`** (depends on `organization`, RBAC)
   - Table: `auth_org_roles (id, org_id, name, permissions_json, created_at_ms, UNIQUE(org_id, name))`.
   - Evaluates built-in roles (`owner`, `admin`, `member`) alongside custom organization roles while preventing `admin` users from defining or granting owner-only permissions (`organization:delete` or `*`).
   - Endpoints: `POST /role/create`, `POST /role/update`, `POST /role/assign`, `POST /role/check`.

9. **`api-key`**
   - Table: `auth_api_keys (id, name, key_prefix, key_hash, owner_user_id, org_id, scopes_json, rate_limit_max, rate_limit_window_ms, expires_at_ms, revoked_at_ms, last_used_at_ms, created_at_ms)`.
   - Endpoints: `POST /api-key/create` (returns `<prefix><id>_<secret>` once and stores only the SHA-256 hash of `<secret>`), `GET /api-key/list`, `POST /api-key/revoke`, `POST /api-key/verify` (rejects keys owned by `disabled` users).
   - Keys configured with `rate_limit_max` return `429 rate_limited` when exceeding their window budget.

10. **`sso`** (Enterprise OIDC & SAML 2.0, depends on `organization`)
    - Tables: `auth_sso_providers`, `auth_sso_replay`.
    - Endpoints:
      - `POST /sso/register` (requires org `owner`/`admin`, initializes `domain_verified = false`).
      - `POST /sso/verify-domain` (verifies SHA-256 domain token and sets `domain_verified = true`; **unverified providers are barred from `authorize`, callbacks, and JIT provisioning**).
      - `POST /sso/authorize` (resolves verified SSO provider by email or domain and builds OIDC or SAML 2.0 HTTP-Redirect raw-DEFLATE `AuthnRequest` URL).
      - `POST /sso/oidc/callback` (`GET`/`POST` OIDC `state` + browser cookie + PKCE + `id_token` signature/claims + email-domain match + linked-account / JIT `auth_members` provisioning).
      - `POST /sso/saml/acs` (accepts HTTP-POST Form Binding `SAMLResponse` or JSON; enforces DTD-free XML parsing, unique `ID` attributes, W3C Exclusive XML Canonicalization `xml-exc-c14n#` RSA-SHA256 verification, **XML Signature Wrapping (XSW) structural invariants** requiring a single signed `<Assertion>` whose ID matches `<Reference URI="#...">` and direct-child `<Subject>/<NameID>` extraction outside `<ds:Signature>`, `Destination` / `Recipient` / `Audience` / UTC `NotBefore` & `NotOnOrAfter` window checks, atomic single-use `auth_sso_replay` `AssertionID` consumption, email-domain verification, and linked-account / JIT membership provisioning).

11. **`account`** (Self-Service Session, Profile, Email Change, Linked Accounts & Account Deletion)
    - Endpoints: `GET /account/sessions` (`listSessions`), `POST /account/revoke-session` (`revokeSession`), `POST /account/revoke-other-sessions` (`revokeOtherSessions`), `POST /account/update-profile` (`updateProfile`, refreshing session cookie cache), `POST /account/request-email-change` & `POST /account/verify-email-change` (requires `StepUp` when 2FA is active; sends `EmailChangeVerification` to the new address and revokes other sessions on commit), `GET /account/linked-accounts` (`listAccounts`), `POST /account/unlink-account` (`unlinkAccount` — rejects `409 Conflict` if removing the user's last interactive login credential across `auth_accounts` and `auth_passkeys`), `POST /account/delete-user` (`deleteUser` — requires `StepUp` when 2FA is active, blocks sole remaining `owner` of multi-member organizations, runs `AuthHooks`, and cascades cleanup).

12. **`email-otp`**
    - Table: `auth_email_otps (id, email_normalized, purpose, code_hash, attempts, max_attempts, expires_at_ms, consumed_at_ms, created_at_ms)`.
    - `POST /email-otp/send` & `POST /email-otp/verify`: 6-digit CSPRNG code hashed with `HMAC-SHA256(master_secret, "blood-auth.email-otp.v1|<id>|<email>|<purpose>|<code>")`, permanently invalidated after 5 failed attempts, with 2FA challenge handoff.

13. **`admin`** (System User Administration, Immediate Ban Cutoff & Audited Impersonation)
    - Extends `auth_users.{is_admin, banned_at_ms, ban_reason}` and `auth_sessions.impersonated_by` (`session.plugins.admin.impersonated_by`). Admin status is granted via `is_admin == true`, `admin_user_ids`, or verified `admin_emails` (`email_verified == true`).
    - Endpoints: `GET /admin/users` (`listUsers`), `POST /admin/set-role` (`setRole`), `POST /admin/ban-user` (`banUser` — sets `disabled = true`, `banned_at_ms`, `ban_reason`, deletes all `auth_sessions` and pending challenges, immediately cutting off DB sessions, API keys, and new sign-ins across all plugins), `POST /admin/unban-user` (`unbanUser`), `POST /admin/impersonate` (`impersonate` — bars admin targets and nested impersonation, omits `mfa_verified_at_ms` so `StepUp` is never inherited), `POST /admin/stop-impersonating` (`stopImpersonating` — re-verifies original admin and rotates back to an admin session).

14. **`anonymous`** (Guest Sessions & In-Place Account Upgrade)
    - Extends `auth_users.is_anonymous`.
    - Endpoints: `POST /anonymous/sign-in` (`signIn` — creates guest user with synthetic `@anon.blood-auth.internal` email and `is_anonymous = true`), `POST /anonymous/link-email` (`linkEmail` — upgrades the guest user in place preserving `user.id`, attaches `credential` account, sets `is_anonymous = false`, and rotates session; `POST /oauth/link` similarly upgrades anonymous users via OAuth).

---

## 6. `AuthManifest` and TypeScript SDK Code Generation

Blood exports an `AuthManifest` JSON (`schema_version: 2`; `schema_version: 1` for the initial 10-plugin v0.1 surface) directly from the composed `auth.Catalog` snapshot:

```json
{
  "schema_version": 2,
  "base_path": "/api/auth",
  "plugins": ["email-password", "two-factor", "organization"],
  "session_extensions": {
    "organization": {
      "fields": {
        "active_org_id": { "type": "string", "nullable": true }
      }
    }
  },
  "endpoints": [
    {
      "id": "emailPassword.signIn",
      "namespace": "emailPassword",
      "action": "signIn",
      "method": "POST",
      "path": "/email-password/sign-in",
      "request_fields": [
        { "name": "email", "type": "string", "required": true },
        { "name": "password", "type": "string", "required": true }
      ],
      "response_fields": [
        { "name": "two_factor_required", "type": "boolean", "required": false },
        { "name": "challenge_token", "type": "string", "required": false },
        { "name": "user", "type": "User", "required": false },
        { "name": "session", "type": "Session", "required": false },
        { "name": "token", "type": "string", "required": false }
      ],
      "handoff": {
        "discriminator_field": "two_factor_required",
        "challenge_fields": [{ "name": "challenge_token", "type": "string", "required": true }],
        "success_fields": [
          { "name": "user", "type": "User", "required": true },
          { "name": "session", "type": "Session", "required": true },
          { "name": "token", "type": "string", "required": true }
        ]
      }
    }
  ]
}
```

- `blood-auth generate-client` (`auth.generate_typescript_client`) takes `AuthManifest` as its single source of truth and emits **strictly the namespace methods, discriminated-union challenge handoff return types, and `Session.plugins` fields belonging to enabled plugins**.
- Referencing any disabled plugin namespace or disabled session extension property fails at compile time under `tsc --noEmit`.
- `blood-auth/solid` (`createAuthSolid`) and `blood-auth/react` (`createAuthReact`) provide framework-light reactive session stores with stale-refresh cancellation across `signOut()`.

---

## 7. Independent Verification Harness Adapter Contract

`tools/verify` observes the product strictly from the outside through fixed CLI and HTTP contracts:

1. When `workspace.blood` is absent, `tools/verify` runs all formal models (Lean 4, Z3, Alloy 6, TLA+) and independent reference/mutation negative controls, recording `product: "unassessed"` in `target/evidence/report.json`.
2. When `workspace.blood` is present, `tools/verify` reads the product's public `AuthManifest` (`schema_version: 1` for v0.1 / `full_10`, `schema_version: 2` for v0.2 / `full_14`), runs every check below, and fails closed unless all applicable obligations pass (`product: "verified"`):
   - `blood check`, `blood lint`, `blood test --all-reaching`, `blood test --release --all-reaching`, and static FFI boundary verification confirming zero `allow_ffi` / `ffi` / `extern service` / `std.Unsafe` in `pkg/auth` and `pkg/plugins` and `caps: []` with zero `std.Unsafe` in `pkg/openssl`.
   - `ts/client` checks (`pnpm run check`, `tsc --noEmit`, `oxlint --deny-warnings`, `oxfmt --check`, `fallow dead-code --no-cache`, `vitest run`).
   - External oracle checks against the compiled `blood-auth` binary (`pkg/cli`):
     - `blood-auth crypto-probe`: JSON Lines stdin/stdout oracle verification for PHC Argon2id/PBKDF2, 128-byte password & cost ceilings, AES-256-GCM AAD, Ed25519, ES256 verify & PKCS#8 ES256 sign, RS256, and PS256.
     - `blood-auth manifest` & `blood-auth generate-client` (via `--preset <core_ep|b2b_only|full_14>` or `--plugins <id,...>`): manifest validation and positive/negative TypeScript 7 type surface checks.
     - `blood-auth generate-sql` & `blood-auth migrate`: incremental plugin migrations, checksum tamper detection, and schema parity across SQLite and live ephemeral PostgreSQL 18.
     - `blood-auth serve`: launches a live TCP HTTP server mounting `/api/auth/*` plus reference capability-guarded routes (`/api/app/public`, `/api/app/me`, `/api/app/step-up`, `/api/app/orgs/{org_id}/projects`) and executes positive flows, adversarial negative tests, 12-way single-use token concurrency races, raw database plaintext-token audits, and generated TypeScript SDK end-to-end runs across both SQLite and PostgreSQL 18.

# Plugins & OAuth Presets

All 14 official plugins live in `pkg/plugins` (`auth.plugins`) and compose strictly through the public `auth.Catalog` `layer` + `bundle` API. Inter-plugin dependencies are enforced at **compile time** by Blood's effect system.

## Plugin Catalog

| Plugin ID | Layer (`auth.plugins.*`) | Compile-Time Dependencies | Summary |
|---|---|---|---|
| `email-password` | `EmailPasswordPlugin` | `auth.Core` | Sign-up, sign-in with PHC `NeedsRehash` upgrade & 2FA handoff, email verification, password reset/change with session revocation |
| `oauth` | `OAuthPlugin` | `auth.Core`, `http.ClientFetch` | OAuth 2.0 / OIDC with 7 first-party presets, PKCE `S256`, state cookie binding, Open Redirect guard, `POST /oauth/link` |
| `magic-link` | `MagicLinkPlugin` | `auth.Core` | Enumeration-safe passwordless email sign-in, atomic single-use tokens, 2FA handoff |
| `email-otp` | `EmailOtpPlugin` | `auth.Core` | 6-digit passwordless email OTP (`HMAC-SHA256`), permanent 5-attempt invalidation ceiling, 2FA handoff |
| `two-factor` | `TwoFactorPlugin` | `auth.Core` | Staged AES-256-GCM TOTP (`otpauth://` + 10 single-use hashed recovery codes), RFC 6238 replay watermark, `StepUp` |
| `passkey` | `PasskeyPlugin` | `auth.Core` | WebAuthn registration & authentication (`ES256`, `EdDSA`, `RS256`), monotonic `sign_count` clone detection, `uv=true` `StepUp`, last-credential lockout guard |
| `account` | `AccountPlugin` | `auth.Core` | Active device session list/revoke, profile updates with cookie-cache refresh, verified email change, account unlink with lockout guard, account deletion |
| `anonymous` | `AnonymousPlugin` | `auth.Core` | Guest sessions (`*@anon.blood-auth.internal`) with in-place `link-email` / `oauth/link` upgrade preserving `user.id` |
| `organization` | `OrganizationPlugin` | `auth.Core`, `OrgLive` | Multi-tenant orgs (`create`/`list`/`get`/`update`/`delete`), memberships, invites, sole-owner protection, `active_org_id` |
| `team` | `TeamPlugin` | `OrganizationPlugin`, `OrgLive` | Sub-organization teams with same-org membership invariants and `active_team_id` |
| `role` | `RolePlugin` | `OrganizationPlugin`, `OrgLive` | Built-in (`owner`, `admin`, `member`) and custom per-org RBAC roles with privilege-escalation guards |
| `api-key` | `ApiKeyPlugin` | `auth.Core`, `auth.ApiKeyHook` (provide `LiveApiKeyHook` for live key auth; optional `OrganizationPlugin` + `RolePlugin` for org RBAC intersection) | Prefixed keys (`<prefix>ak_<id>_<secret>`), `scopes ∩ member_permissions` intersection, disabled-owner cutoff, per-key rate limiting |
| `sso` | `SsoPlugin` | `OrganizationPlugin`, `OrgLive`, `http.ClientFetch` | Enterprise OIDC and SAML 2.0 SP (Exclusive C14N RSA-SHA256, XSW defense, `AssertionID` replay table, verified-domain gate, JIT provisioning) |
| `admin` | `AdminPlugin` | `auth.Core` | System user listing, admin role assignment, immediate `ban-user`/`unban-user` cutoff, audited `impersonate`/`stop-impersonating` |

---

## Bundle Recipes

### Consumer / B2C App

```blood
pub bundle B2CBundle = {
    auth.NoApiKeyHook,
    auth.ConfiguredAuthHooks,
    auth.MemoryRateLimitHook,
    auth.Core,
    auth.plugins.EmailPasswordPlugin,
    auth.plugins.OAuthPlugin,
    auth.plugins.TwoFactorPlugin,
    auth.plugins.PasskeyPlugin,
    auth.plugins.AccountPlugin,
}
```

### B2B Multi-Tenant SaaS

Note that `OrganizationPlugin` requires `auth.plugins.OrgLive`; provide `auth.plugins.LiveApiKeyHook` instead of `auth.NoApiKeyHook` to enable live API-key authentication:

```blood
pub bundle B2BBundle = {
    auth.plugins.OrgLive,
    auth.plugins.LiveApiKeyHook,
    auth.ConfiguredAuthHooks,
    auth.MemoryRateLimitHook,
    auth.Core,
    auth.plugins.EmailPasswordPlugin,
    auth.plugins.OAuthPlugin,
    auth.plugins.TwoFactorPlugin,
    auth.plugins.PasskeyPlugin,
    auth.plugins.AccountPlugin,
    auth.plugins.OrganizationPlugin,
    auth.plugins.TeamPlugin,
    auth.plugins.RolePlugin,
    auth.plugins.ApiKeyPlugin,
    auth.plugins.SsoPlugin,
    auth.plugins.AdminPlugin,
}
```

---

## OAuth 2.0 / OIDC Presets

Pass any combination of presets to `auth.Config.oauth_providers`:

| Provider | Helper | Protocol Details |
|---|---|---|
| Google | `auth.plugins.oauth_google(client_id, client_secret)` | OIDC + PKCE `S256` |
| GitHub | `auth.plugins.oauth_github(client_id, client_secret)` | OAuth 2.0 `/user` + `/user/emails` (`primary && verified`) |
| Microsoft | `auth.plugins.oauth_microsoft(client_id, client_secret, tenant)` | OIDC with `{tenantid}` GUID `tid` issuer verification |
| Apple | `auth.plugins.oauth_apple(auth.plugins.AppleOAuthOptions { client_id, team_id, key_id, private_key_pem })` | `response_mode=form_post`, PKCS#8 ES256 `client_secret` JWT signing, initial `user` name extraction |
| Discord | `auth.plugins.oauth_discord(client_id, client_secret)` | OAuth 2.0 UserInfo |
| Facebook | `auth.plugins.oauth_facebook(client_id, client_secret)` | OAuth 2.0 UserInfo |
| X (Twitter) | `auth.plugins.oauth_x(client_id, client_secret)` | `client_secret_basic` + PKCE `S256`, supports email-less accounts |

---

## Protecting Application Routes

Use these helpers inside your `AppRoutes` wrapper layer over `auth.Catalog`:

- **`auth.authenticate_verified_actor(snap, req, allow_cookie_cache)?`**: Resolves either a session or an organization API key into a verified actor proof (`verified.actor()`). Pass `false` to bypass the cookie cache and force a live DB lookup, or `true` to allow the encrypted cookie cache on read-only paths.
- **`auth.require_signed_in_db(snap, req)?`**: Validates a live database session (bypassing cookie cache) and yields an unforgeable `auth.SignedIn` proof.
- **`auth.require_step_up_db(snap, req)?`**: Requires a recent MFA (`two-factor`) or `uv=true` `passkey` verification and yields an `auth.StepUp` proof (impersonated sessions are strictly barred).
- **`auth.plugins.require_actor_org_permission(verified.actor(), org_id, perm)?`**: Verifies organization membership, RBAC permission, and API-key scope intersection (`key.scopes ∩ member_permissions`).

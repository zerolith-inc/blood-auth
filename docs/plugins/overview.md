# Plugins Overview & Bundles

All 14 official plugins live in `pkg/plugins` (`auth.plugins`) and compose strictly through the public `auth.Catalog` `layer` + `bundle` API. Missing service providers (`auth.Mailer`, `auth.AsymmetricVerifier`, `auth.plugins.OrgLive`, `http.ClientFetch`, `tls.Tls`) fail at **compile time**; missing inter-plugin schema dependencies (such as `team`, `role`, or `sso` without `organization`) fail at **migration time** and during CLI `--plugins` resolution.

## Plugin Matrix

| Plugin ID | Layer (`auth.plugins.*`) | Dependencies | Guide |
|---|---|---|---|
| `email-password` | `EmailPasswordPlugin` | `auth.Core` | [Email & Password](../authentication/email-password.md) |
| `oauth` | `OAuthPlugin` | `auth.Core`, `http.ClientFetch`, `tls.Tls` | [OAuth 2.0 / OIDC](../authentication/oauth.md) |
| `magic-link` | `MagicLinkPlugin` | `auth.Core` | [Passwordless](../authentication/passwordless.md) |
| `email-otp` | `EmailOtpPlugin` | `auth.Core` | [Passwordless](../authentication/passwordless.md) |
| `two-factor` | `TwoFactorPlugin` | `auth.Core` | [Two-Factor](two-factor.md) |
| `passkey` | `PasskeyPlugin` | `auth.Core` | [Passkey](passkey.md) |
| `account` | `AccountPlugin` | `auth.Core` | [Account](account.md) |
| `anonymous` | `AnonymousPlugin` | `auth.Core` | [Passwordless](../authentication/passwordless.md) |
| `organization` | `OrganizationPlugin` | `auth.Core`, `OrgLive` | [Organization](organization.md) |
| `team` | `TeamPlugin` | `OrganizationPlugin`, `OrgLive` | [Organization](organization.md) |
| `role` | `RolePlugin` | `OrganizationPlugin`, `OrgLive` | [Organization](organization.md) |
| `api-key` | `ApiKeyPlugin` | `auth.Core`, `auth.ApiKeyHook` (provide `LiveApiKeyHook` for live key auth; optional `OrganizationPlugin` + `RolePlugin` for org RBAC intersection) | [API Key](api-key.md) |
| `sso` | `SsoPlugin` | `OrganizationPlugin`, `OrgLive`, `http.ClientFetch`, `tls.Tls` | [Enterprise SSO](sso.md) |
| `admin` | `AdminPlugin` | `auth.Core` | [Admin](admin.md) |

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

## Protecting Application Routes

Use these helpers inside your `AppRoutes` wrapper layer over `auth.Catalog`:

- **`auth.authenticate_verified_actor(snap, req, allow_cookie_cache)?`**: Resolves either a session or an organization API key into a verified actor proof (`verified.actor()`). Pass `false` to bypass the cookie cache and force a live DB lookup, or `true` to allow the encrypted cookie cache on read-only paths.
- **`auth.require_signed_in_db(snap, req)?`**: Validates a live database session (bypassing cookie cache) and yields an unforgeable `auth.SignedIn` proof.
- **`auth.require_step_up_db(snap, req)?`**: Requires a recent MFA (`two-factor`) or `uv=true` `passkey` verification and yields an `auth.StepUp` proof (impersonated sessions are strictly barred).
- **`auth.plugins.require_actor_org_permission(verified.actor(), org_id, perm)?`**: Verifies organization membership, RBAC permission, and API-key scope intersection (`key.scopes ∩ member_permissions`).

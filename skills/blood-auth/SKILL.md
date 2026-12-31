---
name: blood-auth
description: Install, configure, and integrate blood-auth into Blood (0.0.29+) backend applications and TypeScript, SolidJS, or React frontends. Use when adding authentication, sessions, OAuth 2.0/OIDC, passkeys, 2FA, multi-tenant organizations, RBAC, API keys, SSO/SAML, or generating a typed auth client with blood-auth.
---

# blood-auth Integration Guide

`blood-auth` is a UI-less, full-stack authentication and authorization framework for the official Blood stack (`pkg/http`, `pkg/sql`, `pkg/crypto`) with declarative PostgreSQL 18 / SQLite migrations and a manifest-generated TypeScript SDK (`blood-auth` on npm).

## 1. Add Blood Packages (`0.0.29+`)

### Existing Blood HTTP + SQL project

If your `package.blood` (or `workspace.blood`) already declares `http`, `sql`, and their `grants`, add `blood-auth` with three `blood pkg add` commands:

```sh
blood pkg add github:zerolith-inc/blood-auth@v0.2.1 --path pkg/auth --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:zerolith-inc/blood-auth@v0.2.1 --path pkg/plugins --name auth.plugins --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:zerolith-inc/blood-auth@v0.2.1 --path pkg/openssl --name auth.openssl --allow-ffi
```

- `--name auth.plugins` and `--name auth.openssl` are required because Blood does not support package aliases and checks that the name matches `package.blood`.
- Omit `auth.openssl` if targeting WebAssembly or an environment without OpenSSL 3.2+; supply `auth.Pbkdf2Hasher` and your own `crypto.Crypto` / `auth.AsymmetricVerifier` layers instead.

### New Blood project (`blood new my_app`)

A fresh Blood `0.0.29+` package needs `http`, `sql`, a database driver (`sql.sqlite` or `sql.pg`), `tls` (when using outbound `http.ClientFetch` or `sql.pg`), and transitive `grants` (with `source: .Blood`). Put the following in `package.blood` (or `grants` in `workspace.blood`) and run `blood pkg lock`:

```blood
Package {
    name: "my_app"
    version: "0.1.0"
    entry: "my_app.main"
    deps: [
        Dep { name: "crypto", source: .Blood }
        Dep { name: "http", source: .Blood, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
        Dep { name: "sql", source: .Blood, caps: [.Clock] }
        Dep { name: "sql.sqlite", source: .Blood, caps: [.Clock, .Fs, .Random, .Stdio] }
        // Or for PostgreSQL 18:
        // Dep { name: "sql.pg", source: .Blood, caps: [.Clock, .Fs, .Net, .Random] }
        Dep { name: "tls", source: .Blood, caps: [.Fs] }
        Dep { name: "auth", source: .Git { url: "https://github.com/zerolith-inc/blood-auth.git", tag: "v0.2.1", path: "pkg/auth" }, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
        Dep { name: "auth.plugins", source: .Git { url: "https://github.com/zerolith-inc/blood-auth.git", tag: "v0.2.1", path: "pkg/plugins" }, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
        Dep { name: "auth.openssl", source: .Git { url: "https://github.com/zerolith-inc/blood-auth.git", tag: "v0.2.1", path: "pkg/openssl" }, allow_ffi: true }
    ]
    grants: [
        Grant { via: ["http", "schedule"], source: .Blood, caps: [.Clock] }
        Grant { via: ["http", "tls.io"], source: .Blood, caps: [.Fs, .Net] }
        Grant { via: ["sql.sqlite", "bsqlite"], source: .Blood, caps: [.Clock, .Fs, .Random, .Stdio] }
        // If using sql.pg instead of sql.sqlite:
        // Grant { via: ["sql.pg", "pg"], source: .Blood, caps: [.Clock, .Fs, .Net, .Random] }
    ]
}
```

Then run:

```sh
blood pkg lock
blood check
```

> **Note on OpenSSL 3.2+**: `auth.openssl` links system `libcrypto` (OpenSSL 3.2+ for native Argon2id and PKCS#8 ES256). On Linux install `libssl-dev` / `openssl-devel`; on macOS install `openssl@3` via Homebrew. On NixOS, Blood's external-package FFI sandbox restricts C headers outside `/usr/include` unless compiled inside a workspace member.

## 2. Select Plugins & Compose a `bundle`

All 14 official plugins are wrapping Blood `layer`s over `auth.Catalog`. Missing service providers (`auth.Mailer`, `auth.AsymmetricVerifier`, `auth.plugins.OrgLive`, `http.ClientFetch`, `tls.Tls`) fail at compile time; missing inter-plugin schema dependencies (such as `team`, `role`, or `sso` without `organization`) fail at migration time and in CLI `--plugins` resolution.

| Plugin ID | Layer (`auth.plugins.*`) | Requires | Notes |
|---|---|---|---|
| `email-password` | `EmailPasswordPlugin` | `auth.Core` | Sign-up, sign-in, email verify, password reset/change |
| `oauth` | `OAuthPlugin` | `auth.Core`, `http.ClientFetch`, `tls.Tls` | 7 presets: `oauth_google`, `oauth_github`, `oauth_microsoft`, `oauth_apple`, `oauth_discord`, `oauth_facebook`, `oauth_x` |
| `magic-link` | `MagicLinkPlugin` | `auth.Core` | Passwordless email sign-in |
| `email-otp` | `EmailOtpPlugin` | `auth.Core` | 6-digit email OTP (5-attempt ceiling) |
| `two-factor` | `TwoFactorPlugin` | `auth.Core` | TOTP + 10 recovery codes + `StepUp` |
| `passkey` | `PasskeyPlugin` | `auth.Core` | WebAuthn (`ES256`, `EdDSA`, `RS256`) + `StepUp` |
| `account` | `AccountPlugin` | `auth.Core` | Sessions list/revoke, profile, email change, linked accounts, delete |
| `anonymous` | `AnonymousPlugin` | `auth.Core` | Guest sessions + in-place `link-email` / `oauth/link` upgrade |
| `organization` | `OrganizationPlugin` | `auth.Core`, `OrgLive` | Multi-tenant orgs, members, invites, `active_org_id` |
| `team` | `TeamPlugin` | `OrganizationPlugin`, `OrgLive` | Sub-org teams, `active_team_id` |
| `role` | `RolePlugin` | `OrganizationPlugin`, `OrgLive` | Built-in + custom org RBAC roles |
| `api-key` | `ApiKeyPlugin` | `auth.Core`, `auth.ApiKeyHook` | Scoped API keys with per-key rate limiting (provide `LiveApiKeyHook` for live auth; intersects org RBAC when `organization` + `role` are enabled) |
| `sso` | `SsoPlugin` | `OrganizationPlugin`, `OrgLive`, `http.ClientFetch`, `tls.Tls` | Enterprise OIDC & SAML 2.0 SP |
| `admin` | `AdminPlugin` | `auth.Core` | User list, roles, ban/unban, audited impersonation |

### Common Bundle Recipes

- **Consumer / B2C (`email-password`, `oauth`, `two-factor`, `passkey`, `account`)**:
  Use `auth.NoApiKeyHook`, `auth.ConfiguredAuthHooks` (or `auth.NoAuthHooks`), `auth.MemoryRateLimitHook`, `auth.Core`, and the selected plugin layers. Provide `tls.Unaudited` when `http.ClientFetch` is used.
- **B2B SaaS (adds `organization`, `team`, `role`, `api-key`, `sso`)**:
  Include `auth.plugins.OrgLive` (required by `OrganizationPlugin` and its dependents) and provide `auth.plugins.LiveApiKeyHook` instead of `auth.NoApiKeyHook` to enable live API-key authentication.

## 3. Wire the Blood Backend

1. **Generate a 32-byte master secret** (64 non-zero hex chars — required; missing or all-zero secrets fail closed):
   ```sh
   export BLOOD_AUTH_SECRET="$(openssl rand -hex 32)"
   ```
2. **Implement `auth.Mailer`** (log to stderr in dev, call your transactional email API in prod) and **`OpenSslAsymmetric`** (bridges `auth.openssl.Asymmetric` to `auth.AsymmetricVerifier`).
3. **Mount protected app routes** by wrapping `auth.Catalog` in an `AppRoutes` layer:
   - Require signed-in user: `let signed_in = auth.require_signed_in_db(snap, req)?` and `provide { auth.ProvidedSignedIn(signed_in) } { ... }`
   - Require fresh MFA / passkey `uv=true`: `let step_up = auth.require_step_up_db(snap, req)?`
   - Require organization RBAC permission: `let verified = auth.authenticate_verified_actor(snap, req, false)?` then `auth.plugins.require_actor_org_permission(verified.actor(), org_id, "billing:write")?`
4. **Run migrations on startup** (or via CLI):
   ```blood
   let _ = auth.run_migrations(auth.Catalog.schemas(), .Sqlite, auth.now_ms())?
   // Or .Postgres when using sql.pg.Pooled(pool)
   ```
5. **Local HTTP development**: Set `allow_insecure_http: true` in `auth.Config` only for `http://localhost:...` development. Never set it in production.

## 4. Generate SQL & Plugin-Exact TypeScript SDK

Build the `blood-auth` CLI from a clone of `zerolith-inc/blood-auth`:

```sh
git clone --branch v0.2.1 https://github.com/zerolith-inc/blood-auth.git /tmp/blood-auth
mkdir -p ./target
(cd /tmp/blood-auth && blood build --release pkg/cli -o "$OLDPWD/target/blood-auth")

# 1. Inspect or apply database migrations
./target/blood-auth generate-sql --plugins email-password,oauth,two-factor,passkey,account --dialect postgres > schema.sql
./target/blood-auth migrate --plugins email-password,oauth,two-factor,passkey,account --db postgres://postgres@localhost:5432/app

# 2. Generate a plugin-exact TypeScript client
./target/blood-auth generate-client --plugins email-password,oauth,two-factor,passkey,account --out ./src/auth-client.ts
```

Install the zero-dependency TypeScript runtime in the frontend:

```sh
pnpm add blood-auth
```

Use the generated client (calling a disabled plugin is a `tsc` compile error):

```ts
import { createAuthClient } from "./auth-client.js";
import { createAuthSolid } from "blood-auth/solid";
import { createAuthReact } from "blood-auth/react";

export const auth = createAuthClient({
  baseUrl: "https://app.example.com/api/auth",
});

export const session = createAuthSolid(auth); // or createAuthReact(auth)
```

## 5. Verification Checklist Before Finishing

- `BLOOD_AUTH_SECRET` is 64 non-zero hex characters (`openssl rand -hex 32`), never hardcoded in production.
- `trusted_origins` includes every frontend origin that sends credentialed `POST`/`PUT`/`PATCH`/`DELETE` requests.
- `rp_id` and `rp_origin` match the deployed domain when `passkey` is enabled.
- `blood check && blood test` pass cleanly in the Blood backend.
- `tsc --noEmit` passes in the TypeScript frontend against the regenerated `auth-client.ts`.

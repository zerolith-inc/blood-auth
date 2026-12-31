# blood-auth Documentation

Complete user documentation for `blood-auth` — a UI-less, full-stack authentication and authorization framework for Blood (`0.0.29+`) with declarative PostgreSQL 18 / SQLite migrations and a manifest-generated TypeScript SDK.

## Getting Started

- [Installation](installation.md) — Add `blood-auth` via `blood pkg add`, configure `package.blood` & `grants`, install the TypeScript runtime, or add the coding agent skill.
- [Basic Usage](basic-usage.md) — Compose a Blood auth server, protect `/api/*` routes with `auth.SignedIn`, run migrations, and connect SolidJS or React.

## Concepts

- [Sessions & Cookie Cache](concepts/sessions.md) — DB sessions, SHA-256 token hashing, token-bound AES-256-GCM cookie cache (`0 DB queries`), `__Host-` cookies, and `Origin` CSRF defense.
- [Database & Migrations](concepts/database.md) — PostgreSQL 18 & SQLite parity, declarative Schema IR, topological per-plugin migrations, and `auth_migrations` tamper detection.
- [TypeScript Client](concepts/client.md) — `AuthManifest` (`schema_version: 2`), plugin-exact codegen, error handling, WebAuthn helpers, and SolidJS / React reactive stores.
- [Mailer, Hooks & Rate Limiting](concepts/hooks-and-mail.md) — Structured `auth.Mailer`, lifecycle `auth.AuthHooks`, `auth.RateLimitHook`, and `auth.ApiKeyHook`.
- [Security Model](concepts/security.md) — Zero-FFI core/plugin isolation, Argon2id / PBKDF2 PHC rehash upgrades, AEAD AAD binding, and unforgeable capability proofs.

## Authentication

- [Email & Password](authentication/email-password.md) — Sign-up, sign-in, email verification, password reset/change, and 2FA challenge handoff.
- [OAuth 2.0 / OIDC](authentication/oauth.md) — 7 first-party presets (Google, GitHub, Microsoft, Apple, Discord, Facebook, X), PKCE `S256`, `302` redirects, and secondary account linking.
- [Passwordless & Anonymous](authentication/passwordless.md) — Magic Link, 6-digit Email OTP, and Anonymous guest sessions with in-place account upgrades.

## Plugins

- [Plugins Overview & Bundles](plugins/overview.md) — All 14 official plugins, compile-time dependencies, and B2C / B2B `bundle` recipes.
- [Two-Factor Auth (`two-factor`)](plugins/two-factor.md) — TOTP setup, 10 single-use recovery codes, RFC 6238 replay watermark, and `StepUp`.
- [Passkey (`passkey`)](plugins/passkey.md) — WebAuthn registration/authentication, `sign_count` clone detection, and `uv=true` `StepUp`.
- [Account Self-Service (`account`)](plugins/account.md) — Active device sessions, profile updates, verified email change, account unlinking, and deletion.
- [Organizations, Teams & RBAC (`organization`, `team`, `role`)](plugins/organization.md) — Multi-tenant organizations, invitations, sub-org teams, and custom RBAC roles.
- [API Keys (`api-key`)](plugins/api-key.md) — Prefixed keys, `scopes ∩ member_permissions` intersection, and per-key rate limiting.
- [Enterprise SSO (`sso`)](plugins/sso.md) — OIDC and SAML 2.0 SP with Exclusive C14N, XSW defense, verified-domain gate, and JIT provisioning.
- [Admin (`admin`)](plugins/admin.md) — User listing, admin roles, immediate ban cutoff, and audited impersonation.
- [Custom Plugins](plugins/custom-plugins.md) — Authoring third-party plugins with the exact same `auth.Catalog` `layer` API.

## Reference & Guides

- [Configuration Reference (`auth.Config`)](reference/configuration.md) — Every `auth.Config` field, type, default value, and behavior.
- [CLI Reference (`blood-auth`)](reference/cli.md) — `manifest`, `generate-sql`, `migrate`, `generate-client`, `serve`, and `crypto-probe`.
- [Production Deployment](guides/deployment.md) — Master secrets, HTTPS/CSRF, PostgreSQL 18, scaling rate limiters/mailers, and portable WebAssembly setups.
- [Architecture & Protocol Spec](../DESIGN.md) — Normative protocol, cryptography, and verification contracts.

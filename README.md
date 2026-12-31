# blood-auth

Full-stack, UI-less authentication and authorization framework for the official Blood stack (`pkg/http`, `pkg/sql`, `pkg/crypto`) with declarative PostgreSQL 18 / SQLite migrations, 14 composable plugins, and a zero-dependency manifest-generated TypeScript SDK.

- **Zero-FFI Core & Plugins**: `pkg/auth` and `pkg/plugins` contain zero FFI and zero `std.Unsafe`. OpenSSL 3.2+ (`libcrypto`, RFC 9106 Argon2id, PKCS#8 ES256) is isolated in `pkg/openssl`, keeping the core portable to WebAssembly / Web Crypto (`auth.Pbkdf2Hasher`).
- **Compile-Time Composition & Unforgeable Capabilities**: Plugins wrap `auth.Catalog` via Blood `layer` + `bundle`. Missing dependencies fail at compile time, and protected handlers receive unforgeable capability proofs (`auth.SignedIn`, `auth.StepUp`).
- **Plugin-Exact TypeScript SDK**: Zero runtime dependencies (~2.1 KB gzipped) with SolidJS (`blood-auth/solid`) and React (`blood-auth/react`) stores. Calling a disabled plugin or reading a disabled session extension is a `tsc` compile error.
- **Native Footprint**: Compiles to a single ~5.6 MiB native server binary (`examples/quickstart`) with ~11 ms cold start, ~13.5 MiB idle RSS, and a token-bound AES-256-GCM cookie cache for 0-DB-query session reads.

---

## Install

### 1. Blood Backend (`blood pkg add`, Blood `0.0.29+`)

If your project already uses `http` and `sql` (with their `grants`), add the three `blood-auth` packages directly:

```sh
blood pkg add github:zerolith-inc/blood-auth@v0.2.0 --path pkg/auth --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:zerolith-inc/blood-auth@v0.2.0 --path pkg/plugins --name auth.plugins --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:zerolith-inc/blood-auth@v0.2.0 --path pkg/openssl --name auth.openssl --allow-ffi
```

> Starting from a brand-new `blood new my_app` project? Copy the ready-to-run `package.blood` (including `http`, `sql`, `tls`, and `grants`) from [docs/installation.md](docs/installation.md).

### 2. TypeScript Frontend SDK

```sh
pnpm add blood-auth
```

### 3. Coding Agent Skill (Claude Code, Codex, Cursor, Antigravity)

```sh
npx skills add zerolith-inc/blood-auth
```

Skill source: [skills/blood-auth/SKILL.md](skills/blood-auth/SKILL.md).

---

## Quickstart

Run the bundled example server locally:

```sh
git clone https://github.com/zerolith-inc/blood-auth.git
cd blood-auth
BLOOD_AUTH_SECRET="$(openssl rand -hex 32)" blood run examples/quickstart
```

Or follow [docs/basic-usage.md](docs/basic-usage.md) to compose your own plugin `bundle`, guard `/api/*` routes with `auth.SignedIn` / `auth.StepUp`, run migrations, and generate your typed TypeScript client.

---

## Documentation

Browse the full Markdown documentation in [docs/](docs/README.md):

- **Getting Started**: [Installation](docs/installation.md) · [Basic Usage](docs/basic-usage.md)
- **Concepts**: [Sessions & Cookie Cache](docs/concepts/sessions.md) · [Database & Migrations](docs/concepts/database.md) · [TypeScript Client](docs/concepts/client.md) · [Mailer, Hooks & Rate Limiting](docs/concepts/hooks-and-mail.md) · [Security Model](docs/concepts/security.md)
- **Authentication**: [Email & Password](docs/authentication/email-password.md) · [OAuth 2.0 / OIDC (7 Presets)](docs/authentication/oauth.md) · [Passwordless & Anonymous](docs/authentication/passwordless.md)
- **Plugins (14 Official)**: [Overview & Bundles](docs/plugins/overview.md) · [Two-Factor](docs/plugins/two-factor.md) · [Passkey](docs/plugins/passkey.md) · [Account](docs/plugins/account.md) · [Organization, Team & Role](docs/plugins/organization.md) · [API Key](docs/plugins/api-key.md) · [Enterprise SSO](docs/plugins/sso.md) · [Admin](docs/plugins/admin.md) · [Custom Plugins](docs/plugins/custom-plugins.md)
- **Reference & Guides**: [Configuration (`auth.Config`)](docs/reference/configuration.md) · [CLI (`blood-auth`)](docs/reference/cli.md) · [Production Deployment](docs/guides/deployment.md) · [Architecture Spec (`DESIGN.md`)](DESIGN.md)

---

## Packages

| Package | Path | FFI | Description |
|---|---|---|---|
| `auth` | `pkg/auth` | Forbidden | Core models, SHA-256/HMAC hashing, AEAD encryption & cookie cache, CSRF guards, `Mailer`, `AuthHooks`, `RateLimitHook`, `Catalog`, schema IR & migrator, `AuthManifest` & TS codegen |
| `auth.plugins` | `pkg/plugins` | Forbidden | 14 official plugins and 7 OAuth presets built strictly on public `auth` APIs |
| `auth.openssl` | `pkg/openssl` | `allow_ffi: true` | Capability-free C11 OpenSSL 3.2+ backend (`crypto.Crypto`, native Argon2id, `ES256` verify & PKCS#8 sign, `RS256`, `PS256`) on Linux and macOS |
| `auth.cli` | `pkg/cli` | Composition root | `blood-auth` CLI (`manifest`, `generate-sql`, `migrate`, `generate-client`, `serve`, `crypto-probe`) |
| `blood-auth` | `ts/client` | — | Zero-dependency fetch transport, WebAuthn helpers, and SolidJS (`./solid`) / React (`./react`) stores |

## Verification & Formal Proofs

Every invariant (`V0`–`V6`) is pinned in [.ael/system.k](.ael/system.k) and verified against Lean 4, Z3, Alloy 6, TLA+ TLC, independent cryptographic/protocol reference oracles, mutation negative controls, and live PostgreSQL 18 + SQLite + TypeScript 7 E2E suites:

```sh
nix develop --no-update-lock-file -c tools/verify quick
nix develop --no-update-lock-file -c tools/verify all
nix develop --no-update-lock-file -c tools/verify stress
```

## License

[MIT](LICENSE)

# blood-auth

Full-stack, UI-less authentication and authorization framework for the official Blood stack (`pkg/http`, `pkg/sql`, `pkg/crypto`) with declarative PostgreSQL 18 / SQLite migrations, 14 composable plugins, and a zero-dependency manifest-generated TypeScript SDK.

| Metric | Measured Result |
|---|---|
| **Auth server binary** (`examples/quickstart`, stripped release) | **6.15 MiB** (HTTP + SQLite + Argon2id + 2FA + Passkey) |
| **Full 14-plugin CLI + server binary** (`pkg/cli`, stripped release) | **11.77 MiB** (all 14 plugins + PostgreSQL 18 + SQLite) |
| **Cold start to first HTTP response** (incl. SQLite migration) | **11.2 ms** median |
| **Memory footprint (RSS)** | **13.5 MiB** idle / **13.9 MiB** after 10k requests |
| **Cookie-cache session check** (`GET /api/auth/session`, **0 DB queries**) | **57 µs** p50 / **124 µs** p99 (**16.4k req/s**, 1 client) |
| **DB-backed protected route** (`GET /api/me`, SQLite + SHA-256) | **62 µs** p50 / **107 µs** p99 (**15.1k req/s**, 1 client) |
| **TypeScript SDK (`blood-auth`)** | **0 runtime deps**, **6.4 KB** raw (**2.1 KB** gzipped) |
| **Core & plugin FFI surface** (`pkg/auth`, `pkg/plugins`) | **0 FFI / 0 `std.Unsafe`** (verified mechanically) |

*Measured on Linux x86-64 (Intel Core i5-12400, Blood `0.0.26`). See [docs/benchmarks.md](docs/benchmarks.md) for methodology and reproduction commands.*

---

## Install

### 1. Blood Backend (`blood pkg add`)

If your project already uses `http` and `sql` (with their standard `grants`), add the three `blood-auth` packages directly:

```sh
blood pkg add github:zerolith-inc/blood-auth@v0.2.0 --path pkg/auth --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:zerolith-inc/blood-auth@v0.2.0 --path pkg/plugins --name auth.plugins --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:zerolith-inc/blood-auth@v0.2.0 --path pkg/openssl --name auth.openssl --allow-ffi
```

> Starting from a brand-new `blood new my_app` project? Copy the ready-to-run `package.blood` (including `http`, `sql`, and transitive `grants`) from [docs/getting-started.md](docs/getting-started.md).
> Targeting WebAssembly or a runtime without OpenSSL 3.2+? Omit `auth.openssl` and provide `auth.Pbkdf2Hasher` instead.

### 2. TypeScript Frontend SDK

```sh
pnpm add blood-auth
```

### 3. Coding Agent Skill (Claude Code, Codex, Cursor, Antigravity)

Install the bundled integration skill so your coding agent can wire `package.blood`, `grants`, plugin bundles, protected routes, migrations, and the generated TypeScript client automatically:

```sh
npx skills add zerolith-inc/blood-auth
```

Skill source: [skills/blood-auth/SKILL.md](skills/blood-auth/SKILL.md).

---

## Quickstart

### 1. Run the Example Server Locally

```sh
git clone https://github.com/zerolith-inc/blood-auth.git
cd blood-auth
BLOOD_AUTH_SECRET="$(openssl rand -hex 32)" blood run examples/quickstart
```

### 2. Compose Your Own Blood Backend

Select only the plugins you need via Blood `layer` + `bundle`. Missing inter-plugin dependencies (such as `team`, `role`, or `sso` without `organization`) or missing services (`auth.Mailer`, `auth.AsymmetricVerifier`) fail at **compile time**.

```blood
namespace app

pub layer LogMailer: auth.Mailer needs { std.sys.Stdio } {
    fn send(msg: auth.MailMessage) fails { auth.Error } {
        std.sys.Stdio.eprintln("[mailer:${msg.kind()}] to=${msg.to} url=${msg.url()}")
    }
}

pub layer OpenSslAsymmetric: auth.AsymmetricVerifier needs { auth.openssl.Asymmetric } {
    fn verify_es256(pub_key: [u8], msg: [u8], sig: [u8]) -> bool {
        auth.openssl.Asymmetric.verify_es256(pub_key, msg, sig)
    }
    fn verify_rs256(n: [u8], e: [u8], msg: [u8], sig: [u8]) -> bool {
        auth.openssl.Asymmetric.verify_rs256(n, e, msg, sig)
    }
    fn verify_ps256(n: [u8], e: [u8], msg: [u8], sig: [u8]) -> bool {
        auth.openssl.Asymmetric.verify_ps256(n, e, msg, sig)
    }
    fn sign_es256_pkcs8(pkcs8_pem: [u8], msg: [u8]) -> [u8; 64] fails { auth.CryptoError } {
        match try auth.openssl.Asymmetric.sign_es256_pkcs8(pkcs8_pem, msg) {
            .Ok(sig) => sig,
            .Err(_) => fail auth.CryptoError.Backend,
        }
    }
}

pub bundle AuthBundle = {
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

priv fn serve_app() needs {
    std.sys.Env,
    std.sys.Fs,
    std.sys.Stdio,
    std.sys.Net,
    std.sys.Dns,
    std.sys.Poll,
    std.sys.Clock,
    std.sys.Random,
    std.sys.TlsRoots,
    auth.PasswordHasher,
    auth.AsymmetricVerifier,
    crypto.Crypto,
} fails { auth.Error } {
    let config = auth.Config {
        base_url: "https://app.example.com",
        trusted_origins: ["https://app.example.com"],
        master_secret_hex: std.os.env("BLOOD_AUTH_SECRET") ?? "",
        rp_id: "app.example.com",
        rp_origin: "https://app.example.com",
        oauth_providers: [
            auth.plugins.oauth_google(
                std.os.env("GOOGLE_CLIENT_ID") ?? "",
                std.os.env("GOOGLE_CLIENT_SECRET") ?? "",
            ),
            auth.plugins.oauth_github(
                std.os.env("GITHUB_CLIENT_ID") ?? "",
                std.os.env("GITHUB_CLIENT_SECRET") ?? "",
            ),
        ],
    }
    auth.validate_config(config)?
    let ok: Option<()> = try {
        provide {
            LogMailer,
            auth.StaticConfig(config),
            http.DnsLookup,
            http.ClientFetch(http.ClientFetchConfig {}),
            sql.sqlite.Open("app.sqlite", sql.sqlite.OpenOptions {}),
            AuthBundle,
            auth.CatalogApp,
        } {
            let _ = auth.run_migrations(auth.Catalog.schemas(), .Sqlite, auth.now_ms())?
            http.serve(3000)?
        }
    }
    if ok.is_none() { fail auth.Error.Internal }
}

pub fn main() -> u8 {
    provide {
        std.sys.Host,
        auth.openssl.Sys,
        auth.openssl.Live,
        OpenSslAsymmetric,
        auth.Argon2idHasher,
    } {
        if (try serve_app()).is_ok() { 0u8 } else { 1u8 }
    }
}
```

See [examples/quickstart/main.blood](examples/quickstart/main.blood) for a complete runnable server with a `SignedIn`-protected `/api/me` route and automated test.

### 3. Migrate & Generate a Plugin-Exact TypeScript Client

```sh
# Build the CLI binary
blood build --release pkg/cli -o ./target/blood-auth

# Generate SQL DDL (postgres or sqlite)
./target/blood-auth generate-sql --plugins email-password,oauth,two-factor,passkey,account --dialect postgres > schema.sql

# Apply topological per-plugin migrations directly to PostgreSQL 18 or SQLite
./target/blood-auth migrate --plugins email-password,oauth,two-factor,passkey,account --db postgres://postgres@localhost:5432/app

# Generate a TypeScript client typed strictly to your enabled plugins
./target/blood-auth generate-client --plugins email-password,oauth,two-factor,passkey,account --out ./src/auth-client.ts
```

### 4. Use from TypeScript, SolidJS, or React

Calling a disabled plugin or reading a disabled session extension is a **compile-time `tsc` error**:

```ts
import { createAuthClient } from "./auth-client.js";
import { createAuthSolid } from "blood-auth/solid";
import { createAuthReact } from "blood-auth/react";

export const auth = createAuthClient({
  baseUrl: "https://app.example.com/api/auth",
});

const res = await auth.emailPassword.signIn({
  email: "ada@example.com",
  password: "correct-horse-battery-staple",
});

if (res.two_factor_required) {
  await auth.twoFactor.verifyTotp({
    challenge_token: res.challenge_token,
    code: "123456",
  });
}

// Reactive stores for SolidJS or React (useSyncExternalStore-compatible)
export const solidSession = createAuthSolid(auth);
export const reactSession = createAuthReact(auth);
```

---

## Documentation

| Guide | What it covers |
|---|---|
| [Getting Started](docs/getting-started.md) | Step-by-step setup from `blood new`, `package.blood` & `grants`, SQLite / PostgreSQL 18, protected routes, and SDK codegen |
| [Plugins & OAuth Presets](docs/plugins.md) | All 14 official plugins, 7 OAuth presets, inter-plugin dependencies, and B2C / B2B bundle recipes |
| [Production Deployment](docs/deployment.md) | Master secrets, PostgreSQL 18, encrypted cookie cache, custom `Mailer` / hooks / rate limiters, and WASM / non-OpenSSL setups |
| [Benchmarks & Footprint](docs/benchmarks.md) | Binary sizes, TS bundle footprint, cold start, RSS memory, and live HTTP latency measurements with reproduction scripts |
| [Coding Agent Skill](skills/blood-auth/SKILL.md) | Machine-readable integration skill (`npx skills add zerolith-inc/blood-auth`) |
| [Architecture & Protocol Spec](DESIGN.md) | Normative protocol, cryptography, migration, and SDK manifest contracts |

---

## Why blood-auth

- **Zero-FFI Core & Plugins**: `pkg/auth` and `pkg/plugins` contain zero FFI and zero `std.Unsafe`. OpenSSL 3.2+ (`libcrypto`, RFC 9106 Argon2id, PKCS#8 ES256) is isolated in `pkg/openssl` (`caps: []`), keeping the core portable to WebAssembly / Web Crypto (`auth.Pbkdf2Hasher`).
- **Compile-Time Composition & Unforgeable Capabilities**: Plugins wrap `auth.Catalog` via `layer` + `bundle`. Guarded handlers receive unforgeable capability proofs (`auth.ActorContext`, `auth.SignedIn`, `auth.StepUp`).
- **Token-Bound Encrypted Cookie Cache**: Session and verification tokens store only SHA-256 / HMAC-SHA256 digests in the DB. An optional 5-minute AES-256-GCM cookie cache (`__Host-auth.session_data`) binds the session token hash in AEAD AAD for **0-DB-query** reads while strictly bypassing cache on mutations, revocations, bans, privilege changes, and `StepUp`.
- **PostgreSQL 18 & SQLite Parity**: Declarative schema IR + topological per-plugin migrations with normalized DDL SHA-256 checksums in `auth_migrations`.
- **Public Plugin Parity**: All 14 official plugins live in a separate package using only the public `pkg/auth` API available to third-party authors.

## Packages

| Package | Path | FFI | Description |
|---|---|---|---|
| `auth` | `pkg/auth` | Forbidden | Core models, SHA-256/HMAC hashing, AEAD field encryption & cookie cache, CSRF guards, `Mailer`, `AuthHooks`, `RateLimitHook`, `Catalog`, schema IR & migrator, `AuthManifest` & TS codegen |
| `auth.plugins` | `pkg/plugins` | Forbidden | 14 official plugins and 7 OAuth presets built strictly on public `auth` APIs |
| `auth.openssl` | `pkg/openssl` | `allow_ffi: true` | Capability-free C11 OpenSSL 3.2+ backend (`crypto.Crypto`, native Argon2id, `ES256` verify & PKCS#8 sign, `RS256`, `PS256`) on Linux and macOS |
| `auth.cli` | `pkg/cli` | Composition root | `blood-auth` CLI (`manifest`, `generate-sql`, `migrate`, `generate-client`, `serve`, `crypto-probe`) |
| `blood-auth` | `ts/client` | — | Zero-dependency fetch transport, WebAuthn helpers, and SolidJS (`./solid`) / React (`./react`) stores |

## 14 Official Plugins

- **Authentication**: `email-password`, `oauth` (7 presets: Google, GitHub, Microsoft, Apple, Discord, Facebook, X), `magic-link`, `email-otp`, `two-factor` (TOTP + recovery codes), `passkey` (WebAuthn), `anonymous`
- **Account & Administration**: `account` (sessions, profile, verified email change, account linking, deletion), `admin` (user management, immediate ban cutoff, audited impersonation)
- **Multi-Tenant B2B & Enterprise**: `organization`, `team`, `role` (RBAC), `api-key` (scoped + rate-limited), `sso` (enterprise OIDC & SAML 2.0 SP)

See [docs/plugins.md](docs/plugins.md) for the full plugin matrix, compile-time dependencies, OAuth preset helpers, and B2C / B2B bundle recipes.

---

## Verification & Formal Proofs

Every invariant (`V0`–`V6`) is pinned in [.ael/system.k](.ael/system.k) and verified against formal models (Lean 4, Z3, Alloy 6, TLA+ TLC), independent cryptographic/protocol reference oracles, mutation negative controls, and live PostgreSQL 18 + SQLite + TypeScript 7 E2E suites:

```sh
nix develop --no-update-lock-file -c tools/verify quick   # AEL, formal proofs, mutation negative controls
nix develop --no-update-lock-file -c tools/verify all     # Full TLC, PostgreSQL 18 + SQLite, TS 7 & live HTTP E2E
nix develop --no-update-lock-file -c tools/verify stress  # Expanded property, race, and crypto boundary fuzzing
```

See [AGENTS.md](AGENTS.md) and [DESIGN.md](DESIGN.md) for verification rules and invariant details.

## License

[MIT](LICENSE)

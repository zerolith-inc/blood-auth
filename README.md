# blood-auth

[![BloodPkg](https://bloodpkg.org/badge/zerolith-inc/blood-auth.svg)](https://bloodpkg.org/pkg/zerolith-inc/blood-auth/)

Full-stack, UI-less authentication and authorization framework for the official Blood stack (`pkg/http`, `pkg/sql`, `pkg/crypto`) with declarative PostgreSQL / SQLite migrations and a manifest-driven TypeScript SDK.

`blood-auth` keeps its core minimal and composes all authentication, account self-service, system administration, and B2B authorization features—including first-party email/password—through the exact same public wrapping-layer plugin API (`auth.Catalog` `layer` + `bundle`) available to third-party authors.

Normative protocol and architecture contracts live in [DESIGN.md](DESIGN.md), contribution and verification rules in [AGENTS.md](AGENTS.md), and architecture/verifier bindings in [.ael/system.k](.ael/system.k).

## Key Features

- **Zero-FFI Core & Plugins**: `pkg/auth` (`auth`) and `pkg/plugins` (`auth.plugins`) contain zero FFI and zero `std.Unsafe`. Native OpenSSL 3.2+ (`libcrypto`), RFC 9106 Argon2id, and PKCS#8 ES256 signing bindings are isolated in `pkg/openssl` (`auth.openssl`, `caps: []`), keeping the core and plugins portable to alternative runtimes (such as WebAssembly / Web Crypto with `auth.Pbkdf2Hasher`).
- **Compile-Time Plugin Composition & Unforgeable Capabilities**: Plugins implement `layer <Plugin>: auth.Catalog needs { auth.Catalog, ... }` and compose via `bundle`. Missing inter-plugin dependencies (e.g. `team`, `role`, or `sso` without `organization`) or missing external services (`auth.Mailer`, `auth.AuthHooks`, `auth.RateLimitHook`, `auth.AsymmetricVerifier`) fail at compile time. Guarded handlers receive unforgeable capability proofs (`auth.ActorContext`, `auth.SignedIn`, `auth.StepUp`).
- **First-Party OAuth 2.0 & OIDC Presets**: Built-in presets for `google`, `github` (`/user` + `/user/emails` `primary && verified` resolution), `microsoft` (`{tenantid}` GUID `tid` issuer verification), `apple` (`response_mode=form_post`, `.p8` PKCS#8 ES256 `client_secret` JWT signing, and initial `user` name extraction), `discord`, `facebook`, and `x` (`client_secret_basic` and email-less account support), with Open Redirect-validated `302` browser redirects (`return_to` / `error_return_to`) and authenticated secondary account linking (`POST /oauth/link`).
- **Typed Mailer, Lifecycle Hooks & Rate Limiting**: `auth.Mailer` dispatches structured `auth.MailMessage` / `auth.MailPayload` variants carrying pre-assembled callback URLs and user/organization context. `auth.AuthHooks` (`before_user_create`, `after_user_create`, `after_session_create`, `before_user_delete`, `after_user_delete`) and `auth.RateLimitHook` (`auth.MemoryRateLimitHook`) compose cleanly via Blood `layer`s.
- **DB Sessions + Token-Bound Encrypted Cookie Cache**: Opaque bearer/cookie session tokens and single-use verification secrets store only SHA-256 or master-secret HMAC-SHA256 hex digests in the database. An optional short-lived AES-256-GCM cookie cache (`__Host-auth.session_data`, default 5-minute TTL) binds the session token's SHA-256 digest in its AEAD AAD to eliminate read-path DB lookups while strictly bypassing cache on mutations, revocations, bans, privilege changes, and `StepUp` checks.
- **Single-Query PostgreSQL 18 & SQLite Parity**: Plugins declare tables and `ColumnPatch` extensions in a declarative schema IR. A topological per-plugin migrator records normalized DDL SHA-256 checksums in `auth_migrations` and rejects tampered histories.
- **Plugin-Exact TypeScript SDK**: Blood exports an `AuthManifest` (`schema_version: 2`) JSON describing only the active plugins, endpoints, challenge handoffs, and session extension fields. Codegen produces a typed TypeScript client where calling disabled plugins or accessing disabled session extensions is a compile-time `tsc` error, paired with thin SolidJS and React reactive session stores.

## Packages

| Package | Path | FFI | Description |
|---|---|---|---|
| `auth` | `pkg/auth` | Forbidden | Core models, SHA-256/HMAC token hashing, AEAD field encryption & cookie cache, CSRF & header-precedence guards, typed `Mailer`, `AuthHooks`, `RateLimitHook`, `Catalog` composition, schema IR & migrator, `AuthManifest` & TypeScript codegen |
| `auth.plugins` | `pkg/plugins` | Forbidden | 14 official plugins and 7 OAuth presets built exclusively on public `auth` APIs (`email-password`, `oauth`, `magic-link`, `two-factor`, `passkey`, `organization`, `team`, `role`, `api-key`, `sso`, `account`, `email-otp`, `admin`, `anonymous`) |
| `auth.openssl` | `pkg/openssl` | `allow_ffi: true` | Capability-free C11 OpenSSL 3.2+ backend providing `crypto.Crypto` (with native Argon2id) and `auth.openssl.Asymmetric` (`ES256` verify & PKCS#8 sign, `RS256`, `PS256`) on Linux and macOS |
| `auth.cli` | `pkg/cli` | Composition root | `blood-auth` CLI (`manifest`, `generate-sql`, `migrate`, `generate-client`, `serve`, `crypto-probe`) |
| `blood-auth` | `ts/client` | — | Fetch transport, WebAuthn binary helpers, and reactive session stores for SolidJS (`./solid`) and React (`./react`) |

## Official Plugins

| Plugin ID | Capabilities |
|---|---|
| `email-password` | Sign-up, sign-in (with automatic PHC `NeedsRehash` upgrade and 2FA challenge handoff), email verification, password reset/change with full session revocation |
| `oauth` | OAuth 2.0 / OIDC with 7 first-party presets (`google`, `github`, `microsoft`, `apple`, `discord`, `facebook`, `x`), PKCE `S256`, `__Host-auth.oauth_state` cookie binding, `302` `return_to` Open Redirect defense, and `POST /oauth/link` |
| `magic-link` | Enumeration-safe passwordless email sign-in with structured `MailPayload.MagicLink` URLs, atomic single-use token consumption, and 2FA handoff |
| `two-factor` | Staged AES-256-GCM TOTP setup (`otpauth://` URI + 10 single-use hashed recovery codes), RFC 6238 watermark replay defense, per-challenge/per-user attempt caps, and `StepUp` enforcement |
| `passkey` | WebAuthn registration and authentication (`ES256`, `EdDSA`, `RS256`), `rpIdHash` & `origin` checks, monotonic `sign_count` clone detection, `uv=true` `StepUp` elevation, and shared last-credential lockout defense |
| `organization` | Multi-tenant organizations (`create`, `list`, `get`, `update`, `delete`), memberships, invitations (`invite`, `invitations`, `resend-invite`, `cancel-invite`, `accept-invite`), sole-owner `remove-member` / `leave` protection, and `session.plugins.organization.active_org_id` |
| `team` | Sub-organization teams enforcing same-organization membership invariants and `active_team_id` session state |
| `role` | Built-in (`owner`, `admin`, `member`) and per-organization custom RBAC roles with privilege-escalation guards |
| `api-key` | Prefixed API keys (`<prefix>ak_<id>_<secret>`), SHA-256 secret storage, `key.scopes ∩ member_permissions` least-privilege intersection, disabled-owner cutoff, and per-key token-bucket rate limiting |
| `sso` | Enterprise OIDC and SAML 2.0 SP (`AuthnRequest` HTTP-Redirect DEFLATE, Exclusive XML C14N RSA-SHA256 verification, XSW structural defenses, `AssertionID` replay table, verified-domain gate, and JIT org provisioning) |
| `account` | Self-service active device session listing (`ip_address`, `user_agent`, `current`) and selective revocation, profile updates with cookie-cache refresh, verified email change, linked account listing/unlinking with last-credential lockout defense, and account deletion |
| `email-otp` | 6-digit passwordless email OTP hashed via master-secret `HMAC-SHA256`, permanent 5-attempt invalidation ceiling, and 2FA challenge handoff |
| `admin` | System user listing, admin role assignment, `ban-user` / `unban-user` with immediate cutoff across DB sessions, API keys, and logins, and audited `impersonate` / `stop-impersonating` (`session.plugins.admin.impersonated_by`, barred from `StepUp` and admin escalation) |
| `anonymous` | Zero-friction guest sessions (`*@anon.blood-auth.internal`) with in-place `link-email` (and `oauth/link`) account upgrades preserving `user.id` |

## Quickstart

### 1. Compose a Blood Backend

Generate a 32-byte (64-hex-character) master secret (for example, `openssl rand -hex 32`) and provide your `auth.Config`, typed `auth.Mailer`, hooks, database, and selected plugin bundle (see [examples/quickstart](examples/quickstart/main.blood) for a complete runnable server with a `SignedIn`-protected `/api/me` route):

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

Run the bundled quickstart server directly from the workspace:

```sh
BLOOD_AUTH_SECRET="$(openssl rand -hex 32)" blood run examples/quickstart
```

Wrap `auth.Catalog` with your own protected application routes using `auth.authenticate_verified_actor`, `auth.require_signed_in_db`, `auth.require_step_up_db`, and `auth.plugins.require_actor_org_permission`.

### 2. Run Migrations & Generate the TypeScript Client

Build the `blood-auth` CLI binary and pass `--plugins <comma-separated-ids>` for custom compositions or `--preset <core_ep|b2b_only|full_14>` for standard bundles:

```sh
# Build the CLI binary
blood build --release pkg/cli -o ./target/blood-auth

# Generate SQL DDL (postgres or sqlite)
./target/blood-auth generate-sql --plugins email-password,oauth,two-factor,passkey,account --dialect postgres > schema.sql

# Apply topological per-plugin migrations directly to PostgreSQL or SQLite
./target/blood-auth migrate --plugins email-password,oauth,two-factor,passkey,account --db postgres://postgres@localhost:5432/app

# Generate a plugin-exact TypeScript client (creates parent directories if needed)
./target/blood-auth generate-client --plugins email-password,oauth,two-factor,passkey,account --out ./src/auth-client.ts
```

### 3. Consume from TypeScript, SolidJS, or React

Install the client runtime (`pnpm add blood-auth`) and import your generated client:

```ts
import { createAuthClient } from "./auth-client.js";
import { createAuthSolid } from "blood-auth/solid";
import { createAuthReact } from "blood-auth/react";

export const auth = createAuthClient({
  baseUrl: "https://app.example.com/api/auth",
});

// Sign in (automatically typed as a discriminated union when `two-factor` is enabled)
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

// Manage active device sessions & profile via the `account` plugin
const { sessions } = await auth.account.listSessions();
await auth.account.revokeOtherSessions();

// Framework-agnostic reactive stores
export const solidSession = createAuthSolid(auth);
export const reactSession = createAuthReact(auth); // compatible with React.useSyncExternalStore
```

## Verification & Formal Proofs

Development and verification use Nix flakes on Linux x86-64:

```sh
nix develop --no-update-lock-file -c tools/verify quick
nix develop --no-update-lock-file -c tools/verify all
nix develop --no-update-lock-file -c tools/verify stress
```

| Suite | Coverage |
|---|---|
| `quick` | AEL strict architecture/taint validation (`ael check --strict`), pin & PR-boundary ledger (`tools/evidence`), `actionlint`, `shellcheck`, formal proofs (Lean 4, Z3, Alloy 6), and positive + mutation negative-control verifiers |
| `all` | Everything in `quick` plus TLA+ (`TLC`) concurrent session/cache/single-use-token model checking, live PostgreSQL 18 + SQLite differential migration checks, TypeScript 7 positive/negative codegen checks, and full live HTTP + SDK end-to-end tests against the compiled Blood server |
| `stress` | Expands property generation budgets, concurrent token-consumption race schedules, and cryptographic boundary fuzzing |

Evidence reports are written to `target/evidence/report.json` and `target/evidence/obligations.json`.

### Pinned Invariants (`V0`–`V6`)

| ID | Invariant | Formal Models & Independent Oracles |
|---|---|---|
| `V0` `evidence_integrity` | Pinned verifiers, mandatory mutation detection, spec/product PR separation | AEL (`ael check --strict`), `tools/evidence` |
| `V1` `crypto_and_secrets` | Zero plaintext tokens in DB (SHA-256 / HMAC-SHA256), PHC rehash detection, AES-256-GCM owner AAD binding, ES256 PKCS#8 signing, FFI isolation | Z3 (`TokenSecurity.smt2`), Python `cryptography` RFC oracle (`verification/crypto`) |
| `V2` `session_cache_and_csrf` | `__Host-` session cookies, 5-min token-bound encrypted cookie cache with strict DB bypass on mutations, `Origin` CSRF, `AuthHooks` & `RateLimitHook`, atomic single-use tokens | TLA+ TLC (`SessionLifecycle.tla`), race & CSRF verifier (`verification/session`) |
| `V3` `authn_protocols` | `email-password`, `oauth` 7 presets (`oidc` & `oauth2_userinfo`, Open Redirect guard, Apple `form_post`/ES256, Microsoft `{tenantid}`, `oauth/link`), `magic-link`, `email-otp` 5-attempt ceiling, `account` lockout guard, `anonymous` in-place upgrade, `two-factor`, `passkey` | Cryptographic ceremony oracle (`verification/protocols`) |
| `V4` `multitenant_rbac_and_enterprise` | `organization` lifecycle & sole-owner guards, `team` / `role` tenant isolation, `api-key` `scopes ∩ member_perms` & disabled-owner cutoff, `sso` verified-domain gate & SAML 2.0 XSW defense, `admin` ban cutoff & audited impersonation | Lean 4 (`Capabilities.lean`), Alloy 6 (`MultiTenantRbac.als`), XSW & tenancy verifier (`verification/tenancy`) |
| `V5` `schema_and_migrations` | Declarative schema IR, topological per-plugin migrations, DDL checksum tamper refusal, PostgreSQL 18 / SQLite behavioral parity | Lean 4 (`MigrationOrder.lean`), PostgreSQL 18 & SQLite differential verifier (`verification/schema`) |
| `V6` `sdk_and_codegen` | `AuthManifest` (`schema_version: 2`) single source of truth, enabled-plugin-only TypeScript client & session extension types, SolidJS / React store sync | TypeScript 7 (`tsc --noEmit`) positive/negative surface & live E2E verifier (`verification/sdk`) |

## Documented Constraints (v0.2)

- **Required Master Secret**: `auth.Config.master_secret_hex` defaults to empty and must be configured with 64 non-zero hexadecimal characters (32 bytes of CSPRNG entropy). Missing, malformed, or all-zero secrets fail closed on startup, session creation, and HTTP dispatch.
- **OpenSSL 3.2+ for Native Argon2id & PKCS#8 ES256**: `pkg/openssl` (`auth.openssl`) requires OpenSSL 3.2 or newer on Linux and macOS for native `EVP_KDF` `ARGON2ID` and PKCS#8 ECDSA P-256 signing. Environments without native OpenSSL can supply `auth.Pbkdf2Hasher` alongside alternative `crypto.Crypto` and `auth.AsymmetricVerifier` layers without modifying `pkg/auth` or `pkg/plugins`.
- **In-Memory Rate Limiters**: `auth.MemoryRateLimitHook` and `auth.plugins.LiveApiKeyHook` track token buckets in process memory via `pkg/ratelimit`. Multi-replica deployments that require cluster-wide rate-limit counters can provide custom `auth.RateLimitHook` and `auth.ApiKeyHook` layers backed by shared storage.
- **Transactional Mail Delivery**: `auth.FileMailer` appends structured JSONL records to a local outbox path for local development and automated testing; production deployments should provide an `auth.Mailer` layer integrated with their transactional email provider.

## License

[MIT](LICENSE)

# Getting Started with blood-auth

This guide walks through installing `blood-auth` in a Blood `0.0.26+` application, wiring protected routes, running declarative database migrations, and generating a plugin-exact TypeScript client.

## Prerequisites

- **Blood `0.0.26+`** (`blood -V`)
- **OpenSSL 3.2+** (`libcrypto` dev headers — `libssl-dev` on Debian/Ubuntu, `openssl-devel` on Fedora, `openssl@3` on macOS) when using `auth.openssl` for native Argon2id and PKCS#8 ES256.
  - Environments without OpenSSL (e.g. WebAssembly) can omit `auth.openssl` and provide `auth.Pbkdf2Hasher` alongside a custom `crypto.Crypto` and `auth.AsymmetricVerifier`.
- **Node.js + pnpm** (optional, for the TypeScript client runtime `blood-auth`).

---

## 1. Install the Blood Packages

### Option A: Add to an Existing Blood HTTP + SQL Project

If your `package.blood` (or `workspace.blood`) already declares `http`, `sql`, and their transitive `grants`, run:

```sh
blood pkg add github:zerolith-inc/blood-auth@v0.2.0 --path pkg/auth --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:zerolith-inc/blood-auth@v0.2.0 --path pkg/plugins --name auth.plugins --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:zerolith-inc/blood-auth@v0.2.0 --path pkg/openssl --name auth.openssl --allow-ffi
```

Why three packages?
- `auth` (`pkg/auth`) and `auth.plugins` (`pkg/plugins`) have **zero FFI and zero `std.Unsafe`**, keeping core and plugin logic portable across native and WebAssembly targets.
- `auth.openssl` (`pkg/openssl`) isolates native OpenSSL 3.2+ C bindings behind `allow_ffi: true` and `caps: []`.

### Option B: Start a Brand-New Blood Project

Create a project with `blood new`:

```sh
blood new my_app
cd my_app
```

Replace `package.blood` with the starter manifest below (switch `sql.sqlite` to `sql.pg` for PostgreSQL 18):

```blood
Package {
    name: "my_app"
    version: "0.1.0"
    entry: "my_app.main"
    deps: [
        Dep { name: "crypto", source: .Blood }
        Dep { name: "http", source: .Blood, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
        Dep { name: "sql", source: .Blood, caps: [.Clock] }
        Dep { name: "sql.sqlite", source: .Blood, caps: [.Clock, .Fs, .Stdio] }
        Dep { name: "auth", source: .Git { url: "https://github.com/zerolith-inc/blood-auth.git", tag: "v0.2.0", path: "pkg/auth" }, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
        Dep { name: "auth.plugins", source: .Git { url: "https://github.com/zerolith-inc/blood-auth.git", tag: "v0.2.0", path: "pkg/plugins" }, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
        Dep { name: "auth.openssl", source: .Git { url: "https://github.com/zerolith-inc/blood-auth.git", tag: "v0.2.0", path: "pkg/openssl" }, allow_ffi: true }
    ]
    grants: [
        Grant { via: ["http", "schedule"], caps: [.Clock] }
        Grant { via: ["http", "tls"], caps: [.Fs] }
        Grant { via: ["http", "tls.io"], caps: [.Fs, .Net] }
        Grant { via: ["sql.sqlite", "bsqlite"], caps: [.Clock, .Fs, .Stdio] }
    ]
}
```

For **PostgreSQL 18**, replace `sql.sqlite` and its grant with:

```blood
// in deps:
Dep { name: "sql.pg", source: .Blood, caps: [.Clock, .Fs, .Net, .Random] }

// in grants:
Grant { via: ["sql.pg", "pg"], caps: [.Clock, .Fs, .Net, .Random] }
```

Lock and verify dependencies:

```sh
blood pkg lock
blood check
```

> **NixOS note**: Blood `0.0.26`'s external-package FFI sandbox rejects C `#include` paths outside `/usr/include` (such as `/nix/store/.../include/openssl`). On NixOS, either build from a workspace checkout (`nix develop`) or target a non-FFI crypto layer.

---

## 2. Wire Your Server and Protected Routes

Generate a 32-byte master secret (64 hex characters):

```sh
export BLOOD_AUTH_SECRET="$(openssl rand -hex 32)"
```

Wrap `auth.Catalog` in an `AppRoutes` layer so handlers receive unforgeable capability proofs (`auth.SignedIn`, `auth.StepUp`). In `dispatch`, authenticate the request and provide the proof to your handler:

```blood
fn dispatch(snap: auth.CatalogSnapshot, route_id: u32, req: http.Request) -> Option<http.Response> fails { auth.Error } {
    if route_id == auth.route_key(.Get, "/api/me") {
        let signed_in = auth.require_signed_in_db(snap, req)?
        let resp = provide { auth.ProvidedSignedIn(signed_in) } { handle_me() }
        return .Some(resp)
    }
    auth.Catalog.dispatch(snap, route_id, req)?
}
```

See [examples/quickstart/main.blood](../examples/quickstart/main.blood) for the complete runnable server (`ProfileResponse`, `AppRoutes`, `LogMailer`, `OpenSslAsymmetric`, SQLite auto-migration, and an end-to-end `test` block).

---

## 3. Run Migrations and Generate the TypeScript SDK

Build the `blood-auth` CLI binary from a clone of the `blood-auth` repository (run `blood build` from inside the clone and pass an absolute output path):

```sh
git clone --branch v0.2.0 https://github.com/zerolith-inc/blood-auth.git /tmp/blood-auth
mkdir -p ./target
(cd /tmp/blood-auth && blood build --release pkg/cli -o "$OLDPWD/target/blood-auth")
```

Available CLI commands:

| Command | Purpose |
|---|---|
| `blood-auth manifest --plugins ...` | Print canonical `AuthManifest` (`schema_version: 2`) JSON |
| `blood-auth generate-sql --plugins ... --dialect postgres\|sqlite` | Emit topological DDL for the selected plugins |
| `blood-auth migrate --plugins ... --db <url>` | Apply migrations and record SHA-256 DDL checksums in `auth_migrations` |
| `blood-auth generate-client --plugins ... --out <path>` | Generate a plugin-exact TypeScript client file |
| `blood-auth serve --plugins ... --db <url> --port <n> --config <json>` | Run a standalone auth HTTP server |

Pass either `--plugins <comma-separated-ids>` or `--preset <core_ep|b2b_only|full_14>`.

Example workflow:

```sh
./target/blood-auth migrate \
  --plugins email-password,oauth,two-factor,passkey,account \
  --db sqlite://app.sqlite

./target/blood-auth generate-client \
  --plugins email-password,oauth,two-factor,passkey,account \
  --out ./web/src/auth-client.ts
```

---

## 4. Connect Your Frontend

Install the zero-dependency runtime:

```sh
pnpm add blood-auth
```

Import the generated client and optional SolidJS or React store:

```ts
import { createAuthClient } from "./auth-client.js";
import { createAuthSolid } from "blood-auth/solid";
import { createAuthReact } from "blood-auth/react";

export const auth = createAuthClient({
  baseUrl: "http://localhost:3000/api/auth",
});

export const solidSession = createAuthSolid(auth);
export const reactSession = createAuthReact(auth);
```

## 5. Using a Coding Agent

If you use Claude Code, Codex, Cursor, or Antigravity, install the official skill so your agent already knows the exact `blood pkg add` flags, `grants`, plugin dependencies, and codegen workflow:

```sh
npx skills add zerolith-inc/blood-auth
```

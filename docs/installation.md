# Installation

Install `blood-auth` in a Blood `0.0.29+` backend project and optionally add the zero-dependency TypeScript client runtime to your frontend.

## Prerequisites

- **Blood `0.0.29+`** (`blood -V`)
- **OpenSSL 3.2+** (`libssl-dev` on Debian/Ubuntu, `openssl-devel` on Fedora, `openssl@3` on macOS) when using `auth.openssl` for native RFC 9106 Argon2id and PKCS#8 ES256.
  - Targeting WebAssembly or an environment without OpenSSL? Omit `auth.openssl` and provide `auth.Pbkdf2Hasher` with your own `crypto.Crypto` and `auth.AsymmetricVerifier` layers.
- **Node.js + pnpm** (for the TypeScript frontend runtime `blood-auth`).

---

## 1. Blood Backend

### Add to an existing Blood HTTP + SQL project

If your `package.blood` (or `workspace.blood`) already declares `http`, `sql`, and their `grants`, add the three `blood-auth` packages:

```sh
blood pkg add github:zerolith-inc/blood-auth@v0.2.0 --path pkg/auth --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:zerolith-inc/blood-auth@v0.2.0 --path pkg/plugins --name auth.plugins --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add github:zerolith-inc/blood-auth@v0.2.0 --path pkg/openssl --name auth.openssl --allow-ffi
```

Why three packages?
- `auth` (`pkg/auth`) and `auth.plugins` (`pkg/plugins`) contain **zero FFI and zero `std.Unsafe`**, keeping core and plugin logic portable across native and WebAssembly runtimes.
- `auth.openssl` (`pkg/openssl`) isolates native OpenSSL 3.2+ C bindings behind `allow_ffi: true` and `caps: []`.

### Start from a brand-new Blood project

```sh
blood new my_app
cd my_app
```

Configure `package.blood` with the starter manifest below (switch `sql.sqlite` to `sql.pg` for PostgreSQL 18):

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
        Dep { name: "tls", source: .Blood, caps: [.Fs] }
        Dep { name: "auth", source: .Git { url: "https://github.com/zerolith-inc/blood-auth.git", tag: "v0.2.0", path: "pkg/auth" }, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
        Dep { name: "auth.plugins", source: .Git { url: "https://github.com/zerolith-inc/blood-auth.git", tag: "v0.2.0", path: "pkg/plugins" }, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
        Dep { name: "auth.openssl", source: .Git { url: "https://github.com/zerolith-inc/blood-auth.git", tag: "v0.2.0", path: "pkg/openssl" }, allow_ffi: true }
    ]
    grants: [
        Grant { via: ["http", "schedule"], source: .Blood, caps: [.Clock] }
        Grant { via: ["http", "tls.io"], source: .Blood, caps: [.Fs, .Net] }
        Grant { via: ["sql.sqlite", "bsqlite"], source: .Blood, caps: [.Clock, .Fs, .Random, .Stdio] }
    ]
}
```

For **PostgreSQL 18**, replace `sql.sqlite` and its grant with:

```blood
// in deps:
Dep { name: "sql.pg", source: .Blood, caps: [.Clock, .Fs, .Net, .Random] }

// in grants:
Grant { via: ["sql.pg", "pg"], source: .Blood, caps: [.Clock, .Fs, .Net, .Random] }
```

Lock and verify dependencies:

```sh
blood pkg lock
blood check
```

> **NixOS note**: Blood's external-package FFI sandbox rejects C `#include` paths outside `/usr/include` (such as `/nix/store/.../include/openssl`). On NixOS, build inside a workspace checkout (`nix develop`) or use a non-FFI crypto layer.

---

## 2. TypeScript Frontend Runtime

Install the zero-dependency runtime package (`~2.1 KB` gzipped):

```sh
pnpm add blood-auth
```

---

## 3. Coding Agent Skill (Optional)

If you use Claude Code, Codex, Cursor, or Antigravity, install the bundled skill so your agent already knows the exact `blood pkg add` flags, `grants`, plugin bundles, and codegen workflow:

```sh
npx skills add zerolith-inc/blood-auth
```

Next: [Basic Usage](basic-usage.md).

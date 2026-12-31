# CLI Reference (`blood-auth`)

The `blood-auth` CLI (`pkg/cli`) handles SQL generation, live database migrations, `AuthManifest` export, TypeScript SDK codegen, and standalone server execution.

## Build the CLI Binary

```sh
git clone --branch v0.2.0 https://github.com/zerolith-inc/blood-auth.git /tmp/blood-auth
mkdir -p ./target
(cd /tmp/blood-auth && blood build --release pkg/cli -o "$OLDPWD/target/blood-auth")
```

## Plugin Selection Flags

Most subcommands accept either:

- `--plugins <id1,id2,...>`: Comma-separated list of official plugin IDs. Enforces dependency closure (`team`, `role`, and `sso` require `organization`).
- `--preset <core_ep|b2b_only|full_14>`: Standard presets (`core_ep` = `email-password`; `b2b_only` = `email-password,organization,team,role,api-key,sso`; `full_14` = all 14 official plugins, default if both flags are omitted).

Passing both `--preset` and `--plugins` is rejected.

## Subcommands

### `manifest`

Prints the canonical `AuthManifest` (`schema_version: 2`) JSON to stdout:

```sh
./target/blood-auth manifest --plugins email-password,oauth,two-factor
```

### `generate-sql`

Prints topological DDL for `postgres` (default) or `sqlite`:

```sh
./target/blood-auth generate-sql --plugins email-password,oauth,account --dialect postgres > schema.sql
```

### `migrate`

Applies topological per-plugin migrations and records DDL SHA-256 checksums in `auth_migrations`:

```sh
./target/blood-auth migrate --plugins email-password,oauth,account --db postgres://postgres@localhost:5432/app
./target/blood-auth migrate --plugins email-password,account --db sqlite://app.sqlite
```

### `generate-client`

Writes a plugin-exact TypeScript client file (creating parent directories as needed):

```sh
./target/blood-auth generate-client --plugins email-password,oauth,account --out ./src/auth-client.ts
```

### `serve`

Runs a standalone `blood-auth` HTTP server from a JSON `auth.Config` file:

```sh
./target/blood-auth serve --preset full_14 --db sqlite://app.sqlite --port 3000 --config ./auth-config.json
```

### `crypto-probe`

Internal verification subcommand used by `verification/crypto/check.py` to test Argon2id, PBKDF2, AES-256-GCM, Ed25519, ES256, RS256, and PS256 vectors against external cryptographic oracles.

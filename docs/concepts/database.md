# Database & Migrations

`blood-auth` targets the official Blood `pkg/sql` interface directly with identical behavioral parity across **PostgreSQL 18** (`sql.pg`) and **SQLite** (`sql.sqlite`).

## 1. Declarative Schema IR

Core (`auth.Core`) and every plugin declare their tables and `auth.AlterColumnDef` column extensions (for example, `org_active_id` on `auth_sessions`, exposed as `session.plugins.organization.active_org_id`) using a dialect-neutral Schema IR (`auth.PluginSchema`). Only the tables and columns for your enabled plugins are generated and migrated.

## 2. Topological Migrations & Tamper Detection

Migrations run in topological dependency order across enabled plugins:

1. Each plugin's normalized DDL is hashed with SHA-256 and recorded in `auth_migrations`.
2. Re-running `auth.run_migrations(...)` or `blood-auth migrate` is idempotent.
3. If an already-applied migration's checksum no longer matches the schema IR, the migrator fails closed to prevent silent schema drift.

## 3. Running Migrations

### At server startup (embedded)

```blood
let _ = auth.run_migrations(auth.Catalog.schemas(), .Sqlite, auth.now_ms())?
// Or .Postgres when providing sql.pg.Pooled(pool)
```

### Via the `blood-auth` CLI

```sh
# Inspect generated SQL DDL
./target/blood-auth generate-sql --plugins email-password,oauth,account --dialect postgres > schema.sql

# Apply migrations directly
./target/blood-auth migrate --plugins email-password,oauth,account --db postgres://postgres@localhost:5432/app
```

See [CLI Reference](../reference/cli.md) for `--preset` and `--plugins` options.

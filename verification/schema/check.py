#!/usr/bin/env python3
"""V5 Schema IR & Per-Plugin Topological Migrator verifier across SQLite and PostgreSQL 18."""
from __future__ import annotations

import argparse
from graphlib import CycleError, TopologicalSorter
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import psycopg

from verification.common.db_harness import ephemeral_postgres18, sqlite_conn

TYPE_MAP = {
    "postgres": {"Id": "TEXT", "Text": "TEXT", "Int64": "BIGINT", "Bool": "BOOLEAN", "Bytes": "BYTEA"},
    "sqlite": {"Id": "TEXT", "Text": "TEXT", "Int64": "INTEGER", "Bool": "INTEGER", "Bytes": "BLOB"},
}

CORE_EP_TABLES = {
    "auth_migrations",
    "auth_users",
    "auth_sessions",
    "auth_accounts",
    "auth_verifications",
}

REQUIRED_MIGRATED_PLUGINS = {
    "core",
    "two-factor",
    "passkey",
    "organization",
    "team",
    "role",
    "api-key",
    "sso",
}

REQUIRED_FULL_TABLES = {
    "auth_migrations",
    "auth_users",
    "auth_sessions",
    "auth_accounts",
    "auth_verifications",
    "auth_two_factors",
    "auth_recovery_codes",
    "auth_passkeys",
    "auth_organizations",
    "auth_members",
    "auth_invitations",
    "auth_teams",
    "auth_team_members",
    "auth_org_roles",
    "auth_api_keys",
    "auth_sso_providers",
    "auth_sso_replay",
}


def topo_sort_plugins(specs: list[dict]) -> list[dict]:
    by_id = {s["id"]: s for s in specs}
    sorter: TopologicalSorter[str] = TopologicalSorter()
    for s in sorted(specs, key=lambda item: item["id"]):
        deps = sorted(s.get("depends_on", []))
        for dep in deps:
            if dep not in by_id:
                raise ValueError(f"missing_plugin_dependency:{s['id']}->{dep}")
        sorter.add(s["id"], *deps)
    try:
        ordered_ids = list(sorter.static_order())
    except CycleError as exc:
        raise ValueError("cyclic_plugin_dependency") from exc
    return [by_id[pid] for pid in ordered_ids]


def compile_ddl(plugin: dict, dialect: str) -> list[tuple[int, str, str, str]]:
    tmap = TYPE_MAP[dialect]
    steps = []
    for mig in plugin["migrations"]:
        stmts: list[str] = []
        for tbl in mig.get("tables", []):
            cols = []
            for c in tbl["columns"]:
                line = f"{c['name']} {tmap[c['type']]}"
                if not c.get("nullable", False):
                    line += " NOT NULL"
                if "default" in c:
                    val = c["default"]
                    if c["type"] == "Bool":
                        lit = ("TRUE" if val else "FALSE") if dialect == "postgres" else ("1" if val else "0")
                    elif isinstance(val, str):
                        lit = f"'{val}'"
                    else:
                        lit = str(val)
                    line += f" DEFAULT {lit}"
                if c.get("primary_key"):
                    line += " PRIMARY KEY"
                if c.get("unique"):
                    line += " UNIQUE"
                if "references" in c:
                    ref_tbl, ref_col = c["references"]
                    line += f" REFERENCES {ref_tbl}({ref_col}) ON DELETE CASCADE"
                cols.append(line)
            for uq in tbl.get("uniques", []):
                cols.append(f"UNIQUE ({', '.join(uq)})")
            stmts.append(f"CREATE TABLE {tbl['name']} ({', '.join(cols)});")
        for patch in mig.get("alter_columns", []):
            c = patch["column"]
            line = f"ALTER TABLE {patch['table']} ADD COLUMN {c['name']} {tmap[c['type']]}"
            if "default" in c:
                val = c["default"]
                if c["type"] == "Bool":
                    lit = ("TRUE" if val else "FALSE") if dialect == "postgres" else ("1" if val else "0")
                else:
                    lit = str(val)
                line += f" DEFAULT {lit}"
            if not c.get("nullable", True):
                line += " NOT NULL"
            stmts.append(line + ";")
        sql_text = "\n".join(stmts)
        checksum = hashlib.sha256(sql_text.encode("utf-8")).hexdigest()
        steps.append((mig["version"], mig["name"], sql_text, checksum))
    return steps


REFERENCE_SPECS = [
    {
        "id": "core",
        "depends_on": [],
        "migrations": [{
            "version": 1,
            "name": "create_core",
            "tables": [
                {
                    "name": "auth_users",
                    "columns": [
                        {"name": "id", "type": "Id", "primary_key": True},
                        {"name": "email", "type": "Text"},
                        {"name": "email_normalized", "type": "Text", "unique": True},
                        {"name": "email_verified", "type": "Bool", "default": False},
                        {"name": "name", "type": "Text"},
                        {"name": "created_at_ms", "type": "Int64"},
                    ],
                },
                {
                    "name": "auth_sessions",
                    "columns": [
                        {"name": "id", "type": "Id", "primary_key": True},
                        {"name": "user_id", "type": "Id", "references": ("auth_users", "id")},
                        {"name": "token_hash", "type": "Text", "unique": True},
                        {"name": "expires_at_ms", "type": "Int64"},
                    ],
                },
            ],
        }],
    },
    {
        "id": "organization",
        "depends_on": ["core"],
        "migrations": [{
            "version": 1,
            "name": "create_organization",
            "tables": [
                {
                    "name": "auth_organizations",
                    "columns": [
                        {"name": "id", "type": "Id", "primary_key": True},
                        {"name": "name", "type": "Text"},
                        {"name": "slug", "type": "Text", "unique": True},
                    ],
                },
                {
                    "name": "auth_members",
                    "columns": [
                        {"name": "id", "type": "Id", "primary_key": True},
                        {"name": "org_id", "type": "Id", "references": ("auth_organizations", "id")},
                        {"name": "user_id", "type": "Id", "references": ("auth_users", "id")},
                        {"name": "roles_json", "type": "Text"},
                    ],
                    "uniques": [["org_id", "user_id"]],
                },
            ],
            "alter_columns": [
                {"table": "auth_sessions", "column": {"name": "org_active_id", "type": "Id", "nullable": True}},
            ],
        }],
    },
    {
        "id": "team",
        "depends_on": ["core", "organization"],
        "migrations": [{
            "version": 1,
            "name": "create_team",
            "tables": [{
                "name": "auth_teams",
                "columns": [
                    {"name": "id", "type": "Id", "primary_key": True},
                    {"name": "org_id", "type": "Id", "references": ("auth_organizations", "id")},
                    {"name": "slug", "type": "Text"},
                ],
                "uniques": [["org_id", "slug"]],
            }],
        }],
    },
]


def apply_reference_migrations(exec_fn, query_fn, specs: list[dict], dialect: str) -> int:
    exec_fn(
        "CREATE TABLE IF NOT EXISTS auth_migrations ("
        "plugin_id TEXT NOT NULL, version BIGINT NOT NULL, name TEXT NOT NULL, "
        "checksum TEXT NOT NULL, applied_at_ms BIGINT NOT NULL, PRIMARY KEY (plugin_id, version))"
    )
    applied_count = 0
    for plugin in topo_sort_plugins(specs):
        pid = plugin["id"]
        for ver, name, ddl, checksum in compile_ddl(plugin, dialect):
            rows = query_fn("SELECT checksum FROM auth_migrations WHERE plugin_id = %s AND version = %s", (pid, ver))
            if rows:
                if rows[0][0] != checksum:
                    raise RuntimeError(f"MigrationMismatch:{pid}:{ver}")
                continue
            for stmt in [s.strip() for s in ddl.split(";") if s.strip()]:
                exec_fn(stmt)
            exec_fn(
                "INSERT INTO auth_migrations(plugin_id, version, name, checksum, applied_at_ms) VALUES (%s, %s, %s, %s, %s)",
                (pid, ver, name, checksum, 1700000000000),
            )
            applied_count += 1
    return applied_count


def exercise_engine_parity(exec_fn, query_fn, dialect: str) -> None:
    assert apply_reference_migrations(exec_fn, query_fn, REFERENCE_SPECS[:1], dialect) == 1
    exec_fn(
        "INSERT INTO auth_users(id, email, email_normalized, email_verified, name, created_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
        ("usr_1", "Ada@Example.com", "ada@example.com", True if dialect == "postgres" else 1, "Ada", 1000),
    )
    exec_fn(
        "INSERT INTO auth_sessions(id, user_id, token_hash, expires_at_ms) VALUES (%s, %s, %s, %s)",
        ("ses_1", "usr_1", "a" * 64, 999999),
    )
    assert apply_reference_migrations(exec_fn, query_fn, [REFERENCE_SPECS[0], REFERENCE_SPECS[2], REFERENCE_SPECS[1]], dialect) == 2
    assert apply_reference_migrations(exec_fn, query_fn, REFERENCE_SPECS, dialect) == 0
    rows = query_fn("SELECT user_id, org_active_id FROM auth_sessions WHERE id = %s", ("ses_1",))
    assert rows == [("usr_1", None)]
    exec_fn("DELETE FROM auth_users WHERE id = %s", ("usr_1",))
    assert query_fn("SELECT id FROM auth_sessions WHERE id = %s", ("ses_1",)) == []


def verify_mutations_and_reference(run_postgres: bool) -> dict[str, str]:
    mutations: dict[str, bool] = {
        "mut_missing_plugin_dep_rejected": False,
        "mut_cyclic_plugin_dep_rejected": False,
        "mut_checksum_tamper_rejected": False,
    }
    try:
        topo_sort_plugins([REFERENCE_SPECS[0], REFERENCE_SPECS[2]])
    except ValueError:
        mutations["mut_missing_plugin_dep_rejected"] = True

    try:
        topo_sort_plugins([
            {"id": "a", "depends_on": ["b"], "migrations": []},
            {"id": "b", "depends_on": ["a"], "migrations": []},
        ])
    except ValueError:
        mutations["mut_cyclic_plugin_dep_rejected"] = True

    with tempfile.TemporaryDirectory(prefix="blood-auth-schema-") as tmp:
        sq_path = Path(tmp) / "test.db"
        with sqlite_conn(sq_path) as conn:
            def sq_exec(sql: str, params: tuple = ()) -> None:
                conn.execute(sql.replace("%s", "?"), params)

            def sq_query(sql: str, params: tuple = ()) -> list[tuple]:
                return conn.execute(sql.replace("%s", "?"), params).fetchall()

            exercise_engine_parity(sq_exec, sq_query, "sqlite")
            sq_exec("UPDATE auth_migrations SET checksum = %s WHERE plugin_id = %s", ("tampered", "core"))
            try:
                apply_reference_migrations(sq_exec, sq_query, REFERENCE_SPECS, "sqlite")
            except RuntimeError as e:
                if "MigrationMismatch" in str(e):
                    mutations["mut_checksum_tamper_rejected"] = True

    if run_postgres:
        with ephemeral_postgres18() as pg:
            with psycopg.connect(str(pg["dsn"]), autocommit=True) as conn:
                def pg_exec(sql: str, params: tuple = ()) -> None:
                    conn.execute(sql, params)

                def pg_query(sql: str, params: tuple = ()) -> list[tuple]:
                    return conn.execute(sql, params).fetchall()

                exercise_engine_parity(pg_exec, pg_query, "postgres")

    uncaught = [k for k, v in mutations.items() if not v]
    if uncaught:
        raise AssertionError(f"Uncaught schema mutations: {uncaught}")
    return {k: "caught" for k in mutations}


def assert_core_ep_schema(exec_fn, query_fn, list_tables_fn, bool_true, integrity_exc, keep_seed_row: bool) -> None:
    tables = set(list_tables_fn())
    if tables != CORE_EP_TABLES:
        raise AssertionError(f"core_ep schema created unexpected table set: {sorted(tables)}")

    exec_fn(
        "INSERT INTO auth_users(id, email, email_normalized, email_verified, name, created_at_ms, updated_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s)",
        ("usr_stage1", "Stage1@Example.test", "stage1@example.test", bool_true, "Stage1", 1000, 1000),
    )
    exec_fn(
        "INSERT INTO auth_sessions(id, user_id, token_hash, expires_at_ms, created_at_ms, updated_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        ("ses_stage1", "usr_stage1", "b" * 64, 999999, 1000, 1000),
    )
    exec_fn(
        "INSERT INTO auth_accounts(id, user_id, provider_id, account_id, password_hash, created_at_ms, updated_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s)",
        ("acc_stage1", "usr_stage1", "credential", "usr_stage1", "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$dGFn", 1000, 1000),
    )
    exec_fn(
        "INSERT INTO auth_verifications(id, identifier, kind, token_hash, expires_at_ms, created_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        ("ver_stage1", "stage1@example.test", "email_verify", "c" * 64, 999999, 1000),
    )

    for dup_sql, dup_params, label in (
        (
            "INSERT INTO auth_users(id, email, email_normalized, email_verified, name, created_at_ms, updated_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s)",
            ("usr_dup_c", "s@e.t", "stage1@example.test", bool_true, "Dup", 1001, 1001),
            "UNIQUE(auth_users.email_normalized)",
        ),
        (
            "INSERT INTO auth_accounts(id, user_id, provider_id, account_id, created_at_ms, updated_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
            ("acc_dup_c", "usr_stage1", "credential", "usr_stage1", 1001, 1001),
            "UNIQUE(auth_accounts.provider_id, account_id)",
        ),
        (
            "INSERT INTO auth_verifications(id, identifier, kind, token_hash, expires_at_ms, created_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
            ("ver_dup_c", "stage1@example.test", "email_verify", "c" * 64, 999999, 1001),
            "UNIQUE(auth_verifications.token_hash)",
        ),
    ):
        caught = False
        try:
            exec_fn(dup_sql, dup_params)
        except integrity_exc:
            caught = True
        if not caught:
            raise AssertionError(f"core_ep constraint not enforced: {label}")

    if not keep_seed_row:
        exec_fn("DELETE FROM auth_users WHERE id = %s", ("usr_stage1",))
        if query_fn("SELECT id FROM auth_sessions WHERE id = %s", ("ses_stage1",)) != []:
            raise AssertionError("core_ep ON DELETE CASCADE failed on auth_sessions")
        if query_fn("SELECT id FROM auth_accounts WHERE id = %s", ("acc_stage1",)) != []:
            raise AssertionError("core_ep ON DELETE CASCADE failed on auth_accounts")


def assert_real_migrated_behavior(exec_fn, query_fn, list_tables_fn, bool_true, blob_val, integrity_exc) -> None:
    tables_after_full = set(list_tables_fn())
    missing = REQUIRED_FULL_TABLES - tables_after_full
    if missing:
        raise AssertionError(f"Missing physical tables after full_10 migration: {sorted(missing)}")

    surviving = query_fn("SELECT email_normalized FROM auth_users WHERE id = %s", ("usr_stage1",))
    if surviving != [("stage1@example.test",)]:
        raise AssertionError(f"Stage-1 user row did not survive incremental plugin migration: {surviving}")
    sess_rows = query_fn("SELECT user_id, org_active_id FROM auth_sessions WHERE id = %s", ("ses_stage1",))
    if sess_rows != [("usr_stage1", None)]:
        raise AssertionError(f"Stage-1 session row or org_active_id column missing: {sess_rows}")

    dup_caught = False
    try:
        exec_fn(
            "INSERT INTO auth_users(id, email, email_normalized, email_verified, name, created_at_ms, updated_at_ms) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            ("usr_dup", "STAGE1@example.test", "stage1@example.test", bool_true, "Dup", 2000, 2000),
        )
    except integrity_exc:
        dup_caught = True
    if not dup_caught:
        raise AssertionError("UNIQUE(email_normalized) constraint was not enforced")

    fk_caught = False
    try:
        exec_fn(
            "INSERT INTO auth_teams(id, org_id, name, slug, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
            ("tm_bad", "org_missing", "Ghost", "ghost", 2000),
        )
    except integrity_exc:
        fk_caught = True
    if not fk_caught:
        raise AssertionError("FOREIGN KEY (org_id) on auth_teams was not enforced")

    # Exercise real columns and constraints across every plugin table so 1-column stub tables fail closed
    exec_fn("INSERT INTO auth_two_factors(user_id, secret_enc, last_totp_step, enabled_at_ms) VALUES (%s, %s, %s, %s)", ("usr_stage1", "enc:v1:1:abc", 10, 2000))
    exec_fn("INSERT INTO auth_recovery_codes(id, user_id, code_hash) VALUES (%s, %s, %s)", ("rc_1", "usr_stage1", "d" * 64))
    exec_fn(
        "INSERT INTO auth_passkeys(id, user_id, name, credential_id, public_key_cose, alg, sign_count, backed_up, transports, created_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        ("pk_1", "usr_stage1", "Key", "cred_1", blob_val, -7, 1, bool_true, "internal", 2000),
    )
    exec_fn("INSERT INTO auth_organizations(id, name, slug, created_at_ms) VALUES (%s, %s, %s, %s)", ("org_1", "Acme", "acme", 2000))
    exec_fn("INSERT INTO auth_members(id, org_id, user_id, roles_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("mem_1", "org_1", "usr_stage1", '["owner"]', 2000))
    exec_fn(
        "INSERT INTO auth_invitations(id, org_id, email_normalized, role, token_hash, inviter_user_id, expires_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s)",
        ("inv_1", "org_1", "invitee@acme.test", "member", "e" * 64, "usr_stage1", 999999),
    )
    exec_fn("INSERT INTO auth_teams(id, org_id, name, slug, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("tm_1", "org_1", "Core", "core", 2000))
    exec_fn("INSERT INTO auth_team_members(id, team_id, org_id, user_id, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("tmm_1", "tm_1", "org_1", "usr_stage1", 2000))
    exec_fn("INSERT INTO auth_org_roles(id, org_id, name, permissions_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("rol_1", "org_1", "ops", '["projects:read"]', 2000))
    exec_fn(
        "INSERT INTO auth_api_keys(id, name, key_prefix, key_hash, owner_user_id, org_id, scopes_json, created_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        ("ak_1", "CI", "zrl_", "f" * 64, "usr_stage1", "org_1", '["projects:read"]', 2000),
    )
    exec_fn(
        "INSERT INTO auth_sso_providers(id, org_id, kind, domain, domain_verified, default_role, created_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s)",
        ("sso_1", "org_1", "saml", "acme.test", bool_true, "member", 2000),
    )
    exec_fn("INSERT INTO auth_sso_replay(assertion_id, provider_id, expires_at_ms) VALUES (%s, %s, %s)", ("_assert_1", "sso_1", 999999))

    exec_fn("DELETE FROM auth_users WHERE id = %s", ("usr_stage1",))
    if query_fn("SELECT id FROM auth_sessions WHERE id = %s", ("ses_stage1",)) != []:
        raise AssertionError("ON DELETE CASCADE failed for auth_sessions")
    if query_fn("SELECT id FROM auth_members WHERE id = %s", ("mem_1",)) != []:
        raise AssertionError("ON DELETE CASCADE failed for auth_members")


def verify_product_adapter(adapter: Path, run_postgres: bool) -> dict[str, bool]:
    checked = {"sqlite": False, "postgres": False}

    # 1. Execute `generate-sql` for both `core_ep` and `full_10` on fresh SQLite DBs and enforce staged scope + constraints!
    sq_core_ddl = subprocess.check_output(
        [str(adapter), "generate-sql", "--preset", "core_ep", "--dialect", "sqlite"],
        text=True,
        timeout=30,
    )
    with sqlite3.connect(":memory:") as mem_core:
        mem_core.execute("PRAGMA foreign_keys = ON")
        mem_core.executescript(sq_core_ddl)
        assert_core_ep_schema(
            lambda sql, params=(): mem_core.execute(sql.replace("%s", "?"), params),
            lambda sql, params=(): mem_core.execute(sql.replace("%s", "?"), params).fetchall(),
            lambda: [r[0] for r in mem_core.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()],
            1,
            sqlite3.IntegrityError,
            keep_seed_row=False,
        )

    sq_ddl = subprocess.check_output(
        [str(adapter), "generate-sql", "--preset", "full_10", "--dialect", "sqlite"],
        text=True,
        timeout=30,
    )
    with sqlite3.connect(":memory:") as mem:
        mem.execute("PRAGMA foreign_keys = ON")
        mem.executescript(sq_ddl)
        mem.execute(
            "INSERT INTO auth_users(id, email, email_normalized, email_verified, name, created_at_ms, updated_at_ms) "
            "VALUES ('usr_stage1', 'Stage1@Example.test', 'stage1@example.test', 1, 'Stage1', 1000, 1000)"
        )
        mem.execute(
            "INSERT INTO auth_sessions(id, user_id, token_hash, expires_at_ms, created_at_ms, updated_at_ms) "
            "VALUES ('ses_stage1', 'usr_stage1', ?, 999999, 1000, 1000)",
            ("b" * 64,),
        )
        assert_real_migrated_behavior(
            lambda sql, params=(): mem.execute(sql.replace("%s", "?"), params),
            lambda sql, params=(): mem.execute(sql.replace("%s", "?"), params).fetchall(),
            lambda: [r[0] for r in mem.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()],
            1,
            b"\xa5\x01\x02",
            sqlite3.IntegrityError,
        )

    # 2. Staged SQLite migration: core_ep MUST NOT pre-create disabled plugin tables before full_10 upgrade!
    with tempfile.TemporaryDirectory(prefix="blood-auth-prod-mig-") as tmp:
        sq_file = Path(tmp) / "prod.sqlite"
        sq_url = f"sqlite://{sq_file}"
        subprocess.run([str(adapter), "migrate", "--preset", "core_ep", "--db", sq_url], check=True, timeout=30)
        with sqlite_conn(sq_file) as conn:
            stage1_plugins = {r[0] for r in conn.execute("SELECT DISTINCT plugin_id FROM auth_migrations").fetchall()}
            if not stage1_plugins <= {"core", "email-password"} or "core" not in stage1_plugins:
                raise AssertionError(f"SQLite core_ep recorded unexpected plugins: {sorted(stage1_plugins)}")
            assert_core_ep_schema(
                lambda sql, params=(): conn.execute(sql.replace("%s", "?"), params),
                lambda sql, params=(): conn.execute(sql.replace("%s", "?"), params).fetchall(),
                lambda: [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()],
                1,
                sqlite3.IntegrityError,
                keep_seed_row=True,
            )

        subprocess.run([str(adapter), "migrate", "--preset", "full_10", "--db", sq_url], check=True, timeout=30)
        subprocess.run([str(adapter), "migrate", "--preset", "full_10", "--db", sq_url], check=True, timeout=30)

        with sqlite_conn(sq_file) as conn:
            sq_plugins = {r[0] for r in conn.execute("SELECT DISTINCT plugin_id FROM auth_migrations").fetchall()}
            if missing_sq_plugins := (REQUIRED_MIGRATED_PLUGINS - sq_plugins):
                raise AssertionError(f"SQLite auth_migrations missing migrated plugins: {sorted(missing_sq_plugins)}")
            assert_real_migrated_behavior(
                lambda sql, params=(): conn.execute(sql.replace("%s", "?"), params),
                lambda sql, params=(): conn.execute(sql.replace("%s", "?"), params).fetchall(),
                lambda: [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()],
                1,
                b"\xa5\x01\x02",
                sqlite3.IntegrityError,
            )
            conn.execute("UPDATE auth_migrations SET checksum = 'corrupted_hash' WHERE plugin_id = 'core'")

        tampered = subprocess.run([str(adapter), "migrate", "--preset", "full_10", "--db", sq_url], capture_output=True, text=True)
        if tampered.returncode == 0:
            raise AssertionError("blood-auth migrate failed to reject tampered checksum on SQLite")
        checked["sqlite"] = True

    if run_postgres:
        pg_core_ddl = subprocess.check_output(
            [str(adapter), "generate-sql", "--preset", "core_ep", "--dialect", "postgres"],
            text=True,
            timeout=30,
        )
        pg_ddl = subprocess.check_output(
            [str(adapter), "generate-sql", "--preset", "full_10", "--dialect", "postgres"],
            text=True,
            timeout=30,
        )
        with ephemeral_postgres18() as pg:
            dsn = str(pg["dsn"])
            with psycopg.connect(dsn, autocommit=True) as admin:
                admin.execute("CREATE DATABASE ddl_core_probe")
                admin.execute("CREATE DATABASE ddl_probe")

            core_probe_dsn = dsn.rsplit("/", 1)[0] + "/ddl_core_probe"
            with psycopg.connect(core_probe_dsn, autocommit=True) as cconn:
                cconn.execute(pg_core_ddl)
                assert_core_ep_schema(
                    lambda sql, params=(): cconn.execute(sql, params),
                    lambda sql, params=(): cconn.execute(sql, params).fetchall(),
                    lambda: [
                        r[0] for r in cconn.execute(
                            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
                        ).fetchall()
                    ],
                    True,
                    psycopg.IntegrityError,
                    keep_seed_row=False,
                )

            ddl_dsn = dsn.rsplit("/", 1)[0] + "/ddl_probe"
            with psycopg.connect(ddl_dsn, autocommit=True) as ddl_conn:
                ddl_conn.execute(pg_ddl)
                ddl_conn.execute(
                    "INSERT INTO auth_users(id, email, email_normalized, email_verified, name, created_at_ms, updated_at_ms) "
                    "VALUES ('usr_stage1', 'Stage1@Example.test', 'stage1@example.test', TRUE, 'Stage1', 1000, 1000)"
                )
                ddl_conn.execute(
                    "INSERT INTO auth_sessions(id, user_id, token_hash, expires_at_ms, created_at_ms, updated_at_ms) "
                    "VALUES ('ses_stage1', 'usr_stage1', %s, 999999, 1000, 1000)",
                    ("b" * 64,),
                )
                assert_real_migrated_behavior(
                    lambda sql, params=(): ddl_conn.execute(sql, params),
                    lambda sql, params=(): ddl_conn.execute(sql, params).fetchall(),
                    lambda: [
                        r[0] for r in ddl_conn.execute(
                            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
                        ).fetchall()
                    ],
                    True,
                    b"\xa5\x01\x02",
                    psycopg.IntegrityError,
                )

            subprocess.run([str(adapter), "migrate", "--preset", "core_ep", "--db", dsn], check=True, timeout=30)
            with psycopg.connect(dsn, autocommit=True) as conn:
                stage1_pg_plugins = {r[0] for r in conn.execute("SELECT DISTINCT plugin_id FROM auth_migrations").fetchall()}
                if not stage1_pg_plugins <= {"core", "email-password"} or "core" not in stage1_pg_plugins:
                    raise AssertionError(f"Postgres core_ep recorded unexpected plugins: {sorted(stage1_pg_plugins)}")
                assert_core_ep_schema(
                    lambda sql, params=(): conn.execute(sql, params),
                    lambda sql, params=(): conn.execute(sql, params).fetchall(),
                    lambda: [
                        r[0] for r in conn.execute(
                            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
                        ).fetchall()
                    ],
                    True,
                    psycopg.IntegrityError,
                    keep_seed_row=True,
                )

            subprocess.run([str(adapter), "migrate", "--preset", "full_10", "--db", dsn], check=True, timeout=30)
            with psycopg.connect(dsn, autocommit=True) as conn:
                pg_plugins = {r[0] for r in conn.execute("SELECT DISTINCT plugin_id FROM auth_migrations").fetchall()}
                if missing_pg_plugins := (REQUIRED_MIGRATED_PLUGINS - pg_plugins):
                    raise AssertionError(f"PostgreSQL auth_migrations missing migrated plugins: {sorted(missing_pg_plugins)}")
                assert_real_migrated_behavior(
                    lambda sql, params=(): conn.execute(sql, params),
                    lambda sql, params=(): conn.execute(sql, params).fetchall(),
                    lambda: [
                        r[0] for r in conn.execute(
                            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
                        ).fetchall()
                    ],
                    True,
                    b"\xa5\x01\x02",
                    psycopg.IntegrityError,
                )
                conn.execute("UPDATE auth_migrations SET checksum = 'corrupted_hash' WHERE plugin_id = 'core'")

            tampered_pg = subprocess.run([str(adapter), "migrate", "--preset", "full_10", "--db", dsn], capture_output=True, text=True)
            if tampered_pg.returncode == 0:
                raise AssertionError("blood-auth migrate failed to reject tampered checksum on PostgreSQL 18")
            checked["postgres"] = True
    return checked


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", type=Path)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("target/evidence/schema.json"))
    args = ap.parse_args()

    run_pg = not args.quick
    mutations = verify_mutations_and_reference(run_pg)
    prod = {"sqlite": False, "postgres": False}
    if args.adapter:
        prod = verify_product_adapter(args.adapter, run_pg)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "suite": "schema",
        "postgres18_exercised": run_pg,
        "mutations": mutations,
        "product_engines": prod,
        "product_status": "verified" if args.adapter else "unassessed",
    }, indent=2) + "\n")
    print(f"V5 schema: sqlite+pg18={run_pg}, {len(mutations)} mutations caught, product={prod}")


if __name__ == "__main__":
    main()

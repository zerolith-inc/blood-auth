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

from verification.common.contracts import detect_contract_generation, full_preset_name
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

B2B_ONLY_TABLES = CORE_EP_TABLES | {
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

CONTRACT_GEN = "0.2"
FULL_PRESET = "full_14"

BASE_MIGRATED_PLUGINS = {
    "core",
    "two-factor",
    "passkey",
    "organization",
    "team",
    "role",
    "api-key",
    "sso",
}

BASE_FULL_TABLES = {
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

REQUIRED_MIGRATED_PLUGINS = BASE_MIGRATED_PLUGINS | {"email-otp", "admin", "anonymous"}
REQUIRED_FULL_TABLES = BASE_FULL_TABLES | {"auth_email_otps"}


def configure_generation(gen: str) -> None:
    global CONTRACT_GEN, FULL_PRESET, REQUIRED_MIGRATED_PLUGINS, REQUIRED_FULL_TABLES
    CONTRACT_GEN = gen
    FULL_PRESET = full_preset_name(gen)
    REQUIRED_MIGRATED_PLUGINS = BASE_MIGRATED_PLUGINS | ({"email-otp", "admin", "anonymous"} if gen != "0.1" else set())
    REQUIRED_FULL_TABLES = BASE_FULL_TABLES | ({"auth_email_otps"} if gen != "0.1" else set())

# Declarative (logical_type, not_null) contract for every DESIGN.md table (non-PK columns enforce NOT NULL when True)
EXPECTED_SCHEMA_COLUMNS: dict[str, dict[str, tuple[str, bool]]] = {
    "auth_migrations": {
        "plugin_id": ("Text", True), "version": ("Int64", True), "name": ("Text", True),
        "checksum": ("Text", True), "applied_at_ms": ("Int64", True),
    },
    "auth_users": {
        "id": ("Id", False), "email": ("Text", True), "email_normalized": ("Text", True),
        "email_verified": ("Bool", True), "name": ("Text", True), "image": ("Text", False),
        "created_at_ms": ("Int64", True), "updated_at_ms": ("Int64", True),
    },
    "auth_sessions": {
        "id": ("Id", False), "user_id": ("Id", True), "token_hash": ("Text", True),
        "expires_at_ms": ("Int64", True), "ip_address": ("Text", False), "user_agent": ("Text", False),
        "mfa_verified_at_ms": ("Int64", False), "created_at_ms": ("Int64", True), "updated_at_ms": ("Int64", True),
    },
    "auth_accounts": {
        "id": ("Id", False), "user_id": ("Id", True), "provider_id": ("Text", True), "account_id": ("Text", True),
        "password_hash": ("Text", False), "access_token_enc": ("Text", False), "refresh_token_enc": ("Text", False),
        "access_token_expires_at_ms": ("Int64", False), "scope": ("Text", False),
        "created_at_ms": ("Int64", True), "updated_at_ms": ("Int64", True),
    },
    "auth_verifications": {
        "id": ("Id", False), "identifier": ("Text", True), "kind": ("Text", True), "target_id": ("Id", False),
        "token_hash": ("Text", True), "payload_json": ("Text", False), "expires_at_ms": ("Int64", True),
        "consumed_at_ms": ("Int64", False), "created_at_ms": ("Int64", True),
    },
    "auth_two_factors": {
        "user_id": ("Id", False), "secret_enc": ("Text", True), "last_totp_step": ("Int64", True), "enabled_at_ms": ("Int64", False),
    },
    "auth_recovery_codes": {
        "id": ("Id", False), "user_id": ("Id", True), "code_hash": ("Text", True), "used_at_ms": ("Int64", False),
    },
    "auth_passkeys": {
        "id": ("Id", False), "user_id": ("Id", True), "name": ("Text", True), "credential_id": ("Text", True),
        "public_key_cose": ("Bytes", True), "alg": ("Int64", True), "sign_count": ("Int64", True),
        "backed_up": ("Bool", True), "transports": ("Text", True), "created_at_ms": ("Int64", True), "last_used_at_ms": ("Int64", False),
    },
    "auth_organizations": {
        "id": ("Id", False), "name": ("Text", True), "slug": ("Text", True), "created_at_ms": ("Int64", True),
    },
    "auth_members": {
        "id": ("Id", False), "org_id": ("Id", True), "user_id": ("Id", True), "roles_json": ("Text", True), "created_at_ms": ("Int64", True),
    },
    "auth_invitations": {
        "id": ("Id", False), "org_id": ("Id", True), "email_normalized": ("Text", True), "role": ("Text", True),
        "token_hash": ("Text", True), "inviter_user_id": ("Id", True), "expires_at_ms": ("Int64", True),
        "accepted_at_ms": ("Int64", False), "revoked_at_ms": ("Int64", False),
    },
    "auth_teams": {
        "id": ("Id", False), "org_id": ("Id", True), "name": ("Text", True), "slug": ("Text", True), "created_at_ms": ("Int64", True),
    },
    "auth_team_members": {
        "id": ("Id", False), "team_id": ("Id", True), "org_id": ("Id", True), "user_id": ("Id", True), "created_at_ms": ("Int64", True),
    },
    "auth_org_roles": {
        "id": ("Id", False), "org_id": ("Id", True), "name": ("Text", True), "permissions_json": ("Text", True), "created_at_ms": ("Int64", True),
    },
    "auth_api_keys": {
        "id": ("Id", False), "name": ("Text", True), "key_prefix": ("Text", True), "key_hash": ("Text", True),
        "owner_user_id": ("Id", True), "org_id": ("Id", False), "scopes_json": ("Text", True),
        "rate_limit_max": ("Int64", False), "rate_limit_window_ms": ("Int64", False), "expires_at_ms": ("Int64", False),
        "revoked_at_ms": ("Int64", False), "last_used_at_ms": ("Int64", False), "created_at_ms": ("Int64", True),
    },
    "auth_sso_providers": {
        "id": ("Id", False), "org_id": ("Id", True), "kind": ("Text", True), "domain": ("Text", True),
        "domain_verified": ("Bool", True), "domain_token_hash": ("Text", False), "oidc_issuer": ("Text", False),
        "oidc_client_id": ("Text", False), "oidc_client_secret_enc": ("Text", False), "oidc_jwks_json": ("Text", False),
        "saml_entity_id": ("Text", False), "saml_sso_url": ("Text", False), "saml_idp_cert_pem": ("Text", False),
        "saml_sp_acs_url": ("Text", False), "default_role": ("Text", True), "created_at_ms": ("Int64", True),
    },
    "auth_sso_replay": {
        "assertion_id": ("Text", False), "provider_id": ("Id", True), "expires_at_ms": ("Int64", True),
    },
    "auth_email_otps": {
        "id": ("Id", False), "email_normalized": ("Text", True), "purpose": ("Text", True),
        "code_hash": ("Text", True), "attempts": ("Int64", True), "max_attempts": ("Int64", True),
        "expires_at_ms": ("Int64", True), "consumed_at_ms": ("Int64", False), "created_at_ms": ("Int64", True),
    },
}


def assert_column_types_and_not_null(query_fn, dialect: str, tables: set[str], full_extensions: bool, tag: str) -> None:
    tmap = TYPE_MAP[dialect]
    for tbl in sorted(tables):
        expected = dict(EXPECTED_SCHEMA_COLUMNS[tbl])
        if CONTRACT_GEN != "0.1" and tbl == "auth_users":
            expected["disabled"] = ("Bool", True)
        if full_extensions and tbl == "auth_users":
            expected["two_factor_enabled"] = ("Bool", True)
            if CONTRACT_GEN != "0.1":
                expected["is_admin"] = ("Bool", True)
                expected["banned_at_ms"] = ("Int64", False)
                expected["ban_reason"] = ("Text", False)
                expected["is_anonymous"] = ("Bool", True)
        if full_extensions and tbl == "auth_sessions":
            expected["org_active_id"] = ("Id", False)
            expected["team_active_id"] = ("Id", False)
            if CONTRACT_GEN != "0.1":
                expected["impersonated_by"] = ("Id", False)
        if dialect == "sqlite":
            actual = {r[1]: (r[2].upper(), bool(r[3]) or bool(r[5])) for r in query_fn(f"PRAGMA table_info({tbl})")}
        else:
            rows = query_fn(
                "SELECT column_name, UPPER(data_type), (is_nullable = 'NO') FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = %s",
                (tbl,),
            )
            actual = {r[0]: (r[1], bool(r[2])) for r in rows}
        for col_name, (logical_type, must_not_null) in expected.items():
            if col_name not in actual:
                raise AssertionError(f"Missing column {tbl}.{col_name} ({tag})")
            got_type, got_nn = actual[col_name]
            want_type = tmap[logical_type]
            if got_type != want_type:
                raise AssertionError(f"Column {tbl}.{col_name} type mismatch ({tag}): expected {want_type}, got {got_type}")
            if must_not_null and not got_nn:
                raise AssertionError(f"Column {tbl}.{col_name} missing NOT NULL constraint ({tag})")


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
            stmts.append(f"ALTER TABLE {patch['table']} ADD COLUMN {c['name']} {tmap[c['type']]};")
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
        with ephemeral_postgres18() as dsn:
            with psycopg.connect(dsn, autocommit=True) as conn:
                def pg_exec(sql: str, params: tuple = ()) -> None:
                    conn.execute(sql, params)

                def pg_query(sql: str, params: tuple = ()) -> list[tuple]:
                    return conn.execute(sql, params).fetchall()

                exercise_engine_parity(pg_exec, pg_query, "postgres")

    uncaught = [k for k, v in mutations.items() if not v]
    if uncaught:
        raise AssertionError(f"Uncaught schema mutations: {uncaught}")
    return {k: "caught" for k in mutations}


def expect_integrity_error(exec_fn, integrity_exc, sql: str, params: tuple, label: str) -> None:
    try:
        exec_fn(sql, params)
    except integrity_exc:
        return
    raise AssertionError(f"Database constraint was not enforced: {label}")


def assert_core_tables_and_constraints(exec_fn, query_fn, bool_true, integrity_exc, tag: str) -> None:
    # 1. Full column coverage + PK/UNIQUE/FK checks across all 5 core tables (auth_migrations, auth_users, auth_sessions, auth_accounts, auth_verifications)
    exec_fn(
        "INSERT INTO auth_migrations(plugin_id, version, name, checksum, applied_at_ms) VALUES (%s, %s, %s, %s, %s)",
        (f"probe_{tag}", 99, "probe_mig", "0" * 64, 1000),
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_migrations(plugin_id, version, name, checksum, applied_at_ms) VALUES (%s, %s, %s, %s, %s)",
        (f"probe_{tag}", 99, "probe_dup", "1" * 64, 1001),
        "PRIMARY KEY(auth_migrations.plugin_id, version)",
    )
    exec_fn("DELETE FROM auth_migrations WHERE plugin_id = %s", (f"probe_{tag}",))

    uid = f"usr_probe_{tag}"
    sid = f"ses_probe_{tag}"
    aid = f"acc_probe_{tag}"
    vid = f"ver_probe_{tag}"
    email_norm = f"probe_{tag}@example.test"
    ses_hash = hashlib.sha256(f"ses_{tag}".encode()).hexdigest()
    ver_hash = hashlib.sha256(f"ver_{tag}".encode()).hexdigest()

    exec_fn(
        "INSERT INTO auth_users(id, email, email_normalized, email_verified, name, image, created_at_ms, updated_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        (uid, email_norm, email_norm, bool_true, "Probe", None, 1000, 1000),
    )
    exec_fn(
        "INSERT INTO auth_sessions(id, user_id, token_hash, expires_at_ms, ip_address, user_agent, mfa_verified_at_ms, created_at_ms, updated_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (sid, uid, ses_hash, 999999, "127.0.0.1", "BloodTest/1.0", None, 1000, 1000),
    )
    exec_fn(
        "INSERT INTO auth_accounts(id, user_id, provider_id, account_id, password_hash, access_token_enc, refresh_token_enc, access_token_expires_at_ms, scope, created_at_ms, updated_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (aid, uid, "credential", uid, "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$dGFn", None, None, None, "openid", 1000, 1000),
    )
    exec_fn(
        "INSERT INTO auth_verifications(id, identifier, kind, target_id, token_hash, payload_json, expires_at_ms, consumed_at_ms, created_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (vid, email_norm, "email_verify", uid, ver_hash, "{}", 999999, None, 1000),
    )

    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_users(id, email, email_normalized, email_verified, name, created_at_ms, updated_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s)",
        (uid, f"pk_{email_norm}", f"pk_{email_norm}", bool_true, "DupPK", 1001, 1001),
        "PRIMARY KEY(auth_users.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_users(id, email, email_normalized, email_verified, name, created_at_ms, updated_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s)",
        (f"{uid}_dup", email_norm, email_norm, bool_true, "Dup", 1001, 1001),
        "UNIQUE(auth_users.email_normalized)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_sessions(id, user_id, token_hash, expires_at_ms, created_at_ms, updated_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
        (sid, uid, hashlib.sha256(f"pk_ses_{tag}".encode()).hexdigest(), 999999, 1001, 1001),
        "PRIMARY KEY(auth_sessions.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_sessions(id, user_id, token_hash, expires_at_ms, created_at_ms, updated_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
        (f"{sid}_dup", uid, ses_hash, 999999, 1001, 1001),
        "UNIQUE(auth_sessions.token_hash)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_sessions(id, user_id, token_hash, expires_at_ms, created_at_ms, updated_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
        (f"{sid}_fk", "usr_nonexistent", hashlib.sha256(f"fk_{tag}".encode()).hexdigest(), 999999, 1001, 1001),
        "FOREIGN KEY(auth_sessions.user_id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_accounts(id, user_id, provider_id, account_id, created_at_ms, updated_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
        (aid, uid, "github", f"gh_pk_{tag}", 1001, 1001),
        "PRIMARY KEY(auth_accounts.id)",
    )
    # Composite UNIQUE(provider_id, account_id): same account_id under a different provider_id MUST succeed!
    exec_fn(
        "INSERT INTO auth_accounts(id, user_id, provider_id, account_id, created_at_ms, updated_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
        (f"{aid}_gh", uid, "github", uid, 1001, 1001),
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_accounts(id, user_id, provider_id, account_id, created_at_ms, updated_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
        (f"{aid}_dup", uid, "credential", uid, 1001, 1001),
        "UNIQUE(auth_accounts.provider_id, account_id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_accounts(id, user_id, provider_id, account_id, created_at_ms, updated_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
        (f"{aid}_fk", "usr_nonexistent", "github", f"gh_{tag}", 1001, 1001),
        "FOREIGN KEY(auth_accounts.user_id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_verifications(id, identifier, kind, token_hash, expires_at_ms, created_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
        (vid, email_norm, "email_verify", hashlib.sha256(f"pk_ver_{tag}".encode()).hexdigest(), 999999, 1001),
        "PRIMARY KEY(auth_verifications.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_verifications(id, identifier, kind, token_hash, expires_at_ms, created_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
        (f"{vid}_dup", email_norm, "email_verify", ver_hash, 999999, 1001),
        "UNIQUE(auth_verifications.token_hash)",
    )

    # Always verify ON DELETE CASCADE for BOTH auth_sessions and auth_accounts!
    exec_fn("DELETE FROM auth_users WHERE id = %s", (uid,))
    if query_fn("SELECT id FROM auth_sessions WHERE id = %s", (sid,)) != []:
        raise AssertionError(f"ON DELETE CASCADE failed on auth_sessions ({tag})")
    if query_fn("SELECT id FROM auth_accounts WHERE id = %s", (aid,)) != []:
        raise AssertionError(f"ON DELETE CASCADE failed on auth_accounts ({tag})")
    exec_fn("DELETE FROM auth_verifications WHERE id = %s", (vid,))


def assert_full_schema_and_constraints(exec_fn, query_fn, list_tables_fn, bool_true, blob_val, integrity_exc, tag: str) -> None:
    tables_after_full = set(list_tables_fn())
    if tables_after_full != REQUIRED_FULL_TABLES:
        raise AssertionError(f"Unexpected physical table set on full_10 ({tag}): {sorted(tables_after_full ^ REQUIRED_FULL_TABLES)}")

    assert_core_tables_and_constraints(exec_fn, query_fn, bool_true, integrity_exc, f"full_{tag}")

    surviving = query_fn("SELECT email_normalized, two_factor_enabled FROM auth_users WHERE id = %s", ("usr_stage1",))
    if len(surviving) != 1 or surviving[0][0] != "stage1@example.test" or surviving[0][1] not in (False, 0):
        raise AssertionError(f"Stage-1 user row or two_factor_enabled default missing ({tag}): {surviving}")
    sess_rows = query_fn("SELECT user_id, org_active_id, team_active_id FROM auth_sessions WHERE id = %s", ("ses_stage1",))
    if sess_rows != [("usr_stage1", None, None)]:
        raise AssertionError(f"Stage-1 session row or org_active_id/team_active_id columns missing ({tag}): {sess_rows}")

    exec_fn(
        "INSERT INTO auth_users(id, email, email_normalized, email_verified, name, created_at_ms, updated_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s)",
        ("usr_stage2", "stage2@example.test", "stage2@example.test", bool_true, "Stage2", 1500, 1500),
    )

    # Full column & constraint checks across all 12 plugin tables
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_two_factors(user_id, secret_enc, last_totp_step, enabled_at_ms) VALUES (%s, %s, %s, %s)",
        ("usr_missing", "enc:v1:1:abc", 0, 2000),
        "FOREIGN KEY(auth_two_factors.user_id)",
    )
    exec_fn("INSERT INTO auth_two_factors(user_id, secret_enc, last_totp_step, enabled_at_ms) VALUES (%s, %s, %s, %s)", ("usr_stage1", "enc:v1:1:abc", 10, 2000))
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_two_factors(user_id, secret_enc, last_totp_step, enabled_at_ms) VALUES (%s, %s, %s, %s)",
        ("usr_stage1", "enc:v1:1:def", 11, 2001),
        "PRIMARY KEY(auth_two_factors.user_id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_recovery_codes(id, user_id, code_hash, used_at_ms) VALUES (%s, %s, %s, %s)",
        ("rc_bad_fk", "usr_missing", "c" * 64, None),
        "FOREIGN KEY(auth_recovery_codes.user_id)",
    )
    exec_fn("INSERT INTO auth_recovery_codes(id, user_id, code_hash, used_at_ms) VALUES (%s, %s, %s, %s)", ("rc_1", "usr_stage1", "d" * 64, None))
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_recovery_codes(id, user_id, code_hash, used_at_ms) VALUES (%s, %s, %s, %s)",
        ("rc_1", "usr_stage1", "7" * 64, None),
        "PRIMARY KEY(auth_recovery_codes.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_recovery_codes(id, user_id, code_hash) VALUES (%s, %s, %s)",
        ("rc_dup", "usr_stage1", "d" * 64),
        "UNIQUE(auth_recovery_codes.code_hash)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_passkeys(id, user_id, name, credential_id, public_key_cose, alg, sign_count, backed_up, transports, created_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        ("pk_bad_fk", "usr_missing", "Key", "cred_fk", blob_val, -7, 1, bool_true, "internal", 2000),
        "FOREIGN KEY(auth_passkeys.user_id)",
    )
    exec_fn(
        "INSERT INTO auth_passkeys(id, user_id, name, credential_id, public_key_cose, alg, sign_count, backed_up, transports, created_at_ms, last_used_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        ("pk_1", "usr_stage1", "Key", "cred_1", blob_val, -7, 1, bool_true, "internal", 2000, None),
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_passkeys(id, user_id, name, credential_id, public_key_cose, alg, sign_count, backed_up, transports, created_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        ("pk_1", "usr_stage1", "KeyPk", "cred_pk_other", blob_val, -7, 1, bool_true, "internal", 2001),
        "PRIMARY KEY(auth_passkeys.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_passkeys(id, user_id, name, credential_id, public_key_cose, alg, sign_count, backed_up, transports, created_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        ("pk_dup", "usr_stage1", "Key2", "cred_1", blob_val, -7, 1, bool_true, "internal", 2001),
        "UNIQUE(auth_passkeys.credential_id)",
    )

    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_teams(id, org_id, name, slug, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("tm_bad", "org_missing", "Ghost", "ghost", 2000),
        "FOREIGN KEY(auth_teams.org_id)",
    )
    exec_fn("INSERT INTO auth_organizations(id, name, slug, created_at_ms) VALUES (%s, %s, %s, %s)", ("org_1", "Acme", "acme", 2000))
    exec_fn("INSERT INTO auth_organizations(id, name, slug, created_at_ms) VALUES (%s, %s, %s, %s)", ("org_2", "Beta", "beta", 2000))
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_organizations(id, name, slug, created_at_ms) VALUES (%s, %s, %s, %s)",
        ("org_1", "AcmePk", "acme-pk", 2001),
        "PRIMARY KEY(auth_organizations.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_organizations(id, name, slug, created_at_ms) VALUES (%s, %s, %s, %s)",
        ("org_dup", "Acme2", "acme", 2001),
        "UNIQUE(auth_organizations.slug)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_members(id, org_id, user_id, roles_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("mem_bad_org", "org_missing", "usr_stage1", '["member"]', 2000),
        "FOREIGN KEY(auth_members.org_id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_members(id, org_id, user_id, roles_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("mem_bad_usr", "org_1", "usr_missing", '["member"]', 2000),
        "FOREIGN KEY(auth_members.user_id)",
    )
    exec_fn("INSERT INTO auth_members(id, org_id, user_id, roles_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("mem_1", "org_1", "usr_stage1", '["owner"]', 2000))
    exec_fn("INSERT INTO auth_members(id, org_id, user_id, roles_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("mem_2", "org_1", "usr_stage2", '["member"]', 2000))
    # Composite UNIQUE(org_id, user_id): same user_id in org_2 MUST succeed!
    exec_fn("INSERT INTO auth_members(id, org_id, user_id, roles_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("mem_org2", "org_2", "usr_stage1", '["owner"]', 2000))
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_members(id, org_id, user_id, roles_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("mem_1", "org_2", "usr_stage2", '["member"]', 2001),
        "PRIMARY KEY(auth_members.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_members(id, org_id, user_id, roles_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("mem_dup", "org_1", "usr_stage1", '["member"]', 2001),
        "UNIQUE(auth_members.org_id, user_id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_invitations(id, org_id, email_normalized, role, token_hash, inviter_user_id, expires_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s)",
        ("inv_bad_org", "org_missing", "x@acme.test", "member", "9" * 64, "usr_stage2", 999999),
        "FOREIGN KEY(auth_invitations.org_id)",
    )
    exec_fn(
        "INSERT INTO auth_invitations(id, org_id, email_normalized, role, token_hash, inviter_user_id, expires_at_ms, accepted_at_ms, revoked_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
        ("inv_1", "org_1", "invitee@acme.test", "member", "e" * 64, "usr_stage2", 999999, None, None),
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_invitations(id, org_id, email_normalized, role, token_hash, inviter_user_id, expires_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s)",
        ("inv_1", "org_1", "invitee_pk@acme.test", "member", "6" * 64, "usr_stage2", 999999),
        "PRIMARY KEY(auth_invitations.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_invitations(id, org_id, email_normalized, role, token_hash, inviter_user_id, expires_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s)",
        ("inv_dup", "org_1", "invitee2@acme.test", "member", "e" * 64, "usr_stage2", 999999),
        "UNIQUE(auth_invitations.token_hash)",
    )
    exec_fn("INSERT INTO auth_teams(id, org_id, name, slug, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("tm_1", "org_1", "Core", "core", 2000))
    # Composite UNIQUE(org_id, slug): same slug="core" in org_2 MUST succeed!
    exec_fn("INSERT INTO auth_teams(id, org_id, name, slug, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("tm_2", "org_2", "Core", "core", 2000))
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_teams(id, org_id, name, slug, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("tm_1", "org_1", "CorePk", "core-pk", 2001),
        "PRIMARY KEY(auth_teams.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_teams(id, org_id, name, slug, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("tm_dup", "org_1", "Core2", "core", 2001),
        "UNIQUE(auth_teams.org_id, slug)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_team_members(id, team_id, org_id, user_id, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("tmm_bad_tm", "tm_missing", "org_1", "usr_stage1", 2000),
        "FOREIGN KEY(auth_team_members.team_id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_team_members(id, team_id, org_id, user_id, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("tmm_bad_usr", "tm_1", "org_1", "usr_missing", 2000),
        "FOREIGN KEY(auth_team_members.user_id)",
    )
    exec_fn("INSERT INTO auth_team_members(id, team_id, org_id, user_id, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("tmm_1", "tm_1", "org_1", "usr_stage1", 2000))
    exec_fn("INSERT INTO auth_team_members(id, team_id, org_id, user_id, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("tmm_2", "tm_1", "org_1", "usr_stage2", 2000))
    # Composite UNIQUE(team_id, user_id): same user_id in tm_2 MUST succeed!
    exec_fn("INSERT INTO auth_team_members(id, team_id, org_id, user_id, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("tmm_tm2", "tm_2", "org_2", "usr_stage1", 2000))
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_team_members(id, team_id, org_id, user_id, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("tmm_1", "tm_2", "org_2", "usr_stage2", 2001),
        "PRIMARY KEY(auth_team_members.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_team_members(id, team_id, org_id, user_id, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("tmm_dup", "tm_1", "org_1", "usr_stage1", 2001),
        "UNIQUE(auth_team_members.team_id, user_id)",
    )
    exec_fn("INSERT INTO auth_org_roles(id, org_id, name, permissions_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("rol_1", "org_1", "ops", '["projects:read"]', 2000))
    # Composite UNIQUE(org_id, name): same role name="ops" in org_2 MUST succeed!
    exec_fn("INSERT INTO auth_org_roles(id, org_id, name, permissions_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)", ("rol_2", "org_2", "ops", '["projects:read"]', 2000))
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_org_roles(id, org_id, name, permissions_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("rol_1", "org_1", "ops_pk", "[]", 2001),
        "PRIMARY KEY(auth_org_roles.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_org_roles(id, org_id, name, permissions_json, created_at_ms) VALUES (%s, %s, %s, %s, %s)",
        ("rol_dup", "org_1", "ops", '[]', 2001),
        "UNIQUE(auth_org_roles.org_id, name)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_api_keys(id, name, key_prefix, key_hash, owner_user_id, org_id, scopes_json, created_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        ("ak_bad_usr", "CI", "zrl_", "8" * 64, "usr_missing", "org_1", "[]", 2000),
        "FOREIGN KEY(auth_api_keys.owner_user_id)",
    )
    exec_fn(
        "INSERT INTO auth_api_keys(id, name, key_prefix, key_hash, owner_user_id, org_id, scopes_json, rate_limit_max, rate_limit_window_ms, expires_at_ms, revoked_at_ms, last_used_at_ms, created_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        ("ak_1", "CI", "zrl_", "f" * 64, "usr_stage1", "org_1", '["projects:read"]', 100, 60000, None, None, None, 2000),
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_api_keys(id, name, key_prefix, key_hash, owner_user_id, org_id, scopes_json, created_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        ("ak_1", "CIPk", "zrl_", "5" * 64, "usr_stage1", "org_1", "[]", 2001),
        "PRIMARY KEY(auth_api_keys.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_api_keys(id, name, key_prefix, key_hash, owner_user_id, org_id, scopes_json, created_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        ("ak_dup", "CI2", "zrl_", "f" * 64, "usr_stage1", "org_1", "[]", 2001),
        "UNIQUE(auth_api_keys.key_hash)",
    )
    exec_fn(
        "INSERT INTO auth_sso_providers(id, org_id, kind, domain, domain_verified, domain_token_hash, oidc_issuer, oidc_client_id, oidc_client_secret_enc, oidc_jwks_json, saml_entity_id, saml_sso_url, saml_idp_cert_pem, saml_sp_acs_url, default_role, created_at_ms) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        ("sso_1", "org_1", "saml", "acme.test", bool_true, "1" * 64, None, None, None, None, "https://idp.acme.test", "https://idp.acme.test/sso", "PEM", "https://app.example.test/acs", "member", 2000),
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_sso_providers(id, org_id, kind, domain, domain_verified, default_role, created_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s)",
        ("sso_1", "org_1", "saml", "acme-pk.test", bool_true, "member", 2001),
        "PRIMARY KEY(auth_sso_providers.id)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_sso_providers(id, org_id, kind, domain, domain_verified, default_role, created_at_ms) VALUES (%s, %s, %s, %s, %s, %s, %s)",
        ("sso_dup", "org_1", "saml", "acme.test", bool_true, "member", 2001),
        "UNIQUE(auth_sso_providers.domain)",
    )
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_sso_replay(assertion_id, provider_id, expires_at_ms) VALUES (%s, %s, %s)",
        ("_assert_bad_fk", "sso_missing", 999999),
        "FOREIGN KEY(auth_sso_replay.provider_id)",
    )
    exec_fn("INSERT INTO auth_sso_replay(assertion_id, provider_id, expires_at_ms) VALUES (%s, %s, %s)", ("_assert_1", "sso_1", 999999))
    expect_integrity_error(
        exec_fn, integrity_exc,
        "INSERT INTO auth_sso_replay(assertion_id, provider_id, expires_at_ms) VALUES (%s, %s, %s)",
        ("_assert_1", "sso_1", 999999),
        "PRIMARY KEY(auth_sso_replay.assertion_id)",
    )
    if CONTRACT_GEN != "0.1":
        exec_fn(
            "INSERT INTO auth_email_otps(id, email_normalized, purpose, code_hash, attempts, max_attempts, expires_at_ms, consumed_at_ms, created_at_ms) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            ("otp_1", "stage1@example.test", "sign_in", "a" * 64, 0, 5, 999999, None, 2000),
        )
        expect_integrity_error(
            exec_fn, integrity_exc,
            "INSERT INTO auth_email_otps(id, email_normalized, purpose, code_hash, attempts, max_attempts, expires_at_ms, created_at_ms) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            ("otp_1", "stage1@example.test", "sign_in", "b" * 64, 0, 5, 999999, 2001),
            "PRIMARY KEY(auth_email_otps.id)",
        )
        exec_fn("DELETE FROM auth_email_otps WHERE id = %s", ("otp_1",))

    # 1. Cascade checks from auth_users deletion (usr_stage1 deleted while usr_stage2 & org_1 remain)
    exec_fn("DELETE FROM auth_users WHERE id = %s", ("usr_stage1",))
    for tbl, col, val in (
        ("auth_sessions", "id", "ses_stage1"),
        ("auth_accounts", "id", "acc_stage1"),
        ("auth_members", "id", "mem_1"),
        ("auth_team_members", "id", "tmm_1"),
        ("auth_two_factors", "user_id", "usr_stage1"),
        ("auth_recovery_codes", "id", "rc_1"),
        ("auth_passkeys", "id", "pk_1"),
        ("auth_api_keys", "id", "ak_1"),
    ):
        if query_fn(f"SELECT {col} FROM {tbl} WHERE {col} = %s", (val,)) != []:
            raise AssertionError(f"ON DELETE CASCADE from auth_users failed on {tbl} ({tag})")

    # 2. Cascade checks from auth_organizations deletion (usr_stage2 rows must cascade via org_1 -> teams/sso)
    exec_fn("DELETE FROM auth_organizations WHERE id = %s", ("org_1",))
    for tbl, col, val in (
        ("auth_members", "id", "mem_2"),
        ("auth_invitations", "id", "inv_1"),
        ("auth_teams", "id", "tm_1"),
        ("auth_team_members", "id", "tmm_2"),
        ("auth_org_roles", "id", "rol_1"),
        ("auth_sso_providers", "id", "sso_1"),
        ("auth_sso_replay", "assertion_id", "_assert_1"),
    ):
        if query_fn(f"SELECT {col} FROM {tbl} WHERE {col} = %s", (val,)) != []:
            raise AssertionError(f"ON DELETE CASCADE from auth_organizations failed on {tbl} ({tag})")
    exec_fn("DELETE FROM auth_organizations WHERE id = %s", ("org_2",))
    exec_fn("DELETE FROM auth_users WHERE id = %s", ("usr_stage2",))


def seed_stage1_rows(exec_fn, bool_true) -> None:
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


def verify_product_adapter(adapter: Path, run_postgres: bool) -> dict[str, bool]:
    checked = {"sqlite": False, "postgres": False}

    # 1. SQLite generate-sql checks (both core_ep and full_10)
    sq_core_ddl = subprocess.check_output([str(adapter), "generate-sql", "--preset", "core_ep", "--dialect", "sqlite"], text=True, timeout=30)
    with sqlite3.connect(":memory:") as mem_core:
        mem_core.execute("PRAGMA foreign_keys = ON")
        mem_core.executescript(sq_core_ddl)
        tables = {r[0] for r in mem_core.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
        if tables != CORE_EP_TABLES:
            raise AssertionError(f"SQLite core_ep generate-sql unexpected tables: {sorted(tables)}")
        assert_column_types_and_not_null(
            lambda sql, params=(): mem_core.execute(sql.replace("%s", "?"), params).fetchall(),
            "sqlite", CORE_EP_TABLES, False, "sq_core_ddl",
        )
        assert_core_tables_and_constraints(
            lambda sql, params=(): mem_core.execute(sql.replace("%s", "?"), params),
            lambda sql, params=(): mem_core.execute(sql.replace("%s", "?"), params).fetchall(),
            1, sqlite3.IntegrityError, "sq_core_ddl",
        )

    sq_b2b_ddl = subprocess.check_output([str(adapter), "generate-sql", "--preset", "b2b_only", "--dialect", "sqlite"], text=True, timeout=30)
    with sqlite3.connect(":memory:") as mem_b2b:
        mem_b2b.execute("PRAGMA foreign_keys = ON")
        mem_b2b.executescript(sq_b2b_ddl)
        b2b_tables = {r[0] for r in mem_b2b.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
        if b2b_tables != B2B_ONLY_TABLES:
            raise AssertionError(f"SQLite b2b_only generate-sql unexpected tables: {sorted(b2b_tables ^ B2B_ONLY_TABLES)}")
        assert_core_tables_and_constraints(
            lambda sql, params=(): mem_b2b.execute(sql.replace("%s", "?"), params),
            lambda sql, params=(): mem_b2b.execute(sql.replace("%s", "?"), params).fetchall(),
            1, sqlite3.IntegrityError, "sq_b2b_ddl",
        )

    sq_ddl = subprocess.check_output([str(adapter), "generate-sql", "--preset", FULL_PRESET, "--dialect", "sqlite"], text=True, timeout=30)
    with sqlite3.connect(":memory:") as mem:
        mem.execute("PRAGMA foreign_keys = ON")
        mem.executescript(sq_ddl)
        seed_stage1_rows(lambda sql, params=(): mem.execute(sql.replace("%s", "?"), params), 1)
        assert_column_types_and_not_null(
            lambda sql, params=(): mem.execute(sql.replace("%s", "?"), params).fetchall(),
            "sqlite", REQUIRED_FULL_TABLES, True, "sq_full_ddl",
        )
        assert_full_schema_and_constraints(
            lambda sql, params=(): mem.execute(sql.replace("%s", "?"), params),
            lambda sql, params=(): mem.execute(sql.replace("%s", "?"), params).fetchall(),
            lambda: [r[0] for r in mem.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()],
            1, b"\xa5\x01\x02", sqlite3.IntegrityError, "sq_full_ddl",
        )

    # 2. Staged SQLite migrate: core_ep -> full preset -> idempotency -> tamper rejection
    with tempfile.TemporaryDirectory(prefix="blood-auth-prod-mig-") as tmp:
        sq_file = Path(tmp) / "prod.sqlite"
        sq_url = f"sqlite://{sq_file}"
        subprocess.run([str(adapter), "migrate", "--preset", "core_ep", "--db", sq_url], check=True, timeout=30)
        with sqlite_conn(sq_file) as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
            if tables != CORE_EP_TABLES:
                raise AssertionError(f"SQLite core_ep migrate unexpected tables: {sorted(tables)}")
            stage1_plugins = {r[0] for r in conn.execute("SELECT DISTINCT plugin_id FROM auth_migrations").fetchall()}
            if not stage1_plugins <= {"core", "email-password"} or "core" not in stage1_plugins:
                raise AssertionError(f"SQLite core_ep recorded unexpected plugins: {sorted(stage1_plugins)}")
            assert_core_tables_and_constraints(
                lambda sql, params=(): conn.execute(sql.replace("%s", "?"), params),
                lambda sql, params=(): conn.execute(sql.replace("%s", "?"), params).fetchall(),
                1, sqlite3.IntegrityError, "sq_core_mig",
            )
            seed_stage1_rows(lambda sql, params=(): conn.execute(sql.replace("%s", "?"), params), 1)

        subprocess.run([str(adapter), "migrate", "--preset", "b2b_only", "--db", sq_url], check=True, timeout=30)
        with sqlite_conn(sq_file) as conn:
            b2b_mig_tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
            if b2b_mig_tables != B2B_ONLY_TABLES:
                raise AssertionError(f"SQLite b2b_only migrate unexpected tables: {sorted(b2b_mig_tables ^ B2B_ONLY_TABLES)}")

        subprocess.run([str(adapter), "migrate", "--preset", FULL_PRESET, "--db", sq_url], check=True, timeout=30)
        subprocess.run([str(adapter), "migrate", "--preset", FULL_PRESET, "--db", sq_url], check=True, timeout=30)

        with sqlite_conn(sq_file) as conn:
            sq_plugins = {r[0] for r in conn.execute("SELECT DISTINCT plugin_id FROM auth_migrations").fetchall()}
            if missing_sq_plugins := (REQUIRED_MIGRATED_PLUGINS - sq_plugins):
                raise AssertionError(f"SQLite auth_migrations missing migrated plugins: {sorted(missing_sq_plugins)}")
            assert_column_types_and_not_null(
                lambda sql, params=(): conn.execute(sql.replace("%s", "?"), params).fetchall(),
                "sqlite", REQUIRED_FULL_TABLES, True, "sq_full_mig",
            )
            assert_full_schema_and_constraints(
                lambda sql, params=(): conn.execute(sql.replace("%s", "?"), params),
                lambda sql, params=(): conn.execute(sql.replace("%s", "?"), params).fetchall(),
                lambda: [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()],
                1, b"\xa5\x01\x02", sqlite3.IntegrityError, "sq_full_mig",
            )
            conn.execute("UPDATE auth_migrations SET checksum = 'corrupted_hash' WHERE plugin_id = 'core'")

        if subprocess.run([str(adapter), "migrate", "--preset", FULL_PRESET, "--db", sq_url], capture_output=True, text=True).returncode == 0:
            raise AssertionError("blood-auth migrate failed to reject tampered checksum on SQLite")
        checked["sqlite"] = True

    if run_postgres:
        pg_core_ddl = subprocess.check_output([str(adapter), "generate-sql", "--preset", "core_ep", "--dialect", "postgres"], text=True, timeout=30)
        pg_b2b_ddl = subprocess.check_output([str(adapter), "generate-sql", "--preset", "b2b_only", "--dialect", "postgres"], text=True, timeout=30)
        pg_ddl = subprocess.check_output([str(adapter), "generate-sql", "--preset", FULL_PRESET, "--dialect", "postgres"], text=True, timeout=30)
        with ephemeral_postgres18() as dsn:
            with psycopg.connect(dsn, autocommit=True) as admin:
                admin.execute("CREATE DATABASE ddl_core_probe")
                admin.execute("CREATE DATABASE ddl_b2b_probe")
                admin.execute("CREATE DATABASE ddl_probe")

            core_probe_dsn = dsn.rsplit("/", 1)[0] + "/ddl_core_probe"
            with psycopg.connect(core_probe_dsn, autocommit=True) as cconn:
                cconn.execute(pg_core_ddl)
                pg_tables = {r[0] for r in cconn.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'").fetchall()}
                if pg_tables != CORE_EP_TABLES:
                    raise AssertionError(f"Postgres core_ep generate-sql unexpected tables: {sorted(pg_tables)}")
                assert_core_tables_and_constraints(
                    lambda sql, params=(): cconn.execute(sql, params),
                    lambda sql, params=(): cconn.execute(sql, params).fetchall(),
                    True, psycopg.IntegrityError, "pg_core_ddl",
                )

            b2b_probe_dsn = dsn.rsplit("/", 1)[0] + "/ddl_b2b_probe"
            with psycopg.connect(b2b_probe_dsn, autocommit=True) as bconn:
                bconn.execute(pg_b2b_ddl)
                pg_b2b_tables = {r[0] for r in bconn.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'").fetchall()}
                if pg_b2b_tables != B2B_ONLY_TABLES:
                    raise AssertionError(f"Postgres b2b_only generate-sql unexpected tables: {sorted(pg_b2b_tables ^ B2B_ONLY_TABLES)}")
                assert_core_tables_and_constraints(
                    lambda sql, params=(): bconn.execute(sql, params),
                    lambda sql, params=(): bconn.execute(sql, params).fetchall(),
                    True, psycopg.IntegrityError, "pg_b2b_ddl",
                )

            ddl_dsn = dsn.rsplit("/", 1)[0] + "/ddl_probe"
            with psycopg.connect(ddl_dsn, autocommit=True) as ddl_conn:
                ddl_conn.execute(pg_ddl)
                seed_stage1_rows(lambda sql, params=(): ddl_conn.execute(sql, params), True)
                assert_column_types_and_not_null(
                    lambda sql, params=(): ddl_conn.execute(sql, params).fetchall(),
                    "postgres", REQUIRED_FULL_TABLES, True, "pg_full_ddl",
                )
                assert_full_schema_and_constraints(
                    lambda sql, params=(): ddl_conn.execute(sql, params),
                    lambda sql, params=(): ddl_conn.execute(sql, params).fetchall(),
                    lambda: [r[0] for r in ddl_conn.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'").fetchall()],
                    True, b"\xa5\x01\x02", psycopg.IntegrityError, "pg_full_ddl",
                )

            subprocess.run([str(adapter), "migrate", "--preset", "core_ep", "--db", dsn], check=True, timeout=30)
            with psycopg.connect(dsn, autocommit=True) as conn:
                pg_stage1_tables = {r[0] for r in conn.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'").fetchall()}
                if pg_stage1_tables != CORE_EP_TABLES:
                    raise AssertionError(f"Postgres core_ep migrate unexpected tables: {sorted(pg_stage1_tables)}")
                stage1_pg_plugins = {r[0] for r in conn.execute("SELECT DISTINCT plugin_id FROM auth_migrations").fetchall()}
                if not stage1_pg_plugins <= {"core", "email-password"} or "core" not in stage1_pg_plugins:
                    raise AssertionError(f"Postgres core_ep recorded unexpected plugins: {sorted(stage1_pg_plugins)}")
                assert_core_tables_and_constraints(
                    lambda sql, params=(): conn.execute(sql, params),
                    lambda sql, params=(): conn.execute(sql, params).fetchall(),
                    True, psycopg.IntegrityError, "pg_core_mig",
                )
                seed_stage1_rows(lambda sql, params=(): conn.execute(sql, params), True)

            subprocess.run([str(adapter), "migrate", "--preset", "b2b_only", "--db", dsn], check=True, timeout=30)
            with psycopg.connect(dsn, autocommit=True) as conn:
                pg_b2b_mig_tables = {r[0] for r in conn.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'").fetchall()}
                if pg_b2b_mig_tables != B2B_ONLY_TABLES:
                    raise AssertionError(f"Postgres b2b_only migrate unexpected tables: {sorted(pg_b2b_mig_tables ^ B2B_ONLY_TABLES)}")

            subprocess.run([str(adapter), "migrate", "--preset", FULL_PRESET, "--db", dsn], check=True, timeout=30)
            subprocess.run([str(adapter), "migrate", "--preset", FULL_PRESET, "--db", dsn], check=True, timeout=30)
            with psycopg.connect(dsn, autocommit=True) as conn:
                pg_plugins = {r[0] for r in conn.execute("SELECT DISTINCT plugin_id FROM auth_migrations").fetchall()}
                if missing_pg_plugins := (REQUIRED_MIGRATED_PLUGINS - pg_plugins):
                    raise AssertionError(f"PostgreSQL auth_migrations missing migrated plugins: {sorted(missing_pg_plugins)}")
                assert_column_types_and_not_null(
                    lambda sql, params=(): conn.execute(sql, params).fetchall(),
                    "postgres", REQUIRED_FULL_TABLES, True, "pg_full_mig",
                )
                assert_full_schema_and_constraints(
                    lambda sql, params=(): conn.execute(sql, params),
                    lambda sql, params=(): conn.execute(sql, params).fetchall(),
                    lambda: [r[0] for r in conn.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'").fetchall()],
                    True, b"\xa5\x01\x02", psycopg.IntegrityError, "pg_full_mig",
                )
                conn.execute("UPDATE auth_migrations SET checksum = 'corrupted_hash' WHERE plugin_id = 'core'")

            if subprocess.run([str(adapter), "migrate", "--preset", FULL_PRESET, "--db", dsn], capture_output=True, text=True).returncode == 0:
                raise AssertionError("blood-auth migrate failed to reject tampered checksum on PostgreSQL 18")
            checked["postgres"] = True
    return checked


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", type=Path)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("target/evidence/schema.json"))
    args = ap.parse_args()

    configure_generation(detect_contract_generation(args.adapter))
    run_pg = not args.quick
    mutations = verify_mutations_and_reference(run_pg)
    prod = {"sqlite": False, "postgres": False}
    if args.adapter:
        prod = verify_product_adapter(args.adapter, run_pg)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "suite": "schema",
        "contract_generation": CONTRACT_GEN,
        "postgres18_exercised": run_pg,
        "mutations": mutations,
        "product_engines": prod,
        "product_status": "verified" if args.adapter else "unassessed",
    }, indent=2) + "\n")
    print(f"V5 schema (gen={CONTRACT_GEN}): sqlite+pg18={run_pg}, {len(mutations)} mutations caught, product={prod}")


if __name__ == "__main__":
    main()

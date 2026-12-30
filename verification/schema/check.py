#!/usr/bin/env python3
"""V5 Schema IR & Per-Plugin Topological Migrator verifier across SQLite and PostgreSQL 18."""
from __future__ import annotations

import argparse
from collections import deque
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


def topo_sort_plugins(specs: list[dict]) -> list[dict]:
    by_id = {s["id"]: s for s in specs}
    indeg: dict[str, int] = {s["id"]: 0 for s in specs}
    edges: dict[str, list[str]] = {s["id"]: [] for s in specs}
    for s in specs:
        for dep in s.get("depends_on", []):
            if dep not in by_id:
                raise ValueError(f"missing_plugin_dependency:{s['id']}->{dep}")
            edges[dep].append(s["id"])
            indeg[s["id"]] += 1
    q = deque(sorted(k for k, v in indeg.items() if v == 0))
    order: list[dict] = []
    while q:
        cur = q.popleft()
        order.append(by_id[cur])
        for nxt in sorted(edges[cur]):
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                q.append(nxt)
    if len(order) != len(specs):
        raise ValueError("cyclic_plugin_dependency")
    return order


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
    # Stage 1: core only
    assert apply_reference_migrations(exec_fn, query_fn, REFERENCE_SPECS[:1], dialect) == 1
    exec_fn(
        "INSERT INTO auth_users(id, email, email_normalized, email_verified, name, created_at_ms) VALUES (%s, %s, %s, %s, %s, %s)",
        ("usr_1", "Ada@Example.com", "ada@example.com", True if dialect == "postgres" else 1, "Ada", 1000),
    )
    exec_fn(
        "INSERT INTO auth_sessions(id, user_id, token_hash, expires_at_ms) VALUES (%s, %s, %s, %s)",
        ("ses_1", "usr_1", "a" * 64, 999999),
    )
    # Stage 2: add team + organization out-of-order -> topo-sorted cleanly, existing rows preserved!
    assert apply_reference_migrations(exec_fn, query_fn, [REFERENCE_SPECS[0], REFERENCE_SPECS[2], REFERENCE_SPECS[1]], dialect) == 2
    assert apply_reference_migrations(exec_fn, query_fn, REFERENCE_SPECS, dialect) == 0
    rows = query_fn("SELECT user_id, org_active_id FROM auth_sessions WHERE id = %s", ("ses_1",))
    assert rows == [("usr_1", None)]
    # Cascade delete parity across SQLite and PostgreSQL 18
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


def verify_product_adapter(adapter: Path, run_postgres: bool) -> dict[str, bool]:
    checked = {"sqlite": False, "postgres": False}
    for dialect in ("sqlite", "postgres"):
        out = subprocess.check_output(
            [str(adapter), "generate-sql", "--preset", "full_10", "--dialect", dialect],
            text=True,
            timeout=30,
        )
        for required_tbl in (
            "auth_migrations", "auth_users", "auth_sessions", "auth_accounts", "auth_verifications",
            "auth_two_factors", "auth_recovery_codes", "auth_passkeys", "auth_organizations",
            "auth_members", "auth_invitations", "auth_teams", "auth_team_members",
            "auth_org_roles", "auth_api_keys", "auth_sso_providers", "auth_sso_replay",
        ):
            if required_tbl not in out:
                raise AssertionError(f"Missing table {required_tbl} in {dialect} DDL output")

    with tempfile.TemporaryDirectory(prefix="blood-auth-prod-mig-") as tmp:
        sq_file = Path(tmp) / "prod.sqlite"
        sq_url = f"sqlite://{sq_file}"
        subprocess.run([str(adapter), "migrate", "--preset", "core_ep", "--db", sq_url], check=True, timeout=30)
        subprocess.run([str(adapter), "migrate", "--preset", "full_10", "--db", sq_url], check=True, timeout=30)
        # Idempotent re-run
        subprocess.run([str(adapter), "migrate", "--preset", "full_10", "--db", sq_url], check=True, timeout=30)
        # Checksum tamper must fail closed
        with sqlite3.connect(sq_file) as conn:
            conn.execute("UPDATE auth_migrations SET checksum = 'corrupted_hash' WHERE plugin_id = 'core'")
            conn.commit()
        tampered = subprocess.run([str(adapter), "migrate", "--preset", "full_10", "--db", sq_url], capture_output=True, text=True)
        if tampered.returncode == 0:
            raise AssertionError("blood-auth migrate failed to reject tampered checksum on SQLite")
        checked["sqlite"] = True

    if run_postgres:
        with ephemeral_postgres18() as pg:
            dsn = str(pg["dsn"])
            subprocess.run([str(adapter), "migrate", "--preset", "core_ep", "--db", dsn], check=True, timeout=30)
            subprocess.run([str(adapter), "migrate", "--preset", "full_10", "--db", dsn], check=True, timeout=30)
            with psycopg.connect(dsn, autocommit=True) as conn:
                rows = conn.execute("SELECT DISTINCT plugin_id FROM auth_migrations").fetchall()
                if len(rows) < 11:
                    raise AssertionError(f"Expected core + 10 plugins in PostgreSQL auth_migrations, got {rows}")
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

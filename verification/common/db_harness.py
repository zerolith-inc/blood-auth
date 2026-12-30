#!/usr/bin/env python3
"""Ephemeral PostgreSQL 18 cluster and SQLite helpers for independent blood-auth verification."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import time
from typing import Iterator

import psycopg


def audit_db_no_plaintext_secrets(
    db_url: str,
    raw_secrets: list[str],
    required_hashes: list[tuple[str, str, str | tuple[str, ...]]] = (),
) -> None:
    non_empty_secrets = [s for s in raw_secrets if s]
    cells: list[str] = []

    def check_hashes(fetch_col_fn) -> None:
        for tbl, col, candidate_spec in required_hashes:
            candidates = (candidate_spec,) if isinstance(candidate_spec, str) else candidate_spec
            wants = {hashlib.sha256(c.encode()).hexdigest() for c in candidates if c}
            got = set(fetch_col_fn(tbl, col))
            if not (wants & got):
                raise AssertionError(f"Expected SHA-256 hash of secret missing from {tbl}.{col}")

    if db_url.startswith("sqlite://"):
        sq_path = Path(db_url.removeprefix("sqlite://"))
        with sqlite3.connect(sq_path) as conn:
            check_hashes(lambda tbl, col: [r[0] for r in conn.execute(f"SELECT {col} FROM {tbl}").fetchall()])
            tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()]
            for t in tables:
                for row in conn.execute(f"SELECT * FROM {t}").fetchall():
                    cells.extend(str(c) for c in row if c is not None)
    else:
        with psycopg.connect(db_url) as conn:
            check_hashes(lambda tbl, col: [r[0] for r in conn.execute(f"SELECT {col} FROM {tbl}").fetchall()])
            tables = [r[0] for r in conn.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'").fetchall()]
            for t in tables:
                for row in conn.execute(f"SELECT * FROM {t}").fetchall():
                    cells.extend(str(c) for c in row if c is not None)

    for secret in non_empty_secrets:
        for cell in cells:
            if secret in cell:
                raise AssertionError(f"Plaintext secret leaked into database cell: {cell[:80]}")


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def sqlite_conn(db_path: Path) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def ephemeral_postgres18() -> Iterator[str]:
    with tempfile.TemporaryDirectory(prefix="blood-auth-pg18-") as tmp:
        root = Path(tmp)
        pgdata = root / "data"
        logfile = root / "pg.log"
        port = free_tcp_port()
        env = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}

        subprocess.run(
            ["initdb", "-D", str(pgdata), "-U", "postgres", "-A", "trust", "--encoding=UTF8", "--no-locale"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=True,
        )
        conf = pgdata / "postgresql.conf"
        with conf.open("a") as f:
            f.write(f"\nlisten_addresses = '127.0.0.1'\nport = {port}\nunix_socket_directories = ''\nfsync = off\nsynchronous_commit = off\nmax_connections = 64\n")

        start_res = subprocess.run(
            ["pg_ctl", "-D", str(pgdata), "-l", str(logfile), "-w", "start"],
            env=env,
            capture_output=True,
            text=True,
        )
        if start_res.returncode != 0:
            log_tail = logfile.read_text() if logfile.is_file() else ""
            raise RuntimeError(f"pg_ctl start failed:\n{start_res.stderr}\n{log_tail}")
        dsn = f"postgresql://postgres@127.0.0.1:{port}/postgres"
        try:
            for _ in range(50):
                try:
                    with psycopg.connect(dsn, autocommit=True) as conn:
                        conn.execute("SELECT 1")
                    break
                except psycopg.OperationalError:
                    time.sleep(0.05)
            yield dsn
        finally:
            subprocess.run(
                ["pg_ctl", "-D", str(pgdata), "-m", "immediate", "stop"],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )

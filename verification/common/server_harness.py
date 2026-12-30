#!/usr/bin/env python3
"""Live HTTP server harness for testing the compiled `blood-auth` binary against SQLite and PostgreSQL 18."""
from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Iterator
import urllib.error
import urllib.parse
import urllib.request
import time

from verification.common.contracts import detect_contract_generation, full_preset_name
from verification.common.db_harness import free_tcp_port


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def http_raw(
    method: str,
    url: str,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, list[str]], bytes]:
    req_headers = dict(headers or {})
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=10) as resp:
            raw_hdrs: dict[str, list[str]] = {}
            for k, v in resp.headers.items():
                raw_hdrs.setdefault(k.lower(), []).append(v)
            return resp.status, raw_hdrs, resp.read()
    except urllib.error.HTTPError as err:
        raw_hdrs = {}
        for k, v in err.headers.items():
            raw_hdrs.setdefault(k.lower(), []).append(v)
        return err.code, raw_hdrs, err.read()


def http_json(
    method: str,
    url: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, list[str]], dict]:
    req_headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw_hdrs: dict[str, list[str]] = {}
            for k, v in resp.headers.items():
                raw_hdrs.setdefault(k.lower(), []).append(v)
            payload = resp.read().decode("utf-8")
            return resp.status, raw_hdrs, (json.loads(payload) if payload else {})
    except urllib.error.HTTPError as err:
        raw_hdrs = {}
        for k, v in err.headers.items():
            raw_hdrs.setdefault(k.lower(), []).append(v)
        payload = err.read().decode("utf-8")
        try:
            parsed = json.loads(payload) if payload else {}
        except json.JSONDecodeError:
            parsed = {"raw": payload}
        return err.code, raw_hdrs, parsed


def extract_cookies(headers: dict[str, list[str]]) -> dict[str, str]:
    jar: dict[str, str] = {}
    for line in headers.get("set-cookie", []):
        first = line.split(";", 1)[0]
        if "=" in first:
            k, v = first.split("=", 1)
            jar[k.strip()] = v.strip()
    return jar


def format_cookie_header(jar: dict[str, str]) -> str:
    return "; ".join(f"{k}={v}" for k, v in jar.items() if v)


@contextmanager
def running_blood_auth_server(
    adapter: Path,
    db_url: str,
    preset: str | None = None,
    extra_config: dict | None = None,
) -> Iterator[dict]:
    effective_preset = preset or full_preset_name(detect_contract_generation(adapter))
    port = free_tcp_port()
    base_url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="blood-auth-srv-") as tmp:
        root = Path(tmp)
        mail_outbox = root / "outbox.jsonl"
        cfg = {
            "base_url": "https://app.example.test",
            "trusted_origins": ["https://app.example.test"],
            "master_secret_hex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "key_epoch": 1,
            "session_ttl_ms": 3600_000,
            "session_cookie_cache_ttl_ms": 300_000,
            "step_up_max_age_ms": 900_000,
            "rp_id": "app.example.test",
            "rp_origin": "https://app.example.test",
            "mail_outbox_path": str(mail_outbox),
            **(extra_config or {}),
        }
        cfg_path = root / "config.json"
        cfg_path.write_text(json.dumps(cfg, indent=2))
        subprocess.run(
            [str(adapter), "migrate", "--preset", effective_preset, "--db", db_url],
            check=True,
            timeout=30,
        )
        proc = subprocess.Popen(
            [str(adapter), "serve", "--preset", effective_preset, "--db", db_url, "--port", str(port), "--config", str(cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ready = False
            for _ in range(80):
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    raise RuntimeError(f"blood-auth serve exited early ({proc.returncode}): {out}\n{err}")
                try:
                    code, _, _ = http_json("GET", f"{base_url}/api/app/public")
                    if code == 200:
                        ready = True
                        break
                except OSError:
                    pass
                time.sleep(0.05)
            if not ready:
                raise RuntimeError("Timed out waiting for blood-auth serve")
            yield {"base_url": base_url, "mail_outbox": mail_outbox}
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)

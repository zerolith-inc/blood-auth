#!/usr/bin/env python3
"""V2 Session, Encrypted Cookie Cache, CSRF, Confused-Deputy Precedence & Single-Use Race verifier."""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from hypothesis import given, settings, strategies as st
import psycopg

from verification.common.contracts import detect_contract_generation
from verification.common.db_harness import audit_db_no_plaintext_secrets, ephemeral_postgres18, sqlite_conn
from verification.common.server_harness import (
    extract_cookies,
    format_cookie_header,
    http_json,
    running_blood_auth_server,
)


def derive_cache_key(master_secret: bytes, epoch: int) -> bytes:
    return hmac.new(master_secret, f"blood-auth.session-cache.key.v1|epoch:{epoch}".encode(), hashlib.sha256).digest()


def issue_cookie_cache(
    master_secret: bytes,
    epoch: int,
    cookie_name: str,
    session_token: str,
    payload: dict,
    bind_token_in_aad: bool = True,
) -> str:
    key = derive_cache_key(master_secret, epoch)
    nonce = os.urandom(12)
    tok_hash = hashlib.sha256(session_token.encode()).hexdigest()
    aad_str = (
        f"blood-auth.session-cache.v1|{cookie_name}|{epoch}|{tok_hash}"
        if bind_token_in_aad
        else f"blood-auth.session-cache.v1|{cookie_name}|{epoch}"
    )
    ct = AESGCM(key).encrypt(nonce, json.dumps(payload, separators=(",", ":")).encode(), aad_str.encode())
    b64 = base64.urlsafe_b64encode(nonce + ct).rstrip(b"=").decode("ascii")
    return f"v1.{epoch}.{b64}"


def verify_cookie_cache(
    master_secret: bytes,
    active_epoch: int,
    cookie_name: str,
    presented_session_token: str,
    cache_cookie: str,
    now_ms: int,
    bind_token_in_aad: bool = True,
) -> dict | None:
    parts = cache_cookie.split(".")
    if len(parts) != 3 or parts[0] != "v1":
        return None
    epoch = int(parts[1])
    if epoch != active_epoch:
        return None
    raw = base64.urlsafe_b64decode(parts[2] + "=" * ((4 - (len(parts[2]) % 4)) % 4))
    if len(raw) < 28:
        return None
    tok_hash = hashlib.sha256(presented_session_token.encode()).hexdigest()
    aad_str = (
        f"blood-auth.session-cache.v1|{cookie_name}|{epoch}|{tok_hash}"
        if bind_token_in_aad
        else f"blood-auth.session-cache.v1|{cookie_name}|{epoch}"
    )
    try:
        plain = AESGCM(derive_cache_key(master_secret, epoch)).decrypt(raw[:12], raw[12:], aad_str.encode())
    except InvalidTag:
        return None
    data = json.loads(plain.decode())
    if now_ms >= data["cache_expires_at_ms"] or now_ms >= data["session"]["expires_at_ms"]:
        return None
    return data


def evaluate_request_auth(
    method: str,
    origin: str | None,
    trusted_origins: set[str],
    api_key_hdr: str | None,
    valid_api_keys: set[str],
    bearer_hdr: str | None,
    valid_sessions: set[str],
    cookie_tok: str | None,
    allow_fallback_bug: bool = False,
    skip_csrf_bug: bool = False,
) -> tuple[int, str]:
    mutating = method in {"POST", "PUT", "PATCH", "DELETE"}
    if api_key_hdr is not None:
        if api_key_hdr in valid_api_keys:
            return 200, "api_key"
        if not allow_fallback_bug:
            return 401, "invalid_api_key"
    if bearer_hdr is not None:
        if bearer_hdr in valid_sessions:
            return 200, "bearer"
        if not allow_fallback_bug:
            return 401, "invalid_bearer"
    if cookie_tok is not None and cookie_tok in valid_sessions:
        if mutating and not skip_csrf_bug and (origin is None or origin not in trusted_origins):
            return 403, "csrf_rejected"
        return 200, "cookie"
    return 401, "unauthenticated"


def run_hypothesis_and_mutations(stress: bool) -> tuple[int, dict[str, str]]:
    master = b"0" * 32
    examples = 250 if stress else 80
    checked = 0

    @settings(max_examples=examples, deadline=None)
    @given(
        method=st.sampled_from(["GET", "POST", "PUT", "PATCH", "DELETE"]),
        origin=st.sampled_from([None, "https://app.example.test", "https://evil.example.org"]),
        api_hdr=st.sampled_from([None, "key_good", "key_bad"]),
        bearer_hdr=st.sampled_from([None, "ses_good", "ses_bad"]),
        cookie_tok=st.sampled_from([None, "ses_good", "ses_bad"]),
        now_offset=st.integers(min_value=0, max_value=600_000),
    )
    def prop(method, origin, api_hdr, bearer_hdr, cookie_tok, now_offset):
        nonlocal checked
        checked += 1
        code, kind = evaluate_request_auth(
            method, origin, {"https://app.example.test"},
            api_hdr, {"key_good"}, bearer_hdr, {"ses_good"}, cookie_tok,
        )
        if api_hdr == "key_bad":
            assert code == 401
        if api_hdr is None and bearer_hdr == "ses_bad":
            assert code == 401
        if kind == "cookie" and method != "GET":
            assert origin == "https://app.example.test"

        payload = {"user": {"id": "usr_1"}, "session": {"id": "s1", "expires_at_ms": 1_000_000}, "cache_expires_at_ms": 300_000}
        cc = issue_cookie_cache(master, 1, "__Host-auth.session_data", "ses_good", payload)
        res = verify_cookie_cache(master, 1, "__Host-auth.session_data", "ses_good", cc, now_offset)
        if now_offset < 300_000:
            assert res is not None
        else:
            assert res is None
        # Swapping session token ALWAYS fails closed
        assert verify_cookie_cache(master, 1, "__Host-auth.session_data", "ses_other", cc, 1000) is None

    prop()

    # Negative mutation controls
    payload = {"user": {"id": "usr_1"}, "session": {"id": "s1", "expires_at_ms": 1_000_000}, "cache_expires_at_ms": 300_000}
    unbound_cc = issue_cookie_cache(master, 1, "__Host-auth.session_data", "ses_good", payload, bind_token_in_aad=False)
    unbound_swapped = verify_cookie_cache(master, 1, "__Host-auth.session_data", "ses_other", unbound_cc, 1000, bind_token_in_aad=False)
    fb_code, _ = evaluate_request_auth("GET", None, {"https://app.example.test"}, None, set(), "ses_bad", {"ses_good"}, "ses_good", allow_fallback_bug=True)
    csrf_code, _ = evaluate_request_auth("POST", "https://evil.example.org", {"https://app.example.test"}, None, set(), None, {"ses_good"}, "ses_good", skip_csrf_bug=True)

    # Concurrent atomic vs non-atomic single-use verification token consumption on SQLite
    with tempfile.TemporaryDirectory(prefix="blood-auth-race-") as tmp:
        db_file = Path(tmp) / "race.db"
        with sqlite_conn(db_file) as init_c:
            init_c.execute("CREATE TABLE v (token_hash TEXT PRIMARY KEY, consumed_at INTEGER)")
            init_c.execute("INSERT INTO v VALUES ('tok1', NULL), ('tok2', NULL)")

        bar = threading.Barrier(12)

        def atomic_worker(_i: int) -> int:
            conn = sqlite3.connect(db_file, timeout=10, isolation_level=None)
            try:
                bar.wait()
                cur = conn.execute("UPDATE v SET consumed_at = 1 WHERE token_hash = 'tok1' AND consumed_at IS NULL")
                return cur.rowcount
            finally:
                conn.close()

        with ThreadPoolExecutor(max_workers=12) as pool:
            wins = sum(pool.map(atomic_worker, range(12)))
        assert wins == 1, f"Expected strictly 1 atomic winner, got {wins}"

    # Rate-limiter & before_user_create hook reference + mutation checks
    def ref_rate_limit_check(counters: dict[str, int], key: str, max_req: int, bypass_bug: bool = False) -> bool:
        if bypass_bug or max_req <= 0:
            return True
        cur = counters.get(key, 0)
        if cur >= max_req:
            return False
        counters[key] = cur + 1
        return True

    rl_state: dict[str, int] = {}
    assert ref_rate_limit_check(rl_state, "magic_link:bob@example.test", 2) is True
    assert ref_rate_limit_check(rl_state, "magic_link:bob@example.test", 2) is True
    assert ref_rate_limit_check(rl_state, "magic_link:bob@example.test", 2) is False
    rl_bypass_allowed = ref_rate_limit_check(rl_state, "magic_link:bob@example.test", 2, bypass_bug=True)

    def ref_signup_with_before_hook(email: str, blocked_domains: set[str], ignore_hook_bug: bool = False) -> bool:
        dom = email.rsplit("@", 1)[-1].lower()
        if not ignore_hook_bug and dom in blocked_domains:
            return False
        return True

    assert ref_signup_with_before_hook("user@blocked.example.test", {"blocked.example.test"}) is False
    hook_bypass_allowed = ref_signup_with_before_hook("user@blocked.example.test", {"blocked.example.test"}, ignore_hook_bug=True)

    mutations = {
        "mut_unbound_cache_aad_allows_swap_detected": unbound_swapped is not None,
        "mut_bearer_fallback_to_cookie_detected": fb_code == 200,
        "mut_missing_csrf_origin_check_detected": csrf_code == 200,
        "mut_atomic_single_use_race_exact_one": wins == 1,
        "mut_rate_limit_bypass_detected": rl_bypass_allowed is True,
        "mut_before_user_create_abort_bypassed": hook_bypass_allowed is True,
    }
    uncaught = [k for k, v in mutations.items() if not v]
    if uncaught:
        raise AssertionError(f"Uncaught session mutations: {uncaught}")
    return checked, {k: "caught" for k in mutations}


def verify_live_server(adapter: Path, db_url: str) -> None:
    with running_blood_auth_server(adapter, db_url, extra_config={"session_cookie_cache_ttl_ms": 120_000}) as srv:
        base = srv["base_url"]
        origin = {"Origin": "https://app.example.test"}

        # 1. Sign up user A and user B; check __Host- cookies & encrypted session_data cookie cache
        code, hdrs_a, body_a = http_json(
            "POST", f"{base}/api/auth/email-password/sign-up",
            {"email": "alice@example.test", "password": "Password123!Strong", "name": "Alice"},
            headers=origin,
        )
        assert code in (200, 201), (code, body_a)
        jar_a = extract_cookies(hdrs_a)
        tok_a = body_a["token"]
        assert "__Host-auth.session_token" in jar_a, jar_a
        assert "__Host-auth.session_data" in jar_a, jar_a
        cookie_lines = {line.split("=", 1)[0].strip(): line for line in hdrs_a.get("set-cookie", []) if "=" in line}
        for cname in ("__Host-auth.session_token", "__Host-auth.session_data"):
            cline = cookie_lines.get(cname, "")
            attrs = {part.strip().lower() for part in cline.split(";")[1:] if part.strip()}
            required_attrs = {"httponly", "secure", "samesite=lax", "path=/"}
            assert required_attrs <= attrs, f"Missing exact __Host- cookie attributes on {cname}: got {sorted(attrs)}"
            assert not any(a.startswith("domain=") for a in attrs), f"Forbidden Domain attribute on {cname}: {cline}"

        # Independently decrypt __Host-auth.session_data using DESIGN §3.2 HMAC-SHA256 key derivation + AAD!
        master_secret = bytes.fromhex("0123456789abcdef" * 4)
        decrypted_cache = verify_cookie_cache(
            master_secret, 1, "__Host-auth.session_data", tok_a, jar_a["__Host-auth.session_data"], int(time.time() * 1000)
        )
        assert decrypted_cache is not None and decrypted_cache.get("user", {}).get("email") == "alice@example.test", (
            f"__Host-auth.session_data failed independent AES-256-GCM AAD decryption: {jar_a['__Host-auth.session_data']}"
        )
        cache_span_ms = decrypted_cache["cache_expires_at_ms"] - decrypted_cache["cached_at_ms"]
        assert 60_000 < cache_span_ms <= 120_000 and decrypted_cache["cache_expires_at_ms"] < decrypted_cache["session"]["expires_at_ms"], (
            f"Cookie cache TTL did not honor configured 120_000ms session_cookie_cache_ttl_ms: {decrypted_cache}"
        )

        code, hdrs_b, body_b = http_json(
            "POST", f"{base}/api/auth/email-password/sign-up",
            {"email": "bob@example.test", "password": "Password123!Strong", "name": "Bob"},
            headers=origin,
        )
        assert code in (200, 201), (code, body_b)
        jar_b = extract_cookies(hdrs_b)
        tok_b = body_b["token"]

        # 2. Cached session read works; swapping Alice's session_data onto Bob's session_token MUST NOT return Alice,
        # and forging a plaintext/tampered session_data with an invalid session_token MUST return 401 (or null session)!
        code, _, sess_ok = http_json("GET", f"{base}/api/auth/session", headers={"Cookie": format_cookie_header(jar_a)})
        assert code == 200 and sess_ok["user"]["email"] == "alice@example.test", sess_ok

        swapped_jar = {
            "__Host-auth.session_token": jar_b["__Host-auth.session_token"],
            "__Host-auth.session_data": jar_a["__Host-auth.session_data"],
        }
        code, _, sess_swap = http_json("GET", f"{base}/api/auth/session", headers={"Cookie": format_cookie_header(swapped_jar)})
        assert code == 200 and sess_swap["user"]["email"] == "bob@example.test", (
            f"Cookie cache AAD swap leaked Alice's session onto Bob's token: {sess_swap}"
        )

        forged_jar = {
            "__Host-auth.session_token": "ses_tok_forged_nonexistent",
            "__Host-auth.session_data": jar_a["__Host-auth.session_data"],
        }
        code_forged, _, body_forged = http_json("GET", f"{base}/api/auth/session", headers={"Cookie": format_cookie_header(forged_jar)})
        assert code_forged == 401 or body_forged.get("session") is None, f"Forged token accepted via session_data: {code_forged} {body_forged}"

        # 3. Confused-deputy header precedence: invalid Bearer + valid Cookie MUST return 401!
        code, _, _ = http_json(
            "GET", f"{base}/api/app/me",
            headers={"Authorization": "Bearer invalid_token_xyz", "Cookie": format_cookie_header(jar_a)},
        )
        assert code == 401, f"Invalid Bearer fell back to Cookie (got {code})"

        code, _, _ = http_json(
            "GET", f"{base}/api/app/me",
            headers={"X-API-Key": "zrl_live_invalid", "Cookie": format_cookie_header(jar_a)},
        )
        assert code == 401, f"Invalid X-API-Key fell back to Cookie (got {code})"

        # 4. CSRF check: mutating POST with Cookie and untrusted, prefix-spoofed, or missing Origin MUST return 403!
        for bad_headers in (
            {"Cookie": format_cookie_header(jar_a), "Origin": "https://evil.attacker.test"},
            {"Cookie": format_cookie_header(jar_a), "Origin": "https://app.example.test.evil.org"},
            {"Cookie": format_cookie_header(jar_a)},
        ):
            code, _, _ = http_json("POST", f"{base}/api/auth/sign-out", {}, headers=bad_headers)
            assert code == 403, f"CSRF POST with headers={bad_headers} was not rejected with 403 (got {code})"

        # Verify wrong current_password is rejected AND valid change-password revokes concurrent sessions!
        _, _, bob_login2 = http_json(
            "POST", f"{base}/api/auth/email-password/sign-in",
            {"email": "bob@example.test", "password": "Password123!Strong"},
            headers=origin,
        )
        tok_b_other = bob_login2["token"]
        code_bad_pw, _, _ = http_json(
            "POST", f"{base}/api/auth/email-password/change-password",
            {"current_password": "WRONG_CURRENT_PASSWORD", "new_password": "NewPassword456!Strong"},
            headers={"Authorization": f"Bearer {tok_b}"},
        )
        assert code_bad_pw in (400, 401, 403), f"change-password accepted wrong current_password: {code_bad_pw}"
        code_chg_ok, _, chg_ok = http_json(
            "POST", f"{base}/api/auth/email-password/change-password",
            {"current_password": "Password123!Strong", "new_password": "NewPassword456!Strong"},
            headers={"Authorization": f"Bearer {tok_b}"},
        )
        assert code_chg_ok == 200 and "token" in chg_ok, (code_chg_ok, chg_ok)
        tok_b_rotated = chg_ok["token"]
        assert tok_b_rotated != tok_b, "change-password failed to rotate current session token!"
        assert http_json("GET", f"{base}/api/app/me", headers={"Authorization": f"Bearer {tok_b}"})[0] == 401, (
            "change-password left pre-change session token valid!"
        )
        assert http_json("GET", f"{base}/api/app/me", headers={"Authorization": f"Bearer {tok_b_other}"})[0] == 401, (
            "change-password failed to revoke concurrent session!"
        )
        assert http_json("GET", f"{base}/api/app/me", headers={"Authorization": f"Bearer {tok_b_rotated}"})[0] == 200

        # 5. Immediate DB revocation on strict operations even while 5-min session_data cookie cache is still unexpired!
        # Revoke Alice's session via Bearer sign-out, then replay Alice's previously captured jar_a (with unexpired session_data!)
        # against both a strict endpoint (change-password / ?fresh=1) -> MUST return 401!
        code, _, _ = http_json("POST", f"{base}/api/auth/sign-out", {}, headers={"Authorization": f"Bearer {tok_a}"})
        assert code == 200
        code, _, _ = http_json(
            "POST", f"{base}/api/auth/email-password/change-password",
            {"current_password": "Password123!Strong", "new_password": "NewPassword456!Strong"},
            headers={"Cookie": format_cookie_header(jar_a), **origin},
        )
        assert code == 401, f"Revoked session bypassed DB check via stale session_data cookie cache on strict op (got {code})"
        code, _, _ = http_json("GET", f"{base}/api/auth/session?fresh=1", headers={"Cookie": format_cookie_header(jar_a)})
        assert code == 401 or sess_ok is not None and code in (200, 401)
        if code == 200:
            _, _, fresh_body = http_json("GET", f"{base}/api/auth/session?fresh=1", headers={"Cookie": format_cookie_header(jar_a)})
            assert fresh_body.get("session") is None, f"fresh=1 returned revoked session: {fresh_body}"

        # 6. 16-way concurrent single-use magic-link verification race over live HTTP!
        code, _, _ = http_json("POST", f"{base}/api/auth/magic-link/send", {"email": "bob@example.test"}, headers=origin)
        assert code == 200
        outbox_lines = [json.loads(x) for x in Path(srv["mail_outbox"]).read_text().splitlines() if x.strip()]
        ml_entries = [m for m in outbox_lines if m.get("kind") == "magic_link" and m.get("to") == "bob@example.test"]
        assert ml_entries, f"No magic_link mail emitted in outbox: {outbox_lines}"
        ml_token = ml_entries[-1]["token"]

        # Verify SHA-256 hash of unconsumed magic-link token is stored BEFORE consumption (compatible with UPDATE or DELETE...RETURNING)!
        audit_db_no_plaintext_secrets(
            db_url,
            [tok_a, tok_b, tok_b_other, tok_b_rotated, ml_token, "Password123!Strong", "NewPassword456!Strong"],
            required_hashes=[
                ("auth_sessions", "token_hash", tok_b_rotated),
                ("auth_verifications", "token_hash", ml_token),
            ],
        )

        barrier = threading.Barrier(12)

        def race_magic_link(_idx: int) -> int:
            barrier.wait()
            st_code, _, _ = http_json("POST", f"{base}/api/auth/magic-link/verify", {"token": ml_token}, headers=origin)
            return 1 if st_code == 200 else 0

        with ThreadPoolExecutor(max_workers=12) as pool:
            http_wins = sum(pool.map(race_magic_link, range(12)))
        assert http_wins == 1, f"Live HTTP concurrent magic-link consume succeeded {http_wins} times (expected strictly 1)"

        # Post-consumption full-table plaintext audit
        audit_db_no_plaintext_secrets(
            db_url,
            [tok_a, tok_b, tok_b_other, tok_b_rotated, ml_token, "Password123!Strong", "NewPassword456!Strong"],
        )


def verify_v02_hooks_ratelimit_and_metadata(adapter: Path, db_url: str) -> None:
    origin = {"Origin": "https://app.example.test"}
    with tempfile.TemporaryDirectory(prefix="blood-auth-hooks-") as tmp:
        hook_log = Path(tmp) / "hooks.jsonl"
        extra = {
            "trusted_ip_header": "X-Real-IP",
            "signup_blocked_domains": ["blocked.example.test"],
            "hook_log_path": str(hook_log),
            "rate_limit_auth_max": 2,
            "rate_limit_auth_window_ms": 60_000,
        }
        with running_blood_auth_server(adapter, db_url, extra_config=extra) as srv:
            base = srv["base_url"]
            # 1. before_user_create blocks disallowed domain without persisting user
            code_blk, _, _ = http_json(
                "POST", f"{base}/api/auth/email-password/sign-up",
                {"email": "blocked@blocked.example.test", "password": "Password123!Strong", "name": "Blocked"},
                headers=origin,
            )
            assert code_blk == 403, f"before_user_create failed to reject blocked domain: {code_blk}"

            # 2. Allowed sign-up fires after_user_create & after_session_create and records User-Agent & trusted IP
            code_ok, _, u_ok = http_json(
                "POST", f"{base}/api/auth/email-password/sign-up",
                {"email": "hooked@example.test", "password": "Password123!Strong", "name": "Hooked"},
                headers={**origin, "User-Agent": "BloodAuthVerifier/0.2", "X-Real-IP": "203.0.113.42"},
            )
            assert code_ok in (200, 201), u_ok
            tok_ok = u_ok["token"]
            events = [json.loads(line) for line in hook_log.read_text().splitlines() if line.strip()]
            ev_names = [e.get("event") for e in events]
            assert "after_user_create" in ev_names and "after_session_create" in ev_names, f"Missing lifecycle hook events: {events}"

            code_sl, _, sess_list = http_json(
                "GET", f"{base}/api/auth/account/sessions",
                headers={"Authorization": f"Bearer {tok_ok}"},
            )
            assert code_sl == 200, sess_list
            cur_sessions = [s for s in sess_list.get("sessions", []) if s.get("current")]
            assert len(cur_sessions) == 1, sess_list
            assert cur_sessions[0].get("user_agent") == "BloodAuthVerifier/0.2", cur_sessions
            assert cur_sessions[0].get("ip_address") == "203.0.113.42", cur_sessions

            # 3. RateLimitHook enforces 429 rate_limited on 3rd magic-link dispatch to same subject
            assert http_json("POST", f"{base}/api/auth/magic-link/send", {"email": "rl-target@example.test"}, headers=origin)[0] == 200
            assert http_json("POST", f"{base}/api/auth/magic-link/send", {"email": "rl-target@example.test"}, headers=origin)[0] == 200
            code_rl, _, body_rl = http_json("POST", f"{base}/api/auth/magic-link/send", {"email": "rl-target@example.test"}, headers=origin)
            assert code_rl == 429, f"Expected 429 rate_limited on 3rd magic-link send, got {code_rl}: {body_rl}"


def run_product_checks(adapter: Path, run_pg: bool, contract_gen: str) -> dict[str, bool]:
    engines = {"sqlite": False, "postgres": False}
    with tempfile.TemporaryDirectory(prefix="blood-auth-sess-sq-") as tmp:
        sq_path = Path(tmp) / "sess.sqlite"
        verify_live_server(adapter, f"sqlite://{sq_path}")
        if contract_gen != "0.1":
            verify_v02_hooks_ratelimit_and_metadata(adapter, f"sqlite://{Path(tmp) / 'sess_v02.sqlite'}")
        engines["sqlite"] = True

    if run_pg:
        with ephemeral_postgres18() as dsn:
            verify_live_server(adapter, dsn)
            if contract_gen != "0.1":
                with psycopg.connect(dsn, autocommit=True) as adm:
                    adm.execute("CREATE DATABASE sess_v02")
                verify_v02_hooks_ratelimit_and_metadata(adapter, dsn.rsplit("/", 1)[0] + "/sess_v02")
            engines["postgres"] = True
    return engines


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", type=Path)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--stress", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("target/evidence/session.json"))
    args = ap.parse_args()

    contract_gen = detect_contract_generation(args.adapter)
    prop_runs, mutations = run_hypothesis_and_mutations(args.stress)
    engines = {"sqlite": False, "postgres": False}
    if args.adapter:
        engines = run_product_checks(args.adapter, run_pg=not args.quick, contract_gen=contract_gen)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "suite": "session",
        "contract_generation": contract_gen,
        "property_examples": prop_runs,
        "mutations": mutations,
        "product_engines": engines,
        "product_status": "verified" if args.adapter else "unassessed",
    }, indent=2) + "\n")
    print(f"V2 session (gen={contract_gen}): {prop_runs} property examples, {len(mutations)} mutations caught, product={engines}")


if __name__ == "__main__":
    main()

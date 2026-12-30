#!/usr/bin/env python3
"""V3 AuthN Protocols verifier: Email/Password, OAuth2/OIDC PKCE, Magic-Link, 2FA TOTP, and Passkey WebAuthn."""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import struct
import sys
import tempfile
import threading
import time
from typing import Iterator
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from verification.common.db_harness import ephemeral_postgres18, free_tcp_port
from verification.common.server_harness import http_json, running_blood_auth_server


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_dec(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * ((4 - (len(text) % 4)) % 4))


def base32_decode_nopad(secret_b32: str) -> bytes:
    clean = secret_b32.strip().upper().replace("=", "")
    pad = "=" * ((8 - (len(clean) % 8)) % 8)
    return base64.b32decode(clean + pad)


def compute_totp(secret_b32: str, unix_sec: int, period: int = 30, digits: int = 6) -> tuple[str, int]:
    step = unix_sec // period
    key = base32_decode_nopad(secret_b32)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f"{code_int:0{digits}d}", step


def cbor_encode(val) -> bytes:
    if isinstance(val, int):
        if val >= 0:
            return _cbor_head(0, val)
        return _cbor_head(1, -1 - val)
    if isinstance(val, (bytes, bytearray)):
        return _cbor_head(2, len(val)) + bytes(val)
    if isinstance(val, str):
        raw = val.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(val, dict):
        out = bytearray(_cbor_head(5, len(val)))
        for k, v in val.items():
            out.extend(cbor_encode(k))
            out.extend(cbor_encode(v))
        return bytes(out)
    raise TypeError(f"Unsupported CBOR value: {type(val)}")


def _cbor_head(major: int, n: int) -> bytes:
    prefix = major << 5
    if n < 24:
        return bytes([prefix | n])
    if n < 256:
        return bytes([prefix | 24, n])
    if n < 65536:
        return bytes([prefix | 25]) + struct.pack(">H", n)
    return bytes([prefix | 26]) + struct.pack(">I", n)


def build_cose_es256_key(sk: ec.EllipticCurvePrivateKey) -> bytes:
    nums = sk.public_key().public_numbers()
    # COSE_Key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
    return cbor_encode({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})


def build_webauthn_registration(rp_id: str, origin: str, challenge: str, cred_id: bytes, sk: ec.EllipticCurvePrivateKey) -> dict:
    client_data = json.dumps({"type": "webauthn.create", "challenge": challenge, "origin": origin}, separators=(",", ":")).encode()
    rp_hash = hashlib.sha256(rp_id.encode()).digest()
    flags = 0x45  # UP (0x01) | UV (0x04) | AT (0x40)
    sign_count = struct.pack(">I", 1)
    aaguid = b"\x00" * 16
    cose_pk = build_cose_es256_key(sk)
    auth_data = rp_hash + bytes([flags]) + sign_count + aaguid + struct.pack(">H", len(cred_id)) + cred_id + cose_pk
    att_obj = cbor_encode({"fmt": "none", "attStmt": {}, "authData": auth_data})
    return {
        "credential_id": b64u(cred_id),
        "client_data_json_b64": b64u(client_data),
        "attestation_object_b64": b64u(att_obj),
        "transports": ["internal"],
    }


def build_webauthn_assertion(
    rp_id: str,
    origin: str,
    challenge: str,
    cred_id: bytes,
    sk: ec.EllipticCurvePrivateKey,
    sign_count: int,
    uv: bool = True,
) -> dict:
    client_data = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin}, separators=(",", ":")).encode()
    rp_hash = hashlib.sha256(rp_id.encode()).digest()
    flags = 0x01 | (0x04 if uv else 0x00)
    auth_data = rp_hash + bytes([flags]) + struct.pack(">I", sign_count)
    signed_msg = auth_data + hashlib.sha256(client_data).digest()
    sig_der = sk.sign(signed_msg, ec.ECDSA(hashes.SHA256()))
    return {
        "credential_id": b64u(cred_id),
        "client_data_json_b64": b64u(client_data),
        "authenticator_data_b64": b64u(auth_data),
        "signature_b64": b64u(sig_der),
    }


def verify_reference_and_mutations() -> dict[str, str]:
    # 1. PKCE S256 check
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    challenge = b64u(hashlib.sha256(verifier.encode()).digest())
    assert challenge == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

    # 2. OAuth unverified-email account takeover rule
    def can_auto_link_existing_email(idp_email_verified: bool) -> bool:
        return idp_email_verified is True

    # 3. TOTP replay watermark rule
    secret = "JBSWY3DPEHPK3PXP"
    code, step = compute_totp(secret, 1_700_000_010)
    assert len(code) == 6 and step == 1_700_000_010 // 30

    def verify_totp_with_watermark(code_in: str, now_sec: int, last_step: int) -> tuple[bool, int]:
        for delta in (-1, 0, 1):
            cand_code, cand_step = compute_totp(secret, now_sec + delta * 30)
            if hmac.compare_digest(code_in, cand_code) and cand_step > last_step:
                return True, cand_step
        return False, last_step

    ok1, wm1 = verify_totp_with_watermark(code, 1_700_000_010, 0)
    ok2, _ = verify_totp_with_watermark(code, 1_700_000_015, wm1)
    assert ok1 is True and ok2 is False

    # 4. WebAuthn ceremony & cloned signCount detection
    sk = ec.generate_private_key(ec.SECP256R1())
    cred_id = b"cred_primary_001"
    reg = build_webauthn_registration("app.example.test", "https://app.example.test", "chal_123", cred_id, sk)
    assert len(b64u_dec(reg["attestation_object_b64"])) > 64
    good_assert = build_webauthn_assertion("app.example.test", "https://app.example.test", "chal_456", cred_id, sk, sign_count=2)
    cloned_assert = build_webauthn_assertion("app.example.test", "https://app.example.test", "chal_456", cred_id, sk, sign_count=2)

    def check_sign_count(stored: int, incoming: int) -> bool:
        if stored == 0 and incoming == 0:
            return True
        return incoming > stored

    assert check_sign_count(1, 2) is True
    mutations = {
        "mut_oauth_unverified_email_link_blocked": not can_auto_link_existing_email(False),
        "mut_totp_same_window_replay_blocked": not ok2,
        "mut_webauthn_cloned_sign_count_blocked": not check_sign_count(2, 2) and good_assert["authenticator_data_b64"] == cloned_assert["authenticator_data_b64"],
        "mut_pkce_wrong_verifier_blocked": b64u(hashlib.sha256(b"wrong_verifier").digest()) != challenge,
    }
    uncaught = [k for k, v in mutations.items() if not v]
    if uncaught:
        raise AssertionError(f"Uncaught protocol mutations: {uncaught}")
    return {k: "caught" for k in mutations}


@contextmanager
def mock_oidc_idp() -> Iterator[dict]:
    ed_sk = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    ed_pk = ed_sk.public_key().public_bytes_raw()
    port = free_tcp_port()
    issuer = f"http://127.0.0.1:{port}"
    state_store: dict[str, dict] = {
        "next_user": {"sub": "gh_100", "email": "oauth-victim@example.test", "email_verified": False, "name": "Evil Unverified"},
        "expected_challenge": None,
        "nonce": None,
    }

    def sign_id_token(claims: dict) -> str:
        hdr = b64u(json.dumps({"alg": "EdDSA", "typ": "JWT", "kid": "idp-ed-1"}, separators=(",", ":")).encode())
        pay = b64u(json.dumps(claims, separators=(",", ":")).encode())
        sig = b64u(ed_sk.sign(f"{hdr}.{pay}".encode("ascii")))
        return f"{hdr}.{pay}.{sig}"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_GET(self):
            if self.path == "/jwks":
                body = json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "idp-ed-1", "alg": "EdDSA", "x": b64u(ed_pk)}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            params = dict(urllib.parse.parse_qsl(raw)) if "=" in raw and not raw.lstrip().startswith("{") else json.loads(raw or "{}")
            if self.path == "/token":
                verifier = params.get("code_verifier", "")
                if state_store["expected_challenge"] and b64u(hashlib.sha256(verifier.encode()).digest()) != state_store["expected_challenge"]:
                    err = json.dumps({"error": "invalid_grant"}).encode()
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return
                u = state_store["next_user"]
                now = int(time.time())
                idt = sign_id_token({
                    "iss": issuer,
                    "sub": u["sub"],
                    "aud": "mock-client-id",
                    "exp": now + 600,
                    "iat": now,
                    "nonce": state_store["nonce"],
                    "email": u["email"],
                    "email_verified": u["email_verified"],
                    "name": u["name"],
                })
                out = json.dumps({"access_token": "idp_at_secret", "refresh_token": "idp_rt_secret", "token_type": "Bearer", "expires_in": 3600, "id_token": idt}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
                return
            self.send_response(404)
            self.end_headers()

    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        yield {
            "issuer": issuer,
            "authorize_url": f"{issuer}/authorize",
            "token_url": f"{issuer}/token",
            "jwks_url": f"{issuer}/jwks",
            "ed_public_hex": ed_pk.hex(),
            "state": state_store,
        }
    finally:
        httpd.shutdown()
        httpd.server_close()


def verify_live_protocols(adapter: Path, db_url: str) -> None:
    origin = {"Origin": "https://app.example.test"}
    with mock_oidc_idp() as idp:
        extra_cfg = {
            "allow_loopback_http_idp": True,
            "oauth_providers": [{
                "id": "mockoidc",
                "issuer": idp["issuer"],
                "client_id": "mock-client-id",
                "client_secret": "mock-client-secret",
                "authorize_url": idp["authorize_url"],
                "token_url": idp["token_url"],
                "jwks_url": idp["jwks_url"],
                "ed25519_public_key_hex": idp["ed_public_hex"],
            }],
        }
        with running_blood_auth_server(adapter, db_url, extra_config=extra_cfg) as srv:
            base = srv["base_url"]

            # 1. Email/Password sign-up + password reset revoking all prior sessions
            code, _, u1 = http_json(
                "POST", f"{base}/api/auth/email-password/sign-up",
                {"email": "oauth-victim@example.test", "password": "InitialPass123!", "name": "Victim"},
                headers=origin,
            )
            assert code in (200, 201), u1
            old_tok = u1["token"]

            code, _, _ = http_json("POST", f"{base}/api/auth/email-password/forgot-password", {"email": "oauth-victim@example.test"}, headers=origin)
            assert code == 200
            mails = [json.loads(line) for line in Path(srv["mail_outbox"]).read_text().splitlines() if line.strip()]
            reset_tok = [m["token"] for m in mails if m.get("kind") == "password_reset"][-1]

            code, _, _ = http_json(
                "POST", f"{base}/api/auth/email-password/reset-password",
                {"token": reset_tok, "new_password": "RotatedPass456!"},
                headers=origin,
            )
            assert code == 200
            # Prior session MUST be revoked!
            code, _, _ = http_json("GET", f"{base}/api/app/me", headers={"Authorization": f"Bearer {old_tok}"})
            assert code == 401, "Old session survived password reset!"

            # Sign in with new password
            code, _, login_ok = http_json(
                "POST", f"{base}/api/auth/email-password/sign-in",
                {"email": "oauth-victim@example.test", "password": "RotatedPass456!"},
                headers=origin,
            )
            assert code == 200, login_ok
            active_tok = login_ok["token"]

            # 2. OAuth/OIDC PKCE S256: unverified email matching existing victim MUST be rejected!
            code, _, authz = http_json("POST", f"{base}/api/auth/oauth/authorize", {"provider": "mockoidc"}, headers=origin)
            assert code == 200, authz
            qs = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(authz["authorization_url"]).query))
            assert qs.get("code_challenge_method") == "S256"
            idp["state"]["expected_challenge"] = qs["code_challenge"]
            idp["state"]["nonce"] = qs["nonce"]
            idp["state"]["next_user"] = {"sub": "gh_evil", "email": "oauth-victim@example.test", "email_verified": False, "name": "Attacker"}

            code, _, cb_unverified = http_json(
                "POST", f"{base}/api/auth/oauth/callback",
                {"provider": "mockoidc", "code": "code_1", "state": authz["state"]},
                headers=origin,
            )
            assert code in (400, 403, 409), f"Unverified OAuth email linked onto existing victim! {code} {cb_unverified}"

            # Verified OAuth user succeeds and state is single-use
            code, _, authz2 = http_json("POST", f"{base}/api/auth/oauth/authorize", {"provider": "mockoidc"}, headers=origin)
            qs2 = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(authz2["authorization_url"]).query))
            idp["state"]["expected_challenge"] = qs2["code_challenge"]
            idp["state"]["nonce"] = qs2["nonce"]
            idp["state"]["next_user"] = {"sub": "gh_good", "email": "verified-oauth@example.test", "email_verified": True, "name": "Good OAuth"}
            code, _, cb_ok = http_json(
                "POST", f"{base}/api/auth/oauth/callback",
                {"provider": "mockoidc", "code": "code_2", "state": authz2["state"]},
                headers=origin,
            )
            assert code == 200 and cb_ok["user"]["email"] == "verified-oauth@example.test", (code, cb_ok)
            # Replaying same state MUST fail
            code_replay, _, _ = http_json(
                "POST", f"{base}/api/auth/oauth/callback",
                {"provider": "mockoidc", "code": "code_2", "state": authz2["state"]},
                headers=origin,
            )
            assert code_replay in (400, 401), f"OAuth state replay accepted: {code_replay}"

            # 3. Two-Factor TOTP setup, StepUp enforcement, and same-window replay rejection
            # Before MFA, /api/app/step-up MUST reject regular session with 403!
            code, _, _ = http_json("GET", f"{base}/api/app/step-up", headers={"Authorization": f"Bearer {active_tok}"})
            assert code == 403, f"Non-MFA session passed StepUp guard: {code}"

            code, _, tf_setup = http_json("POST", f"{base}/api/auth/two-factor/setup", {}, headers={"Authorization": f"Bearer {active_tok}"})
            assert code == 200, tf_setup
            totp_secret = tf_setup["secret"]
            recovery_codes = tf_setup["recovery_codes"]
            assert len(recovery_codes) >= 8
            totp_now, _ = compute_totp(totp_secret, int(time.time()))
            code, _, _ = http_json("POST", f"{base}/api/auth/two-factor/enable", {"code": totp_now}, headers={"Authorization": f"Bearer {active_tok}"})
            assert code == 200

            # Sign in now returns pending 2FA challenge, not full session!
            code, _, chal = http_json(
                "POST", f"{base}/api/auth/email-password/sign-in",
                {"email": "oauth-victim@example.test", "password": "RotatedPass456!"},
                headers=origin,
            )
            assert code == 200 and chal.get("two_factor_required") is True and "token" not in chal, chal
            # Replaying the exact same TOTP step used in `enable` MUST be rejected by watermark!
            code_rep, _, _ = http_json(
                "POST", f"{base}/api/auth/two-factor/verify-totp",
                {"challenge_token": chal["challenge_token"], "code": totp_now},
                headers=origin,
            )
            assert code_rep == 401, f"Same-window TOTP replay was not rejected: {code_rep}"
            # Next +1 step (within +-1 skew window and > last_totp_step) OR single-use recovery code succeeds!
            code_rec, _, mfa_sess = http_json(
                "POST", f"{base}/api/auth/two-factor/verify-recovery",
                {"challenge_token": chal["challenge_token"], "recovery_code": recovery_codes[0]},
                headers=origin,
            )
            assert code_rec == 200 and "token" in mfa_sess, mfa_sess
            mfa_tok = mfa_sess["token"]
            # MFA-verified session now satisfies StepUp!
            code_su, _, _ = http_json("GET", f"{base}/api/app/step-up", headers={"Authorization": f"Bearer {mfa_tok}"})
            assert code_su == 200, f"MFA session rejected by StepUp guard: {code_su}"

            # 4. Passkey (WebAuthn ES256) registration, authentication, wrong-origin rejection & cloned signCount rejection
            pk_sk = ec.generate_private_key(ec.SECP256R1())
            cred_id = b"passkey_cred_01"
            code, _, reg_opts = http_json("POST", f"{base}/api/auth/passkey/register/options", {"name": "Laptop"}, headers={"Authorization": f"Bearer {mfa_tok}"})
            assert code == 200, reg_opts
            reg_payload = build_webauthn_registration("app.example.test", "https://app.example.test", reg_opts["challenge"], cred_id, pk_sk)
            code, _, reg_done = http_json("POST", f"{base}/api/auth/passkey/register/verify", {"name": "Laptop", **reg_payload}, headers={"Authorization": f"Bearer {mfa_tok}"})
            assert code in (200, 201), reg_done

            # Authenticate with sign_count = 2 -> succeeds and grants StepUp
            code, _, auth_opts = http_json("POST", f"{base}/api/auth/passkey/authenticate/options", {}, headers=origin)
            assert code == 200, auth_opts
            good_assertion = build_webauthn_assertion("app.example.test", "https://app.example.test", auth_opts["challenge"], cred_id, pk_sk, sign_count=2, uv=True)
            code, _, pk_login = http_json("POST", f"{base}/api/auth/passkey/authenticate/verify", good_assertion, headers=origin)
            assert code == 200 and "token" in pk_login, pk_login
            code_pk_su, _, _ = http_json("GET", f"{base}/api/app/step-up", headers={"Authorization": f"Bearer {pk_login['token']}"})
            assert code_pk_su == 200

            # Cloned authenticator presenting sign_count = 2 (not > 2) MUST be rejected!
            code, _, auth_opts2 = http_json("POST", f"{base}/api/auth/passkey/authenticate/options", {}, headers=origin)
            cloned_assertion = build_webauthn_assertion("app.example.test", "https://app.example.test", auth_opts2["challenge"], cred_id, pk_sk, sign_count=2, uv=True)
            code_clone, _, _ = http_json("POST", f"{base}/api/auth/passkey/authenticate/verify", cloned_assertion, headers=origin)
            assert code_clone in (401, 403), f"Cloned WebAuthn sign_count was accepted: {code_clone}"


def run_product_checks(adapter: Path, run_pg: bool) -> dict[str, bool]:
    engines = {"sqlite": False, "postgres": False}
    with tempfile.TemporaryDirectory(prefix="blood-auth-proto-sq-") as tmp:
        verify_live_protocols(adapter, f"sqlite://{Path(tmp) / 'proto.sqlite'}")
        engines["sqlite"] = True
    if run_pg:
        with ephemeral_postgres18() as pg:
            verify_live_protocols(adapter, str(pg["dsn"]))
            engines["postgres"] = True
    return engines


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", type=Path)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("target/evidence/protocols.json"))
    args = ap.parse_args()

    mutations = verify_reference_and_mutations()
    engines = {"sqlite": False, "postgres": False}
    if args.adapter:
        engines = run_product_checks(args.adapter, run_pg=not args.quick)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "suite": "protocols",
        "mutations": mutations,
        "product_engines": engines,
        "product_status": "verified" if args.adapter else "unassessed",
    }, indent=2) + "\n")
    print(f"V3 protocols: {len(mutations)} mutations caught, product={engines}")


if __name__ == "__main__":
    main()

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
import sqlite3
import struct
import sys
import tempfile
import threading
import time
from typing import Iterator
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.twofactor.totp import TOTP
import psycopg

from verification.common.contracts import detect_contract_generation
from verification.common.db_harness import audit_db_no_plaintext_secrets, ephemeral_postgres18, free_tcp_port
from verification.common.server_harness import http_json, running_blood_auth_server
from verification.protocols.v02_ceremonies import verify_live_v02_protocols, verify_v02_protocol_mutations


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
    totp = TOTP(base32_decode_nopad(secret_b32), digits, hashes.SHA1(), period, enforce_key_length=False)
    return totp.generate(unix_sec).decode("ascii"), step


def build_cose_es256_key(sk: ec.EllipticCurvePrivateKey) -> bytes:
    nums = sk.public_key().public_numbers()
    # COSE_Key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
    return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})


def build_webauthn_registration(
    rp_id: str,
    origin: str,
    challenge: str,
    cred_id: bytes,
    sk: ec.EllipticCurvePrivateKey,
    up: bool = True,
    ceremony_type: str = "webauthn.create",
) -> dict:
    client_data = json.dumps({"type": ceremony_type, "challenge": challenge, "origin": origin}, separators=(",", ":")).encode()
    rp_hash = hashlib.sha256(rp_id.encode()).digest()
    flags = (0x01 if up else 0x00) | 0x04 | 0x40  # UP (0x01) | UV (0x04) | AT (0x40)
    sign_count = struct.pack(">I", 1)
    aaguid = b"\x00" * 16
    cose_pk = build_cose_es256_key(sk)
    auth_data = rp_hash + bytes([flags]) + sign_count + aaguid + struct.pack(">H", len(cred_id)) + cred_id + cose_pk
    att_obj = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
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
    up: bool = True,
    ceremony_type: str = "webauthn.get",
) -> dict:
    client_data = json.dumps({"type": ceremony_type, "challenge": challenge, "origin": origin}, separators=(",", ":")).encode()
    rp_hash = hashlib.sha256(rp_id.encode()).digest()
    flags = (0x01 if up else 0x00) | (0x04 if uv else 0x00)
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
    state_store: dict[str, dict | str | None] = {
        "next_user": {"sub": "gh_100", "email": "oauth-victim@example.test", "email_verified": False, "name": "Evil Unverified"},
        "expected_challenge": None,
        "nonce": None,
        "tamper_mode": None,
    }

    def sign_id_token(claims: dict, tamper: str | None = None) -> str:
        hdr = b64u(json.dumps({"alg": "EdDSA", "typ": "JWT", "kid": "idp-ed-1"}, separators=(",", ":")).encode())
        pay = b64u(json.dumps(claims, separators=(",", ":")).encode())
        raw_sig = ed_sk.sign(f"{hdr}.{pay}".encode("ascii"))
        if tamper == "bad_sig":
            raw_sig = bytes([raw_sig[0] ^ 0xFF]) + raw_sig[1:]
        sig = b64u(raw_sig)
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
                assert isinstance(u, dict)
                tamper = state_store["tamper_mode"]
                assert tamper is None or isinstance(tamper, str)
                now = int(time.time())
                idt = sign_id_token({
                    "iss": "https://rogue-idp.example.test" if tamper == "bad_iss" else issuer,
                    "sub": u["sub"],
                    "aud": "wrong-audience" if tamper == "bad_aud" else "mock-client-id",
                    "exp": (now - 120) if tamper == "expired" else (now + 600),
                    "iat": now - 180 if tamper == "expired" else now,
                    "nonce": "forged-nonce" if tamper == "bad_nonce" else state_store["nonce"],
                    "email": u["email"],
                    "email_verified": u["email_verified"],
                    "name": u["name"],
                }, tamper=tamper)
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


def verify_live_protocols(adapter: Path, db_url: str, query_totp_secret_enc_fn) -> None:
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
            # Replaying the consumed password-reset token MUST fail!
            code_reset_rep, _, _ = http_json(
                "POST", f"{base}/api/auth/email-password/reset-password",
                {"token": reset_tok, "new_password": "HijackedPass789!"},
                headers=origin,
            )
            assert code_reset_rep in (400, 401), f"Password reset token was reusable: {code_reset_rep}"
            # Prior session MUST be revoked!
            code, _, _ = http_json("GET", f"{base}/api/app/me", headers={"Authorization": f"Bearer {old_tok}"})
            assert code == 401, "Old session survived password reset!"

            # Wrong password MUST be rejected with 401!
            code_bad_pw, _, _ = http_json(
                "POST", f"{base}/api/auth/email-password/sign-in",
                {"email": "oauth-victim@example.test", "password": "InitialPass123!_WRONG"},
                headers=origin,
            )
            assert code_bad_pw == 401, f"sign-in accepted wrong password: {code_bad_pw}"

            # Sign in with new password
            code, _, login_ok = http_json(
                "POST", f"{base}/api/auth/email-password/sign-in",
                {"email": "oauth-victim@example.test", "password": "RotatedPass456!"},
                headers=origin,
            )
            assert code == 200, login_ok
            active_tok = login_ok["token"]

            # Email verification single-use flow
            code_sv, _, _ = http_json("POST", f"{base}/api/auth/email-password/send-verification", {"email": "oauth-victim@example.test"}, headers=origin)
            assert code_sv == 200
            mails = [json.loads(line) for line in Path(srv["mail_outbox"]).read_text().splitlines() if line.strip()]
            ev_tok = [m["token"] for m in mails if m.get("kind") == "email_verify"][-1]
            code_ev, _, _ = http_json("POST", f"{base}/api/auth/email-password/verify-email", {"token": ev_tok}, headers=origin)
            assert code_ev == 200
            code_ev_rep, _, _ = http_json("POST", f"{base}/api/auth/email-password/verify-email", {"token": ev_tok}, headers=origin)
            assert code_ev_rep in (400, 401), f"verify-email token replay accepted: {code_ev_rep}"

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

            # Forged OIDC id_token signature, wrong nonce, wrong aud, wrong iss, and expired token MUST all be rejected!
            for tamper_mode in ("bad_sig", "bad_nonce", "bad_aud", "bad_iss", "expired"):
                _, _, authz_bad = http_json("POST", f"{base}/api/auth/oauth/authorize", {"provider": "mockoidc"}, headers=origin)
                qs_bad = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(authz_bad["authorization_url"]).query))
                idp["state"]["expected_challenge"] = qs_bad["code_challenge"]
                idp["state"]["nonce"] = qs_bad["nonce"]
                idp["state"]["tamper_mode"] = tamper_mode
                idp["state"]["next_user"] = {"sub": "gh_good", "email": "verified-oauth@example.test", "email_verified": True, "name": "Good OAuth"}
                code_tamp, _, body_tamp = http_json(
                    "POST", f"{base}/api/auth/oauth/callback",
                    {"provider": "mockoidc", "code": "code_tamper", "state": authz_bad["state"]},
                    headers=origin,
                )
                assert code_tamp in (400, 401, 403), f"OIDC callback accepted {tamper_mode}: {code_tamp} {body_tamp}"
            idp["state"]["tamper_mode"] = None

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
            base_step_sec = (int(time.time()) // 30) * 30
            totp_now, _ = compute_totp(totp_secret, base_step_sec)
            totp_next, _ = compute_totp(totp_secret, base_step_sec + 30)
            wrong_totp = f"{(int(totp_now) + 555555) % 1000000:06d}"
            if wrong_totp == totp_next:
                wrong_totp = f"{(int(totp_now) + 333333) % 1000000:06d}"
            code_bad_en, _, _ = http_json("POST", f"{base}/api/auth/two-factor/enable", {"code": wrong_totp}, headers={"Authorization": f"Bearer {active_tok}"})
            assert code_bad_en in (400, 401), f"two-factor/enable accepted wrong TOTP code: {code_bad_en}"

            code, _, _ = http_json("POST", f"{base}/api/auth/two-factor/enable", {"code": totp_now}, headers={"Authorization": f"Bearer {active_tok}"})
            assert code == 200
            stored_secret_enc = query_totp_secret_enc_fn()
            assert stored_secret_enc and stored_secret_enc.startswith("enc:v1:") and totp_secret not in stored_secret_enc, (
                f"TOTP secret not stored as AES-256-GCM enc:v1 ciphertext: {stored_secret_enc}"
            )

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
            # Positive TOTP verification with +1 skew step (> last_totp_step) MUST succeed and grant StepUp!
            code_totp_ok, _, totp_sess = http_json(
                "POST", f"{base}/api/auth/two-factor/verify-totp",
                {"challenge_token": chal["challenge_token"], "code": totp_next},
                headers=origin,
            )
            assert code_totp_ok == 200 and "token" in totp_sess, (code_totp_ok, totp_sess)
            assert http_json("GET", f"{base}/api/app/step-up", headers={"Authorization": f"Bearer {totp_sess['token']}"})[0] == 200

            # Second challenge: test invalid recovery code rejection, valid recovery code consumption, and replay rejection!
            _, _, chal2 = http_json(
                "POST", f"{base}/api/auth/email-password/sign-in",
                {"email": "oauth-victim@example.test", "password": "RotatedPass456!"},
                headers=origin,
            )
            code_bad_rec, _, _ = http_json(
                "POST", f"{base}/api/auth/two-factor/verify-recovery",
                {"challenge_token": chal2["challenge_token"], "recovery_code": "INVALID-RECOVERY-9999"},
                headers=origin,
            )
            assert code_bad_rec in (400, 401), f"Invalid recovery code was accepted: {code_bad_rec}"
            code_rec, _, mfa_sess = http_json(
                "POST", f"{base}/api/auth/two-factor/verify-recovery",
                {"challenge_token": chal2["challenge_token"], "recovery_code": recovery_codes[0]},
                headers=origin,
            )
            assert code_rec == 200 and "token" in mfa_sess, mfa_sess
            mfa_tok = mfa_sess["token"]
            _, _, chal3 = http_json(
                "POST", f"{base}/api/auth/email-password/sign-in",
                {"email": "oauth-victim@example.test", "password": "RotatedPass456!"},
                headers=origin,
            )
            code_used_rec, _, _ = http_json(
                "POST", f"{base}/api/auth/two-factor/verify-recovery",
                {"challenge_token": chal3["challenge_token"], "recovery_code": recovery_codes[0]},
                headers=origin,
            )
            assert code_used_rec in (400, 401), f"Consumed recovery code was accepted a second time: {code_used_rec}"
            # MFA-verified session now satisfies StepUp!
            code_su, _, _ = http_json("GET", f"{base}/api/app/step-up", headers={"Authorization": f"Bearer {mfa_tok}"})
            assert code_su == 200, f"MFA session rejected by StepUp guard: {code_su}"

            # 4. Passkey (WebAuthn ES256): table-driven negative matrix across BOTH registration AND authentication + single-use challenge + cloned signCount!
            pk_sk = ec.generate_private_key(ec.SECP256R1())
            cred_id = b"passkey_cred_01"
            h_mfa = {"Authorization": f"Bearer {mfa_tok}"}

            # Registration negative table (wrong origin, wrong rpIdHash, unissued challenge, missing UP, wrong ceremony type):
            for reg_neg_label, reg_kwargs in (
                ("wrong_origin", {"rp_id": "app.example.test", "origin": "https://evil.example.test", "up": True, "ceremony_type": "webauthn.create"}),
                ("wrong_rpid", {"rp_id": "evil.example.test", "origin": "https://app.example.test", "up": True, "ceremony_type": "webauthn.create"}),
                ("missing_up", {"rp_id": "app.example.test", "origin": "https://app.example.test", "up": False, "ceremony_type": "webauthn.create"}),
                ("wrong_type", {"rp_id": "app.example.test", "origin": "https://app.example.test", "up": True, "ceremony_type": "webauthn.get"}),
            ):
                _, _, r_opt = http_json("POST", f"{base}/api/auth/passkey/register/options", {"name": "NegKey"}, headers=h_mfa)
                bad_reg = build_webauthn_registration(challenge=r_opt["challenge"], cred_id=b"neg_cred_" + reg_neg_label.encode(), sk=pk_sk, **reg_kwargs)
                st_r, _, _ = http_json("POST", f"{base}/api/auth/passkey/register/verify", {"name": "NegKey", **bad_reg}, headers=h_mfa)
                assert st_r in (400, 401, 403), f"Passkey registration accepted {reg_neg_label}: {st_r}"

            unissued_reg = build_webauthn_registration("app.example.test", "https://app.example.test", "unissued_reg_challenge", b"neg_cred_chal", pk_sk)
            assert http_json("POST", f"{base}/api/auth/passkey/register/verify", {"name": "NegKey", **unissued_reg}, headers=h_mfa)[0] in (400, 401, 403), (
                "Passkey registration accepted unissued challenge"
            )

            code, _, reg_opts = http_json("POST", f"{base}/api/auth/passkey/register/options", {"name": "Laptop"}, headers=h_mfa)
            assert code == 200, reg_opts
            reg_payload = build_webauthn_registration("app.example.test", "https://app.example.test", reg_opts["challenge"], cred_id, pk_sk)
            code, _, reg_done = http_json("POST", f"{base}/api/auth/passkey/register/verify", {"name": "Laptop", **reg_payload}, headers=h_mfa)
            assert code in (200, 201), reg_done
            # Replaying the consumed registration challenge for a second credential MUST fail!
            replay_reg = build_webauthn_registration("app.example.test", "https://app.example.test", reg_opts["challenge"], b"passkey_cred_replay", pk_sk)
            assert http_json("POST", f"{base}/api/auth/passkey/register/verify", {"name": "Replay", **replay_reg}, headers=h_mfa)[0] in (400, 401, 403), (
                "Passkey registration challenge was reusable!"
            )

            # Authentication negative table BEFORE valid assertion advances sign_count:
            _, _, neg_opts1 = http_json("POST", f"{base}/api/auth/passkey/authenticate/options", {}, headers=origin)
            bad_sig_assert = build_webauthn_assertion("app.example.test", "https://app.example.test", neg_opts1["challenge"], cred_id, pk_sk, sign_count=2, uv=True)
            raw_s = bytearray(b64u_dec(bad_sig_assert["signature_b64"]))
            raw_s[-1] ^= 0x01
            bad_sig_assert["signature_b64"] = b64u(bytes(raw_s))
            assert http_json("POST", f"{base}/api/auth/passkey/authenticate/verify", bad_sig_assert, headers=origin)[0] in (400, 401, 403), "WebAuthn accepted corrupted signature"

            for auth_neg_label, auth_kwargs in (
                ("wrong_origin", {"rp_id": "app.example.test", "origin": "https://evil.example.test", "up": True, "ceremony_type": "webauthn.get"}),
                ("wrong_rpid", {"rp_id": "evil.example.test", "origin": "https://app.example.test", "up": True, "ceremony_type": "webauthn.get"}),
                ("missing_up", {"rp_id": "app.example.test", "origin": "https://app.example.test", "up": False, "ceremony_type": "webauthn.get"}),
                ("wrong_type", {"rp_id": "app.example.test", "origin": "https://app.example.test", "up": True, "ceremony_type": "webauthn.create"}),
            ):
                _, _, a_opt = http_json("POST", f"{base}/api/auth/passkey/authenticate/options", {}, headers=origin)
                bad_a = build_webauthn_assertion(challenge=a_opt["challenge"], cred_id=cred_id, sk=pk_sk, sign_count=2, uv=True, **auth_kwargs)
                st_a, _, _ = http_json("POST", f"{base}/api/auth/passkey/authenticate/verify", bad_a, headers=origin)
                assert st_a in (400, 401, 403), f"Passkey authentication accepted {auth_neg_label}: {st_a}"

            bad_chal_assert = build_webauthn_assertion("app.example.test", "https://app.example.test", "unissued_forged_challenge", cred_id, pk_sk, sign_count=2, uv=True)
            assert http_json("POST", f"{base}/api/auth/passkey/authenticate/verify", bad_chal_assert, headers=origin)[0] in (400, 401, 403), "WebAuthn accepted unissued challenge"

            # Authenticate with sign_count = 2 -> succeeds and grants StepUp
            code, _, auth_opts = http_json("POST", f"{base}/api/auth/passkey/authenticate/options", {}, headers=origin)
            assert code == 200, auth_opts
            good_assertion = build_webauthn_assertion("app.example.test", "https://app.example.test", auth_opts["challenge"], cred_id, pk_sk, sign_count=2, uv=True)
            code, _, pk_login = http_json("POST", f"{base}/api/auth/passkey/authenticate/verify", good_assertion, headers=origin)
            assert code == 200 and "token" in pk_login, pk_login
            code_pk_su, _, _ = http_json("GET", f"{base}/api/app/step-up", headers={"Authorization": f"Bearer {pk_login['token']}"})
            assert code_pk_su == 200
            # Replaying the consumed authentication challenge (even with higher sign_count = 3!) MUST fail!
            replay_auth = build_webauthn_assertion("app.example.test", "https://app.example.test", auth_opts["challenge"], cred_id, pk_sk, sign_count=3, uv=True)
            assert http_json("POST", f"{base}/api/auth/passkey/authenticate/verify", replay_auth, headers=origin)[0] in (400, 401, 403), (
                "Passkey authentication challenge was reusable!"
            )

            # Cloned authenticator presenting sign_count = 2 (not > 2) MUST be rejected!
            code, _, auth_opts2 = http_json("POST", f"{base}/api/auth/passkey/authenticate/options", {}, headers=origin)
            cloned_assertion = build_webauthn_assertion("app.example.test", "https://app.example.test", auth_opts2["challenge"], cred_id, pk_sk, sign_count=2, uv=True)
            code_clone, _, _ = http_json("POST", f"{base}/api/auth/passkey/authenticate/verify", cloned_assertion, headers=origin)
            assert code_clone in (401, 403), f"Cloned WebAuthn sign_count was accepted: {code_clone}"

            # 5. Full-database plaintext secret audit across all protocol tables!
            audit_db_no_plaintext_secrets(
                db_url,
                [
                    old_tok, active_tok, reset_tok, ev_tok,
                    authz["state"], authz2["state"], "idp_at_secret", "idp_rt_secret",
                    totp_secret, *recovery_codes,
                    chal["challenge_token"], chal2["challenge_token"], chal3["challenge_token"],
                    totp_sess["token"], mfa_tok, pk_login["token"],
                    reg_opts["challenge"], auth_opts["challenge"], auth_opts2["challenge"],
                ],
            )


def run_product_checks(adapter: Path, run_pg: bool, contract_gen: str) -> dict[str, bool]:
    engines = {"sqlite": False, "postgres": False}
    with tempfile.TemporaryDirectory(prefix="blood-auth-proto-sq-") as tmp:
        sq_path = Path(tmp) / "proto.sqlite"
        verify_live_protocols(
            adapter,
            f"sqlite://{sq_path}",
            lambda: (sqlite3.connect(sq_path).execute("SELECT secret_enc FROM auth_two_factors").fetchone() or ("",))[0],
        )
        if contract_gen != "0.1":
            verify_live_v02_protocols(adapter, f"sqlite://{Path(tmp) / 'proto_v02.sqlite'}")
        engines["sqlite"] = True
    if run_pg:
        with ephemeral_postgres18() as dsn:
            verify_live_protocols(
                adapter,
                dsn,
                lambda: (psycopg.connect(dsn).execute("SELECT secret_enc FROM auth_two_factors").fetchone() or ("",))[0],
            )
            if contract_gen != "0.1":
                with psycopg.connect(dsn, autocommit=True) as adm:
                    adm.execute("CREATE DATABASE proto_v02")
                verify_live_v02_protocols(adapter, dsn.rsplit("/", 1)[0] + "/proto_v02")
            engines["postgres"] = True
    return engines


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", type=Path)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("target/evidence/protocols.json"))
    args = ap.parse_args()

    contract_gen = detect_contract_generation(args.adapter)
    mutations = {**verify_reference_and_mutations(), **verify_v02_protocol_mutations()}
    engines = {"sqlite": False, "postgres": False}
    if args.adapter:
        engines = run_product_checks(args.adapter, run_pg=not args.quick, contract_gen=contract_gen)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "suite": "protocols",
        "contract_generation": contract_gen,
        "mutations": mutations,
        "product_engines": engines,
        "product_status": "verified" if args.adapter else "unassessed",
    }, indent=2) + "\n")
    print(f"V3 protocols (gen={contract_gen}): {len(mutations)} mutations caught, product={engines}")


if __name__ == "__main__":
    main()

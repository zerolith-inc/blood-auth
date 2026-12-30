#!/usr/bin/env python3
"""v0.2 AuthN Ceremony Verifier: 7 OAuth Presets, UserInfo, Apple form_post/ES256, MailMessage, Email-OTP, Account & Anonymous."""
from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import threading
import time
from typing import Iterator
import urllib.parse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils

from verification.common.db_harness import audit_db_no_plaintext_secrets, free_tcp_port
from verification.common.server_harness import (
    extract_cookies,
    format_cookie_header,
    http_json,
    http_raw,
    running_blood_auth_server,
)

GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
MSA_CONSUMER_TID = "9188040d-6c67-4c5b-b112-36a304b66dad"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_dec(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * ((4 - (len(text) % 4)) % 4))


def ref_is_safe_return_to(target: str, trusted_origins: set[str], naive_slash_bug: bool = False) -> bool:
    if not target or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in target) or "\\" in target:
        return False
    if naive_slash_bug and target.startswith("/"):
        return True
    if target.startswith("/"):
        return not target.startswith("//")
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password:
        return False
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return origin in trusted_origins


def ref_select_github_email(emails: list[dict], accept_unverified_bug: bool = False) -> tuple[str, bool] | None:
    for entry in emails:
        if entry.get("primary") and (entry.get("verified") or accept_unverified_bug):
            return entry["email"], bool(entry.get("verified"))
    for entry in emails:
        if entry.get("verified"):
            return entry["email"], True
    return None


def ref_validate_microsoft_issuer(
    tenant_cfg: str,
    issuer_template: str,
    token_iss: str,
    token_tid: str,
    skip_tid_check_bug: bool = False,
) -> bool:
    if skip_tid_check_bug:
        return token_iss.startswith("https://login.microsoftonline.com/")
    tid = token_tid.strip().lower()
    if not GUID_RE.match(tid):
        return False
    if tenant_cfg == "organizations" and tid == MSA_CONSUMER_TID:
        return False
    if tenant_cfg not in ("common", "organizations", "consumers") and tid != tenant_cfg.lower():
        return False
    expected_iss = issuer_template.replace("{tenantid}", tid)
    return token_iss == expected_iss


def verify_v02_protocol_mutations() -> dict[str, str]:
    trusted = {"https://app.example.test"}
    assert ref_is_safe_return_to("/dashboard?tab=1", trusted) is True
    assert ref_is_safe_return_to("https://app.example.test/welcome", trusted) is True
    for bad_url in ("//evil.example/phish", "/\\evil.example", "https://evil.example/cb", "https://app.example.test.evil.org/cb", "javascript:alert(1)", "/ok\r\nSet-Cookie:x=1"):
        assert ref_is_safe_return_to(bad_url, trusted) is False, bad_url
    open_redir_caught = ref_is_safe_return_to("//evil.example/phish", trusted, naive_slash_bug=True) is True

    gh_unverified = [{"email": "victim@example.test", "primary": True, "verified": False}]
    assert ref_select_github_email(gh_unverified) is None
    gh_bug_caught = ref_select_github_email(gh_unverified, accept_unverified_bug=True) is not None

    ms_tmpl = "https://login.microsoftonline.com/{tenantid}/v2.0"
    good_tid = "11111111-2222-3333-4444-555555555555"
    assert ref_validate_microsoft_issuer("common", ms_tmpl, f"https://login.microsoftonline.com/{good_tid}/v2.0", good_tid) is True
    assert ref_validate_microsoft_issuer("organizations", ms_tmpl, f"https://login.microsoftonline.com/{MSA_CONSUMER_TID}/v2.0", MSA_CONSUMER_TID) is False
    assert ref_validate_microsoft_issuer("common", ms_tmpl, f"https://login.microsoftonline.com/{good_tid}/v2.0", "99999999-2222-3333-4444-555555555555") is False
    ms_bug_caught = ref_validate_microsoft_issuer("common", ms_tmpl, f"https://login.microsoftonline.com/{good_tid}/v2.0", "spoofed", skip_tid_check_bug=True) is True

    def ref_oauth_link(existing_owner: str | None, state_link_uid: str, active_session_uid: str, skip_owner_check_bug: bool = False) -> bool:
        if state_link_uid != active_session_uid:
            return False
        if not skip_owner_check_bug and existing_owner is not None and existing_owner != state_link_uid:
            return False
        return True

    assert ref_oauth_link("usr_victim", "usr_attacker", "usr_attacker") is False
    assert ref_oauth_link("usr_alice", "usr_alice", "usr_bob") is False
    link_bug_caught = ref_oauth_link("usr_victim", "usr_attacker", "usr_attacker", skip_owner_check_bug=True) is True

    def ref_verify_otp(state: dict, candidate: str, uncapped_bug: bool = False) -> bool:
        if state["consumed"] or (not uncapped_bug and state["attempts"] >= 5):
            return False
        if candidate != state["code"]:
            state["attempts"] += 1
            if not uncapped_bug and state["attempts"] >= 5:
                state["consumed"] = True
            return False
        state["consumed"] = True
        return True

    otp_strict = {"code": "842913", "attempts": 0, "consumed": False}
    otp_buggy = {"code": "842913", "attempts": 0, "consumed": False}
    for _ in range(5):
        assert ref_verify_otp(otp_strict, "000000") is False
        assert ref_verify_otp(otp_buggy, "000000", uncapped_bug=True) is False
    assert ref_verify_otp(otp_strict, "842913") is False
    otp_bug_caught = ref_verify_otp(otp_buggy, "842913", uncapped_bug=True) is True

    def ref_can_unlink(interactive_count: int, allow_zero_bug: bool = False) -> bool:
        return True if allow_zero_bug else interactive_count > 1

    assert ref_can_unlink(1) is False and ref_can_unlink(2) is True
    unlink_bug_caught = ref_can_unlink(1, allow_zero_bug=True) is True

    def ref_upgrade_anon(anon_uid: str, replace_uid_bug: bool = False) -> str:
        return "usr_brand_new" if replace_uid_bug else anon_uid

    assert ref_upgrade_anon("usr_guest_1") == "usr_guest_1"
    anon_bug_caught = ref_upgrade_anon("usr_guest_1", replace_uid_bug=True) != "usr_guest_1"

    mutations = {
        "mut_oauth_open_redirect_accepted": open_redir_caught,
        "mut_oauth_github_unverified_email_accepted": gh_bug_caught,
        "mut_oauth_microsoft_spoofed_tid_issuer_accepted": ms_bug_caught,
        "mut_oauth_link_cross_user_hijack_accepted": link_bug_caught,
        "mut_email_otp_bruteforce_over_5_accepted": otp_bug_caught,
        "mut_last_credential_unlink_lockout_allowed": unlink_bug_caught,
        "mut_anonymous_upgrade_user_id_lost": anon_bug_caught,
    }
    uncaught = [k for k, v in mutations.items() if not v]
    if uncaught:
        raise AssertionError(f"Uncaught v0.2 protocol mutations: {uncaught}")
    return {k: "caught" for k in mutations}


@contextmanager
def mock_multi_provider_idp() -> Iterator[dict]:
    rsa_sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = rsa_sk.public_key().public_numbers()
    rsa_jwk = {
        "kty": "RSA",
        "kid": "rsa-v02-1",
        "alg": "RS256",
        "n": b64u(pub_nums.n.to_bytes(256, "big")),
        "e": b64u(pub_nums.e.to_bytes(3, "big")),
    }
    apple_ec_sk = ec.generate_private_key(ec.SECP256R1())
    apple_p8_pem = apple_ec_sk.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    apple_ec_pub = apple_ec_sk.public_key()

    port = free_tcp_port()
    root_url = f"http://127.0.0.1:{port}"
    ctx: dict = {
        "nonces": {},
        "challenges": {},
        "github_emails": [
            {"email": "unverified@github.example.test", "primary": False, "verified": False},
            {"email": "octo@github.example.test", "primary": True, "verified": True},
        ],
        "ms_tid": "11111111-2222-3333-4444-555555555555",
        "ms_iss_tid": "11111111-2222-3333-4444-555555555555",
        "apple_jwt_verified": False,
        "discord_sub": "disc_424242",
        "discord_email": "discord-linked@other.example.test",
    }

    def sign_rs256_jwt(claims: dict) -> str:
        from cryptography.hazmat.primitives.asymmetric import padding

        hdr = b64u(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "rsa-v02-1"}, separators=(",", ":")).encode())
        pay = b64u(json.dumps(claims, separators=(",", ":")).encode())
        sig = rsa_sk.sign(f"{hdr}.{pay}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return f"{hdr}.{pay}.{b64u(sig)}"

    def verify_apple_client_secret(jwt_str: str) -> bool:
        parts = jwt_str.split(".")
        if len(parts) != 3:
            return False
        hdr = json.loads(b64u_dec(parts[0]).decode())
        claims = json.loads(b64u_dec(parts[1]).decode())
        sig_raw = b64u_dec(parts[2])
        if hdr.get("alg") != "ES256" or hdr.get("kid") != "APPLEKEY01" or len(sig_raw) != 64:
            return False
        if claims.get("iss") != "TEAMAPPLE1" or claims.get("sub") != "com.example.apple":
            return False
        now = int(time.time())
        if not (claims.get("iat", 0) <= now + 30 and claims.get("exp", 0) > now):
            return False
        r_i = int.from_bytes(sig_raw[:32], "big")
        s_i = int.from_bytes(sig_raw[32:], "big")
        der = utils.encode_dss_signature(r_i, s_i)
        apple_ec_pub.verify(der, f"{parts[0]}.{parts[1]}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
        return True

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def _json(self, status: int, obj: dict | list) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/jwks":
                self._json(200, {"keys": [rsa_jwk]})
                return
            if self.path == "/google/.well-known/openid-configuration":
                self._json(200, {
                    "issuer": f"{root_url}/google",
                    "authorization_endpoint": f"{root_url}/google/authorize",
                    "token_endpoint": f"{root_url}/google/token",
                    "jwks_uri": f"{root_url}/jwks",
                })
                return
            if self.path == "/ms/common/v2.0/.well-known/openid-configuration":
                self._json(200, {
                    "issuer": f"{root_url}/ms/{{tenantid}}/v2.0",
                    "authorization_endpoint": f"{root_url}/ms/authorize",
                    "token_endpoint": f"{root_url}/ms/token",
                    "jwks_uri": f"{root_url}/jwks",
                })
                return
            auth_hdr = self.headers.get("Authorization", "")
            if not auth_hdr.startswith("Bearer "):
                self._json(401, {"error": "missing_bearer"})
                return
            if self.path == "/github/user":
                self._json(200, {"id": 778899, "login": "octocat", "name": "Octo Cat", "email": None})
                return
            if self.path == "/github/user/emails":
                self._json(200, ctx["github_emails"])
                return
            if self.path == "/discord/users/@me":
                self._json(200, {
                    "id": ctx["discord_sub"],
                    "username": "discordcat",
                    "global_name": "Discord Cat",
                    "email": ctx["discord_email"],
                    "verified": True,
                })
                return
            if self.path.startswith("/facebook/me"):
                self._json(200, {"id": "fb_noemail_555", "name": "FB Builder"})
                return
            if self.path.startswith("/x/2/users/me"):
                self._json(200, {"data": {"id": "x_998877", "name": "X Builder", "username": "xbuilder"}})
                return
            self._json(404, {"error": "not_found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            params = dict(urllib.parse.parse_qsl(raw))
            code = params.get("code", "")
            verifier = params.get("code_verifier", "")
            expected_chal = ctx["challenges"].get(code)
            if expected_chal and b64u(hashlib.sha256(verifier.encode()).digest()) != expected_chal:
                self._json(400, {"error": "invalid_pkce"})
                return
            now = int(time.time())
            nonce = ctx["nonces"].get(code, "")

            if self.path == "/google/token":
                idt = sign_rs256_jwt({
                    "iss": f"{root_url}/google",
                    "sub": "goog_sub_01",
                    "aud": "goog-client",
                    "exp": now + 600,
                    "iat": now,
                    "nonce": nonce,
                    "email": "google-user@example.test",
                    "email_verified": True,
                    "name": "Google Ada",
                })
                self._json(200, {"access_token": "at_goog", "token_type": "Bearer", "expires_in": 3600, "id_token": idt})
                return
            if self.path == "/ms/token":
                idt = sign_rs256_jwt({
                    "iss": f"{root_url}/ms/{ctx['ms_iss_tid']}/v2.0",
                    "tid": ctx["ms_tid"],
                    "sub": "ms_sub_01",
                    "aud": "ms-client",
                    "exp": now + 600,
                    "iat": now,
                    "nonce": nonce,
                    "email": "ms-user@corp.example.test",
                    "email_verified": True,
                    "name": "MS User",
                })
                self._json(200, {"access_token": "at_ms", "token_type": "Bearer", "expires_in": 3600, "id_token": idt})
                return
            if self.path == "/apple/token":
                cs_jwt = params.get("client_secret", "")
                if not verify_apple_client_secret(cs_jwt):
                    self._json(401, {"error": "invalid_apple_client_secret"})
                    return
                ctx["apple_jwt_verified"] = True
                idt = sign_rs256_jwt({
                    "iss": f"{root_url}/apple",
                    "sub": "apple_sub_01",
                    "aud": "com.example.apple",
                    "exp": now + 600,
                    "iat": now,
                    "nonce": nonce,
                    "email": "apple-user@privaterelay.example.test",
                    "email_verified": "true",
                })
                self._json(200, {"access_token": "at_apple", "token_type": "Bearer", "expires_in": 3600, "id_token": idt})
                return
            if self.path == "/x/token":
                expected_basic = "Basic " + base64.b64encode(b"x-client:x-secret").decode("ascii")
                if self.headers.get("Authorization") != expected_basic:
                    self._json(401, {"error": "missing_basic_client_auth"})
                    return
                self._json(200, {"access_token": "at_x_user", "token_type": "Bearer", "expires_in": 3600})
                return
            if self.path in ("/github/token", "/discord/token", "/facebook/token"):
                self._json(200, {"access_token": f"at_{code}", "token_type": "Bearer", "expires_in": 3600})
                return
            self._json(404, {"error": "not_found"})

    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        yield {
            "root": root_url,
            "apple_p8_pem": apple_p8_pem,
            "ctx": ctx,
        }
    finally:
        httpd.shutdown()
        httpd.server_close()


def _bind_authz(idp_ctx: dict, authz_url: str, code: str) -> None:
    qs = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(authz_url).query))
    idp_ctx["challenges"][code] = qs.get("code_challenge", "")
    if "nonce" in qs:
        idp_ctx["nonces"][code] = qs["nonce"]


def verify_live_v02_protocols(adapter: Path, db_url: str) -> None:
    origin = {"Origin": "https://app.example.test"}
    with mock_multi_provider_idp() as idp:
        r = idp["root"]
        extra_cfg = {
            "allow_loopback_http_idp": True,
            "oauth_providers": [
                {"id": "google", "preset": "google", "issuer": f"{r}/google", "client_id": "goog-client", "client_secret": "goog-secret"},
                {
                    "id": "github", "preset": "github", "client_id": "gh-client", "client_secret": "gh-secret",
                    "authorize_url": f"{r}/github/authorize", "token_url": f"{r}/github/token",
                    "userinfo_url": f"{r}/github/user", "emails_url": f"{r}/github/user/emails",
                },
                {
                    "id": "microsoft", "preset": "microsoft", "microsoft_tenant": "common",
                    "issuer": f"{r}/ms/{{tenantid}}/v2.0", "client_id": "ms-client", "client_secret": "ms-secret",
                    "authorize_url": f"{r}/ms/authorize", "token_url": f"{r}/ms/token", "jwks_url": f"{r}/jwks",
                },
                {
                    "id": "apple", "preset": "apple", "issuer": f"{r}/apple", "client_id": "com.example.apple",
                    "apple_team_id": "TEAMAPPLE1", "apple_key_id": "APPLEKEY01", "apple_private_key_pem": idp["apple_p8_pem"],
                    "authorize_url": f"{r}/apple/authorize", "token_url": f"{r}/apple/token", "jwks_url": f"{r}/jwks",
                },
                {
                    "id": "discord", "preset": "discord", "client_id": "disc-client", "client_secret": "disc-secret",
                    "authorize_url": f"{r}/discord/authorize", "token_url": f"{r}/discord/token", "userinfo_url": f"{r}/discord/users/@me",
                },
                {
                    "id": "facebook", "preset": "facebook", "client_id": "fb-client", "client_secret": "fb-secret",
                    "authorize_url": f"{r}/facebook/authorize", "token_url": f"{r}/facebook/token", "userinfo_url": f"{r}/facebook/me",
                },
                {
                    "id": "x", "preset": "x", "client_id": "x-client", "client_secret": "x-secret",
                    "authorize_url": f"{r}/x/authorize", "token_url": f"{r}/x/token", "userinfo_url": f"{r}/x/2/users/me",
                },
            ],
        }
        with running_blood_auth_server(adapter, db_url, extra_config=extra_cfg) as srv:
            base = srv["base_url"]

            # 1. Open Redirect guard on return_to / error_return_to
            for evil_rt in ("https://evil.example/steal", "//evil.example/steal", "/\\evil.example", "javascript:alert(1)"):
                st_evil, _, _ = http_json(
                    "POST", f"{base}/api/auth/oauth/authorize",
                    {"provider": "google", "return_to": evil_rt},
                    headers=origin,
                )
                assert st_evil == 400, f"Open redirect return_to={evil_rt} was not rejected with 400: {st_evil}"

            # 2. Google OIDC browser GET callback with validated 302 return_to
            st_g, hdrs_g, authz_g = http_json(
                "POST", f"{base}/api/auth/oauth/authorize",
                {"provider": "google", "return_to": "/dashboard?welcome=1"},
                headers=origin,
            )
            assert st_g == 200, authz_g
            state_jar_g = extract_cookies(hdrs_g)
            _bind_authz(idp["ctx"], authz_g["authorization_url"], "c_goog")
            cb_status, cb_hdrs, _ = http_raw(
                "GET",
                f"{base}/api/auth/oauth/callback/google?code=c_goog&state={urllib.parse.quote(authz_g['state'])}",
                headers={"Cookie": format_cookie_header(state_jar_g)},
            )
            assert cb_status == 302, f"Expected 302 browser redirect on Google callback, got {cb_status}"
            assert cb_hdrs.get("location") == ["/dashboard?welcome=1"], cb_hdrs
            goog_cookies = extract_cookies(cb_hdrs)
            assert "__Host-auth.session_token" in goog_cookies, goog_cookies

            # 3. GitHub pure OAuth 2.0 UserInfo + /user/emails primary&&verified resolution
            _, _, authz_gh = http_json("POST", f"{base}/api/auth/oauth/authorize", {"provider": "github"}, headers=origin)
            _bind_authz(idp["ctx"], authz_gh["authorization_url"], "c_gh")
            st_gh, _, gh_login = http_json(
                "POST", f"{base}/api/auth/oauth/callback",
                {"provider": "github", "code": "c_gh", "state": authz_gh["state"]},
                headers=origin,
            )
            assert st_gh == 200 and gh_login["user"]["email"] == "octo@github.example.test" and gh_login["user"]["email_verified"] is True, gh_login

            # 4. Microsoft multi-tenant `{tenantid}` valid tid vs spoofed tid!=iss rejection
            _, _, authz_ms_ok = http_json("POST", f"{base}/api/auth/oauth/authorize", {"provider": "microsoft"}, headers=origin)
            _bind_authz(idp["ctx"], authz_ms_ok["authorization_url"], "c_ms_ok")
            st_ms, _, ms_login = http_json(
                "POST", f"{base}/api/auth/oauth/callback",
                {"provider": "microsoft", "code": "c_ms_ok", "state": authz_ms_ok["state"]},
                headers=origin,
            )
            assert st_ms == 200 and ms_login["user"]["email"] == "ms-user@corp.example.test", (st_ms, ms_login)

            idp["ctx"]["ms_iss_tid"] = "99999999-8888-7777-6666-555555555555"
            _, _, authz_ms_bad = http_json("POST", f"{base}/api/auth/oauth/authorize", {"provider": "microsoft"}, headers=origin)
            _bind_authz(idp["ctx"], authz_ms_bad["authorization_url"], "c_ms_bad")
            st_ms_bad, _, _ = http_json(
                "POST", f"{base}/api/auth/oauth/callback",
                {"provider": "microsoft", "code": "c_ms_bad", "state": authz_ms_bad["state"]},
                headers=origin,
            )
            assert st_ms_bad in (400, 401, 403), f"Spoofed Microsoft tid/issuer mismatch was accepted: {st_ms_bad}"
            idp["ctx"]["ms_iss_tid"] = idp["ctx"]["ms_tid"]

            # 5. Apple `response_mode=form_post` + SameSite=None; Secure state cookie + .p8 ES256 client_secret JWT + initial `user` name JSON
            st_ap, hdrs_ap, authz_ap = http_json(
                "POST", f"{base}/api/auth/oauth/authorize",
                {"provider": "apple", "return_to": "https://app.example.test/apple-done"},
                headers=origin,
            )
            assert st_ap == 200 and "response_mode=form_post" in authz_ap["authorization_url"], authz_ap
            ap_cookie_lines = [ln for ln in hdrs_ap.get("set-cookie", []) if ln.startswith("__Host-auth.oauth_state=")]
            assert len(ap_cookie_lines) == 1, hdrs_ap
            ap_attrs = {p.strip().lower() for p in ap_cookie_lines[0].split(";")[1:]}
            assert {"httponly", "secure", "samesite=none", "path=/"} <= ap_attrs, f"Apple state cookie missing SameSite=None; Secure: {ap_attrs}"
            ap_jar = extract_cookies(hdrs_ap)
            _bind_authz(idp["ctx"], authz_ap["authorization_url"], "c_apple")
            apple_form = urllib.parse.urlencode({
                "code": "c_apple",
                "state": authz_ap["state"],
                "user": json.dumps({"name": {"firstName": "Ada", "lastName": "Apple"}}),
            }).encode("utf-8")
            ap_cb_status, ap_cb_hdrs, ap_cb_raw = http_raw(
                "POST",
                f"{base}/api/auth/oauth/callback/apple",
                data=apple_form,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": "https://appleid.apple.com",
                    "Cookie": format_cookie_header(ap_jar),
                },
            )
            assert ap_cb_status == 302, f"Apple form_post callback failed ({ap_cb_status}): {ap_cb_raw!r}"
            assert idp["ctx"]["apple_jwt_verified"] is True, "Apple token endpoint did not observe valid ES256 client_secret JWT"
            assert ap_cb_hdrs.get("location") == ["https://app.example.test/apple-done"], ap_cb_hdrs
            ap_sess_jar = extract_cookies(ap_cb_hdrs)
            _, _, ap_sess = http_json("GET", f"{base}/api/auth/session?fresh=1", headers={"Cookie": format_cookie_header(ap_sess_jar)})
            assert ap_sess["user"]["name"] == "Ada Apple" and ap_sess["user"]["email_verified"] is True, ap_sess

            # 6. Facebook & X (Basic client auth + email-less OAuth account creation and idempotent re-login)
            for prov_id in ("facebook", "x"):
                _, _, az1 = http_json("POST", f"{base}/api/auth/oauth/authorize", {"provider": prov_id}, headers=origin)
                _bind_authz(idp["ctx"], az1["authorization_url"], f"c_{prov_id}_1")
                st1, _, lg1 = http_json("POST", f"{base}/api/auth/oauth/callback", {"provider": prov_id, "code": f"c_{prov_id}_1", "state": az1["state"]}, headers=origin)
                assert st1 == 200 and lg1["user"]["email"].endswith(".blood-auth.internal") and lg1["user"]["email_verified"] is False, (prov_id, lg1)
                _, _, az2 = http_json("POST", f"{base}/api/auth/oauth/authorize", {"provider": prov_id}, headers=origin)
                _bind_authz(idp["ctx"], az2["authorization_url"], f"c_{prov_id}_2")
                st2, _, lg2 = http_json("POST", f"{base}/api/auth/oauth/callback", {"provider": prov_id, "code": f"c_{prov_id}_2", "state": az2["state"]}, headers=origin)
                assert st2 == 200 and lg2["user"]["id"] == lg1["user"]["id"], f"{prov_id} re-login created duplicate user!"

            # 7. Authenticated POST /oauth/link + account linked-accounts & last-credential lockout guard
            _, _, linker = http_json(
                "POST", f"{base}/api/auth/email-password/sign-up",
                {"email": "linker@example.test", "password": "LinkerPassword123!", "name": "Linker"},
                headers=origin,
            )
            h_linker = {"Authorization": f"Bearer {linker['token']}"}
            st_lnk, _, az_lnk = http_json("POST", f"{base}/api/auth/oauth/link", {"provider": "discord"}, headers=h_linker)
            assert st_lnk == 200, az_lnk
            _bind_authz(idp["ctx"], az_lnk["authorization_url"], "c_disc_link")
            st_lcb, _, lcb = http_json(
                "POST", f"{base}/api/auth/oauth/callback",
                {"provider": "discord", "code": "c_disc_link", "state": az_lnk["state"]},
                headers={**origin, **h_linker},
            )
            assert st_lcb == 200 and lcb["user"]["id"] == linker["user"]["id"], lcb
            _, _, accs = http_json("GET", f"{base}/api/auth/account/linked-accounts", headers=h_linker)
            providers_linked = {a["provider_id"] for a in accs.get("accounts", [])}
            assert providers_linked == {"credential", "discord"}, accs
            assert "password_hash" not in json.dumps(accs) and "at_c_disc_link" not in json.dumps(accs)

            # Second user attempting to link the already-claimed Discord account MUST receive 409 Conflict!
            _, _, other_u = http_json(
                "POST", f"{base}/api/auth/email-password/sign-up",
                {"email": "other-linker@example.test", "password": "LinkerPassword123!", "name": "Other"},
                headers=origin,
            )
            h_other = {"Authorization": f"Bearer {other_u['token']}"}
            _, _, az_hijack = http_json("POST", f"{base}/api/auth/oauth/link", {"provider": "discord"}, headers=h_other)
            _bind_authz(idp["ctx"], az_hijack["authorization_url"], "c_disc_hijack")
            st_hj, _, _ = http_json(
                "POST", f"{base}/api/auth/oauth/callback",
                {"provider": "discord", "code": "c_disc_hijack", "state": az_hijack["state"]},
                headers={**origin, **h_other},
            )
            assert st_hj == 409, f"Cross-user duplicate OAuth account link was not rejected with 409: {st_hj}"

            # Unlink discord (1 credential left -> 200), then attempt to unlink last credential -> MUST fail with 409!
            assert http_json("POST", f"{base}/api/auth/account/unlink-account", {"provider_id": "discord"}, headers=h_linker)[0] == 200
            assert http_json("POST", f"{base}/api/auth/account/unlink-account", {"provider_id": "credential"}, headers=h_linker)[0] == 409

            # 8. Email-OTP 5-attempt invalidation ceiling + structured MailMessage audit
            assert http_json("POST", f"{base}/api/auth/email-otp/send", {"email": "otp@example.test"}, headers=origin)[0] == 200
            outbox = [json.loads(ln) for ln in Path(srv["mail_outbox"]).read_text().splitlines() if ln.strip()]
            otp_mail = [m for m in outbox if m.get("kind") == "email_otp" and m.get("to") == "otp@example.test"][-1]
            otp_code = otp_mail["token"]
            assert len(otp_code) == 6 and otp_code.isdigit() and isinstance(otp_mail.get("payload"), dict), otp_mail
            bad_otp = "000000" if otp_code != "000000" else "999999"
            for _ in range(5):
                st_bad_otp, _, _ = http_json("POST", f"{base}/api/auth/email-otp/verify", {"email": "otp@example.test", "code": bad_otp}, headers=origin)
                assert st_bad_otp == 401
            # 6th attempt with the REAL code MUST fail because 5 failed attempts permanently invalidated it!
            st_locked_otp, _, _ = http_json("POST", f"{base}/api/auth/email-otp/verify", {"email": "otp@example.test", "code": otp_code}, headers=origin)
            assert st_locked_otp in (401, 429), f"Email OTP accepted real code after 5 failed attempts: {st_locked_otp}"

            # Fresh OTP succeeds!
            assert http_json("POST", f"{base}/api/auth/email-otp/send", {"email": "otp@example.test"}, headers=origin)[0] == 200
            outbox2 = [json.loads(ln) for ln in Path(srv["mail_outbox"]).read_text().splitlines() if ln.strip()]
            otp_code2 = [m for m in outbox2 if m.get("kind") == "email_otp" and m.get("to") == "otp@example.test"][-1]["token"]
            st_otp_ok, hdrs_otp, otp_sess = http_json("POST", f"{base}/api/auth/email-otp/verify", {"email": "otp@example.test", "code": otp_code2}, headers=origin)
            assert st_otp_ok == 200 and otp_sess["user"]["email_verified"] is True, otp_sess
            otp_tok1 = otp_sess["token"]
            otp_jar = extract_cookies(hdrs_otp)

            # 9. Account self-service: multi-session list/revoke-other, profile update + cookie cache refresh, verified email change, delete-user
            assert http_json("POST", f"{base}/api/auth/email-otp/send", {"email": "otp@example.test"}, headers=origin)[0] == 200
            otp_code3 = [json.loads(ln) for ln in Path(srv["mail_outbox"]).read_text().splitlines() if ln.strip() and json.loads(ln).get("kind") == "email_otp"][-1]["token"]
            _, _, otp_sess2 = http_json("POST", f"{base}/api/auth/email-otp/verify", {"email": "otp@example.test", "code": otp_code3}, headers=origin)
            otp_tok2 = otp_sess2["token"]

            _, _, s_list = http_json("GET", f"{base}/api/auth/account/sessions", headers={"Authorization": f"Bearer {otp_tok1}"})
            assert len(s_list.get("sessions", [])) == 2 and "token_hash" not in json.dumps(s_list), s_list
            assert http_json("POST", f"{base}/api/auth/account/revoke-other-sessions", {}, headers={"Authorization": f"Bearer {otp_tok1}"})[0] == 200
            assert http_json("GET", f"{base}/api/app/me", headers={"Authorization": f"Bearer {otp_tok2}"})[0] == 401
            assert http_json("GET", f"{base}/api/app/me", headers={"Authorization": f"Bearer {otp_tok1}"})[0] == 200

            st_prof, hdrs_prof, prof_out = http_json(
                "POST", f"{base}/api/auth/account/update-profile",
                {"name": "OTP Updated", "image": "https://cdn.example.test/u.png"},
                headers={**origin, "Cookie": format_cookie_header(otp_jar)},
            )
            assert st_prof == 200 and prof_out["user"]["name"] == "OTP Updated", prof_out
            refreshed_jar = {**otp_jar, **extract_cookies(hdrs_prof)}
            _, _, cached_after_prof = http_json("GET", f"{base}/api/auth/session", headers={"Cookie": format_cookie_header(refreshed_jar)})
            assert cached_after_prof["user"]["name"] == "OTP Updated", cached_after_prof

            assert http_json("POST", f"{base}/api/auth/account/request-email-change", {"new_email": "otp-changed@example.test"}, headers={"Authorization": f"Bearer {otp_tok1}"})[0] == 200
            ec_mail = [json.loads(ln) for ln in Path(srv["mail_outbox"]).read_text().splitlines() if ln.strip() and json.loads(ln).get("kind") == "email_change"][-1]
            assert ec_mail["to"] == "otp-changed@example.test" and ec_mail.get("url"), ec_mail
            st_ec, _, ec_done = http_json("POST", f"{base}/api/auth/account/verify-email-change", {"token": ec_mail["token"]}, headers=origin)
            assert st_ec == 200 and ec_done["user"]["email"] == "otp-changed@example.test", ec_done

            assert http_json("POST", f"{base}/api/auth/account/delete-user", {}, headers={"Authorization": f"Bearer {otp_tok1}"})[0] == 200
            assert http_json("GET", f"{base}/api/app/me", headers={"Authorization": f"Bearer {otp_tok1}"})[0] == 401

            # 10. Anonymous sign-in + internal domain input rejection + same-user.id upgrade
            assert http_json(
                "POST", f"{base}/api/auth/email-password/sign-up",
                {"email": "spoof@anon.blood-auth.internal", "password": "Password123!Strong", "name": "Spoof"},
                headers=origin,
            )[0] == 400
            st_an, _, anon_out = http_json("POST", f"{base}/api/auth/anonymous/sign-in", {"name": "Guest Explorer"}, headers=origin)
            assert st_an in (200, 201), anon_out
            guest_uid = anon_out["user"]["id"]
            guest_tok = anon_out["token"]
            st_up, _, up_out = http_json(
                "POST", f"{base}/api/auth/anonymous/link-email",
                {"email": "upgraded-guest@example.test", "password": "UpgradedPassword123!", "name": "Promoted Explorer"},
                headers={"Authorization": f"Bearer {guest_tok}"},
            )
            assert st_up == 200 and up_out["user"]["id"] == guest_uid and up_out["user"]["email"] == "upgraded-guest@example.test", up_out
            assert http_json("GET", f"{base}/api/app/me", headers={"Authorization": f"Bearer {guest_tok}"})[0] == 401
            assert http_json("POST", f"{base}/api/auth/email-password/sign-in", {"email": "upgraded-guest@example.test", "password": "UpgradedPassword123!"}, headers=origin)[0] == 200

            audit_db_no_plaintext_secrets(
                db_url,
                [
                    otp_code, otp_code2, otp_code3, otp_tok1, otp_tok2,
                    ec_mail["token"], guest_tok, up_out["token"], "UpgradedPassword123!",
                    "at_goog", "at_ms", "at_apple", "at_x_user",
                ],
            )

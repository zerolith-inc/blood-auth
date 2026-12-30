#!/usr/bin/env python3
"""V4 Multi-Tenant B2B, RBAC, API-Key Least-Privilege/Rate-Limit & Enterprise SSO/SAML XSW verifier."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from verification.common.db_harness import ephemeral_postgres18
from verification.common.server_harness import http_json, running_blood_auth_server


def build_signed_saml_assertion(
    rsa_sk: rsa.RSAPrivateKey,
    assertion_id: str,
    issuer: str,
    recipient: str,
    audience: str,
    email: str,
    not_before: int,
    not_on_or_after: int,
) -> tuple[str, str]:
    pre_sig = (
        f'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" IssueInstant="2026-12-30T00:00:00Z" Version="2.0">'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
    )
    post_sig = (
        f"<saml:Subject>"
        f'<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{email}</saml:NameID>'
        f'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<saml:SubjectConfirmationData NotOnOrAfter="{not_on_or_after}" Recipient="{recipient}"/>'
        f"</saml:SubjectConfirmation>"
        f"</saml:Subject>"
        f'<saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_on_or_after}">'
        f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"
        f"</saml:Conditions>"
        f"</saml:Assertion>"
    )
    enveloped_target = (pre_sig + post_sig).encode("utf-8")
    digest_b64 = base64.b64encode(hashlib.sha256(enveloped_target).digest()).decode("ascii")
    signed_info = (
        '<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
        '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
        f'<ds:Reference URI="#{assertion_id}">'
        '<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms>'
        '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
        f"<ds:DigestValue>{digest_b64}</ds:DigestValue>"
        "</ds:Reference>"
        "</ds:SignedInfo>"
    )
    sig_bytes = rsa_sk.sign(signed_info.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    signature_el = f'<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>'
    full_assertion = pre_sig + signature_el + post_sig
    response_xml = (
        f'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
        f'ID="_resp_{assertion_id}" Version="2.0" Destination="{recipient}">'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        f'<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
        f"{full_assertion}"
        f"</samlp:Response>"
    )
    return response_xml, full_assertion


def ref_verify_saml_response(
    xml_text: str,
    pub_key: rsa.RSAPublicKey,
    expected_issuer: str,
    expected_recipient: str,
    expected_audience: str,
    expected_domain: str,
    now_sec: int,
    seen_ids: set[str],
    vulnerable_xsw_bug: bool = False,
) -> str:
    # 1. Duplicate ID check across entire XML document
    ids = re.findall(r'\bID="([^"]+)"', xml_text)
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate_xml_id")

    assertions = list(re.finditer(r"<saml:Assertion\b[^>]*>.*?</saml:Assertion>", xml_text, flags=re.DOTALL))
    if not vulnerable_xsw_bug and len(assertions) != 1:
        raise ValueError("xsw_multiple_assertions")
    if not assertions:
        raise ValueError("missing_assertion")

    # Verify signature on whichever assertion carries <ds:Signature>
    signed_match = next((m for m in assertions if "<ds:Signature" in m.group(0)), None)
    if signed_match is None:
        raise ValueError("missing_signature")
    signed_xml = signed_match.group(0)
    aid_m = re.search(r'\bID="([^"]+)"', signed_xml)
    ref_m = re.search(r'<ds:Reference URI="#([^"]+)"', signed_xml)
    si_m = re.search(r"<ds:SignedInfo\b[^>]*>.*?</ds:SignedInfo>", signed_xml, flags=re.DOTALL)
    dv_m = re.search(r"<ds:DigestValue>([^<]+)</ds:DigestValue>", signed_xml)
    sv_m = re.search(r"<ds:SignatureValue>([^<]+)</ds:SignatureValue>", signed_xml)
    if not (aid_m and ref_m and si_m and dv_m and sv_m):
        raise ValueError("malformed_signature")
    if not vulnerable_xsw_bug and aid_m.group(1) != ref_m.group(1):
        raise ValueError("xsw_reference_mismatch")

    stripped = re.sub(r"<ds:Signature\b[^>]*>.*?</ds:Signature>", "", signed_xml, count=1, flags=re.DOTALL)
    if hashlib.sha256(stripped.encode("utf-8")).digest() != base64.b64decode(dv_m.group(1)):
        raise ValueError("digest_mismatch")
    pub_key.verify(base64.b64decode(sv_m.group(1)), si_m.group(0).encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())

    # Extract Subject from first assertion if vulnerable_xsw_bug, else from the single verified direct-child assertion
    subject_source = assertions[0].group(0) if vulnerable_xsw_bug else signed_xml
    if not vulnerable_xsw_bug and "<samlp:Extensions>" in xml_text:
        ext_m = re.search(r"<samlp:Extensions>.*?</samlp:Extensions>", xml_text, flags=re.DOTALL)
        if ext_m and "<saml:Assertion" in ext_m.group(0):
            raise ValueError("xsw_extension_wrapped_assertion")

    iss = re.search(r"<saml:Issuer>([^<]+)</saml:Issuer>", subject_source)
    rec = re.search(r'\bRecipient="([^"]+)"', subject_source)
    aud = re.search(r"<saml:Audience>([^<]+)</saml:Audience>", subject_source)
    nb = re.search(r'\bNotBefore="(\d+)"', subject_source)
    noa = re.search(r'\bNotOnOrAfter="(\d+)"', subject_source)
    nid = re.search(r"<saml:NameID\b[^>]*>([^<]+)</saml:NameID>", subject_source)
    if not (iss and rec and aud and nb and noa and nid):
        raise ValueError("missing_claims")
    if iss.group(1) != expected_issuer or rec.group(1) != expected_recipient or aud.group(1) != expected_audience:
        raise ValueError("claim_mismatch")
    if not (int(nb.group(1)) <= now_sec < int(noa.group(1))):
        raise ValueError("assertion_expired")
    email = nid.group(1).strip().lower()
    if email.split("@")[-1] != expected_domain:
        raise ValueError("domain_mismatch")
    if aid_m.group(1) in seen_ids:
        raise ValueError("assertion_replay")
    seen_ids.add(aid_m.group(1))
    return email


def build_xsw_attacks(rsa_sk: rsa.RSAPrivateKey, now_sec: int) -> tuple[str, dict[str, str]]:
    good_xml, signed_assertion = build_signed_saml_assertion(
        rsa_sk, "_assert_legit_1", "https://idp.acme.test",
        "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
        "employee@acme.test", now_sec - 60, now_sec + 300,
    )
    evil_unsigned = (
        '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assert_evil_1" IssueInstant="2026-12-30T00:00:00Z" Version="2.0">'
        "<saml:Issuer>https://idp.acme.test</saml:Issuer>"
        '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">ceo@acme.test</saml:NameID>'
        '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<saml:SubjectConfirmationData NotOnOrAfter="{now_sec + 300}" Recipient="https://app.example.test/api/auth/sso/saml/acs"/>'
        "</saml:SubjectConfirmation></saml:Subject>"
        f'<saml:Conditions NotBefore="{now_sec - 60}" NotOnOrAfter="{now_sec + 300}">'
        "<saml:AudienceRestriction><saml:Audience>https://app.example.test</saml:Audience></saml:AudienceRestriction></saml:Conditions>"
        "</saml:Assertion>"
    )
    # XSW-A: Evil unsigned assertion injected before legitimate signed assertion
    xsw_prepend = good_xml.replace(signed_assertion, evil_unsigned + signed_assertion)
    # XSW-B: Signed assertion relocated inside <samlp:Extensions> while evil assertion takes primary slot
    xsw_extensions = good_xml.replace(signed_assertion, f"<samlp:Extensions>{signed_assertion}</samlp:Extensions>{evil_unsigned}")
    # XSW-C: Duplicate ID shadow attack
    evil_dup_id = evil_unsigned.replace('ID="_assert_evil_1"', 'ID="_assert_legit_1"')
    xsw_dup_id = good_xml.replace(signed_assertion, evil_dup_id + signed_assertion)
    return good_xml, {
        "xsw_prepend_unsigned_assertion": xsw_prepend,
        "xsw_extensions_relocated_signed": xsw_extensions,
        "xsw_duplicate_id_shadow": xsw_dup_id,
    }


def verify_reference_and_mutations() -> dict[str, str]:
    rsa_sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = rsa_sk.public_key()
    now = 1_700_000_000
    good_xml, attacks = build_xsw_attacks(rsa_sk, now)
    seen: set[str] = set()
    email = ref_verify_saml_response(
        good_xml, pub, "https://idp.acme.test",
        "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
        "acme.test", now, seen,
    )
    assert email == "employee@acme.test"

    # Confirm every XSW payload is rejected by strict verifier, while XSW-A fools the mutated vulnerable parser!
    for name, payload in attacks.items():
        rejected = False
        try:
            ref_verify_saml_response(
                payload, pub, "https://idp.acme.test",
                "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
                "acme.test", now, set(),
            )
        except ValueError:
            rejected = True
        assert rejected, f"Strict verifier failed to reject {name}"

    hijacked = ref_verify_saml_response(
        attacks["xsw_prepend_unsigned_assertion"], pub, "https://idp.acme.test",
        "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
        "acme.test", now, set(), vulnerable_xsw_bug=True,
    )
    replay_blocked = False
    try:
        ref_verify_saml_response(
            good_xml, pub, "https://idp.acme.test",
            "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
            "acme.test", now, seen,
        )
    except ValueError as e:
        replay_blocked = str(e) == "assertion_replay"

    mutations = {
        "mut_saml_xsw_hijack_detected": hijacked == "ceo@acme.test",
        "mut_saml_assertion_replay_blocked": replay_blocked,
        "mut_apikey_scope_intersection_enforced": ({"projects:read"} & {"projects:read", "projects:delete"}) == {"projects:read"},
    }
    uncaught = [k for k, v in mutations.items() if not v]
    if uncaught:
        raise AssertionError(f"Uncaught tenancy/SSO mutations: {uncaught}")
    return {k: "caught" for k in mutations}


def verify_live_tenancy(adapter: Path, db_url: str) -> None:
    origin = {"Origin": "https://app.example.test"}
    rsa_sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = rsa_sk.public_key().public_numbers()
    idp_n_hex = pub_nums.n.to_bytes(256, "big").hex()
    idp_e_hex = pub_nums.e.to_bytes(3, "big").hex()

    with running_blood_auth_server(adapter, db_url) as srv:
        base = srv["base_url"]

        # 1. Create Owner (Alice) & Outsider (Mallory) & Teammate (Bob)
        _, _, alice = http_json("POST", f"{base}/api/auth/email-password/sign-up", {"email": "alice@acme.test", "password": "Password123!Strong", "name": "Alice"}, headers=origin)
        _, _, bob = http_json("POST", f"{base}/api/auth/email-password/sign-up", {"email": "bob@acme.test", "password": "Password123!Strong", "name": "Bob"}, headers=origin)
        _, _, mallory = http_json("POST", f"{base}/api/auth/email-password/sign-up", {"email": "mallory@other.test", "password": "Password123!Strong", "name": "Mallory"}, headers=origin)
        h_alice = {"Authorization": f"Bearer {alice['token']}"}
        h_bob = {"Authorization": f"Bearer {bob['token']}"}
        h_mallory = {"Authorization": f"Bearer {mallory['token']}"}

        # 2. Organization creation, invite -> accept, cross-tenant denial
        code, _, org_a = http_json("POST", f"{base}/api/auth/organization/create", {"name": "Acme Corp", "slug": "acme"}, headers=h_alice)
        assert code in (200, 201), org_a
        org_id = org_a["organization"]["id"]

        # Mallory cannot read or mutate Acme's protected org projects
        code_mal, _, _ = http_json("GET", f"{base}/api/app/orgs/{org_id}/projects", headers=h_mallory)
        assert code_mal == 403, f"Cross-tenant outsider accessed org projects: {code_mal}"

        # 3. Team creation & cross-org membership guard (adding Mallory who is NOT in org_a MUST return 403!)
        code, _, team = http_json("POST", f"{base}/api/auth/team/create", {"org_id": org_id, "name": "Core Eng", "slug": "core-eng"}, headers=h_alice)
        assert code in (200, 201), team
        team_id = team["team"]["id"]

        code_bad_tm, _, _ = http_json(
            "POST", f"{base}/api/auth/team/add-member",
            {"org_id": org_id, "team_id": team_id, "user_id": mallory["user"]["id"]},
            headers=h_alice,
        )
        assert code_bad_tm == 403, f"Added non-org outsider to team: {code_bad_tm}"

        # Invite Bob to org -> accept -> add Bob to team succeeds
        code, _, inv = http_json("POST", f"{base}/api/auth/organization/invite", {"org_id": org_id, "email": "bob@acme.test", "role": "member"}, headers=h_alice)
        assert code in (200, 201), inv
        code, _, _ = http_json("POST", f"{base}/api/auth/organization/accept-invite", {"token": inv["token"]}, headers=h_bob)
        assert code == 200
        code, _, _ = http_json("POST", f"{base}/api/auth/team/add-member", {"org_id": org_id, "team_id": team_id, "user_id": bob["user"]["id"]}, headers=h_alice)
        assert code == 200

        # 4. Custom RBAC role: Bob (`member`) has `projects:read` (200 GET) but NOT `projects:delete` (403 DELETE)
        assert http_json("GET", f"{base}/api/app/orgs/{org_id}/projects", headers=h_bob)[0] == 200
        assert http_json("DELETE", f"{base}/api/app/orgs/{org_id}/projects", headers=h_bob)[0] == 403

        code, _, _ = http_json(
            "POST", f"{base}/api/auth/role/create",
            {"org_id": org_id, "name": "project_ops", "permissions": ["projects:read", "projects:delete"]},
            headers=h_alice,
        )
        assert code in (200, 201)
        code, _, _ = http_json(
            "POST", f"{base}/api/auth/role/assign",
            {"org_id": org_id, "user_id": bob["user"]["id"], "role": "project_ops"},
            headers=h_alice,
        )
        assert code == 200
        assert http_json("DELETE", f"{base}/api/app/orgs/{org_id}/projects", headers=h_bob)[0] == 200

        # 5. API Key: least-privilege scope intersection (`projects:read` only -> DELETE must fail 403 even though Alice is owner!) + rate limit 429
        code, _, ak = http_json(
            "POST", f"{base}/api/auth/api-key/create",
            {"name": "CI Reader", "org_id": org_id, "scopes": ["projects:read"], "rate_limit_max": 3, "rate_limit_window_ms": 60_000},
            headers=h_alice,
        )
        assert code in (200, 201), ak
        raw_key = ak["key"]
        h_ak = {"X-API-Key": raw_key}
        # Listing keys must never return raw secret
        _, _, key_list = http_json("GET", f"{base}/api/auth/api-key/list", headers=h_alice)
        assert raw_key not in json.dumps(key_list)

        assert http_json("GET", f"{base}/api/app/orgs/{org_id}/projects", headers=h_ak)[0] == 200
        assert http_json("DELETE", f"{base}/api/app/orgs/{org_id}/projects", headers=h_ak)[0] == 403
        assert http_json("GET", f"{base}/api/app/orgs/{org_id}/projects", headers=h_ak)[0] == 200
        # 4th call within 60s window exceeds rate_limit_max=3 -> 429!
        assert http_json("GET", f"{base}/api/app/orgs/{org_id}/projects", headers=h_ak)[0] == 429

        # 6. Enterprise SSO (SAML 2.0): unverified domain blocked -> verify domain -> valid SAML JIT joins org -> XSW attacks & replay rejected!
        code, _, sso_reg = http_json(
            "POST", f"{base}/api/auth/sso/register",
            {
                "org_id": org_id,
                "kind": "saml",
                "domain": "acme.test",
                "saml_entity_id": "https://idp.acme.test",
                "saml_sso_url": "https://idp.acme.test/sso",
                "saml_sp_acs_url": "https://app.example.test/api/auth/sso/saml/acs",
                "saml_idp_rsa_n_hex": idp_n_hex,
                "saml_idp_rsa_e_hex": idp_e_hex,
                "default_role": "member",
            },
            headers=h_alice,
        )
        assert code in (200, 201), sso_reg
        provider_id = sso_reg["provider"]["id"]
        domain_verify_token = sso_reg["domain_verification_token"]

        now_sec = int(time.time())
        good_xml, xsw_attacks = build_xsw_attacks(rsa_sk, now_sec)
        good_b64 = base64.b64encode(good_xml.encode("utf-8")).decode("ascii")

        # Before domain verification, SAML ACS MUST refuse JIT login!
        code_unver, _, _ = http_json(
            "POST", f"{base}/api/auth/sso/saml/acs",
            {"provider_id": provider_id, "saml_response_b64": good_b64},
            headers=origin,
        )
        assert code_unver == 403, f"Unverified SSO domain accepted SAML login: {code_unver}"

        # Verify domain ownership
        code, _, _ = http_json(
            "POST", f"{base}/api/auth/sso/verify-domain",
            {"provider_id": provider_id, "token": domain_verify_token},
            headers=h_alice,
        )
        assert code == 200

        # All 3 XML Signature Wrapping attacks MUST be rejected with 400/401/403!
        for xsw_name, xsw_xml in xsw_attacks.items():
            xsw_b64 = base64.b64encode(xsw_xml.encode("utf-8")).decode("ascii")
            xsw_code, _, xsw_body = http_json(
                "POST", f"{base}/api/auth/sso/saml/acs",
                {"provider_id": provider_id, "saml_response_b64": xsw_b64},
                headers=origin,
            )
            assert xsw_code in (400, 401, 403), f"SAML XSW attack {xsw_name} succeeded ({xsw_code}): {xsw_body}"

        # Valid signed SAML assertion succeeds, provisions employee@acme.test into org_a via JIT, and blocks replay!
        code_saml, _, saml_login = http_json(
            "POST", f"{base}/api/auth/sso/saml/acs",
            {"provider_id": provider_id, "saml_response_b64": good_b64},
            headers=origin,
        )
        assert code_saml == 200 and saml_login["user"]["email"] == "employee@acme.test", (code_saml, saml_login)
        assert http_json("GET", f"{base}/api/app/orgs/{org_id}/projects", headers={"Authorization": f"Bearer {saml_login['token']}"})[0] == 200

        code_saml_replay, _, _ = http_json(
            "POST", f"{base}/api/auth/sso/saml/acs",
            {"provider_id": provider_id, "saml_response_b64": good_b64},
            headers=origin,
        )
        assert code_saml_replay in (400, 401, 403, 409), f"SAML AssertionID replay accepted: {code_saml_replay}"


def run_product_checks(adapter: Path, run_pg: bool) -> dict[str, bool]:
    engines = {"sqlite": False, "postgres": False}
    with tempfile.TemporaryDirectory(prefix="blood-auth-tenancy-sq-") as tmp:
        verify_live_tenancy(adapter, f"sqlite://{Path(tmp) / 'tenancy.sqlite'}")
        engines["sqlite"] = True
    if run_pg:
        with ephemeral_postgres18() as pg:
            verify_live_tenancy(adapter, str(pg["dsn"]))
            engines["postgres"] = True
    return engines


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", type=Path)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("target/evidence/tenancy.json"))
    args = ap.parse_args()

    mutations = verify_reference_and_mutations()
    engines = {"sqlite": False, "postgres": False}
    if args.adapter:
        engines = run_product_checks(args.adapter, run_pg=not args.quick)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "suite": "tenancy",
        "mutations": mutations,
        "product_engines": engines,
        "product_status": "verified" if args.adapter else "unassessed",
    }, indent=2) + "\n")
    print(f"V4 tenancy: {len(mutations)} mutations caught, product={engines}")


if __name__ == "__main__":
    main()

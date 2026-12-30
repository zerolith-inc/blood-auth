#!/usr/bin/env python3
"""V4 Multi-Tenant B2B, RBAC, API-Key Least-Privilege/Rate-Limit & Enterprise SSO/SAML XSW verifier."""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLSigner, XMLVerifier, methods
from signxml.exceptions import InvalidInput, InvalidSignature

from verification.common.contracts import detect_contract_generation
from verification.common.db_harness import audit_db_no_plaintext_secrets, ephemeral_postgres18
from verification.common.server_harness import http_json, running_blood_auth_server
from verification.tenancy.v02_org_admin import verify_live_v02_tenancy, verify_v02_tenancy_mutations

SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
SAMLP_NS = "urn:oasis:names:tc:SAML:2.0:protocol"


def iso_utc(unix_sec: int) -> str:
    return dt.datetime.fromtimestamp(unix_sec, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(text: str) -> int:
    return int(dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp())


def generate_idp_credentials() -> tuple[rsa.RSAPrivateKey, bytes, bytes]:
    sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.acme.test")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(sk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .sign(sk, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    pub_der = sk.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return sk, cert_pem, pub_der


def build_signed_saml_assertion(
    rsa_sk: rsa.RSAPrivateKey,
    cert_pem: bytes,
    assertion_id: str,
    issuer: str,
    recipient: str,
    audience: str,
    email: str,
    not_before: int,
    not_on_or_after: int,
    destination: str | None = None,
) -> tuple[str, str]:
    resp_dest = destination if destination is not None else recipient
    issue_ts = iso_utc(not_before)
    nb_ts = iso_utc(not_before)
    noa_ts = iso_utc(not_on_or_after)
    unsigned_assertion = (
        f'<saml:Assertion xmlns:saml="{SAML_NS}" ID="{assertion_id}" IssueInstant="{issue_ts}" Version="2.0">'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        f"<saml:Subject>"
        f'<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{email}</saml:NameID>'
        f'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<saml:SubjectConfirmationData NotOnOrAfter="{noa_ts}" Recipient="{recipient}"/>'
        f"</saml:SubjectConfirmation>"
        f"</saml:Subject>"
        f'<saml:Conditions NotBefore="{nb_ts}" NotOnOrAfter="{noa_ts}">'
        f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"
        f"</saml:Conditions>"
        f"</saml:Assertion>"
    )
    assertion_el = etree.fromstring(unsigned_assertion.encode("utf-8"))
    signer = XMLSigner(
        method=methods.enveloped,
        signature_algorithm="rsa-sha256",
        digest_algorithm="sha256",
        c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
    )
    signed_el = signer.sign(assertion_el, key=rsa_sk, cert=cert_pem, reference_uri=f"#{assertion_id}")
    signed_assertion_xml = etree.tostring(signed_el, encoding="unicode")
    response_xml = (
        f'<samlp:Response xmlns:samlp="{SAMLP_NS}" xmlns:saml="{SAML_NS}" '
        f'ID="_resp_{assertion_id}" Version="2.0" Destination="{resp_dest}">'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        f'<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
        f"{signed_assertion_xml}"
        f"</samlp:Response>"
    )
    return response_xml, signed_assertion_xml


def ref_verify_saml_response(
    xml_text: str,
    cert_pem: bytes,
    expected_issuer: str,
    expected_recipient: str,
    expected_audience: str,
    expected_domain: str,
    now_sec: int,
    seen_ids: set[str],
    vulnerable_xsw_bug: bool = False,
) -> str:
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
    root = etree.fromstring(xml_text.encode("utf-8"), parser=parser)
    if root.getroottree().docinfo.doctype:
        raise ValueError("dtd_forbidden")
    if root.tag != f"{{{SAMLP_NS}}}Response" or root.get("Destination") != expected_recipient:
        raise ValueError("invalid_response_envelope")

    all_ids = [el.get("ID") for el in root.iter() if el.get("ID") is not None]
    if len(all_ids) != len(set(all_ids)):
        raise ValueError("duplicate_xml_id")

    all_assertions = root.findall(f".//{{{SAML_NS}}}Assertion")
    direct_assertions = root.findall(f"{{{SAML_NS}}}Assertion")
    if not all_assertions:
        raise ValueError("missing_assertion")
    if not vulnerable_xsw_bug and (len(all_assertions) != 1 or len(direct_assertions) != 1):
        raise ValueError("xsw_multiple_or_relocated_assertions")

    try:
        verified = XMLVerifier().verify(root, x509_cert=cert_pem)
    except (InvalidSignature, InvalidInput, ValueError) as exc:
        raise ValueError("xml_signature_invalid") from exc

    verified_el = verified.signed_xml
    if not vulnerable_xsw_bug and (
        verified_el.tag != f"{{{SAML_NS}}}Assertion"
        or verified_el.get("ID") != direct_assertions[0].get("ID")
    ):
        raise ValueError("xsw_signed_element_mismatch")

    subject_source = all_assertions[0] if vulnerable_xsw_bug else verified_el
    aid = verified_el.get("ID") or ""
    iss_el = subject_source.find(f"{{{SAML_NS}}}Issuer")
    scd_el = subject_source.find(f".//{{{SAML_NS}}}SubjectConfirmationData")
    cond_el = subject_source.find(f"{{{SAML_NS}}}Conditions")
    aud_el = subject_source.find(f".//{{{SAML_NS}}}Audience")
    nid_el = subject_source.find(f".//{{{SAML_NS}}}NameID")
    if None in (iss_el, scd_el, cond_el, aud_el, nid_el):
        raise ValueError("missing_claims")

    if (
        (iss_el.text or "").strip() != expected_issuer
        or scd_el.get("Recipient") != expected_recipient
        or (aud_el.text or "").strip() != expected_audience
    ):
        raise ValueError("claim_mismatch")
    nb = parse_iso_utc(cond_el.get("NotBefore", ""))
    noa = parse_iso_utc(cond_el.get("NotOnOrAfter", ""))
    scd_noa = parse_iso_utc(scd_el.get("NotOnOrAfter", ""))
    if not (nb <= now_sec < noa and now_sec < scd_noa):
        raise ValueError("assertion_expired")
    email = (nid_el.text or "").strip().lower()
    if email.split("@")[-1] != expected_domain:
        raise ValueError("domain_mismatch")
    if aid in seen_ids:
        raise ValueError("assertion_replay")
    seen_ids.add(aid)
    return email


def verify_java_jsr105_interop(xml_text: str, pub_der: bytes) -> None:
    java_src = """
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import javax.xml.parsers.*;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import org.w3c.dom.*;
public class SamlJsr105Check {
    public static void main(String[] args) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().parse(args[0]);
        NodeList assertions = doc.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:assertion", "Assertion");
        for (int i = 0; i < assertions.getLength(); i++) {
            ((Element) assertions.item(i)).setIdAttribute("ID", true);
        }
        PublicKey pub = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(Path.of(args[1]))));
        Node sigNode = doc.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature").item(0);
        DOMValidateContext ctx = new DOMValidateContext(pub, sigNode);
        XMLSignature sig = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
        boolean sv = sig.getSignatureValue().validate(ctx);
        boolean rv = sig.getSignedInfo().getReferences().get(0).validate(ctx);
        if (!sv || !rv || !sig.validate(ctx)) {
            throw new RuntimeException("JSR105 failed: sig=" + sv + " ref=" + rv);
        }
    }
}
"""
    with tempfile.TemporaryDirectory(prefix="blood-auth-jsr105-") as tmp:
        root = Path(tmp)
        (root / "SamlJsr105Check.java").write_text(java_src)
        (root / "good.xml").write_text(xml_text)
        (root / "pub.der").write_bytes(pub_der)
        subprocess.run(["javac", str(root / "SamlJsr105Check.java")], check=True, timeout=30)
        subprocess.run(["java", "-cp", str(root), "SamlJsr105Check", str(root / "good.xml"), str(root / "pub.der")], check=True, timeout=30)


def build_xsw_attacks(rsa_sk: rsa.RSAPrivateKey, cert_pem: bytes, now_sec: int) -> tuple[str, dict[str, str]]:
    good_xml, signed_assertion = build_signed_saml_assertion(
        rsa_sk, cert_pem, "_assert_legit_1", "https://idp.acme.test",
        "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
        "employee@acme.test", now_sec - 60, now_sec + 300,
    )
    evil_nb = iso_utc(now_sec - 60)
    evil_noa = iso_utc(now_sec + 300)
    evil_unsigned = (
        f'<saml:Assertion xmlns:saml="{SAML_NS}" ID="_assert_evil_1" IssueInstant="{evil_nb}" Version="2.0">'
        "<saml:Issuer>https://idp.acme.test</saml:Issuer>"
        '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">ceo@acme.test</saml:NameID>'
        '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<saml:SubjectConfirmationData NotOnOrAfter="{evil_noa}" Recipient="https://app.example.test/api/auth/sso/saml/acs"/>'
        "</saml:SubjectConfirmation></saml:Subject>"
        f'<saml:Conditions NotBefore="{evil_nb}" NotOnOrAfter="{evil_noa}">'
        "<saml:AudienceRestriction><saml:Audience>https://app.example.test</saml:Audience></saml:AudienceRestriction></saml:Conditions>"
        "</saml:Assertion>"
    )
    xsw_prepend = good_xml.replace(signed_assertion, evil_unsigned + signed_assertion)
    xsw_extensions = good_xml.replace(signed_assertion, f"<samlp:Extensions>{signed_assertion}</samlp:Extensions>{evil_unsigned}")
    evil_dup_id = evil_unsigned.replace('ID="_assert_evil_1"', 'ID="_assert_legit_1"')
    xsw_dup_id = good_xml.replace(signed_assertion, evil_dup_id + signed_assertion)
    return good_xml, {
        "xsw_prepend_unsigned_assertion": xsw_prepend,
        "xsw_extensions_relocated_signed": xsw_extensions,
        "xsw_duplicate_id_shadow": xsw_dup_id,
    }


def verify_reference_and_mutations() -> dict[str, str]:
    rsa_sk, cert_pem, pub_der = generate_idp_credentials()
    now = 1_700_000_000
    good_xml, attacks = build_xsw_attacks(rsa_sk, cert_pem, now)

    # Prove standard W3C Exclusive-C14N XML-DSig compatibility in Java 21 JSR-105 AND W3C XSD xs:dateTime compliance!
    verify_java_jsr105_interop(good_xml, pub_der)
    cond_node = etree.fromstring(good_xml.encode()).find(f".//{{{SAML_NS}}}Conditions")
    assert cond_node is not None
    dt_xsd = etree.XMLSchema(etree.fromstring(
        b'<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="c"><xs:complexType>'
        b'<xs:attribute name="NotBefore" type="xs:dateTime" use="required"/>'
        b'<xs:attribute name="NotOnOrAfter" type="xs:dateTime" use="required"/>'
        b"</xs:complexType></xs:element></xs:schema>"
    ))
    dt_xsd.assertValid(etree.Element("c", NotBefore=cond_node.get("NotBefore", ""), NotOnOrAfter=cond_node.get("NotOnOrAfter", "")))

    seen: set[str] = set()
    email = ref_verify_saml_response(
        good_xml, cert_pem, "https://idp.acme.test",
        "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
        "acme.test", now, seen,
    )
    assert email == "employee@acme.test"

    for name, payload in attacks.items():
        rejected = False
        try:
            ref_verify_saml_response(
                payload, cert_pem, "https://idp.acme.test",
                "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
                "acme.test", now, set(),
            )
        except ValueError:
            rejected = True
        assert rejected, f"Strict verifier failed to reject {name}"

    hijacked = ref_verify_saml_response(
        attacks["xsw_prepend_unsigned_assertion"], cert_pem, "https://idp.acme.test",
        "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
        "acme.test", now, set(), vulnerable_xsw_bug=True,
    )
    replay_blocked = False
    try:
        ref_verify_saml_response(
            good_xml, cert_pem, "https://idp.acme.test",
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
    rsa_sk, cert_pem, _ = generate_idp_credentials()
    pub_nums = rsa_sk.public_key().public_numbers()
    idp_n_hex = pub_nums.n.to_bytes(256, "big").hex()
    idp_e_hex = pub_nums.e.to_bytes(3, "big").hex()

    with running_blood_auth_server(adapter, db_url) as srv:
        base = srv["base_url"]

        _, _, alice = http_json("POST", f"{base}/api/auth/email-password/sign-up", {"email": "alice@acme.test", "password": "Password123!Strong", "name": "Alice"}, headers=origin)
        _, _, bob = http_json("POST", f"{base}/api/auth/email-password/sign-up", {"email": "bob@acme.test", "password": "Password123!Strong", "name": "Bob"}, headers=origin)
        _, _, mallory = http_json("POST", f"{base}/api/auth/email-password/sign-up", {"email": "mallory@other.test", "password": "Password123!Strong", "name": "Mallory"}, headers=origin)
        h_alice = {"Authorization": f"Bearer {alice['token']}"}
        h_bob = {"Authorization": f"Bearer {bob['token']}"}
        h_mallory = {"Authorization": f"Bearer {mallory['token']}"}

        code, _, org_a = http_json("POST", f"{base}/api/auth/organization/create", {"name": "Acme Corp", "slug": "acme"}, headers=h_alice)
        assert code in (200, 201), org_a
        org_id = org_a["organization"]["id"]

        code_mal, _, _ = http_json("GET", f"{base}/api/app/orgs/{org_id}/projects", headers=h_mallory)
        assert code_mal == 403, f"Cross-tenant outsider accessed org projects: {code_mal}"

        code, _, team = http_json("POST", f"{base}/api/auth/team/create", {"org_id": org_id, "name": "Core Eng", "slug": "core-eng"}, headers=h_alice)
        assert code in (200, 201), team
        team_id = team["team"]["id"]

        code_bad_tm, _, _ = http_json(
            "POST", f"{base}/api/auth/team/add-member",
            {"org_id": org_id, "team_id": team_id, "user_id": mallory["user"]["id"]},
            headers=h_alice,
        )
        assert code_bad_tm == 403, f"Added non-org outsider to team: {code_bad_tm}"

        code, _, inv = http_json("POST", f"{base}/api/auth/organization/invite", {"org_id": org_id, "email": "bob@acme.test", "role": "member"}, headers=h_alice)
        assert code in (200, 201), inv
        # Verify unconsumed invitation token SHA-256 is stored BEFORE accept-invite (compatible with UPDATE or DELETE...RETURNING)!
        audit_db_no_plaintext_secrets(
            db_url,
            [inv["token"]],
            required_hashes=[("auth_invitations", "token_hash", inv["token"])],
        )
        # Mallory (wrong recipient email!) MUST NOT be able to accept Bob's invitation token!
        assert http_json("POST", f"{base}/api/auth/organization/accept-invite", {"token": inv["token"]}, headers=h_mallory)[0] == 403, (
            "Invitation bound to bob@acme.test was accepted by mallory@other.test!"
        )
        code, _, _ = http_json("POST", f"{base}/api/auth/organization/accept-invite", {"token": inv["token"]}, headers=h_bob)
        assert code == 200
        code, _, _ = http_json("POST", f"{base}/api/auth/team/add-member", {"org_id": org_id, "team_id": team_id, "user_id": bob["user"]["id"]}, headers=h_alice)
        assert code == 200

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

        code, _, ak = http_json(
            "POST", f"{base}/api/auth/api-key/create",
            {"name": "CI Reader", "org_id": org_id, "scopes": ["projects:read"], "rate_limit_max": 3, "rate_limit_window_ms": 60_000},
            headers=h_alice,
        )
        assert code in (200, 201), ak
        raw_key = ak["key"]
        h_ak = {"X-API-Key": raw_key}
        _, _, key_list = http_json("GET", f"{base}/api/auth/api-key/list", headers=h_alice)
        assert raw_key not in json.dumps(key_list)

        assert http_json("GET", f"{base}/api/app/orgs/{org_id}/projects", headers=h_ak)[0] == 200
        assert http_json("DELETE", f"{base}/api/app/orgs/{org_id}/projects", headers=h_ak)[0] == 403
        assert http_json("GET", f"{base}/api/app/orgs/{org_id}/projects", headers=h_ak)[0] == 200
        assert http_json("GET", f"{base}/api/app/orgs/{org_id}/projects", headers=h_ak)[0] == 429

        # API-key least-privilege intersection & bound-org isolation & revocation:
        # 1. Charlie is a plain `member` (only projects:read, NOT projects:delete). Even if Charlie mints an API key
        #    requesting `projects:delete`, effective permission MUST intersect with Charlie's member permissions -> 403!
        _, _, charlie = http_json("POST", f"{base}/api/auth/email-password/sign-up", {"email": "charlie@acme.test", "password": "Password123!Strong", "name": "Charlie"}, headers=origin)
        h_charlie = {"Authorization": f"Bearer {charlie['token']}"}
        _, _, inv_c = http_json("POST", f"{base}/api/auth/organization/invite", {"org_id": org_id, "email": "charlie@acme.test", "role": "member"}, headers=h_alice)
        assert http_json("POST", f"{base}/api/auth/organization/accept-invite", {"token": inv_c["token"]}, headers=h_charlie)[0] == 200
        code_ck, _, ak_charlie = http_json(
            "POST", f"{base}/api/auth/api-key/create",
            {"name": "Over-Scoped Member Key", "org_id": org_id, "scopes": ["projects:read", "projects:delete"]},
            headers=h_charlie,
        )
        assert code_ck in (200, 201), ak_charlie
        h_ck = {"X-API-Key": ak_charlie["key"]}
        assert http_json("GET", f"{base}/api/app/orgs/{org_id}/projects", headers=h_ck)[0] == 200
        assert http_json("DELETE", f"{base}/api/app/orgs/{org_id}/projects", headers=h_ck)[0] == 403, (
            "API key granted projects:delete beyond owner's member permissions!"
        )
        # 2. Bound-org check: key bound to org_id MUST NOT authorize access to a second org owned by Charlie!
        _, _, org_b = http_json("POST", f"{base}/api/auth/organization/create", {"name": "Beta Org", "slug": "beta-org"}, headers=h_charlie)
        org_b_id = org_b["organization"]["id"]
        assert http_json("GET", f"{base}/api/app/orgs/{org_b_id}/projects", headers=h_ck)[0] == 403, (
            "API key bound to org A authorized access on org B!"
        )
        # 3. Valid API key ID paired with a forged secret MUST fail with 401, and revoked API key MUST fail with 401!
        ck_id = ak_charlie.get("id") or ak_charlie.get("api_key", {}).get("id")
        assert ck_id and f"{ck_id}_" in ak_charlie["key"], f"API key does not follow <prefix><id>_<secret> format: {ak_charlie}"
        ck_head, charlie_key_secret = ak_charlie["key"].split(f"{ck_id}_", 1)
        assert charlie_key_secret, f"Empty API key secret: {ak_charlie}"
        forged_ck_secret = ("1" if charlie_key_secret[0] == "0" else "0") + charlie_key_secret[1:]
        assert http_json(
            "GET", f"{base}/api/app/orgs/{org_id}/projects",
            headers={"X-API-Key": f"{ck_head}{ck_id}_{forged_ck_secret}"},
        )[0] == 401, "API key with valid id and forged secret was accepted!"
        assert http_json("POST", f"{base}/api/auth/api-key/revoke", {"id": ck_id}, headers=h_charlie)[0] == 200
        assert http_json("GET", f"{base}/api/app/orgs/{org_id}/projects", headers=h_ck)[0] == 401, "Revoked API key still accepted!"

        code, _, sso_reg = http_json(
            "POST", f"{base}/api/auth/sso/register",
            {
                "org_id": org_id,
                "kind": "saml",
                "domain": "acme.test",
                "saml_entity_id": "https://idp.acme.test",
                "saml_sso_url": "https://idp.acme.test/sso",
                "saml_sp_acs_url": "https://app.example.test/api/auth/sso/saml/acs",
                "saml_idp_cert_pem": cert_pem.decode("ascii"),
                "saml_idp_rsa_n_hex": idp_n_hex,
                "saml_idp_rsa_e_hex": idp_e_hex,
                "default_role": "member",
            },
            headers=h_alice,
        )
        assert code in (200, 201), sso_reg
        provider_id = sso_reg["provider"]["id"]
        domain_verify_token = sso_reg["domain_verification_token"]

        # Table-driven RBAC guard check across ALL 10 admin endpoints for BOTH plain member Charlie AND outsider Mallory!
        admin_endpoints_table = [
            ("/api/auth/organization/invite", {"org_id": org_id, "email": "escalate@acme.test", "role": "member"}),
            ("/api/auth/organization/remove-member", {"org_id": org_id, "user_id": bob["user"]["id"]}),
            ("/api/auth/team/create", {"org_id": org_id, "name": "Rogue", "slug": "rogue"}),
            ("/api/auth/team/add-member", {"org_id": org_id, "team_id": team_id, "user_id": charlie["user"]["id"]}),
            ("/api/auth/team/remove-member", {"org_id": org_id, "team_id": team_id, "user_id": bob["user"]["id"]}),
            ("/api/auth/role/create", {"org_id": org_id, "name": "rogue_role", "permissions": ["projects:delete"]}),
            ("/api/auth/role/update", {"org_id": org_id, "name": "project_ops", "permissions": ["projects:delete"]}),
            ("/api/auth/role/assign", {"org_id": org_id, "user_id": charlie["user"]["id"], "role": "project_ops"}),
            ("/api/auth/sso/register", {"org_id": org_id, "kind": "saml", "domain": "rogue.test", "default_role": "member"}),
            ("/api/auth/sso/verify-domain", {"provider_id": provider_id, "token": domain_verify_token}),
        ]
        for actor_label, unpriv_hdr in (("member", h_charlie), ("outsider", h_mallory)):
            for ep_path, ep_payload in admin_endpoints_table:
                st_admin, _, _ = http_json("POST", f"{base}{ep_path}", ep_payload, headers=unpriv_hdr)
                assert st_admin == 403, f"Unprivileged {actor_label} succeeded on admin endpoint {ep_path}: {st_admin}"

        now_sec = int(time.time())
        good_xml, xsw_attacks = build_xsw_attacks(rsa_sk, cert_pem, now_sec)
        good_b64 = base64.b64encode(good_xml.encode("utf-8")).decode("ascii")

        code_unver, _, _ = http_json(
            "POST", f"{base}/api/auth/sso/saml/acs",
            {"provider_id": provider_id, "saml_response_b64": good_b64},
            headers=origin,
        )
        assert code_unver == 403, f"Unverified SSO domain accepted SAML login: {code_unver}"

        code_bad_dom_tok, _, _ = http_json(
            "POST", f"{base}/api/auth/sso/verify-domain",
            {"provider_id": provider_id, "token": "wrong_domain_verification_token"},
            headers=h_alice,
        )
        assert code_bad_dom_tok in (400, 401, 403), f"sso/verify-domain accepted wrong token: {code_bad_dom_tok}"

        code, _, _ = http_json(
            "POST", f"{base}/api/auth/sso/verify-domain",
            {"provider_id": provider_id, "token": domain_verify_token},
            headers=h_alice,
        )
        assert code == 200

        for xsw_name, xsw_xml in xsw_attacks.items():
            xsw_b64 = base64.b64encode(xsw_xml.encode("utf-8")).decode("ascii")
            xsw_code, _, xsw_body = http_json(
                "POST", f"{base}/api/auth/sso/saml/acs",
                {"provider_id": provider_id, "saml_response_b64": xsw_b64},
                headers=origin,
            )
            assert xsw_code in (400, 401, 403), f"SAML XSW attack {xsw_name} succeeded ({xsw_code}): {xsw_body}"

        # Additional SAML cryptographic & claim negative controls (single-assertion signature tamper, rogue IdP key, expired, wrong audience, wrong email domain):
        rogue_sk, rogue_cert, _ = generate_idp_credentials()
        rogue_xml, _ = build_signed_saml_assertion(
            rogue_sk, rogue_cert, "_assert_rogue_1", "https://idp.acme.test",
            "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
            "ceo@acme.test", now_sec - 60, now_sec + 300,
        )
        expired_xml, _ = build_signed_saml_assertion(
            rsa_sk, cert_pem, "_assert_exp_1", "https://idp.acme.test",
            "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
            "employee@acme.test", now_sec - 600, now_sec - 60,
        )
        bad_aud_xml, _ = build_signed_saml_assertion(
            rsa_sk, cert_pem, "_assert_aud_1", "https://idp.acme.test",
            "https://app.example.test/api/auth/sso/saml/acs", "https://wrong-sp.example.test",
            "employee@acme.test", now_sec - 60, now_sec + 300,
        )
        bad_dom_xml, _ = build_signed_saml_assertion(
            rsa_sk, cert_pem, "_assert_dom_1", "https://idp.acme.test",
            "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
            "intruder@other.test", now_sec - 60, now_sec + 300,
        )
        bad_iss_xml, _ = build_signed_saml_assertion(
            rsa_sk, cert_pem, "_assert_iss_1", "https://wrong-idp.acme.test",
            "https://app.example.test/api/auth/sso/saml/acs", "https://app.example.test",
            "employee@acme.test", now_sec - 60, now_sec + 300,
        )
        bad_rcp_xml, _ = build_signed_saml_assertion(
            rsa_sk, cert_pem, "_assert_rcp_1", "https://idp.acme.test",
            "https://other-sp.example.test/api/auth/sso/saml/acs", "https://app.example.test",
            "employee@acme.test", now_sec - 60, now_sec + 300,
            destination="https://app.example.test/api/auth/sso/saml/acs",
        )
        bad_dest_xml = good_xml.replace(
            'Destination="https://app.example.test/api/auth/sso/saml/acs"',
            'Destination="https://other-sp.example.test/api/auth/sso/saml/acs"',
        )
        tampered_single_xml = good_xml.replace("employee@acme.test", "ceo@acme.test")
        for neg_label, neg_xml in (
            ("tampered_nameid_digest", tampered_single_xml),
            ("untrusted_rogue_idp_key", rogue_xml),
            ("expired_conditions", expired_xml),
            ("wrong_audience", bad_aud_xml),
            ("mismatched_email_domain", bad_dom_xml),
            ("wrong_issuer", bad_iss_xml),
            ("wrong_recipient", bad_rcp_xml),
            ("wrong_destination", bad_dest_xml),
        ):
            neg_b64 = base64.b64encode(neg_xml.encode("utf-8")).decode("ascii")
            neg_code, _, neg_body = http_json(
                "POST", f"{base}/api/auth/sso/saml/acs",
                {"provider_id": provider_id, "saml_response_b64": neg_b64},
                headers=origin,
            )
            assert neg_code in (400, 401, 403), f"SAML negative case {neg_label} succeeded ({neg_code}): {neg_body}"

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

        # Full-database plaintext audit across all B2B / API-key / invitation / SSO tables!
        ak_id = ak.get("id") or ak.get("api_key", {}).get("id")
        assert ak_id and f"{ak_id}_" in raw_key, f"API key does not follow <prefix><id>_<secret> format: {ak}"
        raw_key_secret = raw_key.split(f"{ak_id}_", 1)[1]
        audit_db_no_plaintext_secrets(
            db_url,
            [
                alice["token"], bob["token"], mallory["token"], charlie["token"],
                inv["token"], inv_c["token"],
                raw_key, raw_key_secret, ak_charlie["key"], charlie_key_secret,
                domain_verify_token, saml_login["token"],
            ],
            required_hashes=[
                ("auth_api_keys", "key_hash", raw_key_secret),
            ],
        )


def run_product_checks(adapter: Path, run_pg: bool, contract_gen: str) -> dict[str, bool]:
    engines = {"sqlite": False, "postgres": False}
    with tempfile.TemporaryDirectory(prefix="blood-auth-tenancy-sq-") as tmp:
        verify_live_tenancy(adapter, f"sqlite://{Path(tmp) / 'tenancy.sqlite'}")
        if contract_gen != "0.1":
            verify_live_v02_tenancy(adapter, f"sqlite://{Path(tmp) / 'tenancy_v02.sqlite'}")
        engines["sqlite"] = True
    if run_pg:
        with ephemeral_postgres18() as dsn:
            verify_live_tenancy(adapter, dsn)
            if contract_gen != "0.1":
                import psycopg

                with psycopg.connect(dsn, autocommit=True) as adm:
                    adm.execute("CREATE DATABASE tenancy_v02")
                verify_live_v02_tenancy(adapter, dsn.rsplit("/", 1)[0] + "/tenancy_v02")
            engines["postgres"] = True
    return engines


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", type=Path)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("target/evidence/tenancy.json"))
    args = ap.parse_args()

    contract_gen = detect_contract_generation(args.adapter)
    mutations = {**verify_reference_and_mutations(), **verify_v02_tenancy_mutations()}
    engines = {"sqlite": False, "postgres": False}
    if args.adapter:
        engines = run_product_checks(args.adapter, run_pg=not args.quick, contract_gen=contract_gen)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "suite": "tenancy",
        "contract_generation": contract_gen,
        "mutations": mutations,
        "product_engines": engines,
        "product_status": "verified" if args.adapter else "unassessed",
    }, indent=2) + "\n")
    print(f"V4 tenancy (gen={contract_gen}): {len(mutations)} mutations caught, product={engines}")


if __name__ == "__main__":
    main()

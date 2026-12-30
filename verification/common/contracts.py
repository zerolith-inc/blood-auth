#!/usr/bin/env python3
"""Public `AuthManifest.schema_version` contract resolver and normative v0.1 / v0.2 expectations."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess


def detect_contract_generation(adapter: Path | None) -> str:
    """Resolve contract generation strictly from the compiled binary's public AuthManifest schema_version."""
    if adapter is None:
        return "0.2"
    raw = subprocess.check_output([str(adapter), "manifest", "--preset", "core_ep"], text=True, timeout=30)
    sv = json.loads(raw).get("schema_version")
    if sv == 1:
        return "0.1"
    if sv == 2:
        return "0.2"
    raise ValueError(f"Unsupported AuthManifest schema_version: {sv}")


def full_preset_name(gen: str) -> str:
    return "full_10" if gen == "0.1" else "full_14"


PLUGIN_TO_NAMESPACE_V01: dict[str, str] = {
    "email-password": "emailPassword",
    "oauth": "oauth",
    "magic-link": "magicLink",
    "two-factor": "twoFactor",
    "passkey": "passkey",
    "organization": "organization",
    "team": "team",
    "role": "role",
    "api-key": "apiKey",
    "sso": "sso",
}

PLUGIN_TO_NAMESPACE_V02: dict[str, str] = {
    **PLUGIN_TO_NAMESPACE_V01,
    "account": "account",
    "email-otp": "emailOtp",
    "admin": "admin",
    "anonymous": "anonymous",
}

REQUIRED_ENDPOINTS_V01: dict[str, dict[tuple[str, str], tuple[dict[str, str], dict[str, str]]]] = {
    "email-password": {
        ("POST", "/email-password/sign-up"): ({"email": "string", "password": "string", "name": "string"}, {}),
        ("POST", "/email-password/sign-in"): ({"email": "string", "password": "string"}, {}),
        ("POST", "/email-password/send-verification"): ({"email": "string"}, {}),
        ("POST", "/email-password/verify-email"): ({"token": "string"}, {}),
        ("POST", "/email-password/forgot-password"): ({"email": "string"}, {}),
        ("POST", "/email-password/reset-password"): ({"token": "string", "new_password": "string"}, {}),
        ("POST", "/email-password/change-password"): ({"current_password": "string", "new_password": "string"}, {}),
    },
    "oauth": {
        ("POST", "/oauth/authorize"): ({"provider": "string"}, {"redirect_uri": "string", "scopes": "string[]"}),
        ("POST", "/oauth/callback"): ({"provider": "string", "code": "string", "state": "string"}, {}),
    },
    "magic-link": {
        ("POST", "/magic-link/send"): ({"email": "string"}, {"redirect_uri": "string"}),
        ("POST", "/magic-link/verify"): ({"token": "string"}, {}),
    },
    "two-factor": {
        ("POST", "/two-factor/setup"): ({}, {}),
        ("POST", "/two-factor/enable"): ({"code": "string"}, {}),
        ("POST", "/two-factor/verify-totp"): ({"challenge_token": "string", "code": "string"}, {}),
        ("POST", "/two-factor/verify-recovery"): ({"challenge_token": "string", "recovery_code": "string"}, {}),
        ("POST", "/two-factor/disable"): ({}, {}),
    },
    "passkey": {
        ("POST", "/passkey/register/options"): ({}, {"name": "string"}),
        ("POST", "/passkey/register/verify"): (
            {"credential_id": "string", "client_data_json_b64": "string", "attestation_object_b64": "string"},
            {"name": "string", "transports": "string[]"},
        ),
        ("POST", "/passkey/authenticate/options"): ({}, {}),
        ("POST", "/passkey/authenticate/verify"): (
            {"credential_id": "string", "client_data_json_b64": "string", "authenticator_data_b64": "string", "signature_b64": "string"},
            {},
        ),
        ("GET", "/passkey/list"): ({}, {}),
        ("POST", "/passkey/delete"): ({"id": "string"}, {}),
    },
    "organization": {
        ("POST", "/organization/create"): ({"name": "string", "slug": "string"}, {}),
        ("GET", "/organization/list"): ({}, {}),
        ("POST", "/organization/set-active"): ({"org_id": "string"}, {}),
        ("POST", "/organization/invite"): ({"org_id": "string", "email": "string", "role": "string"}, {}),
        ("POST", "/organization/accept-invite"): ({"token": "string"}, {}),
        ("GET", "/organization/members"): ({"org_id": "string"}, {}),
        ("POST", "/organization/remove-member"): ({"org_id": "string", "user_id": "string"}, {}),
    },
    "team": {
        ("POST", "/team/create"): ({"org_id": "string", "name": "string", "slug": "string"}, {}),
        ("GET", "/team/list"): ({"org_id": "string"}, {}),
        ("POST", "/team/add-member"): ({"org_id": "string", "team_id": "string", "user_id": "string"}, {}),
        ("POST", "/team/remove-member"): ({"org_id": "string", "team_id": "string", "user_id": "string"}, {}),
        ("POST", "/team/set-active"): ({"team_id": "string"}, {"org_id": "string"}),
    },
    "role": {
        ("POST", "/role/create"): ({"org_id": "string", "name": "string", "permissions": "string[]"}, {}),
        ("POST", "/role/update"): ({"org_id": "string", "name": "string", "permissions": "string[]"}, {}),
        ("POST", "/role/assign"): ({"org_id": "string", "user_id": "string", "role": "string"}, {}),
        ("POST", "/role/check"): ({"org_id": "string", "permission": "string"}, {}),
    },
    "api-key": {
        ("POST", "/api-key/create"): (
            {"name": "string", "scopes": "string[]"},
            {"org_id": "string", "rate_limit_max": "number", "rate_limit_window_ms": "number", "expires_at_ms": "number"},
        ),
        ("GET", "/api-key/list"): ({}, {}),
        ("POST", "/api-key/revoke"): ({"id": "string"}, {}),
        ("POST", "/api-key/verify"): ({"key": "string"}, {}),
    },
    "sso": {
        ("POST", "/sso/register"): (
            {"org_id": "string", "kind": "string", "domain": "string"},
            {
                "default_role": "string", "saml_entity_id": "string", "saml_sso_url": "string",
                "saml_sp_acs_url": "string", "saml_idp_cert_pem": "string", "saml_idp_rsa_n_hex": "string",
                "saml_idp_rsa_e_hex": "string", "oidc_issuer": "string", "oidc_client_id": "string", "oidc_client_secret": "string",
            },
        ),
        ("POST", "/sso/verify-domain"): ({"provider_id": "string", "token": "string"}, {}),
        ("POST", "/sso/authorize"): ({}, {"email": "string", "domain": "string"}),
        ("POST", "/sso/oidc/callback"): ({"provider_id": "string", "code": "string", "state": "string"}, {}),
        ("POST", "/sso/saml/acs"): ({"provider_id": "string", "saml_response_b64": "string"}, {}),
    },
}

REQUIRED_ENDPOINTS_V02: dict[str, dict[tuple[str, str], tuple[dict[str, str], dict[str, str]]]] = {
    **REQUIRED_ENDPOINTS_V01,
    "oauth": {
        ("POST", "/oauth/authorize"): (
            {"provider": "string"},
            {"redirect_uri": "string", "scopes": "string[]", "return_to": "string", "error_return_to": "string"},
        ),
        ("POST", "/oauth/callback"): ({"provider": "string", "code": "string", "state": "string"}, {}),
        ("POST", "/oauth/link"): (
            {"provider": "string"},
            {"redirect_uri": "string", "scopes": "string[]", "return_to": "string", "error_return_to": "string"},
        ),
    },
    "organization": {
        **REQUIRED_ENDPOINTS_V01["organization"],
        ("GET", "/organization/get"): ({"org_id": "string"}, {}),
        ("POST", "/organization/update"): ({"org_id": "string"}, {"name": "string", "slug": "string"}),
        ("POST", "/organization/delete"): ({"org_id": "string"}, {}),
        ("GET", "/organization/invitations"): ({"org_id": "string"}, {}),
        ("POST", "/organization/cancel-invite"): ({"org_id": "string", "invitation_id": "string"}, {}),
        ("POST", "/organization/resend-invite"): ({"org_id": "string", "invitation_id": "string"}, {}),
        ("POST", "/organization/leave"): ({"org_id": "string"}, {}),
    },
    "account": {
        ("GET", "/account/sessions"): ({}, {}),
        ("POST", "/account/revoke-session"): ({"session_id": "string"}, {}),
        ("POST", "/account/revoke-other-sessions"): ({}, {}),
        ("POST", "/account/update-profile"): ({}, {"name": "string", "image": "string"}),
        ("POST", "/account/request-email-change"): ({"new_email": "string"}, {"callback_url": "string"}),
        ("POST", "/account/verify-email-change"): ({"token": "string"}, {}),
        ("GET", "/account/linked-accounts"): ({}, {}),
        ("POST", "/account/unlink-account"): ({"provider_id": "string"}, {}),
        ("POST", "/account/delete-user"): ({}, {}),
    },
    "email-otp": {
        ("POST", "/email-otp/send"): ({"email": "string"}, {"purpose": "string"}),
        ("POST", "/email-otp/verify"): ({"email": "string", "code": "string"}, {"purpose": "string"}),
    },
    "admin": {
        ("GET", "/admin/users"): ({}, {"query": "string", "limit": "number"}),
        ("POST", "/admin/set-role"): ({"user_id": "string", "is_admin": "boolean"}, {}),
        ("POST", "/admin/ban-user"): ({"user_id": "string"}, {"reason": "string"}),
        ("POST", "/admin/unban-user"): ({"user_id": "string"}, {}),
        ("POST", "/admin/impersonate"): ({"user_id": "string"}, {}),
        ("POST", "/admin/stop-impersonating"): ({}, {}),
    },
    "anonymous": {
        ("POST", "/anonymous/sign-in"): ({}, {"name": "string"}),
        ("POST", "/anonymous/link-email"): ({"email": "string", "password": "string"}, {"name": "string"}),
    },
}


def sdk_contract(gen: str) -> tuple[dict[str, str], dict[str, dict[tuple[str, str], tuple[dict[str, str], dict[str, str]]]]]:
    if gen == "0.1":
        return PLUGIN_TO_NAMESPACE_V01, REQUIRED_ENDPOINTS_V01
    return PLUGIN_TO_NAMESPACE_V02, REQUIRED_ENDPOINTS_V02

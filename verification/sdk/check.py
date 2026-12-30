#!/usr/bin/env python3
"""V6 AuthManifest & TypeScript 7 SDK / SolidJS / React codegen & compile-time type-safety verifier."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import psycopg

from verification.common.db_harness import ephemeral_postgres18
from verification.common.server_harness import http_json, running_blood_auth_server

PLUGIN_TO_NAMESPACE = {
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

# Per-plugin normative endpoint contract: (method, path) -> (required_fields_type_map, optional_fields_type_map)
REQUIRED_PLUGIN_ENDPOINTS: dict[str, dict[tuple[str, str], tuple[dict[str, str], dict[str, str]]]] = {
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

ZERO_INPUT_PATHS = {
    path
    for routes in REQUIRED_PLUGIN_ENDPOINTS.values()
    for (_method, path), (req_map, _opt_map) in routes.items()
    if not req_map
}

SAMPLE_LITERAL_FOR_TYPE = {
    "string": '"sample"',
    "number": "1",
    "boolean": "true",
    "string[]": '["sample"]',
}

REFERENCE_MINIMAL_DTS = """\
export interface AuthUser { id: string; email: string; email_verified: boolean; name: string; }
export interface AuthSession<TExt = Record<string, never>> { id: string; user_id: string; expires_at_ms: number; plugins: TExt; }
export interface GeneratedSessionExt {}
export interface GeneratedAuthClient {
  getSession(): Promise<{ user: AuthUser | null; session: AuthSession<GeneratedSessionExt> | null }>;
  signOut(): Promise<{ ok: boolean }>;
  emailPassword: {
    signIn(input: { email: string; password: string }): Promise<{ user: AuthUser; session: AuthSession<GeneratedSessionExt>; token: string }>;
  };
}
export declare function createGeneratedClient(baseUrl: string): GeneratedAuthClient;
"""


def validate_manifest(manifest: dict) -> None:
    if manifest.get("schema_version") != 1:
        raise ValueError("invalid_schema_version")
    if not isinstance(manifest.get("base_path"), str) or not manifest["base_path"].startswith("/"):
        raise ValueError("invalid_base_path")
    plugins = manifest.get("plugins")
    if not isinstance(plugins, list) or len(plugins) != len(set(plugins)):
        raise ValueError("invalid_plugins_list")
    enabled_set = set(plugins)
    if not enabled_set <= set(PLUGIN_TO_NAMESPACE):
        raise ValueError(f"unknown_plugins:{sorted(enabled_set - set(PLUGIN_TO_NAMESPACE))}")
    allowed_namespaces = {PLUGIN_TO_NAMESPACE[p] for p in enabled_set}

    session_exts = manifest.get("session_extensions", {})
    if not isinstance(session_exts, dict):
        raise ValueError("invalid_session_extensions")
    for ext_plugin in session_exts:
        if ext_plugin not in enabled_set:
            raise ValueError(f"disabled_plugin_session_extension:{ext_plugin}")

    endpoints = manifest.get("endpoints")
    if not isinstance(endpoints, list) or not endpoints:
        raise ValueError("empty_endpoints")
    seen_ids: set[str] = set()
    observed_namespaces: set[str] = set()
    observed_routes: dict[tuple[str, str], dict[str, tuple[str, bool]]] = {}
    for ep in endpoints:
        eid = ep["id"]
        if eid in seen_ids:
            raise ValueError(f"duplicate_endpoint_id:{eid}")
        seen_ids.add(eid)
        ns = ep.get("namespace")
        if ns not in allowed_namespaces:
            raise ValueError(f"disabled_plugin_endpoint_namespace:{ns}")
        observed_namespaces.add(ns)
        if ep["method"] not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError(f"invalid_method:{ep['method']}")
        req_f = ep.get("request_fields")
        resp_f = ep.get("response_fields")
        if not isinstance(req_f, list) or (ep["path"] not in ZERO_INPUT_PATHS and not req_f):
            raise ValueError(f"missing_request_fields:{eid}")
        if not isinstance(resp_f, list) or not resp_f:
            raise ValueError(f"missing_response_fields:{eid}")
        field_specs: dict[str, tuple[str, bool]] = {}
        for f in req_f:
            fname = f.get("name")
            ftype = f.get("type")
            freq = f.get("required", True)
            if not isinstance(fname, str) or ftype not in SAMPLE_LITERAL_FOR_TYPE or not isinstance(freq, bool):
                raise ValueError(f"invalid_request_field_spec:{eid}:{f}")
            field_specs[fname] = (ftype, freq)
        observed_routes[(ep["method"], ep["path"])] = field_specs
    missing_ns = allowed_namespaces - observed_namespaces
    if missing_ns:
        raise ValueError(f"enabled_plugins_missing_endpoints:{sorted(missing_ns)}")
    for pid in enabled_set:
        req_map = REQUIRED_PLUGIN_ENDPOINTS[pid]
        missing_routes = set(req_map.keys()) - set(observed_routes.keys())
        if missing_routes:
            raise ValueError(f"incomplete_plugin_routes:{pid}:{sorted(missing_routes)}")
        for route_key, (must_req, allowed_opt) in req_map.items():
            actual_specs = observed_routes[route_key]
            for req_name, req_type in must_req.items():
                if actual_specs.get(req_name) != (req_type, True):
                    raise ValueError(f"invalid_required_field:{route_key}:{req_name}:got={actual_specs.get(req_name)}")
            for fname, (ftype, freq) in actual_specs.items():
                if fname in must_req:
                    continue
                if fname in allowed_opt:
                    if (ftype, freq) != (allowed_opt[fname], False):
                        raise ValueError(f"invalid_optional_field:{route_key}:{fname}:got={(ftype, freq)}")
                elif freq:
                    raise ValueError(f"unexpected_required_field:{route_key}:{fname}")


def run_tsc_check(workdir: Path, files: dict[str, str]) -> subprocess.CompletedProcess[str]:
    workdir.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = workdir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    (workdir / "tsconfig.json").write_text(json.dumps({
        "compilerOptions": {
            "target": "ES2023",
            "lib": ["ES2023", "DOM"],
            "module": "ESNext",
            "moduleResolution": "bundler",
            "allowImportingTsExtensions": True,
            "strict": True,
            "noEmit": True,
            "skipLibCheck": True,
        },
        "include": list(files.keys()),
    }))
    return subprocess.run(["tsc", "--noEmit", "-p", str(workdir / "tsconfig.json")], capture_output=True, text=True, timeout=30)


def verify_reference_and_mutations() -> dict[str, str]:
    minimal_manifest = {
        "schema_version": 1,
        "base_path": "/api/auth",
        "plugins": ["email-password"],
        "session_extensions": {},
        "endpoints": [
            {
                "id": "emailPassword.signUp", "namespace": "emailPassword", "action": "signUp", "method": "POST", "path": "/email-password/sign-up",
                "request_fields": [{"name": "email", "type": "string", "required": True}, {"name": "password", "type": "string", "required": True}, {"name": "name", "type": "string", "required": True}],
                "response_fields": [{"name": "user", "type": "User", "required": True}, {"name": "session", "type": "Session", "required": True}, {"name": "token", "type": "string", "required": True}],
            },
            {
                "id": "emailPassword.signIn", "namespace": "emailPassword", "action": "signIn", "method": "POST", "path": "/email-password/sign-in",
                "request_fields": [{"name": "email", "type": "string", "required": True}, {"name": "password", "type": "string", "required": True}],
                "response_fields": [{"name": "user", "type": "User", "required": True}, {"name": "session", "type": "Session", "required": True}, {"name": "token", "type": "string", "required": True}],
            },
            {
                "id": "emailPassword.sendVerification", "namespace": "emailPassword", "action": "sendVerification", "method": "POST", "path": "/email-password/send-verification",
                "request_fields": [{"name": "email", "type": "string", "required": True}],
                "response_fields": [{"name": "sent", "type": "boolean", "required": True}],
            },
            {
                "id": "emailPassword.verifyEmail", "namespace": "emailPassword", "action": "verifyEmail", "method": "POST", "path": "/email-password/verify-email",
                "request_fields": [{"name": "token", "type": "string", "required": True}],
                "response_fields": [{"name": "ok", "type": "boolean", "required": True}],
            },
            {
                "id": "emailPassword.forgotPassword", "namespace": "emailPassword", "action": "forgotPassword", "method": "POST", "path": "/email-password/forgot-password",
                "request_fields": [{"name": "email", "type": "string", "required": True}],
                "response_fields": [{"name": "sent", "type": "boolean", "required": True}],
            },
            {
                "id": "emailPassword.resetPassword", "namespace": "emailPassword", "action": "resetPassword", "method": "POST", "path": "/email-password/reset-password",
                "request_fields": [{"name": "token", "type": "string", "required": True}, {"name": "new_password", "type": "string", "required": True}],
                "response_fields": [{"name": "ok", "type": "boolean", "required": True}],
            },
            {
                "id": "emailPassword.changePassword", "namespace": "emailPassword", "action": "changePassword", "method": "POST", "path": "/email-password/change-password",
                "request_fields": [{"name": "current_password", "type": "string", "required": True}, {"name": "new_password", "type": "string", "required": True}],
                "response_fields": [{"name": "ok", "type": "boolean", "required": True}],
            },
        ],
    }
    validate_manifest(minimal_manifest)

    incomplete_rejected = False
    try:
        validate_manifest({**minimal_manifest, "endpoints": minimal_manifest["endpoints"][:1]})
    except ValueError:
        incomplete_rejected = True
    if not incomplete_rejected:
        raise AssertionError("Incomplete plugin manifest was not rejected")

    # Combined positive + exact `@ts-expect-error` negative check on reference minimal client
    with tempfile.TemporaryDirectory(prefix="blood-auth-tsc-ref-") as ref_dir:
        combined_res = run_tsc_check(Path(ref_dir), {
            "generated.ts": REFERENCE_MINIMAL_DTS,
            "consumer.ts": (
                'import { createGeneratedClient } from "./generated.ts";\n'
                'export async function run() {\n'
                '  const auth = createGeneratedClient("https://app.example.test");\n'
                '  const res = await auth.emailPassword.signIn({ email: "a@b.c", password: "pw" });\n'
                '  // @ts-expect-error disabled organization namespace\n'
                '  void auth.organization;\n'
                '  const sess = (await auth.getSession()).session;\n'
                '  // @ts-expect-error disabled organization session extension\n'
                '  void sess?.plugins.organization;\n'
                '  // @ts-expect-error missing required password field\n'
                '  void auth.emailPassword.signIn({ email: "a@b.c" });\n'
                '  return res.user.id;\n'
                '}\n'
            ),
        })
        if combined_res.returncode != 0:
            raise AssertionError(f"Reference TS compile check failed:\n{combined_res.stdout}\n{combined_res.stderr}")

        # Mutated reference client exposing disabled `organization` on only one side MUST fail `@ts-expect-error` (TS2578)!
        leaked_dts = REFERENCE_MINIMAL_DTS.replace(
            "export interface GeneratedSessionExt {}",
            "export interface GeneratedSessionExt { organization?: { active_org_id: string | null }; }",
        )
        leak_res = run_tsc_check(Path(ref_dir) / "leak", {
            "generated.ts": leaked_dts,
            "consumer.ts": (Path(ref_dir) / "consumer.ts").read_text(),
        })

    dup_rejected = False
    try:
        validate_manifest({**minimal_manifest, "endpoints": minimal_manifest["endpoints"] * 2})
    except ValueError:
        dup_rejected = True

    disabled_ext_rejected = False
    try:
        validate_manifest({
            **minimal_manifest,
            "session_extensions": {"organization": {"fields": {"active_org_id": {"type": "string", "nullable": True}}}},
        })
    except ValueError:
        disabled_ext_rejected = True

    mutations = {
        "mut_disabled_plugin_rejected_by_tsc": combined_res.returncode == 0 and leak_res.returncode != 0,
        "mut_missing_required_field_rejected_by_tsc": combined_res.returncode == 0,
        "mut_duplicate_manifest_endpoint_rejected": dup_rejected,
        "mut_disabled_session_ext_rejected": disabled_ext_rejected,
    }
    uncaught = [k for k, v in mutations.items() if not v]
    if uncaught:
        raise AssertionError(f"Uncaught SDK mutations: {uncaught}")
    return {k: "caught" for k in mutations}


def assert_generated_preset_types(
    root: Path,
    preset_name: str,
    client_code: str,
    manifest: dict,
) -> None:
    enabled = set(manifest["plugins"])
    disabled = sorted(set(PLUGIN_TO_NAMESPACE.keys()) - enabled)

    # Build one unified TypeScript verification program using `// @ts-expect-error` on every negative line:
    # - Every enabled plugin namespace, manifest endpoint, and manifest session_extension MUST compile with 0 errors.
    # - Every disabled plugin namespace AND every disabled session_extension key MUST trigger a TS error (if either side is exposed, TS2578 Unused '@ts-expect-error' fails compilation!).
    # - Every required request field MUST trigger a TS error when omitted (if optional, TS2578 fails compilation!).
    lines = [
        'import { createAuthClient } from "./client.ts";',
        "type AssertNotAny<T> = 0 extends (1 & T) ? never : true;",
        'const c = createAuthClient({ baseUrl: "http://127.0.0.1:1" });',
        'export async function verifyGeneratedSurface() {',
        '  const s = await c.emailPassword.signUp({ email: "a@b.c", password: "pw", name: "Ada" });',
        '  const _s_no_any: AssertNotAny<typeof s> = true; void _s_no_any;',
        '  await c.emailPassword.signIn({ email: "a@b.c", password: "pw" });',
        '  const uid: string = s.user.id;',
        '  const sess = (await c.getSession()).session;',
        '  const _sess_no_any: AssertNotAny<typeof sess> = true; void _sess_no_any;',
    ]

    # 1. Require every enabled plugin namespace to exist on `c` and reject loose `any`/index signatures
    for idx, pid in enumerate(sorted(enabled)):
        ns = PLUGIN_TO_NAMESPACE[pid]
        lines.append(f"  const _en_ns_{idx}: object = c.{ns}; void _en_ns_{idx};")
        lines.append(f"  // @ts-expect-error nonexistent action on {ns}")
        lines.append(f"  void c.{ns}.__nonexistent_action__;")
    lines.append("  // @ts-expect-error nonexistent plugin key on session.plugins")
    lines.append("  void sess?.plugins.__nonexistent_plugin__;")

    # 2. Baseline required-field checks on core emailPassword (and organization when enabled)
    lines.extend([
        '  // @ts-expect-error missing required password',
        '  const _req_pw = () => c.emailPassword.signIn({ email: "a@b.c" }); void _req_pw;',
        '  // @ts-expect-error missing required name',
        '  const _req_nm = () => c.emailPassword.signUp({ email: "a@b.c", password: "pw" }); void _req_nm;',
    ])
    if "organization" in enabled:
        lines.extend([
            '  const _org_pos = () => c.organization.create({ name: "Acme", slug: "acme" }); void _org_pos;',
            '  const _org_ext = sess?.plugins.organization?.active_org_id; void _org_ext;',
            '  // @ts-expect-error missing required slug',
            '  const _req_slug = () => c.organization.create({ name: "Acme" }); void _req_slug;',
        ])

    # 3. Check every declared endpoint + optional omission + required omission + wrong field type + non-any response fields + every declared session extension
    for e_idx, ep in enumerate(manifest.get("endpoints", [])):
        ns = ep["namespace"]
        act = ep["action"]
        req_fields = ep.get("request_fields", [])
        resp_fields = ep.get("response_fields", [])
        full_args = ", ".join(
            f"{f['name']}: {SAMPLE_LITERAL_FOR_TYPE.get(f['type'], '\"sample\"')}"
            for f in req_fields
        )
        only_req_fields = [f for f in req_fields if f.get("required", True)]
        req_only_args = ", ".join(
            f"{f['name']}: {SAMPLE_LITERAL_FOR_TYPE.get(f['type'], '\"sample\"')}"
            for f in only_req_fields
        )
        call_expr = f"c.{ns}.{act}({{ {full_args} }})" if req_fields else f"c.{ns}.{act}()"
        lines.append(f"  const _ep_{e_idx} = () => {call_expr}; void _ep_{e_idx};")
        lines.append(f"  const _ret_ok_{e_idx}: AssertNotAny<Awaited<ReturnType<typeof _ep_{e_idx}>>> = true; void _ret_ok_{e_idx};")
        if req_fields and len(only_req_fields) < len(req_fields):
            min_call_expr = f"c.{ns}.{act}({{ {req_only_args} }})" if only_req_fields else f"c.{ns}.{act}()"
            lines.append(f"  const _ep_min_{e_idx} = () => {min_call_expr}; void _ep_min_{e_idx};")
        for r_idx, resp_f in enumerate(resp_fields):
            lines.append(
                f"  const _rf_{e_idx}_{r_idx} = async () => (await {call_expr}).{resp_f['name']}; "
                f"const _rf_ok_{e_idx}_{r_idx}: AssertNotAny<Awaited<ReturnType<typeof _rf_{e_idx}_{r_idx}>>> = true; "
                f"void _rf_ok_{e_idx}_{r_idx};"
            )
        for f_idx, rf in enumerate(req_fields):
            wrong_args = ", ".join(
                f"{f['name']}: {'Symbol(\"bad\")' if f['name'] == rf['name'] else SAMPLE_LITERAL_FOR_TYPE.get(f['type'], '\"sample\"')}"
                for f in req_fields
            )
            lines.append(f"  // @ts-expect-error wrong type for {ns}.{act}.{rf['name']}")
            lines.append(f"  const _wt_{e_idx}_{f_idx} = () => c.{ns}.{act}({{ {wrong_args} }}); void _wt_{e_idx}_{f_idx};")
            if rf.get("required", True):
                omitted_args = ", ".join(
                    f"{f['name']}: {SAMPLE_LITERAL_FOR_TYPE.get(f['type'], '\"sample\"')}"
                    for f in req_fields
                    if f["name"] != rf["name"]
                )
                lines.append(f"  // @ts-expect-error omitting required field {ns}.{act}.{rf['name']}")
                lines.append(f"  const _om_{e_idx}_{f_idx} = () => c.{ns}.{act}({{ {omitted_args} }}); void _om_{e_idx}_{f_idx};")
    for ext_idx, (ext_pid, ext_meta) in enumerate(manifest.get("session_extensions", {}).items()):
        ext_key = ext_pid.replace("-", "_")
        for fld_idx, fname in enumerate(ext_meta.get("fields", {})):
            lines.append(f"  const _se_{ext_idx}_{fld_idx} = sess?.plugins.{ext_key}?.{fname}; void _se_{ext_idx}_{fld_idx};")

    # 3. Independently assert BOTH namespace absence AND session-extension absence for every disabled plugin
    for idx, pid in enumerate(disabled):
        ns = PLUGIN_TO_NAMESPACE[pid]
        ext_key = pid.replace("-", "_")
        lines.append(f"  // @ts-expect-error disabled plugin namespace {ns}")
        lines.append(f"  void c.{ns};")
        lines.append(f"  // @ts-expect-error disabled plugin session extension {ext_key}")
        lines.append(f"  void sess?.plugins.{ext_key};")

    lines.extend(["  return uid;", "}"])
    res = run_tsc_check(root / f"{preset_name}_surface", {
        "client.ts": client_code,
        "surface.ts": "\n".join(lines) + "\n",
    })
    if res.returncode != 0:
        raise AssertionError(f"{preset_name} generated TypeScript surface check failed:\n{res.stdout}\n{res.stderr}")


def run_live_sdk_against_engine(adapter: Path, full_gen_code: str, ts_src_dir: Path, db_url: str, query_db_fn) -> None:
    with running_blood_auth_server(adapter, db_url) as srv, tempfile.TemporaryDirectory(prefix="blood-auth-bun-live-") as work:
        wdir = Path(work)
        live_script = (
            'import { createAuthClient } from "./full_client.ts";\n'
            f'import {{ createAuthSolid }} from "{ts_src_dir / "solid.ts"}";\n'
            f'import {{ createAuthReact }} from "{ts_src_dir / "react.ts"}";\n'
            f'const client = createAuthClient({{ baseUrl: "{srv["base_url"]}/api/auth", origin: "https://app.example.test" }});\n'
            'const solidAuth = createAuthSolid(client);\n'
            'const reactAuth = createAuthReact(client);\n'
            'const signedUp = await client.emailPassword.signUp({ email: "ts-e2e@example.test", password: "TsPassword123!", name: "TS User" });\n'
            'client.setBearerToken(signedUp.token);\n'
            'const org = await client.organization.create({ name: "TS Org", slug: "ts-org" });\n'
            'await solidAuth.refresh();\n'
            'await reactAuth.refresh();\n'
            'if (solidAuth.state().user?.email !== "ts-e2e@example.test") throw new Error("solid store out of sync");\n'
            'if (reactAuth.getSnapshot().user?.email !== "ts-e2e@example.test") throw new Error("react store out of sync");\n'
            'const activeOrg: string | null | undefined = solidAuth.state().session?.plugins.organization?.active_org_id;\n'
            'console.log(JSON.stringify({ token: signedUp.token, user_id: signedUp.user.id, org_id: org.organization.id, active_org: activeOrg ?? null }));\n'
        )
        pos_res = run_tsc_check(wdir, {
            "full_client.ts": full_gen_code,
            "live_e2e.ts": live_script,
        })
        if pos_res.returncode != 0:
            raise AssertionError(f"full_10 TS client failed typecheck:\n{pos_res.stdout}\n{pos_res.stderr}")

        stdout_text = subprocess.check_output(["bun", str(wdir / "live_e2e.ts")], text=True, timeout=30)
        sdk_out = json.loads(stdout_text.strip().splitlines()[-1])

        db_users, db_orgs = query_db_fn()
        if ("ts-e2e@example.test",) not in db_users:
            raise AssertionError(f"TS SDK signUp did not persist user in database: {db_users}")
        if (sdk_out["org_id"], "ts-org") not in db_orgs:
            raise AssertionError(f"TS SDK organization.create did not persist org in database: {db_orgs}")
        pre_code, _, _ = http_json(
            "GET",
            f"{srv['base_url']}/api/app/orgs/{sdk_out['org_id']}/projects",
            headers={"Authorization": f"Bearer {sdk_out['token']}"},
        )
        if pre_code != 200:
            raise AssertionError(f"Token returned by TS SDK was not accepted by live Blood server: {pre_code}")

        (wdir / "signout_e2e.ts").write_text(
            'import { createAuthClient } from "./full_client.ts";\n'
            f'const client = createAuthClient({{ baseUrl: "{srv["base_url"]}/api/auth", origin: "https://app.example.test" }});\n'
            f'client.setBearerToken("{sdk_out["token"]}");\n'
            'await client.signOut();\n'
        )
        subprocess.run(["bun", str(wdir / "signout_e2e.ts")], check=True, timeout=30)
        post_code, _, _ = http_json(
            "GET",
            f"{srv['base_url']}/api/app/me",
            headers={"Authorization": f"Bearer {sdk_out['token']}"},
        )
        if post_code != 401:
            raise AssertionError(f"TS SDK signOut() did not revoke session on live Blood server (got {post_code})")


def verify_product_sdk(adapter: Path, run_pg: bool) -> dict[str, bool]:
    ts_dir = Path("ts/client").resolve()
    ts_src_dir = ts_dir / "src"
    if not (ts_dir / "package.json").is_file():
        raise AssertionError("Missing ts/client/package.json")
    pkg_name = json.loads((ts_dir / "package.json").read_text()).get("name", "")
    if not isinstance(pkg_name, str) or not pkg_name.strip():
        raise AssertionError("ts/client/package.json must declare a non-empty package name")
    for required_src in ("index.ts", "solid.ts", "react.ts"):
        if not (ts_src_dir / required_src).is_file():
            raise AssertionError(f"Missing ts/client/src/{required_src}")

    if not (ts_dir / "node_modules").is_dir() and (ts_dir / "pnpm-lock.yaml").is_file():
        subprocess.run(["pnpm", "--dir", str(ts_dir), "install", "--frozen-lockfile"], check=True, timeout=120)

    # Execute both `pnpm run check` and each required quality/test tool directly (behavioral check, no script-text or filename lock!)
    for tool_cmd in (
        ["pnpm", "--dir", str(ts_dir), "run", "check"],
        ["pnpm", "--dir", str(ts_dir), "exec", "tsc", "--noEmit"],
        ["pnpm", "--dir", str(ts_dir), "exec", "oxlint", "--deny-warnings"],
        ["pnpm", "--dir", str(ts_dir), "exec", "oxfmt", "--check"],
        ["pnpm", "--dir", str(ts_dir), "exec", "fallow", "dead-code", "--no-cache"],
        ["pnpm", "--dir", str(ts_dir), "exec", "vitest", "run", "--passWithNoTests=false"],
    ):
        subprocess.run(tool_cmd, check=True, timeout=120)

    with tempfile.TemporaryDirectory(prefix="blood-auth-sdk-e2e-") as tmp:
        root = Path(tmp)
        presets: dict[str, dict] = {}
        generated_code: dict[str, str] = {}
        for preset in ("core_ep", "b2b_only", "full_10"):
            raw_m = subprocess.check_output([str(adapter), "manifest", "--preset", preset], text=True, timeout=30)
            parsed_m = json.loads(raw_m)
            validate_manifest(parsed_m)
            presets[preset] = parsed_m
            out_ts = root / f"{preset}_client.ts"
            subprocess.run(
                [str(adapter), "generate-client", "--preset", preset, "--out", str(out_ts)],
                check=True,
                timeout=30,
            )
            raw_client_ts = out_ts.read_text()
            if f'"{pkg_name}"' not in raw_client_ts:
                raise AssertionError(f"Generated client import specifier does not match {pkg_name}")
            generated_code[preset] = raw_client_ts.replace(
                f'"{pkg_name}"',
                f'"{ts_src_dir / "index.ts"}"',
            )

        if presets["core_ep"]["plugins"] != ["email-password"]:
            raise AssertionError(f"Unexpected core_ep plugins: {presets['core_ep']['plugins']}")
        if "organization" not in presets["b2b_only"]["plugins"] or "passkey" in presets["b2b_only"]["plugins"]:
            raise AssertionError(f"Unexpected b2b_only plugins: {presets['b2b_only']['plugins']}")
        if len(presets["full_10"]["plugins"]) != 10:
            raise AssertionError(f"Expected 10 plugins in full_10, got {presets['full_10']['plugins']}")

        for preset in ("core_ep", "b2b_only", "full_10"):
            assert_generated_preset_types(root, preset, generated_code[preset], presets[preset])

        sq_file = root / "sdk_live.sqlite"
        run_live_sdk_against_engine(
            adapter,
            generated_code["full_10"],
            ts_src_dir,
            f"sqlite://{sq_file}",
            lambda: (
                sqlite3.connect(sq_file).execute("SELECT email FROM auth_users").fetchall(),
                sqlite3.connect(sq_file).execute("SELECT id, slug FROM auth_organizations").fetchall(),
            ),
        )
        pg_verified = False
        if run_pg:
            with ephemeral_postgres18() as dsn:
                run_live_sdk_against_engine(
                    adapter,
                    generated_code["full_10"],
                    ts_src_dir,
                    dsn,
                    lambda: (
                        psycopg.connect(dsn).execute("SELECT email FROM auth_users").fetchall(),
                        psycopg.connect(dsn).execute("SELECT id, slug FROM auth_organizations").fetchall(),
                    ),
                )
                pg_verified = True

    return {
        "ts_check": True,
        "codegen_presets_tsc": True,
        "live_sqlite_e2e": True,
        "live_postgres18_e2e": pg_verified,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", type=Path)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("target/evidence/sdk.json"))
    args = ap.parse_args()

    mutations = verify_reference_and_mutations()
    prod: dict[str, bool] = {}
    if args.adapter:
        prod = verify_product_sdk(args.adapter, run_pg=not args.quick)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "suite": "sdk",
        "mutations": mutations,
        "product_checks": prod,
        "product_status": "verified" if args.adapter else "unassessed",
    }, indent=2) + "\n")
    print(f"V6 sdk: {len(mutations)} mutations caught, product={prod}")


if __name__ == "__main__":
    main()

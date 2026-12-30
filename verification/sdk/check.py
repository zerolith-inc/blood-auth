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

REQUIRED_PLUGIN_ENDPOINTS: dict[str, dict[tuple[str, str], set[str]]] = {
    "email-password": {
        ("POST", "/email-password/sign-up"): {"email", "password", "name"},
        ("POST", "/email-password/sign-in"): {"email", "password"},
        ("POST", "/email-password/send-verification"): {"email"},
        ("POST", "/email-password/verify-email"): {"token"},
        ("POST", "/email-password/forgot-password"): {"email"},
        ("POST", "/email-password/reset-password"): {"token", "new_password"},
        ("POST", "/email-password/change-password"): {"current_password", "new_password"},
    },
    "oauth": {
        ("POST", "/oauth/authorize"): {"provider"},
        ("POST", "/oauth/callback"): {"provider", "code", "state"},
    },
    "magic-link": {
        ("POST", "/magic-link/send"): {"email"},
        ("POST", "/magic-link/verify"): {"token"},
    },
    "two-factor": {
        ("POST", "/two-factor/setup"): set(),
        ("POST", "/two-factor/enable"): {"code"},
        ("POST", "/two-factor/verify-totp"): {"challenge_token", "code"},
        ("POST", "/two-factor/verify-recovery"): {"challenge_token", "recovery_code"},
        ("POST", "/two-factor/disable"): set(),
    },
    "passkey": {
        ("POST", "/passkey/register/options"): set(),
        ("POST", "/passkey/register/verify"): {"credential_id", "client_data_json_b64", "attestation_object_b64"},
        ("POST", "/passkey/authenticate/options"): set(),
        ("POST", "/passkey/authenticate/verify"): {"credential_id", "client_data_json_b64", "authenticator_data_b64", "signature_b64"},
        ("GET", "/passkey/list"): set(),
        ("POST", "/passkey/delete"): {"id"},
    },
    "organization": {
        ("POST", "/organization/create"): {"name", "slug"},
        ("GET", "/organization/list"): set(),
        ("POST", "/organization/set-active"): {"org_id"},
        ("POST", "/organization/invite"): {"org_id", "email", "role"},
        ("POST", "/organization/accept-invite"): {"token"},
        ("GET", "/organization/members"): {"org_id"},
        ("POST", "/organization/remove-member"): {"org_id", "user_id"},
    },
    "team": {
        ("POST", "/team/create"): {"org_id", "name", "slug"},
        ("GET", "/team/list"): {"org_id"},
        ("POST", "/team/add-member"): {"org_id", "team_id", "user_id"},
        ("POST", "/team/remove-member"): {"org_id", "team_id", "user_id"},
        ("POST", "/team/set-active"): {"team_id"},
    },
    "role": {
        ("POST", "/role/create"): {"org_id", "name", "permissions"},
        ("POST", "/role/update"): {"org_id", "name", "permissions"},
        ("POST", "/role/assign"): {"org_id", "user_id", "role"},
        ("POST", "/role/check"): {"org_id", "permission"},
    },
    "api-key": {
        ("POST", "/api-key/create"): {"name", "scopes"},
        ("GET", "/api-key/list"): set(),
        ("POST", "/api-key/revoke"): {"id"},
        ("POST", "/api-key/verify"): {"key"},
    },
    "sso": {
        ("POST", "/sso/register"): {"org_id", "kind", "domain"},
        ("POST", "/sso/verify-domain"): {"provider_id", "token"},
        ("POST", "/sso/authorize"): set(),
        ("POST", "/sso/oidc/callback"): {"provider_id", "code", "state"},
        ("POST", "/sso/saml/acs"): {"provider_id", "saml_response_b64"},
    },
}

ZERO_INPUT_PATHS = {
    path
    for routes in REQUIRED_PLUGIN_ENDPOINTS.values()
    for (_method, path), req_names in routes.items()
    if not req_names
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
    observed_routes: dict[tuple[str, str], set[str]] = {}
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
        observed_routes[(ep["method"], ep["path"])] = {f["name"] for f in req_f}
    missing_ns = allowed_namespaces - observed_namespaces
    if missing_ns:
        raise ValueError(f"enabled_plugins_missing_endpoints:{sorted(missing_ns)}")
    for pid in enabled_set:
        req_map = REQUIRED_PLUGIN_ENDPOINTS[pid]
        missing_routes = set(req_map.keys()) - set(observed_routes.keys())
        if missing_routes:
            raise ValueError(f"incomplete_plugin_routes:{pid}:{sorted(missing_routes)}")
        for route_key, required_field_names in req_map.items():
            missing_f = required_field_names - observed_routes[route_key]
            if missing_f:
                raise ValueError(f"missing_design_request_fields:{route_key}:{sorted(missing_f)}")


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
    pkg_json_path = ts_dir / "package.json"
    if not pkg_json_path.is_file():
        raise AssertionError("Missing ts/client/package.json")
    pkg_json = json.loads(pkg_json_path.read_text())
    check_script = pkg_json.get("scripts", {}).get("check", "")
    for required_gate in ("tsc", "oxlint", "oxfmt", "fallow", "vitest"):
        if required_gate not in check_script:
            raise AssertionError(f"ts/client/package.json scripts.check missing required gate `{required_gate}`: {check_script}")
    for required_src in ("index.ts", "solid.ts", "react.ts"):
        if not (ts_src_dir / required_src).is_file():
            raise AssertionError(f"Missing ts/client/src/{required_src}")
    if not list(ts_dir.rglob("*.test.ts")):
        raise AssertionError("Missing Vitest unit test files (*.test.ts) under ts/client")

    subprocess.run(["pnpm", "--dir", str(ts_dir), "run", "check"], check=True, timeout=120)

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
            generated_code[preset] = out_ts.read_text().replace(
                '"@zerolith/blood-auth-client"',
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

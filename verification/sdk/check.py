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

TS_PRIMITIVES = {
    "string": "string",
    "number": "number",
    "boolean": "boolean",
    "string[]": "string[]",
    "User": "AuthUser",
    "Session": "AuthSession<TSessionExt>",
    "unknown": "Record<string, unknown>",
}


def validate_manifest(manifest: dict) -> None:
    if manifest.get("schema_version") != 1:
        raise ValueError("invalid_schema_version")
    if not isinstance(manifest.get("base_path"), str) or not manifest["base_path"].startswith("/"):
        raise ValueError("invalid_base_path")
    plugins = manifest.get("plugins")
    if not isinstance(plugins, list) or len(plugins) != len(set(plugins)):
        raise ValueError("invalid_plugins_list")
    endpoints = manifest.get("endpoints")
    if not isinstance(endpoints, list) or not endpoints:
        raise ValueError("empty_endpoints")
    seen_ids: set[str] = set()
    for ep in endpoints:
        eid = ep["id"]
        if eid in seen_ids:
            raise ValueError(f"duplicate_endpoint_id:{eid}")
        seen_ids.add(eid)
        if ep["method"] not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError(f"invalid_method:{ep['method']}")


def reference_render_ts(manifest: dict) -> str:
    validate_manifest(manifest)
    lines = [
        "export interface AuthUser { id: string; email: string; email_verified: boolean; name: string; }",
        "export interface AuthSession<TExt = Record<string, never>> { id: string; user_id: string; expires_at_ms: number; plugins: TExt; }",
    ]
    ext_props: list[str] = []
    for pid, ext in manifest.get("session_extensions", {}).items():
        fields = "; ".join(
            f"{fname}: {TS_PRIMITIVES.get(fmeta['type'], 'unknown')}{' | null' if fmeta.get('nullable') else ''}"
            for fname, fmeta in ext.get("fields", {}).items()
        )
        prop_key = pid.replace("-", "_")
        ext_props.append(f"  {prop_key}?: {{ {fields} }};")
    lines.append("export interface GeneratedSessionExt {\n" + "\n".join(ext_props) + "\n}")
    lines.append("type TSessionExt = GeneratedSessionExt;")

    by_ns: dict[str, list[dict]] = {}
    for ep in manifest["endpoints"]:
        by_ns.setdefault(ep["namespace"], []).append(ep)

    ns_blocks: list[str] = []
    for ns, eps in sorted(by_ns.items()):
        methods: list[str] = []
        for ep in eps:
            req_fields = ep.get("request_fields", [])
            if req_fields:
                req_shape = "; ".join(
                    f"{f['name']}{'' if f.get('required', True) else '?'}: {TS_PRIMITIVES.get(f['type'], 'unknown')}"
                    for f in req_fields
                )
                arg_sig = f"input: {{ {req_shape} }}"
            else:
                arg_sig = "input?: Record<string, never>"
            res_fields = ep.get("response_fields", [])
            res_shape = "; ".join(
                f"{f['name']}{'' if f.get('required', True) else '?'}: {TS_PRIMITIVES.get(f['type'], 'unknown')}"
                for f in res_fields
            ) or "ok: boolean"
            methods.append(f"    {ep['action']}({arg_sig}): Promise<{{ {res_shape} }}>;")
        ns_blocks.append(f"  {ns}: {{\n" + "\n".join(methods) + "\n  };")

    lines.append(
        "export interface GeneratedAuthClient {\n"
        "  getSession(): Promise<{ user: AuthUser | null; session: AuthSession<TSessionExt> | null }>;\n"
        "  signOut(): Promise<{ ok: boolean }>;\n"
        + "\n".join(ns_blocks)
        + "\n}"
    )
    lines.append("export declare function createGeneratedClient(baseUrl: string): GeneratedAuthClient;")
    return "\n".join(lines) + "\n"


def run_tsc_check(workdir: Path, files: dict[str, str], extra_compiler_options: dict | None = None) -> subprocess.CompletedProcess[str]:
    for rel, content in files.items():
        target = workdir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    (workdir / "tsconfig.json").write_text(json.dumps({
        "compilerOptions": {
            "target": "ES2023",
            "module": "ESNext",
            "moduleResolution": "bundler",
            "allowImportingTsExtensions": True,
            "strict": True,
            "noEmit": True,
            "skipLibCheck": True,
            **(extra_compiler_options or {}),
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
        "endpoints": [{
            "id": "emailPassword.signIn",
            "namespace": "emailPassword",
            "action": "signIn",
            "method": "POST",
            "path": "/email-password/sign-in",
            "request_fields": [
                {"name": "email", "type": "string", "required": True},
                {"name": "password", "type": "string", "required": True},
            ],
            "response_fields": [
                {"name": "user", "type": "User", "required": True},
                {"name": "session", "type": "Session", "required": True},
                {"name": "token", "type": "string", "required": True},
            ],
        }],
    }
    ts_dts = reference_render_ts(minimal_manifest)

    with tempfile.TemporaryDirectory(prefix="blood-auth-tsc-pos-") as pos_dir:
        pos_res = run_tsc_check(Path(pos_dir), {
            "generated.ts": ts_dts,
            "consumer.ts": (
                'import { createGeneratedClient } from "./generated.ts";\n'
                'export async function run() {\n'
                '  const auth = createGeneratedClient("https://app.example.test");\n'
                '  const res = await auth.emailPassword.signIn({ email: "a@b.c", password: "pw" });\n'
                '  const uid: string = res.user.id;\n'
                '  return uid;\n'
                '}\n'
            ),
        })
        if pos_res.returncode != 0:
            raise AssertionError(f"Positive TS compilation failed:\n{pos_res.stdout}\n{pos_res.stderr}")

    with tempfile.TemporaryDirectory(prefix="blood-auth-tsc-neg1-") as neg1_dir:
        neg_disabled = run_tsc_check(Path(neg1_dir), {
            "generated.ts": ts_dts,
            "bad_plugin.ts": (
                'import { createGeneratedClient } from "./generated.ts";\n'
                'const auth = createGeneratedClient("https://app.example.test");\n'
                'void auth.organization.create({ name: "Acme", slug: "acme" });\n'
            ),
        })

    with tempfile.TemporaryDirectory(prefix="blood-auth-tsc-neg2-") as neg2_dir:
        neg_field = run_tsc_check(Path(neg2_dir), {
            "generated.ts": ts_dts,
            "bad_payload.ts": (
                'import { createGeneratedClient } from "./generated.ts";\n'
                'const auth = createGeneratedClient("https://app.example.test");\n'
                'void auth.emailPassword.signIn({ email: "a@b.c" });\n'
            ),
        })

    dup_rejected = False
    try:
        validate_manifest({**minimal_manifest, "endpoints": minimal_manifest["endpoints"] * 2})
    except ValueError:
        dup_rejected = True

    neg1_out = neg_disabled.stdout + neg_disabled.stderr
    neg2_out = neg_field.stdout + neg_field.stderr
    mutations = {
        "mut_disabled_plugin_rejected_by_tsc": neg_disabled.returncode != 0 and "TS2339" in neg1_out and "'organization'" in neg1_out,
        "mut_missing_required_field_rejected_by_tsc": (
            neg_field.returncode != 0
            and ("TS2741" in neg2_out or "TS2345" in neg2_out)
            and "'password'" in neg2_out
        ),
        "mut_duplicate_manifest_endpoint_rejected": dup_rejected,
    }
    uncaught = [k for k, v in mutations.items() if not v]
    if uncaught:
        raise AssertionError(f"Uncaught SDK mutations: {uncaught}")
    return {k: "caught" for k in mutations}


def run_live_sdk_against_engine(adapter: Path, full_gen_code: str, ts_src_dir: Path, db_url: str, query_db_fn) -> None:
    with running_blood_auth_server(adapter, db_url) as srv, tempfile.TemporaryDirectory(prefix="blood-auth-bun-live-") as work:
        wdir = Path(work)
        result_file = wdir / "sdk_out.json"
        (wdir / "full_client.ts").write_text(full_gen_code)
        (wdir / "live_e2e.ts").write_text(
            'import { writeFileSync } from "node:fs";\n'
            'import { createAuthClient } from "./full_client.ts";\n'
            f'import {{ createAuthSolid }} from "{ts_src_dir / "solid.ts"}";\n'
            f'import {{ createAuthReact }} from "{ts_src_dir / "react.ts"}";\n'
            f'const client = createAuthClient({{ baseUrl: "{srv["base_url"]}/api/auth", origin: "https://app.example.test" }});\n'
            'const solidAuth = createAuthSolid(client);\n'
            'const reactAuth = createAuthReact(client);\n'
            'const signedUp = await client.emailPassword.signUp({ email: "ts-e2e@example.test", password: "TsPassword123!", name: "TS User" });\n'
            'client.setBearerToken(signedUp.token);\n'
            'await solidAuth.refresh();\n'
            'await reactAuth.refresh();\n'
            'if (solidAuth.state().user?.email !== "ts-e2e@example.test") throw new Error("solid store out of sync");\n'
            'if (reactAuth.getSnapshot().user?.email !== "ts-e2e@example.test") throw new Error("react store out of sync");\n'
            'const org = await client.organization.create({ name: "TS Org", slug: "ts-org" });\n'
            f'writeFileSync("{result_file}", JSON.stringify({{ token: signedUp.token, user_id: signedUp.user.id, org_id: org.organization.id }}));\n'
        )
        pos_res = run_tsc_check(wdir, {
            "full_client.ts": full_gen_code,
            "live_e2e.ts": (wdir / "live_e2e.ts").read_text(),
        }, extra_compiler_options={"types": ["node"]})
        if pos_res.returncode != 0:
            raise AssertionError(f"full_10 TS client failed typecheck:\n{pos_res.stdout}\n{pos_res.stderr}")

        subprocess.run(["bun", str(wdir / "live_e2e.ts")], check=True, timeout=30)
        sdk_out = json.loads(result_file.read_text())

        # Independent database & live HTTP verification proving real network traffic hit Blood server & persisted rows!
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

        # Now sign out via generated TS SDK and independently confirm live Blood server revokes the token (401)!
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

    subprocess.run(["pnpm", "--dir", str(ts_dir), "run", "check"], check=True, timeout=120)

    # Strictly isolated temp workspace outside the repository (never touches ts/client files!)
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
            # Rewrite runtime import to absolute ts/client/src path so isolated temp dirs never touch repo tree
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

        # 1. `core_ep`: positive consumer MUST pass (0 errors), disabled `organization` MUST fail with TS2339 on 'organization'
        core_pos_dir = root / "core_pos"
        core_pos = run_tsc_check(core_pos_dir, {
            "core_client.ts": generated_code["core_ep"],
            "pos.ts": (
                'import { createAuthClient } from "./core_client.ts";\n'
                'const c = createAuthClient({ baseUrl: "http://127.0.0.1:1" });\n'
                'export const run = () => c.emailPassword.signIn({ email: "a@b.c", password: "pw" });\n'
            ),
        })
        if core_pos.returncode != 0:
            raise AssertionError(f"core_ep positive tsc check failed:\n{core_pos.stdout}\n{core_pos.stderr}")

        core_neg_dir = root / "core_neg"
        core_neg = run_tsc_check(core_neg_dir, {
            "core_client.ts": generated_code["core_ep"],
            "neg.ts": (
                'import { createAuthClient } from "./core_client.ts";\n'
                'const c = createAuthClient({ baseUrl: "http://127.0.0.1:1" });\n'
                'void c.organization.create({ name: "X", slug: "x" });\n'
            ),
        })
        core_neg_out = core_neg.stdout + core_neg.stderr
        if core_neg.returncode == 0 or "TS2339" not in core_neg_out or "'organization'" not in core_neg_out:
            raise AssertionError(f"core_ep negative tsc check did not fail with TS2339 on 'organization':\n{core_neg_out}")

        # 2. `b2b_only`: `organization` MUST pass (0 errors), disabled `passkey` MUST fail with TS2339 on 'passkey'
        b2b_pos = run_tsc_check(root / "b2b_pos", {
            "b2b_client.ts": generated_code["b2b_only"],
            "pos.ts": (
                'import { createAuthClient } from "./b2b_client.ts";\n'
                'const c = createAuthClient({ baseUrl: "http://127.0.0.1:1" });\n'
                'export const run = () => c.organization.create({ name: "Acme", slug: "acme" });\n'
            ),
        })
        if b2b_pos.returncode != 0:
            raise AssertionError(f"b2b_only positive tsc check failed:\n{b2b_pos.stdout}\n{b2b_pos.stderr}")

        b2b_neg = run_tsc_check(root / "b2b_neg", {
            "b2b_client.ts": generated_code["b2b_only"],
            "neg.ts": (
                'import { createAuthClient } from "./b2b_client.ts";\n'
                'const c = createAuthClient({ baseUrl: "http://127.0.0.1:1" });\n'
                'void c.passkey.authenticateOptions({});\n'
            ),
        })
        b2b_neg_out = b2b_neg.stdout + b2b_neg.stderr
        if b2b_neg.returncode == 0 or "TS2339" not in b2b_neg_out or "'passkey'" not in b2b_neg_out:
            raise AssertionError(f"b2b_only negative tsc check did not fail with TS2339 on 'passkey':\n{b2b_neg_out}")

        # 3. Live HTTP + DB E2E on SQLite and (in all/stress) PostgreSQL 18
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
            with ephemeral_postgres18() as pg:
                dsn = str(pg["dsn"])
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

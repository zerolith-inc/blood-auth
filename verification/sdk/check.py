#!/usr/bin/env python3
"""V6 AuthManifest & TypeScript 7 SDK / SolidJS / React codegen & compile-time type-safety verifier."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from verification.common.server_harness import running_blood_auth_server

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


def run_tsc_check(workdir: Path, files: dict[str, str]) -> subprocess.CompletedProcess[str]:
    for rel, content in files.items():
        target = workdir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    (workdir / "tsconfig.json").write_text(json.dumps({
        "compilerOptions": {
            "target": "ES2023",
            "module": "ESNext",
            "moduleResolution": "bundler",
            "strict": True,
            "noEmit": True,
            "skipLibCheck": True,
        },
        "include": ["*.ts"],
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
                'import { createGeneratedClient } from "./generated";\n'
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
                'import { createGeneratedClient } from "./generated";\n'
                'const auth = createGeneratedClient("https://app.example.test");\n'
                'auth.organization.create({ name: "Acme", slug: "acme" });\n'
            ),
        })

    with tempfile.TemporaryDirectory(prefix="blood-auth-tsc-neg2-") as neg2_dir:
        neg_field = run_tsc_check(Path(neg2_dir), {
            "generated.ts": ts_dts,
            "bad_payload.ts": (
                'import { createGeneratedClient } from "./generated";\n'
                'const auth = createGeneratedClient("https://app.example.test");\n'
                'auth.emailPassword.signIn({ email: "a@b.c" });\n'
            ),
        })

    dup_rejected = False
    try:
        bad_manifest = {**minimal_manifest, "endpoints": minimal_manifest["endpoints"] * 2}
        validate_manifest(bad_manifest)
    except ValueError:
        dup_rejected = True

    mutations = {
        "mut_disabled_plugin_rejected_by_tsc": neg_disabled.returncode != 0,
        "mut_missing_required_field_rejected_by_tsc": neg_field.returncode != 0,
        "mut_duplicate_manifest_endpoint_rejected": dup_rejected,
    }
    uncaught = [k for k, v in mutations.items() if not v]
    if uncaught:
        raise AssertionError(f"Uncaught SDK mutations: {uncaught}")
    return {k: "caught" for k in mutations}


def verify_product_sdk(adapter: Path) -> dict[str, bool]:
    ts_dir = Path("ts/client")
    if not (ts_dir / "package.json").is_file():
        raise AssertionError("Missing ts/client/package.json")

    # 1. Full TS toolchain gate (`tsc --noEmit`, `oxlint`, `oxfmt --check`, `fallow dead-code`, `vitest run`)
    subprocess.run(["pnpm", "--dir", str(ts_dir), "run", "check"], check=True, timeout=120)

    # 2. Manifest generation from Blood CLI -> codegen for `core_ep` vs `full_10` -> tsc negative & positive checks
    with tempfile.TemporaryDirectory(prefix="blood-auth-sdk-e2e-") as tmp:
        root = Path(tmp)
        core_manifest_path = root / "core_ep.manifest.json"
        full_manifest_path = root / "full_10.manifest.json"
        core_manifest_path.write_text(
            subprocess.check_output([str(adapter), "manifest", "--preset", "core_ep"], text=True, timeout=30)
        )
        full_manifest_path.write_text(
            subprocess.check_output([str(adapter), "manifest", "--preset", "full_10"], text=True, timeout=30)
        )
        validate_manifest(json.loads(core_manifest_path.read_text()))
        full_m = json.loads(full_manifest_path.read_text())
        validate_manifest(full_m)
        if len(full_m["plugins"]) != 10:
            raise AssertionError(f"Expected 10 plugins in full_10 manifest, got {full_m['plugins']}")

        core_gen = root / "core_client.ts"
        full_gen = root / "full_client.ts"
        subprocess.run(
            [str(adapter), "generate-client", "--preset", "core_ep", "--out", str(core_gen)],
            check=True, timeout=30,
        )
        subprocess.run(
            [str(adapter), "generate-client", "--preset", "full_10", "--out", str(full_gen)],
            check=True, timeout=30,
        )

        # Disabled plugin (`organization`) on `core_ep` generated client MUST fail TypeScript typecheck!
        neg_check_dir = ts_dir / ".tmp-typecheck-probe"
        neg_check_dir.mkdir(parents=True, exist_ok=True)
        try:
            (neg_check_dir / "core_client.ts").write_text(core_gen.read_text())
            (neg_check_dir / "neg.ts").write_text(
                'import { createAuthClient } from "./core_client.ts";\n'
                'const c = createAuthClient({ baseUrl: "http://127.0.0.1:1" });\n'
                'void c.organization.create({ name: "X", slug: "x" });\n'
            )
            (neg_check_dir / "tsconfig.neg.json").write_text(json.dumps({
                "extends": "../tsconfig.json",
                "include": ["core_client.ts", "neg.ts"],
            }))
            neg_tsc = subprocess.run(
                ["pnpm", "--dir", str(ts_dir), "exec", "tsc", "--noEmit", "-p", ".tmp-typecheck-probe/tsconfig.neg.json"],
                capture_output=True, text=True, timeout=30,
            )
            if neg_tsc.returncode == 0:
                raise AssertionError("core_ep generated TS client erroneously allowed calling disabled organization plugin!")

            # Live E2E: run generated `full_10` TypeScript SDK + SolidJS & React stores against live `blood-auth serve`!
            sq_url = f"sqlite://{root / 'sdk.sqlite'}"
            with running_blood_auth_server(adapter, sq_url) as srv:
                (neg_check_dir / "full_client.ts").write_text(full_gen.read_text())
                (neg_check_dir / "live_e2e.ts").write_text(
                    'import { createAuthClient } from "./full_client.ts";\n'
                    'import { createAuthSolid } from "../src/solid.ts";\n'
                    'import { createAuthReact } from "../src/react.ts";\n'
                    f'const client = createAuthClient({{ baseUrl: "{srv["base_url"]}/api/auth", origin: "https://app.example.test" }});\n'
                    'const solidAuth = createAuthSolid(client);\n'
                    'const reactAuth = createAuthReact(client);\n'
                    'const signedUp = await client.emailPassword.signUp({ email: "ts-e2e@example.test", password: "TsPassword123!", name: "TS User" });\n'
                    'if (signedUp.user.email !== "ts-e2e@example.test") throw new Error("signup email mismatch");\n'
                    'client.setBearerToken(signedUp.token);\n'
                    'await solidAuth.refresh();\n'
                    'await reactAuth.refresh();\n'
                    'if (solidAuth.state().user?.email !== "ts-e2e@example.test") throw new Error("solid store out of sync");\n'
                    'if (reactAuth.getSnapshot().user?.email !== "ts-e2e@example.test") throw new Error("react store out of sync");\n'
                    'const org = await client.organization.create({ name: "TS Org", slug: "ts-org" });\n'
                    'if (org.organization.slug !== "ts-org") throw new Error("org slug mismatch");\n'
                    'await client.signOut();\n'
                )
                (neg_check_dir / "tsconfig.pos.json").write_text(json.dumps({
                    "extends": "../tsconfig.json",
                    "include": ["full_client.ts", "live_e2e.ts"],
                }))
                subprocess.run(
                    ["pnpm", "--dir", str(ts_dir), "exec", "tsc", "--noEmit", "-p", ".tmp-typecheck-probe/tsconfig.pos.json"],
                    check=True, timeout=30,
                )
                subprocess.run(["bun", str(neg_check_dir / "live_e2e.ts")], check=True, timeout=30)
        finally:
            for child in neg_check_dir.glob("*"):
                child.unlink(missing_ok=True)
            neg_check_dir.rmdir()

    return {"ts_check": True, "codegen_negative_tsc": True, "live_bun_e2e": True}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", type=Path)
    ap.add_argument("--out", type=Path, default=Path("target/evidence/sdk.json"))
    args = ap.parse_args()

    mutations = verify_reference_and_mutations()
    prod: dict[str, bool] = {}
    if args.adapter:
        prod = verify_product_sdk(args.adapter)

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

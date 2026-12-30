#!/usr/bin/env python3
"""Aggregate and audit all V0..V6 obligation and mutation outcomes."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", required=True)
    ap.add_argument("--has-product", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("target/evidence/obligations.json"))
    args = ap.parse_args()

    spec = json.loads(Path("verification/obligations.json").read_text())["obligations"]
    evidence_dir = Path("target/evidence")
    suite_reports = {
        name: json.loads((evidence_dir / f"{name}.json").read_text())
        for name in ("crypto", "schema", "session", "protocols", "tenancy", "sdk")
    }

    results: dict[str, dict] = {}
    for oid, meta in spec.items():
        for fpath in meta["formal"]:
            if not Path(fpath).is_file():
                raise AssertionError(f"Missing formal proof file {fpath} for {oid}")
        sname = meta["suite"]
        if sname == "evidence":
            results[oid] = {"oracle": "observed", "product": "verified" if args.has_product else "unassessed"}
            continue
        rep = suite_reports[sname]
        muts = rep.get("mutations", {})
        for req_m in meta["required_mutations"]:
            if muts.get(req_m) != "caught":
                raise AssertionError(f"Obligation {oid} missing caught mutation {req_m}: {muts}")
        p_status = rep.get("product_status", "unassessed")
        if args.has_product and p_status != "verified":
            raise AssertionError(f"Product present but obligation {oid} ({sname}) is {p_status}")
        if args.has_product and args.suite != "quick" and sname in ("schema", "session", "protocols", "tenancy"):
            engines = rep.get("product_engines", {})
            if not (engines.get("sqlite") and engines.get("postgres")):
                raise AssertionError(f"Obligation {oid} did not verify both SQLite and PostgreSQL 18: {engines}")
        if args.has_product and args.suite != "quick" and sname == "sdk":
            pchecks = rep.get("product_checks", {})
            if not (pchecks.get("live_sqlite_e2e") and pchecks.get("live_postgres18_e2e")):
                raise AssertionError(f"Obligation {oid} SDK E2E did not verify both SQLite and PostgreSQL 18: {pchecks}")
        results[oid] = {"oracle": "observed", "product": p_status}

    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    summary = {
        "commit": commit,
        "suite": args.suite,
        "product": "verified" if args.has_product else "unassessed",
        "obligations": results,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"Obligations verified: {len(results)} obligations ({summary['product']})")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Aggregate and audit all V0..V6 obligation and mutation outcomes across release contract generations."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verification.common.contracts import active_contract_generation


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", required=True)
    ap.add_argument("--has-product", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("target/evidence/obligations.json"))
    args = ap.parse_args()

    contract_gen = active_contract_generation()
    spec = json.loads(Path("verification/obligations.json").read_text())["obligations"]
    evidence_dir = Path("target/evidence")
    suite_reports = {
        name: json.loads((evidence_dir / f"{name}.json").read_text())
        for name in ("crypto", "schema", "session", "protocols", "tenancy", "sdk")
    }

    results: dict[str, dict] = {}
    for oid, meta in spec.items():
        introduced_in = meta.get("introduced_in", "0.1")
        for fpath in meta["formal"]:
            if not Path(fpath).is_file():
                raise AssertionError(f"Missing formal proof file {fpath} for {oid}")
        sname = meta["suite"]
        if sname == "evidence":
            results[oid] = {
                "introduced_in": introduced_in,
                "oracle": "observed",
                "product": "verified" if args.has_product else "unassessed",
            }
            continue
        rep = suite_reports[sname]
        muts = rep.get("mutations", {})
        for req_m in meta["required_mutations"]:
            if muts.get(req_m) != "caught":
                raise AssertionError(f"Obligation {oid} missing caught mutation {req_m}: {muts}")

        require_product_for_oid = args.has_product and (contract_gen != "0.1" or introduced_in == "0.1")
        rep_gen = rep.get("contract_generation", contract_gen)
        if rep_gen != contract_gen:
            raise AssertionError(f"Suite {sname} evaluated contract generation {rep_gen}, expected {contract_gen}")

        if require_product_for_oid:
            p_status = rep.get("product_status", "unassessed")
            if p_status != "verified":
                raise AssertionError(f"Product verification required for {oid} ({sname}, gen={contract_gen}), got {p_status}")
            if args.suite != "quick" and sname in ("schema", "session", "protocols", "tenancy"):
                engines = rep.get("product_engines", {})
                if not (engines.get("sqlite") and engines.get("postgres")):
                    raise AssertionError(f"Obligation {oid} did not verify both SQLite and PostgreSQL 18: {engines}")
            if args.suite != "quick" and sname == "sdk":
                pchecks = rep.get("product_checks", {})
                if not (pchecks.get("live_sqlite_e2e") and pchecks.get("live_postgres18_e2e")):
                    raise AssertionError(f"Obligation {oid} SDK E2E did not verify both SQLite and PostgreSQL 18: {pchecks}")
            results[oid] = {"introduced_in": introduced_in, "oracle": "observed", "product": "verified"}
        else:
            results[oid] = {
                "introduced_in": introduced_in,
                "oracle": "observed",
                "product": "not_applicable_v01" if args.has_product else "unassessed",
            }

    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    summary = {
        "commit": commit,
        "suite": args.suite,
        "contract_generation": contract_gen,
        "product": "verified" if args.has_product else "unassessed",
        "obligations": results,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"Obligations verified: {len(results)} obligations (gen={contract_gen}, product={summary['product']})")


if __name__ == "__main__":
    main()

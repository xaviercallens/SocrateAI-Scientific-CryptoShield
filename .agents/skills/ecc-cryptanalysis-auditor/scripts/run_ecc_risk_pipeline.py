#!/usr/bin/env python3
"""Executable research pipeline for the `ecc-cryptanalysis-auditor` skill."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path


def _bootstrap_src() -> Path:
    script_dir = Path(__file__).resolve().parent
    for parent in [script_dir] + list(script_dir.parents):
        candidate = parent / "src"
        if (candidate / "socrate_crypto").is_dir():
            sys.path.insert(0, str(candidate))
            return parent
    raise RuntimeError("Could not locate src/socrate_crypto package")


def run_selftest() -> int:
    _bootstrap_src()
    from socrate_crypto.cli import run_math_simulations
    from socrate_crypto.risk_engine import rank_all_curves

    ranked = rank_all_curves()
    assert len(ranked) == 15, f"Expected 15 curves, got {len(ranked)}"
    # Tiers exclude the HYPOTHETICAL r/3 term since v2.1.0, so BN254 ranks first at HIGH.
    assert ranked[0].curve_name == "BN254" and ranked[0].risk_tier == "HIGH"
    assert ranked[-1].curve_name == "P-521" and ranked[-1].risk_tier == "INTERIM_STOPGAP"

    sims = run_math_simulations()
    assert sims["chevignard_legendre_verification"]["invariant_holds_100_pct"] is True
    assert sims["semaev_s3_toy_pdp"]["identity_accuracy_pct"] == 100.0
    assert sims["semaev_s3_toy_pdp"]["s3_decompositions_found"] >= 20

    print(
        json.dumps(
            {
                "skill": "ecc-cryptanalysis-auditor",
                "selftest": "PASS",
                "highest_risk_curve": ranked[0].curve_name,
                "lowest_risk_classical_curve": ranked[-1].curve_name,
                "legendre_points_verified": sims["chevignard_legendre_verification"]["subgroup_points_checked"],
                "semaev_s3_verified": sims["semaev_s3_toy_pdp"]["s3_group_law_verified"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="ECC Cryptanalysis & Optimization-Risk Pipeline.")
    parser.add_argument("--selftest", action="store_true", help="Run built-in mathematical selftest.")
    parser.add_argument("--rank", action="store_true", help="Print curve optimization & decryption-risk table.")
    parser.add_argument("--simulate", action="store_true", help="Run all mathematical simulations.")
    parser.add_argument("--report", action="store_true", help="Write reports/ecc_optimization_risk_report.md & json.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()

    repo_root = _bootstrap_src()
    from socrate_crypto.cli import generate_full_reports, run_math_simulations
    from socrate_crypto.risk_engine import rank_all_curves, to_markdown_table

    if not any((args.rank, args.simulate, args.report)):
        parser.print_help()
        return 2

    if args.rank:
        ranked = rank_all_curves()
        if args.json:
            print(json.dumps([asdict(r) for r in ranked], indent=2))
        else:
            print(to_markdown_table(ranked))

    if args.simulate:
        print(json.dumps(run_math_simulations(), indent=2))

    if args.report:
        out_dir = repo_root / "reports"
        generate_full_reports(out_dir)
        print(f"Reports written to {out_dir}")

    return 0


if __name__ == "__main__":
    sys.exit(main())

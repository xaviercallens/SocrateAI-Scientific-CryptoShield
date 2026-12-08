#!/usr/bin/env python3
"""Self-test helper for `rmyndharis-security-auditor` verifying threat-tree curve alignment."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _bootstrap_src() -> None:
    script_dir = Path(__file__).resolve().parent
    for parent in [script_dir] + list(script_dir.parents):
        candidate = parent / "src"
        if (candidate / "socrate_crypto").is_dir():
            sys.path.insert(0, str(candidate))
            return
    raise RuntimeError("Could not locate src/socrate_crypto package")


def run_selftest() -> int:
    _bootstrap_src()
    from socrate_crypto.curves import get_curve
    from socrate_crypto.risk_engine import assess_curve

    bn = assess_curve(get_curve("BN254"))
    bls = assess_curve(get_curve("BLS12-381"))
    p256 = assess_curve(get_curve("P-256"))
    p384 = assess_curve(get_curve("P-384"))

    # Verify threat-tree ordering invariants:
    # BN254 (STNFS critical) > BLS12-381 (STNFS + 255b subgroup) > P-256 (Chrome/PP26 flagged) > P-384 (interim bridge)
    assert bn.composite_risk_score > bls.composite_risk_score > p256.composite_risk_score > p384.composite_risk_score
    assert bls.subgroup_bits == 255 and bls.field_bits == 381
    assert p256.chrome164_ca_distrusted is True and p384.chrome164_ca_distrusted is False

    print(
        json.dumps(
            {
                "skill": "rmyndharis-security-auditor",
                "selftest": "PASS",
                "verified_ordering": [
                    {"curve": bn.curve_name, "score": bn.composite_risk_score, "tier": bn.risk_tier},
                    {"curve": bls.curve_name, "score": bls.composite_risk_score, "tier": bls.risk_tier},
                    {"curve": p256.curve_name, "score": p256.composite_risk_score, "tier": p256.risk_tier},
                    {"curve": p384.curve_name, "score": p384.composite_risk_score, "tier": p384.risk_tier},
                ],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Threat-model ordering verifier for rmyndharis-security-auditor.")
    parser.add_argument("--selftest", action="store_true", help="Run threat-tree ordering selftest.")
    args = parser.parse_args()
    if args.selftest:
        return run_selftest()
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())

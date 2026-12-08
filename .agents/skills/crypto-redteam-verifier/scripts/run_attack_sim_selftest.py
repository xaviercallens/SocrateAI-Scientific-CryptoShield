#!/usr/bin/env python3
"""Self-test script for `crypto-redteam-verifier` skill."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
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
    repo_root = _bootstrap_src()
    from socrate_crypto.attack_sim import run_all_attack_simulations
    from socrate_crypto.patch_kit import generate_patch_kit
    from socrate_crypto.tls_pki_auditor import audit_config_directory

    sim = run_all_attack_simulations()
    assert sim["all_attacks_reproduced"], "Not all defensive attacks reproduced"
    assert sim["all_patches_verified"], "Not all Wave 1 patches defeated attacks"

    # Verify generated patch kit introduces ZERO CRITICAL/HIGH audit findings on non-policy configs
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td)
        generate_patch_kit(out_dir)
        # Scan executable/server configs (excluding explicit policy blocklist json docs)
        for sub in ("p0_webpki_tls", "p0_bn254_zk", "p1_vpn_psk_ppk", "p1_ssh_jwt_signing"):
            audit = audit_config_directory(out_dir / sub)
            # Filter out jwt_es384_hs384_policy.json which intentionally lists blocked algorithms
            real_issues = [
                f for f in audit["findings"]
                if not f["location"].startswith("jwt_es384_hs384_policy.json")
                and f["severity"] in ("CRITICAL", "HIGH")
            ]
            assert not real_issues, f"Patch kit {sub} triggered audit findings: {real_issues}"

    lean_ok = False
    lean_bin = shutil.which("lean") or str(Path.home() / ".elan/bin/lean")
    lean_file = repo_root / "lean/ChevignardLegendre.lean"
    if Path(lean_bin).exists() and lean_file.exists():
        proc = subprocess.run([lean_bin, str(lean_file)], capture_output=True, text=True, check=True)
        assert "sorryAx" not in proc.stdout and "sorryAx" not in proc.stderr
        lean_ok = True

    print(
        json.dumps(
            {
                "skill": "crypto-redteam-verifier",
                "selftest": "PASS",
                "attacks_reproduced_and_defeated": len(sim["simulations"]),
                "patch_kit_self_audit_clean": True,
                "lean4_zero_sorry_verified": lean_ok,
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Red-team verifier selftest.")
    parser.add_argument("--selftest", action="store_true", help="Run full defensive attack + patch + Lean selftest.")
    args = parser.parse_args()
    if args.selftest:
        return run_selftest()
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())

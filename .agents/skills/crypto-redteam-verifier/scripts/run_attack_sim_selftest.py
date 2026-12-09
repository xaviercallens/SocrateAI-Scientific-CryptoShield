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
    from socrate_crypto.bn254_migration import audit_bn254_directory
    from socrate_crypto.leak_resilience_loop import run_ten_scenario_leak_resilience_audit
    from socrate_crypto.patch_kit import generate_patch_kit, generate_wave2_patch_kit
    from socrate_crypto.runux_policy import generate_wave3_patch_kit
    from socrate_crypto.tls_pki_auditor import audit_config_directory

    sim = run_all_attack_simulations()
    assert sim["all_attacks_reproduced"], "Not all defensive attacks reproduced"
    assert sim["all_patches_verified"], "Not all Wave 1-3 patches defeated attacks"

    leak_audit = run_ten_scenario_leak_resilience_audit(repo_root)
    assert leak_audit["all_passed"], f"10-scenario leak audit failed: {leak_audit}"

    # Verify generated patch kits introduce ZERO CRITICAL/HIGH audit findings on non-policy configs
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td)
        generate_patch_kit(out_dir / "w1")
        generate_wave2_patch_kit(out_dir / "w2")
        generate_wave3_patch_kit(out_dir / "w3")
        for sub in ("p0_webpki_tls", "p0_bn254_zk", "p1_vpn_psk_ppk", "p1_ssh_jwt_signing"):
            audit = audit_config_directory(out_dir / "w1" / sub)
            real_issues = [
                f for f in audit["findings"]
                if not f["location"].startswith("jwt_es384_hs384_policy.json")
                and f["severity"] in ("CRITICAL", "HIGH")
            ]
            assert not real_issues, f"Patch kit {sub} triggered audit findings: {real_issues}"
        bn_audit = audit_bn254_directory(out_dir / "w2/p0_bn254_migration")
        assert bn_audit["eip2537_bls12_381_detected"], "EIP-2537 verifier not detected in Wave 2 kit"
        # Verify Wave 3 on-disk patch kit byte parity (excluding Cargo build artifacts)
        w3_disk = repo_root / "patches/wave3"
        if w3_disk.is_dir():
            for p in sorted((out_dir / "w3").rglob("*")):
                if p.is_file():
                    rel = p.relative_to(out_dir / "w3")
                    assert (w3_disk / rel).read_bytes() == p.read_bytes(), f"Wave 3 drift: {rel}"

    lean_files_checked = 0
    lean_bin = shutil.which("lean") or str(Path.home() / ".elan/bin/lean")
    if Path(lean_bin).exists():
        for fname in (
            "ChevignardLegendre.lean",
            "SemaevS3Root.lean",
            "CMjZero.lean",
            "GolayLeechReconciliation.lean",
            "MiniCirgGateSoundness.lean",
        ):
            lf = repo_root / "lean" / fname
            if lf.exists():
                # cwd=repo_root so elan resolves the toolchain pinned in ./lean-toolchain
                proc = subprocess.run([lean_bin, str(lf)], cwd=repo_root, capture_output=True, text=True, check=True)
                out = proc.stdout + proc.stderr
                assert "sorryAx" not in out and "Classical.choice" not in out
                lean_files_checked += 1

    print(
        json.dumps(
            {
                "skill": "crypto-redteam-verifier",
                "selftest": "PASS",
                "attacks_reproduced_and_defeated": len(sim["simulations"]),
                "leak_scenarios_verified": leak_audit["scenarios_passed"],
                "leak_scenarios_total": leak_audit["scenarios_total"],
                "patch_kit_self_audit_clean": True,
                "lean4_zero_sorry_files_verified": lean_files_checked,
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

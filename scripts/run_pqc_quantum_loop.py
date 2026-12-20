#!/usr/bin/env python3
"""Free & Open-Source Rust PQC + Quantum Resistance + HiveMind `jepa-SecLM` Loop Runner.

Executes all reproducible gates offline on CPU (zero paid APIs, zero proprietary tokens):
  1. Verifies pure-`core` Rust build & tests (`patches/wave3/runux_kernel`, MIT/Apache-2.0 only).
  2. Verifies cross-language NIST FIPS 202 (`hashlib`) + full FIPS 203 (`ML-KEM-768` & `ML-KEM-1024`)
     `KeyGen`/`Encaps`/`Decaps`/implicit-rejection parity.
  3. Runs Quantum Computing resistance battery anchored to `SocrateAI-Scientific-QuantumComputing@6feeb17`
     (Shor/Zeckendorf-Regev, Grover `O(sqrt(N))`, Toy LWE structural check, 12 live Rust adversarial checks).
  4. Exports SHA-256-sealed, length-deconfounded `jepa-SecLM` training shard for `xaviercallens/HiveMind`.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from socrate_crypto.jepa_seclm_dataset import export_jepa_seclm_artifacts
from socrate_crypto.jepa_seclm_v2 import export_jepa_seclm_v2_artifacts
from socrate_crypto.pqc_acvp_verifier import (
    run_toy_lwe_structural_resistance_check,
    verify_mlkem_cross_language_kats,
)
from socrate_crypto.pqc_quantum_resistance import run_full_pqc_resistance_suite
from socrate_crypto.qc_resistance_bench import DEFAULT_PROBE_REL, run_qc_resistance_suite
from socrate_crypto.runux_kcore_bundle import verify_runux_kcore_provenance


def render_markdown_summary(report: dict) -> str:
    probe = report["qc_resistance"]["rust_pqc_probe"]
    timings = probe["timings_us"]
    mlkem = report["fips203_cross_language"]
    seclm = report["jepa_seclm"]
    seclm_v2 = report["jepa_seclm_v2"]
    q_suite_ok = report["pqc_quantum_decryption_suite"]["all_gates_passed"]
    lines = [
        "# Open-Source Rust PQC + Quantum Resistance + `jepa-SecLM` Loop Summary",
        "",
        f"- **Overall Verdict:** `{'PASS' if report['all_passed'] else 'FAIL'}`",
        f"- **RunuX `kcore` Provenance:** `{report['runux_kcore_provenance']['upstream_commit']}` (`{report['runux_kcore_provenance']['files_verified']}/4` SHA-256 verified)",
        f"- **FIPS 202 Cross-Language KATs:** `{report['qc_resistance']['fips202_cross_language']['cases_checked']}` cases, `all_matched={report['qc_resistance']['fips202_cross_language']['all_matched']}`",
        f"- **FIPS 203 Cross-Language KATs (`ML-KEM-768/1024`):** `{mlkem['vectors_checked']}` vectors, `all_matched={mlkem['all_matched']}`",
        f"- **Live Rust Adversarial Checks:** `{sum(1 for v in probe['checks'].values() if v)}/{len(probe['checks'])}` passed",
        f"- **Quantum Decryption Suite (PR #32 — QFT Shor / Grover / LLL-LWE / ISD / CNS):** `all_gates_passed={q_suite_ok}`",
        f"- **Release Timings (µs):** `ML-KEM-768` `{timings['mlkem768_keygen']}/{timings['mlkem768_encaps']}/{timings['mlkem768_decaps']}` · `ML-KEM-1024` `{timings['mlkem1024_keygen']}/{timings['mlkem1024_encaps']}/{timings['mlkem1024_decaps']}`",
        f"- **Toy Shor RSA Breaks:** `{report['qc_resistance']['toy_shor_rsa_breaks']['broken_count']}/3` broken (`N=35,77,143`)",
        f"- **Toy LWE Subgroup Holds:** `{report['toy_lwe']['exact_subgroup_holds']}` (`{report['toy_lwe']['bounded_error_matches']}/{report['toy_lwe']['parameters']['samples']}` bounded-error matches)",
        f"- **`jepa-SecLM` v1 (`HiveMind`):** `{seclm['candidates']['n']}` candidates, `length_auroc={seclm['audits']['length_auroc']}`, `sha256={seclm['candidate_set_sha256'][:16]}...`",
        f"- **`jepa-SecLM` v2 comment-free (`HiveMind`):** `{seclm_v2['candidates']['n']}` candidates (`{seclm_v2['candidates']['oracle_pass']} pass / {seclm_v2['candidates']['oracle_fail']} fail`), `zero_comments={seclm_v2['audits']['zero_comments']}`, `length_auroc={seclm_v2['audits']['length_auroc']}`, `max_jaccard={seclm_v2['audits']['max_test_train_jaccard']}`, `sha256={seclm_v2['candidate_set_sha256'][:16]}...`",
        "",
        "> **Epistemic Notice:** Rust FIPS 202/203 modules are tagged `EXPERIMENTAL_REFERENCE_CRYPTO` (not FIPS 140-3 validated). Pair with audited OpenSSL 3.5+ / BoringSSL / liboqs / RustCrypto `ml-kem` in regulated production (see `patches/wave3/runux_kernel/Cargo.audited.toml.example`).",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run free OSS Rust PQC + Quantum + JEPA-SecLM loop.")
    parser.add_argument("--iterations", type=int, default=10, help="Timing iterations for runux-pqc-probe.")
    parser.add_argument("--build-rust", action="store_true", help="Compile runux-pqc-probe release binary if cargo exists.")
    parser.add_argument("--out-json", type=Path, default=REPO_ROOT / "reports" / "pqc_quantum_loop_latest.json")
    parser.add_argument("--out-md", type=Path, default=REPO_ROOT / "reports" / "pqc_quantum_loop_latest.md")
    parser.add_argument("--jepa-dir", type=Path, default=REPO_ROOT / "artifacts" / "jepa_seclm")
    args = parser.parse_args()

    rk_dir = REPO_ROOT / "patches" / "wave3" / "runux_kernel"
    probe_bin = REPO_ROOT / DEFAULT_PROBE_REL
    if args.build_rust or not probe_bin.is_file():
        cargo = shutil.which("cargo")
        if not cargo:
            raise SystemExit("cargo not found and runux-pqc-probe binary missing")
        subprocess.run(
            [cargo, "build", "--release", "--manifest-path", str(rk_dir / "Cargo.toml"), "--bin", "runux-pqc-probe"],
            cwd=str(REPO_ROOT),
            check=True,
        )

    kcore_prov = verify_runux_kcore_provenance(rk_dir)
    qc_res = run_qc_resistance_suite(REPO_ROOT, probe_bin=probe_bin, iterations=args.iterations)
    fips203 = verify_mlkem_cross_language_kats(probe_bin)
    toy_lwe = run_toy_lwe_structural_resistance_check()
    pqc_suite = run_full_pqc_resistance_suite()
    jepa_summary = export_jepa_seclm_artifacts(args.jepa_dir)
    jepa_v2_summary = export_jepa_seclm_v2_artifacts(args.jepa_dir)

    all_passed = (
        kcore_prov["passed"]
        and qc_res["all_passed"]
        and fips203["all_matched"]
        and (not toy_lwe["exact_subgroup_holds"])
        and pqc_suite["all_gates_passed"]
        and jepa_summary["audits"]["length_deconfounded"]
        and jepa_summary["audits"]["zero_leakage_dedup_ok"]
        and jepa_v2_summary["audits"]["zero_comments"]
        and jepa_v2_summary["audits"]["length_deconfounded"]
        and jepa_v2_summary["audits"]["zero_leakage_dedup_ok"]
    )
    report = {
        "schema": "socrateai.cryptoshield.oss_pqc_quantum_loop/v2",
        "all_passed": all_passed,
        "runux_kcore_provenance": kcore_prov,
        "qc_resistance": qc_res,
        "fips203_cross_language": fips203,
        "toy_lwe": toy_lwe,
        "pqc_quantum_decryption_suite": {
            "schema": pqc_suite["schema"],
            "all_gates_passed": pqc_suite["all_gates_passed"],
            "gate_checks": pqc_suite["gate_checks"],
            "receipt_sha256": pqc_suite["receipt_sha256"],
        },
        "jepa_seclm": jepa_summary,
        "jepa_seclm_v2": jepa_v2_summary,
    }
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md = render_markdown_summary(report)
    args.out_md.parent.mkdir(parents=True, exist_ok=True)
    args.out_md.write_text(md, encoding="utf-8")
    print(md)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

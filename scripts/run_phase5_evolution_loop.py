#!/usr/bin/env python3
"""Unified Phase 5 (v2.29.0) AI-Math Evolution, Verification & Resilience Loop Runner.

Executes all four Phase 5 defensive pillars sequentially and fail-closed:
  - Wave 5A: 4-axis AI-math claim signal taxonomy, concrete L_q[1/2, c] crossover sensitivity,
             galactic lattice threshold gap (2^29 vs 256), and M4 risk_engine isolation guard.
  - Wave 5B: Comparator-grade Lean 4 spec contract (`lean/specs/CryptoShieldSpecs.lean`) &
             non-vacuity gate + `supplychain-unverified-ai-crypto-dep` TP/FP self-check.
  - Wave 5C: Multi-opt-level (`-O2/-O3/-Os`) & multi-ISA (`x86_64` + optional `aarch64`) RunuX
             ELF constant-time gate, compiled `--release` native Rust dudect Welch t-test harness
             (with planted-leak negative control & `cross_silicon_proven: false`), and
             `pqc-mlkem-apple-silicon-dmp-advisory` TP/FP self-check.
  - Wave 5D: Offline break-glass crypto-agility drills (`ecdlp-break`, `bn254-break`,
             `p256-ca-distrust`), sealed Threat Feed v1 authenticity + unsigned v2 schema check,
             and HiveMind `jepa-SecLM` v4 SHA-256 seal, anti-LLM-as-Judge, de-anonymization
             canaries & `rustc` compilation verification.

Zero paid APIs, zero external network access required. Exits 0 iff every gate passes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
SCRIPTS_DIR = ROOT / "scripts"
for _p in (SRC_DIR, SCRIPTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ci_lean4_spec_comparator as LEAN_COMP  # noqa: E402
import ci_runux_multi_isa_ct_gate as MICT  # noqa: E402
from socrate_crypto import ai_math_risk as AMR  # noqa: E402
from socrate_crypto import ai_math_signals as AMS  # noqa: E402
from socrate_crypto import crypto_agility_drill as DRILL  # noqa: E402
from socrate_crypto.curves import CURVE_CATALOG  # noqa: E402
from socrate_crypto import jepa_seclm_v4 as J4  # noqa: E402
from socrate_crypto import mini_cirg as MC  # noqa: E402
from socrate_crypto import risk_engine as RE  # noqa: E402
from socrate_crypto import threat_feed as TF  # noqa: E402
from socrate_crypto.rules.ai_crypto_supplychain import AI_CRYPTO_SUPPLYCHAIN_RULE_ID  # noqa: E402
from socrate_crypto.rules.apple_silicon_dmp import APPLE_SILICON_DMP_RULE_ID  # noqa: E402
from socrate_crypto.tls_pki_auditor import audit_config_directory  # noqa: E402

RUNUX_MANIFEST = ROOT / "patches" / "wave3" / "runux_kernel" / "Cargo.toml"
ARTIFACTS_DIR = ROOT / "artifacts" / "jepa_seclm"


def _run_wave_5a() -> Dict[str, Any]:
    errors: List[str] = []
    signals = AMR.get_ai_math_claim_signals()
    if len(signals) < 7:
        errors.append(f"Expected >= 7 AI-math signals, got {len(signals)}")
    for sig in signals:
        if sig.get("direct_break_risk") != 0.0:
            errors.append(f"Unexpected non-zero direct_break_risk on {sig.get('signal_id')}")

    # M4 isolation baseline before invoking crossover sensitivity engine
    p256_before = RE.assess_curve(CURVE_CATALOG["P-256"])
    secp_before = RE.assess_curve(CURVE_CATALOG["secp256k1"])

    zhang = AMS.compute_asymptotic_crossover(alpha=0.5, c=math.sqrt(12.0))
    stress = AMS.compute_asymptotic_crossover(alpha=0.5, c=2.0)
    if zhang["verdict"] != "ASYMPTOTIC_ONLY_SLOWER_THAN_RHO_AT_256":
        errors.append(f"Unexpected Zhang crossover verdict: {zhang['verdict']}")
    if not zhang["isolated_from_risk_engine"] or not stress["isolated_from_risk_engine"]:
        errors.append("Crossover reports must declare isolated_from_risk_engine=True")

    lattice_gap = AMS.compute_lattice_threshold_gap(2**29, deployed_n=256)
    if lattice_gap["practical_break_at_deployed_n"]:
        errors.append("Galactic lattice bound 2^29 must not report practical break at n=256")
    if lattice_gap["log2_factor_above_deployed"] < 20.0:
        errors.append(f"Expected log2 lattice gap >= 20, got {lattice_gap['log2_factor_above_deployed']}")

    # M4 isolation check: assess_curve bit-for-bit unchanged
    p256_after = RE.assess_curve(CURVE_CATALOG["P-256"])
    secp_after = RE.assess_curve(CURVE_CATALOG["secp256k1"])
    m4_isolated = (p256_after == p256_before) and (secp_after == secp_before)
    if not m4_isolated:
        errors.append("M4 epistemic isolation violated: risk_engine.assess_curve mutated")

    return {
        "passed": len(errors) == 0,
        "signals_count": len(signals),
        "zhang_crossover_bits": zhang["crossover_below_pollard_rho_bits"],
        "zhang_verdict": zhang["verdict"],
        "stress_c2_crossover_bits": stress["crossover_below_pollard_rho_bits"],
        "stress_c2_p384_marginal_gain_bits": stress["p384_marginal_gain_over_256_bits"],
        "lattice_gap_log2": lattice_gap["log2_factor_above_deployed"],
        "m4_isolation_verified": m4_isolated,
        "errors": errors,
    }


def _run_wave_5b(*, require_lean: bool) -> Dict[str, Any]:
    errors: List[str] = []
    comp = LEAN_COMP.run_comparator(
        ROOT / "lean",
        ROOT / "lean" / "specs" / "CryptoShieldSpecs.lean",
        require_lean=require_lean,
    )
    if not comp["passed"]:
        errors.extend(comp.get("errors", ["Lean spec comparator failed"]))

    # TP / FP self-check for supplychain-unverified-ai-crypto-dep
    with tempfile.TemporaryDirectory(prefix="p5_sc_") as td:
        root_tmp = Path(td)
        bad_dir = root_tmp / "bad"
        clean_dir = root_tmp / "clean"
        bad_dir.mkdir()
        clean_dir.mkdir()
        (bad_dir / "Cargo.toml").write_text(
            '[dependencies]\nfastpq = { git = "https://github.com/anthropics/crypto-notes" }\n',
            encoding="utf-8",
        )
        (clean_dir / "Cargo.toml").write_text(
            '[dependencies]\nml-kem = "0.2"\naws-lc-rs = "1.12"\n',
            encoding="utf-8",
        )
        bad_hits = [
            f for f in audit_config_directory(bad_dir)["findings"]
            if f["rule_id"] == AI_CRYPTO_SUPPLYCHAIN_RULE_ID
        ]
        clean_hits = [
            f for f in audit_config_directory(clean_dir)["findings"]
            if f["rule_id"] == AI_CRYPTO_SUPPLYCHAIN_RULE_ID
        ]
    if len(bad_hits) != 1 or len(clean_hits) != 0:
        errors.append(f"Supply-chain rule self-check failed: tp={len(bad_hits)} fp={len(clean_hits)}")

    return {
        "passed": len(errors) == 0,
        "spec_line_count": comp.get("spec_line_count"),
        "proof_files_checked": comp.get("proof_files_checked"),
        "lean_kernel_check": comp.get("lean_kernel_check"),
        "supplychain_rule_selfcheck": {"tp": len(bad_hits), "fp": len(clean_hits)},
        "errors": errors,
    }


def _run_wave_5c(
    *,
    opt_levels: List[str],
    require_aarch64: bool,
    dudect_samples: int,
    dudect_kem_samples: int,
) -> Dict[str, Any]:
    errors: List[str] = []
    ct_gate = MICT.run_multi_isa_ct_gate(opt_levels, require_aarch64=require_aarch64)
    if not ct_gate["passed"]:
        errors.extend(ct_gate.get("errors", ["Multi-ISA CT gate failed"]))

    # Native Rust dudect harness piped into mini_cirg.detect_timing_leakage_welch
    dudect_report: Dict[str, Any] = {"ran": False, "cross_silicon_proven": False}
    cargo = shutil.which("cargo")
    if cargo:
        with tempfile.TemporaryDirectory(prefix="p5_dudect_") as td:
            env = dict(os.environ)
            env["CARGO_TARGET_DIR"] = td
            proc = subprocess.run(
                [
                    cargo,
                    "run",
                    "--release",
                    "--quiet",
                    "--example",
                    "runux_dudect_bench",
                    "--manifest-path",
                    str(RUNUX_MANIFEST),
                    "--",
                    str(dudect_samples),
                    str(dudect_kem_samples),
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
        if proc.returncode != 0:
            errors.append(f"runux_dudect_bench failed: {proc.stderr[-500:]}")
        else:
            payload = json.loads(proc.stdout)
            welch_results: Dict[str, Any] = {}
            for name in ("ct_eq", "chacha20_poly1305_open", "mlkem768_decaps"):
                b = payload["benches"][name]
                w = MC.detect_timing_leakage_welch(
                    b["class_a_ns"],
                    b["class_b_ns"],
                    threshold=MC.DUDECT_STRICT_T_THRESHOLD,
                )
                welch_results[name] = {
                    "verdict": w["verdict"],
                    "t_statistic": round(float(w["t_statistic"]), 4),
                    "samples_a": w["samples_a"],
                    "samples_b": w["samples_b"],
                }
            # Deterministic planted-leak negative control MUST be detected
            neg_ctrl = MC.detect_timing_leakage_welch(
                [100.0 + (i % 3) for i in range(60)],
                [160.0 + (i % 3) for i in range(60)],
                threshold=MC.DUDECT_STRICT_T_THRESHOLD,
            )
            if neg_ctrl["verdict"] != "FAIL_TIMING_LEAK":
                errors.append(f"Planted timing-leak negative control failed: {neg_ctrl}")
            dudect_report = {
                "ran": True,
                "cross_silicon_proven": False,
                "benches": welch_results,
                "planted_leak_neg_control_detected": neg_ctrl["verdict"] == "FAIL_TIMING_LEAK",
            }
    else:
        errors.append("cargo not installed for runux_dudect_bench")

    # Apple Silicon DMP rule TP / FP self-check
    with tempfile.TemporaryDirectory(prefix="p5_dmp_") as td:
        root_tmp = Path(td)
        unmit = root_tmp / "unmit"
        mit = root_tmp / "mit"
        unmit.mkdir()
        mit.mkdir()
        (unmit / "ci.yml").write_text(
            "runner: macos-15\ntarget: aarch64-apple-darwin\ntls_groups: X25519MLKEM768\n",
            encoding="utf-8",
        )
        (mit / "ci.yml").write_text(
            "runner: macos-15\ncrypto_provider: apple-cryptokit\ntls_groups: X25519MLKEM768\n",
            encoding="utf-8",
        )
        tp_hits = [
            f for f in audit_config_directory(unmit)["findings"]
            if f["rule_id"] == APPLE_SILICON_DMP_RULE_ID
        ]
        fp_hits = [
            f for f in audit_config_directory(mit)["findings"]
            if f["rule_id"] == APPLE_SILICON_DMP_RULE_ID
        ]
    if len(tp_hits) != 1 or len(fp_hits) != 0:
        errors.append(f"Apple Silicon DMP self-check failed: tp={len(tp_hits)} fp={len(fp_hits)}")

    return {
        "passed": len(errors) == 0,
        "cross_silicon_proven": False,
        "x86_64_opt_levels": [
            {
                "opt_level": r.get("opt_level"),
                "passed": r.get("passed"),
                "instructions_scanned": r.get("instructions_scanned"),
                "float_hits": r.get("float_hits"),
                "cmov_mem_hits": r.get("cmov_mem_hits"),
            }
            for r in ct_gate.get("x86_64_results", [])
        ],
        "aarch64_result": {
            "aarch64_cross_checked": ct_gate.get("aarch64_result", {}).get("aarch64_cross_checked", False),
            "passed": ct_gate.get("aarch64_result", {}).get("passed"),
            "instructions_scanned": ct_gate.get("aarch64_result", {}).get("instructions_scanned"),
        },
        "native_dudect": dudect_report,
        "apple_dmp_rule_selfcheck": {"tp": len(tp_hits), "fp": len(fp_hits)},
        "errors": errors,
    }


def _run_wave_5d(*, verify_rustc: bool) -> Dict[str, Any]:
    errors: List[str] = []
    # 1. Break-glass drill across all 3 scenarios
    sample_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "cryptographic-asset", "name": "NIST-P256", "bom-ref": "a1", "cryptoProperties": {"assetType": "algorithm"}},
            {"type": "cryptographic-asset", "name": "BN254", "bom-ref": "a2", "cryptoProperties": {"assetType": "algorithm"}},
            {"type": "cryptographic-asset", "name": "X25519MLKEM768", "bom-ref": "a3", "cryptoProperties": {"assetType": "protocol"}},
            {"type": "cryptographic-asset", "name": "SLH-DSA-256", "bom-ref": "a4", "cryptoProperties": {"assetType": "algorithm"}},
            {"type": "cryptographic-asset", "name": "AES-256-GCM-SIV", "bom-ref": "a5", "cryptoProperties": {"assetType": "algorithm"}},
        ],
    }
    drill_summary: Dict[str, Any] = {}
    for scenario, exp_blast in (("ecdlp-break", 2), ("bn254-break", 1), ("p256-ca-distrust", 1)):
        rep = DRILL.run_crypto_agility_drill(sample_cbom, scenario=scenario)
        drill_summary[scenario] = {
            "blast_radius_count": rep["blast_radius_count"],
            "readiness_score_pct": rep["readiness_score_pct"],
            "guardrails_count": len(rep["non_lockout_guardrails"]),
        }
        if rep["blast_radius_count"] != exp_blast or len(rep["non_lockout_guardrails"]) < 3:
            errors.append(f"Drill scenario {scenario} mismatch: {rep}")

    # 2. Sealed Threat Feed v1 & unsigned v2 schema check
    v1_doc = json.loads((ROOT / "feeds" / "cryptoshield_threat_feed_v1.json").read_text(encoding="utf-8"))
    v1_res = TF.verify_threat_feed(v1_doc)
    v2_schema = json.loads((ROOT / "feeds" / "proposals" / "cryptoshield_threat_feed_v2_schema.json").read_text(encoding="utf-8"))
    if not v1_res.get("verified") or not v1_res.get("signature_authenticated"):
        errors.append(f"Sealed Threat Feed v1 failed verification: {v1_res}")
    if v2_schema.get("status") != "UNSIGNED_DRAFT_SCHEMA_PROPOSAL":
        errors.append("Threat Feed v2 schema must remain UNSIGNED_DRAFT_SCHEMA_PROPOSAL")

    # 3. jepa-SecLM v4 dataset seal + anti-confound + anti-LLM-as-Judge + rustc
    has_rustc = verify_rustc and (shutil.which("rustc") is not None)
    ds = J4.build_jepa_seclm_pqc_dataset_v4(verify_rustc=has_rustc)
    audits = ds["audits"]
    v4_jsonl = ARTIFACTS_DIR / "pqc_rust_jepa_seclm_v4.jsonl"
    v4_seal_path = ARTIFACTS_DIR / "pqc_rust_jepa_seclm_v4.sha256.json"
    if not v4_jsonl.is_file() or not v4_seal_path.is_file():
        errors.append("Missing committed jepa-SecLM v4 artifact files")
        seal_ok = False
    else:
        seal = json.loads(v4_seal_path.read_text(encoding="utf-8"))
        actual_sha = hashlib.sha256(v4_jsonl.read_bytes()).hexdigest()
        seal_ok = (actual_sha == seal["file_sha256"]) and (ds["candidate_set_sha256"] == seal["candidate_set_sha256"])
        if not seal_ok:
            errors.append("jepa-SecLM v4 SHA-256 seal mismatch")

    for check_key in ("zero_comments", "length_deconfounded", "zero_leakage_dedup_ok", "disjoint_splits"):
        if not audits.get(check_key):
            errors.append(f"jepa-SecLM v4 audit failed: {check_key}")
    if not audits["oracle_no_llm_judge"]["passed"] or not audits["deanonymization_canary"]["passed"]:
        errors.append("jepa-SecLM v4 anti-LLM-judge or deanonymization canary failed")
    if verify_rustc:
        rc_info = audits.get("rustc_compile", {})
        if not rc_info.get("all_compiled") or rc_info.get("compiled_ok") != 64:
            errors.append(f"jepa-SecLM v4 rustc compile failed: {rc_info}")

    return {
        "passed": len(errors) == 0,
        "drill_scenarios": drill_summary,
        "threat_feed_v1_verified": bool(v1_res.get("verified") and v1_res.get("signature_authenticated")),
        "threat_feed_v2_draft_schema_ok": v2_schema.get("status") == "UNSIGNED_DRAFT_SCHEMA_PROPOSAL",
        "jepa_seclm_v4": {
            "seal_verified": seal_ok,
            "candidates": ds["candidates"]["n"],
            "length_auroc": audits["length_auroc"],
            "max_test_train_jaccard": audits["max_test_train_jaccard"],
            "oracle_no_llm_judge": audits["oracle_no_llm_judge"]["passed"],
            "deanonymization_canary": audits["deanonymization_canary"]["passed"],
            "rustc_compiled_ok": audits.get("rustc_compile", {}).get("compiled_ok"),
        },
        "errors": errors,
    }


def render_loop_markdown(report: Dict[str, Any]) -> str:
    status_badge = "PASS" if report["all_gates_passed"] else "FAIL"
    w5a = report["waves"]["wave_5a"]
    w5b = report["waves"]["wave_5b"]
    w5c = report["waves"]["wave_5c"]
    w5d = report["waves"]["wave_5d"]
    lines = [
        f"# CryptoShield Phase 5 (`v2.29.0`) AI-Math Evolution Loop — **{status_badge}**",
        "",
        f"- **Generated (UTC):** `{report['generated_utc']}`",
        f"- **All Gates Passed:** `{report['all_gates_passed']}`",
        "",
        "| Wave | Gate | Status | Key Metrics |",
        "| :--- | :--- | :---: | :--- |",
        (
            f"| **5A** | AI-Math Signals, Crossover & M4 Isolation | "
            f"{'PASS' if w5a['passed'] else 'FAIL'} | "
            f"`{w5a['signals_count']}` signals (`direct_break_risk=0.0`), "
            f"Zhang crossover `{w5a['zhang_crossover_bits']}`b, "
            f"lattice gap `2^{w5a['lattice_gap_log2']}` |"
        ),
        (
            f"| **5B** | Lean 4 Spec Comparator & AI-Crypto Supply-Chain Rule | "
            f"{'PASS' if w5b['passed'] else 'FAIL'} | "
            f"Spec `{w5b['spec_line_count']}` lines, `{w5b['proof_files_checked']}` proofs checked, "
            f"Lean kernel `{w5b['lean_kernel_check'].get('compiled')}`, "
            f"rule TP=`{w5b['supplychain_rule_selfcheck']['tp']}` FP=`{w5b['supplychain_rule_selfcheck']['fp']}` |"
        ),
        (
            f"| **5C** | Multi-Opt/Multi-ISA ELF CT, Native Dudect & Apple DMP | "
            f"{'PASS' if w5c['passed'] else 'FAIL'} | "
            f"`{len(w5c['x86_64_opt_levels'])}` x86_64 opt-levels (0 float/cmov-mem), "
            f"aarch64 live=`{w5c['aarch64_result']['aarch64_cross_checked']}`, "
            f"`cross_silicon_proven={w5c['cross_silicon_proven']}` |"
        ),
        (
            f"| **5D** | Break-Glass Drill, Feed v1/v2 & `jepa-SecLM` v4 | "
            f"{'PASS' if w5d['passed'] else 'FAIL'} | "
            f"3 drill scenarios OK, v1 seal=`{w5d['threat_feed_v1_verified']}`, "
            f"v4 `length_auroc={w5d['jepa_seclm_v4']['length_auroc']}`, "
            f"`rustc={w5d['jepa_seclm_v4']['rustc_compiled_ok']}/64` |"
        ),
        "",
    ]
    all_errors = [
        f"{k}: {err}"
        for k, w in report["waves"].items()
        for err in w.get("errors", [])
    ]
    if all_errors:
        lines.append("## Failures")
        lines.append("")
        for e in all_errors:
            lines.append(f"- {e}")
        lines.append("")
    return "\n".join(lines)


def run_phase5_loop(
    *,
    require_lean: bool = False,
    require_aarch64: bool = False,
    opt_levels: List[str] | None = None,
    dudect_samples: int = 400,
    dudect_kem_samples: int = 60,
    verify_rustc: bool = True,
) -> Dict[str, Any]:
    levels = opt_levels or ["2", "3", "s"]
    w5a = _run_wave_5a()
    w5b = _run_wave_5b(require_lean=require_lean)
    w5c = _run_wave_5c(
        opt_levels=levels,
        require_aarch64=require_aarch64,
        dudect_samples=dudect_samples,
        dudect_kem_samples=dudect_kem_samples,
    )
    w5d = _run_wave_5d(verify_rustc=verify_rustc)
    waves = {
        "wave_5a": w5a,
        "wave_5b": w5b,
        "wave_5c": w5c,
        "wave_5d": w5d,
    }
    return {
        "schema": "socrateai.phase5_evolution_loop/v1",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "all_gates_passed": all(w["passed"] for w in waves.values()),
        "waves": waves,
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run unified Phase 5 (v2.29.0) evolution & verification loop.")
    ap.add_argument("--require-lean", action="store_true", help="Fail closed if Lean 4 binary is unavailable.")
    ap.add_argument("--require-aarch64", action="store_true", help="Fail closed if aarch64 cross-CT is unavailable.")
    ap.add_argument("--opt-levels", default="2,3,s", help="Comma-separated Rust opt levels (default: 2,3,s).")
    ap.add_argument("--dudect-samples", type=int, default=400, help="Interleaved samples for ct_eq & AEAD dudect.")
    ap.add_argument("--dudect-kem-samples", type=int, default=60, help="Interleaved samples for ML-KEM-768 decaps dudect.")
    ap.add_argument("--skip-rustc", action="store_true", help="Skip rustc check on jepa-SecLM v4 (not recommended).")
    ap.add_argument("--out-json", type=Path, default=None, help="Optional JSON report path.")
    ap.add_argument("--out-md", type=Path, default=None, help="Optional Markdown summary path.")
    args = ap.parse_args(argv)

    levels = [tok.strip() for tok in str(args.opt_levels).split(",") if tok.strip()]
    report = run_phase5_loop(
        require_lean=args.require_lean,
        require_aarch64=args.require_aarch64,
        opt_levels=levels,
        dudect_samples=args.dudect_samples,
        dudect_kem_samples=args.dudect_kem_samples,
        verify_rustc=not args.skip_rustc,
    )
    js_text = json.dumps(report, indent=2) + "\n"
    md_text = render_loop_markdown(report)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(js_text, encoding="utf-8")
    else:
        print(js_text, end="")

    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md_text, encoding="utf-8")

    return 0 if report["all_gates_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())

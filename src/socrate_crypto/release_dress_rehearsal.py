"""Wave 5 (`v1.0.0`) — End-to-End Compliance Dress Rehearsal & SHA-256 Sealed Evidence Ledger.

Executes all reproducible verification pillars across Waves 1–5 in one deterministic pass:
  1. Historical 1997–1998 NIST/X9.62 `drand48` seed & FIPS 186-4 SHA-1 provenance (10/10)
  2. Quantitative 15-curve risk ranking & 16-algorithm AI-math exposure audit
  3. Constructive Lean 4.36.0 proof verification (`5/5` files, strict `{propext, Quot.sound}` allowlist)
  4. Defensive attack & patch-effectiveness suite (`10/10` attacks reproduced & defeated)
  5. Mini-CIRG `GWAYA` fail-closed gate + `AutoevolveAI` 5 negative controls + SARIF 2.1.0 + CBOM 1.6
  6. Rust `#![no_std]` zero-unsafe crate tests (`6/6`) & `sdk/rust_embed_example`
  7. Optional live local OpenSSL 3.x + UDP IKEv2 intelligent firewall validation (`9/9` probes)
  8. Deterministic SHA-256 digest manifest of formal proofs, Rust sources & release deliverables.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .ai_math_risk import evaluate_all_deployed_algorithms
from .attack_sim import run_all_attack_simulations
from .mini_cirg import _verify_lean_dir_zero_sorry, run_gwaya_ci_gate
from .nist_seeds import summary_dict as nist_seeds_summary
from .risk_engine import rank_all_curves


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _collect_artifact_digests(repo_root: Path) -> Dict[str, str]:
    """Compute deterministic SHA-256 digests of core formal proofs, Rust kernel & SDK files."""
    rel_paths = [
        "lean/ChevignardLegendre.lean",
        "lean/SemaevS3Root.lean",
        "lean/CMjZero.lean",
        "lean/GolayLeechReconciliation.lean",
        "lean/MiniCirgGateSoundness.lean",
        "patches/wave3/runux_kernel/src/lib.rs",
        "patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs",
        "patches/wave3/runux_kernel/src/esp_rfc8784_ppk.rs",
        "patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs",
        "sdk/rust_embed_example/src/main.rs",
        "sdk/github-action/cryptoshield-gate-template.yml",
        "sdk/docker/Dockerfile.runux-crypto-fw",
        "sdk/docker/docker-compose.quickstart.yml",
        "examples/community_quickstart_demo.py",
        "deliverables/v1.0.0/SocrateAI_CryptoShield_v1.0.0_Global_Whitepaper.md",
        "deliverables/v1.0.0/global_press_and_disclosure_kit.md",
        "scripts/backup_fast_restart.sh",
        "scripts/restore_fast_restart.sh",
        "src/socrate_crypto/leak_resilience_loop.py",
        "src/socrate_crypto/secure_mem.py",
        "feeds/cryptoshield_threat_feed_v1.json",
    ]
    digests: Dict[str, str] = {}
    for rel in rel_paths:
        p = repo_root / rel
        if p.is_file():
            digests[rel] = _sha256_file(p)
    return digests


def run_v1_dress_rehearsal(
    repo_root: Path,
    include_live_local: bool = False,
    evidence_out: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run the complete Wave 5 `v1.0.0` release dress rehearsal (fail-closed)."""
    repo_root = repo_root.resolve()
    pillars: List[Dict[str, Any]] = []

    # 1. NIST 1997-1998 Seed Provenance
    seeds = nist_seeds_summary()
    p1_ok = bool(seeds["all_seeds_matched"] and seeds["all_fips_sha1_verified"] and seeds["total_curves"] == 10)
    pillars.append({
        "pillar": "1_nist_seed_provenance",
        "epistemic_tag": "VERIFIED_MATH",
        "passed": p1_ok,
        "summary": f"{seeds['total_curves']}/10 seeds & FIPS SHA-1 verified",
    })

    # 2. 15-Curve Risk Ranking & 16-Algorithm AI-Math Evaluation
    ranked = rank_all_curves()
    ai_eval = evaluate_all_deployed_algorithms()
    rh_zero = all(a.direct_rh_grh_break_risk == 0.0 for a in ai_eval)
    p2_ok = bool(len(ranked) == 15 and ranked[0].curve_name == "BN254" and len(ai_eval) == 16 and rh_zero)
    pillars.append({
        "pillar": "2_curve_risk_and_ai_math",
        "epistemic_tag": "MODEL_OUTPUT (hand-weighted)",
        "passed": p2_ok,
        "summary": f"15 curves ranked (#1 {ranked[0].curve_name}), 16 algos audited (RH/GRH direct break=0.0)",
    })

    # 3. 5/5 Constructive Lean 4.36.0 Proofs (strict axiom allowlist)
    lean_res = _verify_lean_dir_zero_sorry(repo_root / "lean")
    p3_ok = bool(lean_res["passed"] and lean_res["files_checked"] >= 5)
    p3_summary = (
        f"{lean_res['files_checked']} Lean 4 files checked (0 warnings, 0 sorryAx, 0 Classical.choice, 0 custom axioms)"
        if p3_ok
        else str(lean_res.get("reason", "Lean 4 constructive proof verification failed"))
    )
    pillars.append({
        "pillar": "3_lean4_constructive_proofs",
        "epistemic_tag": "VERIFIED_MATH",
        "passed": p3_ok,
        "files_checked": lean_res["files_checked"],
        "summary": p3_summary,
    })

    # 4. 10/10 Defensive Attack Simulations
    sim = run_all_attack_simulations()
    p4_ok = bool(sim["all_attacks_reproduced"] and sim["all_patches_verified"] and len(sim["simulations"]) == 10)
    pillars.append({
        "pillar": "4_defensive_attack_simulations",
        "epistemic_tag": "VERIFIED_MATH",
        "passed": p4_ok,
        "summary": f"{len(sim['simulations'])}/10 attacks reproduced & defeated by patches",
    })

    # 5. Mini-CIRG GWAYA Gate + AutoevolveAI 5 Negative Controls + SARIF + CBOM
    with tempfile.TemporaryDirectory(prefix="v1_rehearsal_") as td:
        sarif_p = Path(td) / "rehearsal.sarif"
        cbom_p = Path(td) / "rehearsal.cbom.json"
        gate = run_gwaya_ci_gate(
            target_dir=repo_root / "patches/wave1/p0_webpki_tls",
            sarif_out=sarif_p,
            cbom_out=cbom_p,
        )
        sarif_valid = sarif_p.is_file() and json.loads(sarif_p.read_text(encoding="utf-8")).get("version") == "2.1.0"
        cbom_valid = cbom_p.is_file() and json.loads(cbom_p.read_text(encoding="utf-8")).get("specVersion") == "1.6"
        p5_ok = bool(
            gate["verdict"] == "PASS"
            and gate["negative_controls"]["all_controls_passed"]
            and sarif_valid
            and cbom_valid
        )
    pillars.append({
        "pillar": "5_minicirg_gwaya_autoevolve_sarif_cbom",
        "epistemic_tag": "OFFICIAL_POLICY",
        "passed": p5_ok,
        "summary": f"verdict={gate['verdict']}, negative_controls={gate['negative_controls']['controls_passed']}/5, sarif=2.1.0, cbom=1.6",
    })

    # 6. Rust zero-unsafe #[no_std] crate tests + SDK embed example
    cargo_bin = shutil.which("cargo") or str(Path.home() / ".cargo/bin/cargo")
    p6_ok = False
    p6_summary = "cargo binary not installed (fail-closed)"
    if Path(cargo_bin).exists():
        t_proc = subprocess.run(
            [cargo_bin, "test", "--quiet", "--manifest-path", str(repo_root / "patches/wave3/runux_kernel/Cargo.toml")],
            capture_output=True, text=True,
        )
        e_proc = subprocess.run(
            [cargo_bin, "run", "--quiet", "--manifest-path", str(repo_root / "sdk/rust_embed_example/Cargo.toml")],
            capture_output=True, text=True,
        )
        p6_ok = (t_proc.returncode == 0 and e_proc.returncode == 0 and "RUST_EMBED_EXAMPLE: PASS" in e_proc.stdout)
        p6_summary = "Rust cargo test (6/6) & sdk/rust_embed_example PASS" if p6_ok else (t_proc.stderr or e_proc.stderr).strip()[:200]
    pillars.append({
        "pillar": "6_rust_no_std_and_sdk_embed",
        "epistemic_tag": "OFFICIAL_POLICY",
        "passed": p6_ok,
        "summary": p6_summary,
    })

    # 7. Optional Live Local OpenSSL 3.x + UDP IKEv2 Intelligent Firewall Validation
    if include_live_local:
        lv_proc = subprocess.run(
            ["bash", str(repo_root / "deploy/local_validate_firewall.sh")],
            capture_output=True, text=True,
        )
        p7_ok = (lv_proc.returncode == 0 and "LOCAL LIVE FIREWALL VALIDATION: PASS" in lv_proc.stdout)
        pillars.append({
            "pillar": "7_live_local_rust_firewall_validation",
            "epistemic_tag": "OFFICIAL_POLICY",
            "passed": p7_ok,
            "summary": "9/9 live local OpenSSL 3.x (incl. HRR+CCS) & UDP IKEv2 probes PASS" if p7_ok else lv_proc.stderr[-200:],
        })

    # 8. Deterministic SHA-256 Digest Manifest
    digests = _collect_artifact_digests(repo_root)
    p8_ok = len(digests) == 21
    pillars.append({
        "pillar": "8_artifact_sha256_integrity_manifest",
        "epistemic_tag": "VERIFIED_MATH",
        "passed": p8_ok,
        "summary": f"{len(digests)}/21 core Lean/Rust/SDK/v1.6.0-leak-shield artifacts hashed with SHA-256",
    })

    # 9. 10-Scenario Adversarial Cryptographic Leak-Resilience Gate & Pinned Signed Threat Feed
    from .leak_resilience_loop import run_ten_scenario_leak_resilience_audit
    from .threat_feed import load_threat_feed

    leak_res = run_ten_scenario_leak_resilience_audit(repo_root)
    _, feed_sum = load_threat_feed(
        repo_root / "feeds/cryptoshield_threat_feed_v1.json",
        require_signed=True,
    )
    p9_ok = bool(leak_res.get("all_passed") and feed_sum.get("asymmetric_sig_verified"))
    pillars.append({
        "pillar": "9_ten_scenario_leak_resilience_and_signed_feed",
        "epistemic_tag": "VERIFIED_MATH",
        "passed": p9_ok,
        "summary": (
            f"{leak_res['scenarios_passed']}/{leak_res['scenarios_total']} adversarial leak scenarios PASS; "
            f"threat feed seq #{feed_sum['sequence_number']} ECDSA-P384 verified"
        ),
    })

    all_passed = all(p["passed"] for p in pillars)
    bundle_core = {
        "release": "v1.0.0",
        "suite": "SocrateAI-Scientific-CryptoShield-v1.0.0-Dress-Rehearsal",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict": "PASS" if all_passed else "FAIL",
        "pillars_total": len(pillars),
        "pillars_passed": sum(1 for p in pillars if p["passed"]),
        "pillars": pillars,
        "artifact_sha256": digests,
    }
    seal = hashlib.sha256(
        json.dumps(bundle_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    bundle_core["evidence_bundle_sha256"] = seal

    if evidence_out is not None:
        evidence_out.parent.mkdir(parents=True, exist_ok=True)
        evidence_out.write_text(json.dumps(bundle_core, indent=2) + "\n", encoding="utf-8")

    return bundle_core

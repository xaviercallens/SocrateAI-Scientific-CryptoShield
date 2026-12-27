"""Unified CLI for SocrateAI Scientific Cryptography.

Subcommands:
  verify-seeds     Reproduce 1997-1998 POSIX drand48 NIST/X9.62 curve seeds & SHA-1 checks.
  rank-curves      Rank all 15 cataloged elliptic curves by optimization & decryption risk.
  simulate-math    Run peer-reviewed mathematical simulations (Legendre compression, Semaev S_3,
                   Grobner scaling, STNFS Twisted Towers, Regev/Ekera-Gartner curve profiles).
  audit-pki        Audit X.509 PEM chains and/or config directories against NSA PP-26-4956,
                   CNSA 2.0, NIST IR 8547, RFC 10024, and Chrome 164 (Mar 15, 2027).
  generate-report  Generate complete reproducible Markdown + JSON reports in reports/.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path
from typing import List, Optional

from .ai_math_risk import ai_math_markdown_report, evaluate_all_deployed_algorithms
from .attack_sim import run_all_attack_simulations
from .bn254_migration import audit_bn254_directory
from .cbom import _iter_certificate_sources, build_cyclonedx_cbom
from .classical_models import (
    grobner_basis_pdp_scaling,
    simulate_semaev_s3_toy_curve,
)
from .curves import CURVE_CATALOG
from .crowd_intel import (
    DEFAULT_COMMUNITY_REPO,
    aggregate_crowd_reports_into_feed,
    build_github_issue_share_bundle,
    build_sanitized_attack_report,
    submit_report_to_github_issue,
)
from .doctor import (
    DEFAULT_TCP_PORTS,
    DEFAULT_UDP_PORTS,
    format_doctor_text,
    parse_port_csv,
    run_environment_doctor,
    sanitize_doctor_text,
)
from .drift_issues import plan_drift_issues_from_files
from .industry_plan_b import (
    audit_live_tls_endpoint,
    generate_industry_plan_b_kit,
    generate_industry_remediation_plan,
)
from .jepa_sec_gwaya import (
    JepaSecTinyEngine,
    build_default_jepa_sec_weights,
    list_open_weights_models,
)
from .lattice_reconciliation import benchmark_e8_and_golay_reconciliation
from .mini_cirg import analyze_firewall_telemetry_anomalies, run_gwaya_ci_gate, scan_amcp_fleet
from .nist_seeds import summary_dict as nist_seeds_summary
from .oci_cert_auditor import audit_oci_image_cert_store
from .patch_kit import generate_patch_kit, generate_wave2_patch_kit
from .release_dress_rehearsal import run_v1_dress_rehearsal
from .pqc_complexity_loop import (
    render_complexity_loop_markdown,
    run_full_complexity_loop,
)
from .pqc_keylength_sweep import (
    render_keylength_sweep_markdown,
    run_full_keylength_sweep,
)
from .pqc_quantum_resistance import (
    render_pqc_resistance_markdown,
    run_full_pqc_resistance_suite,
)
from .quantum_models import (
    GIDNEY_2025_RSA2048_REFERENCE,
    estimate_chevignard_2026,
    estimate_google_qai_2026,
    estimate_regev_curve_extension,
    verify_legendre_compression_invariant,
)
from .risk_engine import rank_all_curves, to_markdown_table
from .runux_policy import generate_wave3_patch_kit
from .secp256k1_custody import (
    audit_btc_output_descriptors_file,
    audit_eip712_file,
    audit_secp256k1_custody_file,
)
from .secure_mem import ZeroizingSecretBuf, disable_core_dumps
from .shield_gui import create_shield_http_server
from .siem_governance import (
    atomic_write_text,
    diff_cbom_governance_files,
    evaluate_cbom_governance_file,
    export_findings_to_cef,
    export_findings_to_ocsf,
    export_findings_to_sarif,
    export_plan_to_prometheus,
)
from .standard_matcher import (
    match_cbom_to_plan_b,
    match_standard_algorithm,
    propose_standard_migration_matrix,
    standard_matrix_to_markdown,
)
from .quick_protect import render_quick_protect_markdown, run_quick_protect
from .rule_catalog import list_rule_ids, render_rule_explanation
from ._data import DEFAULT_THREAT_FEED, resolve_data_file
from .threat_feed import (
    MAX_FEED_BYTES,
    apply_threat_feed_update,
    atomic_write_json,
    build_default_threat_feed,
    fetch_and_apply_remote_feed,
    load_threat_feed,
    read_regular_file_bounded,
    read_regular_file_tail_lines,
    strict_json_loads,
)
from .tls_pki_auditor import audit_config_directory, audit_pem_chain
from .user_rex import (
    ALLOWED_REX_CATEGORIES,
    ALLOWED_REX_SEVERITIES,
    DEFAULT_REX_BACKLOG_PATH,
    build_default_rex_backlog,
    load_rex_backlog,
    reject_symlink_components,
    resolve_rex_item,
    save_rex_backlog,
    submit_rex_item,
    triage_rex_backlog,
)


def run_math_simulations() -> dict:
    """Run the toy identity checks (VERIFIED_MATH) and the tagged scaling models."""
    legendre_check = verify_legendre_compression_invariant(p=1009, a=0, b=7)
    semaev_check = simulate_semaev_s3_toy_curve(p=251, a=0, b=7, factor_base_size=16)
    grobner_comparison = {
        "prime_field_256_m3": grobner_basis_pdp_scaling(field_bits=256, m_arity=3, extension_degree_d=1),
        "prime_field_384_m3": grobner_basis_pdp_scaling(field_bits=384, m_arity=3, extension_degree_d=1),
        # 233 is prime, so the only descent is to F_2 (d = 233); d must divide the extension degree.
        "binary_extension_233_m3": grobner_basis_pdp_scaling(field_bits=233, m_arity=3, extension_degree_d=233),
    }
    regev_profiles = [
        asdict(estimate_regev_curve_extension(CURVE_CATALOG[name]))
        for name in ("Curve25519", "secp256k1", "K-233", "P-256", "P-384", "P-521")
    ]
    quantum_benchmarks = [
        {
            "chevignard": asdict(estimate_chevignard_2026(CURVE_CATALOG[name])),
            "google_qai": asdict(estimate_google_qai_2026(CURVE_CATALOG[name])),
        }
        for name in ("P-224", "P-256", "secp256k1", "BLS12-381", "P-384", "P-521")
    ]
    return {
        "chevignard_legendre_verification": legendre_check,
        "semaev_s3_toy_pdp": semaev_check,
        "grobner_basis_scaling": grobner_comparison,
        "regev_ekera_gartner_profiles": regev_profiles,
        "quantum_curve_benchmarks": quantum_benchmarks,
        "gidney_2025_rsa2048_reference": GIDNEY_2025_RSA2048_REFERENCE,
    }


def generate_full_reports(out_dir: Path) -> None:
    """Write deterministic Markdown + JSON research reports into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    seeds = nist_seeds_summary()
    ranked = rank_all_curves()
    sims = run_math_simulations()

    json_payload = {
        "generated_by": "socrate-crypto",
        "nist_seed_provenance": seeds,
        "curve_risk_ranking": [asdict(r) for r in ranked],
        "mathematical_simulations": sims,
    }
    (out_dir / "ecc_risk_matrix.json").write_text(
        json.dumps(json_payload, indent=2) + "\n", encoding="utf-8"
    )

    leg = sims["chevignard_legendre_verification"]
    sem = sims["semaev_s3_toy_pdp"]
    gb_p256 = sims["grobner_basis_scaling"]["prime_field_256_m3"]
    gb_b233 = sims["grobner_basis_scaling"]["binary_extension_233_m3"]

    md_lines = [
        "# SocrateAI Scientific Cryptography — Reproducible ECC Optimization & Decryption-Risk Report",
        "",
        "## 1. Elliptic Curve Optimization & Decryption-Risk Ranking (15 Curves)",
        "",
        to_markdown_table(ranked),
        "",
        "### Top Highest-Risk Curves & Exact Optimization Vectors",
        "",
    ]
    for item in ranked[:6]:
        md_lines.append(
            f"- **#{item.rank} `{item.curve_name}` ({item.risk_tier}, score {item.composite_risk_score:.1f}/100):**"
        )
        for vec in item.optimization_vectors:
            md_lines.append(f"  - {vec}")
        md_lines.append(f"  - *Migration:* {item.recommended_migration}")
    md_lines.extend(
        [
            "",
            "## 2. Bit-for-Bit Verification of 1997–1998 NIST / ANSI X9.62 Curve Seeds (`VERIFIED_MATH`)",
            "",
            f"- Curves verified: **{seeds['total_curves']} / {seeds['total_curves']}**",
            f"- Exact POSIX `srand48`/`drand48` seed match: **{seeds['all_seeds_matched']}**",
            f"- Exact FIPS 186-4 / X9.62 SHA-1 `b^2 * c == -27 (mod p)` verified: **{seeds['all_fips_sha1_verified']}**",
            f"- Interpretation: {seeds['interpretation']}",
            f"- Discovery attribution: {seeds['discovery_attribution']}",
            "",
            "| Curve | Unix Timestamp | UTC Time | Candidate # | Reproduced 160-bit Seed | Match | SHA-1→b |",
            "| :--- | ---: | :--- | ---: | :--- | :---: | :---: |",
        ]
    )
    for rec in seeds["records"]:
        md_lines.append(
            f"| `{rec['curve_name']}` | `{rec['unix_timestamp']}` | {rec['utc_iso']} | "
            f"{rec['candidate_index_1based']} | `{rec['generated_seed_hex']}` | "
            f"{'PASS' if rec['seed_exact_match'] else 'FAIL'} | "
            f"{'PASS' if rec['fips_sha1_b_equation_valid'] else 'FAIL'} |"
        )
    md_lines.extend(
        [
            "",
            "## 3. Toy Identity Checks and Tagged Scaling Models",
            "",
            "### 3.1 Legendre-Symbol Identity Behind Inversion-Free Output Compression (`VERIFIED_MATH`, toy curve)",
            "- Scope: checks the one-line identity `(X/p) = (x/p)` for Jacobian `X = x*Z^2`; this is **not** a verification of `ePrint 2026/280` (`PREPRINT`, unverifiable from public sources at time of review).",
            f"- Curve tested: `{leg['curve']}`, generator `{leg['generator']}`",
            f"- Subgroup points walked: **{leg['subgroup_points_checked']}**; inversions counted in the Jacobian walk: **{leg['inversions_used_in_jacobian_walk']}** (plus {leg['inversions_used_for_affine_reference']} for the affine reference values)",
            f"- Legendre symbol mismatches `(X/p) != (x_affine/p)`: **{leg['legendre_mismatches']}** (`invariant_holds_100_pct = {leg['invariant_holds_100_pct']}`)",
            "",
            "### 3.2 Semaev Summation Polynomial `S_3(x1, x2, x3)` (`VERIFIED_MATH`) & Gröbner-Basis PDP Sketch (`HYPOTHETICAL`)",
            f"- Toy curve tested: `{sem['toy_curve']}` (order {sem['curve_order_incl_infinity']}, factor base |F|={sem['factor_base_size']})",
            f"- Target multiples decomposed via `S_3(x1, x2, x(R)) == 0 (mod p)`: **{sem['s3_decompositions_found']}** / {sem['targets_tested']} tested; group-law verified: **{sem['s3_group_law_verified']}** ({sem['identity_accuracy_pct']:.1f}%)",
            f"- Macaulay / Gröbner sketch (`m=3`, `HYPOTHETICAL` d_reg and barrier terms): prime 256-bit `{gb_p256['regime']}` (~`2^{gb_p256['estimated_total_log2']}`) vs. binary extension 233-bit `{gb_b233['regime']}` (~`2^{gb_b233['estimated_total_log2']}`).",
            "",
            "### 3.3 Regev-Style Profile for Curves (`HYPOTHETICAL`)",
            "",
            "No paper gives a Regev-type depth speedup for ECDLP. `d` reuses Regev's factoring parameterisation (`EXTRAPOLATED`); the depth figure uses unsourced constants (`HYPOTHETICAL`).",
            "",
            "| Curve | Parallel Runs `d` (EXTRAPOLATED) | Lattice Dim `d+1` | Depth Factor vs Shor (HYPOTHETICAL) | Small-Coeff Advantage (HYPOTHETICAL) |",
            "| :--- | ---: | ---: | ---: | :---: |",
        ]
    )
    for prof in sims["regev_ekera_gartner_profiles"]:
        md_lines.append(
            f"| `{prof['curve_name']}` | {prof['parallel_runs_d']} | {prof['lattice_postproc_dim']} | "
            f"{prof['depth_reduction_factor_vs_shor']}x | {prof['small_coeff_arithmetic_advantage']} |"
        )
    (out_dir / "ecc_optimization_risk_report.md").write_text(
        "\n".join(md_lines) + "\n", encoding="utf-8"
    )
    ai_assessments = evaluate_all_deployed_algorithms()
    (out_dir / "ai_math_algorithm_risk_report.md").write_text(
        ai_math_markdown_report(ai_assessments) + "\n", encoding="utf-8"
    )
    (out_dir / "ai_math_algorithm_risk.json").write_text(
        json.dumps([asdict(a) for a in ai_assessments], indent=2) + "\n", encoding="utf-8"
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="socrate-crypto",
        description="SocrateAI Scientific Cryptography: ECC cryptanalysis, seed verification & compliance CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_seeds = sub.add_parser("verify-seeds", help="Verify 1997-1998 drand48 NIST/X9.62 curve seeds.")
    p_seeds.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    p_rank = sub.add_parser("rank-curves", help="Rank elliptic curves by optimization & decryption risk.")
    p_rank.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    p_sim = sub.add_parser("simulate-math", help="Run executable mathematical verifications & scaling models.")
    p_sim.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    p_audit = sub.add_parser("audit-pki", help="Audit PEM cert chain and/or config dir vs NSA PP-26-4956 & Chrome 164.")
    p_audit.add_argument("--pem", type=Path, help="Path to X.509 PEM certificate chain.")
    p_audit.add_argument("--dir", type=Path, help="Path to code/config directory to scan.")
    p_audit.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    p_rep = sub.add_parser("generate-report", help="Generate reproducible Markdown + JSON reports.")
    p_rep.add_argument("--out", type=Path, default=Path("reports"), help="Output directory (default: reports/).")

    p_ai = sub.add_parser(
        "evaluate-ai-math",
        help="Evaluate AI math breakthroughs (Alpoge/Claude RH-GRH & late-2026 disclosures) across top 16 algorithms.",
    )
    p_ai.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    p_kit = sub.add_parser(
        "patch-kit",
        help="Generate Industry Quick-Win Non-PQC Emergency Patch Kit (Plan B P0/P1).",
    )
    p_kit.add_argument("--out", type=Path, default=Path("patches/wave1"), help="Output directory.")

    p_cbom = sub.add_parser(
        "cbom",
        help="Export CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON.",
    )
    p_cbom.add_argument("--dir", type=Path, help="Code/config directory to scan.")
    p_cbom.add_argument("--pem", type=Path, help="X.509 PEM certificate chain to scan.")
    p_cbom.add_argument("--out", type=Path, help="Optional output file path.")

    sub.add_parser(
        "attack-sim",
        help="Run defensive attack & patch-effectiveness simulations (toy fields & self-generated fixtures).",
    )

    p_bn = sub.add_parser(
        "audit-bn254",
        help="Wave 2: Scan contracts/ZK circuits for BN254 (0x06-0x08) exposure & EIP-2537/STARK readiness.",
    )
    p_bn.add_argument("--dir", type=Path, required=True, help="Directory to scan for BN254 exposure.")

    p_cust = sub.add_parser(
        "audit-custody",
        help="Wave 2: Audit offline Bitcoin/Ethereum custody JSON manifest for exposed secp256k1 public keys.",
    )
    p_cust.add_argument("--manifest", type=Path, required=True, help="Path to custody manifest JSON.")

    p_desc = sub.add_parser(
        "custody-descriptors",
        help="Wave B5.2: Audit offline Bitcoin BIP-380 output descriptors (JSON or text) for checksum, xprv leak, and PQ custody risk.",
    )
    p_desc.add_argument("--file", type=Path, required=True, help="Path to BIP-380 output descriptor file (JSON or text).")

    p_e712 = sub.add_parser(
        "audit-eip712",
        help="Wave B5.4: Audit offline EIP-712 / Permit2 / Safe typed-data JSON payload before hardware-wallet signing.",
    )
    p_e712.add_argument("--file", type=Path, required=True, help="Path to EIP-712 typed-data JSON file.")
    p_e712.add_argument("--max-deadline-seconds", type=int, default=86400, help="Maximum allowed future deadline window in seconds (default 86400).")
    p_e712.add_argument("--allowed-spenders", default=None, help="Optional comma-separated allowlist of checksummed 20-byte spender addresses.")

    p_w2 = sub.add_parser(
        "wave2-patch-kit",
        help="Wave 2: Generate EIP-2537 BLS12-381 verifier, STARK checklist & secp256k1 Commit-Reveal Vault kit.",
    )
    p_w2.add_argument("--out", type=Path, default=Path("patches/wave2"), help="Output directory.")

    p_w3 = sub.add_parser(
        "wave3-patch-kit",
        help="Wave 3: Generate RunuX #[no_std] Rust eBPF PP-26-4956 filter & ESP RFC 8784 PPK crate.",
    )
    p_w3.add_argument("--out", type=Path, default=Path("patches/wave3"), help="Output directory.")

    sub.add_parser(
        "simulate-lattice-recon",
        help="Wave 3: Benchmark E_8 Conway-Sloane Voronoi reconciliation & Golay G_24 [24,12,8] decoding.",
    )

    p_gwaya = sub.add_parser(
        "gwaya-gate",
        help="Wave 4 Mini-CIRG: Fail-closed CI/CD cryptographic release gate with SARIF 2.1.0 & AutoevolveAI negative controls.",
    )
    p_gwaya.add_argument("--dir", type=Path, help="Code/config/contract directory to scan.")
    p_gwaya.add_argument("--pem", type=Path, help="X.509 PEM certificate chain to audit.")
    p_gwaya.add_argument("--custody-manifest", type=Path, help="Offline secp256k1 custody manifest JSON.")
    p_gwaya.add_argument("--sarif-out", type=Path, help="Write OASIS SARIF 2.1.0 JSON for GitHub Code Scanning.")
    p_gwaya.add_argument("--cbom-out", type=Path, help="Write CycloneDX 1.6 CBOM JSON.")

    p_fleet = sub.add_parser(
        "amcp-fleet",
        help="Wave 4 Mini-CIRG: Scan a multi-repo/service fleet JSON manifest with monotone fail-closed verdict.",
    )
    p_fleet.add_argument("--manifest", type=Path, required=True, help="Path to AMCP fleet JSON manifest.")

    p_tel = sub.add_parser(
        "analyze-telemetry",
        help="Wave 4 Mini-CIRG: Detect downgrade sprays & smuggling anomalies in runux-crypto-fw JSONL logs.",
    )
    p_tel.add_argument("--log-file", type=Path, required=True, help="Path to runux-crypto-fw JSONL log file.")

    p_dr = sub.add_parser(
        "dress-rehearsal",
        help="Wave 5 (v1.0.0): Run full end-to-end compliance dress rehearsal & emit SHA-256 sealed evidence JSON.",
    )
    p_dr.add_argument("--repo-root", type=Path, default=Path("."), help="Repository root path.")
    p_dr.add_argument("--include-live-local", action="store_true", help="Include live local Rust firewall OpenSSL/IKEv2 probe.")
    p_dr.add_argument("--out", type=Path, help="Optional path to write sealed evidence JSON.")

    p_ind_kit = sub.add_parser(
        "industry-patch-kit",
        help="Plan B (v1.1.0): Generate general-industry drop-in templates (Caddy, HAProxy, Envoy, Apache, K8s, gnark, STARK, Libreswan, WireGuard, Python/Node JWT, step-ssh, Cosign).",
    )
    p_ind_kit.add_argument("--out", type=Path, default=Path("patches/industry_plan_b"), help="Output directory.")

    p_ind_plan = sub.add_parser(
        "industry-plan",
        help="Plan B (v1.1.0): Scan any repository & produce prioritized B1-B5 remediation plan + safe read-only unified diffs.",
    )
    p_ind_plan.add_argument("--dir", type=Path, required=True, help="Target repository/config directory to analyze (read-only).")
    p_ind_plan.add_argument("--custody-manifest", type=Path, help="Optional offline secp256k1 custody manifest JSON.")
    p_ind_plan.add_argument(
        "--ike-version-hint",
        help="Optional strongSwan version hint (e.g. '5.9.13' or '6.0.1'); defaults safely to 5.9 LTS unless >= 6.0 is confirmed.",
    )

    p_ep = sub.add_parser(
        "audit-endpoint",
        help="Plan B (v1.1.0): Read-only audit of an authorized live TLS endpoint & presented CA chain vs Chrome 164 & NSA PP-26-4956.",
    )
    p_ep.add_argument("--host", required=True, help="Authorized target hostname or IP.")
    p_ep.add_argument("--port", type=int, default=443, help="TLS port (default: 443).")
    p_ep.add_argument("--servername", help="Optional SNI servername override.")

    p_std = sub.add_parser(
        "match-standards",
        help="Plan B (v1.2.0): Match standard crypto algorithms/OIDs/TLS-IKE-JWS-SSH tokens or CycloneDX CBOMs to Plan B & PQC targets.",
    )
    p_std.add_argument("--query", help="Algorithm name, OID, TLS/IKE hex/group, JWS alg, or SSH token to match.")
    p_std.add_argument("--cbom", type=Path, help="Path to CycloneDX 1.6 CBOM JSON to map against Plan B targets.")
    p_std.add_argument("--workstream", help="Filter Plan B standard matrix by workstream (B1, B2, B3, B4, B5, COMPLIANT).")
    p_std.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    p_gui = sub.add_parser(
        "shield-gui",
        help="Turnkey SME/OSS Web GUI (v1.6.0): Intelligent Firewall Alerts, Plan B Risk Scan, 43-Profile Matcher & Signed Threat Feed.",
    )
    p_gui.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1; non-loopback requires --auth-token-env).")
    p_gui.add_argument("--port", type=int, default=8484, help="HTTP port (default: 8484).")
    p_gui.add_argument("--scan-dir", type=Path, help="Read-only repository/config directory to diagnose inside the GUI.")
    p_gui.add_argument("--telemetry-log", type=Path, help="Path to runux-crypto-fw JSONL telemetry log for live wire alerts.")
    p_gui.add_argument("--feed", type=Path, help="Path to active threat-intelligence feed JSON (read/updated atomically).")
    p_gui.add_argument("--auth-token-env", help="Environment variable holding a >=24-char Bearer token (required off-loopback).")
    p_gui.add_argument("--allowed-hosts", help="Comma-separated extra Host header values permitted for LAN/reverse-proxy access.")
    p_gui.add_argument("--feed-hmac-env", help="Optional environment variable holding >=32-char HMAC-SHA384 feed verification secret.")

    p_feed = sub.add_parser(
        "threat-feed",
        help="Updatable Threat-Intel Feed (v1.6.0): Verify (pinned ECDSA-P384 / HMAC), apply, fetch (HTTPS SSRF-hardened), or export CryptoShield threat feeds.",
    )
    p_feed.add_argument(
        "--feed",
        type=Path,
        default=None,
        help=(
            "Active threat-feed JSON path (default: feeds/cryptoshield_threat_feed_v1.json in the working directory; "
            "for reads, the copy shipped with the package when that file is absent)."
        ),
    )
    p_feed.add_argument("--verify", action="store_true", help="Verify schema, SHA-256 digest, asymmetric signature & epistemic tags of --feed.")
    p_feed.add_argument("--require-signed", action="store_true", help="Kept for compatibility: a valid pinned ECDSA-P384 signature or HMAC-SHA384 is now required by default.")
    p_feed.add_argument("--allow-unsigned", action="store_true", help="Lab use only: accept a feed that carries only a self-computed SHA-256 (no signature).")
    p_feed.add_argument("--allow-legacy-no-expiry", action="store_true", help="Accept applying a feed that has no signed expires_utc (schema 1.0 feeds signed before expiry existed).")
    p_feed.add_argument("--trusted-keys-file", type=Path, help="JSON object {key_id: P-384 public key PEM} replacing the built-in pinned feed key set.")
    p_feed.add_argument("--revoked-key-id", action="append", default=[], help="Feed signer key id to reject (repeatable).")
    p_feed.add_argument("--apply", type=Path, help="Verify and atomically apply a local threat-feed JSON update onto --feed.")
    p_feed.add_argument("--fetch-url", help="Fetch an HTTPS threat-feed JSON (SSRF-hardened, no redirects) and apply onto --feed.")
    p_feed.add_argument("--export-default", type=Path, help="Write the built-in sealed default threat feed JSON to a file.")
    p_feed.add_argument("--feed-hmac-env", help="Optional environment variable holding >=32-char HMAC-SHA384 feed verification secret.")

    p_leak = sub.add_parser(
        "leak-audit",
        help="Closed-Loop 10-Scenario Adversarial Cryptographic Leak-Resilience Gate (v1.6.0-leak-shield).",
    )
    p_leak.add_argument("--repo-root", type=Path, default=Path("."), help="Repository root path (default: current directory).")
    p_leak.add_argument("--strict", action="store_true", help="Fail closed (exit 1) unless all 10 leak-resilience scenarios pass.")
    p_leak.add_argument("--json", action="store_true", help="Output machine-readable JSON (default format).")

    p_jepa = sub.add_parser(
        "jepa-sec",
        help="Open-Weights JEPA-Sec & JEPA-SecLM Edge AI: Score firewall telemetry, list open-weights profiles, or run offline zero-GPU CPU code inference (`cpu-native` P0 scorer / `ollama-cpu` GGUF).",
    )
    p_jepa.add_argument("--models", action="store_true", help="List the lightweight open-weights GWAYA / JEPA-Sec model profiles.")
    p_jepa.add_argument("--mode", help="Optional filter for --models (DEFENSE, ANALYSIS, ANALYSIS_AND_DEFENSE, ADAPTATION).")
    p_jepa.add_argument("--telemetry-log", type=Path, help="Path to runux-crypto-fw JSONL telemetry log to score with JEPA-Sec.")
    p_jepa.add_argument("--weights", type=Path, help="Optional custom SHA-256-sealed JEPA-Sec open-weights JSON path.")
    p_jepa.add_argument("--export-weights", type=Path, help="Write the default SHA-256-sealed open-weights JSON to a file.")
    p_jepa.add_argument("--file", type=Path, default=None, help="Rust source file (.rs) to score per function on CPU (0 GPU VRAM).")
    p_jepa.add_argument("--dir", type=Path, default=None, help="Directory of Rust files (.rs) to scan on CPU (0 GPU VRAM).")
    p_jepa.add_argument("--eval-heldout", action="store_true", help="Run honest held-out evaluation on the 34 unseen test tasks (136 candidates) + NC1/NC2.")
    p_jepa.add_argument("--backend", choices=["auto", "cpu-native", "ollama-cpu"], default="auto", help="CPU inference backend (default: auto -> local Ollama CPU if installed, else cpu-native).")
    p_jepa.add_argument("--model", type=str, default=None, help="Optional Ollama model tag (e.g. hivemind-jepa-seclm:v4 or hivemind-jepa-seclm:v2).")
    p_jepa.add_argument("--ollama-url", type=str, default="http://127.0.0.1:11434", help="Loopback Ollama URL (non-loopback refused fail-closed).")
    p_jepa.add_argument("--model-json", type=Path, default=None, help="Optional path to sealed jepa_seclm_cpu_model_v1.json weights.")
    p_jepa.add_argument("--fail-below", type=float, default=None, help="Optional CI gate threshold (0..1): exit 1 if mean_security_score (or heldout_auroc) is lower.")
    p_jepa.add_argument("--format", choices=["json", "md"], default="json", help="Output format for code/held-out CPU inference: 'json' (default) or 'md'.")
    p_jepa.add_argument("--out", type=Path, default=None, help="Optional output file path (refuses symlinks fail-closed).")

    p_crowd = sub.add_parser(
        "crowd-report",
        help="CrowdShield Collective Defense (v1.4.0): Generate zero-PII GitHub attack reports or run Byzantine quorum aggregation into the community threat feed.",
    )
    p_crowd.add_argument("--telemetry-log", type=Path, help="Path to runux-crypto-fw JSONL telemetry log to build a zero-PII attack report.")
    p_crowd.add_argument("--out", type=Path, help="Optional output file path for the sanitized AttackReport v1.0 JSON.")
    p_crowd.add_argument("--repo", default=DEFAULT_COMMUNITY_REPO, help="Target GitHub repository slug (owner/repo).")
    p_crowd.add_argument("--reporter-seed-env", help="Optional env var holding a per-node secret reporter seed (random ephemeral if omitted).")
    p_crowd.add_argument("--publish-github-env", help="Optional env var with GitHub token for opt-in Issue submission (requires --confirm-publish).")
    p_crowd.add_argument("--confirm-publish", action="store_true", help="Explicit human confirmation required before any remote GitHub API POST.")
    p_crowd.add_argument("--aggregate", type=Path, help="Directory of community AttackReport JSON files to verify & quorum-aggregate.")
    p_crowd.add_argument("--into-feed", type=Path, default=Path("feeds/cryptoshield_threat_feed_v1.json"), help="Target threat feed JSON for --aggregate.")
    p_crowd.add_argument("--feed-hmac-env", help="Optional environment variable holding >=32-char HMAC-SHA384 feed verification/signing secret.")
    p_crowd.add_argument("--min-quorum", type=int, default=2, help="Minimum distinct GitHub submitters required to promote a crowd alert (default: 2).")
    p_crowd.add_argument("--submitters-json", type=Path, help="JSON object {report file name: GitHub login of the PR author}, produced by the merge workflow from PR provenance.")
    p_crowd.add_argument("--allow-unattributed-reports", action="store_true", help="Local single-operator use only: count self-chosen reporter_anon_id values towards quorum (NOT Sybil-resistant).")
    p_crowd.add_argument("--write-feed", action="store_true", help="Atomically write promoted quorum alerts into --into-feed.")

    p_rex = sub.add_parser(
        "rex",
        help="User Return-of-Experience (REX) Feedback & Hourly Improvement Loop Triage (v2.3.0, zero-PII).",
    )
    p_rex.add_argument("--backlog", type=Path, default=DEFAULT_REX_BACKLOG_PATH, help="REX backlog JSON path (default: reports/user_rex_backlog.json).")
    p_rex.add_argument("--triage", action="store_true", help="Show deterministic priority-ranked OPEN REX items for the hourly loop.")
    p_rex.add_argument("--list", action="store_true", help="List all REX items (OPEN + RESOLVED).")
    p_rex.add_argument("--submit", action="store_true", help="Submit a new zero-PII user Return-of-Experience item.")
    p_rex.add_argument("--category", choices=list(ALLOWED_REX_CATEGORIES), help="REX category for --submit.")
    p_rex.add_argument("--severity", choices=list(ALLOWED_REX_SEVERITIES), default="MEDIUM", help="REX severity for --submit (default: MEDIUM).")
    p_rex.add_argument("--title", help="Short zero-PII REX title (<= 140 chars).")
    p_rex.add_argument("--summary", help="Zero-PII operational REX summary (<= 600 chars).")
    p_rex.add_argument("--environment", default="general-linux-docker", help="Non-PII environment descriptor (e.g. 'Docker / Debian / Nginx').")
    p_rex.add_argument("--workstream", default="B1-B6", help="Target Plan B workstream (default: B1-B6).")
    p_rex.add_argument("--resolve", help="Mark an existing REX-### item as RESOLVED.")
    p_rex.add_argument("--resolution-note", help="Audit resolution note for --resolve (<= 400 chars, zero-PII).")
    p_rex.add_argument("--release-tag", default="", help="Release tag closing the REX item (optional).")
    p_rex.add_argument("--export-default", type=Path, help="Write the seeded default SHA-256-sealed REX backlog JSON to a file.")
    p_rex.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    p_doc = sub.add_parser(
        "doctor",
        help="One-Command Environment Preflight (REX-005): Check Python, OpenSSL ML-KEM, Docker, Rust, local ports, signed threat feed & Plan B kit.",
    )
    p_doc.add_argument("--repo-root", type=Path, default=Path("."), help="Repository root path to inspect (default: current directory).")
    p_doc.add_argument("--feed", type=Path, help="Optional threat-feed JSON path to verify (pinned ECDSA-P384).")
    p_doc.add_argument("--backlog", type=Path, help="Optional REX backlog JSON path to verify (SHA-256).")
    p_doc.add_argument(
        "--ports",
        default=",".join(str(p) for p in DEFAULT_TCP_PORTS),
        help="Comma-separated local loopback TCP ports to probe (default: 8484,8443; pass '' to skip).",
    )
    p_doc.add_argument(
        "--udp-ports",
        default=",".join(str(p) for p in DEFAULT_UDP_PORTS),
        help="Comma-separated local loopback UDP ports to probe (default: 8500; pass '' to skip).",
    )
    p_doc.add_argument("--strict", action="store_true", help="Fail closed (exit 1) unless overall_status == READY (zero WARN/FAIL).")
    p_doc.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    p_siem = sub.add_parser(
        "siem-export",
        help="Plan B Wave B6: Export zero-PII CEF/OCSF/Prometheus alerts or run fail-closed CycloneDX 1.6 CBOM governance gate.",
    )
    p_siem.add_argument("--dir", type=Path, help="Workspace directory to scan for SIEM/Prometheus export.")
    p_siem.add_argument("--cbom", type=Path, help="CycloneDX 1.6 CBOM JSON path for governance gate / Prometheus export.")
    p_siem.add_argument(
        "--format",
        choices=["cef", "ocsf", "sarif", "prometheus", "gate-json"],
        default=None,
        help="Output format (default: gate-json when --gate is set, otherwise cef).",
    )
    p_siem.add_argument("--gate", action="store_true", help="Evaluate fail-closed CBOM governance gate (requires --cbom).")
    p_siem.add_argument("--max-forbidden", type=int, default=0, help="Max allowed FORBIDDEN algorithms (default: 0).")
    p_siem.add_argument("--max-deprecated", type=int, default=0, help="Max allowed DEPRECATED_DEADLINE algorithms (default: 0).")
    p_siem.add_argument("--max-at-risk-hndl", type=int, default=None, help="Optional max allowed AT_RISK_HNDL algorithms.")
    p_siem.add_argument("--min-readiness", type=float, default=0.0, help="Minimum PQC/Interim readiness ratio in [0.0, 1.0].")
    p_siem.add_argument("--allow-unknown", action="store_true", help="Allow unrecognized CBOM algorithms without failing closed.")
    p_siem.add_argument("--allow-empty", action="store_true", help="Allow empty CBOMs (0 crypto assets) without failing closed.")
    p_siem.add_argument("--out", type=Path, help="Optional output file path (refuses symlinks fail-closed).")

    p_cdiff = sub.add_parser(
        "cbom-diff",
        help="Plan B Wave B6.2: Diff candidate CycloneDX 1.6 CBOM against a baseline CBOM to block cryptographic regressions fail-closed.",
    )
    p_cdiff.add_argument("--baseline", type=Path, required=True, help="Baseline CycloneDX 1.6 CBOM JSON path.")
    p_cdiff.add_argument("--candidate", type=Path, required=True, help="Candidate CycloneDX 1.6 CBOM JSON path.")
    p_cdiff.add_argument(
        "--max-ratio-drop",
        type=float,
        default=0.0,
        help="Maximum tolerated drop in PQC/Interim readiness ratio in [0.0, 1.0] (default: 0.0).",
    )
    p_cdiff.add_argument("--allow-unknown", action="store_true", help="Allow newly introduced unrecognized CBOM algorithms.")
    p_cdiff.add_argument("--allow-empty", action="store_true", help="Allow empty baseline/candidate CBOMs.")
    p_cdiff.add_argument("--out", type=Path, help="Optional output JSON report path (refuses symlinks fail-closed).")

    p_qp = sub.add_parser(
        "quick-protect",
        help="One-command OSS & Enterprise quick protection: preflight, full config+cert+secret audit, CycloneDX 1.6 CBOM, non-lockout dry-run diffs, version-matched Plan B templates & staged rollout bundle.",
    )
    p_qp.add_argument("--dir", type=Path, default=None, help="Target repository/config directory to analyze (strictly read-only; required unless --explain is used).")
    p_qp.add_argument("--explain", metavar="RULE_ID", default=None, help="Explain why a rule matches, how to fix it, and how to suppress it (skips scanning).")
    p_qp.add_argument(
        "--profile",
        choices=["oss", "enterprise"],
        default="oss",
        help="Protection profile: 'oss' (fast dev CI, default fail-on=critical) or 'enterprise' (strict SecOps/CBOM/monitor->enforce, default fail-on=high).",
    )
    p_qp.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional directory to write self-contained protection bundle (report JSON, Markdown summary, cbom.cdx.json, dry_run_patches/, recommended_templates/).",
    )
    p_qp.add_argument(
        "--ike-version-hint",
        default=None,
        help="Optional strongSwan version hint (e.g. '5.9.13' or '6.0.1') for Option B template selection.",
    )
    p_qp.add_argument(
        "--fail-on",
        choices=["none", "critical", "high", "medium"],
        default=None,
        help="Exit with code 1 when findings reach this severity (defaults: critical for oss, high for enterprise).",
    )
    p_qp.add_argument(
        "--format",
        choices=["json", "md"],
        default="json",
        help="Stdout output format: 'json' (default) or 'md' (Markdown playbook).",
    )
    p_qp.add_argument("--skip-doctor", action="store_true", help="Skip local environment preflight checks.")
    p_qp.add_argument("--skip-feed", action="store_true", help="Skip signed threat-feed verification check.")
    p_qp.add_argument("--baseline", type=Path, help="Baseline JSON from --write-baseline: only NEW findings count toward --fail-on "
                      "(all findings are still reported; secret/key-leak rules are never baselined).")
    p_qp.add_argument("--write-baseline", type=Path, help="Record the current findings as a baseline JSON (commit it to adopt incrementally).")
    p_qp.add_argument("--sarif-out", type=Path, help="Write SARIF 2.1.0 for GitHub/GitLab code scanning (new findings only with --baseline).")
    p_qp.add_argument("--changed-since", metavar="GIT_REF", default=None, help="Scan only files modified since GIT_REF plus untracked files (fast pre-commit / PR mode).")
    p_qp.add_argument("--cache-dir", type=Path, default=None, help="Optional per-file SHA-256 cache directory outside --dir to speed up repeat scans.")
    p_qp.add_argument("--drift-out", type=Path, default=None, help="Write a structured one-issue-per-new-finding drift JSON report (pair with --baseline).")

    p_exp = sub.add_parser(
        "explain",
        help="Explain why a CryptoShield rule matches, how to remediate it, known false-positive notes, and suppression syntax.",
    )
    p_exp.add_argument("rule_id", nargs="?", default=None, help="Rule ID to explain (e.g. crypto-weak-hash, service-mesh-mtls-weak).")
    p_exp.add_argument("--list", action="store_true", help="List all explainable rule IDs.")
    p_exp.add_argument("--format", choices=["text", "json"], default="text", help="Output format: 'text' (Markdown, default) or 'json'.")

    p_pqc = sub.add_parser(
        "pqc-resistance",
        help="Test post-quantum encryption & CryptoShield hybrid profiles against Shor QFT, Grover statevector, LLL/Core-SVP lattice, and Grover-Prange ISD/CNS quantum decryption algorithms.",
    )
    p_pqc.add_argument("--format", choices=["json", "md"], default="json", help="Output format: 'json' (default) or 'md'.")
    p_pqc.add_argument("--out", type=Path, default=None, help="Optional output file path (refuses symlinks fail-closed).")
    p_pqc.add_argument("--strict", action="store_true", help="Exit 1 if any live quantum decryption or PQC resistance self-audit gate fails.")

    p_oci = sub.add_parser(
        "oci-audit",
        help="Offline, read-only OCI / Docker-save container image certificate-store, keystore, and leaked-key auditor.",
    )
    p_oci.add_argument("--image", type=Path, required=True, help="Path to OCI/Docker tar archive or extracted image directory.")
    p_oci.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="high",
        help="Exit with code 1 when findings reach this severity (default: high).",
    )
    p_oci.add_argument("--out", type=Path, default=None, help="Optional output JSON report path (refuses symlinks fail-closed).")

    p_dp = sub.add_parser(
        "drift-plan",
        help="Compute an idempotent GitHub Issue sync plan (create / skip_existing / close_resolved) from quick-protect --drift-out JSON.",
    )
    p_dp.add_argument("--drift", type=Path, required=True, help="Path to drift JSON produced by `quick-protect --drift-out`.")
    p_dp.add_argument("--existing", type=Path, default=None, help="Optional JSON array of currently open drift issues (number, title, body).")
    p_dp.add_argument("--out", type=Path, default=None, help="Optional output JSON plan path (refuses symlinks fail-closed).")

    p_ks = sub.add_parser(
        "keylength-sweep",
        help="Step-by-step quantum decryption key-length resistance sweep starting from 2-bit keys (Grover, Shor QFT, Toy LWE LLL & FIPS 203 Core-SVP).",
    )
    p_ks.add_argument("--min-bits", type=int, default=2, help="Starting symmetric key bit-width (default: 2).")
    p_ks.add_argument("--max-bits", type=int, default=12, help="Ending live-simulated symmetric key bit-width (default: 12, max: 14).")
    p_ks.add_argument("--format", choices=["json", "md"], default="json", help="Output format: 'json' (default) or 'md'.")
    p_ks.add_argument("--out", type=Path, default=None, help="Optional output file path (refuses symlinks fail-closed).")
    p_ks.add_argument("--strict", action="store_true", help="Exit 1 if any sweep gate fails.")

    p_kl = sub.add_parser(
        "keylength-loop",
        help="Empirical Encrypt -> Quantum-Decrypt -> Complexity OLS regression loop & 2D Toy-LWE Noise x Dimension phase diagram.",
    )
    p_kl.add_argument("--min-bits", type=int, default=2, help="Starting symmetric key bit-width (default: 2).")
    p_kl.add_argument("--max-bits", type=int, default=13, help="Ending live-simulated symmetric key bit-width (default: 13, max: 14).")
    p_kl.add_argument("--format", choices=["json", "md"], default="json", help="Output format: 'json' (default) or 'md'.")
    p_kl.add_argument("--out", type=Path, default=None, help="Optional output file path (refuses symlinks fail-closed).")
    p_kl.add_argument("--strict", action="store_true", help="Exit 1 if any complexity-loop gate fails.")

    p_ax = sub.add_parser(
        "ai-math-crossover",
        help="Compute isolated L_q[alpha, c] vs Pollard-rho crossover and list structured Dec 2026 AI-math claim signals.",
    )
    p_ax.add_argument("--alpha", type=float, default=0.5, help="Subexponential exponent alpha in (0, 1) (default: 0.5).")
    p_ax.add_argument("--c", type=float, default=3.4641016151377544, help="Leading constant c > 0 (default: sqrt(12) ~= 3.4641).")
    p_ax.add_argument("--bits", type=str, default="256,384,521", help="Comma-separated curve bit-widths (default: 256,384,521).")
    p_ax.add_argument("--include-signals", action="store_true", help="Include structured 4-axis AI-math claim signal registry in JSON output.")
    p_ax.add_argument("--format", choices=["json", "md"], default="json", help="Output format: 'json' (default) or 'md'.")
    p_ax.add_argument("--out", type=Path, default=None, help="Optional output file path (refuses symlinks fail-closed).")

    p_drl = sub.add_parser(
        "drill",
        help="Offline break-glass crypto-agility drill from a CycloneDX 1.6 CBOM or directory (ecdlp-break | bn254-break | p256-ca-distrust).",
    )
    p_drl.add_argument("--cbom", type=Path, default=None, help="Path to CycloneDX 1.6 CBOM JSON file (refuses symlinks).")
    p_drl.add_argument("--dir", type=Path, default=None, help="Alternative: scan a directory live to build a CBOM before running the drill.")
    p_drl.add_argument(
        "--scenario",
        choices=["ecdlp-break", "bn254-break", "p256-ca-distrust"],
        default="ecdlp-break",
        help="Emergency drill scenario (default: ecdlp-break).",
    )
    p_drl.add_argument("--min-readiness", type=float, default=None, help="Optional CI threshold (0..100); exit 1 if readiness_score_pct is lower.")
    p_drl.add_argument("--format", choices=["json", "md"], default="json", help="Output format: 'json' (default) or 'md'.")
    p_drl.add_argument("--out", type=Path, default=None, help="Optional output file path (refuses symlinks fail-closed).")

    args = parser.parse_args(argv)

    if args.command == "verify-seeds":
        res = nist_seeds_summary()
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"NIST/X9.62 Seed Provenance Check: {res['total_curves']} curves | all_seeds_matched={res['all_seeds_matched']} | all_fips_sha1_verified={res['all_fips_sha1_verified']}")
            for r in res["records"]:
                print(f"  {r['curve_name']:11s} ts={r['unix_timestamp']} ({r['utc_iso']}) #{r['candidate_index_1based']:4d} seed={r['generated_seed_hex']} match={r['seed_exact_match']} sha1_b={r['fips_sha1_b_equation_valid']}")
        return 0 if (res["all_seeds_matched"] and res["all_fips_sha1_verified"]) else 1

    if args.command == "rank-curves":
        ranked = rank_all_curves()
        if args.json:
            print(json.dumps([asdict(r) for r in ranked], indent=2))
        else:
            print(to_markdown_table(ranked))
        return 0

    if args.command == "simulate-math":
        sims = run_math_simulations()
        print(json.dumps(sims, indent=2))
        return 0

    if args.command == "audit-pki":
        if not args.pem and not args.dir:
            parser.error("Provide at least one of --pem or --dir")
        out = {}
        if args.pem:
            out["pem_audit"] = audit_pem_chain(args.pem)
        if args.dir:
            out["config_audit"] = audit_config_directory(args.dir)
            # The config scan reads certificates as text only, so a P-256 issuing CA inside fullchain.pem or a DER
            # .crt is never parsed there. Apply the same X.509 rules as --pem to every certificate file in the tree.
            cert_audits = []
            for rel_path, pem_text in _iter_certificate_sources(args.dir):
                try:
                    res = audit_pem_chain(pem_text, label=rel_path)
                except (ValueError, OSError) as exc:
                    cert_audits.append({"file": rel_path, "error": str(exc)})
                    continue
                except subprocess.CalledProcessError:
                    # One unparsable certificate must not abort the whole directory audit.
                    cert_audits.append({"file": rel_path, "error": "openssl could not parse this certificate"})
                    continue
                res["chain_file"] = rel_path
                cert_audits.append({"file": rel_path, **res})
            out["certificate_audits"] = cert_audits
            out["certificate_finding_count"] = sum(len(a.get("findings", [])) for a in cert_audits)
        print(json.dumps(out, indent=2))
        return 0

    if args.command == "generate-report":
        generate_full_reports(args.out)
        print(
            f"Generated {args.out / 'ecc_optimization_risk_report.md'}, {args.out / 'ecc_risk_matrix.json'}, "
            f"{args.out / 'ai_math_algorithm_risk_report.md'}, and {args.out / 'ai_math_algorithm_risk.json'}"
        )
        return 0

    if args.command == "evaluate-ai-math":
        assessments = evaluate_all_deployed_algorithms()
        if args.json:
            print(json.dumps([asdict(a) for a in assessments], indent=2))
        else:
            print(ai_math_markdown_report(assessments))
        return 0

    if args.command == "patch-kit":
        manifest = generate_patch_kit(args.out)
        print(json.dumps(manifest, indent=2))
        return 0

    if args.command == "cbom":
        if not args.dir and not args.pem:
            parser.error("Provide at least one of --dir or --pem")
        try:
            if args.dir is not None:
                reject_symlink_components(args.dir)
                if not args.dir.is_dir():
                    raise ValueError(f"--dir is not an existing directory: {args.dir}")
            if args.pem is not None:
                reject_symlink_components(args.pem)
                if not args.pem.is_file():
                    raise ValueError(f"--pem is not an existing regular file: {args.pem}")
            if args.out is not None:
                reject_symlink_components(args.out)
            bom = build_cyclonedx_cbom(target_dir=args.dir, pem_path=args.pem)
            payload = json.dumps(bom, indent=2) + "\n"
            if args.out:
                atomic_write_text(args.out, payload)
                print(f"Wrote CycloneDX 1.6 CBOM ({len(bom['components'])} assets) to {args.out}")
            else:
                print(payload)
            return 0
        except (OSError, ValueError, UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
            print(
                json.dumps({"tool": "SocrateAI-CycloneDX-CBOM", "error": sanitize_doctor_text(str(exc))}, indent=2),
                file=sys.stderr,
            )
            return 2

    if args.command == "attack-sim":
        res = run_all_attack_simulations()
        print(json.dumps(res, indent=2))
        return 0 if (res["all_attacks_reproduced"] and res["all_patches_verified"]) else 1

    if args.command == "audit-bn254":
        res = audit_bn254_directory(args.dir)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "audit-custody":
        try:
            res = audit_secp256k1_custody_file(args.manifest)
            print(json.dumps(res, indent=2))
            return 0
        except (ValueError, OSError, UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
            print(json.dumps({"custody_audit": "SocrateAI-secp256k1", "error": str(exc)}, indent=2), file=sys.stderr)
            return 2

    if args.command == "custody-descriptors":
        try:
            res = audit_btc_output_descriptors_file(args.file)
            print(json.dumps(res, indent=2))
            return 0
        except (ValueError, OSError, UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
            print(json.dumps({"descriptor_audit": "SocrateAI-BIP380", "error": str(exc)}, indent=2), file=sys.stderr)
            return 2

    if args.command == "audit-eip712":
        try:
            sp_list = None
            if args.allowed_spenders is not None:
                sp_list = [s.strip() for s in args.allowed_spenders.split(",") if s.strip()]
                if not sp_list:
                    raise ValueError("--allowed-spenders must specify at least one valid 20-byte address")
            res = audit_eip712_file(
                args.file,
                max_deadline_seconds=args.max_deadline_seconds,
                allowed_spenders=sp_list,
            )
            print(json.dumps(res, indent=2))
            return 0 if res["verdict"] == "PASS_EIP712_POLICY" else 1
        except (ValueError, OSError, UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
            print(json.dumps({"eip712_audit": "SocrateAI-EIP712", "error": str(exc)}, indent=2), file=sys.stderr)
            return 2

    if args.command == "wave2-patch-kit":
        manifest = generate_wave2_patch_kit(args.out)
        print(json.dumps(manifest, indent=2))
        return 0

    if args.command == "wave3-patch-kit":
        manifest = generate_wave3_patch_kit(args.out)
        print(json.dumps(manifest, indent=2))
        return 0

    if args.command == "simulate-lattice-recon":
        res = benchmark_e8_and_golay_reconciliation()
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "gwaya-gate":
        if not args.dir and not args.pem and not args.custody_manifest:
            parser.error("Provide at least one of --dir, --pem, or --custody-manifest")
        try:
            res = run_gwaya_ci_gate(
                target_dir=args.dir,
                pem_path=args.pem,
                custody_manifest=args.custody_manifest,
                sarif_out=args.sarif_out,
                cbom_out=args.cbom_out,
            )
        except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
            print(json.dumps({"gate": "SocrateAI-MiniCIRG-GWAYA", "verdict": "FAIL", "error": str(exc)}, indent=2))
            return 2
        print(json.dumps(res, indent=2))
        return int(res["exit_code"])

    if args.command == "amcp-fleet":
        try:
            manifest_data = json.loads(args.manifest.read_text(encoding="utf-8"))
            res = scan_amcp_fleet(manifest_data, base_dir=args.manifest.parent)
        except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(json.dumps({"scanner": "SocrateAI-MiniCIRG-AMCP-Fleet", "fleet_verdict": "FAIL", "error": str(exc)}, indent=2))
            return 2
        print(json.dumps(res, indent=2))
        return 0 if res["fleet_verdict"] == "PASS" else 1

    if args.command == "analyze-telemetry":
        try:
            lines = args.log_file.read_text(encoding="utf-8").splitlines()
            res = analyze_firewall_telemetry_anomalies(lines)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            print(json.dumps({"alert_level": "ERROR", "error": str(exc)}, indent=2))
            return 2
        print(json.dumps(res, indent=2))
        return 0 if res["alert_level"] != "CRITICAL_ATTACK" else 1

    if args.command == "dress-rehearsal":
        try:
            res = run_v1_dress_rehearsal(
                repo_root=args.repo_root,
                include_live_local=bool(args.include_live_local),
                evidence_out=args.out,
            )
        except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
            print(json.dumps({"verdict": "FAIL", "error": str(exc)}, indent=2))
            return 2
        print(json.dumps(res, indent=2))
        return 0 if res["verdict"] == "PASS" else 1

    if args.command == "industry-patch-kit":
        manifest = generate_industry_plan_b_kit(args.out)
        print(json.dumps(manifest, indent=2))
        return 0

    if args.command == "industry-plan":
        try:
            res = generate_industry_remediation_plan(
                args.dir,
                custody_manifest=args.custody_manifest,
                ike_version_hint=args.ike_version_hint,
            )
        except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
            print(json.dumps({"plan": "SocrateAI-CryptoShield-Industry-Plan-B", "error": str(exc)}, indent=2))
            return 2
        print(json.dumps(res, indent=2))
        return 0 if res["total_findings"] == 0 else 1

    if args.command == "audit-endpoint":
        try:
            res = audit_live_tls_endpoint(args.host, port=args.port, servername=args.servername)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            print(json.dumps({"target": f"{args.host}:{args.port}", "error": str(exc)}, indent=2))
            return 2
        print(json.dumps(res, indent=2))
        return 0 if (res["chrome_164_mar2027_compliant"] and res["nsa_pp26_4956_interim_compliant"]) else 1

    if args.command == "match-standards":
        if sum(x is not None for x in (args.query, args.cbom, args.workstream)) > 1:
            parser.error("Provide at most one of --query, --cbom, or --workstream")
        if args.query is not None:
            hit = match_standard_algorithm(args.query)
            if hit is None:
                print(json.dumps({"matched": False, "query": args.query, "error": "No standard cryptographic algorithm match found"}, indent=2))
                return 1
            print(json.dumps({"matched": True, "match": hit}, indent=2))
            return 0
        if args.cbom is not None:
            try:
                if not args.cbom.is_file():
                    raise ValueError(f"CBOM file not found: {args.cbom}")
                if args.cbom.stat().st_size > 25 * 1024 * 1024:
                    raise ValueError("CBOM file exceeds 25 MiB safety limit")
                cbom_doc = json.loads(args.cbom.read_text(encoding="utf-8"))
                res = match_cbom_to_plan_b(cbom_doc)
            except (OSError, ValueError, UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
                print(json.dumps({"matcher": "SocrateAI-Standard-Crypto-PlanB-Matcher", "error": str(exc)}, indent=2))
                return 2
            print(json.dumps(res, indent=2))
            return 0 if not res["action_required"] else 1
        try:
            matrix = propose_standard_migration_matrix(workstream=args.workstream)
        except ValueError as exc:
            print(json.dumps({"matcher": "SocrateAI-Standard-Crypto-PlanB-Matcher", "error": str(exc)}, indent=2))
            return 2
        if args.json:
            print(json.dumps(matrix, indent=2))
        else:
            print(standard_matrix_to_markdown(matrix))
        return 0

    if args.command == "threat-feed":
        # Writes (--apply / --fetch-url) keep the working-directory default and never target the bundled copy;
        # reads (--verify) fall back to the feed shipped in the package when run outside a checkout (E-4).
        feed_for_write = args.feed if args.feed is not None else Path(DEFAULT_THREAT_FEED)
        feed_for_read = args.feed if args.feed is not None else resolve_data_file(DEFAULT_THREAT_FEED)
        hmac_buf: Optional[ZeroizingSecretBuf] = None
        if args.feed_hmac_env:
            disable_core_dumps()
            try:
                hmac_buf = ZeroizingSecretBuf.from_env(args.feed_hmac_env, min_bytes=32)
            except ValueError as exc:
                print(json.dumps({"error": str(exc)}, indent=2))
                return 2
        try:
            if args.export_default is not None:
                if args.export_default.is_symlink():
                    raise ValueError(f"Refusing to overwrite symlink: {args.export_default}")
                doc = build_default_threat_feed()
                args.export_default.parent.mkdir(parents=True, exist_ok=True)
                args.export_default.write_text(
                    json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                    encoding="utf-8",
                )
                print(json.dumps({"exported": str(args.export_default), "sequence_number": doc["sequence_number"], "feed_sha256": doc["feed_sha256"]}, indent=2))
                return 0
            if args.allow_unsigned and args.require_signed:
                raise ValueError("--allow-unsigned and --require-signed are mutually exclusive")
            feed_require_signed = not bool(args.allow_unsigned)
            feed_trusted_keys = None
            if args.trusted_keys_file is not None:
                feed_trusted_keys = strict_json_loads(
                    read_regular_file_bounded(args.trusted_keys_file, 256 * 1024).decode("utf-8")
                )
                if not isinstance(feed_trusted_keys, dict) or not all(
                    isinstance(k, str) and isinstance(v, str) for k, v in feed_trusted_keys.items()
                ):
                    raise ValueError("--trusted-keys-file must hold a JSON object {key_id: PEM}")
            if args.apply is not None:
                raw_bytes = read_regular_file_bounded(args.apply, MAX_FEED_BYTES)
                incoming = strict_json_loads(raw_bytes.decode("utf-8"))
                receipt = apply_threat_feed_update(
                    incoming,
                    feed_for_write,
                    hmac_key=hmac_buf,
                    require_signed=feed_require_signed,
                    trusted_keys=feed_trusted_keys,
                    revoked_key_ids=args.revoked_key_id,
                    allow_legacy_no_expiry=bool(args.allow_legacy_no_expiry),
                )
                print(json.dumps(receipt, indent=2))
                return 0
            if args.fetch_url is not None:
                receipt = fetch_and_apply_remote_feed(
                    args.fetch_url,
                    feed_for_write,
                    hmac_key=hmac_buf,
                    require_signed=True,
                    trusted_keys=feed_trusted_keys,
                    revoked_key_ids=args.revoked_key_id,
                    allow_legacy_no_expiry=bool(args.allow_legacy_no_expiry),
                )
                print(json.dumps(receipt, indent=2))
                return 0
            # M1: Always pass the feed path explicitly so missing files fail closed (exit 2)
            _doc, summary = load_threat_feed(
                feed_for_read,
                hmac_key=hmac_buf,
                require_signed=feed_require_signed,
                trusted_keys=feed_trusted_keys,
                revoked_key_ids=args.revoked_key_id,
            )
            print(json.dumps(summary, indent=2))
            return 0
        except (OSError, ValueError, UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
            print(json.dumps({"verified": False, "error": str(exc)}, indent=2))
            return 2
        finally:
            if hmac_buf is not None:
                hmac_buf.wipe()

    if args.command == "leak-audit":
        try:
            from .leak_resilience_loop import run_ten_scenario_leak_resilience_audit

            res = run_ten_scenario_leak_resilience_audit(args.repo_root)
        except (OSError, ValueError, RuntimeError, ImportError, subprocess.SubprocessError) as exc:
            print(json.dumps({"suite": "SocrateAI-CryptoShield-10-Scenario-Leak-Audit", "verdict": "FAIL", "error": str(exc)}, indent=2))
            return 2
        print(json.dumps(res, indent=2))
        if res.get("all_passed"):
            return 0
        return 1 if args.strict else 0

    if args.command == "shield-gui":
        auth_buf: Optional[ZeroizingSecretBuf] = None
        if args.auth_token_env:
            disable_core_dumps()
            try:
                auth_buf = ZeroizingSecretBuf.from_env(args.auth_token_env, min_bytes=24)
                with auth_buf.view() as mv:
                    if mv[0:1].tobytes().isspace() or mv[-1:].tobytes().isspace():
                        raise ValueError(
                            f"Environment variable {args.auth_token_env} must contain a >= 24-char token without leading/trailing whitespace"
                        )
            except ValueError as exc:
                if auth_buf is not None:
                    auth_buf.wipe()
                print(json.dumps({"server": "SocrateAI-CryptoShield-GUI", "error": str(exc)}, indent=2))
                return 2
        hmac_buf = None
        if args.feed_hmac_env:
            disable_core_dumps()
            try:
                hmac_buf = ZeroizingSecretBuf.from_env(args.feed_hmac_env, min_bytes=32)
            except ValueError as exc:
                if auth_buf is not None:
                    auth_buf.wipe()
                print(json.dumps({"error": str(exc)}, indent=2))
                return 2
        extra_hosts = [h.strip() for h in (args.allowed_hosts or "").split(",") if h.strip()]
        try:
            srv = create_shield_http_server(
                host=args.host,
                port=args.port,
                scan_dir=args.scan_dir,
                telemetry_log=args.telemetry_log,
                feed_path=args.feed,
                hmac_key=hmac_buf,
                auth_token=auth_buf,
                allowed_hosts=extra_hosts or None,
            )
        except (OSError, ValueError) as exc:
            if auth_buf is not None:
                auth_buf.wipe()
            if hmac_buf is not None:
                hmac_buf.wipe()
            print(json.dumps({"server": "SocrateAI-CryptoShield-GUI", "error": str(exc)}, indent=2))
            return 2
        finally:
            if auth_buf is not None:
                auth_buf.wipe()
            if hmac_buf is not None:
                hmac_buf.wipe()
        bound_host, bound_port = srv.server_address[:2]
        print(f"SocrateAI CryptoShield Web GUI listening on http://{bound_host}:{bound_port} (Ctrl+C to stop)")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0

    if args.command == "jepa-sec":
        try:
            if args.eval_heldout or args.file is not None or args.dir is not None:
                from .jepa_seclm_infer import (
                    evaluate_cpu_model_heldout,
                    load_cpu_native_model,
                    render_jepa_sec_markdown,
                    scan_rust_paths_cpu,
                )
                from .jepa_seclm_unified import build_jepa_seclm_unified_corpus

                if args.out is not None:
                    reject_symlink_components(args.out)
                if args.model_json is not None:
                    reject_symlink_components(args.model_json)

                if args.eval_heldout:
                    corpus = build_jepa_seclm_unified_corpus(verify_rustc=False)
                    model = load_cpu_native_model(args.model_json)
                    train_rows = [r for r in corpus["rows"] if r["split"] == "train"]
                    rep = evaluate_cpu_model_heldout(model, corpus["heldout_rows"], train_rows_for_nc2=train_rows)
                    metric_val = float(rep["heldout_auroc"])
                else:
                    targets: List[Path] = []
                    if args.file is not None:
                        reject_symlink_components(args.file)
                        targets.append(args.file)
                    if args.dir is not None:
                        reject_symlink_components(args.dir)
                        targets.append(args.dir)
                    rep = scan_rust_paths_cpu(
                        targets,
                        backend=args.backend,
                        model_path=args.model_json,
                        ollama_url=args.ollama_url,
                        ollama_model=args.model,
                    )
                    metric_val = float(rep["mean_security_score"])

                out_text = (
                    render_jepa_sec_markdown(rep)
                    if args.format == "md"
                    else (json.dumps(rep, indent=2, allow_nan=False) + "\n")
                )
                if args.out is not None:
                    atomic_write_text(args.out, out_text)
                else:
                    print(out_text, end="")

                if args.fail_below is not None and metric_val < float(args.fail_below):
                    return 1
                return 0
            if args.export_weights is not None:
                wdoc = build_default_jepa_sec_weights()
                atomic_write_json(args.export_weights, wdoc)
                print(json.dumps({"exported": str(args.export_weights), "model_id": wdoc["model_id"], "weights_sha256": wdoc["weights_sha256"]}, indent=2))
                return 0
            # M4: Verify custom --weights even when --telemetry-log is omitted!
            if args.weights is not None and args.telemetry_log is None and not args.models:
                engine = JepaSecTinyEngine.from_file(args.weights)
                print(json.dumps(engine.verification, indent=2))
                return 0
            if args.models or args.telemetry_log is None:
                print(json.dumps({"models": list_open_weights_models(mode=args.mode)}, indent=2))
                return 0
            engine = JepaSecTinyEngine.from_file(args.weights) if args.weights is not None else JepaSecTinyEngine()
            lines = read_regular_file_tail_lines(args.telemetry_log, 4 * 1024 * 1024)
            tel_rep = analyze_firewall_telemetry_anomalies(lines)
            score = engine.score_telemetry_report(tel_rep)
            print(json.dumps(score, indent=2))
            return 0 if score["verdict"] == "NORMAL_LATENT_MANIFOLD" else 1
        except (OSError, ValueError, UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
            print(json.dumps({"engine": "JEPA-Sec", "error": sanitize_doctor_text(str(exc))}, indent=2))
            return 2

    if args.command == "crowd-report":
        hmac_buf = None
        if args.feed_hmac_env or args.reporter_seed_env or args.publish_github_env:
            disable_core_dumps()
        if args.feed_hmac_env:
            try:
                hmac_buf = ZeroizingSecretBuf.from_env(args.feed_hmac_env, min_bytes=32)
            except ValueError as exc:
                print(json.dumps({"crowd_intel": "SocrateAI-CrowdShield", "error": str(exc)}, indent=2))
                return 2
        try:
            if args.aggregate is not None:
                submitters = None
                if args.submitters_json is not None:
                    submitters = strict_json_loads(
                        read_regular_file_bounded(args.submitters_json, 1024 * 1024).decode("utf-8")
                    )
                res = aggregate_crowd_reports_into_feed(
                    args.aggregate,
                    args.into_feed,
                    min_quorum=args.min_quorum,
                    hmac_key=hmac_buf,
                    write_update=bool(args.write_feed),
                    submitter_by_file=submitters,
                    allow_unattributed_reports=bool(args.allow_unattributed_reports),
                )
                print(json.dumps(res, indent=2))
                return 0 if res["rejected_reports_count"] == 0 else 1
            if args.telemetry_log is None:
                parser.error("Provide --telemetry-log (to create a report) or --aggregate <dir>")
            reporter_seed: Optional[str] = None
            if args.reporter_seed_env:
                with ZeroizingSecretBuf.from_env(args.reporter_seed_env, min_bytes=16) as seed_buf:
                    with seed_buf.view() as mv:
                        reporter_seed = mv.tobytes().decode("utf-8").strip()
                if len(reporter_seed) < 16:
                    raise ValueError(f"Environment variable {args.reporter_seed_env} must contain >= 16 non-whitespace chars")
            lines = read_regular_file_tail_lines(args.telemetry_log, 4 * 1024 * 1024)
            tel_rep = analyze_firewall_telemetry_anomalies(lines)
            report_doc = build_sanitized_attack_report(tel_rep, reporter_seed=reporter_seed)
            if args.out is not None:
                atomic_write_json(args.out, report_doc)
            if args.publish_github_env:
                with ZeroizingSecretBuf.from_env(args.publish_github_env, min_bytes=8) as gh_buf:
                    with gh_buf.view() as mv:
                        gh_tok = mv.tobytes().decode("utf-8")
                pub = submit_report_to_github_issue(
                    report_doc,
                    github_token=gh_tok,
                    repo_slug=args.repo,
                    confirm_publish=bool(args.confirm_publish),
                )
                print(json.dumps(pub, indent=2))
                return 0
            bundle = build_github_issue_share_bundle(report_doc, repo_slug=args.repo)
            print(json.dumps(bundle, indent=2))
            return 0
        except (OSError, ValueError, UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
            print(json.dumps({"crowd_intel": "SocrateAI-CrowdShield", "error": str(exc)}, indent=2))
            return 2
        finally:
            if hmac_buf is not None:
                hmac_buf.wipe()

    if args.command == "rex":
        try:
            if args.export_default is not None:
                sealed = save_rex_backlog(build_default_rex_backlog(), args.export_default)
                print(json.dumps({"exported": str(args.export_default), "items": len(sealed["items"]), "integrity_sha256": sealed["integrity_sha256"]}, indent=2))
                return 0
            backlog = load_rex_backlog(args.backlog)
            if args.submit:
                if not args.category or not args.title or not args.summary:
                    parser.error("--submit requires --category, --title, and --summary")
                updated, item, dedup = submit_rex_item(
                    backlog,
                    category=args.category,
                    severity=args.severity,
                    title=args.title,
                    summary=args.summary,
                    environment=args.environment,
                    target_workstream=args.workstream,
                )
                saved = save_rex_backlog(updated, args.backlog)
                print(json.dumps({"submitted": True, "deduplicated": dedup, "item": item, "integrity_sha256": saved["integrity_sha256"]}, indent=2))
                return 0
            if args.resolve:
                if not args.resolution_note:
                    parser.error("--resolve requires --resolution-note")
                updated, item = resolve_rex_item(
                    backlog,
                    rex_id=args.resolve,
                    resolution_note=args.resolution_note,
                    resolved_in_tag=args.release_tag,
                )
                saved = save_rex_backlog(updated, args.backlog)
                print(json.dumps({"resolved": True, "item": item, "integrity_sha256": saved["integrity_sha256"]}, indent=2))
                return 0
            if args.list:
                print(json.dumps(backlog, indent=2))
                return 0
            triaged = triage_rex_backlog(backlog)
            print(json.dumps(triaged, indent=2))
            return 0
        except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(json.dumps({"rex": "SocrateAI-User-REX", "error": str(exc)}, indent=2))
            return 2

    if args.command == "doctor":
        try:
            tcp_ports = parse_port_csv(args.ports, label="--ports")
            udp_ports = parse_port_csv(args.udp_ports, label="--udp-ports")
            report = run_environment_doctor(
                repo_root=args.repo_root,
                feed_path=args.feed,
                backlog_path=args.backlog,
                tcp_ports=tcp_ports,
                udp_ports=udp_ports,
            )
        except (OSError, ValueError) as exc:
            print(
                json.dumps({"tool": "SocrateAI-CryptoShield-Doctor", "error": sanitize_doctor_text(str(exc))}, indent=2),
                file=sys.stderr,
            )
            return 2
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(format_doctor_text(report))
        if args.strict:
            return 0 if report["overall_status"] == "READY" else 1
        return 0 if report["ready_for_local_shield"] else 1

    if args.command == "siem-export":
        try:
            if not args.dir and not args.cbom:
                parser.error("Provide at least one of --dir or --cbom")
            if args.gate and not args.cbom:
                parser.error("--gate requires --cbom <path>")

            # Unconditionally validate numeric budget arguments (even when --cbom is omitted)
            if isinstance(args.max_forbidden, bool) or args.max_forbidden < 0:
                raise ValueError(f"--max-forbidden must be a non-negative integer (got {args.max_forbidden!r})")
            if isinstance(args.max_deprecated, bool) or args.max_deprecated < 0:
                raise ValueError(f"--max-deprecated must be a non-negative integer (got {args.max_deprecated!r})")
            if args.max_at_risk_hndl is not None and (
                isinstance(args.max_at_risk_hndl, bool) or args.max_at_risk_hndl < 0
            ):
                raise ValueError(f"--max-at-risk-hndl must be a non-negative integer (got {args.max_at_risk_hndl!r})")
            if (
                isinstance(args.min_readiness, bool)
                or not math.isfinite(float(args.min_readiness))
                or not (0.0 <= float(args.min_readiness) <= 1.0)
            ):
                raise ValueError(f"--min-readiness must be a finite float in [0.0, 1.0] (got {args.min_readiness!r})")

            # Resolve effective format & reject contradictory --gate + --format cef|ocsf combinations fail-closed
            effective_format = args.format
            if effective_format is None:
                effective_format = "gate-json" if args.gate else "cef"
            elif args.gate and effective_format not in ("gate-json", "prometheus"):
                raise ValueError(
                    f"--gate cannot be combined with --format {effective_format} (use gate-json or prometheus)"
                )

            if args.dir is not None:
                reject_symlink_components(args.dir)
                if not args.dir.is_dir():
                    raise ValueError(f"--dir is not an existing directory: {args.dir}")
            if args.out is not None:
                reject_symlink_components(args.out)

            cbom_gov = None
            if args.cbom is not None:
                cbom_gov = evaluate_cbom_governance_file(
                    args.cbom,
                    max_forbidden=args.max_forbidden,
                    max_deprecated_deadline=args.max_deprecated,
                    max_at_risk_hndl=args.max_at_risk_hndl,
                    min_pqc_or_interim_ratio=args.min_readiness,
                    allow_unknown=bool(args.allow_unknown),
                    allow_empty=bool(args.allow_empty),
                )

            out_text = ""
            if effective_format == "gate-json":
                if cbom_gov is None:
                    raise ValueError("--gate / --format gate-json requires --cbom")
                out_text = json.dumps(cbom_gov, indent=2) + "\n"
            elif effective_format == "prometheus":
                plan = generate_industry_remediation_plan(args.dir) if args.dir is not None else {
                    "total_findings": 0,
                    "dry_run_patch_diffs_count": 0,
                    "workstreams": [],
                }
                out_text = export_plan_to_prometheus(plan, cbom_governance=cbom_gov)
            else:
                if args.dir is None:
                    raise ValueError(f"--format {effective_format} requires --dir")
                audit_res = audit_config_directory(args.dir)
                findings = list(audit_res.get("findings", []))
                if effective_format == "cef":
                    cef_lines = export_findings_to_cef(findings)
                    out_text = ("\n".join(cef_lines) + "\n") if cef_lines else ""
                elif effective_format == "sarif":
                    sarif_doc = export_findings_to_sarif(findings)
                    out_text = json.dumps(sarif_doc, indent=2, allow_nan=False) + "\n"
                else:
                    ocsf_recs = export_findings_to_ocsf(findings)
                    out_text = "\n".join(json.dumps(r, allow_nan=False) for r in ocsf_recs) + ("\n" if ocsf_recs else "")

            if args.out is not None:
                atomic_write_text(args.out, out_text)
            else:
                print(out_text, end="")

            if cbom_gov is not None and (args.gate or effective_format == "gate-json"):
                return int(cbom_gov["exit_code"])
            return 0
        except (OSError, ValueError, UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
            print(
                json.dumps({"tool": "SocrateAI-WaveB6-SIEM-Governance", "error": sanitize_doctor_text(str(exc))}, indent=2),
                file=sys.stderr,
            )
            return 2

    if args.command == "cbom-diff":
        try:
            if args.out is not None:
                reject_symlink_components(args.out)
            rep = diff_cbom_governance_files(
                args.baseline,
                args.candidate,
                allow_unknown=bool(args.allow_unknown),
                allow_empty=bool(args.allow_empty),
                max_ratio_drop=float(args.max_ratio_drop),
            )
            out_text = json.dumps(rep, indent=2, allow_nan=False) + "\n"
            if args.out is not None:
                atomic_write_text(args.out, out_text)
            else:
                print(out_text, end="")
            return int(rep["exit_code"])
        except (OSError, ValueError, UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
            print(
                json.dumps({"tool": "SocrateAI-WaveB6.2-CBOM-Diff", "error": sanitize_doctor_text(str(exc))}, indent=2),
                file=sys.stderr,
            )
            return 2

    if args.command == "explain":
        try:
            if args.list or not args.rule_id:
                ids = list_rule_ids()
                if args.format == "json":
                    print(json.dumps({"rule_count": len(ids), "rules": ids}, indent=2))
                else:
                    print(f"Explainable CryptoShield rules ({len(ids)}):")
                    for rid in ids:
                        print(f"  - {rid}")
                return 0
            print(render_rule_explanation(args.rule_id, fmt=args.format), end="")
            return 0
        except KeyError as exc:
            print(json.dumps({"tool": "SocrateAI-CryptoShield-Explain", "error": str(exc.args[0])}, indent=2), file=sys.stderr)
            return 2

    if args.command == "quick-protect":
        if args.explain:
            try:
                fmt_exp = "json" if args.format == "json" else "text"
                print(render_rule_explanation(args.explain, fmt=fmt_exp), end="")
                return 0
            except KeyError as exc:
                print(
                    json.dumps({"tool": "SocrateAI-CryptoShield-Quick-Protect", "error": str(exc.args[0])}, indent=2),
                    file=sys.stderr,
                )
                return 2
        if args.dir is None:
            print(
                json.dumps({"tool": "SocrateAI-CryptoShield-Quick-Protect", "error": "--dir is required unless --explain RULE_ID is provided"}, indent=2),
                file=sys.stderr,
            )
            return 2
        try:
            rep = run_quick_protect(
                args.dir,
                profile=args.profile,
                out_dir=args.out_dir,
                ike_version_hint=args.ike_version_hint,
                fail_on=args.fail_on,
                skip_doctor=bool(args.skip_doctor),
                skip_feed=bool(args.skip_feed),
                baseline=args.baseline,
                write_baseline=args.write_baseline,
                sarif_out=args.sarif_out,
                changed_since=args.changed_since,
                cache_dir=args.cache_dir,
                drift_out=args.drift_out,
            )
            if args.format == "md":
                print(render_quick_protect_markdown(rep))
            else:
                print(json.dumps(rep, indent=2, allow_nan=False))
            return int(rep["exit_code"])
        except (OSError, ValueError, UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
            print(
                json.dumps({"tool": "SocrateAI-CryptoShield-Quick-Protect", "error": sanitize_doctor_text(str(exc))}, indent=2),
                file=sys.stderr,
            )
            return 2

    if args.command == "pqc-resistance":
        try:
            if args.out is not None:
                reject_symlink_components(args.out)
            rep = run_full_pqc_resistance_suite()
            out_text = (
                render_pqc_resistance_markdown(rep)
                if args.format == "md"
                else (json.dumps(rep, indent=2, allow_nan=False) + "\n")
            )
            if args.out is not None:
                atomic_write_text(args.out, out_text)
            else:
                print(out_text, end="")
            if args.strict and not rep["all_gates_passed"]:
                return 1
            return 0
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            print(
                json.dumps({"tool": "SocrateAI-CryptoShield-PQC-Resistance", "error": sanitize_doctor_text(str(exc))}, indent=2),
                file=sys.stderr,
            )
            return 2

    if args.command == "oci-audit":
        try:
            reject_symlink_components(args.image)
            if args.out is not None:
                reject_symlink_components(args.out)
            rep = audit_oci_image_cert_store(args.image, fail_on=args.fail_on)
            out_text = json.dumps(rep, indent=2, allow_nan=False) + "\n"
            if args.out is not None:
                atomic_write_text(args.out, out_text)
            else:
                print(out_text, end="")
            return int(rep["exit_code"])
        except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(
                json.dumps({"tool": "SocrateAI-CryptoShield-OCI-Audit", "error": sanitize_doctor_text(str(exc))}, indent=2),
                file=sys.stderr,
            )
            return 2

    if args.command == "drift-plan":
        try:
            reject_symlink_components(args.drift)
            if args.existing is not None:
                reject_symlink_components(args.existing)
            if args.out is not None:
                reject_symlink_components(args.out)
            rep = plan_drift_issues_from_files(args.drift, args.existing)
            out_text = json.dumps(rep, indent=2, allow_nan=False) + "\n"
            if args.out is not None:
                atomic_write_text(args.out, out_text)
            else:
                print(out_text, end="")
            return 0
        except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(
                json.dumps({"tool": "SocrateAI-CryptoShield-Drift-Plan", "error": sanitize_doctor_text(str(exc))}, indent=2),
                file=sys.stderr,
            )
            return 2

    if args.command == "keylength-sweep":
        try:
            if args.out is not None:
                reject_symlink_components(args.out)
            rep = run_full_keylength_sweep(live_min_bits=args.min_bits, live_max_bits=args.max_bits)
            out_text = (
                render_keylength_sweep_markdown(rep)
                if args.format == "md"
                else (json.dumps(rep, indent=2, allow_nan=False) + "\n")
            )
            if args.out is not None:
                atomic_write_text(args.out, out_text)
            else:
                print(out_text, end="")
            if args.strict and not rep["all_gates_passed"]:
                return 1
            return 0
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            print(
                json.dumps({"tool": "SocrateAI-CryptoShield-Keylength-Sweep", "error": sanitize_doctor_text(str(exc))}, indent=2),
                file=sys.stderr,
            )
            return 2

    if args.command == "keylength-loop":
        try:
            if args.out is not None:
                reject_symlink_components(args.out)
            rep = run_full_complexity_loop(sym_min_bits=args.min_bits, sym_max_bits=args.max_bits)
            out_text = (
                render_complexity_loop_markdown(rep)
                if args.format == "md"
                else (json.dumps(rep, indent=2, allow_nan=False) + "\n")
            )
            if args.out is not None:
                atomic_write_text(args.out, out_text)
            else:
                print(out_text, end="")
            if args.strict and not rep["all_gates_passed"]:
                return 1
            return 0
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            print(
                json.dumps({"tool": "SocrateAI-CryptoShield-Keylength-Loop", "error": sanitize_doctor_text(str(exc))}, indent=2),
                file=sys.stderr,
            )
            return 2

    if args.command == "ai-math-crossover":
        try:
            from .ai_math_signals import (
                compute_asymptotic_crossover,
                list_ai_math_claim_signals,
                render_crossover_markdown,
            )

            if args.out is not None:
                reject_symlink_components(args.out)
            bits = tuple(int(tok.strip()) for tok in str(args.bits).split(",") if tok.strip())
            rep = compute_asymptotic_crossover(args.alpha, args.c, deployed_bits=bits)
            if args.include_signals:
                rep["claim_signals"] = list_ai_math_claim_signals()
            out_text = (
                render_crossover_markdown(rep)
                if args.format == "md"
                else (json.dumps(rep, indent=2, allow_nan=False) + "\n")
            )
            if args.out is not None:
                atomic_write_text(args.out, out_text)
            else:
                print(out_text, end="")
            return 0
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            print(
                json.dumps({"tool": "SocrateAI-CryptoShield-AI-Math-Crossover", "error": sanitize_doctor_text(str(exc))}, indent=2),
                file=sys.stderr,
            )
            return 2

    if args.command == "drill":
        try:
            from .crypto_agility_drill import (
                render_drill_markdown,
                run_crypto_agility_drill,
                run_crypto_agility_drill_from_file,
            )

            if args.cbom is None and args.dir is None:
                raise ValueError("Provide either --cbom <file> or --dir <directory>")
            if args.out is not None:
                reject_symlink_components(args.out)
            if args.cbom is not None:
                reject_symlink_components(args.cbom)
                rep = run_crypto_agility_drill_from_file(args.cbom, scenario=args.scenario)
            else:
                reject_symlink_components(args.dir)
                cbom_doc = build_cyclonedx_cbom(target_dir=args.dir)
                rep = run_crypto_agility_drill(cbom_doc, scenario=args.scenario)

            out_text = (
                render_drill_markdown(rep)
                if args.format == "md"
                else (json.dumps(rep, indent=2, allow_nan=False) + "\n")
            )
            if args.out is not None:
                atomic_write_text(args.out, out_text)
            else:
                print(out_text, end="")
            if args.min_readiness is not None and float(rep["readiness_score_pct"]) < float(args.min_readiness):
                return 1
            return 0
        except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(
                json.dumps({"tool": "SocrateAI-CryptoShield-Drill", "error": sanitize_doctor_text(str(exc))}, indent=2),
                file=sys.stderr,
            )
            return 2

    return 2


if __name__ == "__main__":
    sys.exit(main())

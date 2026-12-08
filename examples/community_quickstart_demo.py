#!/usr/bin/env python3
"""SocrateAI-Scientific-CryptoShield — 60-Second Open-Source Community Quickstart Showcase.

Demonstrates end-to-end how ANY open-source project or enterprise team can detect,
block, and patch weak elliptic-curve cryptography in minutes without waiting for a
full PQC PKI overhaul:

  Stage 1 (BREACH EXPOSURE CAUGHT):
    Mini-CIRG GWAYA Gate + AutoevolveAI 5 Negative Controls audits a vulnerable app
    (P-256 CA violating Chrome 164, TLS 1.2/P-256 nginx, BN254 ecPairing contract)
    -> FAILS CLOSED (exit_code=1) + emits OASIS SARIF 2.1.0 & CycloneDX 1.6 CBOM.

  Stage 2 (DROP-IN PATCH APPLIED -> GREEN):
    Applies CryptoShield emergency patches (P-384 ecdsa-with-SHA384 cert, TLS 1.3
    X25519MLKEM768:secp384r1, EIP-2537 BLS12-381 verifier)
    -> Mini-CIRG flips to PASS (exit_code=0)!

  Stage 3 (ZERO-TERMINATION EDGE SHIELD + TIMING & SPRAY ANOMALY DETECTION):
    Verifies RunuX wire filtering (blocks TLS P-256 & IKEv2 Group 22), Dudect
    Welch's t-test (|t| > 4.5 catches secret-dependent leak), and latent firewall
    telemetry anomaly detection flagging a live downgrade spray as CRITICAL_ATTACK.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.mini_cirg import (  # noqa: E402
    analyze_firewall_telemetry_anomalies,
    detect_timing_leakage_welch,
    run_gwaya_ci_gate,
    scan_amcp_fleet,
)
from socrate_crypto.runux_policy import (  # noqa: E402
    IKE_EXCHANGE_SA_INIT,
    RFC8784_NOTIFY_USE_PPK,
    build_ikev2_packet,
    build_tls_handshake_record,
    inspect_ikev2_pp26_4956,
    inspect_tls_handshake_pp26_4956,
)


def _gen_ephemeral_cert(out_pem: Path, curve: str, digest_flag: str, cn: str) -> None:
    key = out_pem.with_suffix(".key")
    subprocess.run(
        ["openssl", "ecparam", "-name", curve, "-genkey", "-noout", "-out", str(key)],
        check=True, capture_output=True, text=True,
    )
    subprocess.run(
        ["openssl", "req", "-new", "-x509", digest_flag, "-key", str(key), "-out", str(out_pem), "-days", "1", "-subj", f"/CN={cn}"],
        check=True, capture_output=True, text=True,
    )


def main() -> int:
    print("==========================================================================")
    print("  SocrateAI-Scientific-CryptoShield (v0.4.0-wave4) — Community Showcase")
    print("==========================================================================")

    with tempfile.TemporaryDirectory(prefix="cryptoshield_demo_") as td:
        base = Path(td)

        # ------------------------------------------------------------------
        # STAGE 1: Legacy Vulnerable App Caught Fail-Closed by Mini-CIRG
        # ------------------------------------------------------------------
        vuln_dir = base / "legacy_service"
        vuln_dir.mkdir()
        (vuln_dir / "nginx.conf").write_text(
            "ssl_protocols TLSv1.2;\nssl_ecdh_curve prime256v1;\n",
            encoding="utf-8",
        )
        (vuln_dir / "BridgeVerifier.sol").write_text(
            "contract BridgeVerifier { function verify() external view { assembly { pop(staticcall(sub(gas(), 2000), 8, 0, 0, 0, 0x20)) } } }\n",
            encoding="utf-8",
        )
        vuln_pem = base / "legacy_p256_ca.pem"
        _gen_ephemeral_cert(vuln_pem, "prime256v1", "-sha256", "Legacy-P256-CA")

        sarif_path = base / "legacy.sarif"
        cbom_path = base / "legacy.cbom.json"
        res_vuln = run_gwaya_ci_gate(
            target_dir=vuln_dir,
            pem_path=vuln_pem,
            sarif_out=sarif_path,
            cbom_out=cbom_path,
        )
        assert res_vuln["verdict"] == "FAIL", "Expected vulnerable repo to FAIL Mini-CIRG gate!"
        assert res_vuln["negative_controls"]["all_controls_passed"], "AutoevolveAI negative controls failed!"
        print(
            f"\n[STAGE 1 — VULNERABLE REPO BLOCKED] verdict={res_vuln['verdict']} "
            f"(CRIT={res_vuln['severity_counts']['CRITICAL']}, HIGH={res_vuln['severity_counts']['HIGH']}, "
            f"AutoevolveAI controls={res_vuln['negative_controls']['controls_passed']}/5)"
        )
        print(
            f"  Exported OASIS SARIF 2.1.0 ({res_vuln['sarif_results_count']} alerts) & "
            f"CycloneDX 1.6 CBOM ({res_vuln['cbom_components_count']} crypto assets)"
        )

        # ------------------------------------------------------------------
        # STAGE 2: Drop-In CryptoShield Patch Applied -> Mini-CIRG PASS
        # ------------------------------------------------------------------
        patched_dir = base / "patched_service"
        patched_dir.mkdir()
        (patched_dir / "nginx.conf").write_text(
            "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:secp384r1;\n",
            encoding="utf-8",
        )
        (patched_dir / "EIP2537Verifier.sol").write_text(
            "contract EIP2537Verifier { function verify() external view { assembly { pop(staticcall(sub(gas(), 2000), 0x0f, 0, 0, 0, 0x20)) } } }\n",
            encoding="utf-8",
        )
        patched_pem = base / "patched_p384_ca.pem"
        _gen_ephemeral_cert(patched_pem, "secp384r1", "-sha384", "CryptoShield-P384-CA")

        res_ok = run_gwaya_ci_gate(target_dir=patched_dir, pem_path=patched_pem)
        assert res_ok["verdict"] == "PASS", f"Expected patched repo to PASS, got: {res_ok}"
        print(
            f"\n[STAGE 2 — PATCHED REPO CERTIFIED]  verdict={res_ok['verdict']} "
            f"(CRIT=0, HIGH=0, Chrome 164=OK, NSA PP-26-4956 Interim=OK, EIP-2537=OK)"
        )

        # AMCP Fleet Demonstration: Mixed fleet (1 patched + 1 legacy) MUST fail closed!
        fleet = scan_amcp_fleet(
            {
                "targets": [
                    {"name": "edge-gateway-patched", "dir": str(patched_dir), "pem": str(patched_pem)},
                    {"name": "legacy-bridge", "dir": str(vuln_dir), "pem": str(vuln_pem)},
                ]
            }
        )
        assert fleet["fleet_verdict"] == "FAIL" and fleet["targets_passing"] == 1
        print(
            f"  AMCP Fleet Posture: {fleet['targets_passing']}/{fleet['targets_total']} services compliant "
            f"({fleet['fleet_readiness_pct']}%) -> monotone fleet_verdict={fleet['fleet_verdict']}"
        )

        # ------------------------------------------------------------------
        # STAGE 3: Zero-Termination Edge Shield + Timing & Anomaly Pipeline
        # ------------------------------------------------------------------
        sh_p256 = build_tls_handshake_record(2, [], key_share_group=0x0017)
        sh_hybrid = build_tls_handshake_record(2, [], key_share_group=0x11EC)
        ike_g22 = build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[22], ke_dh_group=22, notify_types=[RFC8784_NOTIFY_USE_PPK])
        ike_ecp384 = build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[20], ke_dh_group=20, notify_types=[RFC8784_NOTIFY_USE_PPK])
        assert inspect_tls_handshake_pp26_4956(sh_p256)["action"] == "DROP"
        assert inspect_tls_handshake_pp26_4956(sh_hybrid, require_hybrid_pqc=True)["action"] == "ALLOW"
        assert inspect_ikev2_pp26_4956(ike_g22)["action"] == "DROP"
        assert inspect_ikev2_pp26_4956(ike_ecp384)["action"] == "ALLOW"

        rng = np.random.default_rng(42)
        dudect_leak = detect_timing_leakage_welch(rng.normal(500.0, 4.0, 200), rng.normal(530.0, 4.0, 200))
        dudect_ct = detect_timing_leakage_welch(rng.normal(500.0, 4.0, 200), rng.normal(500.0, 4.0, 200))
        assert dudect_leak["leak_detected"] and not dudect_ct["leak_detected"]

        spray_logs = [
            json.dumps({"ts": 1, "proto": "tls", "verdict": "ALLOW", "reason": "PP26_4956_COMPLIANT"}),
            json.dumps({"ts": 2, "proto": "tls", "verdict": "DROP", "reason": "DisallowedGroupOrMissingAllowlist"}),
            json.dumps({"ts": 3, "proto": "tls", "verdict": "DROP", "reason": "DuplicateTlsExtension"}),
            json.dumps({"ts": 4, "proto": "tls", "verdict": "DROP", "reason": "UNEXPECTED_PIPELINED_CLIENT_BYTES"}),
            json.dumps({"ts": 5, "proto": "ikev2", "verdict": "DROP", "reason": "ForbiddenIkeDhGroup"}),
        ]
        anom = analyze_firewall_telemetry_anomalies(spray_logs)
        assert anom["alert_level"] == "CRITICAL_ATTACK"

        print(
            f"\n[STAGE 3 — EDGE SHIELD & ANOMALY ENGINE]"
            f"\n  RunuX Wire Guard: TLS P-256=DROP, RFC 10024 X25519MLKEM768=ALLOW | IKEv2 Group 22=DROP, ECP-384+PPK=ALLOW"
            f"\n  Dudect Timing:    leaky |t|={dudect_leak['abs_t_statistic']} (FAIL_TIMING_LEAK) vs ct |t|={dudect_ct['abs_t_statistic']} (PASS)"
            f"\n  Telemetry Drift:  score={anom['anomaly_score']} -> alert_level={anom['alert_level']}"
        )

    print("\nCOMMUNITY QUICKSTART DEMO: PASS (All 3 protection layers verified end-to-end!)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

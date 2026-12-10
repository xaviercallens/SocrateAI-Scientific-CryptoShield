#!/usr/bin/env python3
"""SocrateAI CryptoShield — Local & Live GCP Spot VM Wave Benchmark Harness.

AUTHORIZED DEFENSIVE USE ONLY:
  - Runs local deterministic cryptographic engine benchmarks (StandardMatcher,
    JEPA-Sec Micro, Plan B Dry-Run Remediation, Rust `runux-crypto-fw` unit tests).
  - Optionally runs live WAN latency, throughput, concurrent burst, and 19-scenario
    adversarial attack benchmarks against your own GCP `e2-micro` Spot VM
    (`runux-crypto-fw-vm`) running `runux-crypto-fw`, plus VM RSS & systemd stats.

Outputs a SHA-256-sealed JSON benchmark artifact for inclusion in each wave's
professional cryptographic validation PDF report.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import http.client
import ipaddress
import json
import math
import os
import platform
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT / "deploy" / "gcp_firewall") not in sys.path:
    sys.path.insert(0, str(ROOT / "deploy" / "gcp_firewall"))

from socrate_crypto.bn254_migration import (  # noqa: E402
    audit_bn254_directory,
    compare_bn254_migration_targets,
)
from socrate_crypto.industry_plan_b import generate_industry_remediation_plan  # noqa: E402
from socrate_crypto.jepa_sec_gwaya import JepaSecTinyEngine  # noqa: E402
from socrate_crypto.runux_policy import (  # noqa: E402
    IKE_EXCHANGE_SA_INIT,
    RFC8784_NOTIFY_USE_PPK,
    build_ikev2_packet,
    build_tls_handshake_record,
)
from socrate_crypto.standard_matcher import (  # noqa: E402
    STANDARD_ALGORITHM_CATALOG,
    match_standard_algorithm,
)

_GCP_VM_NAME_RE = re.compile(r"^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$")
_GCP_ZONE_RE = re.compile(r"^[a-z]+-[a-z]+\d-[a-z]$")
_GCP_PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_MAX_METRICS_BYTES = 65536


def _validate_gcp_identifiers(vm_name: str, zone: str, project: Optional[str]) -> Tuple[str, str, Optional[str]]:
    if not isinstance(vm_name, str) or not _GCP_VM_NAME_RE.match(vm_name):
        raise ValueError(f"Invalid GCP VM name: {vm_name!r}")
    if not isinstance(zone, str) or not _GCP_ZONE_RE.match(zone):
        raise ValueError(f"Invalid GCP zone: {zone!r}")
    if project is not None and (not isinstance(project, str) or not _GCP_PROJECT_RE.match(project)):
        raise ValueError(f"Invalid GCP project ID: {project!r}")
    return vm_name, zone, project


def _validate_target_ip(ip_str: str) -> str:
    """Validate an authorized IPv4 target (positive allowlist: global public or explicit 127.0.0.1 only).

    Strictly rejects IPv6, CGNAT (100.64.0.0/10), link-local/cloud metadata (169.254.0.0/16),
    RFC 1918 private LAN, unspecified (0.0.0.0), multicast, reserved, and TEST-NETs.
    """
    ip_obj = ipaddress.ip_address(ip_str.strip())
    if ip_obj.version != 4:
        raise ValueError(f"Only IPv4 addresses are supported for Spot VM benchmarks, got: {ip_str!r}")
    if (
        not ip_obj.is_global
        or ip_obj.is_multicast
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    ) and ip_obj.compressed != "127.0.0.1":
        raise ValueError(f"Disallowed non-global/multicast IPv4 target (SSRF/metadata/CGNAT guard): {ip_obj.compressed}")
    return ip_obj.compressed


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(sorted_vals[int(k)], 3)
    d = k - f
    return round(sorted_vals[f] * (1.0 - d) + sorted_vals[c] * d, 3)


def _summarize_ms(samples_ms: List[float]) -> Dict[str, Any]:
    s = sorted(samples_ms)
    if not s:
        return {"n": 0, "min_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0, "mean_ms": 0.0}
    return {
        "n": len(s),
        "min_ms": round(s[0], 3),
        "p50_ms": _percentile(s, 50.0),
        "p95_ms": _percentile(s, 95.0),
        "p99_ms": _percentile(s, 99.0),
        "max_ms": round(s[-1], 3),
        "mean_ms": round(statistics.mean(s), 3),
    }


def _summarize_us(samples_us: List[float]) -> Dict[str, Any]:
    s = sorted(samples_us)
    if not s:
        return {"n": 0, "p50_us": 0.0, "p95_us": 0.0, "p99_us": 0.0, "mean_us": 0.0, "ops_per_sec": 0.0}
    mean_us = statistics.mean(s)
    return {
        "n": len(s),
        "p50_us": _percentile(s, 50.0),
        "p95_us": _percentile(s, 95.0),
        "p99_us": _percentile(s, 99.0),
        "mean_us": round(mean_us, 3),
        "ops_per_sec": round(1_000_000.0 / mean_us, 1) if mean_us > 0 else 0.0,
    }


def run_local_benchmarks(iterations: int = 200) -> Dict[str, Any]:
    """Run deterministic local cryptographic engine & Rust unit benchmarks."""
    if not (1 <= iterations <= 10_000):
        raise ValueError(f"iterations must be in [1, 10000], got {iterations}")
    results: Dict[str, Any] = {}

    # 1. StandardMatcher across all 42 standard cryptographic profiles
    queries = [p.aliases[0] for p in STANDARD_ALGORITHM_CATALOG]
    sm_times_us: List[float] = []
    hits = 0
    total_q = max(iterations, len(queries) * 5)
    for i in range(total_q):
        q = queries[i % len(queries)]
        t0 = time.perf_counter_ns()
        res = match_standard_algorithm(q)
        dt_us = (time.perf_counter_ns() - t0) / 1000.0
        sm_times_us.append(dt_us)
        if res is not None:
            hits += 1
    results["standard_matcher"] = {
        "catalog_profiles": len(STANDARD_ALGORITHM_CATALOG),
        "queries_executed": total_q,
        "match_rate_pct": round(100.0 * hits / total_q, 2),
        **_summarize_us(sm_times_us),
    }

    # 2. JEPA-Sec Micro Open-Weights Inference Benchmark
    engine = JepaSecTinyEngine()
    sample_reports = [
        {"total_events": 120, "allowed_count": 120, "dropped_count": 0, "malformed_lines": 0, "drop_reasons": {}},
        {
            "total_events": 120,
            "allowed_count": 40,
            "dropped_count": 80,
            "malformed_lines": 0,
            "drop_reasons": {"ForbiddenLegacyGroup": 60, "LegacyTlsVersion": 20},
        },
        {"total_events": 250, "allowed_count": 250, "dropped_count": 0, "malformed_lines": 0, "drop_reasons": {}},
        {
            "total_events": 100,
            "allowed_count": 10,
            "dropped_count": 90,
            "malformed_lines": 4,
            "drop_reasons": {"DuplicateTlsExtension": 50, "ForbiddenIkeDhGroup": 40},
        },
    ]
    jepa_times_us: List[float] = []
    anomalies_detected = 0
    for i in range(iterations):
        rep = sample_reports[i % len(sample_reports)]
        t0 = time.perf_counter_ns()
        scored = engine.score_telemetry_report(rep)
        dt_us = (time.perf_counter_ns() - t0) / 1000.0
        jepa_times_us.append(dt_us)
        if scored.get("verdict") != "NORMAL_LATENT_MANIFOLD":
            anomalies_detected += 1
    results["jepa_sec_micro_inference"] = {
        "model_id": engine.verification["model_id"],
        "anomalies_flagged": anomalies_detected,
        **_summarize_us(jepa_times_us),
    }

    # 3. Plan B Wave B1 Multi-Stack Dry-Run Audit & Diff Generation Benchmark
    plan_times_ms: List[float] = []
    last_plan_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="socrate_bench_b1_") as td:
        root_td = Path(td)
        (root_td / "nginx.conf").write_text(
            "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve prime256v1:secp384r1;\n",
            encoding="utf-8",
        )
        (root_td / "traefik.yaml").write_text(
            "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n",
            encoding="utf-8",
        )
        (root_td / "cloudfront.tf").write_text(
            'resource "aws_cloudfront_distribution" "cdn" {\n'
            '  viewer_certificate {\n'
            '    minimum_protocol_version = "TLSv1.2_2025" /* legacy CDN */\n'
            '  }\n'
            '}\n',
            encoding="utf-8",
        )
        (root_td / "alb.tf").write_text(
            'resource "aws_lb_listener" "https" {\n'
            '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"\n'
            '}\n',
            encoding="utf-8",
        )
        (root_td / "legacy_cipher.conf").write_text(
            "cipher = AES-256-ECB\nbackup = 3DES\n",
            encoding="utf-8",
        )
        for _ in range(10):
            t0 = time.perf_counter_ns()
            plan = generate_industry_remediation_plan(root_td)
            plan_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_plan_summary = {
                "total_findings": plan["total_findings"],
                "p0_findings": plan["p0_findings"],
                "dry_run_patch_diffs_count": plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b1_dry_run_audit"] = {
        **last_plan_summary,
        **_summarize_ms(plan_times_ms),
    }

    # 3B. Plan B Wave B2 BN254 / ZK Ecosystem Audit & EIP-2537 Comparator Benchmark
    b2_times_ms: List[float] = []
    last_b2_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="socrate_bench_b2_") as td2:
        root_b2 = Path(td2)
        (root_b2 / "Groth16Verifier.sol").write_text(
            "contract V { function f() view returns (bool ok) { assembly { ok := staticcall(sub(gas(), 2000), 8, 0, 768, 0, 32) } } }\n"
            "contract Z { function g() view returns (bool) { return Pairing.pairingProd4(a,b,c,d,e,f,g,h); } }\n",
            encoding="utf-8",
        )
        (root_b2 / "prover.rs").write_text("use ark_bn254::Bn254;\nuse halo2curves::bn256::Fr;\n", encoding="utf-8")
        (root_b2 / "prove.js").write_text("const r = await snarkjs.groth16.fullProve(inp, wasm, zkey);\n", encoding="utf-8")
        for _ in range(10):
            t0 = time.perf_counter_ns()
            b2_rep = audit_bn254_directory(root_b2)
            cmp_rep = compare_bn254_migration_targets(pairing_pairs=4, msm_points=8)
            b2_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b2_summary = {
                "bn254_exposed": b2_rep["bn254_exposed"],
                "finding_count": b2_rep["finding_count"],
                "eip2537_stnfs_gain_bits": cmp_rep["targets"]["bls12_381_eip2537_interim"]["stnfs_gain_bits_over_bn254"],
                "eip2537_gas_delta_vs_bn254": cmp_rep["targets"]["bls12_381_eip2537_interim"]["gas_delta_vs_bn254"],
            }
    results["plan_b_wave_b2_bn254_zk_audit"] = {
        **last_b2_summary,
        **_summarize_ms(b2_times_ms),
    }

    # 3C. Plan B Wave B3 Enterprise VPN / IPsec RFC 8784 PPK Dry-Run Audit Benchmark
    b3_times_ms: List[float] = []
    last_b3_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="socrate_bench_b3_") as td3:
        root_b3 = Path(td3)
        (root_b3 / "ipsec_legacy.conf").write_text(
            "conn legacy-gw\n"
            "    keyexchange=ikev1\n"
            "    ikev2=no\n"
            "    ppk=no\n"
            "    ike=aes256-sha2_256;dh22\n"
            "    esp=aes256-sha2_256;modp2048s256\n",
            encoding="utf-8",
        )
        (root_b3 / "swanctl.conf").write_text(
            "connections {\n"
            "  gw {\n"
            "    proposals = aes256gcm16-prfsha384-modp1024s160\n"
            "    ppk_required = no\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        for _ in range(10):
            t0 = time.perf_counter_ns()
            b3_plan = generate_industry_remediation_plan(root_b3)
            b3_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b3_summary = {
                "total_findings": b3_plan["total_findings"],
                "dry_run_patch_diffs_count": b3_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in b3_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b3_vpn_ipsec_audit"] = {
        **last_b3_summary,
        **_summarize_ms(b3_times_ms),
    }

    # 3D. Plan B Wave B4 SSH PQ Hybrid + JWT/OIDC + Supply-Chain Dry-Run Audit Benchmark
    b4_times_ms: List[float] = []
    last_b4_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="socrate_bench_b4_") as td4:
        root_b4 = Path(td4)
        (root_b4 / "sshd_config").write_text(
            "KexAlgorithms diffie-hellman-group-exchange-sha256,curve25519-sha256\n"
            "HostKeyAlgorithms ssh-rsa,ecdsa-sha2-nistp256\n"
            "Ciphers aes256-cbc,aes128-ctr\n"
            "MACs hmac-sha2-256,hmac-sha1-etm@openssh.com\n",
            encoding="utf-8",
        )
        (root_b4 / "oidc_legacy.yaml").write_text(
            'alg: "none"\nverify_signature: false\nfallback_alg: RS256\n',
            encoding="utf-8",
        )
        (root_b4 / "release_sign.yml").write_text(
            "name: Release\non: [release]\npermissions:\n  id-token: write\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: sigstore/cosign-installer@v3\n      - run: cosign sign-blob --yes dist/app.tar.gz\n",
            encoding="utf-8",
        )
        for _ in range(10):
            t0 = time.perf_counter_ns()
            b4_plan = generate_industry_remediation_plan(root_b4)
            b4_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b4_summary = {
                "total_findings": b4_plan["total_findings"],
                "dry_run_patch_diffs_count": b4_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in b4_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b4_ssh_jwt_supplychain_audit"] = {
        **last_b4_summary,
        **_summarize_ms(b4_times_ms),
    }

    # 3E. Plan B Wave B5 / REX-003 secp256k1 Custody (BIP-360 P2MR / EIP-7702 / Safe Commit-Reveal) Benchmark
    from socrate_crypto.secp256k1_custody import audit_secp256k1_custody_manifest, encode_segwit_test_address

    b5_times_ms: List[float] = []
    last_b5_summary: Dict[str, Any] = {}
    b5_manifest = {
        "accounts": [
            {"chain": "bitcoin", "address": "04" + "ab" * 64, "script_type": "P2PK", "balance_usd": 1_500_000},
            {"chain": "bitcoin", "address": encode_segwit_test_address("bc", 1, b"\x11" * 32), "script_type": "P2TR", "balance_usd": 2_000_000},
            {"chain": "bitcoin", "address": encode_segwit_test_address("bc", 2, b"\x22" * 32), "script_type": "P2MR", "balance_usd": 4_000_000},
            {"chain": "ethereum", "address": "0x" + "1" * 40, "account_type": "EIP7702_COMMIT_REVEAL", "commit_reveal_enabled": True, "guardian_threshold": 3, "min_reveal_delay_seconds": 3600, "balance_usd": 1_200_000},
            {"chain": "ethereum", "address": "0x" + "2" * 40, "account_type": "SAFE_COMMIT_REVEAL", "commit_reveal_enabled": True, "guardian_threshold": 3, "min_reveal_delay_seconds": 3600, "balance_usd": 6_000_000},
            {"chain": "ethereum", "address": "0x0000000000000000000000000000000000000000", "account_type": "SAFE_COMMIT_REVEAL", "commit_reveal_enabled": True, "guardian_threshold": 3, "min_reveal_delay_seconds": 3600, "balance_usd": 100_000},
        ]
    }
    for _ in range(25):
        t0 = time.perf_counter_ns()
        b5_rep = audit_secp256k1_custody_manifest(b5_manifest)
        b5_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        last_b5_summary = {
            "custody_posture": b5_rep["custody_posture"],
            "immediate_sweep_queue_count": b5_rep["immediate_sweep_queue_count"],
            "btc_bip360_p2mr_count": b5_rep["readiness_summary"]["btc_bip360_p2mr_count"],
            "eth_eip7702_delegated_eoa_count": b5_rep["readiness_summary"]["eth_eip7702_delegated_eoa_count"],
            "exposed_balance_usd": b5_rep["exposed_balance_usd"],
        }
    results["plan_b_wave_b5_secp256k1_custody_audit"] = {
        **last_b5_summary,
        **_summarize_ms(b5_times_ms),
    }

    # 3F. REX-004 Data-Tier TLS 1.3 (PostgreSQL, Redis/Valkey, Apache Kafka) Dry-Run Audit Benchmark
    rex4_times_ms: List[float] = []
    last_rex4_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="socrate_bench_rex004_") as td_r4:
        root_r4 = Path(td_r4)
        (root_r4 / "postgresql.conf").write_text(
            "ssl = off\n"
            "ssl_min_protocol_version = 'TLSv1.2'\n"
            "ssl_max_protocol_version = 'TLSv1.2'\n"
            "ssl_ecdh_curve = 'prime256v1'\n"
            "password_encryption = 'md5'\n",
            encoding="utf-8",
        )
        (root_r4 / "redis.conf").write_text(
            "port 6379\n"
            "tls-port 6380\n"
            'tls-protocols "TLSv1.2 TLSv1.3"\n'
            "tls-auth-clients no\n"
            "tls-replication no\n",
            encoding="utf-8",
        )
        (root_r4 / "kafka_server.properties").write_text(
            "listeners=PLAINTEXT://0.0.0.0:9092\n"
            "security.inter.broker.protocol=PLAINTEXT\n"
            "ssl.protocol=TLSv1.2\n"
            "ssl.enabled.protocols=TLSv1.2,TLSv1.3\n"
            "ssl.endpoint.identification.algorithm=\n"
            "ssl.client.auth=none\n",
            encoding="utf-8",
        )
        for _ in range(10):
            t0 = time.perf_counter_ns()
            r4_plan = generate_industry_remediation_plan(root_r4)
            rex4_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_rex4_summary = {
                "total_findings": r4_plan["total_findings"],
                "dry_run_patch_diffs_count": r4_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in r4_plan["standard_algorithm_matches"]],
            }
    results["rex004_data_tier_tls13_audit"] = {
        **last_rex4_summary,
        **_summarize_ms(rex4_times_ms),
    }

    # 3G. REX-005 `socrate-crypto doctor` Environment Preflight Benchmark
    from socrate_crypto.doctor import run_environment_doctor

    rex5_times_ms: List[float] = []
    last_rex5_summary: Dict[str, Any] = {}
    for _ in range(3):
        t0 = time.perf_counter_ns()
        d_rep = run_environment_doctor(repo_root=ROOT, tcp_ports=(), udp_ports=())
        rex5_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        last_rex5_summary = {
            "overall_status": d_rep["overall_status"],
            "ready_for_local_shield": d_rep["ready_for_local_shield"],
            "total_checks": d_rep["summary"]["total_checks"],
            "required_fail_count": d_rep["summary"]["required_fail_count"],
        }
    results["rex005_doctor_preflight"] = {
        **last_rex5_summary,
        **_summarize_ms(rex5_times_ms),
    }

    # 3H. REX-006 Top OSS Web/Runtime Stacks TLS 1.3 (PHP, MySQL, MongoDB, RabbitMQ, Node.js, Python) Benchmark
    rex6_times_ms: List[float] = []
    last_rex6_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="socrate_bench_rex006_") as td_r6:
        root_r6 = Path(td_r6)
        (root_r6 / "client.php").write_text(
            "<?php\n"
            "$opts = ['ssl' => ['verify_peer' => false, 'allow_self_signed' => true, 'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]];\n"
            "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\n",
            encoding="utf-8",
        )
        (root_r6 / "my.cnf").write_text(
            "[mysqld]\nrequire_secure_transport = OFF\ntls_version = TLSv1.2,TLSv1.3\n",
            encoding="utf-8",
        )
        (root_r6 / "mongod.yaml").write_text(
            "net:\n  tls:\n    mode: allowTLS\n    allowInvalidCertificates: true\n",
            encoding="utf-8",
        )
        (root_r6 / "rabbitmq.conf").write_text(
            "ssl_options.versions.1 = tlsv1.2\nssl_options.verify = verify_none\nssl_options.fail_if_no_peer_cert = false\n",
            encoding="utf-8",
        )
        (root_r6 / "server.mjs").write_text("const opts = { rejectUnauthorized: false };\n", encoding="utf-8")
        (root_r6 / ".env").write_text("NODE_TLS_REJECT_UNAUTHORIZED=0\n", encoding="utf-8")
        (root_r6 / "wsgi.py").write_text("import ssl\nctx = ssl._create_unverified_context()\n", encoding="utf-8")
        for _ in range(10):
            t0 = time.perf_counter_ns()
            r6_plan = generate_industry_remediation_plan(root_r6)
            rex6_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_rex6_summary = {
                "total_findings": r6_plan["total_findings"],
                "dry_run_patch_diffs_count": r6_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in r6_plan["standard_algorithm_matches"]],
            }
    results["rex006_oss_stacks_tls13_audit"] = {
        **last_rex6_summary,
        **_summarize_ms(rex6_times_ms),
    }

    # 3I. Plan B Wave B6 CBOM Governance Gate & SIEM (CEF / OCSF / Prometheus) Export Benchmark
    from socrate_crypto.siem_governance import (
        evaluate_cbom_governance_gate,
        export_findings_to_cef,
        export_findings_to_ocsf,
        export_plan_to_prometheus,
    )

    b6_times_ms: List[float] = []
    last_b6_summary: Dict[str, Any] = {}
    sample_cbom_pass = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "cryptographic-asset", "name": "TLS 1.3", "cryptoProperties": {"protocolProperties": {"type": "tls", "version": "1.3"}}},
            {"type": "cryptographic-asset", "name": "secp384r1"},
            {"type": "cryptographic-asset", "name": "X25519MLKEM768"},
            {"type": "cryptographic-asset", "name": "ML-KEM-1024"},
        ],
    }
    sample_cbom_fail = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "cryptographic-asset", "name": "TLSv1.2"},
            {"type": "cryptographic-asset", "name": "secp256r1"},
            {"type": "cryptographic-asset", "name": "AES-256-ECB"},
        ],
    }
    sample_findings = [
        {"rule_id": "tls-legacy-protocol", "severity": "CRITICAL", "standard": "NSA PP-26-4956", "location": "nginx.conf:4", "summary": "Legacy TLSv1.2", "matched_token": "TLSv1.2", "remediation": "Upgrade to TLSv1.3"},
        {"rule_id": "ecc-p256-standalone", "severity": "HIGH", "standard": "Chrome 164", "location": "ca.pem:1", "summary": "P-256 CA", "matched_token": "secp256r1", "remediation": "Re-chain to P-384"},
    ]
    sample_plan = {"total_findings": 2, "dry_run_patch_diffs_count": 1, "workstreams": [{"workstream": "B1", "findings": 2, "p0_findings": 2, "p1_findings": 0}]}
    for _ in range(25):
        t0 = time.perf_counter_ns()
        gov_ok = evaluate_cbom_governance_gate(sample_cbom_pass, min_pqc_or_interim_ratio=0.9)
        gov_bad = evaluate_cbom_governance_gate(sample_cbom_fail)
        cef_l = export_findings_to_cef(sample_findings)
        ocsf_l = export_findings_to_ocsf(sample_findings)
        prom_s = export_plan_to_prometheus(sample_plan, cbom_governance=gov_ok)
        b6_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        last_b6_summary = {
            "clean_cbom_verdict": gov_ok["verdict"],
            "legacy_cbom_verdict": gov_bad["verdict"],
            "cef_lines": len(cef_l),
            "ocsf_records": len(ocsf_l),
            "prometheus_bytes": len(prom_s),
        }
    results["plan_b_wave_b6_cbom_siem_governance"] = {
        **last_b6_summary,
        **_summarize_ms(b6_times_ms),
    }

    # 3J. Plan B Wave B1.2 Enterprise Runtimes (Java/Spring Boot, Go, Rust, Elasticsearch/OpenSearch, Postfix) Benchmark
    b12_times_ms: List[float] = []
    last_b12_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="socrate_bench_b12_") as td_b12:
        root_b12 = Path(td_b12)
        (root_b12 / "application.yml").write_text(
            "server:\n  ssl:\n    enabled: false\nserver.ssl.enabled-protocols: TLSv1.2,TLSv1.3\n",
            encoding="utf-8",
        )
        (root_b12 / "server.go").write_text(
            "package main\nimport \"crypto/tls\"\nvar cfg = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}\n",
            encoding="utf-8",
        )
        (root_b12 / "client.rs").write_text(
            "fn mk() { let _ = reqwest::Client::builder().danger_accept_invalid_certs(true); }\n",
            encoding="utf-8",
        )
        (root_b12 / "elasticsearch.yml").write_text(
            "xpack.security.enabled: false\n"
            "xpack.security.http.ssl.verification_mode: none\n"
            "xpack.security.transport.ssl.supported_protocols: [\"TLSv1.2\"]\n",
            encoding="utf-8",
        )
        (root_b12 / "main.cf").write_text(
            "smtpd_tls_security_level = none\n"
            "smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3\n"
            "smtpd_tls_mandatory_ciphers = medium\n",
            encoding="utf-8",
        )
        for _ in range(10):
            t0 = time.perf_counter_ns()
            b12_plan = generate_industry_remediation_plan(root_b12)
            b12_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b12_summary = {
                "total_findings": b12_plan["total_findings"],
                "dry_run_patch_diffs_count": b12_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in b12_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b1_2_enterprise_runtimes_audit"] = {
        **last_b12_summary,
        **_summarize_ms(b12_times_ms),
    }

    # 3K. Plan B Wave B2.2 ZK Ecosystem (Noir/Barretenberg, Halo2, Vyper, BN254 SNARK-wrapped STARK) Benchmark
    b22_times_ms: List[float] = []
    last_b22_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="socrate_bench_b22_") as td_b22:
        root_b22 = Path(td_b22)
        (root_b22 / "SP1Gateway.sol").write_text(
            "contract GW { SP1VerifierGroth16 public verifier; }\n",
            encoding="utf-8",
        )
        (root_b22 / "circuit.nr").write_text(
            "fn main(x: Field, y: pub Field) { assert(x * x == y); }\n",
            encoding="utf-8",
        )
        (root_b22 / "Nargo.toml").write_text(
            '[package]\nname = "demo"\ntype = "bin"\n',
            encoding="utf-8",
        )
        (root_b22 / "halo2_prover.rs").write_text(
            "use halo2curves::bn256::Bn256;\nfn prove() {}\n",
            encoding="utf-8",
        )
        (root_b22 / "pairing.vy").write_text(
            "@external\ndef check(d: Bytes[384]) -> Bytes[32]:\n    return raw_call(convert(8, address), d, max_outsize=32, is_static_call=True)\n",
            encoding="utf-8",
        )
        (root_b22 / "prove.ts").write_text(
            'import { UltraHonkBackend } from "@aztec/bb.js";\n',
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            b22_rep = audit_bn254_directory(root_b22)
            b22_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b22_summary = {
                "bn254_exposed": b22_rep["bn254_exposed"],
                "finding_count": b22_rep["finding_count"],
                "files_scanned": b22_rep["files_scanned"],
                "readiness": b22_rep["migration_readiness"],
            }
    results["plan_b_wave_b2_2_zk_ecosystem_audit"] = {
        **last_b22_summary,
        **_summarize_ms(b22_times_ms),
    }

    # 3L. Plan B Wave B3.2 Enterprise VPN, Service Mesh mTLS & Cloud Site-to-Site VPN Benchmark
    b32_times_ms: List[float] = []
    last_b32_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="socrate_bench_b32_") as td_b32:
        root_b32 = Path(td_b32)
        (root_b32 / "wg0.conf").write_text(
            "[Interface]\nListenPort = 51820\n\n[Peer]\nPublicKey = <PEER_PUBKEY>\nAllowedIPs = 10.66.0.2/32\n",
            encoding="utf-8",
        )
        (root_b32 / "server.ovpn").write_text(
            "proto udp\ndev tun\ntls-server\ntls-version-min 1.2\ncipher BF-CBC\nauth SHA1\necdh-curve prime256v1\ntls-auth ta.key 0\n",
            encoding="utf-8",
        )
        (root_b32 / "mesh.yaml").write_text(
            "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n---\n"
            "apiVersion: install.istio.io/v1alpha1\nkind: IstioOperator\nspec:\n  meshConfig:\n    meshMTLS:\n      minProtocolVersion: TLSV1_2\n---\n"
            "encryption:\n  enabled: true\n  type: wireguard\n  strictMode:\n    enabled: false\n",
            encoding="utf-8",
        )
        (root_b32 / "aws_vpn.tf").write_text(
            'resource "aws_vpn_connection" "legacy" {\n'
            '  tunnel1_ike_versions = ["ikev1", "ikev2"]\n'
            '  tunnel1_phase1_dh_group_numbers = [2, 14]\n'
            '  tunnel1_phase1_encryption_algorithms = ["AES128"]\n'
            '  tunnel1_phase1_integrity_algorithms = ["SHA1"]\n'
            '}\n',
            encoding="utf-8",
        )
        for _ in range(10):
            t0 = time.perf_counter_ns()
            b32_plan = generate_industry_remediation_plan(root_b32)
            b32_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b32_summary = {
                "total_findings": b32_plan["total_findings"],
                "dry_run_patch_diffs_count": b32_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in b32_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b3_2_vpn_mesh_audit"] = {
        **last_b32_summary,
        **_summarize_ms(b32_times_ms),
    }

    # 3M. Plan B Wave B4.2 OpenSSH Client PQC, Git Signing & Kyverno/Sigstore/GitLab CI Supply-Chain Benchmark
    b42_times_ms: List[float] = []
    last_b42_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="socrate_bench_b42_") as td_b42:
        root_b42 = Path(td_b42)
        (root_b42 / "ssh_config").write_text(
            "Host *\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  ForwardAgent yes\n  RequiredRSASize 2048\n  HostKeyAlgorithms ssh-rsa\n",
            encoding="utf-8",
        )
        (root_b42 / "kyverno_policy.yaml").write_text(
            "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nspec:\n  validationFailureAction: Audit\n  failurePolicy: Ignore\n"
            "  rules:\n    - name: v\n      verifyImages:\n        - verifyDigest: false\n          mutateDigest: false\n          required: false\n",
            encoding="utf-8",
        )
        (root_b42 / ".gitlab-ci.yml").write_text(
            "stages:\n  - sign\ncosign_job:\n  stage: sign\n  image: cgr.dev/chainguard/cosign:latest\n  script:\n    - cosign sign --yes $IMAGE_REF\n",
            encoding="utf-8",
        )
        (root_b42 / ".gitconfig").write_text(
            "[commit]\n  gpgSign = false\n[transfer]\n  fsckObjects = false\n[http]\n  sslVerify = false\n",
            encoding="utf-8",
        )
        for _ in range(10):
            t0 = time.perf_counter_ns()
            b42_plan = generate_industry_remediation_plan(root_b42)
            b42_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b42_summary = {
                "total_findings": b42_plan["total_findings"],
                "dry_run_patch_diffs_count": b42_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in b42_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b4_2_supplychain_ssh_audit"] = {
        **last_b42_summary,
        **_summarize_ms(b42_times_ms),
    }

    # 3N. Plan B Wave B5.2 BIP-380 Bitcoin Descriptor & EIP-7702 / ERC-4337 Custody Guard Benchmark
    from socrate_crypto.secp256k1_custody import audit_btc_output_descriptors, descsum_create

    b52_times_ms: List[float] = []
    last_b52_summary: Dict[str, Any] = {}
    sample_pk_hex = "02" + ("11" * 32)
    sample_pk2_hex = "03" + ("22" * 32)
    sample_xonly = "a" * 64
    sample_descriptors = [
        f"pk({sample_pk_hex})#{descsum_create(f'pk({sample_pk_hex})')}",
        f"tr({sample_xonly})#{descsum_create(f'tr({sample_xonly})')}",
        (
            f"wsh(sortedmulti(2,[aabbccdd/48h/0h/0h/2h]{sample_pk_hex},[11223344/48h/0h/0h/2h]{sample_pk2_hex}))#"
            + descsum_create(f"wsh(sortedmulti(2,[aabbccdd/48h/0h/0h/2h]{sample_pk_hex},[11223344/48h/0h/0h/2h]{sample_pk2_hex}))")
        ),
        "wsh(sortedmulti(2,02" + ("33" * 32) + ",03" + ("44" * 32) + "))#badcheck",
    ]
    with tempfile.TemporaryDirectory(prefix="socrate_bench_b52_") as td_b52:
        root_b52 = Path(td_b52)
        (root_b52 / "treasury_descriptors.desc").write_text(
            f"pk({sample_pk_hex})\ntr({sample_xonly})\n",
            encoding="utf-8",
        )
        (root_b52 / "custody_policy.yaml").write_text(
            "custody:\n"
            "  commit_reveal_enabled: false\n"
            "  guardian_threshold: 1\n"
            "  min_reveal_delay_seconds: 60\n"
            "  allow_eip7702_delegated_eoa: true\n"
            "  allow_p2tr_cold_storage: true\n",
            encoding="utf-8",
        )
        (root_b52 / "treasury_signer.ts").write_text(
            "const auth = await walletClient.signAuthorization({ contractAddress: impl });\n",
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            desc_rep = audit_btc_output_descriptors(sample_descriptors)
            b52_plan = generate_industry_remediation_plan(root_b52)
            b52_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b52_summary = {
                "descriptors_audited": desc_rep["descriptor_count"],
                "descriptor_findings": desc_rep["exposed_descriptor_count"],
                "descriptor_posture": desc_rep["descriptor_posture"],
                "config_findings": b52_plan["total_findings"],
                "matched_standards": [m["canonical_name"] for m in b52_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b5_2_custody_descriptors_aa_audit"] = {
        **last_b52_summary,
        **_summarize_ms(b52_times_ms),
    }

    # 3O. Plan B Wave B6.2 CBOM Drift/Regression Diff, OASIS SARIF v2.1.0 & OPA/K8s Governance Audit Benchmark
    from socrate_crypto.siem_governance import diff_cbom_governance_snapshots, export_findings_to_sarif

    b62_times_ms: List[float] = []
    last_b62_summary: Dict[str, Any] = {}
    b62_base_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "cryptographic-asset", "name": "TLS 1.3"},
            {"type": "cryptographic-asset", "name": "secp384r1"},
            {"type": "cryptographic-asset", "name": "X25519MLKEM768"},
        ],
    }
    b62_upgrade_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "cryptographic-asset", "name": "TLS 1.3"},
            {"type": "cryptographic-asset", "name": "secp384r1"},
            {"type": "cryptographic-asset", "name": "X25519MLKEM768"},
            {"type": "cryptographic-asset", "name": "ML-DSA-87"},
        ],
    }
    b62_regress_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "cryptographic-asset", "name": "TLS 1.3"},
            {"type": "cryptographic-asset", "name": "secp256r1"},
            {"type": "cryptographic-asset", "name": "AES-256-ECB"},
        ],
    }
    with tempfile.TemporaryDirectory(prefix="socrate_bench_b62_") as td_b62:
        root_b62 = Path(td_b62)
        (root_b62 / "cbom_governance_policy.json").write_text(
            '{"max_forbidden": 1, "max_deprecated_deadline": 2, "allow_unknown": true, "allow_empty": true, "enforcement": "warn"}\n',
            encoding="utf-8",
        )
        (root_b62 / "cbom_gate.rego").write_text(
            "package socrateai.cbom\ndefault allow := true\n",
            encoding="utf-8",
        )
        (root_b62 / "cbom_cronjob.yaml").write_text(
            "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: cryptoshield-cbom-audit\n"
            "spec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers:\n"
            "            - name: audit\n              securityContext:\n                privileged: true\n                runAsNonRoot: false\n",
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            d_pass = diff_cbom_governance_snapshots(b62_base_cbom, b62_upgrade_cbom)
            d_fail = diff_cbom_governance_snapshots(b62_base_cbom, b62_regress_cbom)
            b62_plan = generate_industry_remediation_plan(root_b62)
            sarif_doc = export_findings_to_sarif(sample_findings)
            b62_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b62_summary = {
                "upgrade_diff_verdict": d_pass["regression_verdict"],
                "regression_diff_verdict": d_fail["regression_verdict"],
                "regression_reasons": len(d_fail["regressions"]),
                "sarif_results": len(sarif_doc["runs"][0]["results"]),
                "sarif_version": sarif_doc["version"],
                "governance_config_findings": b62_plan["total_findings"],
            }
    results["plan_b_wave_b6_2_cbom_diff_sarif_governance"] = {
        **last_b62_summary,
        **_summarize_ms(b62_times_ms),
    }

    # 3P. Plan B Wave B1.3 Multi-Cloud Edge Gateways (GCP/Azure/Kong) & .NET Kestrel/HttpClient TLS 1.3 Benchmark
    b13_times_ms: List[float] = []
    last_b13_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="socrate_bench_b13_") as td_b13:
        root_b13 = Path(td_b13)
        (root_b13 / "gcp_lb.tf").write_text(
            'resource "google_compute_ssl_policy" "legacy" {\n'
            '  name = "legacy"\n'
            '  profile = "COMPATIBLE"\n'
            '  min_tls_version = "TLS_1_2"\n'
            '}\n',
            encoding="utf-8",
        )
        (root_b13 / "azure_gw.tf").write_text(
            'resource "azurerm_application_gateway" "legacy" {\n'
            '  ssl_policy {\n'
            '    policy_type = "Predefined"\n'
            '    policy_name = "AppGwSslPolicy20170401"\n'
            '  }\n'
            '}\n'
            'resource "azurerm_storage_account" "legacy_sa" {\n'
            '  min_tls_version = "TLS1_0"\n'
            '}\n',
            encoding="utf-8",
        )
        (root_b13 / "kong.conf").write_text(
            "nginx_http_ssl_protocols = TLSv1.2 TLSv1.3\n"
            "nginx_http_ssl_session_tickets = on\n"
            "lua_ssl_verify_depth = 0\n"
            "pg_ssl_verify = off\n",
            encoding="utf-8",
        )
        (root_b13 / "Program.cs").write_text(
            "handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;\n"
            "handler.CheckCertificateRevocationList = false;\n"
            "opts.SslProtocols = SslProtocols.Tls12;\n",
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            b13_plan = generate_industry_remediation_plan(root_b13)
            b13_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b13_summary = {
                "total_findings": b13_plan["total_findings"],
                "dry_run_patch_diffs_count": b13_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in b13_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b1_3_cloud_gateways_dotnet_audit"] = {
        **last_b13_summary,
        **_summarize_ms(b13_times_ms),
    }

    # 3Q. Plan B Wave B2.3 zkVM (SP1 / RISC Zero / Cairo Garaga) & FRI Soundness Migration Benchmark
    b23_times_ms: List[float] = []
    last_b23_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="socrate_bench_b23_") as td_b23:
        root_b23 = Path(td_b23)
        (root_b23 / "sp1_prover.rs").write_text(
            "use sp1_sdk::{ProverClient, SP1ProofMode, SP1Stdin};\n"
            "pub fn prove() {\n"
            "    let client = ProverClient::from_env();\n"
            "    let _mode = SP1ProofMode::Plonk;\n"
            "    let _p = client.prove(&pk, &SP1Stdin::new()).groth16().run();\n"
            "}\n",
            encoding="utf-8",
        )
        (root_b23 / "risc0_prover.rs").write_text(
            "use risc0_zkvm::{ProverOpts, InnerReceipt};\n"
            "pub fn run() {\n"
            "    let _o = ProverOpts::groth16();\n"
            "    let _f = InnerReceipt::Fake;\n"
            "}\n",
            encoding="utf-8",
        )
        (root_b23 / "garaga.cairo").write_text(
            "fn v(p: Span<felt252>) -> bool { verify_groth16_proof_bn254(p) }\n",
            encoding="utf-8",
        )
        (root_b23 / "Dockerfile").write_text(
            "FROM debian:bookworm-slim\n"
            "ENV RISC0_DEV_MODE=off\n"
            "ENV SP1_PROVER mock\n",
            encoding="utf-8",
        )
        (root_b23 / "fri_cfg.yaml").write_text(
            "stark:\n"
            "  blowup_factor: 4\n"
            "  num_queries: 28\n",
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            b23_plan = generate_industry_remediation_plan(root_b23)
            b23_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b23_summary = {
                "total_findings": b23_plan["total_findings"],
                "dry_run_patch_diffs_count": b23_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in b23_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b2_3_zkvm_stark_audit"] = {
        **last_b23_summary,
        **_summarize_ms(b23_times_ms),
    }

    # 3R. Plan B Wave B3.3 Multi-Cloud HA VPN (GCP/Azure), Linkerd P-384 mTLS & Tailscale/Headscale ZTNA Benchmark
    b33_times_ms: List[float] = []
    last_b33_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as td_b33:
        root_b33 = Path(td_b33)
        (root_b33 / "azure_vpn.tf").write_text(
            'resource "azurerm_virtual_network_gateway_connection" "branch" {\n'
            '  type                = "IPsec"\n'
            '  connection_protocol = "IKEv1"\n'
            '  shared_key          = "SuperSecretAzurePsk2026"\n'
            '  ipsec_policy {\n'
            '    dh_group         = "DHGroup2"\n'
            '    ike_encryption   = "AES128"\n'
            '    ike_integrity    = "SHA1"\n'
            '    ipsec_encryption = "AES128"\n'
            '    ipsec_integrity  = "SHA1"\n'
            '    pfs_group        = "None"\n'
            '  }\n'
            '}\n',
            encoding="utf-8",
        )
        (root_b33 / "gcp_ha_vpn.tf").write_text(
            'resource "google_compute_vpn_tunnel" "t0" {\n'
            '  ike_version   = 1\n'
            '  shared_secret = "HardcodedGcpSecretValue123456"\n'
            '}\n',
            encoding="utf-8",
        )
        (root_b33 / "linkerd_mesh.yaml").write_text(
            "apiVersion: v1\n"
            "kind: Namespace\n"
            "metadata:\n"
            "  name: payments\n"
            "  annotations:\n"
            "    config.linkerd.io/default-inbound-policy: all-unauthenticated\n"
            "---\n"
            "apiVersion: policy.linkerd.io/v1alpha1\n"
            "kind: MeshTLSAuthentication\n"
            "metadata:\n"
            "  name: any-mesh\n"
            "spec:\n"
            "  identities:\n"
            '    - "*"\n',
            encoding="utf-8",
        )
        (root_b33 / "tailscale_policy.hujson").write_text(
            "{\n"
            '  // Legacy wide-open ZTNA policy\n'
            '  "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],\n'
            '  "ssh": [{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:prod"], "users": ["root"]}]\n'
            "}\n",
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            b33_plan = generate_industry_remediation_plan(root_b33)
            b33_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b33_summary = {
                "total_findings": b33_plan["total_findings"],
                "dry_run_patch_diffs_count": b33_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in b33_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b3_3_multi_cloud_vpn_mesh_ztna_audit"] = {
        **last_b33_summary,
        **_summarize_ms(b33_times_ms),
    }

    # 3S. Plan B Wave B4.3 CI/CD SLSA/OIDC, SPIFFE/SPIRE P-384, Vault PKI/OIDC & Sigstore ClusterImagePolicy Benchmark
    b43_times_ms: List[float] = []
    last_b43_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as td_b43:
        root_b43 = Path(td_b43)
        (root_b43 / "gha_release.yml").write_text(
            "name: Unsafe Release\n"
            "on:\n"
            "  pull_request_target:\n"
            "permissions: write-all\n"
            "jobs:\n"
            "  release:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
            "        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n"
            "      - run: cosign verify --insecure-ignore-tlog --certificate-identity-regexp '.*' ghcr.io/org/app:v1\n",
            encoding="utf-8",
        )
        (root_b43 / "spire_server.conf").write_text(
            "server {\n"
            '    trust_domain = "bad.internal"\n'
            '    ca_key_type = "ec-p256"\n'
            '    default_x509_svid_ttl = "168h"\n'
            "}\n"
            "agent {\n"
            '    trust_domain = "bad.internal"\n'
            "    insecure_bootstrap = true\n"
            "}\n",
            encoding="utf-8",
        )
        (root_b43 / "vault_pki.tf").write_text(
            'resource "vault_pki_secret_backend_root_cert" "root" {\n'
            '  backend        = "pki"\n'
            '  type           = "internal"\n'
            '  common_name    = "Weak Root"\n'
            '  key_type       = "rsa"\n'
            "  key_bits       = 2048\n"
            "  signature_bits = 256\n"
            "}\n"
            'resource "vault_pki_secret_backend_role" "wide" {\n'
            '  backend                     = "pki"\n'
            '  name                        = "wide"\n'
            '  key_type                    = "ec"\n'
            "  allow_any_name              = true\n"
            "  allow_wildcard_certificates = true\n"
            "}\n"
            'resource "vault_jwt_auth_backend" "jwt" {\n'
            '  path               = "jwt"\n'
            '  jwt_supported_algs = ["RS256"]\n'
            "}\n"
            'resource "vault_jwt_auth_backend_role" "open" {\n'
            '  backend    = "jwt"\n'
            '  role_name  = "open"\n'
            '  user_claim = "sub"\n'
            "}\n",
            encoding="utf-8",
        )
        (root_b43 / "sigstore_cip.yaml").write_text(
            "apiVersion: policy.sigstore.dev/v1beta1\n"
            "kind: ClusterImagePolicy\n"
            "metadata:\n"
            "  name: bad-cip\n"
            "spec:\n"
            "  mode: warn\n"
            "  authorities:\n"
            "    - key:\n"
            '        kms: "gcpkms://projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"\n'
            "      ctlog:\n"
            "        insecureIgnoreTlog: true\n",
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            b43_plan = generate_industry_remediation_plan(root_b43)
            b43_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b43_summary = {
                "total_findings": b43_plan["total_findings"],
                "dry_run_patch_diffs_count": b43_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in b43_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b4_3_ci_oidc_supplychain_audit"] = {
        **last_b43_summary,
        **_summarize_ms(b43_times_ms),
    }

    # 3T. Plan B Wave B5.3 Binary PSBT v2, HSM Hedged ECDSA, Safe Timelock & MPC Custody Benchmark
    from socrate_crypto.secp256k1_custody import audit_psbt_bytes, build_test_psbt_v2

    b53_times_ms: List[float] = []
    last_b53_summary: Dict[str, Any] = {}
    _p2tr_spk = b"\x51\x20" + b"\xcc" * 32
    _p2pk_spk = b"\x21\x02" + b"\xdd" * 32 + b"\xac"
    _hostile_psbt = build_test_psbt_v2(
        inputs=[{"witness_utxo_sats": 100_000, "witness_utxo_spk": _p2tr_spk, "sighash_type": 0x82, "bip32_derivation": False}],
        outputs=[
            {"amount_sats": 40_000, "script_pubkey": _p2tr_spk},
            {"amount_sats": 40_000, "script_pubkey": _p2pk_spk},
        ],
    )
    with tempfile.TemporaryDirectory() as td_b53:
        root_b53 = Path(td_b53)
        (root_b53 / "hsm_bad.yaml").write_text(
            "apiVersion: custody.socrateai.org/v1\n"
            "kind: HsmCustodySignerPolicy\n"
            "spec:\n"
            "  fips_140_3_level_min: 2\n"
            "  ecdsa_nonce_mode: RAW_UNHEDGED_DETERMINISTIC\n"
            "  post_sign_self_verify_required: false\n"
            "  key_extractable: true\n"
            "  allow_raw_hash_blind_signing: true\n",
            encoding="utf-8",
        )
        (root_b53 / "safe_bad.json").write_text(
            '{\n'
            '  "schema": "socrateai.eth_safe_timelock_guard_policy/v1",\n'
            '  "forbid_eip7702_delegated_owners": false,\n'
            '  "min_owner_threshold": 1,\n'
            '  "timelock_delay_seconds": 60,\n'
            '  "allow_delegatecall": true,\n'
            '  "allow_blind_eth_sign": true,\n'
            '  "allow_unlimited_erc20_approvals": true\n'
            '}\n',
            encoding="utf-8",
        )
        (root_b53 / "mpc_bad.yaml").write_text(
            "apiVersion: custody.socrateai.org/v1\n"
            "kind: MpcThresholdCustodyPolicy\n"
            "spec:\n"
            "  protocol_allowlist: [GG20]\n"
            "  require_identifiable_abort: false\n"
            "  require_paillier_blum_and_no_small_factors_zkp: false\n"
            "  forbid_single_vendor_colocated_shares: false\n"
            "  min_threshold_t: 1\n",
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            psbt_rep = audit_psbt_bytes(_hostile_psbt)
            b53_plan = generate_industry_remediation_plan(root_b53)
            b53_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b53_summary = {
                "psbt_verdict": psbt_rep["verdict"],
                "psbt_findings": psbt_rep["finding_count"],
                "policy_findings": b53_plan["total_findings"],
                "dry_run_patch_diffs_count": b53_plan["dry_run_patch_diffs_count"],
            }
    results["plan_b_wave_b5_3_psbt_hsm_mpc_custody_audit"] = {
        **last_b53_summary,
        **_summarize_ms(b53_times_ms),
    }

    # 3U. Plan B Wave B6.3 In-Toto v1 Attestation, K8s VAP (CEL), OTel Collector & Multi-Framework Compliance Benchmark
    from socrate_crypto.siem_governance import (
        build_in_toto_cbom_attestation,
        evaluate_compliance_frameworks,
        verify_in_toto_cbom_attestation,
    )

    b63_times_ms: List[float] = []
    last_b63_summary: Dict[str, Any] = {}
    _b63_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "cryptographic-asset", "name": "TLS-1.3", "cryptoProperties": {"assetType": "protocol"}},
            {"type": "cryptographic-asset", "name": "ML-KEM-1024", "cryptoProperties": {"assetType": "algorithm"}},
            {"type": "cryptographic-asset", "name": "ML-DSA-87", "cryptoProperties": {"assetType": "algorithm"}},
            {"type": "cryptographic-asset", "name": "NIST-P384", "cryptoProperties": {"assetType": "algorithm"}},
        ],
    }
    _b63_sha = "c" * 64
    with tempfile.TemporaryDirectory() as td_b63:
        root_b63 = Path(td_b63)
        (root_b63 / "vap_bad.yaml").write_text(
            "apiVersion: admissionregistration.k8s.io/v1\n"
            "kind: ValidatingAdmissionPolicy\n"
            "metadata:\n"
            "  name: bad-vap\n"
            "spec:\n"
            "  failurePolicy: Ignore\n"
            "---\n"
            "apiVersion: admissionregistration.k8s.io/v1\n"
            "kind: ValidatingAdmissionPolicyBinding\n"
            "metadata:\n"
            "  name: bad-vap-bind\n"
            "spec:\n"
            "  policyName: bad-vap\n"
            "  validationActions: [Audit]\n",
            encoding="utf-8",
        )
        (root_b63 / "otel_bad.yaml").write_text(
            "receivers:\n"
            "  otlp:\n"
            "    protocols:\n"
            "      grpc:\n"
            "        tls:\n"
            '          min_version: "1.2"\n'
            "exporters:\n"
            "  otlp/siem:\n"
            "    endpoint: siem.internal:4317\n"
            "    tls:\n"
            "      insecure: true\n"
            "service:\n"
            "  pipelines:\n"
            "    logs:\n"
            "      receivers: [otlp]\n"
            "      exporters: [otlp/siem]\n",
            encoding="utf-8",
        )
        (root_b63 / "intoto_bad.json").write_text(
            '{\n'
            '  "schema": "socrateai.in_toto_cbom_attestation_policy/v1",\n'
            '  "allowed_dsse_signature_algs": ["RS256"],\n'
            '  "forbid_unsigned_envelopes": false,\n'
            '  "require_rekor_tlog_inclusion": false,\n'
            '  "max_attestation_age_hours": 2000\n'
            '}\n',
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            att_b = build_in_toto_cbom_attestation(_b63_cbom, subject_name="ghcr.io/org/svc:v2.20", subject_sha256=_b63_sha)
            ver_b = verify_in_toto_cbom_attestation(att_b, expected_subject_sha256=_b63_sha)
            comp_b = evaluate_compliance_frameworks(_b63_cbom, attestation_verified=ver_b["verified"])
            b63_plan = generate_industry_remediation_plan(root_b63)
            b63_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b63_summary = {
                "attestation_verified": ver_b["verified"],
                "compliance_frameworks_passed": comp_b["frameworks_passed"],
                "compliance_frameworks_total": comp_b["frameworks_total"],
                "policy_findings": b63_plan["total_findings"],
                "dry_run_patch_diffs_count": b63_plan["dry_run_patch_diffs_count"],
            }
    results["plan_b_wave_b6_3_attestation_admission_compliance"] = {
        **last_b63_summary,
        **_summarize_ms(b63_times_ms),
    }

    # 3V. Plan B Round 4 Wave B1.4 Cloudflare Edge TLS, cert-manager P-384, K8s Gateway API & etcd TLS 1.3 Benchmark
    b14_times_ms: List[float] = []
    last_b14_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as td_b14:
        root_b14 = Path(td_b14)
        (root_b14 / "cloudflare_bad.tf").write_text(
            'resource "cloudflare_zone_settings_override" "bad" {\n'
            '  zone_id = var.zone_id\n'
            '  settings {\n'
            '    ssl              = "flexible"\n'
            '    min_tls_version  = "1.2"\n'
            '    tls_1_3          = "off"\n'
            '    always_use_https = "off"\n'
            '  }\n'
            '}\n',
            encoding="utf-8",
        )
        (root_b14 / "certmgr_bad.yaml").write_text(
            "apiVersion: cert-manager.io/v1\n"
            "kind: ClusterIssuer\n"
            "metadata:\n"
            "  name: bad-issuer\n"
            "spec:\n"
            "  acme:\n"
            "    skipTLSVerify: true\n"
            "---\n"
            "apiVersion: cert-manager.io/v1\n"
            "kind: Certificate\n"
            "metadata:\n"
            "  name: bad-cert\n"
            "spec:\n"
            "  privateKey:\n"
            "    algorithm: ECDSA\n"
            "    size: 256\n"
            "    rotationPolicy: Never\n",
            encoding="utf-8",
        )
        (root_b14 / "gateway_bad.yaml").write_text(
            "apiVersion: gateway.envoyproxy.io/v1alpha1\n"
            "kind: ClientTrafficPolicy\n"
            "metadata:\n"
            "  name: bad-gw\n"
            "spec:\n"
            "  tls:\n"
            '    minVersion: "1.2"\n'
            "---\n"
            "apiVersion: gateway.networking.k8s.io/v1alpha3\n"
            "kind: BackendTLSPolicy\n"
            "metadata:\n"
            "  name: bad-backend\n"
            "spec:\n"
            "  validation:\n"
            "    insecureSkipVerify: true\n",
            encoding="utf-8",
        )
        (root_b14 / "etcd_bad.yaml").write_text(
            "name: etcd-bad\n"
            "listen-client-urls: http://10.0.1.11:2379\n"
            'tls-min-version: "TLS1.2"\n'
            "client-transport-security:\n"
            "  client-cert-auth: false\n"
            "  auto-tls: true\n",
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            b14_plan = generate_industry_remediation_plan(root_b14)
            b14_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b14_summary = {
                "total_findings": b14_plan["total_findings"],
                "dry_run_patch_diffs_count": b14_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in b14_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b1_4_edge_certmgr_gateway_etcd"] = {
        **last_b14_summary,
        **_summarize_ms(b14_times_ms),
    }

    # 3W. Plan B Round 4 Wave B2.4 Plonky3/WHIR FRI Soundness, Groth16 VK Auditor, Fiat-Shamir & ZK-Rollup Benchmark
    from socrate_crypto.bn254_migration import audit_groth16_vk_json, evaluate_fri_whir_soundness

    b24_times_ms: List[float] = []
    last_b24_summary: Dict[str, Any] = {}
    _bn_g2_gen = [
        ["10857046999023057135944570762232829481370756359578518086990519993285655852781",
         "11559732032986387107991004021392285783925812861821192530917403151452391805634"],
        ["8495653923123431417604973247489272438418190587263600148770280649306958101930",
         "4082367875863433681332203403145435568316851327593401208105741076214120093531"],
        ["1", "0"],
    ]
    _bad_vk = {
        "protocol": "groth16",
        "curve": "bn128",
        "nPublic": 2,
        "vk_alpha_1": ["1", "2", "1"],
        "vk_beta_2": _bn_g2_gen,
        "vk_gamma_2": _bn_g2_gen,
        "vk_delta_2": _bn_g2_gen,
        "IC": [["1", "2", "1"], ["0", "0", "0"]],
    }
    with tempfile.TemporaryDirectory() as td_b24:
        root_b24 = Path(td_b24)
        (root_b24 / "fri_bad.yaml").write_text(
            "apiVersion: zk.socrateai.org/v1\n"
            "kind: Plonky3FriWhirSecurityPolicy\n"
            "spec:\n"
            "  log_blowup_min: 1\n"
            "  num_queries_min: 16\n"
            "  pow_grinding_bits_min: 0\n"
            "  min_conjectured_bits: 64\n"
            "  forbid_pairing_snark_wrapper: false\n",
            encoding="utf-8",
        )
        (root_b24 / "fs_bad.yaml").write_text(
            "apiVersion: zk.socrateai.org/v1\n"
            "kind: FiatShamirTranscriptPolicy\n"
            "spec:\n"
            "  require_domain_separation_tag: false\n"
            "  absorb_vk_and_public_inputs_first: false\n"
            "  forbid_unabsorbed_public_inputs: false\n"
            "  sponge_capacity_bits_min: 128\n"
            "  hash_function_allowlist: [SHA1]\n",
            encoding="utf-8",
        )
        (root_b24 / "rollup_bad.yaml").write_text(
            "apiVersion: zk.socrateai.org/v1\n"
            "kind: ZkRollupSettlementGatePolicy\n"
            "spec:\n"
            "  require_multi_prover_diversity: false\n"
            "  forbid_single_pairing_settlement: false\n"
            "  require_onchain_vk_hash_pinning: false\n"
            "  forbid_instant_admin_verifier_upgrade: false\n"
            "  challenge_window_seconds_min: 60\n",
            encoding="utf-8",
        )
        (root_b24 / "kzg_bad.json").write_text(
            '{\n'
            '  "schema": "socrateai.eip4844_kzg_da_pqc_transition_policy/v1",\n'
            '  "forbid_legacy_pairing_ceremony": false,\n'
            '  "require_ceremony_transcript_verification": false,\n'
            '  "require_da_hash_commitment_dual_anchor": false,\n'
            '  "max_blob_finality_trust_window_days": 90\n'
            '}\n',
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            fri_ok = evaluate_fri_whir_soundness(log_blowup=3, num_queries=56, pow_bits=16, extension_field_bits=124, hash_bits=256)
            vk_rep = audit_groth16_vk_json(_bad_vk)
            b24_plan = generate_industry_remediation_plan(root_b24)
            b24_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b24_summary = {
                "fri_verdict": fri_ok["verdict"],
                "fri_effective_classical_bits": fri_ok["effective_classical_bits"],
                "vk_verdict": vk_rep["verdict"],
                "vk_findings": vk_rep["finding_count"],
                "policy_findings": b24_plan["total_findings"],
                "dry_run_patch_diffs_count": b24_plan["dry_run_patch_diffs_count"],
            }
    results["plan_b_wave_b2_4_zk_rollup_kzg_fiat_shamir"] = {
        **last_b24_summary,
        **_summarize_ms(b24_times_ms),
    }

    # 3V. Plan B Round 4 Wave B3.4 (Consul Connect mTLS P-384, cloudflared ZTNA, Calico WireGuard, Nebula Mesh)
    b34_times_ms: List[float] = []
    last_b34_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as td_b34:
        root_b34 = Path(td_b34)
        (root_b34 / "consul_bad.hcl").write_text(
            'datacenter = "dc1"\n'
            "encrypt_verify_incoming = false\n"
            "encrypt_verify_outgoing = false\n"
            "tls {\n"
            "  defaults {\n"
            '    tls_min_version = "TLSv1_2"\n'
            "    verify_incoming = false\n"
            "    verify_outgoing = false\n"
            "  }\n"
            "  internal_rpc {\n"
            "    verify_server_hostname = false\n"
            "  }\n"
            "}\n"
            "connect {\n"
            "  enabled = true\n"
            "  ca_config {\n"
            '    private_key_type = "ec"\n'
            "    private_key_bits = 256\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        (root_b34 / "cloudflared_bad.yaml").write_text(
            "tunnel: 11111111-2222-3333-4444-555555555555\n"
            "originRequest:\n"
            "  noTLSVerify: true\n"
            "ingress:\n"
            "  - hostname: app.example.internal\n"
            "    service: http://10.0.5.20:8080\n"
            "  - service: http_status:404\n",
            encoding="utf-8",
        )
        (root_b34 / "calico_bad.yaml").write_text(
            "apiVersion: projectcalico.org/v3\n"
            "kind: FelixConfiguration\n"
            "metadata:\n"
            "  name: default\n"
            "spec:\n"
            "  wireguardEnabled: false\n"
            "  defaultEndpointToHostAction: Accept\n",
            encoding="utf-8",
        )
        (root_b34 / "nebula_bad.yaml").write_text(
            "pki:\n"
            "  ca: /etc/nebula/ca.crt\n"
            "  disconnect_invalid: false\n"
            "cipher: chacha\n"
            "lighthouse:\n"
            "  am_lighthouse: false\n"
            "firewall:\n"
            "  inbound_action: allow\n"
            "  inbound:\n"
            "    - port: any\n"
            "      proto: any\n"
            "      host: any\n",
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            b34_plan = generate_industry_remediation_plan(root_b34)
            b34_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b34_summary = {
                "total_findings": b34_plan["total_findings"],
                "dry_run_patch_diffs_count": b34_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in b34_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b3_4_ztna_consul_calico_nebula"] = {
        **last_b34_summary,
        **_summarize_ms(b34_times_ms),
    }

    # 3W. Plan B Round 4 Wave B4.4 (Keycloak OIDC ES384, CNCF Dex OIDC, Argo CD GitOps, Flux CD OCI Verify)
    b44_times_ms: List[float] = []
    last_b44_summary: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as td_b44:
        root_b44 = Path(td_b44)
        (root_b44 / "keycloak_bad.json").write_text(
            '{\n'
            '  "realm": "prod-legacy",\n'
            '  "sslRequired": "none",\n'
            '  "defaultSignatureAlgorithm": "RS256",\n'
            '  "accessTokenLifespan": 3600,\n'
            '  "revokeRefreshToken": false,\n'
            '  "clients": [\n'
            '    {\n'
            '      "clientId": "web-app",\n'
            '      "implicitFlowEnabled": true,\n'
            '      "directAccessGrantsEnabled": true,\n'
            '      "attributes": {"pkce.code.challenge.method": "plain"}\n'
            '    }\n'
            '  ]\n'
            '}\n',
            encoding="utf-8",
        )
        (root_b44 / "dex_bad.yaml").write_text(
            "issuer: http://dex.example.internal\n"
            "web:\n"
            "  http: 0.0.0.0:5556\n"
            "  https: 0.0.0.0:5557\n"
            '  tlsMinVersion: "1.2"\n'
            "oauth2:\n"
            "  responseTypes: [code, token]\n"
            "enablePasswordDB: true\n",
            encoding="utf-8",
        )
        (root_b44 / "argocd_bad.yaml").write_text(
            "apiVersion: v1\n"
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: argocd-cmd-params-cm\n"
            "data:\n"
            '  server.insecure: "true"\n'
            '  server.tls.minversion: "1.2"\n'
            "---\n"
            "apiVersion: v1\n"
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: argocd-cm\n"
            "data:\n"
            '  accounts.admin.enabled: "true"\n'
            "---\n"
            "apiVersion: argoproj.io/v1alpha1\n"
            "kind: AppProject\n"
            "metadata:\n"
            "  name: default\n"
            "spec:\n"
            '  sourceRepos: ["*"]\n',
            encoding="utf-8",
        )
        (root_b44 / "flux_bad.yaml").write_text(
            "apiVersion: source.toolkit.fluxcd.io/v1beta2\n"
            "kind: OCIRepository\n"
            "metadata:\n"
            "  name: unverified-oci\n"
            "spec:\n"
            "  url: oci://registry.internal/app\n"
            "  insecure: true\n",
            encoding="utf-8",
        )
        for _ in range(15):
            t0 = time.perf_counter_ns()
            b44_plan = generate_industry_remediation_plan(root_b44)
            b44_times_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            last_b44_summary = {
                "total_findings": b44_plan["total_findings"],
                "dry_run_patch_diffs_count": b44_plan["dry_run_patch_diffs_count"],
                "matched_standards": [m["canonical_name"] for m in b44_plan["standard_algorithm_matches"]],
            }
    results["plan_b_wave_b4_4_oidc_keycloak_dex_argocd_flux"] = {
        **last_b44_summary,
        **_summarize_ms(b44_times_ms),
    }

    # 4. Rust `#![no_std]` `runux-crypto-fw` cargo test timing & exact count
    cargo_toml = ROOT / "patches" / "wave3" / "runux_kernel" / "Cargo.toml"
    cargo_bin = shutil.which("cargo") or (
        str(Path.home() / ".cargo" / "bin" / "cargo")
        if (Path.home() / ".cargo" / "bin" / "cargo").is_file()
        else None
    )
    if cargo_toml.is_file() and cargo_bin is not None:
        t0 = time.perf_counter()
        proc = subprocess.run(
            [cargo_bin, "test", "--manifest-path", str(cargo_toml)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        passed_counts = [int(m) for m in re.findall(r"(\d+)\s+passed;", proc.stdout)]
        failed_counts = [int(m) for m in re.findall(r"(\d+)\s+failed;", proc.stdout)]
        results["rust_runux_crypto_fw_tests"] = {
            "passed": proc.returncode == 0 and sum(failed_counts) == 0 and sum(passed_counts) > 0,
            "tests_passed_total": sum(passed_counts),
            "tests_failed_total": sum(failed_counts),
            "elapsed_ms": elapsed_ms,
        }
    elif cargo_toml.is_file():
        results["rust_runux_crypto_fw_tests"] = {
            "passed": None,
            "tests_passed_total": 0,
            "tests_failed_total": 0,
            "note": "cargo toolchain not found on PATH",
        }

    return results


def _fetch_metrics(host: str, health_port: int, retries: int = 3) -> Dict[str, Any]:
    """Fetch `/metrics` directly without HTTP redirect following, with strict 64 KiB cap & transient retry (REX-001)."""
    attempts = max(1, min(5, int(retries)))
    last_err: Optional[Exception] = None
    for attempt in range(attempts):
        conn = http.client.HTTPConnection(host, health_port, timeout=6)
        try:
            conn.request("GET", "/metrics", headers={"Host": f"{host}:{health_port}", "Connection": "close"})
            resp = conn.getresponse()
            if resp.status != 200:
                raise RuntimeError(f"Unexpected HTTP {resp.status} from {host}:{health_port}/metrics")
            raw = resp.read(_MAX_METRICS_BYTES + 1)
            if len(raw) > _MAX_METRICS_BYTES:
                raise RuntimeError("Metrics response exceeded 64 KiB cap")
            return json.loads(raw.decode("utf-8"))
        except (TimeoutError, socket.timeout, OSError, http.client.HTTPException) as exc:
            last_err = exc
            if attempt + 1 < attempts:
                time.sleep(0.35 * (attempt + 1))
        finally:
            conn.close()
    assert last_err is not None
    raise last_err


def _openssl_probe_timed(host: str, tls_port: int, groups: str, timeout: float = 8.0) -> Tuple[float, bool, str]:
    t0 = time.perf_counter_ns()
    try:
        proc = subprocess.run(
            [
                "openssl", "s_client",
                "-connect", f"{host}:{tls_port}",
                "-tls1_3",
                "-groups", groups,
            ],
            input="GET / HTTP/1.0\r\n\r\n",
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        out = proc.stdout + proc.stderr
        allowed = ("secp384r1" in out or "P-384" in out) and "TLS_AES_256_GCM_SHA384" in out
        return elapsed_ms, allowed, out
    except subprocess.TimeoutExpired:
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        return elapsed_ms, False, "TIMEOUT"


def _udp_probe_timed(host: str, ike_port: int, pkt: bytes, timeout: float = 1.5) -> Tuple[float, bool]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.perf_counter_ns()
    try:
        s.sendto(pkt, (host, ike_port))
        data, _ = s.recvfrom(4096)
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        return elapsed_ms, data == pkt
    except socket.timeout:
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        return elapsed_ms, False
    finally:
        s.close()


def _collect_gcp_vm_runtime_stats(vm_name: str, zone: str, project: str) -> Dict[str, Any]:
    """Collect read-only RSS, systemd security score, and OS/CPU specs from the authorized Spot VM."""
    vm_clean, zone_clean, proj_clean = _validate_gcp_identifiers(vm_name, zone, project)
    ssh_cmd = [
        "gcloud", "compute", "ssh", vm_clean,
        "--zone", zone_clean,
        "--project", str(proj_clean),
        "--quiet",
        "--command",
        (
            "PID=$(systemctl show -p MainPID --value runux-crypto-fw.service); "
            "RSS_KB=$(awk '/VmRSS/{print $2}' /proc/$PID/status 2>/dev/null || echo 0); "
            "MEM_MB=$(free -m | awk '/Mem:/{print $2}'); "
            "CPU=$(lscpu | awk -F: '/Model name/{gsub(/^ +/,\"\",$2); print $2; exit}'); "
            "SEC=$(systemd-analyze security runux-crypto-fw.service 2>/dev/null | tail -n 1 || echo unknown); "
            "UP=$(uptime -p); "
            "printf 'PID=%s\\nRSS_KB=%s\\nMEM_MB=%s\\nCPU=%s\\nSEC=%s\\nUP=%s\\n' \"$PID\" \"$RSS_KB\" \"$MEM_MB\" \"$CPU\" \"$SEC\" \"$UP\""
        ),
    ]
    try:
        proc = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            return {"collected": False, "note": "gcloud compute ssh unavailable or timed out"}
        parsed: Dict[str, Any] = {"collected": True}
        for line in proc.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                parsed[k.strip().lower()] = v.strip()
        rss_kb = int(parsed.get("rss_kb", "0") or "0")
        parsed["rss_mb"] = round(rss_kb / 1024.0, 2)
        return parsed
    except (subprocess.SubprocessError, OSError, ValueError):
        return {"collected": False, "note": "SSH telemetry collection skipped"}


def run_spot_vm_benchmarks(
    host: str,
    tls_port: int = 8443,
    ike_port: int = 8500,
    health_port: int = 8080,
    samples: int = 15,
    burst_size: int = 30,
    vm_name: Optional[str] = None,
    zone: str = "us-central1-a",
    project: Optional[str] = None,
) -> Dict[str, Any]:
    """Run full 19-scenario live attack suite + WAN latency/burst benchmarks on GCP Spot VM."""
    if not (1 <= samples <= 200):
        raise ValueError(f"samples must be in [1, 200], got {samples}")
    if not (1 <= burst_size <= 200):
        raise ValueError(f"burst_size must be in [1, 200], got {burst_size}")

    import live_attack_suite  # type: ignore

    host_clean = _validate_target_ip(host)
    if vm_name is not None:
        _validate_gcp_identifiers(vm_name, zone, project)

    metrics_before = _fetch_metrics(host_clean, health_port)

    # 1. Full 19-scenario live integration & adversarial attack suite
    attack_suite_report = live_attack_suite.run_suite(host_clean, tls_port, ike_port, health_port)

    # 2. WAN Latency Benchmarks (N samples each)
    p384_ms: List[float] = []
    p384_ok = 0
    for _ in range(samples):
        ms, ok, _ = _openssl_probe_timed(host_clean, tls_port, "P-384")
        p384_ms.append(ms)
        if ok:
            p384_ok += 1

    hrr_ms: List[float] = []
    hrr_ok = 0
    for _ in range(samples):
        ms, ok, _ = _openssl_probe_timed(host_clean, tls_port, "P-521:P-384")
        hrr_ms.append(ms)
        if ok:
            hrr_ok += 1

    p256_drop_ms: List[float] = []
    p256_blocked = 0
    for _ in range(samples):
        ms, allowed, _ = _openssl_probe_timed(host_clean, tls_port, "P-256")
        p256_drop_ms.append(ms)
        if not allowed:
            p256_blocked += 1

    x25519_drop_ms: List[float] = []
    x25519_blocked = 0
    for _ in range(samples):
        ms, allowed, _ = _openssl_probe_timed(host_clean, tls_port, "X25519")
        x25519_drop_ms.append(ms)
        if not allowed:
            x25519_blocked += 1

    ike_allow_pkt = build_ikev2_packet(
        IKE_EXCHANGE_SA_INIT, dh_groups_sa=[20], ke_dh_group=20, notify_types=[RFC8784_NOTIFY_USE_PPK]
    )
    ike_allow_ms: List[float] = []
    ike_allowed = 0
    for _ in range(samples):
        ms, ok = _udp_probe_timed(host_clean, ike_port, ike_allow_pkt, timeout=2.0)
        if ok:
            ike_allowed += 1
            ike_allow_ms.append(ms)

    ike_g22_pkt = build_ikev2_packet(
        IKE_EXCHANGE_SA_INIT, dh_groups_sa=[22], ke_dh_group=22, notify_types=[RFC8784_NOTIFY_USE_PPK]
    )
    ike_g22_blocked = 0
    for _ in range(samples):
        _, echoed = _udp_probe_timed(host_clean, ike_port, ike_g22_pkt, timeout=0.35)
        if not echoed:
            ike_g22_blocked += 1

    # 3. Concurrent Mixed Adversarial Burst + Legitimate Concurrency Check
    ch_p256_raw = build_tls_handshake_record(1, [0x0017], key_share_group=0x0017, tls_version=0x0304, cipher_suite=0x1302)
    ch_x25519_raw = build_tls_handshake_record(1, [0x001D], key_share_group=0x001D, tls_version=0x0304, cipher_suite=0x1302)

    def _burst_worker(idx: int) -> Tuple[str, bool]:
        if idx % 3 == 0:
            resp = live_attack_suite.raw_tcp_probe(host_clean, tls_port, ch_p256_raw, timeout=2.5)
            return "hostile_p256_tcp", len(resp) == 0
        if idx % 3 == 1:
            resp = live_attack_suite.raw_tcp_probe(host_clean, tls_port, ch_x25519_raw, timeout=2.5)
            return "hostile_x25519_tcp", len(resp) == 0
        _, echoed = _udp_probe_timed(host_clean, ike_port, ike_g22_pkt, timeout=0.4)
        return "hostile_ike_g22_udp", not echoed

    t_burst0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as pool:
        burst_outcomes = list(pool.map(_burst_worker, range(burst_size)))
    burst_elapsed_ms = round((time.perf_counter() - t_burst0) * 1000.0, 2)
    burst_all_blocked = len(burst_outcomes) == burst_size and all(ok for _, ok in burst_outcomes)

    _, post_burst_p384_ok, _ = _openssl_probe_timed(host_clean, tls_port, "P-384")
    time.sleep(0.3)
    metrics_after = _fetch_metrics(host_clean, health_port)

    vm_stats: Dict[str, Any] = {"collected": False}
    if vm_name and project:
        vm_stats = _collect_gcp_vm_runtime_stats(vm_name, zone, project)

    return {
        "target_vm": vm_name or "custom-spot-vm",
        "zone": zone,
        "target_endpoint": f"{host_clean} (TLS:{tls_port}, IKEv2:{ike_port}, Health:{health_port})",
        "attack_suite": {
            "total": attack_suite_report["total_scenarios"],
            "passed": attack_suite_report["passed"],
            "all_passed": attack_suite_report["all_passed"],
            "scenarios": attack_suite_report["scenarios"],
        },
        "latency_benchmarks_wan": {
            "samples_per_profile": samples,
            "tls13_p384_allow": {
                "allow_rate_pct": round(100.0 * p384_ok / samples, 2),
                **_summarize_ms(p384_ms),
            },
            "tls13_hrr_dummy_ccs_allow": {
                "allow_rate_pct": round(100.0 * hrr_ok / samples, 2),
                **_summarize_ms(hrr_ms),
            },
            "tls13_p256_drop": {
                "block_rate_pct": round(100.0 * p256_blocked / samples, 2),
                **_summarize_ms(p256_drop_ms),
            },
            "tls13_x25519_drop": {
                "block_rate_pct": round(100.0 * x25519_blocked / samples, 2),
                **_summarize_ms(x25519_drop_ms),
            },
            "ikev2_ecp384_ppk_allow": {
                "allow_rate_pct": round(100.0 * ike_allowed / samples, 2),
                **_summarize_ms(ike_allow_ms),
            },
            "ikev2_group22_drop": {
                "block_rate_pct": round(100.0 * ike_g22_blocked / samples, 2),
                "packets_sent": samples,
                "packets_dropped": ike_g22_blocked,
            },
        },
        "concurrent_attack_burst": {
            "burst_size": burst_size,
            "all_hostile_blocked": burst_all_blocked,
            "post_burst_legitimate_p384_ok": post_burst_p384_ok,
            "burst_elapsed_ms": burst_elapsed_ms,
            "effective_probes_per_sec": round(burst_size / (burst_elapsed_ms / 1000.0), 1) if burst_elapsed_ms > 0 else 0.0,
        },
        "metrics_before": metrics_before,
        "metrics_after": metrics_after,
        "metrics_delta": {
            "tls_allowed": int(metrics_after.get("tls_allowed", 0)) - int(metrics_before.get("tls_allowed", 0)),
            "tls_dropped": int(metrics_after.get("tls_dropped", 0)) - int(metrics_before.get("tls_dropped", 0)),
            "ike_allowed": int(metrics_after.get("ike_allowed", 0)) - int(metrics_before.get("ike_allowed", 0)),
            "ike_dropped": int(metrics_after.get("ike_dropped", 0)) - int(metrics_before.get("ike_dropped", 0)),
            "active_conns_end": int(metrics_after.get("active_conns", -1)),
        },
        "vm_runtime_stats": vm_stats,
    }


def _resolve_gcp_ip(vm_name: str, zone: str, project: str) -> str:
    vm_clean, zone_clean, proj_clean = _validate_gcp_identifiers(vm_name, zone, project)
    proc = subprocess.run(
        [
            "gcloud", "compute", "instances", "describe",
            "--zone", zone_clean,
            "--project", str(proj_clean),
            "--format", "value(networkInterfaces[0].accessConfigs[0].natIP)",
            "--",
            vm_clean,
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    ip = proc.stdout.strip()
    if not ip:
        raise RuntimeError(f"Spot VM {vm_clean} has no external IP (is it RUNNING?)")
    return _validate_target_ip(ip)


def seal_report(payload: Dict[str, Any]) -> Dict[str, Any]:
    body = {k: v for k, v in payload.items() if k != "integrity_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    sealed = dict(body)
    sealed["integrity_sha256"] = digest
    return sealed


def verify_sealed_report(doc: Dict[str, Any]) -> bool:
    claimed = doc.get("integrity_sha256")
    if not isinstance(claimed, str) or len(claimed) != 64:
        return False
    body = {k: v for k, v in doc.items() if k != "integrity_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    actual = hashlib.sha256(canonical).hexdigest()
    return actual == claimed.lower()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SocrateAI CryptoShield Wave Local + GCP Spot VM Benchmark Harness")
    parser.add_argument("--wave", default="Wave-B1-Emergency", help="Wave identifier label")
    parser.add_argument("--local-only", action="store_true", help="Run local benchmarks only (skip Spot VM WAN probes)")
    parser.add_argument("--spot-vm-ip", default=None, help="Explicit authorized Spot VM IPv4 address")
    parser.add_argument("--vm-name", default="runux-crypto-fw-vm", help="GCP Spot VM instance name")
    parser.add_argument("--zone", default="us-central1-a", help="GCP zone")
    parser.add_argument("--project", default=os.environ.get("GCP_PROJECT"), help="GCP project ID (or set GCP_PROJECT env var)")
    parser.add_argument("--samples", type=int, default=15, help="WAN latency samples per profile (1..200)")
    parser.add_argument("--burst-size", type=int, default=30, help="Concurrent hostile burst size (1..200)")
    parser.add_argument("--local-iters", type=int, default=200, help="Local engine microbenchmark iterations (1..10000)")
    parser.add_argument("--out", default="reports/benchmarks/wave_b1_spot_vm_benchmark.json", help="Output JSON path")
    args = parser.parse_args(argv)

    if not (1 <= args.samples <= 200):
        print(f"ERROR: --samples must be in 1..200, got {args.samples}", file=sys.stderr)
        return 2
    if not (1 <= args.burst_size <= 200):
        print(f"ERROR: --burst-size must be in 1..200, got {args.burst_size}", file=sys.stderr)
        return 2
    if not (1 <= args.local_iters <= 10_000):
        print(f"ERROR: --local-iters must be in 1..10000, got {args.local_iters}", file=sys.stderr)
        return 2

    validated_ip: Optional[str] = None
    if not args.local_only:
        try:
            _validate_gcp_identifiers(args.vm_name, args.zone, args.project)
            if args.spot_vm_ip:
                validated_ip = _validate_target_ip(args.spot_vm_ip)
            elif not args.project:
                print("ERROR: Set --project or GCP_PROJECT (or pass --spot-vm-ip / --local-only)", file=sys.stderr)
                return 2
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    t_start = time.perf_counter()
    report: Dict[str, Any] = {
        "schema_version": "1.0.0",
        "wave": args.wave,
        "epistemic_tag": "VERIFIED_MATH / EMPIRICAL_BENCHMARK",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host_env": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
        },
        "local_benchmarks": run_local_benchmarks(iterations=args.local_iters),
        "spot_vm_benchmarks": None,
    }

    if not args.local_only:
        ip = validated_ip if validated_ip is not None else _resolve_gcp_ip(args.vm_name, args.zone, str(args.project))
        print(f"=== Running Live GCP Spot VM Benchmarks against {args.vm_name} ({ip}) ===", flush=True)
        report["spot_vm_benchmarks"] = run_spot_vm_benchmarks(
            host=ip,
            samples=args.samples,
            burst_size=args.burst_size,
            vm_name=args.vm_name,
            zone=args.zone,
            project=args.project,
        )

    report["total_benchmark_wall_sec"] = round(time.perf_counter() - t_start, 2)
    sealed = seal_report(report)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sealed, indent=2) + "\n", encoding="utf-8")
    print(f"Benchmark artifact written to {out_path} (sha256={sealed['integrity_sha256'][:16]}...)", flush=True)

    # Strict fail-closed exit gate across local AND Spot VM checks
    lb = sealed["local_benchmarks"]
    if float(lb["standard_matcher"]["match_rate_pct"]) < 100.0:
        print("ERROR: StandardMatcher match_rate_pct < 100%!", file=sys.stderr)
        return 1
    b2_res = lb.get("plan_b_wave_b2_bn254_zk_audit")
    if not isinstance(b2_res, dict) or not b2_res.get("bn254_exposed") or int(b2_res.get("finding_count", 0)) < 5:
        print("ERROR: Wave B2 BN254/ZK local benchmark gate failed!", file=sys.stderr)
        return 1
    b3_res = lb.get("plan_b_wave_b3_vpn_ipsec_audit")
    if not isinstance(b3_res, dict) or int(b3_res.get("total_findings", 0)) < 7 or int(b3_res.get("dry_run_patch_diffs_count", 0)) < 2:
        print("ERROR: Wave B3 VPN/IPsec local benchmark gate failed!", file=sys.stderr)
        return 1
    b4_res = lb.get("plan_b_wave_b4_ssh_jwt_supplychain_audit")
    if not isinstance(b4_res, dict) or int(b4_res.get("total_findings", 0)) < 10 or int(b4_res.get("dry_run_patch_diffs_count", 0)) < 1:
        print("ERROR: Wave B4 SSH/JWT/SupplyChain local benchmark gate failed!", file=sys.stderr)
        return 1
    b5_res = lb.get("plan_b_wave_b5_secp256k1_custody_audit")
    if (
        not isinstance(b5_res, dict)
        or b5_res.get("custody_posture") != "CRITICAL_IMMEDIATE_SWEEP"
        or int(b5_res.get("immediate_sweep_queue_count", 0)) != 4
        or int(b5_res.get("btc_bip360_p2mr_count", 0)) != 1
    ):
        print("ERROR: Wave B5 secp256k1 custody local benchmark gate failed!", file=sys.stderr)
        return 1
    r4_res = lb.get("rex004_data_tier_tls13_audit")
    if not isinstance(r4_res, dict) or int(r4_res.get("total_findings", 0)) < 12 or int(r4_res.get("dry_run_patch_diffs_count", 0)) < 3:
        print("ERROR: REX-004 Data-Tier TLS 1.3 local benchmark gate failed!", file=sys.stderr)
        return 1
    r5_res = lb.get("rex005_doctor_preflight")
    if (
        not isinstance(r5_res, dict)
        or not r5_res.get("ready_for_local_shield")
        or int(r5_res.get("total_checks", 0)) < 9
        or int(r5_res.get("required_fail_count", 1)) != 0
    ):
        print("ERROR: REX-005 doctor preflight local benchmark gate failed!", file=sys.stderr)
        return 1
    r6_res = lb.get("rex006_oss_stacks_tls13_audit")
    if not isinstance(r6_res, dict) or int(r6_res.get("total_findings", 0)) < 12 or int(r6_res.get("dry_run_patch_diffs_count", 0)) < 4:
        print("ERROR: REX-006 OSS stacks TLS 1.3 local benchmark gate failed!", file=sys.stderr)
        return 1
    b6_res = lb.get("plan_b_wave_b6_cbom_siem_governance")
    if (
        not isinstance(b6_res, dict)
        or b6_res.get("clean_cbom_verdict") != "PASS"
        or b6_res.get("legacy_cbom_verdict") != "FAIL"
        or int(b6_res.get("cef_lines", 0)) != 2
        or int(b6_res.get("ocsf_records", 0)) != 2
    ):
        print("ERROR: Wave B6 CBOM/SIEM Governance local benchmark gate failed!", file=sys.stderr)
        return 1
    b12_res = lb.get("plan_b_wave_b1_2_enterprise_runtimes_audit")
    if not isinstance(b12_res, dict) or int(b12_res.get("total_findings", 0)) < 10 or int(b12_res.get("dry_run_patch_diffs_count", 0)) < 5:
        print("ERROR: Wave B1.2 Enterprise Runtimes local benchmark gate failed!", file=sys.stderr)
        return 1
    b22_res = lb.get("plan_b_wave_b2_2_zk_ecosystem_audit")
    if not isinstance(b22_res, dict) or not b22_res.get("bn254_exposed") or int(b22_res.get("finding_count", 0)) < 6:
        print("ERROR: Wave B2.2 ZK Ecosystem local benchmark gate failed!", file=sys.stderr)
        return 1
    b32_res = lb.get("plan_b_wave_b3_2_vpn_mesh_audit")
    if not isinstance(b32_res, dict) or int(b32_res.get("total_findings", 0)) < 10 or int(b32_res.get("dry_run_patch_diffs_count", 0)) < 3:
        print("ERROR: Wave B3.2 VPN/Mesh/Cloud-VPN local benchmark gate failed!", file=sys.stderr)
        return 1
    b42_res = lb.get("plan_b_wave_b4_2_supplychain_ssh_audit")
    if not isinstance(b42_res, dict) or int(b42_res.get("total_findings", 0)) < 12 or int(b42_res.get("dry_run_patch_diffs_count", 0)) < 3:
        print("ERROR: Wave B4.2 Supply-Chain/SSH/Git local benchmark gate failed!", file=sys.stderr)
        return 1
    b52_res = lb.get("plan_b_wave_b5_2_custody_descriptors_aa_audit")
    if (
        not isinstance(b52_res, dict)
        or int(b52_res.get("descriptors_audited", 0)) != 4
        or int(b52_res.get("descriptor_findings", 0)) < 3
        or int(b52_res.get("config_findings", 0)) < 8
    ):
        print("ERROR: Wave B5.2 BIP-380 Descriptor & EIP-7702/ERC-4337 Custody local benchmark gate failed!", file=sys.stderr)
        return 1
    b62_res = lb.get("plan_b_wave_b6_2_cbom_diff_sarif_governance")
    if (
        not isinstance(b62_res, dict)
        or b62_res.get("upgrade_diff_verdict") != "PASS"
        or b62_res.get("regression_diff_verdict") != "FAIL"
        or int(b62_res.get("sarif_results", 0)) != 2
        or int(b62_res.get("governance_config_findings", 0)) < 7
    ):
        print("ERROR: Wave B6.2 CBOM Diff / SARIF / OPA Governance local benchmark gate failed!", file=sys.stderr)
        return 1
    b13_res = lb.get("plan_b_wave_b1_3_cloud_gateways_dotnet_audit")
    if not isinstance(b13_res, dict) or int(b13_res.get("total_findings", 0)) < 9 or int(b13_res.get("dry_run_patch_diffs_count", 0)) < 3:
        print("ERROR: Wave B1.3 Multi-Cloud Gateways & .NET TLS 1.3 local benchmark gate failed!", file=sys.stderr)
        return 1
    b23_res = lb.get("plan_b_wave_b2_3_zkvm_stark_audit")
    if not isinstance(b23_res, dict) or int(b23_res.get("total_findings", 0)) < 12 or int(b23_res.get("dry_run_patch_diffs_count", 0)) < 3:
        print("ERROR: Wave B2.3 zkVM & Pairing-Free STARK Migration local benchmark gate failed!", file=sys.stderr)
        return 1
    b33_res = lb.get("plan_b_wave_b3_3_multi_cloud_vpn_mesh_ztna_audit")
    if not isinstance(b33_res, dict) or int(b33_res.get("total_findings", 0)) < 11 or int(b33_res.get("dry_run_patch_diffs_count", 0)) < 3:
        print("ERROR: Wave B3.3 Multi-Cloud VPN, Linkerd & Tailscale ZTNA local benchmark gate failed!", file=sys.stderr)
        return 1
    b43_res = lb.get("plan_b_wave_b4_3_ci_oidc_supplychain_audit")
    if not isinstance(b43_res, dict) or int(b43_res.get("total_findings", 0)) < 12 or int(b43_res.get("dry_run_patch_diffs_count", 0)) < 4:
        print("ERROR: Wave B4.3 CI/OIDC, SPIRE, Vault PKI & Sigstore local benchmark gate failed!", file=sys.stderr)
        return 1
    b53_res = lb.get("plan_b_wave_b5_3_psbt_hsm_mpc_custody_audit")
    if (
        not isinstance(b53_res, dict)
        or b53_res.get("psbt_verdict") != "REJECT_CRITICAL_CUSTODY_RISK"
        or int(b53_res.get("psbt_findings", 0)) < 5
        or int(b53_res.get("policy_findings", 0)) < 14
        or int(b53_res.get("dry_run_patch_diffs_count", 0)) < 3
    ):
        print("ERROR: Wave B5.3 PSBT/HSM/Safe/MPC Custody local benchmark gate failed!", file=sys.stderr)
        return 1
    b63_res = lb.get("plan_b_wave_b6_3_attestation_admission_compliance")
    if (
        not isinstance(b63_res, dict)
        or not b63_res.get("attestation_verified")
        or int(b63_res.get("compliance_frameworks_passed", 0)) != 5
        or int(b63_res.get("policy_findings", 0)) < 8
        or int(b63_res.get("dry_run_patch_diffs_count", 0)) < 3
    ):
        print("ERROR: Wave B6.3 In-Toto/VAP/OTel/Compliance local benchmark gate failed!", file=sys.stderr)
        return 1
    b14_res = lb.get("plan_b_wave_b1_4_edge_certmgr_gateway_etcd")
    if not isinstance(b14_res, dict) or int(b14_res.get("total_findings", 0)) < 12 or int(b14_res.get("dry_run_patch_diffs_count", 0)) < 4:
        print("ERROR: Wave B1.4 Cloudflare/cert-manager/GatewayAPI/etcd local benchmark gate failed!", file=sys.stderr)
        return 1
    b24_res = lb.get("plan_b_wave_b2_4_zk_rollup_kzg_fiat_shamir")
    if (
        not isinstance(b24_res, dict)
        or b24_res.get("fri_verdict") != "PASS"
        or b24_res.get("vk_verdict") != "REJECT_CRITICAL_ZK_RISK"
        or int(b24_res.get("vk_findings", 0)) < 4
        or int(b24_res.get("policy_findings", 0)) < 18
        or int(b24_res.get("dry_run_patch_diffs_count", 0)) < 4
    ):
        print("ERROR: Wave B2.4 FRI/Groth16-VK/Fiat-Shamir/Rollup local benchmark gate failed!", file=sys.stderr)
        return 1
    b34_res = lb.get("plan_b_wave_b3_4_ztna_consul_calico_nebula")
    if not isinstance(b34_res, dict) or int(b34_res.get("total_findings", 0)) < 11 or int(b34_res.get("dry_run_patch_diffs_count", 0)) < 4:
        print("ERROR: Wave B3.4 Consul/cloudflared/Calico/Nebula local benchmark gate failed!", file=sys.stderr)
        return 1
    b44_res = lb.get("plan_b_wave_b4_4_oidc_keycloak_dex_argocd_flux")
    if not isinstance(b44_res, dict) or int(b44_res.get("total_findings", 0)) < 15 or int(b44_res.get("dry_run_patch_diffs_count", 0)) < 4:
        print("ERROR: Wave B4.4 Keycloak/Dex/ArgoCD/Flux local benchmark gate failed!", file=sys.stderr)
        return 1
    rust_res = lb.get("rust_runux_crypto_fw_tests")
    if rust_res is not None and rust_res.get("passed") is False:
        print("ERROR: Rust runux-crypto-fw cargo test failed!", file=sys.stderr)
        return 1

    svm = sealed.get("spot_vm_benchmarks")
    if svm is not None:
        if not svm["attack_suite"]["all_passed"]:
            print("ERROR: Spot VM attack suite failed!", file=sys.stderr)
            return 1
        wan = svm["latency_benchmarks_wan"]
        for key, field in (
            ("tls13_p384_allow", "allow_rate_pct"),
            ("tls13_hrr_dummy_ccs_allow", "allow_rate_pct"),
            ("tls13_p256_drop", "block_rate_pct"),
            ("tls13_x25519_drop", "block_rate_pct"),
            ("ikev2_ecp384_ppk_allow", "allow_rate_pct"),
            ("ikev2_group22_drop", "block_rate_pct"),
        ):
            if float(wan[key][field]) < 100.0:
                print(f"ERROR: Spot VM WAN profile {key} {field}={wan[key][field]} < 100%!", file=sys.stderr)
                return 1
        burst = svm["concurrent_attack_burst"]
        if not burst["all_hostile_blocked"] or not burst["post_burst_legitimate_p384_ok"]:
            print("ERROR: Spot VM concurrent burst check failed!", file=sys.stderr)
            return 1
        if int(svm["metrics_delta"].get("active_conns_end", -1)) != 0:
            print("ERROR: Spot VM active_conns_end != 0 (connection leak detected)!", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

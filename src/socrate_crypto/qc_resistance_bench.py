"""Post-quantum resistance benchmark harness anchored to `SocrateAI-Scientific-QuantumComputing`.

Stdlib-only Python module that evaluates the standardized pure-`core` Rust + RunuX PQC layer
(`patches/wave3/runux_kernel`: FIPS 202 SHA-3/SHAKE, FIPS 203 ML-KEM-768/1024, RFC 10024-style
hybrid combiner + RFC 8784 PPK envelope) against:

1. Cross-language NIST FIPS 202 KAT verification (`hashlib` vs compiled `runux-pqc-probe`).
2. Live compiled `runux-pqc-probe` adversarial battery & release timings (12 fail-closed checks).
3. Exact anchors from `xaviercallens/SocrateAI-Scientific-QuantumComputing@6feeb17`
   (`research/quantum_computing_refs/qc_resistance_anchors.json`):
   - `cat_minimax` (Alice & Bob 2026 `arXiv:2610.37839v2` physical-qubit estimates)
   - Wave 18 Zeckendorf-Fibonacci Regev factoring (`6.9689x` RSA-2048 space reduction)
4. Exact toy Shor period-finding reproduction (`N = 35, 77, 143`) demonstrating classical RSA breaks.
5. Exact state-vector Grover amplitude-amplification simulation (`n = 6, 8, 10` bits) verifying
   `O(sqrt(N))` query scaling against symmetric 128-bit vs 256-bit keys (`PPK-256` / `AES-256`).

All outputs carry explicit epistemic tags per `AGENTS.md`.
"""

from __future__ import annotations

import hashlib
import json
import math
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from .epistemic import EXTRAPOLATED, OFFICIAL_POLICY, PUBLISHED_VALUE, VERIFIED_MATH

DEFAULT_ANCHORS_REL = Path("research/quantum_computing_refs/qc_resistance_anchors.json")
DEFAULT_PROBE_REL = Path("patches/wave3/runux_kernel/target/release/runux-pqc-probe")

# Published Core-SVP lattice security estimates from NIST FIPS 203 / CRYSTALS-Kyber specification.
# Note: NIST explicitly categorizes ML-KEM-768 as Category 3 (~AES-192) and ML-KEM-1024 as Category 5 (~AES-256).
MLKEM_PUBLISHED_SECURITY: Dict[str, Dict[str, Any]] = {
    "ML-KEM-768": {
        "nist_category": 3,
        "classical_core_svp_bits": 182,
        "quantum_core_svp_bits": 165,
        "epistemic_tag": PUBLISHED_VALUE,
        "source": "NIST FIPS 203 (Aug 2024) / CRYSTALS-Kyber Core-SVP",
    },
    "ML-KEM-1024": {
        "nist_category": 5,
        "classical_core_svp_bits": 256,
        "quantum_core_svp_bits": 232,
        "epistemic_tag": PUBLISHED_VALUE,
        "source": "NIST FIPS 203 (Aug 2024) / CRYSTALS-Kyber Core-SVP",
    },
}


def load_qc_anchors(repo_root: Path) -> Dict[str, Any]:
    """Load pinned benchmark anchors from `xaviercallens/SocrateAI-Scientific-QuantumComputing`."""
    path = repo_root / DEFAULT_ANCHORS_REL
    return json.loads(path.read_text(encoding="utf-8"))


def verify_fips202_cross_language(probe_bin: Path) -> Dict[str, Any]:
    """Verify compiled Rust `fips202.rs` bit-for-bit against Python `hashlib` across boundary lengths."""
    messages = [
        ("empty", b""),
        ("abc", b"abc"),
        ("rate_sha3_256_136", bytes((i * 37 + 11) & 0xFF for i in range(136))),
        ("rate_shake128_168", bytes((i * 53 + 7) & 0xFF for i in range(168))),
        ("multi_block_512", bytes((i * 19 + 3) & 0xFF for i in range(512))),
    ]
    results: List[Dict[str, Any]] = []
    all_ok = True
    for label, msg in messages:
        proc = subprocess.run(
            [str(probe_bin), "fips202-kat", msg.hex()],
            capture_output=True,
            text=True,
            check=True,
        )
        got = json.loads(proc.stdout)
        exp = {
            "sha3_256": hashlib.sha3_256(msg).hexdigest(),
            "sha3_512": hashlib.sha3_512(msg).hexdigest(),
            "shake128_32": hashlib.shake_128(msg).hexdigest(32),
            "shake256_64": hashlib.shake_256(msg).hexdigest(64),
        }
        matched = got == exp
        if not matched:
            all_ok = False
        results.append({"case": label, "length": len(msg), "matched": matched})
    return {
        "epistemic_tag": VERIFIED_MATH,
        "cases_checked": len(results),
        "all_matched": all_ok,
        "results": results,
    }


def _shor_toy_factor(n: int, base: int = 2) -> Optional[List[int]]:
    """Deterministic classical simulation of Shor period-finding on tiny semiprimes (`n < 1000`)."""
    g = math.gcd(base, n)
    if 1 < g < n:
        return sorted([g, n // g])
    r = 1
    x = pow(base, 1, n)
    while x != 1 and r <= n:
        x = (x * base) % n
        r += 1
    if x != 1 or r % 2 != 0:
        return None
    half = pow(base, r // 2, n)
    if half == n - 1:
        return None
    p = math.gcd(half - 1, n)
    q = math.gcd(half + 1, n)
    if 1 < p < n and 1 < q < n and p * q == n:
        return sorted([p, q])
    return None


def run_toy_shor_rsa_breaks() -> Dict[str, Any]:
    """Demonstrate Shor period-finding breaks RSA semiprimes matching Wave 18 (`N=35, 77, 143`)."""
    cases = []
    for n, expected in ((35, [5, 7]), (77, [7, 11]), (143, [11, 13])):
        found = None
        for base in (2, 3, 5, 7):
            cand = _shor_toy_factor(n, base)
            if cand is not None:
                found = cand
                break
        cases.append({
            "modulus_n": n,
            "expected": expected,
            "factored": found,
            "broken": found == expected,
        })
    return {
        "epistemic_tag": VERIFIED_MATH,
        "broken_count": sum(1 for c in cases if c["broken"]),
        "total": len(cases),
        "cases": cases,
    }


def run_grover_scaling_simulation(bit_lengths: tuple[int, ...] = (6, 8, 10)) -> Dict[str, Any]:
    """Exact state-vector Grover amplitude amplification on symmetric search space `N = 2^n`.

    Uses the closed-form 2D invariant subspace spanned by `|target>` and `|non-target>`:
    initial amplitude `sin(theta) = 1/sqrt(N)`, after `k` iterations `P(target) = sin^2((2k+1)*theta)`.
    Confirms optimal queries scale as `floor((pi/4) * sqrt(N))` (so 256-bit keys retain >= 128-bit resistance).
    """
    rows = []
    for bits in bit_lengths:
        N = 1 << bits
        theta = math.asin(1.0 / math.sqrt(N))
        k_opt = max(1, int(round((math.pi / (4.0 * theta)) - 0.5)))
        p_opt = math.sin((2 * k_opt + 1) * theta) ** 2
        classical_avg = N / 2.0
        rows.append({
            "bits": bits,
            "search_space_N": N,
            "grover_optimal_queries": k_opt,
            "grover_success_prob": round(p_opt, 6),
            "classical_expected_queries": classical_avg,
            "empirical_speedup": round(classical_avg / k_opt, 2),
            "sqrt_n_ratio": round(k_opt / math.sqrt(N), 4),
        })
    return {
        "epistemic_tag": VERIFIED_MATH,
        "target_pi_over_4": round(math.pi / 4.0, 4),
        "asymmetric_symmetric_floor_bits": {
            "AES-128 / 128-bit key": 64,
            "AES-256 / RFC-8784-PPK-256 / SHA3-256": 128,
        },
        "rows": rows,
    }


def build_resistance_matrix(anchors: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Build comparative classical vs. standardized RunuX PQC quantum resistance matrix."""
    cat = anchors["cat_qubit_2026_benchmarks"]
    w18_a = anchors["wave18_zeckendorf_regev_lll"]["track_A"]
    return [
        {
            "primitive": "RSA-2048",
            "status": "QUANTUM_BROKEN",
            "attack_model": "Shor / Zeckendorf-Fibonacci Regev + Subset-Consensus LLL",
            "qc_anchor": (
                f"{w18_a['rsa2048_fibonacci_regev_logical_qubits']:,} logical qubits "
                f"({w18_a['rsa2048_logical_space_reduction_factor']}x vs square tree); "
                f"{cat['RSA2048_LdpcCat_pZ_5e-4_13_16']['estimated_qubits']:,} LdpcCat / "
                f"{cat['minimax_winners']['RSA-2048']['winner_qubits']:,} LdpcElevator physical qubits"
            ),
            "epistemic_tag": EXTRAPOLATED,
        },
        {
            "primitive": "ECDLP-256 (P-256 / secp256k1)",
            "status": "QUANTUM_BROKEN",
            "attack_model": "Shor ECDLP (cat-qubit LDPC / Elevator)",
            "qc_anchor": (
                f"{cat['ECDLP256_LdpcCat_pZ_5e-4_13_16']['estimated_qubits']:,} LdpcCat / "
                f"{cat['minimax_winners']['ECDLP-256 (secp256k1)']['winner_qubits']:,} LdpcElevator physical qubits; "
                f"ANB-2023 {cat['anb_2023_ecdlp256_fixed_qubits']:,} qubits / {cat['anb_2023_ecdlp256_fixed_hours']:.2f} h"
            ),
            "epistemic_tag": EXTRAPOLATED,
        },
        {
            "primitive": "X25519 + ML-KEM-768 (RFC 10024 / FIPS 203 Cat 3)",
            "status": "QUANTUM_RESISTANT",
            "attack_model": "Core-SVP Lattice Sieve + Grover on SHAKE256/SHA3-256",
            "qc_anchor": "NIST Category 3 (~165-bit quantum Core-SVP; immune to Shor/Regev)",
            "epistemic_tag": OFFICIAL_POLICY,
        },
        {
            "primitive": "SecP384r1 + ML-KEM-1024 + PPK-256 (CNSA 2.0 / PP-26-4956)",
            "status": "QUANTUM_RESISTANT_CNSA2",
            "attack_model": "Core-SVP Lattice Sieve + Grover on 256-bit PPK & SHA3-256",
            "qc_anchor": "NIST Category 5 (~232-bit quantum Core-SVP) + 2^128 Grover floor from RFC 8784 PPK-256",
            "epistemic_tag": OFFICIAL_POLICY,
        },
    ]


def run_qc_resistance_suite(
    repo_root: Path,
    probe_bin: Optional[Path] = None,
    iterations: int = 10,
) -> Dict[str, Any]:
    """Execute full resistance evaluation combining QC GitHub anchors and live Rust PQC probe."""
    anchors = load_qc_anchors(repo_root)
    resolved_probe = probe_bin or (repo_root / DEFAULT_PROBE_REL)
    fips202_check = verify_fips202_cross_language(resolved_probe)

    proc = subprocess.run(
        [str(resolved_probe), "bench-and-test", str(max(1, iterations))],
        capture_output=True,
        text=True,
        check=True,
    )
    rust_probe = json.loads(proc.stdout)
    toy_shor = run_toy_shor_rsa_breaks()
    grover = run_grover_scaling_simulation()
    matrix = build_resistance_matrix(anchors)

    all_passed = (
        fips202_check["all_matched"]
        and rust_probe["all_passed"]
        and toy_shor["broken_count"] == toy_shor["total"]
        and all(r["grover_success_prob"] > 0.99 for r in grover["rows"])
    )
    return {
        "schema": "socrateai.cryptoshield.qc_resistance_report/v1",
        "qc_upstream_repo": anchors["upstream_repo"],
        "qc_upstream_commit": anchors["upstream_commit"],
        "all_passed": all_passed,
        "fips202_cross_language": fips202_check,
        "rust_pqc_probe": rust_probe,
        "toy_shor_rsa_breaks": toy_shor,
        "grover_scaling": grover,
        "resistance_matrix": matrix,
        "mlkem_published_security": MLKEM_PUBLISHED_SECURITY,
    }

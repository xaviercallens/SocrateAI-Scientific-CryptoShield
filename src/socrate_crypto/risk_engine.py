"""Unified Elliptic Curve Optimization & Decryption-Risk Ranking Engine.

Synthesizes peer-reviewed classical cryptanalysis, STNFS pairing ledgers (ePrint 2026/2831),
quantum circuit compression (ePrint 2026/280, arXiv:2603.28846, Regev/Ekera-Gartner),
policy mandates (NSA PP-26-4956, CNSA 2.0, NIST IR 8547, Chrome 164), and hypothetical
Dec 2026 classical subgroup stress tests into an auditable risk ranking.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Dict, List, Optional

from .classical_models import ClassicalSecurityProfile, evaluate_classical_security
from .curves import CURVE_CATALOG, CurveSpec
from .quantum_models import (
    ChevignardEstimate,
    GoogleQaiEstimate,
    RegevCurveEstimate,
    estimate_chevignard_2026,
    estimate_google_qai_2026,
    estimate_regev_curve_extension,
)


@dataclass(frozen=True)
class CurveRiskAssessment:
    """Comprehensive optimization and decryption-risk record for one elliptic curve."""

    rank: int
    curve_name: str
    family: str
    field_bits: int
    subgroup_bits: int
    risk_tier: str  # CRITICAL | HIGH | ELEVATED | INTERIM_STOPGAP
    composite_risk_score: float  # 0..100 (higher = easier to optimize / higher decryption risk)
    # Component sub-scores (0..100) for complete transparency
    classical_peer_score: float
    algebraic_optimization_score: float
    quantum_compression_score: float
    policy_and_stress_score: float
    # Key concrete metrics
    best_peer_classical_bits: float
    stnfs_scalar_log2: Optional[float]
    hypothetical_n_over_3_bits: float
    chevignard_logical_qubits: int
    google_qai_physical_qubits: int
    google_qai_runtime_min: float
    regev_parallel_runs_d: int
    nsa_pp26_4956_flagged: bool
    chrome164_ca_distrusted: bool
    optimization_vectors: List[str]
    recommended_migration: str


def _clamp(val: float, lo: float = 0.0, hi: float = 100.0) -> float:
    return max(lo, min(hi, val))


def assess_curve(curve: CurveSpec) -> CurveRiskAssessment:
    """Compute transparent risk sub-scores and optimization vectors for a single curve."""
    cl: ClassicalSecurityProfile = evaluate_classical_security(curve)
    ch: ChevignardEstimate = estimate_chevignard_2026(curve)
    gq: GoogleQaiEstimate = estimate_google_qai_2026(curve)
    rg: RegevCurveEstimate = estimate_regev_curve_extension(curve)

    # 1. Peer-reviewed classical score (128+ bits -> low risk; <=96 bits -> near 100)
    if cl.best_peer_reviewed_classical_bits <= 96.0:
        classical_score = 98.0
    elif cl.best_peer_reviewed_classical_bits < 128.0:
        # Linear ramp between 96 bits (98) and 128 bits (38)
        classical_score = 38.0 + (128.0 - cl.best_peer_reviewed_classical_bits) * (60.0 / 32.0)
    else:
        # Above 128 bits drops smoothly down to 5 at 256+ bits
        classical_score = _clamp(38.0 - (cl.best_peer_reviewed_classical_bits - 128.0) * 0.28, 5.0, 38.0)
    if curve.name == "BN254":
        classical_score = 100.0  # Botrel 2^95.4 + Dec 2026 ~60-78 bit effective classical warning

    # 2. Algebraic & Structural Optimization Surface (0..100)
    alg_score = 10.0
    vectors: List[str] = []
    if curve.embedding_degree is not None:
        alg_score += 38.0
        vectors.append(f"Pairing tower k={curve.embedding_degree} -> STNFS in F_(p^{curve.embedding_degree})*")
    if curve.field_type == "binary_extension":
        alg_score += 35.0
        vectors.append("Binary extension F_(2^m) -> Weil descent & Semaev summation-polynomial surface")
    if curve.endomorphism_speedup > 2.0:
        alg_score += 18.0 if curve.endomorphism_speedup < 10.0 else 30.0
        vectors.append(
            f"Algebraic endomorphism/Frobenius speedup ({curve.endomorphism_speedup:.2f}x / -{cl.automorphism_loss_bits:.2f} bits)"
        )
    if curve.small_coefficients:
        alg_score += 10.0
        vectors.append("Small curve coefficients -> lower quantum/Regev modular-arithmetic gate overhead")
    if curve.subgroup_bits < curve.field_bits - 20:
        alg_score += 16.0
        vectors.append(
            f"Subgroup-vs-field gap (field={curve.field_bits}b, prime subgroup r={curve.subgroup_bits}b)"
        )
    if not curve.twist_secure:
        alg_score += 4.0
    alg_score = _clamp(alg_score)

    # 3. Quantum Compression Score (Chevignard logical + Google QAI physical + Regev depth)
    # 1,000 logical qubits / <500k physical -> ~90; 1,900 logical / ~1.7M physical -> ~45
    q_logical_term = _clamp(100.0 - (ch.logical_qubits_chevignard - 1050) * 0.055, 25.0, 98.0)
    q_phys_term = _clamp(100.0 - (gq.estimated_physical_qubits / 1_000_000.0) * 28.0, 20.0, 96.0)
    quantum_score = round(0.55 * q_logical_term + 0.45 * q_phys_term, 1)
    vectors.append(
        f"Quantum compression: {ch.logical_qubits_chevignard} logical qubits (ePrint 2026/280), "
        f"~{gq.estimated_physical_qubits:,} physical qubits / {gq.estimated_runtime_minutes} min (arXiv:2603.28846)"
    )

    # 4. Official Dec 2026 Policy + Hypothetical O(2^(r/3)) Stress-Test Sensitivity
    policy_stress = 10.0
    if curve.nsa_pp26_4956_flagged:
        policy_stress += 32.0
    if curve.chrome164_ca_distrusted_mar2027:
        policy_stress += 20.0
    if cl.hypothetical_cube_root_bits < 90.0:
        policy_stress += 38.0
        vectors.append(
            f"[HYPOTHETICAL_STRESS_TEST] Subgroup r/3 = {cl.hypothetical_cube_root_bits:.1f} bits (< 90b threshold)"
        )
    elif cl.hypothetical_cube_root_bits < 120.0:
        policy_stress += 20.0
        vectors.append(
            f"[HYPOTHETICAL_STRESS_TEST] Subgroup r/3 = {cl.hypothetical_cube_root_bits:.1f} bits (< 120b threshold)"
        )
    policy_stress = _clamp(policy_stress)

    # Weighted composite risk score
    composite = round(
        0.30 * classical_score
        + 0.25 * alg_score
        + 0.20 * quantum_score
        + 0.25 * policy_stress,
        2,
    )

    if composite >= 78.0:
        tier = "CRITICAL"
    elif composite >= 62.0:
        tier = "HIGH"
    elif composite >= 45.0:
        tier = "ELEVATED"
    else:
        tier = "INTERIM_STOPGAP"

    # Concrete defensive migration path
    if curve.name == "BN254":
        migration = (
            "Exit BN254 immediately (STNFS 2^95.4 scalar ops; ~60-78b effective warning); "
            "migrate zk-SNARKs / privacy pools to hash-based STARKs or PQ-safe proof systems."
        )
    elif curve.family == "pairing_friendly":
        migration = (
            f"Account for {curve.subgroup_bits}-bit prime subgroup ceiling & STNFS erosion; "
            "accelerate consensus/signature migration to PQ hash-based (leanXMSS / SLH-DSA) or ML-DSA-87."
        )
    elif curve.subgroup_bits < 256 and curve.name != "Curve25519":
        migration = "Immediate retirement; replace with ML-KEM-1024 / ML-DSA-87 (or P-384 interim bridge)."
    elif curve.name in ("P-256", "Curve25519", "secp256k1", "BrainpoolP256r1"):
        migration = (
            "Key exchange: deploy RFC 10024 hybrid (X25519MLKEM768 or SecP384r1MLKEM1024) immediately. "
            "Signatures/CA roots: replace P-256 CAs before Mar 15, 2027 (P-384/RSA-3072 interim -> ML-DSA-87)."
        )
    else:
        migration = (
            "Acceptable ONLY as temporary classical bridge (CNSA 1.0 / PP-26-4956 Action 3); "
            "plan full transition to ML-KEM-1024 / ML-DSA-87 before NIST IR 8547 2030 deprecation."
        )

    return CurveRiskAssessment(
        rank=0,
        curve_name=curve.name,
        family=curve.family,
        field_bits=curve.field_bits,
        subgroup_bits=curve.subgroup_bits,
        risk_tier=tier,
        composite_risk_score=composite,
        classical_peer_score=round(classical_score, 1),
        algebraic_optimization_score=round(alg_score, 1),
        quantum_compression_score=quantum_score,
        policy_and_stress_score=round(policy_stress, 1),
        best_peer_classical_bits=cl.best_peer_reviewed_classical_bits,
        stnfs_scalar_log2=cl.stnfs_scalar_log2,
        hypothetical_n_over_3_bits=cl.hypothetical_cube_root_bits,
        chevignard_logical_qubits=ch.logical_qubits_chevignard,
        google_qai_physical_qubits=gq.estimated_physical_qubits,
        google_qai_runtime_min=gq.estimated_runtime_minutes,
        regev_parallel_runs_d=rg.parallel_runs_d,
        nsa_pp26_4956_flagged=curve.nsa_pp26_4956_flagged,
        chrome164_ca_distrusted=curve.chrome164_ca_distrusted_mar2027,
        optimization_vectors=vectors,
        recommended_migration=migration,
    )


def rank_all_curves(curve_names: Optional[List[str]] = None) -> List[CurveRiskAssessment]:
    """Rank all cataloged curves (or a subset) from highest decryption/optimization risk to lowest."""
    specs = (
        [CURVE_CATALOG[name] for name in curve_names]
        if curve_names is not None
        else list(CURVE_CATALOG.values())
    )
    raw = [assess_curve(spec) for spec in specs]
    raw.sort(key=lambda r: (-r.composite_risk_score, r.best_peer_classical_bits, r.chevignard_logical_qubits))
    ranked: List[CurveRiskAssessment] = []
    for idx, item in enumerate(raw, start=1):
        d = asdict(item)
        d["rank"] = idx
        ranked.append(CurveRiskAssessment(**d))
    return ranked


def to_markdown_table(assessments: List[CurveRiskAssessment]) -> str:
    """Format ranked curve assessments as a GitHub-flavored Markdown table."""
    lines = [
        "| Rank | Curve | Tier | Score | Field / Subgrp | Peer Classical (bits) | STNFS (log2) | Hyp. r/3* (bits) | Chevignard Logical Q | Google QAI Phys. Q | PP-26-4956 | Chrome 164 CA |",
        "| ---: | :--- | :--- | ---: | :---: | ---: | :---: | ---: | ---: | ---: | :---: | :---: |",
    ]
    for a in assessments:
        stnfs = f"{a.stnfs_scalar_log2:.1f}" if a.stnfs_scalar_log2 is not None else "—"
        pp = "FLAGGED" if a.nsa_pp26_4956_flagged else "Interim OK"
        ch = "DISTRUST Mar 2027" if a.chrome164_ca_distrusted else "OK / N/A"
        lines.append(
            f"| {a.rank} | `{a.curve_name}` | **{a.risk_tier}** | {a.composite_risk_score:.1f} | "
            f"{a.field_bits} / {a.subgroup_bits} | {a.best_peer_classical_bits:.1f} | {stnfs} | "
            f"{a.hypothetical_n_over_3_bits:.1f} | {a.chevignard_logical_qubits:,} | "
            f"{a.google_qai_physical_qubits:,} | {pp} | {ch} |"
        )
    lines.append("")
    lines.append(
        "*`Hyp. r/3` is a `HYPOTHETICAL_STRESS_TEST` (unverified Dec 2026 cube-root classical sensitivity model, "
        "not a peer-reviewed break). All other metrics reflect `PEER_REVIEWED` papers and `OFFICIAL_POLICY`."
    )
    return "\n".join(lines)

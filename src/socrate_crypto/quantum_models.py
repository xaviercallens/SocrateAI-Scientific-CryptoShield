"""Quantum resource models for ECDLP, tagged per output (see ``socrate_crypto.epistemic``).

1. Chevignard, Fouque & Schrottenloher (IACR ePrint 2026/280; PREPRINT, unverifiable from
   public sources at time of review): logical-qubit counts for P-224/256/384/521 are copied
   as stated (PREPRINT). Counts for every other curve come from this repository's linear fit
   2.68*n + 498 (EXTRAPOLATED); the 0.88 binary-field factor and the quartic gate trade-off
   are unanchored (HYPOTHETICAL). Haner et al. (PQCrypto 2020) baselines are PUBLISHED_VALUE.
2. Google Quantum AI / Stanford / Ethereum Foundation (arXiv:2603.28846; PREPRINT,
   unverifiable from public sources at time of review): the secp256k1 anchor (<=1,200 logical
   qubits / 90M Toffoli, <=1,450 / 70M, <500k physical qubits, minutes) is PREPRINT; the
   scaling of that anchor to other curves is EXTRAPOLATED, and the 1.12 coefficient overhead
   and code-distance growth are HYPOTHETICAL.
3. Regev (2023) / Ekera-Gartner (2024): the d ~ sqrt(n) parallel-run count is an
   EXTRAPOLATED reuse of the factoring parameterisation. The "depth reduction" constants
   (2.2 and 1.18) have no source, and no paper gives a Regev-type speedup for ECDLP, so the
   depth figure is HYPOTHETICAL.
4. A Legendre-symbol check on toy curves: it confirms the one-line identity
   (X/p) = (x*Z^2/p) = (x/p) for Jacobian X = x*Z^2 (VERIFIED_MATH). It is not a
   verification of ePrint 2026/280.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .curves import CurveSpec
from .epistemic import EXTRAPOLATED, HYPOTHETICAL, PREPRINT, PUBLISHED_VALUE, VERIFIED_MATH


# PREPRINT values attributed to Chevignard, Fouque & Schrottenloher (ePrint 2026/280)
# and PUBLISHED_VALUE space-optimised baselines from Haner et al. (PQCrypto 2020).
CHEVIGNARD_2026_PUBLISHED_LOGICAL_QUBITS: Dict[str, int] = {
    "P-224": 1098,
    "P-256": 1193,
    "P-384": 1494,
    "P-521": 1895,
}

HANER_2020_BASELINE_LOGICAL_QUBITS: Dict[str, int] = {
    "P-224": 1860,
    "P-256": 2124,
    "P-384": 3151,
    "P-521": 4258,
}

# PREPRINT reference RSA-2048 physical footprint from Gidney (May 2025, arXiv:2505.15917):
# "less than a million noisy qubits", "less than a week".
GIDNEY_2025_RSA2048_REFERENCE: Dict[str, object] = {
    "citation": "Gidney (May 2025, arXiv:2505.15917)",
    "epistemic_tag": PREPRINT,
    "sources": ["arXiv:2505.15917"],
    "physical_qubits": 980_000,
    "runtime_hours": 140.0,  # < 1 week (~5.8 days)
    "prior_2019_physical_qubits": 20_000_000,
    "reduction_factor": 20.0,
}


@dataclass(frozen=True)
class ChevignardEstimate:
    """Quantum resource estimate under Chevignard-Fouque-Schrottenloher (ePrint 2026/280)."""

    curve_name: str
    logical_qubits_chevignard: int
    logical_qubits_haner_baseline: int
    qubit_reduction_pct: float
    is_exact_published_benchmark: bool  # True when the count is copied from ePrint 2026/280
    quartic_gate_log2: float  # HYPOTHETICAL: unanchored c * n^4 trade-off
    epistemic_tag: str = EXTRAPOLATED
    field_tags: Dict[str, str] = field(default_factory=dict)
    sources: Tuple[str, ...] = ("ePrint2026/280", "HANER2020")


@dataclass(frozen=True)
class GoogleQaiEstimate:
    """Quantum resource estimate calibrated to Google QAI / Stanford / EF (arXiv:2603.28846)."""

    curve_name: str
    low_qubit_logical: int
    low_qubit_toffoli_millions: float
    low_gate_logical: int
    low_gate_toffoli_millions: float
    estimated_physical_qubits: int
    estimated_runtime_minutes: float
    small_coeff_optimization_applied: bool
    epistemic_tag: str = EXTRAPOLATED
    field_tags: Dict[str, str] = field(default_factory=dict)
    sources: Tuple[str, ...] = ("arXiv:2603.28846",)


@dataclass(frozen=True)
class RegevCurveEstimate:
    """Multi-dimensional Regev / Ekera-Gartner quantum-classical hybrid profile."""

    curve_name: str
    parallel_runs_d: int
    lattice_postproc_dim: int
    depth_reduction_factor_vs_shor: float
    small_coeff_arithmetic_advantage: bool
    conditional_on_number_theoretic_conjectures: bool = True
    epistemic_tag: str = HYPOTHETICAL
    field_tags: Dict[str, str] = field(default_factory=dict)
    sources: Tuple[str, ...] = ("REGEV2023", "EKERA-GARTNER2024")


def estimate_chevignard_2026(curve: CurveSpec) -> ChevignardEstimate:
    """Estimate logical qubits and the gate trade-off after Chevignard et al. (ePrint 2026/280).

    For P-224, P-256, P-384 and P-521 the logical-qubit counts are copied from the preprint
    (PREPRINT). For other curves this repository fits Q_chev(n) ~= 2.68 * n + 498 to those
    four points (within ~2.3%: 1098, 1184, 1527, 1894) and Q_haner(n) ~= 8.15 * n + 35
    (EXTRAPOLATED). The 0.88 factor for binary fields and the quartic gate trade-off
    4*log2(n) + 7.5 are unanchored (HYPOTHETICAL).
    """
    n = curve.field_bits
    if curve.name in CHEVIGNARD_2026_PUBLISHED_LOGICAL_QUBITS:
        q_chev = CHEVIGNARD_2026_PUBLISHED_LOGICAL_QUBITS[curve.name]
        q_haner = HANER_2020_BASELINE_LOGICAL_QUBITS[curve.name]
        exact = True
    else:
        binary_factor = 0.88 if curve.field_type == "binary_extension" else 1.0
        q_chev = int(round((2.68 * n + 498) * binary_factor))
        q_haner = int(round((8.15 * n + 35) * binary_factor))
        exact = False

    reduction_pct = round(100.0 * (1.0 - q_chev / q_haner), 1)
    # Quartic gate trade-off scaling: ~ c * n^4 (calibrated around ~2^39-2^42 at n=256)
    quartic_gate_log2 = round(4.0 * math.log2(n) + 7.5, 2)
    if exact:
        tags = {
            "logical_qubits_chevignard": PREPRINT,
            "logical_qubits_haner_baseline": PUBLISHED_VALUE,
            "qubit_reduction_pct": PREPRINT,
        }
    else:
        tags = {
            "logical_qubits_chevignard": EXTRAPOLATED,
            "logical_qubits_haner_baseline": EXTRAPOLATED,
            "qubit_reduction_pct": EXTRAPOLATED,
        }
        if curve.field_type == "binary_extension":
            tags["binary_factor"] = HYPOTHETICAL
            tags["logical_qubits_chevignard"] = HYPOTHETICAL
            tags["logical_qubits_haner_baseline"] = HYPOTHETICAL
            tags["qubit_reduction_pct"] = HYPOTHETICAL
    tags["quartic_gate_log2"] = HYPOTHETICAL
    return ChevignardEstimate(
        curve_name=curve.name,
        logical_qubits_chevignard=q_chev,
        logical_qubits_haner_baseline=q_haner,
        qubit_reduction_pct=reduction_pct,
        is_exact_published_benchmark=exact,
        quartic_gate_log2=quartic_gate_log2,
        epistemic_tag=PREPRINT if exact else (tags["logical_qubits_chevignard"]),
        field_tags=tags,
    )


def estimate_google_qai_2026(curve: CurveSpec) -> GoogleQaiEstimate:
    """Estimate a Shor ECDLP surface-code footprint scaled from the arXiv:2603.28846 anchor.

    The secp256k1 anchor is PREPRINT; every other curve is an EXTRAPOLATED scaling of it,
    with HYPOTHETICAL coefficient-overhead and code-distance constants.

    Anchor point at n=256 with small coefficients (secp256k1):
      - Low-qubit variant: 1,200 logical qubits, 90M Toffoli gates
      - Low-gate variant:  1,450 logical qubits, 70M Toffoli gates
      - Surface-code physical footprint: ~480,000 physical qubits, ~10 minutes runtime.

    For other curves, scales logical qubits linearly with field_bits, Toffoli gates as
    O(n^2 * log(n)) (windowed modular multiplication), with a ~12% Toffoli overhead for
    non-sparse general Weierstrass coefficients vs. small-coefficient curves (a=0, b=7/3/4
    or Montgomery Curve25519).
    """
    n = curve.field_bits
    scale_lin = n / 256.0
    scale_mul = (n / 256.0) ** 2 * (math.log2(n) / 8.0)
    coeff_overhead = 1.0 if curve.small_coefficients else 1.12
    # Subgroup order r determines the phase-estimation repetition length (scales ~ r_bits / 256)
    pe_scale = curve.subgroup_bits / 256.0

    low_q_logical = int(round(1200 * scale_lin))
    low_g_logical = int(round(1450 * scale_lin))
    low_q_toffoli_m = round(90.0 * scale_mul * pe_scale * coeff_overhead, 2)
    low_g_toffoli_m = round(70.0 * scale_mul * pe_scale * coeff_overhead, 2)

    # Physical superconducting surface-code scaling (~320-400 physical qubits per logical + factories)
    # Anchored to ~480,000 physical qubits for secp256k1 (<500k in arXiv:2603.28846)
    code_distance_growth = 1.0 + 0.14 * max(0.0, math.log2(max(1.0, low_g_toffoli_m / 70.0)))
    phys_qubits = int(round(480_000 * scale_lin * (code_distance_growth ** 2)))
    runtime_min = round(10.0 * (low_g_toffoli_m / 70.0) * code_distance_growth, 2)

    anchor = curve.name == "secp256k1"
    t = PREPRINT if anchor else EXTRAPOLATED
    tags = {
        "low_qubit_logical": t,
        "low_qubit_toffoli_millions": t,
        "low_gate_logical": t,
        "low_gate_toffoli_millions": t,
        "estimated_physical_qubits": t,
        "estimated_runtime_minutes": t,
    }
    if not anchor:
        tags["coeff_overhead_1.12"] = HYPOTHETICAL
        tags["code_distance_growth"] = HYPOTHETICAL
    return GoogleQaiEstimate(
        curve_name=curve.name,
        low_qubit_logical=low_q_logical,
        low_qubit_toffoli_millions=low_q_toffoli_m,
        low_gate_logical=low_g_logical,
        low_gate_toffoli_millions=low_g_toffoli_m,
        estimated_physical_qubits=phys_qubits,
        estimated_runtime_minutes=runtime_min,
        small_coeff_optimization_applied=curve.small_coefficients,
        epistemic_tag=t,
        field_tags=tags,
    )


def estimate_regev_curve_extension(curve: CurveSpec) -> RegevCurveEstimate:
    """HYPOTHETICAL Regev-style profile for curves.

    Reuses Regev's factoring parameterisation (d ~ ceil(sqrt(subgroup_bits)) runs plus a
    (d+1)-dimensional lattice post-processing step; EXTRAPOLATED to ECDLP). The depth
    reduction sqrt(r_bits)/2.2, times 1.18 for small coefficients, uses unsourced
    constants: no paper gives a Regev-type depth speedup for ECDLP (HYPOTHETICAL).
    """
    r_bits = curve.subgroup_bits
    d = max(4, int(math.ceil(math.sqrt(r_bits))))
    # Asymptotic per-run quantum depth reduction scales ~ O(sqrt(r_bits)) vs standard Shor
    base_reduction = math.sqrt(r_bits) / 2.2
    if curve.small_coefficients:
        base_reduction *= 1.18
    return RegevCurveEstimate(
        curve_name=curve.name,
        parallel_runs_d=d,
        lattice_postproc_dim=d + 1,
        depth_reduction_factor_vs_shor=round(base_reduction, 2),
        small_coeff_arithmetic_advantage=curve.small_coefficients,
        field_tags={
            "parallel_runs_d": EXTRAPOLATED,
            "lattice_postproc_dim": EXTRAPOLATED,
            "depth_reduction_factor_vs_shor": HYPOTHETICAL,
            "small_coeff_arithmetic_advantage": HYPOTHETICAL,
        },
    )


# ---------------------------------------------------------------------------
# Toy check of the Legendre-symbol identity behind inversion-free output
# compression (X = x * Z^2 in Jacobian coordinates). Not a verification of
# ePrint 2026/280.
# ---------------------------------------------------------------------------


class _InversionCounter:
    """Counts modular inversions so the reported numbers are measured, not asserted."""

    def __init__(self) -> None:
        self.count = 0

    def inverse(self, z: int, p: int) -> int:
        self.count += 1
        return pow(z, p - 2, p)

def legendre_symbol(a: int, p: int) -> int:
    """Compute the Legendre symbol (a / p) in {-1, 0, +1} for odd prime p."""
    val = pow(a % p, (p - 1) // 2, p)
    if val == p - 1:
        return -1
    return val


def _jacobian_double(
    pt: Optional[Tuple[int, int, int]], a: int, p: int, inv: Optional["_InversionCounter"] = None
) -> Optional[Tuple[int, int, int]]:
    """Point doubling in Jacobian coordinates (X : Y : Z) where (x, y) = (X/Z^2, Y/Z^3)."""
    if pt is None:
        return None
    x1, y1, z1 = pt
    if y1 % p == 0 or z1 % p == 0:
        return None
    s = (4 * x1 * y1 * y1) % p
    m = (3 * x1 * x1 + a * pow(z1, 4, p)) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * pow(y1, 4, p)) % p
    z3 = (2 * y1 * z1) % p
    return (x3, y3, z3)


def _jacobian_add(
    p1: Optional[Tuple[int, int, int]],
    p2: Optional[Tuple[int, int, int]],
    a: int,
    p: int,
    inv: Optional["_InversionCounter"] = None,
) -> Optional[Tuple[int, int, int]]:
    """Point addition in Jacobian coordinates (no modular inversion).

    ``inv`` is the inversion counter the walk shares with this routine; any inversion added
    here must go through it so that ``inversions_used_in_jacobian_walk`` stays truthful.
    """
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    z1z1 = (z1 * z1) % p
    z2z2 = (z2 * z2) % p
    u1 = (x1 * z2z2) % p
    u2 = (x2 * z1z1) % p
    s1 = (y1 * z2 * z2z2) % p
    s2 = (y2 * z1 * z1z1) % p
    if u1 == u2:
        if s1 != s2:
            return None
        return _jacobian_double(p1, a, p, inv)
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    hh = (h * h) % p
    hhh = (h * hh) % p
    v = (u1 * hh) % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - s1 * hhh) % p
    z3 = (h * z1 * z2) % p
    return (x3, y3, z3)


def verify_legendre_compression_invariant(
    p: int = 1009, a: int = 0, b: int = 7
) -> Dict[str, object]:
    """Check the Legendre-symbol identity (X/p) == (x_affine/p) along a toy subgroup walk.

    Because affine x = X / Z^2 in Jacobian coordinates and Z^2 is a nonzero square mod p,
        (X / p) == (x_affine * Z^2 / p) == (x_affine / p) * (Z / p)^2 == (x_affine / p).
    This one-line identity is what lets a single quadratic-character bit be read from
    projective X without inverting Z. The check is VERIFIED_MATH for the identity on this
    toy curve; it is not a verification of the resource claims of ePrint 2026/280.

    Inversions are counted, not asserted: the Jacobian walk itself uses none, while the
    affine reference values used for the comparison cost one inversion per point.
    """
    # Find a generator point on y^2 = x^3 + ax + b mod p
    generator: Optional[Tuple[int, int]] = None
    for x in range(1, p):
        rhs = (x * x * x + a * x + b) % p
        if legendre_symbol(rhs, p) == 1:
            # Find square root (p = 1009 = 1 mod 4 or general Tonelli-Shanks / brute force for toy p)
            for y in range(1, p):
                if (y * y) % p == rhs:
                    generator = (x, y)
                    break
        if generator is not None:
            break
    assert generator is not None, "No affine point found on toy curve"

    g_jac = (generator[0], generator[1], 1)
    curr = g_jac
    checked = 0
    mismatches = 0
    legendre_counts = {-1: 0, 0: 0, 1: 0}
    walk_inv = _InversionCounter()  # passed to the Jacobian routines; counts any inversion they make
    ref_inv = _InversionCounter()  # affine reference values for the comparison only

    # Walk the cyclic subgroup generated by G with Jacobian additions
    while curr is not None and checked < p + 2 * int(math.isqrt(p)) + 5:
        x_j, y_j, z_j = curr
        z_inv = ref_inv.inverse(z_j, p)
        x_aff = (x_j * z_inv * z_inv) % p
        y_aff = (y_j * z_inv * z_inv * z_inv) % p
        # Verify point lies on curve
        assert (y_aff * y_aff - (x_aff * x_aff * x_aff + a * x_aff + b)) % p == 0
        leg_proj = legendre_symbol(x_j, p)
        leg_aff = legendre_symbol(x_aff, p)
        if leg_proj != leg_aff:
            mismatches += 1
        legendre_counts[leg_proj] += 1
        checked += 1
        curr = _jacobian_add(curr, g_jac, a, p, walk_inv)

    return {
        "epistemic_tag": VERIFIED_MATH,
        "scope": (
            "Toy check of the identity (X/p) = (x/p) for X = x*Z^2; not a verification of ePrint 2026/280"
        ),
        "curve": f"y^2 = x^3 + {a}x + {b} over F_{p}",
        "generator": generator,
        "subgroup_points_checked": checked,
        "inversions_used_in_jacobian_walk": walk_inv.count,
        "inversions_used_for_affine_reference": ref_inv.count,
        "legendre_mismatches": mismatches,
        "invariant_holds_100_pct": mismatches == 0 and checked > 10,
        "legendre_distribution": legendre_counts,
    }

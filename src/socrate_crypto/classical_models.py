"""Classical cryptanalysis, STNFS pairing cost models, and Semaev summation polynomials.

Every output carries a per-field epistemic tag (see ``socrate_crypto.epistemic``):
1. Generic Pollard rho with the automorphism/GLV/Frobenius speedup, computed from the exact
   log2(r) of the prime subgroup order (PUBLISHED_VALUE formula, VERIFIED_MATH inputs).
2. STNFS costs for BN254 and BLS12-381 copied from Botrel, IACR ePrint 2026/2831 (PREPRINT,
   unverifiable from public sources at time of review). Other k=12 curves use this
   repository's two-point L[1/3] fit (EXTRAPOLATED).
3. Executable Semaev S_3 identity on toy prime curves (VERIFIED_MATH) and a Macaulay /
   Groebner (F4/F5) cost sketch for the PDP. The d_reg formulas and the
   "fb_encoding_barrier" term are this repository's own model (HYPOTHETICAL).
4. A cube-root O(2^(r_bits/3)) classical ECDLP sensitivity knob (HYPOTHETICAL). No classical
   O(r^(1/3)) ECDLP algorithm is known (Bernstein-Lange 2012 reach r^(1/3) online only after
   r^(2/3) precomputation). It is reported separately and never feeds a risk tier.
   The USD envelopes attached to it use illustrative, unsourced ops-per-dollar constants.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .curves import CurveSpec
from .epistemic import (
    EXTERNAL_CLAIM_UNVERIFIED,
    EXTRAPOLATED,
    HYPOTHETICAL,
    PREPRINT,
    PUBLISHED_VALUE,
    VERIFIED_MATH,
)


# PREPRINT: complete-run 64-bit ARM scalar instruction costs attributed to Botrel (ePrint 2026/2831,
# unverifiable from public sources at time of review).
BOTREL_2026_STNFS_SCALAR_LOG2: Dict[str, float] = {
    "BN254": 95.4,
    "BLS12-381": 120.4,
}

# EXTERNAL_CLAIM_UNVERIFIED: "effective security" warning ranges attributed to Dec 2026 community
# notes. No paper was located; the ranges are reported for context only and never feed a score.
PAIRING_EFFECTIVE_SECURITY_WARNING: Dict[str, Tuple[float, float]] = {
    "BN254": (60.0, 78.0),
    "BLS12-381": (108.0, 120.4),
}

#: Illustrative (unsourced) ops-per-USD exponents for the HYPOTHETICAL cost envelope.
ILLUSTRATIVE_ASIC_OPS_PER_USD_LOG2 = 55.0
ILLUSTRATIVE_GPU_OPS_PER_USD_LOG2 = 43.0


@dataclass(frozen=True)
class ClassicalSecurityProfile:
    """Classical security breakdown for a single elliptic curve."""

    curve_name: str
    pollard_rho_bits: float
    automorphism_loss_bits: float
    stnfs_scalar_log2: Optional[float]
    stnfs_effective_warning_range: Optional[Tuple[float, float]]
    binary_weil_descent_risk: str  # NONE | MODERATE | ELEVATED
    # Minimum of Pollard rho and the STNFS figure. Kept under its historical name; the STNFS
    # input is a PREPRINT or EXTRAPOLATED value, see field_tags.
    best_peer_reviewed_classical_bits: float
    hypothetical_cube_root_bits: float
    hypothetical_asic_cost_usd_range: Tuple[float, float]
    epistemic_notes: str
    field_tags: Dict[str, str] = field(default_factory=dict)
    sources: Tuple[str, ...] = ()


def _stnfs_l_notation_scalar_log2(field_bits: int, embedding_degree: int) -> float:
    """EXTRAPOLATED STNFS L_{p^k}[1/3, c] scalar instruction estimate for k=12 (6,2) towers.

    A two-point linear fit through the PREPRINT values at BN254 (p=254 -> 95.4) and
    BLS12-381 (p=381 -> 120.4), applied to other k=12 curves such as BLS12-461. The fit has
    no published anchor beyond those two points and its implied L[1/3] constant differs from
    the theoretical STNFS constant, so the result is a rough extrapolation:
        log2(cost) = c_cal * (ln Q)^(1/3) * (ln ln Q)^(2/3) / ln(2) + offset
    """
    ln_q = embedding_degree * field_bits * math.log(2.0)

    def raw_l(bits: int) -> float:
        lq = embedding_degree * bits * math.log(2.0)
        return (lq ** (1.0 / 3.0)) * (math.log(lq) ** (2.0 / 3.0)) / math.log(2.0)

    l_254 = raw_l(254)
    l_381 = raw_l(381)
    # Two-point linear calibration anchored strictly to Botrel (ePrint 2026/2831)
    slope = (120.4 - 95.4) / (l_381 - l_254)
    intercept = 95.4 - slope * l_254
    _ = ln_q
    return round(slope * raw_l(field_bits) + intercept, 1)


def _estimate_compute_cost_usd_range(work_bits: float) -> Tuple[float, float]:
    """HYPOTHETICAL order-of-magnitude cost envelope (USD) for 2^work_bits group operations.

    The ops-per-USD constants are illustrative and unsourced (2^55 for an ASIC-style
    lower bound, 2^43 for rented GPUs). Capped at 1e30 USD.
    """
    low_exp = work_bits - ILLUSTRATIVE_ASIC_OPS_PER_USD_LOG2
    high_exp = work_bits - ILLUSTRATIVE_GPU_OPS_PER_USD_LOG2
    low = 1e30 if low_exp > 100 else round(2.0 ** low_exp, 2)
    high = 1e30 if high_exp > 100 else round(2.0 ** high_exp, 2)
    return (low, high)


def evaluate_classical_security(curve: CurveSpec) -> ClassicalSecurityProfile:
    """Compute the classical security profile, tagging each output by provenance."""
    # Expected Pollard rho operations: sqrt(pi * r / 2) / endomorphism_speedup, using the exact
    # log2(r) (ceil(log2 r) would overstate by up to 1 bit in r, i.e. 0.5 bit of rho).
    rho_base = 0.5 * curve.subgroup_order_log2 + 0.5 * math.log2(math.pi / 2.0)
    auto_loss = math.log2(curve.endomorphism_speedup)
    rho_effective = round(rho_base - auto_loss, 2)

    stnfs_bits: Optional[float] = None
    stnfs_warn: Optional[Tuple[float, float]] = None
    stnfs_tag: Optional[str] = None
    sources = ["POLLARD1978", "BERNSTEIN-LANGE2012"]
    if curve.embedding_degree is not None:
        sources.append("ePrint2026/2831")
        if curve.name in BOTREL_2026_STNFS_SCALAR_LOG2:
            stnfs_bits = BOTREL_2026_STNFS_SCALAR_LOG2[curve.name]
            stnfs_tag = PREPRINT
        else:
            stnfs_bits = _stnfs_l_notation_scalar_log2(curve.field_bits, curve.embedding_degree)
            stnfs_tag = EXTRAPOLATED
        stnfs_warn = PAIRING_EFFECTIVE_SECURITY_WARNING.get(curve.name)
        if stnfs_warn is not None:
            sources.append("PAIRING-WARNING-2026")

    if curve.field_type == "binary_extension":
        weil_risk = "ELEVATED"
    elif curve.embedding_degree is not None:
        weil_risk = "MODERATE"
    else:
        weil_risk = "NONE"

    # Best known classical attack cost: min(Pollard rho, STNFS)
    candidates = [rho_effective]
    if stnfs_bits is not None:
        candidates.append(stnfs_bits)
    best_peer = round(min(candidates), 2)
    best_tag = stnfs_tag if (stnfs_bits is not None and stnfs_bits <= rho_effective) else PUBLISHED_VALUE

    # HYPOTHETICAL O(2^(log2(r) / 3)) sensitivity knob. No such classical algorithm is known.
    cube_root = round(curve.subgroup_order_log2 / 3.0, 2)
    cost_range = _estimate_compute_cost_usd_range(cube_root)

    notes = (
        "Pollard rho uses the published sqrt(pi*r/2) formula on the exact r (VERIFIED_MATH inputs); "
        "STNFS figures are PREPRINT (ePrint 2026/2831) or EXTRAPOLATED; hypothetical_cube_root_bits is "
        "HYPOTHETICAL (no classical O(r^(1/3)) ECDLP algorithm is known) and never feeds a risk tier; "
        "stnfs_effective_warning_range is EXTERNAL_CLAIM_UNVERIFIED."
    )
    field_tags = {
        "pollard_rho_bits": PUBLISHED_VALUE,
        "automorphism_loss_bits": VERIFIED_MATH,
        "binary_weil_descent_risk": HYPOTHETICAL,
        "best_peer_reviewed_classical_bits": best_tag,
        "hypothetical_cube_root_bits": HYPOTHETICAL,
        "hypothetical_asic_cost_usd_range": HYPOTHETICAL,
    }
    if stnfs_tag is not None:
        field_tags["stnfs_scalar_log2"] = stnfs_tag
    if stnfs_warn is not None:
        field_tags["stnfs_effective_warning_range"] = EXTERNAL_CLAIM_UNVERIFIED
    return ClassicalSecurityProfile(
        curve_name=curve.name,
        pollard_rho_bits=rho_effective,
        automorphism_loss_bits=round(auto_loss, 2),
        stnfs_scalar_log2=stnfs_bits,
        stnfs_effective_warning_range=stnfs_warn,
        binary_weil_descent_risk=weil_risk,
        best_peer_reviewed_classical_bits=best_peer,
        hypothetical_cube_root_bits=cube_root,
        hypothetical_asic_cost_usd_range=cost_range,
        epistemic_notes=notes,
        field_tags=field_tags,
        sources=tuple(sources),
    )


# ---------------------------------------------------------------------------
# Executable Semaev Summation Polynomial S_3 & Toy PDP / Grobner Scaling
# ---------------------------------------------------------------------------

def semaev_s3_eval(x1: int, x2: int, x3: int, a: int, b: int, p: int) -> int:
    """Evaluate Semaev's 3rd summation polynomial S_3(x1, x2, x3) mod p for y^2 = x^3 + ax + b.

    Algebraic theorem (Semaev, 2004):
        S_3(x1, x2, x3) = (x1 - x2)^2 * x3^2
                          - 2 * ((x1 + x2) * (x1 * x2 + a) + 2*b) * x3
                          + (x1 * x2 - a)^2 - 4*b*(x1 + x2)
    For distinct affine points P1, P2, P3 on E(F_p):
        S_3(x(P1), x(P2), x(P3)) == 0 (mod p)  <=>  exists signs eps_i in {+-1}
        such that eps_1*P1 + eps_2*P2 + eps_3*P3 = O.
    """
    t1 = ((x1 - x2) ** 2) * (x3 ** 2)
    t2 = -2 * ((x1 + x2) * (x1 * x2 + a) + 2 * b) * x3
    t3 = ((x1 * x2 - a) ** 2) - 4 * b * (x1 + x2)
    return (t1 + t2 + t3) % p


def _affine_add(
    p1: Optional[Tuple[int, int]],
    p2: Optional[Tuple[int, int]],
    a: int,
    p: int,
) -> Optional[Tuple[int, int]]:
    """Exact affine point addition on y^2 = x^3 + ax + b over F_p."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if p1 == p2:
        lam = ((3 * x1 * x1 + a) * pow(2 * y1, p - 2, p)) % p
    else:
        lam = ((y2 - y1) * pow(x2 - x1, p - 2, p)) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def _affine_scalar_mul(
    k: int, pt: Tuple[int, int], a: int, p: int
) -> Optional[Tuple[int, int]]:
    res: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = pt
    n = k
    while n > 0:
        if n & 1:
            res = _affine_add(res, addend, a, p)
        addend = _affine_add(addend, addend, a, p)
        n >>= 1
    return res


def simulate_semaev_s3_toy_curve(
    p: int = 251, a: int = 0, b: int = 7, factor_base_size: int = 16
) -> Dict[str, object]:
    """Run an executable Semaev S_3 identity & toy Point Decomposition Problem experiment.

    1. Enumerates E(F_p) on y^2 = x^3 + ax + b.
    2. Selects a factor base F of `factor_base_size` x-coordinates with points on E(F_p).
    3. Tests random/sequential target points R = k*G to find exact 2-point decompositions
       R = +-P1 +- P2 via roots of S_3(x1, x2, x(R)) == 0 (mod p) for x1, x2 in F.
    4. Verifies 100% of S_3 roots satisfy an exact signed elliptic-curve sum P1 +- P2 +- R = O.
    """
    points: List[Tuple[int, int]] = []
    x_to_points: Dict[int, List[Tuple[int, int]]] = {}
    for x in range(p):
        rhs = (x * x * x + a * x + b) % p
        if rhs == 0:
            pt = (x, 0)
            points.append(pt)
            x_to_points[x] = [pt]
        elif pow(rhs, (p - 1) // 2, p) == 1:
            # p = 251 == 3 mod 4 -> fast sqrt = rhs^((p+1)//4) mod p
            if p % 4 == 3:
                y = pow(rhs, (p + 1) // 4, p)
            else:
                y = next(yy for yy in range(1, p) if (yy * yy) % p == rhs)
            pts = [(x, y), (x, p - y)]
            points.extend(pts)
            x_to_points[x] = pts

    # Select factor base of first `factor_base_size` distinct x-coordinates
    fb_xs = sorted(x_to_points.keys())[:factor_base_size]

    # Pick a point of large order (>= 50) so we test dozens of distinct multiples k*G
    generator = x_to_points[fb_xs[0]][0]
    best_order = 0
    for cand_pt in points[:60]:
        cur: Optional[Tuple[int, int]] = cand_pt
        order = 1
        while cur is not None and order < 120:
            cur = _affine_add(cur, cand_pt, a, p)
            order += 1
        if order > best_order:
            best_order = order
            generator = cand_pt
            if order >= 80:
                break

    # Collect S_3 relations R = k*G = +-P1 +- P2 with P1, P2 in factor base
    s3_relations_found = 0
    s3_verified_group_sums = 0
    targets_tested = 0

    for k in range(2, min(62, best_order)):
        r_pt = _affine_scalar_mul(k, generator, a, p)
        if r_pt is None:
            break
        targets_tested += 1
        xr = r_pt[0]
        found_for_k = False
        for idx_i, x1 in enumerate(fb_xs):
            for x2 in fb_xs[idx_i + 1 :]:
                if semaev_s3_eval(x1, x2, xr, a, b, p) == 0:
                    s3_relations_found += 1
                    # Verify algebraic group sum +-P1 +- P2 == R
                    p1 = x_to_points[x1][0]
                    p2 = x_to_points[x2][0]
                    valid_sign = False
                    for s1 in (1, -1):
                        q1 = (p1[0], (s1 * p1[1]) % p)
                        for s2 in (1, -1):
                            q2 = (p2[0], (s2 * p2[1]) % p)
                            s = _affine_add(q1, q2, a, p)
                            if s is not None and s[0] == xr:
                                valid_sign = True
                                break
                        if valid_sign:
                            break
                    if valid_sign:
                        s3_verified_group_sums += 1
                    found_for_k = True
                    break
            if found_for_k:
                break

    return {
        "epistemic_tag": VERIFIED_MATH,
        "sources": ["SEMAEV2004"],
        "toy_curve": f"y^2 = x^3 + {a}x + {b} over F_{p}",
        "curve_order_incl_infinity": len(points) + 1,
        "factor_base_size": len(fb_xs),
        "targets_tested": targets_tested,
        "s3_decompositions_found": s3_relations_found,
        "s3_group_law_verified": s3_verified_group_sums,
        "identity_accuracy_pct": (
            100.0 if s3_relations_found > 0 and s3_verified_group_sums == s3_relations_found else 0.0
        ),
    }


def grobner_basis_pdp_scaling(
    field_bits: int,
    m_arity: int = 3,
    extension_degree_d: int = 1,
    omega: float = 2.373,
) -> Dict[str, object]:
    """HYPOTHETICAL Macaulay / Groebner-basis (F4/F5) cost sketch for the Semaev S_{m+1} PDP.

    Compares prime-field ECDLP (extension_degree_d = 1, no Weil descent split) against
    Weil descent from F_{2^n} = F_{q^d} down to F_q with q = 2^(n/d), where ``field_bits``
    is the extension degree n. The descent path requires ``d | n``: for prime n (e.g. 233)
    the only proper choice is d = n (descent to F_2, the vector-subspace factor bases of
    Diem / Petit-Quisquater). The d_reg formulas and the prime-field
    "fb_encoding_barrier" are this repository's own heuristics, not published bounds,
    so every cost output is tagged HYPOTHETICAL.
    """
    if field_bits < 2 or m_arity < 2:
        raise ValueError("field_bits and m_arity must be >= 2")
    if extension_degree_d < 1:
        raise ValueError("extension_degree_d must be >= 1")
    if extension_degree_d > 1 and field_bits % extension_degree_d != 0:
        raise ValueError(
            f"extension_degree_d={extension_degree_d} must divide the extension degree {field_bits} "
            f"(F_(2^{field_bits}) has no subfield F_q with [F_(2^{field_bits}) : F_q] = {extension_degree_d})"
        )
    # Degree of S_{m+1} in each variable is 2^(m-1); total degree scales with m * 2^(m-1).
    # For prime fields (d=1), univariate/bivariate elimination stays exponential (~O(2^(n/2)) or worse)
    # because the factor base must have size ~ 2^(n/m) to achieve 1/m! decomposition probability.
    factor_base_log2 = field_bits / float(m_arity)
    relations_needed_log2 = factor_base_log2
    if extension_degree_d == 1:
        # Prime-field barrier: no subfield Weil-descent projection exists;
        # naive Semaev PDP over F_p has total degree D = 2^(m-1) per variable -> d_reg grows exponentially in m.
        n_vars = m_arity
        d_reg = m_arity * (2 ** (m_arity - 1))
        macaulay_cols = math.comb(n_vars + d_reg, d_reg)
        grobner_per_trial_log2 = omega * math.log2(max(2, macaulay_cols))
        # Factor base smoothness prob ~ (|F|^m / m!) / 2^n -> trials ~ m!
        trials_per_relation_log2 = math.lgamma(m_arity + 1) / math.log(2.0)
        # Sparse linear algebra on |F| x |F| matrix takes ~ 2 * log2(|F|) (Wiedemann)
        linear_algebra_log2 = 2.0 * factor_base_log2
        # Over F_p without algebraic subspace restriction, factor-base membership itself cannot be
        # encoded as a low-degree polynomial (it has degree ~ |F|), creating the classic prime-field barrier!
        fb_encoding_barrier_log2 = factor_base_log2
        total_log2 = max(
            relations_needed_log2 + trials_per_relation_log2 + grobner_per_trial_log2 + fb_encoding_barrier_log2,
            linear_algebra_log2,
        )
        regime = "PRIME_FIELD_BARRIER (factor-base membership lacks low-degree polynomial encoding)"
    else:
        # Extension field F_{q^d} (e.g., binary curves F_{2^m} via Gaudry-Diem / Petit-Quisquater):
        # Weil restriction splits S_{m+1} into d equations in m variables of degree ~ 2^(m-1).
        n_vars = m_arity
        d_reg = min(32, max(m_arity + 1, int(round(1.5 * (2 ** (m_arity - 1))))))
        macaulay_cols = math.comb(n_vars + d_reg, d_reg)
        grobner_per_trial_log2 = omega * math.log2(max(2, macaulay_cols))
        trials_per_relation_log2 = math.lgamma(m_arity + 1) / math.log(2.0)
        linear_algebra_log2 = 2.0 * factor_base_log2
        total_log2 = max(
            relations_needed_log2 + trials_per_relation_log2 + grobner_per_trial_log2,
            linear_algebra_log2,
        )
        regime = (
            f"EXTENSION_FIELD_WEIL_DESCENT (d={extension_degree_d}, descent to F_(2^{field_bits // extension_degree_d}))"
        )

    result: Dict[str, object] = {
        "epistemic_tag": HYPOTHETICAL,
        "sources": ["SEMAEV2004"],
        "field_bits": field_bits,
        "m_arity": m_arity,
        "extension_degree_d": extension_degree_d,
        "subfield_degree": field_bits // extension_degree_d if extension_degree_d > 1 else None,
        "d_reg": d_reg,
        "factor_base_log2": round(factor_base_log2, 2),
        "grobner_per_trial_log2": round(grobner_per_trial_log2, 2),
        "linear_algebra_log2": round(linear_algebra_log2, 2),
        "estimated_total_log2": round(total_log2, 2),
        "regime": regime,
        "field_tags": {
            "d_reg": HYPOTHETICAL,
            "grobner_per_trial_log2": HYPOTHETICAL,
            "linear_algebra_log2": HYPOTHETICAL,
            "estimated_total_log2": HYPOTHETICAL,
        },
    }
    if extension_degree_d == 1:
        result["fb_encoding_barrier_log2"] = round(fb_encoding_barrier_log2, 2)
        result["field_tags"]["fb_encoding_barrier_log2"] = HYPOTHETICAL  # type: ignore[index]
    return result


# ---------------------------------------------------------------------------
# Isolated L_q[1/2, c] Classical Subexponential ECDLP Sensitivity (Dec 2026)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SubexponentialEcdlpSensitivity:
    """Isolated asymptotic sensitivity sketch for Dec 2026 L_q[1/2, c] ECDLP preprints.

    Evaluates ONLY the asymptotic leading term
        log2(L_q[1/2, c]) = c * sqrt(ln(q) * ln(ln(q))) / ln(2)
    with ``o(1) = 0`` and hidden polynomial/constant factors omitted.

    Strictly separated from ``evaluate_classical_security`` and ``risk_engine``:
    NEVER feeds ``composite_risk_score`` or ``risk_tier``. As noted by Zhang
    (``hexagon:2612.02490v1``), Kiltz (``hexagon:2612.03048v1``), and BSI
    (``BSI-AI-CRYPTO-2026-12-18``), these preprints are not human-verified and
    their hidden constants leave Pollard rho as the fastest practical classical
    attack at deployed curve sizes (256-521 bits).
    """

    curve_name: str
    field_bits: int
    pollard_rho_bits: float
    leading_term_c_sqrt12_log2: float
    leading_term_c_2_log2: float
    leading_term_c_1_hypothetical_log2: float
    marginal_gain_over_256b_c_2_bits: float
    practical_break_at_deployed_sizes: bool
    caveat: str
    epistemic_tag: str
    field_tags: Dict[str, str] = field(default_factory=dict)
    sources: Tuple[str, ...] = ()


def _leading_l_half_log2(bits: int, c: float) -> float:
    if bits < 4:
        raise ValueError("field_bits must be >= 4 for L_q[1/2, c]")
    ln_q = bits * math.log(2.0)
    return (c * math.sqrt(ln_q * math.log(ln_q))) / math.log(2.0)


def evaluate_subexponential_ecdlp_sensitivity(curve: CurveSpec) -> SubexponentialEcdlpSensitivity:
    """Compute the isolated L_q[1/2, c] leading-term sensitivity profile for ``curve``.

    Illustrates quantitatively why doubling ECC key size (e.g., 256 -> 384/521 bits)
    yields diminishing marginal protection under any subexponential ``L_q[1/2, c]`` law
    compared to Pollard rho's linear ``n/2`` scaling, consistent with BSI (18 Dec 2026)
    and ANSSI guidance that larger curves are a temporary precaution and not a
    substitute for post-quantum cryptography.
    """
    rho_bits = evaluate_classical_security(curve).pollard_rho_bits
    l_sqrt12 = round(_leading_l_half_log2(curve.field_bits, math.sqrt(12.0)), 2)
    l_2 = round(_leading_l_half_log2(curve.field_bits, 2.0), 2)
    l_1 = round(_leading_l_half_log2(curve.field_bits, 1.0), 2)
    baseline_256_c2 = _leading_l_half_log2(256, 2.0)
    marginal_gain_c2 = round(l_2 - baseline_256_c2, 2)

    return SubexponentialEcdlpSensitivity(
        curve_name=curve.name,
        field_bits=curve.field_bits,
        pollard_rho_bits=rho_bits,
        leading_term_c_sqrt12_log2=l_sqrt12,
        leading_term_c_2_log2=l_2,
        leading_term_c_1_hypothetical_log2=l_1,
        marginal_gain_over_256b_c_2_bits=marginal_gain_c2,
        practical_break_at_deployed_sizes=False,
        caveat=(
            "Asymptotic leading term only (o(1)=0, hidden constants omitted). "
            "Preprints hexagon:2612.02490v1 (Zhang, c=sqrt(12)) and hexagon:2612.03048v1 "
            "(Kiltz, c=2) are AI-generated, not yet human-verified, and impractical on "
            "P-256/secp256k1/P-384 (Pollard rho remains best known practical attack; "
            "BSI 18 Dec 2026 confirms no acute threat while advising PQC migration)."
        ),
        epistemic_tag=HYPOTHETICAL,
        field_tags={
            "pollard_rho_bits": PUBLISHED_VALUE,
            "leading_term_c_sqrt12_log2": PREPRINT,
            "leading_term_c_2_log2": PREPRINT,
            "leading_term_c_1_hypothetical_log2": HYPOTHETICAL,
            "marginal_gain_over_256b_c_2_bits": EXTRAPOLATED,
            "practical_break_at_deployed_sizes": VERIFIED_MATH,
        },
        sources=(
            "POLLARD1978",
            "ePrint2026/3187",
            "hexagon:2612.02490v1",
            "hexagon:2612.03048v1",
            "BSI-AI-CRYPTO-2026-12-18",
        ),
    )


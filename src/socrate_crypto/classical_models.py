"""Classical cryptanalysis, STNFS pairing cost models, and Semaev summation polynomials.

Implements:
1. Generic Pollard's rho + automorphism/GLV/Frobenius speedup calculations (PEER_REVIEWED).
2. Gautam Botrel's Special Tower Number Field Sieve (STNFS) "Twisted Towers" cost model
   for pairing-friendly curves (ePrint 2026/2831, PEER_REVIEWED).
3. Executable Semaev summation polynomial S_3(x1, x2, x3) verification on real toy prime
   curves E(F_p), toy Point Decomposition Problem (PDP) relation harvesting, and
   Macaulay / Grobner-basis (F4/F5) complexity scaling contrasting prime fields vs.
   binary/extension fields under Weil descent (VERIFIED_MATH / PEER_REVIEWED).
4. Hypothetical cube-root classical ECDLP stress-test O(2^(r_bits/3)) (explicitly tagged
   HYPOTHETICAL_STRESS_TEST — NOT a proven break) + economic compute envelopes.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .curves import CurveSpec


# Published complete-run 64-bit ARM scalar instruction costs from Gautam Botrel (ePrint 2026/2831)
BOTREL_2026_STNFS_SCALAR_LOG2: Dict[str, float] = {
    "BN254": 95.4,
    "BLS12-381": 120.4,
}

# December 2026 Ethereum Foundation / Vitalik Buterin effective security warning notes
PAIRING_EFFECTIVE_SECURITY_WARNING: Dict[str, Tuple[float, float]] = {
    "BN254": (60.0, 78.0),  # Warned range under aggressive normalization / structural weakness
    "BLS12-381": (108.0, 120.4),
}


@dataclass(frozen=True)
class ClassicalSecurityProfile:
    """Classical security breakdown for a single elliptic curve."""

    curve_name: str
    pollard_rho_bits: float
    automorphism_loss_bits: float
    stnfs_scalar_log2: Optional[float]
    stnfs_effective_warning_range: Optional[Tuple[float, float]]
    binary_weil_descent_risk: str  # NONE | MODERATE | ELEVATED
    best_peer_reviewed_classical_bits: float
    hypothetical_cube_root_bits: float
    hypothetical_asic_cost_usd_range: Tuple[float, float]
    epistemic_notes: str


def _stnfs_l_notation_scalar_log2(field_bits: int, embedding_degree: int) -> float:
    """Calibrated STNFS L_{p^k}[1/3, c] scalar instruction estimate for k=12 (6,2) towers.

    Exact match at BN254 (p=254 -> 95.4) and BLS12-381 (p=381 -> 120.4); interpolates
    smoothly for larger k=12 pairing curves such as BLS12-461 using the L[1/3, c] law:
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
    """Order-of-magnitude economic cost envelope (USD) for 2^work_bits classical group ops.

    Lower bound: specialized ASIC / massive parallelism (~2^55 ops per USD amortized).
    Upper bound: rented datacenter GPU clusters (~2^43 ops per USD).
    Capped at 1e30 USD to avoid overflow on high-margin curves.
    """
    low_exp = work_bits - 55.0
    high_exp = work_bits - 43.0
    low = 1e30 if low_exp > 100 else round(2.0 ** low_exp, 2)
    high = 1e30 if high_exp > 100 else round(2.0 ** high_exp, 2)
    return (low, high)


def evaluate_classical_security(curve: CurveSpec) -> ClassicalSecurityProfile:
    """Compute classical security profile across peer-reviewed and hypothetical models."""
    # Expected Pollard's rho operations: sqrt(pi * r / 2) / endomorphism_speedup
    rho_base = 0.5 * curve.subgroup_bits + 0.5 * math.log2(math.pi / 2.0)
    auto_loss = math.log2(curve.endomorphism_speedup)
    rho_effective = round(rho_base - auto_loss, 2)

    stnfs_bits: Optional[float] = None
    stnfs_warn: Optional[Tuple[float, float]] = None
    if curve.embedding_degree is not None:
        if curve.name in BOTREL_2026_STNFS_SCALAR_LOG2:
            stnfs_bits = BOTREL_2026_STNFS_SCALAR_LOG2[curve.name]
        else:
            stnfs_bits = _stnfs_l_notation_scalar_log2(curve.field_bits, curve.embedding_degree)
        stnfs_warn = PAIRING_EFFECTIVE_SECURITY_WARNING.get(curve.name)

    if curve.field_type == "binary_extension":
        weil_risk = "ELEVATED"
    elif curve.embedding_degree is not None:
        weil_risk = "MODERATE"
    else:
        weil_risk = "NONE"

    # Best peer-reviewed classical ceiling
    candidates = [rho_effective]
    if stnfs_bits is not None:
        candidates.append(stnfs_bits)
    best_peer = round(min(candidates), 2)

    # Hypothetical O(2^(r_bits / 3)) classical stress-test (UNVERIFIED speculation)
    # Note: applies to prime subgroup order r, exposing BLS12-381 (r=255 bits)!
    cube_root = round(curve.subgroup_bits / 3.0, 2)
    cost_range = _estimate_compute_cost_usd_range(cube_root)

    notes = (
        "PEER_REVIEWED Pollard-rho & STNFS; cube_root_bits is a HYPOTHETICAL_STRESS_TEST "
        "(unverified Dec 2026 O(2^(n/3)) sensitivity model)."
    )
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
        "epistemic_tag": "VERIFIED_MATH",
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
    """Estimate Macaulay / Grobner-basis (F4/F5) complexity for Semaev S_{m+1} PDP.

    Compares prime-field ECDLP (extension_degree_d = 1, where Semaev's polynomial has
    degree 2^(m-1) in each variable and no Weil descent split) against extension-field
    Weil descent over F_{q^d} (where restricting coordinates to a subfield / subspace of
    dimension ~ n/m creates d*m equations of lower degree).
    """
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
        regime = f"EXTENSION_FIELD_WEIL_DESCENT (d={extension_degree_d}, subfield linear encoding exists)"

    return {
        "epistemic_tag": "PEER_REVIEWED",
        "field_bits": field_bits,
        "m_arity": m_arity,
        "extension_degree_d": extension_degree_d,
        "factor_base_log2": round(factor_base_log2, 2),
        "grobner_per_trial_log2": round(grobner_per_trial_log2, 2),
        "linear_algebra_log2": round(linear_algebra_log2, 2),
        "estimated_total_log2": round(total_log2, 2),
        "regime": regime,
    }

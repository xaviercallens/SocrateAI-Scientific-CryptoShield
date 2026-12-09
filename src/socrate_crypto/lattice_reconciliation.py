"""Wave 3 — Extended Binary Golay G_24 [24, 12, 8] & E_8 Conway-Sloane Voronoi KEM Reconciliation.

STRICT EPISTEMIC & SECURITY BOUNDARY (VERIFIED_MATH):
- E_8 and Golay/Leech Lambda_24 are optimal dense lattices used STRICTLY as PUBLIC error-correcting
  reconciliation / fuzzy-extractor quantizers (bandwidth savings + higher noise tolerance for KEMs
  and PUF/hardware-key recovery). They are NEVER used as secret encryption lattices!
- All G_24 [24, 12, 8] and 2*E_8 algebraic properties are formally verified in Lean 4.36.0
  (`lean/GolayLeechReconciliation.lean`, 0 sorry, 0 Classical.choice).
"""

from __future__ import annotations

import math
from typing import Any, Dict, List, Tuple

from ._optional import require_numpy

# Exact systematic generator matrix G = [I_12 | B] matching lean/GolayLeechReconciliation.lean
GOLAY_G_ROWS: Tuple[int, ...] = (
    0x800DC5,
    0x4006E3,
    0x200B71,
    0x1005B9,
    0x0802DD,
    0x04016F,
    0x0208B7,
    0x010C5B,
    0x008E2D,
    0x004717,
    0x002B8B,
    0x001FFE,
)


def golay24_encode(msg12: int) -> int:
    """Encode a 12-bit integer message (0..4095) into a 24-bit G_24 codeword."""
    if not isinstance(msg12, int) or isinstance(msg12, bool) or not (0 <= msg12 < 4096):
        raise ValueError(f"msg12 must be an integer in [0, 4095], got {msg12!r}")
    cw = 0
    for i in range(12):
        if (msg12 >> i) & 1:
            cw ^= GOLAY_G_ROWS[i]
    return cw


def _build_syndrome_table() -> Tuple[Tuple[int, ...], Dict[int, int]]:
    """Build exact parity-check matrix H = [B^T | I_12] and complete t <= 3 syndrome lookup table."""
    # Since G = [I_12 | B] is self-dual, the rows of G themselves ARE parity-check rows:
    # H_i = GOLAY_G_ROWS[i] (every codeword satisfies popcount(cw & H_i) % 2 == 0).
    def syndrome(word24: int) -> int:
        syn = 0
        for i, h_row in enumerate(GOLAY_G_ROWS):
            if (word24 & h_row).bit_count() & 1:
                syn |= 1 << i
        return syn

    table: Dict[int, int] = {0: 0}
    # Weight 1 (24 patterns)
    for a in range(24):
        e = 1 << a
        table[syndrome(e)] = e
    # Weight 2 (276 patterns)
    for a in range(24):
        for b in range(a + 1, 24):
            e = (1 << a) | (1 << b)
            table[syndrome(e)] = e
    # Weight 3 (2024 patterns) -> total 1 + 24 + 276 + 2024 = 2325 unique syndromes (< 4096)
    for a in range(24):
        for b in range(a + 1, 24):
            ab = (1 << a) | (1 << b)
            for c in range(b + 1, 24):
                e = ab | (1 << c)
                table[syndrome(e)] = e
    return GOLAY_G_ROWS, table


_H_ROWS, _SYNDROME_TABLE = _build_syndrome_table()


def golay24_syndrome(word24: int) -> int:
    """Compute the 12-bit syndrome of a 24-bit received word against G_24^perp = G_24."""
    if not isinstance(word24, int) or isinstance(word24, bool) or not (0 <= word24 < (1 << 24)):
        raise ValueError(f"word24 must be an integer in [0, 2^24 - 1], got {word24!r}")
    syn = 0
    for i, h_row in enumerate(_H_ROWS):
        if (word24 & h_row).bit_count() & 1:
            syn |= 1 << i
    return syn


def golay24_decode(word24: int) -> Tuple[int, int, int]:
    """Decode a 24-bit received word correcting up to t = 3 bit errors.

    Returns (msg12, corrected_codeword, num_errors_corrected).
    Raises ValueError if > 3 errors (uncorrectable coset of weight 4).
    """
    syn = golay24_syndrome(word24)
    if syn not in _SYNDROME_TABLE:
        raise ValueError(f"Uncorrectable G_24 error pattern (>= 4 bit flips), syndrome=0x{syn:03x}")
    err = _SYNDROME_TABLE[syn]
    cw = word24 ^ err
    # Extract systematic 12-bit message from the upper 12 bits (bit 23 = msg bit 0, ..., bit 12 = msg bit 11)
    msg12 = 0
    for i in range(12):
        if (cw >> (23 - i)) & 1:
            msg12 |= 1 << i
    return msg12, cw, err.bit_count()


# Bound coordinates strictly below 2^50 so float64 half-integer arithmetic (2*x) is 100% exact
# (ULP(2^51) == 0.25 < 0.5) and int64 rounding/summation can NEVER overflow.
MAX_E8_COORD: float = float(1 << 50)


def _nearest_d8(x: Any) -> Any:
    """Conway-Sloane O(8) exact nearest lattice point in D_8 = {z in Z^8 : sum(z) even}."""
    np = require_numpy("socrate_crypto.lattice_reconciliation (E8/Golay reconciliation)")

    z = np.rint(x).astype(np.int64)
    if int(np.sum(z)) % 2 != 0:
        # Flip the coordinate furthest from its rounded integer in the direction of x
        delta = x - z
        idx = int(np.argmax(np.abs(delta)))
        z[idx] += 1 if delta[idx] >= 0.0 else -1
    return z


def e8_nearest_point(x: Any) -> Any:
    """Conway-Sloane (1982) exact O(8) nearest-point Voronoi quantizer for E_8 = D_8 U (D_8 + 1/2).

    Returns a float64 vector u in E_8 (equivalently 2*u in 2*E_8 subset Z^8).
    Rejects non-8D, non-finite, or |x_i| > 2^50 inputs to prevent int64 overflow & ULP loss.
    """
    np = require_numpy("socrate_crypto.lattice_reconciliation (E8/Golay reconciliation)")

    arr = np.asarray(x, dtype=np.float64)
    if arr.shape != (8,) or not np.all(np.isfinite(arr)):
        raise ValueError("Input vector must be finite float64 of shape (8,)")
    if np.any(np.abs(arr) > MAX_E8_COORD):
        raise ValueError(f"Coordinates exceed exact float64/int64 E_8 bound (|x_i| <= {MAX_E8_COORD:.0f})")
    c1 = _nearest_d8(arr).astype(np.float64)
    c2 = _nearest_d8(arr - 0.5).astype(np.float64) + 0.5
    d1 = float(np.sum((arr - c1) ** 2))
    d2 = float(np.sum((arr - c2) ** 2))
    return c1 if d1 <= d2 else c2


def is_in_e8(u: Any) -> bool:
    """Verify u in E_8 <=> v = 2*u in Z^8 has uniform coordinate parity and sum(v) % 4 == 0."""
    np = require_numpy("socrate_crypto.lattice_reconciliation (E8/Golay reconciliation)")

    try:
        arr = np.asarray(u, dtype=np.float64)
    except (TypeError, ValueError):
        return False
    if arr.shape != (8,) or not np.all(np.isfinite(arr)):
        return False
    if np.any(np.abs(arr) > MAX_E8_COORD):
        return False
    scaled = 2.0 * arr
    v = np.rint(scaled).astype(np.int64)
    if not np.allclose(scaled, v, rtol=0.0, atol=1e-9):
        return False
    parities = v % 2
    if not np.all(parities == parities[0]):
        return False
    return int(np.sum(v)) % 4 == 0


def benchmark_e8_and_golay_reconciliation(
    trials: int = 400,
    noise_sigma: float = 0.22,
    seed: int = 20261208,
) -> Dict[str, Any]:
    """Benchmark E_8 Voronoi KEM reconciliation vs scalar Z^8 rounding + Golay G_24 t=3 decoding.

    Models a noisy shared-secret reconciliation channel (e.g., FrodoKEM/NewHope/ML-KEM reconciliation
    or hardware PUF fuzzy extractor) at identical lattice density (det(E_8) = det(Z^8) = 1!).
    Because E_8 has packing radius 1/sqrt(2) vs Z^8 radius 1/2 (+3.01 dB coding gain) at the SAME
    volume-per-point (det = 1), E_8 achieves drastically lower reconciliation failure rates.
    """
    if trials < 1 or not math.isfinite(noise_sigma) or noise_sigma < 0.0:
        raise ValueError("trials must be >= 1 and noise_sigma must be finite >= 0")

    np = require_numpy("socrate_crypto.lattice_reconciliation (E8/Golay reconciliation)")

    rng = np.random.default_rng(seed)

    # 1. E_8 vs Z^8 exact Voronoi reconciliation at matched unit covolume (det(E_8) == det(Z^8) == 1)
    z8_failures = 0
    e8_failures = 0
    all_e8_valid = True
    for _ in range(trials):
        err = rng.normal(0.0, noise_sigma, size=8)
        # Scalar Z^8: recovers 0 iff |err_i| < 0.5 for all i
        if np.any(np.abs(np.rint(err)) > 0):
            z8_failures += 1
        # E_8: recovers 0 iff nearest E_8 point to err is 0
        q_e8 = e8_nearest_point(err)
        if not is_in_e8(q_e8):
            all_e8_valid = False
        if np.any(np.abs(q_e8) > 1e-9):
            e8_failures += 1

    # 2. Golay G_24 [24, 12, 8] t <= 3 error correction verification
    golay_trials = 200
    golay_recovered = 0
    for _ in range(golay_trials):
        msg = int(rng.integers(0, 4096))
        cw = golay24_encode(msg)
        num_flips = int(rng.integers(1, 4))  # 1, 2, or 3 arbitrary bit flips
        positions = rng.choice(24, size=num_flips, replace=False)
        noisy = cw
        for pos in positions:
            noisy ^= 1 << int(pos)
        rec_msg, rec_cw, n_corr = golay24_decode(noisy)
        if rec_msg == msg and rec_cw == cw and n_corr == num_flips:
            golay_recovered += 1

    z8_fer = z8_failures / trials
    e8_fer = e8_failures / trials
    gain_ratio = round(z8_fer / e8_fer, 2) if e8_fer > 0 else float("inf")

    return {
        "epistemic_tier": "VERIFIED_MATH",
        "security_boundary": (
            "Public KEM reconciliation / fuzzy-extractor coding gain ONLY — "
            "E_8 and Golay/Leech Lambda_24 are NEVER used as secret encryption lattices."
        ),
        "lean4_proof_file": "lean/GolayLeechReconciliation.lean",
        "e8_vs_z8_reconciliation": {
            "trials": trials,
            "noise_sigma": noise_sigma,
            "matched_covolume_det": 1.0,
            "theoretical_coding_gain_db": round(10.0 * math.log10(2.0), 3),
            "z8_scalar_failure_rate": round(z8_fer, 4),
            "e8_voronoi_failure_rate": round(e8_fer, 4),
            "e8_outperforms_z8": e8_fer < z8_fer,
            "failure_reduction_factor": None if not math.isfinite(gain_ratio) else gain_ratio,
            "all_quantized_points_in_e8": all_e8_valid,
        },
        "golay24_fuzzy_extractor": {
            "code_parameters": "[24, 12, 8]",
            "syndrome_table_entries": len(_SYNDROME_TABLE),
            "trials_1_to_3_bit_flips": golay_trials,
            "exact_recoveries": golay_recovered,
            "recovery_rate_pct": round((golay_recovered / golay_trials) * 100.0, 2),
        },
    }

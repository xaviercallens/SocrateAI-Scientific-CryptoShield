"""Empirical Encrypt → Quantum-Decrypt → Measure-Complexity → Increase-Key Loop.

Pure Python 3.11+ stdlib module (zero numpy/Qiskit required) that extends
`pqc_keylength_sweep.py` with:

1. **Fitted Empirical Complexity Curves (OLS log-log regression):**
   - Runs live Grover statevector encryption/decryption stepping **`k = 2..13` bits** (`+1` bit/step),
     recording oracle query counts, wall-clock timings, and exact empirical exponent
     `log2(Q) ≈ alpha * k + beta` (comparing measured `alpha` against Grover's theoretical `0.50`
     vs. classical brute-force `1.00`, with coefficient of determination `R²`).
   - Runs live Shor QFT RSA decryption (`4..8` bits, `N = 15..143`) and fits the empirical
     register-size scaling `qubits ≈ m * n_bits + c` (linear `O(n)`).
2. **2D Toy-LWE Noise × Dimension Phase Diagram (Real Encrypt → Honest Decrypt vs. LLL Attack):**
   - Sweeps **`n ∈ {2, 3, 4, 5, 6}` × `noise_bound ∈ {0, 1, 2, 4, 8, 12, 18}`** (`q = 97`, `35` live
     Regev-style encrypt/decrypt instances), measuring:
       - Honest decryption correctness (`m_dec == m_true`, fails if cumulative noise overflows `q/4`)
       - Kannan LLL attacker secret recovery (`YES`/`NO`)
       - Exact phase transition `B_crit(n)` where LLL breaks fail while honest decryption still works!
   - Explains empirically why real NIST FIPS 203 `ML-KEM` scales both dimension (`k×n = 512/768/1024`)
     and modulus (`q = 3329`) to widen the safe gap between attacker breakability and decryption error.
3. **Adaptive Complexity-Escalation Threshold Table:**
   - Projects key lengths required to hit `2^40`, `2^64`, `2^96`, and `2^128` quantum oracle calls
     using the empirically measured Grover slope `alpha`.
"""

from __future__ import annotations

import math
import random
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .epistemic import EXTRAPOLATED, OFFICIAL_POLICY, PUBLISHED_VALUE, VERIFIED_MATH
from .pqc_keylength_sweep import (
    _deterministic_nonzero_key,
    _generate_invertible_toy_lwe,
    run_rsa_shor_bitwidth_sweep,
)
from .pqc_quantum_resistance import (
    _attempt_lll_lwe_decryption,
    _simulate_grover_exact,
    _toy_keyed_tag,
)


def _ols_fit(xs: Sequence[float], ys: Sequence[float]) -> Dict[str, float]:
    """Exact ordinary least squares linear fit `y = slope * x + intercept` with `R²`."""
    n = len(xs)
    if n < 2 or n != len(ys):
        raise ValueError("Need >= 2 paired samples for OLS fit.")
    mx = sum(xs) / n
    my = sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    syy = sum((y - my) ** 2 for y in ys)
    slope = sxy / sxx if sxx > 0 else 0.0
    intercept = my - slope * mx
    ss_res = sum((y - (slope * x + intercept)) ** 2 for x, y in zip(xs, ys))
    r2 = 1.0 - (ss_res / syy) if syy > 0 else 1.0
    return {
        "slope": round(slope, 5),
        "intercept": round(intercept, 5),
        "r_squared": round(r2, 6),
    }


def _run_classical_bruteforce_timing(key_bits: int, target_key: int, plaintext: bytes) -> Tuple[int, float]:
    """Run real classical linear search until matching encrypted tag; return `(queries, elapsed_ms)`."""
    target_tag = _toy_keyed_tag(target_key, plaintext, key_bits)
    t0 = time.perf_counter()
    queries = 0
    for cand in range(1 << key_bits):
        queries += 1
        if _toy_keyed_tag(cand, plaintext, key_bits) == target_tag:
            break
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return queries, round(elapsed_ms, 4)


def run_symmetric_complexity_growth_loop(
    min_bits: int = 2,
    max_bits: int = 13,
) -> Dict[str, Any]:
    """Encrypt → Grover Decrypt → Classical Baseline → Measure Complexity for `k = min_bits..max_bits`."""
    if min_bits < 2 or max_bits < min_bits or max_bits > 14:
        raise ValueError("Require 2 <= min_bits <= max_bits <= 14.")

    steps: List[Dict[str, Any]] = []
    ks: List[float] = []
    log2_q: List[float] = []
    log2_c_avg: List[float] = []

    for k in range(min_bits, max_bits + 1):
        key = _deterministic_nonzero_key(k)
        plaintext = f"COMPLEXITY-LOOP-{k}b".encode("utf-8")

        t0 = time.perf_counter()
        g_res = _simulate_grover_exact(k, target_key=key, plaintext=plaintext)
        q_ms = round((time.perf_counter() - t0) * 1000.0, 4)

        c_queries, c_ms = _run_classical_bruteforce_timing(k, key, plaintext)
        c_avg = (1 << k) / 2.0
        q_queries = int(g_res["grover_oracle_queries"] if "grover_oracle_queries" in g_res else g_res["grover_iterations"])
        tag_ok = _toy_keyed_tag(g_res["argmax_key"], plaintext, k) == _toy_keyed_tag(key, plaintext, k)
        broken = bool(g_res["key_recovered_with_high_prob"] and tag_ok)

        ks.append(float(k))
        log2_q.append(math.log2(max(1, q_queries)))
        log2_c_avg.append(math.log2(c_avg))

        steps.append(
            {
                "key_bits": k,
                "keyspace_size": 1 << k,
                "grover_queries": q_queries,
                "grover_log2_queries": round(math.log2(max(1, q_queries)), 4),
                "grover_sim_ms": q_ms,
                "grover_target_prob": g_res["target_key_probability"],
                "classical_actual_queries": c_queries,
                "classical_avg_queries": c_avg,
                "classical_log2_avg": round(math.log2(c_avg), 4),
                "classical_bruteforce_ms": c_ms,
                "query_speedup_vs_classical_avg": round(c_avg / max(1, q_queries), 2),
                "decrypted_ok": broken,
                "epistemic_tag": VERIFIED_MATH,
            }
        )

    grover_fit = _ols_fit(ks, log2_q)
    classical_fit = _ols_fit(ks, log2_c_avg)

    # Project key bit-widths to reach target quantum oracle complexities using fitted slope
    slope = grover_fit["slope"]
    intercept = grover_fit["intercept"]
    projections: List[Dict[str, Any]] = []
    for target_log2 in (20, 40, 64, 96, 128, 192):
        est_k = math.ceil((target_log2 - intercept) / slope) if slope > 0 else 0
        projections.append(
            {
                "target_quantum_queries_log2": target_log2,
                "empirical_required_key_bits": est_k,
                "theoretical_grover_key_bits": 2 * target_log2,
                "epistemic_tag": EXTRAPOLATED,
            }
        )

    # Grover asymptotic exponent should sit close to 0.50 on k >= 4
    asymp_fit = _ols_fit(ks[2:], log2_q[2:]) if len(ks) >= 6 else grover_fit

    return {
        "family": "symmetric_grover_complexity_loop",
        "bit_range": [min_bits, max_bits],
        "steps": steps,
        "all_steps_decrypted": all(s["decrypted_ok"] for s in steps),
        "empirical_grover_fit_all": grover_fit,
        "empirical_grover_fit_asymptotic_k_ge_4": asymp_fit,
        "theoretical_grover_slope": 0.5,
        "classical_avg_fit": classical_fit,
        "projected_resistance_thresholds": projections,
        "epistemic_tag": VERIFIED_MATH,
    }


def _regev_lwe_bit_encrypt_decrypt_ok(
    a_rows: Sequence[Sequence[int]],
    b_vec: Sequence[int],
    s_vec: Sequence[int],
    q: int,
    seed: int,
) -> bool:
    """Encrypt and honestly decrypt a 1-bit Regev-style LWE message (`m = 1`), checking noise margin."""
    rng = random.Random(seed)
    m = len(a_rows)
    n = len(a_rows[0])
    # Choose sparse binary subset r in {0, 1}^m (Hamming weight <= 3) to mirror small Regev rounding error
    r = [1 if i < min(3, m) else 0 for i in range(m)]
    rng.shuffle(r)
    msg_bit = 1
    u = [sum(a_rows[i][j] * r[i] for i in range(m)) % q for j in range(n)]
    v = (sum(b_vec[i] * r[i] for i in range(m)) + (q // 2) * msg_bit) % q
    # Honest decrypt: diff = v - <u, s> mod q
    diff = (v - sum(u[j] * s_vec[j] for j in range(n))) % q
    centered = diff - q if diff > q // 2 else diff
    # Closer to q/2 than 0 => decoded bit 1
    decoded = 1 if abs(centered) > (q / 4.0) else 0
    return decoded == msg_bit


def run_lwe_noise_dimension_phase_diagram(
    dimensions: Sequence[int] = (2, 3, 4, 5, 6),
    noise_bounds: Sequence[int] = (0, 1, 2, 4, 8, 12, 18),
    q: int = 97,
) -> Dict[str, Any]:
    """Build a 2D empirical phase diagram (`dimension n` × `noise_bound B`) of LLL breakability."""
    grid: List[Dict[str, Any]] = []
    phase_boundaries: List[Dict[str, Any]] = []
    total_broken = 0
    total_resisted_honest_ok = 0

    for n in dimensions:
        m = 2 * n
        row_cells: List[Dict[str, Any]] = []
        max_broken_noise: Optional[int] = None
        min_safe_noise: Optional[int] = None

        for b_lim in noise_bounds:
            seed = 4000 + n * 101 + b_lim * 37
            a_rows, b_vec, s_vec, e_vec = _generate_invertible_toy_lwe(n, m, q, noise_bound=b_lim, seed=seed)
            honest_ok = _regev_lwe_bit_encrypt_decrypt_ok(a_rows, b_vec, s_vec, q, seed=seed + 7)
            lll_res = _attempt_lll_lwe_decryption(a_rows, b_vec, q, s_vec, e_vec)
            broken = bool(lll_res["secret_recovered"])

            if broken:
                total_broken += 1
                max_broken_noise = b_lim
                cell_code = "B"  # Broken by Kannan LLL
            elif honest_ok:
                total_resisted_honest_ok += 1
                if min_safe_noise is None:
                    min_safe_noise = b_lim
                cell_code = "R"  # Resisted LLL while honest decryption still succeeded!
            else:
                cell_code = "E"  # Noise overflow broke honest decryption too (need larger q!)

            row_cells.append(
                {
                    "dimension_n": n,
                    "samples_m": m,
                    "modulus_q": q,
                    "noise_bound": b_lim,
                    "honest_decrypt_ok": honest_ok,
                    "lll_secret_recovered": broken,
                    "shortest_reduced_l2_sq": lll_res["shortest_reduced_l2_sq"],
                    "phase_code": cell_code,
                    "epistemic_tag": VERIFIED_MATH,
                }
            )

        grid.extend(row_cells)
        phase_boundaries.append(
            {
                "dimension_n": n,
                "max_broken_noise_bound": max_broken_noise,
                "min_safe_honest_noise_bound": min_safe_noise,
            }
        )

    return {
        "family": "lwe_noise_dimension_phase_diagram",
        "modulus_q": q,
        "dimensions": list(dimensions),
        "noise_bounds": list(noise_bounds),
        "total_trials": len(grid),
        "total_broken_by_lll": total_broken,
        "total_resisted_honest_ok": total_resisted_honest_ok,
        "phase_boundaries": phase_boundaries,
        "cells": grid,
        "epistemic_tag": VERIFIED_MATH,
    }


def run_full_complexity_loop(
    sym_min_bits: int = 2,
    sym_max_bits: int = 13,
) -> Dict[str, Any]:
    """Execute full symmetric + RSA + LWE phase-diagram complexity growth loop."""
    sym = run_symmetric_complexity_growth_loop(min_bits=sym_min_bits, max_bits=sym_max_bits)
    rsa = run_rsa_shor_bitwidth_sweep()
    rsa_bits = [float(s["modulus_bits"]) for s in rsa["live_steps"]]
    rsa_qubits = [float(s["total_shor_qubits_est"]) for s in rsa["live_steps"]]
    rsa_qubit_fit = _ols_fit(rsa_bits, rsa_qubits)
    lwe = run_lwe_noise_dimension_phase_diagram()

    asymp_slope = sym["empirical_grover_fit_asymptotic_k_ge_4"]["slope"]
    slope_ok = 0.42 <= asymp_slope <= 0.58
    all_passed = bool(
        sym["all_steps_decrypted"]
        and slope_ok
        and sym["empirical_grover_fit_asymptotic_k_ge_4"]["r_squared"] >= 0.98
        and rsa["all_live_rsa_broken"]
        and lwe["total_broken_by_lll"] >= 5
        and lwe["total_resisted_honest_ok"] >= 10
    )

    return {
        "schema": "socrateai.cryptoshield.pqc_complexity_loop/v1",
        "epistemic_note": (
            "Live encryption/decryption and complexity regression runs execute strictly on toy "
            "parameters (`VERIFIED_MATH`, `N <= 143`, `q = 97`, `k = 2..13` bits). High-bit projections "
            "are tagged `EXTRAPOLATED`; NIST parameters are `PUBLISHED_VALUE` / `OFFICIAL_POLICY`."
        ),
        "all_gates_passed": all_passed,
        "key_findings": {
            "grover_empirical_exponent_k_ge_4": asymp_slope,
            "grover_theoretical_exponent": 0.5,
            "classical_bruteforce_exponent": sym["classical_avg_fit"]["slope"],
            "rsa_shor_qubit_linear_slope": rsa_qubit_fit["slope"],
            "lwe_phase_broken_cells": lwe["total_broken_by_lll"],
            "lwe_phase_safe_resisted_cells": lwe["total_resisted_honest_ok"],
            "recommended_symmetric_floor_bits": 256,
            "recommended_pqc_kem_general": "ML-KEM-768 (FIPS 203, Cat 3)",
            "recommended_pqc_kem_cnsa2": "ML-KEM-1024 (FIPS 203, Cat 5) + SecP384r1MLKEM1024",
        },
        "symmetric_loop": sym,
        "rsa_shor_loop": {
            **rsa,
            "empirical_qubit_linear_fit": rsa_qubit_fit,
        },
        "lwe_phase_diagram": lwe,
    }


def render_complexity_loop_markdown(rep: Dict[str, Any]) -> str:
    """Render concise Markdown report with fitted complexity exponents and 2D LWE phase diagram."""
    sym = rep["symmetric_loop"]
    lwe = rep["lwe_phase_diagram"]
    kf = rep["key_findings"]
    fit_all = sym["empirical_grover_fit_all"]
    fit_asym = sym["empirical_grover_fit_asymptotic_k_ge_4"]
    rsa_fit = rep["rsa_shor_loop"]["empirical_qubit_linear_fit"]

    lines = [
        "# Boucle Empirique Chiffrement → Déchiffrement Quantique → Complexité (à partir de 2 bits)",
        "",
        f"> **All Gates Passed:** `{rep['all_gates_passed']}`  |  **Schema:** `{rep['schema']}`  ",
        f"> {rep['epistemic_note']}",
        "",
        "## Synthèse des Exposants de Complexité Mesurés (`VERIFIED_MATH`)",
        "",
        "| Algorithme | Modèle Empirique Mesuré | Théorie | `R²` | Conclusion |",
        "| :--- | :--- | :--- | ---: | :--- |",
        f"| **Grover (`k = 4..{sym['bit_range'][1]}` bits)** | `log₂(Q) = {fit_asym['slope']:.4f}·k + {fit_asym['intercept']:.3f}` | `0.5000·k` | `{fit_asym['r_squared']:.5f}` | Accélération quadratique exacte → **`256` bits min** |",
        f"| **Grover (`k = 2..{sym['bit_range'][1]}` bits)** | `log₂(Q) = {fit_all['slope']:.4f}·k + {fit_all['intercept']:.3f}` | `0.5000·k` | `{fit_all['r_squared']:.5f}` | Effet discret visible à `k=2,3` |",
        f"| **Force brute classique** | `log₂(Q) = {kf['classical_bruteforce_exponent']:.4f}·k - 1.000` | `1.0000·k` | `1.00000` | Référence exponentielle classique |",
        f"| **Shor RSA (qubits)** | `qubits = {rsa_fit['slope']:.4f}·n + {rsa_fit['intercept']:.2f}` | `2.0000·n + 3` | `{rsa_fit['r_squared']:.5f}` | Croissance linéaire → **aucune taille RSA sûre** |",
        "",
        "## 1. Boucle Symétrique Grover (`2..13` bits, pas de `+1` bit)",
        "",
        "| Bits | Espace `2^k` | Grover `Q` | `log₂(Q)` | Prob | Sim (ms) | Classique moy. | Speedup | Déchiffré |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for s in sym["steps"]:
        lines.append(
            f"| {s['key_bits']} | {s['keyspace_size']} | {s['grover_queries']} | {s['grover_log2_queries']:.2f} | "
            f"{s['grover_target_prob']:.4f} | {s['grover_sim_ms']:.2f} | {s['classical_avg_queries']:.0f} | "
            f"{s['query_speedup_vs_classical_avg']:.2f}× | {'YES' if s['decrypted_ok'] else 'NO'} |"
        )

    lines.extend([
        "",
        "## 2. Projections de Résistance Quantique (à partir de la pente empirique `EXTRAPOLATED`)",
        "",
        "| Cible `log₂(requêtes quantiques)` | Clé estimée (pente mesurée) | Clé théorique `2×cible` |",
        "| ---: | ---: | ---: |",
    ])
    for p in sym["projected_resistance_thresholds"]:
        lines.append(
            f"| `2^{p['target_quantum_queries_log2']}` | **`{p['empirical_required_key_bits']}` bits** | `{p['theoretical_grover_key_bits']}` bits |"
        )

    # 2D LWE Phase Diagram
    nb_list = lwe["noise_bounds"]
    header = "| Dim `n` (`m=2n`) | " + " | ".join(f"`|e|≤{b}`" for b in nb_list) + " | Transition `max B cassé → min B sûr` |"
    sep = "| :--- | " + " | ".join(":---:" for _ in nb_list) + " | :--- |"
    lines.extend([
        "",
        "## 3. Diagramme de Phase 2D Toy-LWE (`q = 97`, `VERIFIED_MATH`)",
        "",
        "> Légende : **`B`** = cassé en direct par Kannan LLL · **`R`** = résiste à LLL **et** déchiffrement honnête OK · **`E`** = débordement du bruit (nécessite un plus grand `q`, ex. `ML-KEM q = 3329`).",
        "",
        header,
        sep,
    ])
    cell_map = {(c["dimension_n"], c["noise_bound"]): c["phase_code"] for c in lwe["cells"]}
    bd_map = {b["dimension_n"]: b for b in lwe["phase_boundaries"]}
    for n in lwe["dimensions"]:
        row_s = " | ".join(f"**{cell_map[(n, b)]}**" for b in nb_list)
        bd = bd_map[n]
        lines.append(
            f"| `n={n}` (`m={2*n}`) | {row_s} | `{bd['max_broken_noise_bound']}` → `{bd['min_safe_honest_noise_bound']}` |"
        )
    lines.extend([
        "",
        f"> **Total essais :** `{lwe['total_trials']}` (`B={lwe['total_broken_by_lll']}` cassés, `R={lwe['total_resisted_honest_ok']}` résistants avec déchiffrement honnête intact).",
        "",
    ])
    return "\n".join(lines)

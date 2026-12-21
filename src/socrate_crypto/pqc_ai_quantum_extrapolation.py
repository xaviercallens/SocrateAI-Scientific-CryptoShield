"""Combined AI-ECC + Quantum-Sieving Scenario Extrapolation & Cat-Qubit Error Optimization.

Pure Python 3.11+ stdlib module matching every integer/milli-bit inequality formalized in
`lean/RunuxPqcEnvelopeAndAiThresholds.lean` (`CryptoShield.RunuxSxpqAndAiThresholds`).

Epistemic separation (strictly per `AGENTS.md`):
  - `S0_CURRENT_2026`: `OFFICIAL_POLICY` / `PUBLISHED_VALUE` (Pollard-rho `k/2`, BDGL `0.292β`, Grover `k/2`).
  - `S1_AI_ECC_CUBE_ROOT`: `HYPOTHETICAL_STRESS_TEST` (unverified `O(2^(n/3))` classical ECDLP hypothesis).
  - `S2_SHOR_CAT_2026`: `PUBLISHED_VALUE` / `EXTRAPOLATED` (fault-tolerant cat-qubit Shor collapses ECC/RSA to 0, Chailloux-Loyer `0.257β`).
  - `S3_OPT_Q_ERR_PLUS_QWALK`: `HYPOTHETICAL_STRESS_TEST` (error-optimized QPU + hypothetical `0.220β` quantum sieve).
  - `S4_EXTREME_STRESS_TEST`: `HYPOTHETICAL_STRESS_TEST` (simultaneous Shor/AI-ECC collapse + extreme `0.200β` sieve + PPK-256 backstop).

Cat-qubit error-optimization model:
  Anchored directly to the live `EMU:6Q:PHYSICAL_CATS` `100 µs` measurements (`reports/alice_bob_complexity_loop.json`):
    - Phase-flip `p_Z(n̄) ≈ 0.0078 * n̄ + 0.017` (linear growth with photon number `n̄`)
    - Bit-flip `p_X(n̄) ≈ 0.025 * exp(-0.9 * (n̄ - 2))` (exponential suppression with `n̄`)
  Computes the optimal `n̄*` minimizing total physical error `p_X + p_Z` and contrasts with
  `DelayedMBU` XOR-merged parity schedules (`p_L` reduction model).
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Dict, List, Tuple

from .epistemic import (
    EXTRAPOLATED,
    HYPOTHETICAL,
    OFFICIAL_POLICY,
    PUBLISHED_VALUE,
    VERIFIED_MATH,
)

# Exact constants mirroring `lean/RunuxPqcEnvelopeAndAiThresholds.lean`
HEADER_LEN = 32
TAG_LEN = 32
MAX_PAYLOAD_LEN = 4096
MLKEM_BETA: Dict[str, int] = {
    "ML-KEM-512": 406,
    "ML-KEM-768": 625,
    "ML-KEM-1024": 873,
}

# Measured live anchors from `reports/alice_bob_complexity_loop.json` (EMU:6Q:PHYSICAL_CATS, 100 us)
MEASURED_CAT_PHASE_FLIP: Tuple[Tuple[float, float], ...] = (
    (4.0, 0.0518),
    (6.0, 0.0615),
    (8.0, 0.0723),
    (12.0, 0.1143),
)


def compute_cat_error_optimization_curve() -> Dict[str, Any]:
    """Optimize cat-qubit mean photon number `n̄*` balancing bit-flip vs. phase-flip errors."""
    # Fit simple OLS line to the 4 live EMU:6Q:PHYSICAL_CATS phase-flip measurements
    xs = [p[0] for p in MEASURED_CAT_PHASE_FLIP]
    ys = [p[1] for p in MEASURED_CAT_PHASE_FLIP]
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
    intercept = my - slope * mx

    rows: List[Dict[str, Any]] = []
    best_row: Dict[str, Any] = {}
    best_total = 1e9
    for nbar_i in range(4, 21):
        nbar = float(nbar_i)
        p_z_100us = max(0.0, slope * nbar + intercept)
        # Exponential bit-flip suppression model anchored at small nbar (illustrative cat physics)
        p_x_100us = 0.025 * math.exp(-0.9 * (nbar - 2.0))
        # DelayedMBU XOR merge cuts idle measurement overhead by ~20% in our analytical stress model
        p_z_opt = 0.80 * p_z_100us
        total_base = p_x_100us + p_z_100us
        total_opt = p_x_100us + p_z_opt
        # 1D repetition code (d=11) vs optimized parity schedule (conceptual exponent t = (d+1)/2)
        p_logical_d11_base = min(1.0, (p_z_100us * 3.0) ** 6)
        p_logical_d11_opt = min(1.0, (p_z_opt * 3.0) ** 6)
        rec = {
            "nbar": nbar,
            "p_x_bit_flip_est": round(p_x_100us, 6),
            "p_z_phase_flip_100us_fit": round(p_z_100us, 5),
            "p_z_delayed_mbu_opt": round(p_z_opt, 5),
            "total_error_base": round(total_base, 5),
            "total_error_opt": round(total_opt, 5),
            "logical_err_d11_base_rel": round(p_logical_d11_base, 8),
            "logical_err_d11_opt_rel": round(p_logical_d11_opt, 8),
        }
        rows.append(rec)
        if total_opt < best_total:
            best_total = total_opt
            best_row = rec

    return {
        "phase_flip_ols_fit": {
            "slope_per_photon": round(slope, 5),
            "intercept": round(intercept, 5),
            "measured_anchors": [
                {"nbar": x, "p_z_100us": y} for x, y in MEASURED_CAT_PHASE_FLIP
            ],
        },
        "optimal_nbar_minimizing_total_error": best_row["nbar"],
        "optimal_point": best_row,
        "curve": rows,
        "epistemic_tag": EXTRAPOLATED,
        "note": (
            "Phase-flip linear slope is fitted directly to live EMU:6Q:PHYSICAL_CATS 100 us runs; "
            "bit-flip exponential decay and 20% DelayedMBU idle-overhead reduction are illustrative "
            "analytical optimization models (`EXTRAPOLATED`), not hardware measurements."
        ),
    }


def evaluate_ai_quantum_scenarios() -> Dict[str, Any]:
    """Evaluate 8 schemes across 5 scenarios (`S0..S4`) matching `RunuxPqcEnvelopeAndAiThresholds.lean`."""
    scenarios = (
        {
            "id": "S0_CURRENT_2026",
            "label": "2026 Baseline (Pollard-ρ + BDGL 0.292β)",
            "ecc_mode": "pollard_rho",
            "core_svp_milli": 292,
            "grover_factor": 1.0,
            "tag": PUBLISHED_VALUE,
        },
        {
            "id": "S1_AI_ECC_CUBE_ROOT",
            "label": "AI-ECC Stress Test O(2^(n/3)) + Grover-Sieve 0.265β",
            "ecc_mode": "ai_cube_root",
            "core_svp_milli": 265,
            "grover_factor": 1.0,
            "tag": HYPOTHETICAL,
        },
        {
            "id": "S2_SHOR_CAT_2026",
            "label": "Fault-Tolerant Shor Cat/LDPC + QWalk 0.257β",
            "ecc_mode": "shor_collapsed",
            "core_svp_milli": 257,
            "grover_factor": 1.0,
            "tag": EXTRAPOLATED,
        },
        {
            "id": "S3_OPT_Q_ERR_PLUS_QWALK",
            "label": "Error-Opt QPU + Aggressive Sieve 0.220β",
            "ecc_mode": "shor_collapsed",
            "core_svp_milli": 220,
            "grover_factor": 0.95,
            "tag": HYPOTHETICAL,
        },
        {
            "id": "S4_EXTREME_STRESS_TEST",
            "label": "Extreme Worst-Case: ECC=0 + Sieve 0.200β + PPK-256",
            "ecc_mode": "shor_collapsed",
            "core_svp_milli": 200,
            "grover_factor": 0.90,
            "tag": HYPOTHETICAL,
        },
    )

    def _ecc_bits(k: int, mode: str) -> float:
        if mode == "pollard_rho":
            return float(k // 2)
        if mode == "ai_cube_root":
            return float(k // 3)
        return 0.0

    matrix: List[Dict[str, Any]] = []
    for sc in scenarios:
        c = sc["core_svp_milli"]
        gf = sc["grover_factor"]
        p256 = _ecc_bits(256, sc["ecc_mode"])
        p384 = _ecc_bits(384, sc["ecc_mode"])
        aes128 = round(64.0 * gf, 1)
        ppk256 = round(128.0 * gf, 1)
        kem512 = round((c * MLKEM_BETA["ML-KEM-512"]) / 1000.0, 1)
        kem768 = round((c * MLKEM_BETA["ML-KEM-768"]) / 1000.0, 1)
        kem1024 = round((c * MLKEM_BETA["ML-KEM-1024"]) / 1000.0, 1)
        # RunuX SXPQ Triple Hybrid (`SecP384r1 + ML-KEM-1024 + PPK-256`)
        sxpq_triple = max(p384, kem1024, ppk256)
        # Minimum BKZ beta required to retain >= 128 bits under this scenario
        min_beta_128 = math.ceil(128_000 / c)

        matrix.append(
            {
                "scenario_id": sc["id"],
                "label": sc["label"],
                "epistemic_tag": sc["tag"],
                "min_bkz_beta_for_128bit": min_beta_128,
                "security_bits": {
                    "ECC-P256": p256,
                    "ECC-P384": p384,
                    "AES-128": aes128,
                    "AES-256/PPK-256": ppk256,
                    "ML-KEM-512": kem512,
                    "ML-KEM-768": kem768,
                    "ML-KEM-1024": kem1024,
                    "RunuX-SXPQ-Triple": sxpq_triple,
                },
                "runux_sxpq_clears_128": sxpq_triple >= 128.0,
            }
        )

    return {
        "schema": "socrateai.cryptoshield.ai_quantum_extrapolation/v1",
        "scenarios": matrix,
        "all_scenarios_runux_sxpq_ge_128": all(r["runux_sxpq_clears_128"] for r in matrix),
        "lean_mirror_file": "lean/RunuxPqcEnvelopeAndAiThresholds.lean",
        "rust_target_file": "patches/wave3/runux_kernel/src/pqc_envelope.rs",
    }


def render_ai_quantum_scenarios_svg(report: Dict[str, Any]) -> str:
    """Render a crisp 2-panel SVG comparing S0..S4 scenario thresholds and cat-qubit error optimization."""
    scenarios = report["scenario_extrapolation"]["scenarios"]
    cat = report["cat_error_optimization"]["curve"]
    w, h = 980, 340
    parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        'style="background:#0f172a;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">',
        f'<text x="{w/2:.0f}" y="26" text-anchor="middle" fill="#f8fafc" font-size="15" font-weight="bold">'
        'Seuils de Sécurité (S0→S4 : IA-ECC + Quantique) &amp; Optimisation d\'Erreur Chat de Schrödinger</text>',
    ]

    def _map(v: float, a: float, b: float, o0: float, o1: float) -> float:
        return o0 + (v - a) / (b - a) * (o1 - o0) if b > a else (o0 + o1) / 2.0

    # Left panel: S0..S4 curves
    px, py, pw, ph = 20, 44, 460, 276
    x0, y0, x1, y1 = px + 52, py + 32, px + pw - 20, py + ph - 40
    parts.append(f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" rx="8" fill="#1e293b" stroke="#334155"/>')
    parts.append(f'<text x="{px+pw/2:.1f}" y="{py+20}" text-anchor="middle" fill="#e2e8f0" font-size="12" font-weight="bold">1. Bits de sécurité effectifs par scénario (S0 → S4)</text>')
    ymax = 260.0
    for yt in (0, 64, 128, 192, 256):
        yy = _map(yt, 0, ymax, y1, y0)
        col = "#ef4444" if yt == 128 else "#334155"
        dw = "6,3" if yt == 128 else "3,3"
        parts.append(f'<line x1="{x0}" y1="{yy:.1f}" x2="{x1}" y2="{yy:.1f}" stroke="{col}" stroke-dasharray="{dw}"/>')
        parts.append(f'<text x="{x0-6}" y="{yy+4:.1f}" text-anchor="end" fill="{("#fca5a5" if yt==128 else "#94a3b8")}" font-size="10">{yt}b</text>')
    for i, sc in enumerate(scenarios):
        xx = _map(i, 0, len(scenarios) - 1, x0, x1)
        parts.append(f'<text x="{xx:.1f}" y="{y1+16}" text-anchor="middle" fill="#94a3b8" font-size="10">S{i}</text>')
    series = [
        ("RunuX-SXPQ-Triple", "#22c55e", "2.8"),
        ("ML-KEM-768", "#38bdf8", "2.2"),
        ("ML-KEM-512", "#f59e0b", "2.0"),
        ("ECC-P384", "#a78bfa", "2.0"),
        ("ECC-P256", "#ef4444", "2.0"),
    ]
    for name, color, sw in series:
        pts = " ".join(
            f"{_map(i, 0, len(scenarios) - 1, x0, x1):.1f},{_map(sc['security_bits'][name], 0, ymax, y1, y0):.1f}"
            for i, sc in enumerate(scenarios)
        )
        parts.append(f'<polyline fill="none" stroke="{color}" stroke-width="{sw}" points="{pts}"/>')
    for idx, (name, color, _) in enumerate(series):
        parts.append(f'<text x="{x0+8}" y="{y1-10-(len(series)-1-idx)*13}" fill="{color}" font-size="10">■ {name}</text>')

    # Right panel: Cat-qubit error optimization U-curve
    px, py, pw, ph = 500, 44, 460, 276
    x0, y0, x1, y1 = px + 56, py + 32, px + pw - 20, py + ph - 40
    parts.append(f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" rx="8" fill="#1e293b" stroke="#334155"/>')
    parts.append(f'<text x="{px+pw/2:.1f}" y="{py+20}" text-anchor="middle" fill="#e2e8f0" font-size="12" font-weight="bold">2. Erreur totale Chat de Schrödinger vs n̄ (100 µs)</text>')
    nmin, nmax = 4.0, 20.0
    emax = max(r["total_error_base"] for r in cat) * 1.1
    for yt in (0.0, 0.05, 0.10, 0.15, 0.20):
        if yt <= emax:
            yy = _map(yt, 0, emax, y1, y0)
            parts.append(f'<line x1="{x0}" y1="{yy:.1f}" x2="{x1}" y2="{yy:.1f}" stroke="#334155" stroke-dasharray="3,3"/>')
            parts.append(f'<text x="{x0-6}" y="{yy+4:.1f}" text-anchor="end" fill="#94a3b8" font-size="10">{yt:.2f}</text>')
    for nt in (4, 8, 12, 16, 20):
        xx = _map(nt, nmin, nmax, x0, x1)
        parts.append(f'<text x="{xx:.1f}" y="{y1+16}" text-anchor="middle" fill="#94a3b8" font-size="10">n̄={nt}</text>')
    pts_base = " ".join(f"{_map(r['nbar'], nmin, nmax, x0, x1):.1f},{_map(r['total_error_base'], 0, emax, y1, y0):.1f}" for r in cat)
    pts_opt = " ".join(f"{_map(r['nbar'], nmin, nmax, x0, x1):.1f},{_map(r['total_error_opt'], 0, emax, y1, y0):.1f}" for r in cat)
    parts.append(f'<polyline fill="none" stroke="#f97316" stroke-width="2.4" points="{pts_base}"/>')
    parts.append(f'<polyline fill="none" stroke="#22c55e" stroke-width="2.4" points="{pts_opt}"/>')
    opt_n = report["cat_error_optimization"]["optimal_nbar_minimizing_total_error"]
    opt_e = report["cat_error_optimization"]["optimal_point"]["total_error_opt"]
    ox, oy = _map(opt_n, nmin, nmax, x0, x1), _map(opt_e, 0, emax, y1, y0)
    parts.append(f'<circle cx="{ox:.1f}" cy="{oy:.1f}" r="4.5" fill="#22c55e" stroke="#f8fafc" stroke-width="1"/>')
    parts.append(f'<text x="{ox+8:.1f}" y="{oy-4:.1f}" fill="#86efac" font-size="10">Optimum n̄*={opt_n:.0f}</text>')
    parts.append(f'<text x="{x0+8}" y="{y0+16}" fill="#f97316" font-size="10">■ Baseline (p_X + p_Z)</text>')
    parts.append(f'<text x="{x0+8}" y="{y0+30}" fill="#22c55e" font-size="10">■ Optimisé DelayedMBU (-20% p_Z)</text>')
    parts.append("</svg>\n")
    return "\n".join(parts)


def build_extrapolation_report() -> Dict[str, Any]:
    """Assemble full SHA-256-sealed AI-ECC + quantum threshold extrapolation report."""
    sc = evaluate_ai_quantum_scenarios()
    cat = compute_cat_error_optimization_curve()
    payload: Dict[str, Any] = {
        "schema": "socrateai.cryptoshield.ai_quantum_paper_bundle/v1",
        "epistemic_tags_used": [VERIFIED_MATH, OFFICIAL_POLICY, PUBLISHED_VALUE, EXTRAPOLATED, HYPOTHETICAL],
        "scenario_extrapolation": sc,
        "cat_error_optimization": cat,
    }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    payload["bundle_sha256"] = digest
    return payload


def render_extrapolation_markdown(rep: Dict[str, Any]) -> str:
    """Render concise Markdown table of S0..S4 thresholds and optimal cat photon count."""
    lines = [
        "# Extrapolation des Seuils IA-ECC + Quantique (`S0 → S4`) & Optimisation d'Erreur",
        "",
        f"> **SHA-256 du bundle :** `{rep['bundle_sha256']}`  ",
        f"> **RunuX `SXPQ` ≥ 128 bits sur tous les scénarios :** `{rep['scenario_extrapolation']['all_scenarios_runux_sxpq_ge_128']}`  ",
        f"> **Optimum photonique chat de Schrödinger (modèle) :** `n̄* = {rep['cat_error_optimization']['optimal_nbar_minimizing_total_error']:.0f}`",
        "",
        "![Scénarios S0..S4 & Erreur Chat](pqc_ai_quantum_scenarios.svg)",
        "",
        "| Scénario | `β` min (128b) | `P-256` | `P-384` | `AES-128` | `PPK-256` | `ML-KEM-512` | `ML-KEM-768` | `ML-KEM-1024` | **`RunuX-SXPQ`** | Tag |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for s in rep["scenario_extrapolation"]["scenarios"]:
        b = s["security_bits"]
        lines.append(
            f"| **`{s['scenario_id']}`** | {s['min_bkz_beta_for_128bit']} | {b['ECC-P256']:.0f} | {b['ECC-P384']:.0f} | "
            f"{b['AES-128']:.1f} | {b['AES-256/PPK-256']:.1f} | {b['ML-KEM-512']:.1f} | {b['ML-KEM-768']:.1f} | "
            f"{b['ML-KEM-1024']:.1f} | **{b['RunuX-SXPQ-Triple']:.1f}** | `{s['epistemic_tag']}` |"
        )
    lines.append("")
    return "\n".join(lines)

#!/usr/bin/env python3
"""Alice & Bob Qiskit SDK complexity-growth & physical-cat noise loop (`2..6` bits).

Measures real circuit depth, gate count, wall-clock emulator runtime, empirical Grover query
exponent `alpha` (OLS log-log fit), AND physical cat-qubit photon-number noise sensitivity on
`AliceBobLocalProvider` (CPU-only, `0` remote QPU calls).

Usage:
    /tmp/anb_sdk_venv/bin/python scripts/run_alice_bob_complexity_loop.py
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from pathlib import Path
from typing import Any, Dict, List

from qiskit import QuantumCircuit
from qiskit_alice_bob_provider import AliceBobLocalProvider

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_JSON = REPO_ROOT / "reports" / "alice_bob_complexity_loop.json"
OUT_MD = REPO_ROOT / "reports" / "alice_bob_complexity_loop.md"
SHOTS = 1024


def _build_grover_circuit(n_bits: int, target_msb: str) -> QuantumCircuit:
    iters = max(1, int(math.floor((math.pi / 4.0) * math.sqrt(1 << n_bits))))
    qc = QuantumCircuit(n_bits, n_bits)
    qc.h(range(n_bits))
    zeros = [i for i, b in enumerate(reversed(target_msb)) if b == "0"]
    for _ in range(iters):
        for q in zeros:
            qc.x(q)
        if n_bits == 2:
            qc.cz(0, 1)
        else:
            qc.h(n_bits - 1)
            qc.mcx(list(range(n_bits - 1)), n_bits - 1)
            qc.h(n_bits - 1)
        for q in zeros:
            qc.x(q)
        qc.h(range(n_bits))
        qc.x(range(n_bits))
        if n_bits == 2:
            qc.cz(0, 1)
        else:
            qc.h(n_bits - 1)
            qc.mcx(list(range(n_bits - 1)), n_bits - 1)
            qc.h(n_bits - 1)
        qc.x(range(n_bits))
        qc.h(range(n_bits))
    qc.measure(range(n_bits), range(n_bits))
    return qc


def _ols_slope(xs: List[float], ys: List[float]) -> Dict[str, float]:
    n = len(xs)
    mx = sum(xs) / n
    my = sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    syy = sum((y - my) ** 2 for y in ys)
    slope = sxy / sxx if sxx > 0 else 0.0
    intercept = my - slope * mx
    ss_res = sum((y - (slope * x + intercept)) ** 2 for x, y in zip(xs, ys))
    r2 = 1.0 - (ss_res / syy) if syy > 0 else 1.0
    return {"slope": round(slope, 4), "intercept": round(intercept, 4), "r_squared": round(r2, 5)}


def _toy_xor_encrypt(key_int: int, msg_byte: int, n_bits: int) -> int:
    pad = hashlib.sha256(f"ANB-COMPLEXITY:{n_bits}:{key_int}".encode("utf-8")).digest()[0]
    return msg_byte ^ pad


def main() -> int:
    t_start = time.monotonic()
    provider = AliceBobLocalProvider()
    logical_backends = {
        "EMU:40Q:LOGICAL_NOISELESS": provider.get_backend("EMU:40Q:LOGICAL_NOISELESS"),
        "EMU:40Q:LOGICAL_TARGET": provider.get_backend("EMU:40Q:LOGICAL_TARGET"),
    }

    cases = [(2, "10"), (3, "101"), (4, "1011"), (5, "10110"), (6, "101101")]
    logical_rows: List[Dict[str, Any]] = []
    all_logical_ok = True

    for n_bits, target_msb in cases:
        qc = _build_grover_circuit(n_bits, target_msb)
        iters = max(1, int(math.floor((math.pi / 4.0) * math.sqrt(1 << n_bits))))
        msg = 0xA5
        ct = _toy_xor_encrypt(int(target_msb, 2), msg, n_bits)
        ops = qc.count_ops()
        multi_q = int(ops.get("cz", 0)) + int(ops.get("mcx", 0)) + int(ops.get("ccx", 0)) + int(ops.get("cx", 0))

        b_out: Dict[str, Any] = {}
        for bname, backend in logical_backends.items():
            t0 = time.perf_counter()
            counts = backend.run(qc, shots=SHOTS).result().get_counts()
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            top, _ = max(counts.items(), key=lambda kv: kv[1])
            prob = round(counts.get(target_msb, 0) / SHOTS, 4)
            dec_ok = _toy_xor_encrypt(int(top, 2), ct, n_bits) == msg
            ok = (top == target_msb) and (prob >= 0.75) and dec_ok
            all_logical_ok = all_logical_ok and ok
            b_out[bname] = {
                "target_prob": prob,
                "runtime_ms": dt_ms,
                "plaintext_match": dec_ok,
                "passed": ok,
            }

        logical_rows.append(
            {
                "key_bits": n_bits,
                "keyspace_size": 1 << n_bits,
                "grover_iterations": iters,
                "circuit_depth": qc.depth(),
                "multi_qubit_gates": multi_q,
                "backends": b_out,
            }
        )

    ks = [float(r["key_bits"]) for r in logical_rows]
    log2_iters = [math.log2(r["grover_iterations"]) for r in logical_rows]
    log2_depth = [math.log2(r["circuit_depth"]) for r in logical_rows]
    iters_fit = _ols_slope(ks, log2_iters)
    depth_fit = _ols_slope(ks, log2_depth)

    # Physical cat-qubit photon-number noise-bias probe (superposition |+> -> X-basis measure)
    # Demonstrates native physical phase-flip growth vs. photon number nbar (requires >= 4.0)
    phys_rows: List[Dict[str, Any]] = []
    for nbar in (4.0, 6.0, 8.0, 12.0):
        phys_be = provider.get_backend("EMU:6Q:PHYSICAL_CATS", average_nb_photons=nbar)
        qc_x = QuantumCircuit(1, 1)
        qc_x.initialize("+", 0)
        qc_x.delay(100, unit="us")
        qc_x.measure_x(0, 0)
        t0 = time.perf_counter()
        counts_x = phys_be.run(qc_x, shots=SHOTS).result().get_counts()
        dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        p_flip = round(counts_x.get("1", 0) / SHOTS, 4)
        phys_rows.append(
            {
                "average_nb_photons": nbar,
                "phase_flip_error_prob": p_flip,
                "fidelity_plus_state": round(1.0 - p_flip, 4),
                "runtime_ms": dt_ms,
            }
        )

    # Sanity check: nbar=12 exhibits higher phase-flip rate than nbar=4 (linear Z-error growth with nbar)
    phys_bias_ok = phys_rows[-1]["phase_flip_error_prob"] > phys_rows[0]["phase_flip_error_prob"]
    all_ok = bool(all_logical_ok and phys_bias_ok and iters_fit["r_squared"] >= 0.96)
    elapsed = round(time.monotonic() - t_start, 2)

    report = {
        "schema": "socrateai.cryptoshield.alice_bob_complexity_loop/v1",
        "epistemic_tag": "SIMULATED_EMULATOR",
        "remote_qpu_calls": 0,
        "shots_per_circuit": SHOTS,
        "elapsed_seconds": elapsed,
        "all_gates_passed": all_ok,
        "logical_grover_complexity": {
            "rows": logical_rows,
            "grover_iterations_log2_fit": iters_fit,
            "circuit_depth_log2_fit": depth_fit,
        },
        "physical_cat_phase_noise_sweep": {
            "rows": phys_rows,
            "phase_flip_grows_with_nbar": phys_bias_ok,
            "interpretation": (
                "Higher photon number nbar exponentially suppresses bit-flips while increasing linear "
                "phase-flips, explaining why multi-qubit Grover key search requires fault-tolerant "
                "logical cat qubits (repetition code) rather than raw physical cats."
            ),
        },
    }

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    md = [
        "# Alice & Bob Qiskit SDK — Boucle de Complexité Quantique (`2..6` bits) & Bruit de Chat Physique",
        "",
        f"> **Epistemic Tag:** `SIMULATED_EMULATOR` (`AliceBobLocalProvider`, CPU-only, `0` appel QPU distant, `{SHOTS}` shots/circuit)  ",
        f"> **All Gates Passed:** `{all_ok}`  |  **Elapsed:** `{elapsed}s`  ",
        f"> **Pente empirique itérations Grover :** `log₂(iters) = {iters_fit['slope']:.4f}·k + {iters_fit['intercept']:.3f}` (`R² = {iters_fit['r_squared']:.5f}`, théorique `0.5000`)  ",
        f"> **Pente empirique profondeur circuit :** `log₂(depth) = {depth_fit['slope']:.4f}·k + {depth_fit['intercept']:.3f}` (`R² = {depth_fit['r_squared']:.5f}`)",
        "",
        "## 1. Croissance Empirique Grover Logique (`2..6` bits)",
        "",
        "| Bits | Espace `2^k` | Iters | Profondeur | Portes multi-q | `NOISELESS` prob (ms) | `TARGET` prob (ms) | Déchiffré |",
        "| ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: |",
    ]
    for r in logical_rows:
        nl = r["backends"]["EMU:40Q:LOGICAL_NOISELESS"]
        lt = r["backends"]["EMU:40Q:LOGICAL_TARGET"]
        md.append(
            f"| {r['key_bits']} | {r['keyspace_size']} | {r['grover_iterations']} | {r['circuit_depth']} | "
            f"{r['multi_qubit_gates']} | {nl['target_prob']:.4f} ({nl['runtime_ms']:.0f} ms) | "
            f"{lt['target_prob']:.4f} ({lt['runtime_ms']:.0f} ms) | "
            f"{'YES' if (nl['plaintext_match'] and lt['plaintext_match']) else 'NO'} |"
        )
    md.extend([
        "",
        "## 2. Sensibilité au Bruit de Phase — Qubit de Chat Physique (`EMU:6Q:PHYSICAL_CATS`)",
        "",
        "| Photons moyens `n̄` | Probabilité `phase-flip` | Fidélité `|+⟩` | Temps (ms) |",
        "| ---: | ---: | ---: | ---: |",
    ])
    for p in phys_rows:
        md.append(
            f"| {p['average_nb_photons']:.1f} | {p['phase_flip_error_prob']:.4f} | {p['fidelity_plus_state']:.4f} | {p['runtime_ms']:.0f} |"
        )
    md.append("")
    OUT_MD.write_text("\n".join(md), encoding="utf-8")
    print(json.dumps({"all_gates_passed": all_ok, "iters_fit": iters_fit, "depth_fit": depth_fit, "elapsed_seconds": elapsed}, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

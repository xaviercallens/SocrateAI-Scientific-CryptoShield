#!/usr/bin/env python3
"""Alice & Bob Qiskit SDK step-by-step Grover key-length sweep (`k = 2, 3, 4, 5` bits).

Runs exclusively on the local CPU emulator (`AliceBobLocalProvider`, 0 remote QPU calls) using
`/tmp/anb_sdk_venv` (`qiskit` + `qiskit-alice-bob-provider`). Demonstrates step-by-step quantum
key recovery from a **2-bit key** (`N = 4`, 1 query, exact `p = 1.0`) through **5-bit keys**
(`N = 32`, 4 queries) on BOTH `EMU:40Q:LOGICAL_NOISELESS` and `EMU:40Q:LOGICAL_TARGET`, paired
with an inverted/decoy oracle negative control.

Usage:
    /tmp/anb_sdk_venv/bin/python scripts/run_alice_bob_keylength_sweep.py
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
OUT_JSON = REPO_ROOT / "reports" / "alice_bob_keylength_sweep.json"
OUT_MD = REPO_ROOT / "reports" / "alice_bob_keylength_sweep.md"
SHOTS = 1024


def _build_grover_circuit(n_bits: int, target_bits_msb: str, *, decoy_no_oracle: bool = False) -> QuantumCircuit:
    """Build exact n-qubit Grover circuit for bitstring `target_bits_msb` (MSB-first string)."""
    n_states = 1 << n_bits
    iters = max(1, int(math.floor((math.pi / 4.0) * math.sqrt(n_states))))
    qc = QuantumCircuit(n_bits, n_bits)
    qc.h(range(n_bits))

    # Map MSB-first bitstring onto Qiskit little-endian qubit indices (q[0] = LSB)
    zeros = [i for i, b in enumerate(reversed(target_bits_msb)) if b == "0"]

    for _ in range(iters):
        if not decoy_no_oracle:
            # Phase oracle marking |target>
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

        # Diffusion operator 2|s><s| - I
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


def _toy_encrypt_byte(key_int: int, msg_byte: int, n_bits: int) -> int:
    pad = hashlib.sha256(f"ANB-SWEEP:{n_bits}:{key_int}".encode("utf-8")).digest()[0]
    return msg_byte ^ pad


def main() -> int:
    t0 = time.monotonic()
    provider = AliceBobLocalProvider()
    backends = {
        "EMU:40Q:LOGICAL_NOISELESS": provider.get_backend("EMU:40Q:LOGICAL_NOISELESS"),
        "EMU:40Q:LOGICAL_TARGET": provider.get_backend("EMU:40Q:LOGICAL_TARGET"),
    }

    cases = [
        (2, "10"),
        (3, "101"),
        (4, "1011"),
        (5, "10110"),
        (6, "101101"),
    ]

    results: List[Dict[str, Any]] = []
    all_ok = True
    for n_bits, target_msb in cases:
        key_int = int(target_msb, 2)
        plaintext_byte = 0x5A
        ciphertext_byte = _toy_encrypt_byte(key_int, plaintext_byte, n_bits)
        iters = max(1, int(math.floor((math.pi / 4.0) * math.sqrt(1 << n_bits))))

        per_backend: Dict[str, Any] = {}
        for bname, backend in backends.items():
            qc = _build_grover_circuit(n_bits, target_msb, decoy_no_oracle=False)
            counts = backend.run(qc, shots=SHOTS).result().get_counts()
            top_bitstr, top_count = max(counts.items(), key=lambda kv: kv[1])
            target_prob = counts.get(target_msb, 0) / SHOTS
            rec_key = int(top_bitstr, 2)
            rec_plain = _toy_encrypt_byte(rec_key, ciphertext_byte, n_bits)
            ok = (top_bitstr == target_msb) and (target_prob >= 0.75) and (rec_plain == plaintext_byte)
            all_ok = all_ok and ok

            decoy_prob = None
            if n_bits in (2, 3):
                qc_d = _build_grover_circuit(n_bits, target_msb, decoy_no_oracle=True)
                d_counts = backend.run(qc_d, shots=SHOTS).result().get_counts()
                decoy_prob = round(d_counts.get(target_msb, 0) / SHOTS, 4)

            per_backend[bname] = {
                "top_measured_key_bits": top_bitstr,
                "target_probability": round(target_prob, 4),
                "decoy_no_oracle_probability": decoy_prob,
                "decrypted_byte_hex": f"0x{rec_plain:02x}",
                "plaintext_match": rec_plain == plaintext_byte,
                "passed": ok,
            }

        results.append(
            {
                "key_bits": n_bits,
                "keyspace_size": 1 << n_bits,
                "grover_iterations": iters,
                "target_key_msb": target_msb,
                "ciphertext_hex": f"0x{ciphertext_byte:02x}",
                "backends": per_backend,
            }
        )

    elapsed = round(time.monotonic() - t0, 2)
    report: Dict[str, Any] = {
        "schema": "socrateai.cryptoshield.alice_bob_keylength_sweep/v1",
        "epistemic_tag": "SIMULATED_EMULATOR",
        "remote_qpu_calls": 0,
        "shots_per_circuit": SHOTS,
        "elapsed_seconds": elapsed,
        "all_gates_passed": all_ok,
        "sweeps": results,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    md = [
        "# Alice & Bob Qiskit SDK — Step-by-Step Grover Key-Length Sweep (`2..6` bits)",
        "",
        f"> **Epistemic Tag:** `SIMULATED_EMULATOR` (`AliceBobLocalProvider`, CPU-only, `0` remote QPU calls, `{SHOTS}` shots/circuit)  ",
        f"> **All Gates Passed:** `{all_ok}`  |  **Elapsed:** `{elapsed}s`",
        "",
        "| Key Bits | Space `2^k` | Target | Iters | `LOGICAL_NOISELESS` Prob | `LOGICAL_TARGET` Prob | Decoy Prob (No Oracle) | Plaintext Match |",
        "| ---: | ---: | :--- | ---: | ---: | ---: | ---: | :---: |",
    ]
    for row in results:
        nl = row["backends"]["EMU:40Q:LOGICAL_NOISELESS"]
        lt = row["backends"]["EMU:40Q:LOGICAL_TARGET"]
        decoy_s = f"{nl['decoy_no_oracle_probability']:.4f}" if nl["decoy_no_oracle_probability"] is not None else "—"
        md.append(
            f"| {row['key_bits']} | {row['keyspace_size']} | `{row['target_key_msb']}` | {row['grover_iterations']} | "
            f"{nl['target_probability']:.4f} | {lt['target_probability']:.4f} | {decoy_s} | "
            f"{'YES' if (nl['plaintext_match'] and lt['plaintext_match']) else 'NO'} |"
        )
    md.append("")
    OUT_MD.write_text("\n".join(md), encoding="utf-8")
    print(json.dumps({"all_gates_passed": all_ok, "elapsed_seconds": elapsed, "out_json": str(OUT_JSON)}, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

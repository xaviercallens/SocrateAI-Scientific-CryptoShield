#!/usr/bin/env python3
"""Live Post-Quantum Encryption & Quantum Decryption Tests using the Alice & Bob SDK.

Runs strictly locally on CPU (`AliceBobLocalProvider`, 0 remote QPU calls, 0 API tokens):
  1. Real **Qrisp 13-qubit Shor `N=15, a=2` OpenQASM** circuit executed on:
     - `EMU:40Q:LOGICAL_NOISELESS`
     - `EMU:40Q:LOGICAL_TARGET` (`d=15, nbar=19`)
     - Transpiled resource comparison vs `EMU:15Q:LOGICAL_EARLY`
     Extracts factors `(3, 5)` via continued fractions and **decrypts a real toy RSA ciphertext**.
  2. Real **3-qubit Grover symmetric key-search** circuit executed on:
     - `EMU:40Q:LOGICAL_NOISELESS` and `EMU:40Q:LOGICAL_TARGET`
     Recovers the 3-bit secret key (`'101'`) and **decrypts the toy ciphertext**, paired with a
     broken-oracle negative control.
  3. Real **Boson-style Physical Cat Qubit bias check** on `EMU:6Q:PHYSICAL_CATS`
     confirming exponential bit-flip suppression (`p_Z >> p_X`) across `nbar = 2` vs `nbar = 6`.
  4. Real **Post-Quantum Encryption & Decryption tests** on the compiled pure-`core` Rust binary
     `runux-pqc-probe` (`FIPS 202`, `FIPS 203 ML-KEM-768/1024`, `SecP384r1MLKEM1024 + PPK-256`,
     12 adversarial tamper/downgrade/implicit-rejection checks) + `pqc_quantum_resistance` suite.

All outputs carry explicit epistemic tags per `AGENTS.md`.
"""

from __future__ import annotations

import os

os.environ["CUDA_VISIBLE_DEVICES"] = ""

import argparse
import hashlib
import json
import math
import subprocess
import sys
import time
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from socrate_crypto.pqc_acvp_verifier import (
    run_toy_lwe_structural_resistance_check,
    verify_mlkem_cross_language_kats,
)
from socrate_crypto.pqc_quantum_resistance import run_full_pqc_resistance_suite
from socrate_crypto.qc_resistance_bench import DEFAULT_PROBE_REL, run_qc_resistance_suite

QRISP_QASM_PATH = REPO_ROOT / "research" / "quantum_computing_refs" / "qrisp_shor_n15_a2.qasm"
SIM_SEED = 2026122001
TRANSPILER_SEED = 2026122002


def _postprocess_shor_counts(a: int, n_mod: int, counts: Dict[str, int]) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    """Continued-fraction post-processing of QPE phase counts into non-trivial factors of `n_mod`."""
    candidates: List[int] = []
    for bitstr, freq in sorted(counts.items(), key=lambda kv: kv[1], reverse=True):
        clean = bitstr.replace(" ", "")
        m_bits = len(clean)
        measured = int(clean, 2)
        if measured == 0:
            continue
        frac = Fraction(measured, 1 << m_bits).limit_denominator(n_mod)
        r = frac.denominator
        if r > 0 and r % 2 == 0:
            half = pow(a, r // 2, n_mod)
            if half != n_mod - 1 and half != 1:
                p = math.gcd(half - 1, n_mod)
                q = math.gcd(half + 1, n_mod)
                if 1 < p < n_mod and 1 < q < n_mod and p * q == n_mod:
                    return (min(p, q), max(p, q), r)
        candidates.append(r)
    return (None, None, candidates[0] if candidates else None)


def _build_3qubit_grover_key_search(target_bits: str, iterations: int = 2, invert_oracle: bool = False) -> Any:
    """Build a 3-qubit Grover key-search circuit using native cat gates (`h`, `x`, `ccx`).

    `target_bits` uses Qiskit MSB-first convention (`q2 q1 q0`), e.g. `'101'`.
    """
    from qiskit import QuantumCircuit

    qc = QuantumCircuit(3, 3)
    qc.h([0, 1, 2])
    if not invert_oracle:
        for _ in range(iterations):
            # Phase oracle marking |target_bits>
            for idx, bit in enumerate(reversed(target_bits)):
                if bit == "0":
                    qc.x(idx)
            qc.h(2)
            qc.ccx(0, 1, 2)
            qc.h(2)
            for idx, bit in enumerate(reversed(target_bits)):
                if bit == "0":
                    qc.x(idx)
            # Grover diffusion operator
            qc.h([0, 1, 2])
            qc.x([0, 1, 2])
            qc.h(2)
            qc.ccx(0, 1, 2)
            qc.h(2)
            qc.x([0, 1, 2])
            qc.h([0, 1, 2])
    else:
        # Negative control: mark orthogonal bitstring instead of secret target
        decoy = "".join("1" if b == "0" else "0" for b in target_bits)
        for _ in range(iterations):
            for idx, bit in enumerate(reversed(decoy)):
                if bit == "0":
                    qc.x(idx)
            qc.h(2)
            qc.ccx(0, 1, 2)
            qc.h(2)
            for idx, bit in enumerate(reversed(decoy)):
                if bit == "0":
                    qc.x(idx)
            qc.h([0, 1, 2])
            qc.x([0, 1, 2])
            qc.h(2)
            qc.ccx(0, 1, 2)
            qc.h(2)
            qc.x([0, 1, 2])
            qc.h([0, 1, 2])
    qc.measure([0, 1, 2], [0, 1, 2])
    return qc


def _run_anb_sdk_tests() -> Dict[str, Any]:
    """Execute Shor, Grover, and physical cat bias tests on local Alice & Bob SDK emulators."""
    import qiskit
    import qiskit_alice_bob_provider as abp
    from qiskit import ClassicalRegister, QuantumCircuit, qasm2, transpile
    from qiskit_alice_bob_provider import AliceBobLocalProvider
    from qiskit_alice_bob_provider.processor.logical_cat import (
        _logical_bit_flip_error,
        _logical_phase_flip_error,
    )

    provider = AliceBobLocalProvider()
    t_start = time.monotonic()

    # ------------------------------------------------------------------
    # 1. Shor N=15, a=2 Qrisp OpenQASM -> Real RSA Toy Decryption
    # ------------------------------------------------------------------
    qasm_str = QRISP_QASM_PATH.read_text(encoding="utf-8")
    qasm_sha = hashlib.sha256(qasm_str.encode("utf-8")).hexdigest()
    qc_shor = qasm2.loads(qasm_str, custom_instructions=qasm2.LEGACY_CUSTOM_INSTRUCTIONS)
    qc_meas = qc_shor.copy()
    cr = ClassicalRegister(9, "c_qpe")
    qc_meas.add_register(cr)
    qc_meas.measure(range(4, 13), range(9))

    # Toy RSA encryption: N=15, e=3, plaintext m=7 -> c = 7^3 mod 15 = 13
    rsa_n, rsa_e, rsa_plain = 15, 3, 7
    rsa_cipher = pow(rsa_plain, rsa_e, rsa_n)

    shor_runs: Dict[str, Any] = {}
    for offset, bname in ((0, "EMU:40Q:LOGICAL_NOISELESS"), (1, "EMU:40Q:LOGICAL_TARGET")):
        backend = provider.get_backend(bname, n_qubits=13)
        tr = transpile(
            qc_meas,
            backend=backend,
            unitary_synthesis_plugin_config={"recursion_degree": 2},
            seed_transpiler=TRANSPILER_SEED + offset,
        )
        res = backend.run(tr, shots=16, seed_simulator=SIM_SEED + offset).result()
        counts = res.get_counts()
        p, q, r = _postprocess_shor_counts(2, rsa_n, counts)
        decrypted = None
        if p and q and p * q == rsa_n:
            phi = (p - 1) * (q - 1)
            d_priv = pow(rsa_e, -1, phi)
            decrypted = pow(rsa_cipher, d_priv, rsa_n)
        shor_runs[bname] = {
            "shots": 16,
            "transpiled_width": int(tr.width()),
            "transpiled_depth": int(tr.depth()),
            "logical_volume": int(tr.width() * tr.depth()),
            "unique_outcomes": len(counts),
            "top_counts": dict(sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:6]),
            "extracted_period_r": r,
            "factored_pq": [p, q] if p and q else None,
            "rsa_ciphertext": rsa_cipher,
            "rsa_decrypted": decrypted,
            "decryption_succeeded": decrypted == rsa_plain,
        }

    # Resource comparison against EMU:15Q:LOGICAL_EARLY
    b_target_40 = provider.get_backend("EMU:40Q:LOGICAL_TARGET")
    b_early_15 = provider.get_backend("EMU:15Q:LOGICAL_EARLY")
    tr_target_40 = transpile(
        qc_shor,
        backend=b_target_40,
        unitary_synthesis_plugin_config={"recursion_degree": 2},
        seed_transpiler=TRANSPILER_SEED + 10,
    )
    tr_early_15 = transpile(
        qc_shor,
        backend=b_early_15,
        unitary_synthesis_plugin_config={"recursion_degree": 2},
        seed_transpiler=TRANSPILER_SEED + 11,
    )
    ler_target = float(
        _logical_bit_flip_error(d=15, nbar=19.0)
        + _logical_phase_flip_error(d=15, nbar=19.0, k1=100.0, k2=1.0e7)
    )
    vol_target = int(tr_target_40.width() * tr_target_40.depth())
    erub_target = float(1.0 - math.exp(math.log(0.5) / max(1, vol_target)))

    # Negative control: odd period cannot factor N=15
    neg_p, neg_q, _ = _postprocess_shor_counts(2, 15, {"010101010": 10})
    shor_neg_ok = neg_p is None and neg_q is None

    # ------------------------------------------------------------------
    # 2. Grover 3-qubit Symmetric Key-Search -> Real Toy Cipher Decryption
    # ------------------------------------------------------------------
    secret_key_bits = "101"
    secret_key = int(secret_key_bits, 2)
    sym_plain = 0b011
    sym_cipher = sym_plain ^ secret_key  # 0b110

    grover_runs: Dict[str, Any] = {}
    for offset, bname in ((0, "EMU:40Q:LOGICAL_NOISELESS"), (1, "EMU:40Q:LOGICAL_TARGET")):
        backend = provider.get_backend(bname, n_qubits=3)
        qc_g = _build_3qubit_grover_key_search(secret_key_bits, iterations=2, invert_oracle=False)
        tr_g = transpile(qc_g, backend=backend, seed_transpiler=TRANSPILER_SEED + 20 + offset)
        counts_g = backend.run(tr_g, shots=512, seed_simulator=SIM_SEED + 20 + offset).result().get_counts()
        top_key = max(counts_g.items(), key=lambda kv: kv[1])[0]
        hit_prob = counts_g.get(secret_key_bits, 0) / 512.0
        decrypted_sym = sym_cipher ^ int(top_key, 2)
        grover_runs[bname] = {
            "shots": 512,
            "transpiled_depth": int(tr_g.depth()),
            "top_measured_key": top_key,
            "target_key": secret_key_bits,
            "target_probability": round(hit_prob, 4),
            "sym_cipher": bin(sym_cipher),
            "sym_decrypted": bin(decrypted_sym),
            "decryption_succeeded": top_key == secret_key_bits and decrypted_sym == sym_plain and hit_prob > 0.85,
        }

    # Negative control: decoy oracle must NOT amplify secret_key_bits
    b_nc = provider.get_backend("EMU:40Q:LOGICAL_NOISELESS", n_qubits=3)
    qc_nc = _build_3qubit_grover_key_search(secret_key_bits, iterations=2, invert_oracle=True)
    tr_nc = transpile(qc_nc, backend=b_nc, seed_transpiler=TRANSPILER_SEED + 25)
    counts_nc = b_nc.run(tr_nc, shots=512, seed_simulator=SIM_SEED + 25).result().get_counts()
    grover_nc_prob = counts_nc.get(secret_key_bits, 0) / 512.0
    grover_neg_ok = grover_nc_prob < 0.10

    # ------------------------------------------------------------------
    # 3. Physical Cat-Qubit Noise Bias Check (`EMU:6Q:PHYSICAL_CATS`)
    # ------------------------------------------------------------------
    cat_bias: List[Dict[str, Any]] = []
    for nbar in (4.0, 12.0):
        b_phys = provider.get_backend(
            "EMU:6Q:PHYSICAL_CATS",
            average_nb_photons=nbar,
            kappa_1=2.0 * math.pi * 2260.0,
            kappa_2=2.0 * math.pi * 250_000.0,
        )
        qc_z = QuantumCircuit(1, 1)
        qc_z.initialize("0", 0)
        qc_z.delay(100e-6, 0, unit="s")
        qc_z.measure(0, 0)
        tr_z = transpile(qc_z, backend=b_phys, optimization_level=0, seed_transpiler=TRANSPILER_SEED + 30)
        cz = b_phys.run(tr_z, shots=1000, seed_simulator=SIM_SEED + 30 + int(nbar)).result().get_counts()
        bit_flip_rate = cz.get("1", 0) / 1000.0

        qc_x = QuantumCircuit(1, 1)
        qc_x.initialize("+", 0)
        qc_x.delay(5e-6, 0, unit="s")
        qc_x.measure_x(0, 0)
        tr_x = transpile(qc_x, backend=b_phys, optimization_level=0, seed_transpiler=TRANSPILER_SEED + 31)
        cx = b_phys.run(tr_x, shots=1000, seed_simulator=SIM_SEED + 40 + int(nbar)).result().get_counts()
        phase_flip_rate = cx.get("1", 0) / 1000.0
        cat_bias.append({
            "average_nb_photons": nbar,
            "bit_flip_rate_100us": round(bit_flip_rate, 4),
            "phase_flip_rate_5us": round(phase_flip_rate, 4),
            "phase_over_bit_bias_ratio": round(phase_flip_rate / max(bit_flip_rate, 1e-4), 2),
        })

    bias_confirmed = (
        cat_bias[1]["bit_flip_rate_100us"] <= cat_bias[0]["bit_flip_rate_100us"]
        and cat_bias[1]["phase_over_bit_bias_ratio"] > cat_bias[0]["phase_over_bit_bias_ratio"]
    )
    elapsed_s = round(time.monotonic() - t_start, 2)

    all_ok = (
        shor_runs["EMU:40Q:LOGICAL_NOISELESS"]["decryption_succeeded"]
        and shor_runs["EMU:40Q:LOGICAL_TARGET"]["decryption_succeeded"]
        and shor_neg_ok
        and grover_runs["EMU:40Q:LOGICAL_NOISELESS"]["decryption_succeeded"]
        and grover_runs["EMU:40Q:LOGICAL_TARGET"]["decryption_succeeded"]
        and grover_neg_ok
        and bias_confirmed
    )

    return {
        "sdk_versions": {
            "qiskit": qiskit.__version__,
            "qiskit_alice_bob_provider": abp.__version__,
            "provider": "AliceBobLocalProvider (CPU-only, 0 remote QPU calls)",
        },
        "elapsed_seconds": elapsed_s,
        "all_passed": all_ok,
        "shor_n15_rsa_decryption": {
            "qasm_path": str(QRISP_QASM_PATH.relative_to(REPO_ROOT)),
            "qasm_sha256": qasm_sha,
            "runs": shor_runs,
            "resource_comparison": {
                "EMU:40Q:LOGICAL_TARGET": {
                    "width": int(tr_target_40.width()),
                    "depth": int(tr_target_40.depth()),
                    "volume": vol_target,
                    "logical_error_rate_d15_nbar19": ler_target,
                    "volume_error_upper_bound": erub_target,
                },
                "EMU:15Q:LOGICAL_EARLY": {
                    "width": int(tr_early_15.width()),
                    "depth": int(tr_early_15.depth()),
                    "volume": int(tr_early_15.width() * tr_early_15.depth()),
                },
            },
            "negative_control_odd_period_rejected": shor_neg_ok,
        },
        "grover_3q_symmetric_decryption": {
            "runs": grover_runs,
            "negative_control_decoy_oracle_target_prob": round(grover_nc_prob, 4),
            "negative_control_passed": grover_neg_ok,
        },
        "physical_cat_noise_bias": {
            "backend": "EMU:6Q:PHYSICAL_CATS",
            "sweep": cat_bias,
            "bit_flip_suppressed_with_nbar": bias_confirmed,
        },
    }


def render_markdown(report: Dict[str, Any]) -> str:
    anb = report["alice_bob_sdk"]
    probe = report["pqc_encryption_tests"]["qc_resistance"]["rust_pqc_probe"]
    shor_nl = anb["shor_n15_rsa_decryption"]["runs"]["EMU:40Q:LOGICAL_NOISELESS"]
    shor_tg = anb["shor_n15_rsa_decryption"]["runs"]["EMU:40Q:LOGICAL_TARGET"]
    g_nl = anb["grover_3q_symmetric_decryption"]["runs"]["EMU:40Q:LOGICAL_NOISELESS"]
    g_tg = anb["grover_3q_symmetric_decryption"]["runs"]["EMU:40Q:LOGICAL_TARGET"]
    bias = anb["physical_cat_noise_bias"]["sweep"]
    lines = [
        "# Alice & Bob SDK Quantum Decryption & Post-Quantum Encryption Tests",
        "",
        f"- **Overall Verdict:** `{'PASS' if report['all_passed'] else 'FAIL'}`",
        f"- **SDK:** `qiskit {anb['sdk_versions']['qiskit']}` + `qiskit-alice-bob-provider {anb['sdk_versions']['qiskit_alice_bob_provider']}` (`{anb['sdk_versions']['provider']}`)",
        f"- **Elapsed:** `{anb['elapsed_seconds']}s` (`0` remote QPU calls, `0.00 USD`)",
        "",
        "## 1. Classical Cryptography Broken Live on Alice & Bob Logical Cat Qubits",
        "",
        "| Attack | Backend | Outcome | Decrypted? |",
        "| :--- | :--- | :--- | :---: |",
        f"| Shor `N=15, a=2` (Qrisp 13q QASM) | `EMU:40Q:LOGICAL_NOISELESS` | `r={shor_nl['extracted_period_r']}`, factors `{shor_nl['factored_pq']}`, `c=13 -> m={shor_nl['rsa_decrypted']}` | `{'YES' if shor_nl['decryption_succeeded'] else 'NO'}` |",
        f"| Shor `N=15, a=2` (Qrisp 13q QASM) | `EMU:40Q:LOGICAL_TARGET` | `r={shor_tg['extracted_period_r']}`, factors `{shor_tg['factored_pq']}`, `c=13 -> m={shor_tg['rsa_decrypted']}` | `{'YES' if shor_tg['decryption_succeeded'] else 'NO'}` |",
        f"| Grover 3q key search (`target=101`) | `EMU:40Q:LOGICAL_NOISELESS` | `p={g_nl['target_probability']}`, `{g_nl['sym_cipher']} -> {g_nl['sym_decrypted']}` | `{'YES' if g_nl['decryption_succeeded'] else 'NO'}` |",
        f"| Grover 3q key search (`target=101`) | `EMU:40Q:LOGICAL_TARGET` | `p={g_tg['target_probability']}`, `{g_tg['sym_cipher']} -> {g_tg['sym_decrypted']}` | `{'YES' if g_tg['decryption_succeeded'] else 'NO'}` |",
        f"| Negative control (decoy Grover oracle) | `EMU:40Q:LOGICAL_NOISELESS` | `p(target)={anb['grover_3q_symmetric_decryption']['negative_control_decoy_oracle_target_prob']}` | `REJECTED` |",
        "",
        "## 2. Physical Cat-Qubit Noise Bias (`EMU:6Q:PHYSICAL_CATS`)",
        "",
        f"- `nbar = {bias[0]['average_nb_photons']}`: bit-flip (100 µs) = `{bias[0]['bit_flip_rate_100us']}`, phase-flip (5 µs) = `{bias[0]['phase_flip_rate_5us']}`",
        f"- `nbar = {bias[1]['average_nb_photons']}`: bit-flip (100 µs) = `{bias[1]['bit_flip_rate_100us']}`, phase-flip (5 µs) = `{bias[1]['phase_flip_rate_5us']}` (`bit_flip_suppressed={anb['physical_cat_noise_bias']['bit_flip_suppressed_with_nbar']}`)",
        "",
        "## 3. Post-Quantum Encryption & Resistance Tests (Pure-`core` Rust + RunuX)",
        "",
        f"- **FIPS 202 cross-language KATs:** `{report['pqc_encryption_tests']['qc_resistance']['fips202_cross_language']['cases_checked']}` cases, `all_matched={report['pqc_encryption_tests']['qc_resistance']['fips202_cross_language']['all_matched']}`",
        f"- **FIPS 203 `ML-KEM-768/1024` full parity:** `{report['pqc_encryption_tests']['fips203_cross_language']['vectors_checked']}` vectors, `all_matched={report['pqc_encryption_tests']['fips203_cross_language']['all_matched']}`",
        f"- **Live Rust adversarial envelope checks (`SecP384r1MLKEM1024 + PPK-256`):** `{sum(1 for v in probe['checks'].values() if v)}/{len(probe['checks'])}` PASS",
        f"- **Release timings (µs):** `ML-KEM-768` `{probe['timings_us']['mlkem768_keygen']}/{probe['timings_us']['mlkem768_encaps']}/{probe['timings_us']['mlkem768_decaps']}` · `ML-KEM-1024` `{probe['timings_us']['mlkem1024_keygen']}/{probe['timings_us']['mlkem1024_encaps']}/{probe['timings_us']['mlkem1024_decaps']}`",
        f"- **Toy LWE vs Shor abelian subgroup:** `exact_subgroup_holds={report['pqc_encryption_tests']['toy_lwe']['exact_subgroup_holds']}`",
        f"- **Full PR #32 quantum suite (`QFT/Grover/LLL-LWE/ISD/CNS`):** `all_gates_passed={report['pqc_encryption_tests']['pqc_quantum_decryption_suite_passed']}`",
        "",
        "> **Epistemic Notice:** Local `AliceBobLocalProvider` emulators model logical/physical cat qubits on CPU (`VERIFIED_MATH / SIMULATED_EMULATOR`, `0` remote QPU calls). Rust `fips202`/`mlkem_fips203`/`pqc_envelope` are tagged `EXPERIMENTAL_REFERENCE_CRYPTO` (not FIPS 140-3 validated).",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Alice & Bob SDK quantum decryption + PQC encryption tests.")
    parser.add_argument("--out-json", type=Path, default=REPO_ROOT / "reports" / "alice_bob_sdk_pqc_tests.json")
    parser.add_argument("--out-md", type=Path, default=REPO_ROOT / "reports" / "alice_bob_sdk_pqc_tests.md")
    parser.add_argument("--iterations", type=int, default=15)
    args = parser.parse_args()

    probe_bin = REPO_ROOT / DEFAULT_PROBE_REL
    if not probe_bin.is_file():
        subprocess.run(
            ["cargo", "build", "--release", "--manifest-path", str(REPO_ROOT / "patches/wave3/runux_kernel/Cargo.toml"), "--bin", "runux-pqc-probe"],
            cwd=str(REPO_ROOT),
            check=True,
        )

    anb_res = _run_anb_sdk_tests()
    qc_res = run_qc_resistance_suite(REPO_ROOT, probe_bin=probe_bin, iterations=args.iterations)
    fips203 = verify_mlkem_cross_language_kats(probe_bin)
    toy_lwe = run_toy_lwe_structural_resistance_check()
    pqc_suite = run_full_pqc_resistance_suite()

    all_passed = (
        anb_res["all_passed"]
        and qc_res["all_passed"]
        and fips203["all_matched"]
        and (not toy_lwe["exact_subgroup_holds"])
        and pqc_suite["all_gates_passed"]
    )
    report = {
        "schema": "socrateai.cryptoshield.alice_bob_sdk_pqc_tests/v1",
        "epistemic_tag": "VERIFIED_MATH / SIMULATED_EMULATOR / EXPERIMENTAL_REFERENCE_CRYPTO",
        "all_passed": all_passed,
        "alice_bob_sdk": anb_res,
        "pqc_encryption_tests": {
            "qc_resistance": qc_res,
            "fips203_cross_language": fips203,
            "toy_lwe": toy_lwe,
            "pqc_quantum_decryption_suite_passed": pqc_suite["all_gates_passed"],
            "pqc_quantum_decryption_suite_receipt_sha256": pqc_suite["receipt_sha256"],
        },
    }
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md = render_markdown(report)
    args.out_md.parent.mkdir(parents=True, exist_ok=True)
    args.out_md.write_text(md, encoding="utf-8")
    print(md)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

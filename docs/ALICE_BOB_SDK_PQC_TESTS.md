# Alice & Bob SDK Quantum Decryption & Post-Quantum Encryption Tests

This document summarizes live local executions using the official **Alice & Bob Qiskit SDK (`qiskit 2.6.3` + `qiskit-alice-bob-provider 3.11.1`)** via `AliceBobLocalProvider` (CPU-only, `0` remote QPU calls, `0.00 USD`) paired with CryptoShield's pure-`core` Rust + RunuX PQC layer (`runux-pqc-probe`).

- **Runner:** [`scripts/run_alice_bob_pqc_tests.py`](../scripts/run_alice_bob_pqc_tests.py)
- **Archived Qrisp Shor Circuit:** [`research/quantum_computing_refs/qrisp_shor_n15_a2.qasm`](../research/quantum_computing_refs/qrisp_shor_n15_a2.qasm) (SHA-256 `0949c94155f9b8eb3a8ea60990822b6e5e3120d3efad2322173f1de96249a95d`, sourced verbatim from `xaviercallens/SocrateAI-Scientific-QuantumComputing@6feeb17`)
- **Generated Reports:** [`reports/alice_bob_sdk_pqc_tests.json`](../reports/alice_bob_sdk_pqc_tests.json) and [`reports/alice_bob_sdk_pqc_tests.md`](../reports/alice_bob_sdk_pqc_tests.md)

## Epistemic Status

- `AliceBobLocalProvider` runs local mathematical emulators of physical and logical cat qubits (`VERIFIED_MATH / SIMULATED_EMULATOR`, `0` cloud QPU calls).
- Pure-`core` Rust `fips202.rs`, `mlkem_fips203.rs`, and `pqc_envelope.rs` are tagged **`EXPERIMENTAL_REFERENCE_CRYPTO`** (not FIPS 140-3 validated; pair with audited OpenSSL 3.5+ / BoringSSL / liboqs / RustCrypto `ml-kem` in regulated production).

## Measured Results (`142.64s`, Overall Verdict: `PASS`)

### 1. Classical Encryption Broken Live on Alice & Bob Logical Cat Qubits

| Attack | Backend | Measured Outcome | Decrypted? |
| :--- | :--- | :--- | :---: |
| Shor `N=15, a=2` (Qrisp 13q QASM) | `EMU:40Q:LOGICAL_NOISELESS` | `r=4`, factors `[3, 5]`, `c=13 -> m=7` | `YES` |
| Shor `N=15, a=2` (Qrisp 13q QASM) | `EMU:40Q:LOGICAL_TARGET` | `r=4`, factors `[3, 5]`, `c=13 -> m=7` | `YES` |
| Grover 3q key search (`target=101`) | `EMU:40Q:LOGICAL_NOISELESS` | `p=0.9609`, `0b110 -> 0b11` | `YES` |
| Grover 3q key search (`target=101`) | `EMU:40Q:LOGICAL_TARGET` | `p=0.9395`, `0b110 -> 0b11` | `YES` |
| Negative control: odd period | `_postprocess_shor_counts` | rejected (`(None, None)`) | `REJECTED` |
| Negative control: decoy Grover oracle | `EMU:40Q:LOGICAL_NOISELESS` | `p(target)=0.0078` | `REJECTED` |

- **Resource Comparison (`EMU:40Q:LOGICAL_TARGET`, `d=15, nbar=19`):** `width=13`, `depth=13,816`, `volume=179,608`, `logical_error_rate=6.66e-15` vs `volume_error_upper_bound=3.86e-6`.

### 2. Physical Cat-Qubit Noise Bias (`EMU:6Q:PHYSICAL_CATS`, native `initialize("+")` + `measure_x()`)

- `nbar = 4.0`: bit-flip (`100 µs`) = `0.007`, phase-flip (`5 µs`) = `0.225`
- `nbar = 12.0`: bit-flip (`100 µs`) = `0.000`, phase-flip (`5 µs`) = `0.444` (`bit_flip_suppressed = True`)

### 3. Post-Quantum Encryption & Resistance Tests (Pure-`core` Rust + RunuX)

- **FIPS 202 (`SHA3-256/512`, `SHAKE128/256`):** `5/5` exact match vs `hashlib`.
- **FIPS 203 (`ML-KEM-768` & `ML-KEM-1024`):** `4/4` full parity (`ek`, `dk`, `ct`, `ss`, IND-CCA2 implicit rejection `J(z || c)`).
- **Live Rust adversarial envelope (`SecP384r1MLKEM1024 + PPK-256`):** `12/12` checks PASS.
- **Release timings (µs):** `ML-KEM-768` `153.80 / 192.43 / 165.11` · `ML-KEM-1024` `246.20 / 281.50 / 248.68`.
- **Toy LWE vs Shor abelian subgroup:** `exact_subgroup_holds = False` (`6/6` bounded-error matches).
- **PR #32 quantum suite (`QFT Shor / Grover / LLL-LWE / HQC ISD / CNS`):** `all_gates_passed = True`.

## Reproducing Locally

```bash
python3 -m venv /tmp/anb_sdk_venv
/tmp/anb_sdk_venv/bin/pip install "qiskit-alice-bob-provider==3.11.1"
/tmp/anb_sdk_venv/bin/python scripts/run_alice_bob_pqc_tests.py --iterations 15
```

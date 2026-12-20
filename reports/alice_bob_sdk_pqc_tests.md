# Alice & Bob SDK Quantum Decryption & Post-Quantum Encryption Tests

- **Overall Verdict:** `PASS`
- **SDK:** `qiskit 2.6.3` + `qiskit-alice-bob-provider 3.11.1` (`AliceBobLocalProvider (CPU-only, 0 remote QPU calls)`)
- **Elapsed:** `142.64s` (`0` remote QPU calls, `0.00 USD`)

## 1. Classical Cryptography Broken Live on Alice & Bob Logical Cat Qubits

| Attack | Backend | Outcome | Decrypted? |
| :--- | :--- | :--- | :---: |
| Shor `N=15, a=2` (Qrisp 13q QASM) | `EMU:40Q:LOGICAL_NOISELESS` | `r=4`, factors `[3, 5]`, `c=13 -> m=7` | `YES` |
| Shor `N=15, a=2` (Qrisp 13q QASM) | `EMU:40Q:LOGICAL_TARGET` | `r=4`, factors `[3, 5]`, `c=13 -> m=7` | `YES` |
| Grover 3q key search (`target=101`) | `EMU:40Q:LOGICAL_NOISELESS` | `p=0.9609`, `0b110 -> 0b11` | `YES` |
| Grover 3q key search (`target=101`) | `EMU:40Q:LOGICAL_TARGET` | `p=0.9395`, `0b110 -> 0b11` | `YES` |
| Negative control (decoy Grover oracle) | `EMU:40Q:LOGICAL_NOISELESS` | `p(target)=0.0078` | `REJECTED` |

## 2. Physical Cat-Qubit Noise Bias (`EMU:6Q:PHYSICAL_CATS`)

- `nbar = 4.0`: bit-flip (100 µs) = `0.007`, phase-flip (5 µs) = `0.225`
- `nbar = 12.0`: bit-flip (100 µs) = `0.0`, phase-flip (5 µs) = `0.444` (`bit_flip_suppressed=True`)

## 3. Post-Quantum Encryption & Resistance Tests (Pure-`core` Rust + RunuX)

- **FIPS 202 cross-language KATs:** `5` cases, `all_matched=True`
- **FIPS 203 `ML-KEM-768/1024` full parity:** `4` vectors, `all_matched=True`
- **Live Rust adversarial envelope checks (`SecP384r1MLKEM1024 + PPK-256`):** `12/12` PASS
- **Release timings (µs):** `ML-KEM-768` `153.8/192.43/165.11` · `ML-KEM-1024` `246.2/281.5/248.68`
- **Toy LWE vs Shor abelian subgroup:** `exact_subgroup_holds=False`
- **Full PR #32 quantum suite (`QFT/Grover/LLL-LWE/ISD/CNS`):** `all_gates_passed=True`

> **Epistemic Notice:** Local `AliceBobLocalProvider` emulators model logical/physical cat qubits on CPU (`VERIFIED_MATH / SIMULATED_EMULATOR`, `0` remote QPU calls). Rust `fips202`/`mlkem_fips203`/`pqc_envelope` are tagged `EXPERIMENTAL_REFERENCE_CRYPTO` (not FIPS 140-3 validated).

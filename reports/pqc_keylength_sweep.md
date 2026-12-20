# PQC & Quantum Decryption Key-Length Resistance Sweep (Starting at 2 Bits)

> **All Gates Passed:** `True`  |  **Schema:** `socrateai.cryptoshield.pqc_keylength_sweep/v1`
> Live toy attacks (VERIFIED_MATH) run strictly on self-generated keys and tiny parameters (symmetric 2..12 bits, RSA N <= 143, LWE n = 2..6, q = 97). High-bit projections are explicitly tagged EXTRAPOLATED or PUBLISHED_VALUE.

## Executive Resistance Thresholds

| Family | Quantum Attack | Live Simulated Breakpoint | Minimum Quantum-Resistant Length |
| :--- | :--- | :--- | :--- |
| **Symmetric / PPK** | Grover `O(√N)` | `2..12` bits (**100% broken live**) | **`256` bits** (128-bit ideal quantum floor) |
| **Classical RSA** | Shor QFT `O(n³)` | `4..8` bits (`N=15..143`, **100% broken live**) | **None** (polynomial break for all practical sizes) |
| **Lattice / ML-KEM** | Kannan LLL + Core-SVP | `n=2..6` weak noise (`|e|<=1`) broken; `|e|=18` resists | **`ML-KEM-768`** (Cat 3) / **`ML-KEM-1024`** (Cat 5, CNSA 2.0) |

## 1. Symmetric Key Sweep — Live Exact Grover (`2..12` bits, `VERIFIED_MATH`)

| Key Bits | Space `2^k` | Target → Recovered | Prob | Classical Avg | Grover Queries | Speedup | Tag Match | Tier |
| ---: | ---: | :--- | ---: | ---: | ---: | ---: | :---: | :--- |
| 2 | 4 | `0x3` → `0x3` | 1.0000 | 2 | 1 | 2.00× | YES | `BROKEN_LIVE_SIM` |
| 3 | 8 | `0x2` → `0x2` | 0.9453 | 4 | 2 | 2.00× | YES | `BROKEN_LIVE_SIM` |
| 4 | 16 | `0x8` → `0x8` | 0.9613 | 8 | 3 | 2.67× | YES | `BROKEN_LIVE_SIM` |
| 5 | 32 | `0x1c` → `0x1c` | 0.9992 | 16 | 4 | 4.00× | YES | `BROKEN_LIVE_SIM` |
| 6 | 64 | `0x3c` → `0x3c` | 0.9966 | 32 | 6 | 5.33× | YES | `BROKEN_LIVE_SIM` |
| 7 | 128 | `0x6f` → `0x6f` | 0.9956 | 64 | 8 | 8.00× | YES | `BROKEN_LIVE_SIM` |
| 8 | 256 | `0xbb` → `0xbb` | 0.9999 | 128 | 12 | 10.67× | YES | `BROKEN_LIVE_SIM` |
| 9 | 512 | `0x30` → `0x30` | 0.9994 | 256 | 17 | 15.06× | YES | `BROKEN_LIVE_SIM` |
| 10 | 1024 | `0x1ff` → `0x1ff` | 0.9995 | 512 | 25 | 20.48× | YES | `BROKEN_LIVE_SIM` |
| 11 | 2048 | `0x794` → `0x794` | 1.0000 | 1024 | 35 | 29.26× | YES | `BROKEN_LIVE_SIM` |
| 12 | 4096 | `0x5ac` → `0x5ac` | 0.9999 | 2048 | 50 | 40.96× | YES | `BROKEN_LIVE_SIM` |

### Symmetric Analytical Extrapolation (`EXTRAPOLATED`, `16..512` bits)

| Key Bits | Ideal Grover `k/2` | `MAXDEPTH 2^40` | `MAXDEPTH 2^64` | `MAXDEPTH 2^96` | Tier |
| ---: | ---: | ---: | ---: | ---: | :--- |
| 16 | 8 | 25.0 | 25.0 | 25.0 | `TRIVIAL_QUANTUM` |
| 24 | 12 | 29.0 | 29.0 | 29.0 | `TRIVIAL_QUANTUM` |
| 32 | 16 | 33.0 | 33.0 | 33.0 | `TRIVIAL_QUANTUM` |
| 48 | 24 | 42.0 | 41.0 | 41.0 | `TRIVIAL_QUANTUM` |
| 64 | 32 | 58.0 | 49.0 | 49.0 | `TRIVIAL_QUANTUM` |
| 96 | 48 | 90.0 | 66.0 | 65.0 | `TRIVIAL_QUANTUM` |
| 128 | 64 | 122.0 | 98.0 | 81.0 | `MARGINAL_BELOW_128_QUANTUM` |
| 160 | 80 | 154.0 | 130.0 | 98.0 | `MARGINAL_BELOW_128_QUANTUM` |
| 192 | 96 | 186.0 | 162.0 | 130.0 | `MARGINAL_BELOW_128_QUANTUM` |
| 224 | 112 | 218.0 | 194.0 | 162.0 | `MARGINAL_BELOW_128_QUANTUM` |
| 256 | 128 | 250.0 | 226.0 | 194.0 | `QUANTUM_RESISTANT_128` |
| 384 | 192 | 378.0 | 354.0 | 322.0 | `QUANTUM_RESISTANT_192_PLUS` |
| 512 | 256 | 506.0 | 482.0 | 450.0 | `QUANTUM_RESISTANT_192_PLUS` |

## 2. Classical RSA Sweep — Live Exact Shor QFT (`4..8` bits, `VERIFIED_MATH`)

| Bits | `N` | QFT Qubits | Period `r` | Peak Prob | Factors | `c → m` | Broken |
| ---: | ---: | ---: | ---: | ---: | :--- | :--- | :---: |
| 4 | 15 | 6 | 4 | 0.2500 | `[3, 5]` | `13 → 7` (true `7`) | YES |
| 5 | 21 | 7 | 6 | 0.1719 | `[3, 7]` | `2 → 11` (true `11`) | YES |
| 6 | 33 | 7 | 10 | 0.0886 | `[3, 11]` | `28 → 19` (true `19`) | YES |
| 6 | 35 | 7 | 12 | 0.0859 | `[5, 7]` | `12 → 17` (true `17`) | YES |
| 6 | 55 | 8 | 20 | 0.0443 | `[5, 11]` | `52 → 13` (true `13`) | YES |
| 7 | 77 | 9 | 30 | 0.0346 | `[7, 11]` | `57 → 29` (true `29`) | YES |
| 7 | 91 | 9 | 12 | 0.0840 | `[7, 13]` | `5 → 31` (true `31`) | YES |
| 8 | 143 | 9 | 60 | 0.0173 | `[11, 13]` | `81 → 42` (true `42`) | YES |

## 3. Lattice Toy LWE Sweep (`n = 2..6`, `q = 97`, `VERIFIED_MATH`)

| Dim `n` | Samples `m` | `3^n` Space | Grover Queries | `|e|<=1` LLL Broken? | `|e|<=18` LLL Broken? |
| ---: | ---: | ---: | ---: | :---: | :---: |
| 2 | 4 | 9 | 2 | YES | NO |
| 3 | 6 | 27 | 4 | YES | NO |
| 4 | 8 | 81 | 7 | YES | NO |
| 5 | 10 | 243 | 12 | YES | NO |
| 6 | 12 | 729 | 21 | YES | NO |

### FIPS 203 `ML-KEM` Core-SVP Quantum Resistance Floors (`PUBLISHED_VALUE`)

| Scheme | `k × n` | BKZ `β` | Classical BDGL `0.292β` | Grover Sieve `0.265β` | Quantum Walk `0.257β` | NIST Cat |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| **`ML-KEM-512`** | 512 | 406 | 118.6 | 107.6 | **104.3** | Cat 1 |
| **`ML-KEM-768`** | 768 | 625 | 182.5 | 165.6 | **160.6** | Cat 3 |
| **`ML-KEM-1024`** | 1024 | 874 | 255.2 | 231.6 | **224.6** | Cat 5 |

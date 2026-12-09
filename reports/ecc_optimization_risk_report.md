# SocrateAI Scientific Cryptography — Reproducible ECC Optimization & Decryption-Risk Report

## 1. Elliptic Curve Optimization & Decryption-Risk Ranking (15 Curves)

| Rank | Curve | Tier | Score | Field / Subgrp | Best Classical (bits) | STNFS (log2) | Hyp. r/3* (bits) | Hyp. stress Δ* (not in tier) | Chevignard Logical Q | Google QAI Phys. Q | PP-26-4956† | Chrome 164 CA† |
| ---: | :--- | :--- | ---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: | :---: | :---: |
| 1 | `BN254` | **HIGH** | 77.9 | 254 / 254 | 95.4 | 95.4 | 84.5 | +9.5 | 1,179 | 476,250 | FLAGGED | OK / N/A |
| 2 | `K-233` | **HIGH** | 72.2 | 233 / 232 | 111.4 | — | 77.0 | +9.5 | 988 | 436,875 | FLAGGED | OK / N/A |
| 3 | `P-192` | **HIGH** | 62.3 | 192 / 192 | 95.8 | — | 64.0 | +9.5 | 1,013 | 360,000 | FLAGGED | OK / N/A |
| 4 | `BLS12-381` | **ELEVATED** | 60.9 | 381 / 255 | 120.4 | 120.4 | 85.0 | +9.5 | 1,519 | 984,306 | FLAGGED | OK / N/A |
| 5 | `B-233` | **ELEVATED** | 59.7 | 233 / 233 | 115.8 | — | 77.3 | +9.5 | 988 | 436,875 | FLAGGED | OK / N/A |
| 6 | `BLS12-461` | **ELEVATED** | 53.6 | 461 / 308 | 133.6 | 133.6 | 102.7 | +5.0 | 1,733 | 1,450,319 | FLAGGED | OK / N/A |
| 7 | `P-224` | **ELEVATED** | 53.2 | 224 / 224 | 111.8 | — | 74.7 | +9.5 | 1,098 | 420,000 | FLAGGED | OK / N/A |
| 8 | `secp256k1` | **ELEVATED** | 50.9 | 256 / 256 | 127.0 | — | 85.3 | +9.5 | 1,184 | 480,000 | FLAGGED | OK / N/A |
| 9 | `P-256` | **ELEVATED** | 48.4 | 256 / 256 | 127.8 | — | 85.3 | +9.5 | 1,193 | 502,226 | FLAGGED | DISTRUST Mar 2027 |
| 10 | `Curve25519` | **ELEVATED** | 46.1 | 255 / 253 | 125.8 | — | 84.0 | +9.5 | 1,181 | 478,125 | FLAGGED | OK / N/A |
| 11 | `BrainpoolP256r1` | **INTERIM_STOPGAP** | 43.6 | 256 / 256 | 127.5 | — | 85.1 | +9.5 | 1,184 | 502,226 | FLAGGED | OK / N/A |
| 12 | `BrainpoolP384r1` | **INTERIM_STOPGAP** | 34.2 | 384 / 384 | 191.4 | — | 127.7 | +0.0 | 1,527 | 1,184,869 | FLAGGED | OK / N/A |
| 13 | `Curve448` | **INTERIM_STOPGAP** | 31.1 | 448 / 446 | 222.8 | — | 148.7 | +0.0 | 1,699 | 1,548,192 | FLAGGED | OK / N/A |
| 14 | `P-384` | **INTERIM_STOPGAP** | 26.4 | 384 / 384 | 191.8 | — | 128.0 | +0.0 | 1,494 | 1,184,869 | Interim OK | OK / N/A |
| 15 | `P-521` | **INTERIM_STOPGAP** | 17.0 | 521 / 521 | 260.3 | — | 173.7 | +0.0 | 1,895 | 2,133,391 | Interim OK | OK / N/A |

Score and Tier are a `MODEL_OUTPUT (hand-weighted)` composite computed WITHOUT the hypothetical term. *`Hyp. r/3` and `Hyp. stress Δ` are `HYPOTHETICAL` (no classical O(r^(1/3)) ECDLP algorithm is known); the Δ column shows what the term would add to the score and never changes a tier. Best Classical uses Pollard rho on the exact subgroup order (`PUBLISHED_VALUE` formula) or the STNFS figure (`PREPRINT`, ePrint 2026/2831; `EXTRAPOLATED` for BLS12-461). Chevignard counts are `PREPRINT` for P-224/256/384/521 and `EXTRAPOLATED` otherwise (`HYPOTHETICAL` for binary curves); Google QAI figures are `PREPRINT` for secp256k1 and `EXTRAPOLATED` otherwise. †`EXTERNAL_CLAIM_UNVERIFIED`: unverifiable from public sources at time of review.

### Top Highest-Risk Curves & Exact Optimization Vectors

- **#1 `BN254` (HIGH, score 77.9/100):**
  - Pairing tower k=12 -> STNFS in F_(p^12)*
  - Algebraic endomorphism/Frobenius speedup (2.45x / -1.29 bits)
  - [HYPOTHETICAL] Small curve coefficients -> lower quantum modular-arithmetic gate overhead
  - Quantum compression: 1179 logical qubits [EXTRAPOLATED, after ePrint 2026/280], ~476,250 physical qubits / 9.75 min [EXTRAPOLATED, after arXiv:2603.28846]
  - [HYPOTHETICAL, not in tier] Subgroup r/3 = 84.5 bits (no classical O(r^(1/3)) ECDLP algorithm is known)
  - *Migration:* Plan the exit from BN254 (STNFS 2^95.4 scalar ops, PREPRINT); migrate zk-SNARKs / privacy pools to hash-based STARKs or PQ-safe proof systems.
- **#2 `K-233` (HIGH, score 72.2/100):**
  - Binary extension F_(2^m) -> Weil descent & Semaev summation-polynomial surface
  - Algebraic endomorphism/Frobenius speedup (21.59x / -4.43 bits)
  - [HYPOTHETICAL] Small curve coefficients -> lower quantum modular-arithmetic gate overhead
  - Quantum compression: 988 logical qubits [HYPOTHETICAL, after ePrint 2026/280], ~436,875 physical qubits / 7.38 min [EXTRAPOLATED, after arXiv:2603.28846]
  - [HYPOTHETICAL, not in tier] Subgroup r/3 = 77.0 bits (no classical O(r^(1/3)) ECDLP algorithm is known)
  - *Migration:* Retire; key exchange -> hybrid ML-KEM, signatures -> ML-DSA / SLH-DSA (RSA-3072/4096 as the interim WebPKI hedge). P-384 is not a mitigation against a structural ECDLP advance.
- **#3 `P-192` (HIGH, score 62.3/100):**
  - Quantum compression: 1013 logical qubits [EXTRAPOLATED, after ePrint 2026/280], ~360,000 physical qubits / 4.48 min [EXTRAPOLATED, after arXiv:2603.28846]
  - [HYPOTHETICAL, not in tier] Subgroup r/3 = 64.0 bits (no classical O(r^(1/3)) ECDLP algorithm is known)
  - *Migration:* Retire; key exchange -> hybrid ML-KEM, signatures -> ML-DSA / SLH-DSA (RSA-3072/4096 as the interim WebPKI hedge). P-384 is not a mitigation against a structural ECDLP advance.
- **#4 `BLS12-381` (ELEVATED, score 60.9/100):**
  - Pairing tower k=12 -> STNFS in F_(p^12)*
  - Algebraic endomorphism/Frobenius speedup (2.45x / -1.29 bits)
  - [HYPOTHETICAL] Small curve coefficients -> lower quantum modular-arithmetic gate overhead
  - Quantum compression: 1519 logical qubits [EXTRAPOLATED, after ePrint 2026/280], ~984,306 physical qubits / 27.76 min [EXTRAPOLATED, after arXiv:2603.28846]
  - [HYPOTHETICAL, not in tier] Subgroup r/3 = 85.0 bits (no classical O(r^(1/3)) ECDLP algorithm is known)
  - *Migration:* Account for STNFS erosion of the pairing target group and for Shor; plan consensus/signature migration to PQ hash-based (XMSS / SLH-DSA) or ML-DSA.
- **#5 `B-233` (ELEVATED, score 59.7/100):**
  - Binary extension F_(2^m) -> Weil descent & Semaev summation-polynomial surface
  - Quantum compression: 988 logical qubits [HYPOTHETICAL, after ePrint 2026/280], ~436,875 physical qubits / 8.3 min [EXTRAPOLATED, after arXiv:2603.28846]
  - [HYPOTHETICAL, not in tier] Subgroup r/3 = 77.3 bits (no classical O(r^(1/3)) ECDLP algorithm is known)
  - *Migration:* Retire; key exchange -> hybrid ML-KEM, signatures -> ML-DSA / SLH-DSA (RSA-3072/4096 as the interim WebPKI hedge). P-384 is not a mitigation against a structural ECDLP advance.
- **#6 `BLS12-461` (ELEVATED, score 53.6/100):**
  - Pairing tower k=12 -> STNFS in F_(p^12)*
  - Algebraic endomorphism/Frobenius speedup (2.45x / -1.29 bits)
  - [HYPOTHETICAL] Small curve coefficients -> lower quantum modular-arithmetic gate overhead
  - Quantum compression: 1733 logical qubits [EXTRAPOLATED, after ePrint 2026/280], ~1,450,319 physical qubits / 55.9 min [EXTRAPOLATED, after arXiv:2603.28846]
  - [HYPOTHETICAL, not in tier] Subgroup r/3 = 102.7 bits (no classical O(r^(1/3)) ECDLP algorithm is known)
  - *Migration:* Account for STNFS erosion of the pairing target group and for Shor; plan consensus/signature migration to PQ hash-based (XMSS / SLH-DSA) or ML-DSA.

## 2. Bit-for-Bit Verification of 1997–1998 NIST / ANSI X9.62 Curve Seeds (`VERIFIED_MATH`)

- Curves verified: **10 / 10**
- Exact POSIX `srand48`/`drand48` seed match: **True**
- Exact FIPS 186-4 / X9.62 SHA-1 `b^2 * c == -27 (mod p)` verified: **True**
- Interpretation: Seeds are reproducible as srand48(ts)/drand48 outputs (chance-match probability < 2^-115 per curve); this strongly limits seed-manipulation freedom but does not by itself exclude choice of run or acceptance criteria.
- Discovery attribution: EXTERNAL_CLAIM_UNVERIFIED: discovery attribution is unverifiable from public sources at time of review; the repository holds no primary source.

| Curve | Unix Timestamp | UTC Time | Candidate # | Reproduced 160-bit Seed | Match | SHA-1→b |
| :--- | ---: | :--- | ---: | :--- | :---: | :---: |
| `prime239v1` | `863711343` | 1997-05-15T15:49:03Z | 2185 | `e43bb460f0b80cc0c0b075798e948060f8321b7d` | PASS | PASS |
| `prime239v2` | `863711343` | 1997-05-15T15:49:03Z | 2320 | `e8b4011604095303ca3b8099982be09fcb9ae616` | PASS | PASS |
| `prime239v3` | `863711343` | 1997-05-15T15:49:03Z | 3048 | `7d7374168ffe3471b60a857686a19475d3bfa2ff` | PASS | PASS |
| `P-192` | `863966734` | 1997-05-18T14:45:34Z | 139 | `3045ae6fc8422f64ed579528d38120eae12196d5` | PASS | PASS |
| `prime192v3` | `863966734` | 1997-05-18T14:45:34Z | 5228 | `c469684435deb378c4b65ca9591e2a5763059a2e` | PASS | PASS |
| `prime192v2` | `863966734` | 1997-05-18T14:45:34Z | 6013 | `31a92ee2029fd10d901b113e990710f0d21ac6b6` | PASS | PASS |
| `P-521` | `871002724` | 1997-08-08T01:12:04Z | 1136 | `d09e8800291cb85396cc6717393284aaa0da64ba` | PASS | PASS |
| `P-256` | `871696354` | 1997-08-16T01:52:34Z | 1842 | `c49d360886e704936a6678e1139d26b7819f7e90` | PASS | PASS |
| `P-384` | `872952608` | 1997-08-30T14:50:08Z | 2688 | `a335926aa319a27a1d00896a6773a4827acdac73` | PASS | PASS |
| `P-224` | `891607927` | 1998-04-03T12:52:07Z | 7026 | `bd71344799d5c7fcdc45b59fa3b9ab8f6a948bc5` | PASS | PASS |

## 3. Toy Identity Checks and Tagged Scaling Models

### 3.1 Legendre-Symbol Identity Behind Inversion-Free Output Compression (`VERIFIED_MATH`, toy curve)
- Scope: checks the one-line identity `(X/p) = (x/p)` for Jacobian `X = x*Z^2`; this is **not** a verification of `ePrint 2026/280` (`PREPRINT`, unverifiable from public sources at time of review).
- Curve tested: `y^2 = x^3 + 0x + 7 over F_1009`, generator `(1, 131)`
- Subgroup points walked: **146**; inversions counted in the Jacobian walk: **0** (plus 146 for the affine reference values)
- Legendre symbol mismatches `(X/p) != (x_affine/p)`: **0** (`invariant_holds_100_pct = True`)

### 3.2 Semaev Summation Polynomial `S_3(x1, x2, x3)` (`VERIFIED_MATH`) & Gröbner-Basis PDP Sketch (`HYPOTHETICAL`)
- Toy curve tested: `y^2 = x^3 + 0x + 7 over F_251` (order 252, factor base |F|=16)
- Target multiples decomposed via `S_3(x1, x2, x(R)) == 0 (mod p)`: **46** / 60 tested; group-law verified: **46** (100.0%)
- Macaulay / Gröbner sketch (`m=3`, `HYPOTHETICAL` d_reg and barrier terms): prime 256-bit `PRIME_FIELD_BARRIER (factor-base membership lacks low-degree polynomial encoding)` (~`2^194.2`) vs. binary extension 233-bit `EXTENSION_FIELD_WEIL_DESCENT (d=233, descent to F_(2^1))` (~`2^155.33`).

### 3.3 Regev-Style Profile for Curves (`HYPOTHETICAL`)

No paper gives a Regev-type depth speedup for ECDLP. `d` reuses Regev's factoring parameterisation (`EXTRAPOLATED`); the depth figure uses unsourced constants (`HYPOTHETICAL`).

| Curve | Parallel Runs `d` (EXTRAPOLATED) | Lattice Dim `d+1` | Depth Factor vs Shor (HYPOTHETICAL) | Small-Coeff Advantage (HYPOTHETICAL) |
| :--- | ---: | ---: | ---: | :---: |
| `Curve25519` | 16 | 17 | 8.53x | True |
| `secp256k1` | 16 | 17 | 8.58x | True |
| `K-233` | 16 | 17 | 8.17x | True |
| `P-256` | 16 | 17 | 7.27x | False |
| `P-384` | 20 | 21 | 8.91x | False |
| `P-521` | 23 | 24 | 10.38x | False |

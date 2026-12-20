# Sweep PQC & Déchiffrement Quantique Max sur Petite Machine Linux (`2..22` bits)

> **Machine mesurée :** `Linux-6.18.65-x86_64-with-glibc2.39` · **`2` vCPU** · **`7958 MB` RAM** · Python `3.12.16` · NumPy `2.5.5`  
> **All Gates Passed:** `True`  |  **Backend Grover:** `numpy_float64_statevector`  |  **Pente empirique (`k≥4`):** **`0.5067`** (`R²=0.99987`, théorique `0.5000`)

![Courbes Clé / Qubits / Complexité](pqc_keylength_qubits_curves.svg)

## 1. Grover Full-Statevector Live (`2..22` bits, jusqu'à `4,194,304` clés en mémoire)

| Bits | Espace `2^k` | Grover `Q` | Prob | RAM (MB) | Temps (ms) | Speedup vs Classique | Cassé |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| 2 | 4 | 1 | 1.00000 | 0.00 | 0.27 | 2.0× | YES |
| 3 | 8 | 2 | 0.94531 | 0.00 | 0.15 | 2.0× | YES |
| 4 | 16 | 3 | 0.96132 | 0.00 | 0.17 | 2.7× | YES |
| 5 | 32 | 4 | 0.99918 | 0.00 | 0.19 | 4.0× | YES |
| 6 | 64 | 6 | 0.99659 | 0.00 | 0.24 | 5.3× | YES |
| 7 | 128 | 8 | 0.99562 | 0.00 | 0.11 | 8.0× | YES |
| 8 | 256 | 12 | 0.99995 | 0.00 | 0.20 | 10.7× | YES |
| 9 | 512 | 17 | 0.99945 | 0.01 | 0.21 | 15.1× | YES |
| 10 | 1,024 | 25 | 0.99946 | 0.02 | 0.30 | 20.5× | YES |
| 11 | 2,048 | 35 | 1.00000 | 0.03 | 0.50 | 29.3× | YES |
| 12 | 4,096 | 50 | 0.99995 | 0.06 | 0.70 | 41.0× | YES |
| 13 | 8,192 | 71 | 0.99992 | 0.12 | 1.35 | 57.7× | YES |
| 14 | 16,384 | 100 | 1.00000 | 0.25 | 2.41 | 81.9× | YES |
| 15 | 32,768 | 142 | 0.99999 | 0.50 | 5.54 | 115.4× | YES |
| 16 | 65,536 | 201 | 0.99999 | 1.00 | 13.11 | 163.0× | YES |
| 17 | 131,072 | 284 | 1.00000 | 2.00 | 35.75 | 230.8× | YES |
| 18 | 262,144 | 402 | 1.00000 | 4.00 | 102.08 | 326.1× | YES |
| 19 | 524,288 | 568 | 1.00000 | 8.00 | 323.66 | 461.5× | YES |
| 20 | 1,048,576 | 804 | 1.00000 | 16.00 | 855.90 | 652.1× | YES |
| 21 | 2,097,152 | 1137 | 1.00000 | 32.00 | 2609.55 | 922.2× | YES |
| 22 | 4,194,304 | 1608 | 1.00000 | 64.00 | 9106.07 | 1304.2× | YES |

## 2. Mur Mémoire (RAM) — Simulation Classique vs. Petite Machine Linux 8 GB (`VERIFIED_MATH`)

| Bits `k` | RAM `complex128` (`16·2^k` B) | Tient en 8 GB (`float64`) | Tient en 8 GB (`complex128`) |
| ---: | :--- | :---: | :---: |
| 2 | `0.00 MiB` | YES | YES |
| 8 | `0.00 MiB` | YES | YES |
| 12 | `0.06 MiB` | YES | YES |
| 16 | `1.00 MiB` | YES | YES |
| 20 | `16.00 MiB` | YES | YES |
| 22 | `64.00 MiB` | YES | YES |
| 24 | `256.00 MiB` | YES | YES |
| 26 | `1.00 GiB` | YES | YES |
| 28 | `4.00 GiB` | YES | YES |
| 29 | `8.00 GiB` | YES | YES |
| 30 | `16.00 GiB` | YES | NO |
| 32 | `10^1.8 GB` | NO | NO |
| 40 | `10^4.2 GB` | NO | NO |
| 64 | `10^11.5 GB` | NO | NO |
| 128 | `10^30.7 GB` | NO | NO |
| 256 | `10^69.3 GB` | NO | NO |

## 3. RSA Shor Live Étendu (`4..12` bits, `N = 15..3599`, `VERIFIED_MATH`)

| Bits | `N` | Période `r` | Qubits QFT `2n` | Qubits Shor `2n+3` | Facteurs | `c → m` | ms |
| ---: | ---: | ---: | ---: | ---: | :--- | :--- | ---: |
| 4 | 15 | 4 | 8 | 11 | `[3, 5]` | `13 → 7` | 0.036 |
| 5 | 21 | 6 | 10 | 13 | `[3, 7]` | `7 → 7` | 0.008 |
| 6 | 33 | 10 | 12 | 15 | `[3, 11]` | `13 → 7` | 0.006 |
| 6 | 35 | 12 | 12 | 15 | `[5, 7]` | `7 → 7` | 0.004 |
| 6 | 55 | 20 | 12 | 15 | `[5, 11]` | `3 → 42` | 0.005 |
| 7 | 77 | 30 | 14 | 17 | `[7, 11]` | `14 → 42` | 0.006 |
| 7 | 91 | 12 | 14 | 17 | `[7, 13]` | `35 → 42` | 0.004 |
| 8 | 143 | 60 | 16 | 19 | `[11, 13]` | `81 → 42` | 0.009 |
| 8 | 221 | 24 | 16 | 19 | `[13, 17]` | `9 → 42` | 0.005 |
| 9 | 323 | 72 | 18 | 21 | `[17, 19]` | `264 → 42` | 0.013 |
| 10 | 667 | 308 | 20 | 23 | `[23, 29]` | `51 → 42` | 0.113 |
| 11 | 1517 | 72 | 22 | 25 | `[37, 41]` | `1313 → 42` | 0.014 |
| 12 | 3599 | 1740 | 24 | 27 | `[59, 61]` | `545 → 42` | 0.243 |

## 4. Projection Taille de Clé → Qubits & Sécurité Quantique

| Famille | Schéma | Bits Clé | Qubits Logiques | Qubits Physiques / Coût | Sécurité Quantique | Tag |
| :--- | :--- | ---: | ---: | :--- | :--- | :---: |
| RSA | **`RSA-1024`** | 1024 | 2,051 | ~500k (est.) | Broken (poly) | `EXTRAPOLATED` |
| RSA | **`RSA-2048`** | 2048 | 4,099 | <1M (Gidney 2025) | Broken (poly) | `PUBLISHED_VALUE` |
| RSA | **`RSA-3072`** | 3072 | 6,147 | ~1.5M (est.) | Broken (poly) | `EXTRAPOLATED` |
| RSA | **`RSA-4096`** | 4096 | 8,195 | ~2.2M (est.) | Broken (poly) | `EXTRAPOLATED` |
| ECC | **`P-256`** | 256 | 1,500 | ~1.2k–100k cat/surf* | Broken (poly) | `PUBLISHED_VALUE` |
| ECC | **`P-384`** | 384 | 2,250 | ~1.8k–150k cat/surf* | Broken (poly) | `EXTRAPOLATED` |
| ECC | **`P-521`** | 521 | 3,050 | ~2.5k–220k cat/surf* | Broken (poly) | `EXTRAPOLATED` |
| Symmetric | **`AES-128`** | 128 | 2,953 | Depth 2^64+ (infeasible) | 64 (marginal) | `PUBLISHED_VALUE` |
| Symmetric | **`AES-192`** | 192 | 4,449 | Depth 2^96+ (infeasible) | 96 (interim) | `PUBLISHED_VALUE` |
| Symmetric | **`AES-256 / PPK-256`** | 256 | 6,681 | Depth 2^128+ (safe) | 128 (PQ safe) | `OFFICIAL_POLICY` |
| PQC | **`ML-KEM-512`** | 512 | — | Core-SVP β=406 (no Shor) | 104.3 (Cat 1) | `PUBLISHED_VALUE` |
| PQC | **`ML-KEM-768`** | 768 | — | Core-SVP β=625 (no Shor) | 160.6 (Cat 3) | `PUBLISHED_VALUE` |
| PQC | **`ML-KEM-1024`** | 1024 | — | Core-SVP β=874 (no Shor) | 224.6 (Cat 5) | `OFFICIAL_POLICY` |

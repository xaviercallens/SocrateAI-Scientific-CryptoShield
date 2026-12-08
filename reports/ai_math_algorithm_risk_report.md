# AI-Accelerated Mathematics (Alpöge/Claude RH-GRH & Late-2026 Disclosures): Cryptographic Algorithm Risk Ranking

## 1. Key Distinction: Direct RH/GRH Proof vs. AI-Accelerated Algebraic Cryptanalysis

- **`VERIFIED_MATH` (Nov 20, 2026 — Alpöge & Claude, Lean 4 / Mathlib):** Formally proving the **Riemann Hypothesis (RH)** and **Generalized Riemann Hypothesis (GRH)** for Dirichlet $L$-functions (plus pending Dec 2026 statements for `ERH`, `abc`, `Vojta`, effective `Roth`/`Mordell`) **breaks ZERO deployed cryptographic algorithms** (`direct_rh_grh_break_risk = 0.0` across all 16 algorithms). Instead, GRH converts conditional deterministic primality testing (Miller) and class-group/VDF bounds into **unconditional theorems**.
- **The Real Threat (`PEER_REVIEWED` + `OFFICIAL_POLICY` + `AI_MATH_STRUCTURAL_EXPOSURE`):** Frontier AI theorem-proving & automated mathematical search disproportionately threaten primitives with **rich algebraic/number-theoretic structure** (pairing towers, Weil descent, small subgroups, elliptic curves, structured cyclotomic rings), already evidenced by: (1) Oct–Nov 2026 confidential AI classical ECC discoveries driving **NSA `PP-26-4956`** and **Chrome 164 (Mar 15, 2027)**, (2) Anthropic's Nov 30, 2026 **CIRG-assessed** quantum quasi-polynomial structured-lattice algorithm (galactic/non-practical today, yet zero progress on unstructured lattices), and (3) 2025–2026 quantum & STNFS breakthroughs (`ePrint 2026/2831`, `ePrint 2026/280`, `arXiv:2603.28846`, `arXiv:2505.15917`).

## 2. Most-Used Cryptographic Algorithms Ranked by Combined Risk (Order & Real-World Usage)

| Rank | Algorithm | Risk Tier | Composite Score | Direct RH/GRH Break? | AI Algebraic Surface | Peer/Quantum Score | Policy Score | Usage Scale | Primary Real-World Usage |
| ---: | :--- | :--- | ---: | :---: | ---: | ---: | ---: | :---: | :--- |
| 1 | **BN254 (alt_bn128 Pairings)** | `CRITICAL` | 89.3 | No (0.0) | 95 | 91.5 | 80.0 | `SPECIALIZED` | Ethereum EIP-196/197 zk-SNARKs, Groth16 rollups, privacy pools (Tornado/RAILGUN) |
| 2 | **Deprecated / Binary ECC (P-192, P-224, K-233, B-233)** | `CRITICAL` | 83.7 | No (0.0) | 90 | 80.7 | 80.0 | `LEGACY` | Legacy IoT, smartcards, older embedded TLS/X.509 |
| 3 | **Finite-Field DH / DSA (<= 2048-bit & IKE Groups 22-24)** | `CRITICAL` | 79.2 | No (0.0) | 80 | 76.0 | 82.0 | `LEGACY` | Legacy IPsec/IKEv1-v2 VPNs, older SSH/TLS/PGP deployments |
| 4 | **BLS12-381 (Pairing Signatures & ZK)** | `CRITICAL` | 78.8 | No (0.0) | 86 | 70.6 | 80.0 | `HIGH` | Ethereum PoS validator consensus, Filecoin, Zcash Sapling, threshold BLS |
| 5 | **NIST P-256 (secp256r1 / prime256v1)** | `HIGH` | 72.6 | No (0.0) | 78 | 43.8 | 100.0 | `UBIQUITOUS` | WebPKI HTTPS/TLS 1.3 certs & CAs, FIDO2/Passkeys, JWT ES256, Apple/Android Secure Enclave, SSH |
| 6 | **secp256k1 (ECDSA / Schnorr)** | `HIGH` | 71.2 | No (0.0) | 82 | 53.0 | 80.0 | `VERY_HIGH` | Bitcoin, Ethereum EOA transaction signatures, Lightning, Nostr (~trillions USD value) |
| 7 | **RSA-2048 (PKCS#1 / PSS / OAEP)** | `HIGH` | 69.2 | No (0.0) | 64 | 72.0 | 72.0 | `UBIQUITOUS` | Enterprise WebPKI leaf/CA certs, S/MIME, banking, legacy VPNs, code signing |
| 8 | **Curve25519 (X25519 / Ed25519 Standalone)** | `HIGH` | 67.8 | No (0.0) | 78 | 47.0 | 80.0 | `UBIQUITOUS` | TLS 1.3 ECDHE, SSH, Signal, WireGuard, Solana, Git/package signing |
| 9 | **Imaginary Quadratic Class Groups & VDFs (Wesolowski / Pietrzak)** | `ELEVATED` | 54.0 | No (0.0) | 62 | 58.0 | 40.0 | `SPECIALIZED` | Chia / Ethereum VDF research, cryptographic accumulators, time-lock puzzles |
| 10 | **RSA-3072 / RSA-4096** | `MONITOR_STRUCTURAL` | 41.3 | No (0.0) | 48 | 46.0 | 28.0 | `VERY_HIGH` | WebPKI Root CAs, PGP/GPG, NSS interim roots, government/enterprise code signing |
| 11 | **NIST P-384 & P-521 (ECDSA / ECDH)** | `MONITOR_STRUCTURAL` | 29.9 | No (0.0) | 52 | 24.8 | 10.0 | `HIGH` | NSA CNSA 1.0 NSS systems, WebPKI Root/Intermediate CAs, SecP384r1MLKEM1024 hybrids |
| 12 | **AES-128** | `MONITOR_STRUCTURAL` | 21.5 | No (0.0) | 18 | 22.0 | 25.0 | `UBIQUITOUS` | TLS 1.3 AES-128-GCM web traffic, consumer disk/cloud encryption |
| 13 | **ML-KEM (FIPS 203) & ML-DSA (FIPS 204) [Module-Lattices]** | `RESILIENT` | 19.7 | No (0.0) | 38 | 14.0 | 5.0 | `VERY_HIGH` | TLS 1.3 RFC 10024 hybrids (Chrome/Cloudflare/Apple), NSA CNSA 2.0 mandatory KEM/DSA |
| 14 | **HQC (NIST Mar 2025 Code-Based KEM)** | `RESILIENT` | 17.0 | No (0.0) | 28 | 12.0 | 10.0 | `SPECIALIZED` | NIST PQC non-lattice KEM diversification hedge alongside ML-KEM |
| 15 | **SLH-DSA (FIPS 205) & LMS / XMSS (SP 800-208) [Hash-Based Signatures]** | `RESILIENT` | 6.4 | No (0.0) | 8 | 6.0 | 5.0 | `HIGH` | NSA CNSA 2.0 firmware/OS code signing (LMS/XMSS), ultra-conservative PQ backups (SLH-DSA / leanXMSS) |
| 16 | **AES-256 / ChaCha20-Poly1305 & SHA-384 / SHA-512 / SHA-3** | `RESILIENT` | 3.5 | No (0.0) | 5 | 5.0 | 0.0 | `UBIQUITOUS` | Global TLS bulk encryption, disk/database encryption, HMAC/HKDF, CNSA 2.0 symmetric & hash layer |

## 3. Actionable Breakdown by Usage Domain

### #1 — BN254 (alt_bn128 Pairings) (`CRITICAL`, score 89.3/100)
- **Usage (SPECIALIZED):** Ethereum EIP-196/197 zk-SNARKs, Groth16 rollups, privacy pools (Tornado/RAILGUN)
- **Hardness Assumption:** ECDLP (254b) + F_(p^12)* DLP (STNFS)
- **Direct RH/GRH Effect:** NONE (STNFS/ECDLP unaffected by RH/GRH)
- **Evidence & Epistemic Tier:** [PEER_REVIEWED] Botrel ePrint 2026/2831 STNFS 2^95.4 scalar ops (~60-78b effective warning); [OFFICIAL_POLICY] Flagged by NSA PP-26-4956.
- **Recommended Action:** IMMEDIATE EXIT: Migrate proofs/contracts to hash-based STARKs or PQ-safe proof systems.

### #2 — Deprecated / Binary ECC (P-192, P-224, K-233, B-233) (`CRITICAL`, score 83.7/100)
- **Usage (LEGACY):** Legacy IoT, smartcards, older embedded TLS/X.509
- **Hardness Assumption:** Small prime / F_(2^m) binary ECDLP (Weil descent + Frobenius)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [PEER_REVIEWED] 95.8-115.8b Pollard-rho, Weil-descent surface, 988-1,098 logical qubits (ePrint 2026/280); [OFFICIAL_POLICY] Deprecated NIST SP 800-186 & NSA PP-26-4956.
- **Recommended Action:** IMMEDIATE RETIREMENT: Replace with ML-KEM-1024 / ML-DSA-87 or P-384 bridge.

### #3 — Finite-Field DH / DSA (<= 2048-bit & IKE Groups 22-24) (`CRITICAL`, score 79.2/100)
- **Usage (LEGACY):** Legacy IPsec/IKEv1-v2 VPNs, older SSH/TLS/PGP deployments
- **Hardness Assumption:** Multiplicative group F_p* DLP (GNFS subexponential L[1/3, 1.923])
- **Direct RH/GRH Effect:** NONE (GNFS smoothness heuristics already assumed GRH; no speedup)
- **Evidence & Epistemic Tier:** [PEER_REVIEWED] Classical GNFS ~112 bits at 2048b (Logjam/precomputation risk); [OFFICIAL_POLICY] Explicitly flagged for removal in NSA PP-26-4956 Actions 1 & 2.
- **Recommended Action:** IMMEDIATE REMOVAL: Replace with TLS 1.3 RFC 10024 hybrids / IKEv2 ML-KEM.

### #4 — BLS12-381 (Pairing Signatures & ZK) (`CRITICAL`, score 78.8/100)
- **Usage (HIGH):** Ethereum PoS validator consensus, Filecoin, Zcash Sapling, threshold BLS
- **Hardness Assumption:** 255-bit prime-subgroup ECDLP + F_(p^12)* DLP (STNFS)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [PEER_REVIEWED] Botrel ePrint 2026/2831 STNFS 2^120.4 + 255b subgroup (381b is base field only); [OFFICIAL_POLICY] Flagged by NSA PP-26-4956; [HYPOTHETICAL_STRESS_TEST] r/3 = 85.0b.
- **Recommended Action:** ACCELERATE MIGRATION: Transition consensus/signatures to hash-based PQ (leanXMSS / SLH-DSA).

### #5 — NIST P-256 (secp256r1 / prime256v1) (`HIGH`, score 72.6/100)
- **Usage (UBIQUITOUS):** WebPKI HTTPS/TLS 1.3 certs & CAs, FIDO2/Passkeys, JWT ES256, Apple/Android Secure Enclave, SSH
- **Hardness Assumption:** 256-bit prime-field ECDLP
- **Direct RH/GRH Effect:** NONE (1997 drand48 seed verified Oct 2026 -> no NSA backdoor)
- **Evidence & Epistemic Tier:** [OFFICIAL_POLICY] Chrome 164 distrusts P-256 CA keys Mar 15, 2027; excluded by NSA PP-26-4956; [PEER_REVIEWED] 1,193 logical qubits (ePrint 2026/280); [CONFIDENTIAL_DISCLOSURE] Oct-Nov 2026 AI classical ECC weakness.
- **Recommended Action:** URGENT (<Mar 15, 2027): Replace P-256 CA roots (P-384/RSA-3072+), deploy RFC 10024 hybrids & ML-DSA.

### #6 — secp256k1 (ECDSA / Schnorr) (`HIGH`, score 71.2/100)
- **Usage (VERY_HIGH):** Bitcoin, Ethereum EOA transaction signatures, Lightning, Nostr (~trillions USD value)
- **Hardness Assumption:** 256-bit Koblitz/GLV prime-field ECDLP (a=0, b=7)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [PEER_REVIEWED] Google QAI/Stanford/EF (arXiv:2603.28846): <=1,200 logical / <500k physical qubits in minutes + GLV sqrt(6); [OFFICIAL_POLICY] Flagged by NSA PP-26-4956; [HYPOTHETICAL_STRESS_TEST] r/3 = 85.3b.
- **Recommended Action:** HIGH PRIORITY: Stop address reuse (mitigate on-spend attack); adopt PQ hash/lattice signature upgrades.

### #7 — RSA-2048 (PKCS#1 / PSS / OAEP) (`HIGH`, score 69.2/100)
- **Usage (UBIQUITOUS):** Enterprise WebPKI leaf/CA certs, S/MIME, banking, legacy VPNs, code signing
- **Hardness Assumption:** Integer factorization of 2048-bit semiprime N = p*q (GNFS L[1/3, 1.923])
- **Direct RH/GRH Effect:** BENEFICIAL_KEYGEN_ONLY (Miller primality unconditional; ZERO factoring shortcut)
- **Evidence & Epistemic Tier:** [PEER_REVIEWED] Gidney (May 2025, arXiv:2505.15917): <1M noisy qubits in <1 week (20x drop); [OFFICIAL_POLICY] Below NSA PP-26-4956 Action 3 minimum (RSA-3072); NOT targeted by Dec 2026 ECC alert.
- **Recommended Action:** PHASE OUT: Upgrade roots to RSA-3072+/P-384 immediately and migrate to ML-DSA-87 / ML-KEM.

### #8 — Curve25519 (X25519 / Ed25519 Standalone) (`HIGH`, score 67.8/100)
- **Usage (UBIQUITOUS):** TLS 1.3 ECDHE, SSH, Signal, WireGuard, Solana, Git/package signing
- **Hardness Assumption:** 253-bit Montgomery/Edwards prime-subgroup ECDLP
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [OFFICIAL_POLICY] Explicitly implicated by NSA PP-26-4956 (flagging EdDSA & <P-384 curves); [PEER_REVIEWED] ~1,181 logical qubits + Regev small-coeff depth advantage.
- **Recommended Action:** IMMEDIATE KEM HYBRID: Upgrade X25519 -> RFC 10024 `X25519MLKEM768`; plan Ed25519 -> ML-DSA.

### #9 — Imaginary Quadratic Class Groups & VDFs (Wesolowski / Pietrzak) (`ELEVATED`, score 54.0/100)
- **Usage (SPECIALIZED):** Chia / Ethereum VDF research, cryptographic accumulators, time-lock puzzles
- **Hardness Assumption:** Class group order / repeated squaring in Cl(Delta_K)
- **Direct RH/GRH Effect:** BENEFICIAL_PROOFS (Turns conditional GRH class-group/regulator bounds into unconditional theorems!)
- **Evidence & Epistemic Tier:** [VERIFIED_MATH] Alpoge+Claude GRH proof strengthens theoretical regulator/smoothness bounds unconditionally; [PEER_REVIEWED] Still quantum-broken via Hallgren/Shor.
- **Recommended Action:** MONITOR & PLAN PQ: No break from RH/GRH; plan hash-based/STARK VDFs for quantum era.

### #10 — RSA-3072 / RSA-4096 (`MONITOR_STRUCTURAL`, score 41.3/100)
- **Usage (VERY_HIGH):** WebPKI Root CAs, PGP/GPG, NSS interim roots, government/enterprise code signing
- **Hardness Assumption:** Integer factorization of 3072/4096-bit semiprimes (GNFS)
- **Direct RH/GRH Effect:** BENEFICIAL_KEYGEN_ONLY (Unconditional deterministic Miller primality; ZERO factoring shortcut)
- **Evidence & Epistemic Tier:** [OFFICIAL_POLICY] Explicit interim root baseline in NSA PP-26-4956 Action 3 & Chrome 164; [PEER_REVIEWED] Quantum-vulnerable via Shor; NIST IR 8547 deprecated >2030, disallowed >2035.
- **Recommended Action:** INTERIM BRIDGE ONLY: Use as temporary CA root while deploying ML-DSA-87 and LMS/XMSS.

### #11 — NIST P-384 & P-521 (ECDSA / ECDH) (`MONITOR_STRUCTURAL`, score 29.9/100)
- **Usage (HIGH):** NSA CNSA 1.0 NSS systems, WebPKI Root/Intermediate CAs, SecP384r1MLKEM1024 hybrids
- **Hardness Assumption:** 384-bit / 521-bit prime-field ECDLP
- **Direct RH/GRH Effect:** NONE (1997 drand48 seeds verified Oct 2026 -> no NSA backdoor)
- **Evidence & Epistemic Tier:** [OFFICIAL_POLICY] Acceptable interim stopgap in NSA PP-26-4956 Action 3 & Chrome 164; deprecated >2030 (NIST IR 8547); [PEER_REVIEWED] Quantum-broken at 1,494 / 1,895 logical qubits (ePrint 2026/280).
- **Recommended Action:** INTERIM BRIDGE ONLY: Use for pre-Mar 2027 CA replacement; pair with ML-KEM-1024 and transition to ML-DSA-87.

### #12 — AES-128 (`MONITOR_STRUCTURAL`, score 21.5/100)
- **Usage (UBIQUITOUS):** TLS 1.3 AES-128-GCM web traffic, consumer disk/cloud encryption
- **Hardness Assumption:** Pseudorandom permutation (SPN block cipher, 128-bit key)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [PEER_REVIEWED] Unbroken classically (~126b biclique); [OFFICIAL_POLICY] Excluded from CNSA 2.0 (which mandates AES-256) though still NIST-approved commercially.
- **Recommended Action:** UPGRADE TO AES-256 for long-lived/NSS secrets; otherwise remains classically solid.

### #13 — ML-KEM (FIPS 203) & ML-DSA (FIPS 204) [Module-Lattices] (`RESILIENT`, score 19.7/100)
- **Usage (VERY_HIGH):** TLS 1.3 RFC 10024 hybrids (Chrome/Cloudflare/Apple), NSA CNSA 2.0 mandatory KEM/DSA
- **Hardness Assumption:** Module-LWE & Module-SIS over R_q = Z_q[X]/(X^256 + 1)
- **Direct RH/GRH Effect:** NONE (Unrelated to zeta/Dirichlet L-functions)
- **Evidence & Epistemic Tier:** [PEER_REVIEWED] CIRG (Nov 30, 2026) verified Anthropic AI quantum quasi-poly attack is 'galactic' (>>2^1000 ops), zero practical threat to n=256 ML-KEM/ML-DSA; [OFFICIAL_POLICY] NSA CNSA 2.0 primary mandate.
- **Recommended Action:** DEPLOY NOW (WITH CRYPTO-AGILITY): Primary PQC target; monitor AI-assisted structured-lattice research & maintain non-lattice backups.

### #14 — HQC (NIST Mar 2025 Code-Based KEM) (`RESILIENT`, score 17.0/100)
- **Usage (SPECIALIZED):** NIST PQC non-lattice KEM diversification hedge alongside ML-KEM
- **Hardness Assumption:** Quasi-Cyclic Syndrome Decoding (Hamming metric)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [OFFICIAL_POLICY] Selected by NIST (March 2025) specifically to hedge against future structured-lattice breakthroughs.
- **Recommended Action:** STRATEGIC HEDGE: Track NIST HQC FIPS finalization as secondary KEM backup to ML-KEM.

### #15 — SLH-DSA (FIPS 205) & LMS / XMSS (SP 800-208) [Hash-Based Signatures] (`RESILIENT`, score 6.4/100)
- **Usage (HIGH):** NSA CNSA 2.0 firmware/OS code signing (LMS/XMSS), ultra-conservative PQ backups (SLH-DSA / leanXMSS)
- **Hardness Assumption:** Cryptographic hash one-wayness & second-preimage resistance (zero algebraic trapdoor)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [PEER_REVIEWED] Minimalist security assumptions; virtually immune to number-theoretic or algebraic AI breakthroughs; [OFFICIAL_POLICY] FIPS 205 & CNSA 2.0 firmware mandate.
- **Recommended Action:** GOLD-STANDARD LONG-TERM HEDGE: Prioritize for firmware signing, root anchors, and blockchain PQ roadmaps.

### #16 — AES-256 / ChaCha20-Poly1305 & SHA-384 / SHA-512 / SHA-3 (`RESILIENT`, score 3.5/100)
- **Usage (UBIQUITOUS):** Global TLS bulk encryption, disk/database encryption, HMAC/HKDF, CNSA 2.0 symmetric & hash layer
- **Hardness Assumption:** Unstructured symmetric permutation / sponge / Merkle-Damgard hardness (256-512b)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [VERIFIED_MATH / PEER_REVIEWED] No algebraic group/number-field structure for AI theorem provers to exploit; [OFFICIAL_POLICY] Unchanged core of NSA CNSA 2.0.
- **Recommended Action:** RETAIN AS BEDROCK: Ensure 256-bit keys / 384-512-bit hashes for NSS and long-horizon confidentiality.


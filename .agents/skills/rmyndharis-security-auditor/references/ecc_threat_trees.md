# Elliptic Curve Cryptography — STRIDE & Attack Trees (December 2026)

*Structured attack-tree reference for `rmyndharis-security-auditor`, mapping each elliptic-curve decryption vector to its mathematical root cause, affected curves, and authoritative mitigation.*

---

## Attack Tree 1: Classical Pairing / STNFS Decryption (`PEER_REVIEWED` — CRITICAL)
- **Goal:** Solve discrete logarithm in target extension group $\mathbb{F}_{p^{12}}^*$ to forge zk-SNARK proofs or recover pairing secrets.
- **Path:** Map $E(\mathbb{F}_p)$ via Weil/Tate/Ate pairing $\to$ execute Special Tower Number Field Sieve (`ePrint 2026/2831`, $(6,2)$ tower).
- **Primary Targets:**
  - `BN254` (`alt_bn128`): **$2^{95.4}$ scalar ops** (~60–78 bit effective classical warning) — **IMMEDIATE EXIT**.
  - `BLS12-381`: **$2^{120.4}$ scalar ops** + 255-bit subgroup exposure — **ACCELERATE MIGRATION**.
- **Mitigations:** Migrate zk-SNARKs to hash-based STARKs; move consensus aggregation to PQ hash-based signatures (`leanXMSS` / `SLH-DSA`).

## Attack Tree 2: Classical Subgroup / Algebraic Optimization (`HYPOTHETICAL_STRESS_TEST` + `OFFICIAL_POLICY`)
- **Goal:** Exploit algebraic curve structure (binary Weil descent, Frobenius/GLV automorphisms, Semaev summation polynomials, or confidential Oct–Nov 2026 AI-discovered ECC shortcuts) to compress classical ECDLP well below 128 bits.
- **Primary Targets:**
  - Binary curves (`K-233`, `B-233`) — Weil descent & Frobenius speedup (`PEER_REVIEWED`).
  - 256-bit subgroup curves (`P-256`, `secp256k1`, `Curve25519`/`Ed25519`, `BN254`, `BLS12-381` with 255b $r$) — flagged by **NSA `PP-26-4956`** and **Chrome 164 (Mar 15, 2027)**; drop to ~85 bits under unverified $O(2^{r/3})$ stress test.
- **Mitigations:** Re-chain `P-256` CAs to `P-384` / `RSA-3072+` before March 15, 2027; deploy RFC 10024 hybrids (`X25519MLKEM768` / `SecP384r1MLKEM1024`) and migrate signatures to `ML-DSA-87`.

## Attack Tree 3: Harvest-Now-Decrypt-Later (HNDL) Quantum Recovery (`PEER_REVIEWED`)
- **Goal:** Record classical ECDHE handshakes today and decrypt them once fault-tolerant hardware reaches **1,193–1,494 logical qubits** (`ePrint 2026/280`) / **< 500k physical qubits** (`arXiv:2603.28846`).
- **Primary Targets:** Any standalone classical `ECDHE` (`P-256`, `X25519`, `P-384`, `P-521`) protecting data with >3–5 year confidentiality shelf life.
- **Mitigations:** Immediately enable TLS 1.3 RFC 10024 hybrid key exchange (`X25519MLKEM768` or `SecP384r1MLKEM1024`); verify `ML-KEM-1024` compliance for CNSA 2.0 acquisitions (Jan 1, 2027).

## Attack Tree 4: Real-Time "On-Spend" Quantum Key Extraction (`PEER_REVIEWED`)
- **Goal:** Intercept a broadcast public key in a blockchain mempool and recover the `secp256k1` private key within minutes (`arXiv:2603.28846`: < 500k physical superconducting qubits in minutes) to front-run funds.
- **Primary Targets:** Exposed/reused `secp256k1` and `Ed25519` public keys on public ledgers.
- **Mitigations:** Never reuse addresses; adopt hash-based or lattice post-quantum transaction signature upgrades.

## Attack Tree 5: Implementation & Protocol Failure (Immediate Classical Compromise)
- **Goal:** Bypass ECDLP hardness entirely via nonce reuse/bias (HNP lattice attack), invalid-curve / twist injection, or leaked private keys.
- **Mitigations:** Enforce RFC 6979 deterministic nonces, constant-time audited libraries, point-on-curve validation, HSM/KMS key custody, and CI secret scanning.

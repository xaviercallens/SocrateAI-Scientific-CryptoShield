# Cybersecurity — Sharp Edges (2026 ECC & Application Failure Modes)

*Extends `omer-metin/skills-for-antigravity` `sharp_edges.md` with critical elliptic curve and post-quantum failure modes.*

---

## 1. `p256-ca-chrome164-cliff` (Severity: CRITICAL)
- **Situation:** TLS certificate chain relies on an `ECDSA P-256` (`prime256v1`/`secp256r1`) root or intermediate CA.
- **Why:** Starting **March 15, 2027 (00:00:00 UTC)**, Google Chrome 164 hard-blocks TLS chains containing P-256 CA keys with non-bypassable interstitials, and NSA `PP-26-4956` flags all curves outside `P-384`/`P-521`.
- **Mitigation:** Audit full chains (including cross-certificates) with `audit_ecc_compliance.py --pem` and re-issue under `P-384` or `RSA >= 3072` interim roots while building `ML-DSA` PKI.

## 2. `bn254-stnfs-collapse` (Severity: CRITICAL)
- **Situation:** zk-SNARK circuits, rollups, or privacy pools rely on `BN254` (`alt_bn128`).
- **Why:** Gautam Botrel (*Twisted Towers*, `ePrint 2026/2831`) established a fully costed STNFS ledger in $\mathbb{F}_{p^{12}}^*$ at **$2^{95.4}$ scalar instructions**, and December 2026 Ethereum Foundation warnings flagged effective classical security at **~60–78 bits**—well inside high-budget adversary range.
- **Mitigation:** Immediately plan exit/migration off `BN254` toward hash-based STARKs or post-quantum proof systems.

## 3. `bls12-381-subgroup-illusion` (Severity: HIGH)
- **Situation:** Engineers assume `BLS12-381` has 381-bit elliptic-curve security comparable to `NIST P-384`.
- **Why:** `381` is the base field $\mathbb{F}_p$; the prime-order subgroup $G_1$ has order **$r \approx 2^{255}$**! Consequently, `BLS12-381` is exposed BOTH to STNFS in $\mathbb{F}_{p^{12}}^*$ ($2^{120.4}$ scalar ops, `ePrint 2026/2831`) AND to any 256-bit subgroup ECDLP speedup (dropping to ~85 bits under a hypothetical $O(r^{1/3})$ stress test).
- **Mitigation:** Treat `BLS12-381` as 255-bit subgroup-bounded and accelerate migration to PQ hash-based consensus (`leanXMSS` / `SLH-DSA`).

## 4. `binary-curve-weil-descent` (Severity: CRITICAL)
- **Situation:** Legacy hardware or embedded systems still use binary curves (`K-233`, `B-233`, `sect233k1`, `sect233r1`).
- **Why:** Binary extension fields $\mathbb{F}_{2^m}$ admit Frobenius Pollard-rho speedups ($\sqrt{2m} \approx 21.6\times$ on `K-233`), Weil-descent / Semaev summation-polynomial Gröbner-basis surfaces, and sub-1,000 logical-qubit quantum circuits (`ePrint 2026/280`).
- **Mitigation:** Retire all binary curves immediately (deprecated in NIST SP 800-186 and flagged by `PP-26-4956`).

## 5. `ecdsa-nonce-reuse-and-bias` (Severity: CRITICAL)
- **Situation:** Custom ECDSA implementations use weak PRNGs, truncated nonces, or non-constant-time scalar multiplication.
- **Why:** Repeating a single nonce $k$ yields immediate private-key recovery $d = (s_1 z_2 - s_2 z_1)(r (s_2 - s_1))^{-1} \bmod n$; even a few bits of nonce bias across dozens of signatures enables full key recovery via Hidden Number Problem (HNP) LLL/BKZ lattice attacks.
- **Mitigation:** Always use RFC 6979 deterministic nonces (or hedged EdDSA/ML-DSA) with constant-time audited libraries; never roll custom EC arithmetic.

## 6. `invalid-curve-and-twist-attacks` (Severity: HIGH)
- **Situation:** ECDH endpoints accept untrusted peer public keys without verifying point membership on $E(\mathbb{F}_p)$ and prime-subgroup order.
- **Why:** Short Weierstrass curves (`P-256`, `P-384`, `secp256k1`) are not twist-secure; injecting a low-order point on a quadratic twist leaks private key bits modulo small primes via Chinese Remainder Theorem.
- **Mitigation:** Validate every received point lies on the curve and is not the point at infinity (or use twist-secure `X25519` wrapped inside `X25519MLKEM768`).

## 7. `hndl-classical-only-tls` (Severity: HIGH)
- **Situation:** Long-lived confidential traffic uses standalone classical `ECDHE` (`P-256` or `X25519`) without `ML-KEM`.
- **Why:** Peer-reviewed 2026 quantum circuits require **1,193 logical qubits** (`ePrint 2026/280`) and **< 500,000 physical qubits in minutes** (`arXiv:2603.28846`), compounded by Dec 2026 AI-assisted classical ECC concerns. Recorded handshakes cannot be re-encrypted retroactively.
- **Mitigation:** Enable TLS 1.3 with RFC 10024 `X25519MLKEM768` or `SecP384r1MLKEM1024` immediately.

## 8. `hardcoded-secrets-and-injection` (Severity: CRITICAL)
- **Situation:** Private keys, API tokens, or unsanitized SQL/HTML inputs appear in source code or CI logs.
- **Why:** Git history persists leaked credentials indefinitely; SQLi and XSS bypass upstream encryption entirely.
- **Mitigation:** Enforce pre-commit secret scanning, parameterized queries, output escaping, and HSM/secrets-manager injection.

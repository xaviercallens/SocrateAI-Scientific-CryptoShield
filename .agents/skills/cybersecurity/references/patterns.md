# Cybersecurity — Secure Patterns (2026 ECC & PQC Edition)

*Extends `omer-metin/skills-for-antigravity` `patterns.md` with post-quantum and ECC transition patterns.*

---

## Pattern 1: Defense in Depth (Layered Web + Crypto Controls)
- **When:** Designing any network service, API, or cryptographic boundary.
- **Architecture:**
  1. Edge TLS 1.3 with **IETF RFC 10024** PQ/T hybrid key agreement (`X25519MLKEM768` or `SecP384r1MLKEM1024`).
  2. Strict boundary schema validation + parameterized queries (zero SQL/command string interpolation).
  3. Least-privilege service identities + short-lived tokens/certificates.
  4. HSM/KMS-backed key storage with automated rotation and crypto-agile algorithm identifiers.
  5. Continuous audit logging and live weak-cryptography telemetry (`NSA PP-26-4956` Action 6).

---

## Pattern 2: RFC 10024 Hybrid TLS 1.3 Key Exchange (Immediate HNDL Protection)
- **When:** Configuring TLS servers, load balancers, service meshes, or VPN/IKEv2 gateways.
- **Why:** Even if standalone 256-bit ECC (`X25519`, `P-256`) suffers a classical or quantum break, the `ML-KEM` half preserves confidentiality against Harvest-Now-Decrypt-Later adversaries.
- **Recommended Profiles:**
  - General Web / Commercial: TLS 1.3 only + `X25519MLKEM768` (IETF RFC 10024 Recommended default).
  - National Security Systems (CNSA 2.0 interim hybrid): TLS 1.3 only + `SecP384r1MLKEM1024` (then pure `ML-KEM-1024`).
  - Disable TLS 1.0/1.1/1.2 where feasible, remove IKE groups 22–24 and DH `< 3072`.

---

## Pattern 3: Chrome 164 & NSA PP-26-4956 CA Root / PKI Transition
- **When:** Operating public WebPKI certificates or internal enterprise/NSS Certificate Authorities.
- **Action Plan:**
  1. Inspect every root, cross-certificate, and intermediate CA key for `ECDSA P-256` (`prime256v1` / `secp256r1`).
  2. Re-chain off `P-256` CAs **before March 15, 2027 (00:00:00 UTC)** (Google Chrome 164 cutoff) onto **`P-384`** or **`RSA-3072/4096`** interim roots (`PP-26-4956` Action 3).
  3. Stand up parallel **`ML-DSA-87` (FIPS 204)** CAs and **`LMS`/`XMSS` (SP 800-208)** firmware/software code-signing infrastructure ahead of CNSA 2.0 (2027 acquisitions / 2030 exclusive signing) and NIST IR 8547 (2030 deprecation / 2035 disallowance).

---

## Pattern 4: Safe Elliptic Curve Selection & Migration Matrix (Dec 2026)

| Use Case | Avoid / Retire Immediately | Acceptable Short-Term Interim Bridge | Target Long-Term Standard |
| :--- | :--- | :--- | :--- |
| Key Establishment (TLS / VPN) | `P-192`, `P-224`, `K-233`, `B-233`, standalone `P-256` / `X25519` | `X25519MLKEM768` / `SecP384r1MLKEM1024` (RFC 10024) | `ML-KEM-1024` (CNSA 2.0) / `ML-KEM-768+` (FIPS 203), `HQC` backup |
| Digital Signatures / WebPKI CA | `BN254`, `P-192`, `P-224`, `P-256` CAs (distrusted Mar 2027), `Ed25519` (NSS flagged) | `P-384` / `P-521` / `RSA-3072+` | `ML-DSA-87` (FIPS 204), `SLH-DSA` (FIPS 205) |
| Firmware / Code Signing | `ECDSA P-256`, `RSA-2048` | `P-384` / `RSA-3072+` | `LMS` / `XMSS` (SP 800-208) + `ML-DSA-87` |
| Zero-Knowledge Proofs / Consensus | `BN254` (`alt_bn128`), legacy pairings | Audit `BLS12-381` exposure (255b subgroup!) | Hash-based STARKs, `leanXMSS`, PQ lattice/hash proofs |

---

## Pattern 5: Least Privilege & Secure-by-Default Application Boundaries
- Validate all external payloads with strict typed schemas at the API boundary.
- Default-deny authentication/authorization middleware on all routes; explicitly opt-in public endpoints.
- Store keys and credentials exclusively in HSMs, KMS, or secret managers—never in source control or CI logs.

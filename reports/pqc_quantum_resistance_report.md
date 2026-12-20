# CryptoShield Post-Quantum Encryption Resistance Report

- **Overall Self-Audit Gates:** `PASS` (`6/6`)
- **Receipt SHA-256:** `065ddede972c03288314fb03424afd9f75e6cbeb76b4dfc96682043e73c903d4`

## Live Quantum Decryption & Negative-Control Checks

- **Shor QFT (4 toy RSA moduli + F_23^* DLP):** RSA broken `4/4`, DLP broken `True`
- **Grover Statevector (4/6/8-bit toy keys):** recovered `3/3` (P > 0.94), broken-oracle control rejected `True`
- **LLL Lattice Attack (toy LWE q=97):** weak noise (`|e|<=1`) decrypted `True`, hardened noise (`|e|<=24`) resisted `True`

## Quantum Decryption Resistance Matrix (15 Profiles)

| Profile | Family | Shor QFT | Quantum Bits (Worst-Case) | Verdict |
| :--- | :--- | :--- | :---: | :--- |
| `RSA-2048` | Classical Asymmetric | `BROKEN_BY_SHOR` | **0.0** | `VULNERABLE_QUANTUM` |
| `ECDH / ECDSA P-256` | Classical Asymmetric | `BROKEN_BY_SHOR` | **0.0** | `VULNERABLE_QUANTUM` |
| `ECDH / ECDSA P-384 (Standalone)` | Classical Asymmetric | `BROKEN_BY_SHOR` | **0.0** | `VULNERABLE_QUANTUM` |
| `X25519 (Standalone)` | Classical Asymmetric | `BROKEN_BY_SHOR` | **0.0** | `VULNERABLE_QUANTUM` |
| `AES-128-GCM` | Symmetric AEAD | `IMMUNE_NON_ABELIAN` | **64.0** | `REDUCED_BY_GROVER_BELOW_128` |
| `AES-256-GCM-SIV (RFC 8452)` | Symmetric AEAD | `IMMUNE_NON_ABELIAN` | **128.0** | `RESISTANT_QUANTUM_128PLUS` |
| `ML-KEM-512 (FIPS 203)` | PQC Lattice KEM | `IMMUNE_NON_ABELIAN` | **104.3** | `RESISTANT_NIST_CAT1` |
| `ML-KEM-768 (FIPS 203)` | PQC Lattice KEM | `IMMUNE_NON_ABELIAN` | **160.6** | `RESISTANT_QUANTUM_128PLUS` |
| `ML-KEM-1024 (FIPS 203 / CNSA 2.0)` | PQC Lattice KEM | `IMMUNE_NON_ABELIAN` | **224.4** | `RESISTANT_QUANTUM_128PLUS` |
| `ML-DSA-87 (FIPS 204 / CNSA 2.0)` | PQC Lattice Signature | `IMMUNE_NON_ABELIAN` | **228.5** | `RESISTANT_QUANTUM_128PLUS` |
| `HQC-256 (NIST Code-Based KEM)` | PQC Code-Based KEM | `IMMUNE_NON_ABELIAN` | **131.2** | `RESISTANT_QUANTUM_128PLUS` |
| `SLH-DSA-256 (FIPS 205 Hash-Based)` | PQC Hash Signature | `IMMUNE_NON_ABELIAN` | **128.0** | `RESISTANT_QUANTUM_128PLUS` |
| `X25519MLKEM768 (TLS 1.3 Hybrid)` | CryptoShield Hybrid KEM | `HYBRID_SURVIVES_ECC_COLLAPSE` | **160.6** | `RESISTANT_QUANTUM_128PLUS` |
| `SecP384r1MLKEM1024 (TLS 1.3 CNSA Hybrid)` | CryptoShield Hybrid KEM | `HYBRID_SURVIVES_ECC_COLLAPSE` | **224.4** | `RESISTANT_QUANTUM_128PLUS` |
| `IKEv2 ECP-384 + RFC 8784 256-bit PPK` | CryptoShield Hybrid VPN | `HYBRID_SURVIVES_ECC_COLLAPSE` | **128.0** | `RESISTANT_QUANTUM_128PLUS` |

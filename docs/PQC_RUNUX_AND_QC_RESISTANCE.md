# Post-Quantum Encryption in Rust + RunuX & Quantum Resistance Evaluation

This document describes the pure-`core` post-quantum encryption capability added to [`patches/wave3/runux_kernel/`](../patches/wave3/runux_kernel/) and its evaluation against pinned benchmarks from [`xaviercallens/SocrateAI-Scientific-QuantumComputing`](https://github.com/xaviercallens/SocrateAI-Scientific-QuantumComputing) (`6feeb17`).

## Epistemic & Production Boundary

- **Rust modules (`fips202.rs`, `mlkem_fips203.rs`, `pqc_envelope.rs`)**: Tagged **`EXPERIMENTAL_REFERENCE_CRYPTO / OFFICIAL_POLICY`**. They implement the standardized FIPS 202 / FIPS 203 mathematical algorithms and RFC 10024-style hybrid combiner strictly in `#![no_std]`, zero-`alloc`, `#![forbid(unsafe_code)]`, zero-dependency Rust. They are **not** FIPS 140-3 validated or hardware side-channel audited; regulated production deployments should pair the policy layer with OpenSSL 3.5+, BoringSSL, liboqs, or RustCrypto `ml-kem` + `aes-gcm-siv`.
- **Quantum Computing anchors**: Imported verbatim with SHA-256 provenance in [`research/quantum_computing_refs/qc_resistance_anchors.json`](../research/quantum_computing_refs/qc_resistance_anchors.json). Upstream marks `cat_minimax` as `proposed tier N (awaiting H-TIER)` and Wave 18 `four_domain_algorithms` as `proposed tier B / N (awaiting H-TIER)`.

## Architecture (`patches/wave3/runux_kernel/src/`)

| Module | Standard | Key Security Controls |
| :--- | :--- | :--- |
| `fips202.rs` | NIST FIPS 202 (`Keccak-f[1600]`, `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`) | Streaming sponge, zero `alloc`/`unsafe`, bit-for-bit verified against Python `hashlib` across empty, `"abc"`, rate-boundary (`136B`, `168B`), and `512B` inputs. |
| `mlkem_fips203.rs` | NIST FIPS 203 (`ML-KEM-768` Cat 3, `ML-KEM-1024` Cat 5) — **Lattice pillar** | Exact NTT/invNTT, modulus check (`ByteEncode_12(ByteDecode_12(ek)) == ek`), IND-CCA2 implicit rejection `J(z \|\| c)`, constant-time select, `AtomicU8 SeqCst` Drop zeroization on `SharedSecret`, `black_box` + `SeqCst` stack wipe. Verified bit-for-bit against an independent Python FIPS 203 `KeyGen` implementation. |
| `hqc_code_kem.rs` | HQC (`HQC-128/192/256`, NIST March 2025 backup KEM; `NIST IR 8547 ipd` Nov 2024) + **NIST SP 800-227** (Sept 2025) Dual-KEM combiner — **Code pillar** | Published Round 3/4 RMRS byte-size registry (`PUBLISHED_VALUE`), compact `n = 509` cyclic ring `F_2[X]/(X^509 - 1)` FO^⊥̸ KEM (`EXPERIMENTAL_TOY_RING_REFERENCE`, branchless mul, 31-bit repetition decoding correcting 15 errors/block, implicit rejection), `SHAKE256("SXPQ-DUAL-KEM-V2" \|\| ss_mlkem \|\| ss_hqc \|\| ct_mlkem \|\| ct_hqc \|\| H(ctx))`, `AtomicU8 SeqCst` Drop zeroization. |
| `wots_hash_sig.rs` | WOTS+ & 2-leaf Merkle tree (`NIST FIPS 205` `SLH-DSA` / `SP 800-208` / `RFC 8391`) — **Hash-only pillar** | Zero lattice/code assumptions (`SHA3-256` only), `w = 16`, `len1 = 64`, `len2 = 3`, `len = 67`, domain-separated 28-byte `ADRS` framing, `ct_eq` verification, `AtomicU8 SeqCst` Drop zeroization on `WotsSecretSeed`, 2-leaf Merkle auth-path verify & swap rejection. |
| `chacha20_poly1305.rs` | IETF RFC 8439 256-bit AEAD (`ChaCha20` + `Poly1305` mod `2^130 - 5`) | Constant-time 5×26-bit radix `Poly1305`, `ct_eq` tag check before decryption, exact RFC 8439 §2.5.2 & §2.8.2 KATs, `AtomicU8 SeqCst` Drop zeroization on `ChaCha20Key`, all-zero key rejection. |
| `pqc_envelope.rs` | RFC 10024 / NIST SP 800-227-style hybrid combiner + RFC 8784 PPK + Encrypt-then-MAC | Suites `SecP384r1MlKem1024`, `X25519MlKem768`, `MlKem1024Ppk256`, `MlKem768Ppk256`; fail-closed rejection of classical-only downgrades (`0x0017`, `0x001D`); RunuX `kcore::udp::checksum` (RFC 1071) header integrity; 64-slot `ReplayWindow`; `ct_eq` MAC verification; `Drop` zeroization on `DerivedKeys`. |
| `bin/runux_pqc_probe.rs` | Host verification & benchmark CLI | Emits deterministic JSON for `fips202-kat` and `bench-and-test` (12 adversarial checks + release timings). |

> **Note:** None of the pure-`core` Rust modules above are FIPS 140-3 validated; `hqc_code_kem.rs`'s `n = 509` ring KEM is tagged **`EXPERIMENTAL_TOY_RING_REFERENCE`** strictly for mathematical diversity testing (not production encryption). Regulated deployments must use audited libraries (OpenSSL 3.5+, BoringSSL, liboqs, or RustCrypto).


## Quantum Resistance Comparison (`SocrateAI-Scientific-QuantumComputing@6feeb17`)

Measured report: [`reports/pqc_qc_resistance_benchmark.json`](../reports/pqc_qc_resistance_benchmark.json).

| Primitive | Status | Quantum Attack Model / Anchor | Epistemic Tag |
| :--- | :--- | :--- | :--- |
| `RSA-2048` | `QUANTUM_BROKEN` | Wave 18 Zeckendorf-Regev: `14,400` logical qubits (`6.9689×` reduction vs `100,352` square tree); `-43.7904%` active multiplies; `3/3` blind subset-consensus LLL at `25%` corrupt shots. Cat-qubit (`arXiv:2610.37839v2`): `22,593` `LdpcCat` / `50,527` `LdpcElevator` physical qubits. Toy Shor reproduces `N = 35, 77, 143` (`3/3` broken). | `EXTRAPOLATED` / `VERIFIED_MATH` |
| `ECDLP-256` (`P-256` / `secp256k1`) | `QUANTUM_BROKEN` | Cat-qubit (`arXiv:2610.37839v2`): `29,588` `LdpcCat` / `66,714` `LdpcElevator` physical qubits; ANB-2023 baseline `126,260` physical qubits (`7.57 h`). | `EXTRAPOLATED` |
| `X25519 + ML-KEM-768` | `QUANTUM_RESISTANT` | NIST FIPS 203 Category 3 (`~165`-bit quantum / `~182`-bit classical Core-SVP published estimate; immune to Shor/Regev). | `OFFICIAL_POLICY` / `PUBLISHED_VALUE` |
| `SecP384r1 + ML-KEM-1024 + PPK-256` | `QUANTUM_RESISTANT_CNSA2` | NIST FIPS 203 Category 5 (`~232`-bit quantum / `~256`-bit classical Core-SVP published estimate) + `2^128` Grover floor from RFC 8784 PPK-256 (verified via exact state-vector Grover simulation `k_opt ≈ (π/4)√N`). | `OFFICIAL_POLICY` / `PUBLISHED_VALUE` |

## Reproducible Verification

```bash
cargo test --manifest-path patches/wave3/runux_kernel/Cargo.toml
cargo build --release --manifest-path patches/wave3/runux_kernel/Cargo.toml --bin runux-pqc-probe
PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest tests/test_pqc_runux_and_qc_resistance.py -v
```

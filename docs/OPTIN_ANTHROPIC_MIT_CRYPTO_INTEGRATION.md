# Opt-In MIT/CC0 Cryptographic Integration Guide (`anthropics/crypto-notes` × CryptoShield)

> **Epistemic & Licensing Scope:** All referenced upstream artifacts originate from
> [`anthropics/crypto-notes`](https://github.com/anthropics/crypto-notes) commit `a9d52cd`
> (December 22, 2026), dual-licensed under **MIT** or **CC0 1.0 Universal**. They remain
> **strictly opt-in** in SocrateAI CryptoShield and are **never enabled by default** in
> `patches/wave3/runux_kernel` (`#![no_std]` zero-unsafe Rust remains the default portable engine).

## 1. Verified Cross-Implementation Interoperability (FIPS 203 ML-KEM-768 & ML-KEM-1024)

CryptoShield pins deterministic cross-implementation vectors extracted from `000003-fast-mlkem-mldsa`
(`fastpq`, C11 + AVX2 assembly) in [`patches/wave3/runux_kernel/tests/fips203_fastpq_interop.rs`](../patches/wave3/runux_kernel/tests/fips203_fastpq_interop.rs)
and verifies them on every CI run:

- **ML-KEM-768:** 100% bit-for-bit match on `ek` (`SHA3-256 = a24e16d8...`), `dk`, `ct` (`e9a08246...`), valid `ss_ok` (`b83e7f23...`), and Fujisaki–Okamoto implicit-rejection `ss_bad` (`3816af13...`).
- **ML-KEM-1024:** 100% bit-for-bit match on `ek` (`61349e5c...`), `dk`, `ct` (`332ad969...`), valid `ss_ok` (`dde5bda1...`), and FO implicit-rejection `ss_bad` (`3cf76b5d...`).

## 2. Measured Performance vs Mandatory Security Guardrails (Dec 25, 2026 Linux x86-64)

| Upstream MIT/CC0 Module | Role in CryptoShield | Measured x86-64 Performance | ELF `float.py` / `cmov.py` Audit | Promotion Policy |
| --- | --- | --- | --- | --- |
| **CryptoShield RunuX (`mlkem_fips203.rs`, default)** | Portable `#![no_std]` zero-unsafe kernel PQC | `447.44 µs` / ML-KEM-768 decap | **`0` float, `0` memory-`cmov`** (25,330 instr) | **Default production baseline** |
| **`000003-fast-mlkem-mldsa` (`fastpq`)** | Opt-in AVX2/AVX-512/NEON FIPS 203/204/202 differential reference & accelerator | **`37.34 µs`** / ML-KEM-768 decap (**12.0× faster**); `mini_cirg.dudect` PASS (`t=0.5017`, cropped `1.6301 < 10.0`) | `0` float, **`2` memory-`cmov` FAIL** under Ubuntu `gcc -O2` (`generate87`, `message_state`) | **Opt-in / blocked from default** until target compiler clears `cmov.py` + Apple M2 GoFetch DMP / AMD Zen 5 DVFS caveats addressed |
| **`000002-fast-p521-p384` (`fastp`)** | Opt-in CNSA 2.0 interim P-384 / P-521 stopgap ECDH/ECDSA | **P-384:** `keygen 49.5k`, `sign 52.7k`, `ecdh 246.2k` cyc; **P-521:** `keygen 84.2k`, `sign 89.7k`, `ecdh 404.3k` cyc (`residue` PASS) | Intentional IEEE-754 FMA52 (`vfmadd231pd`) in public `open` paths + 8 `cmov` in `bench` | **Opt-in interim stopgap only** (requires `--accept` audit for public paths; never replaces hybrid ML-KEM) |
| **`000016-fast-hash-to-group-p384-p521`** | Opt-in 1-exponentiation RFC 9380-compatible hash-to-curve for P-384/P-521 | **1,226,230 test cases PASS** (0 wrong, max stack 5,944 B) | **`0` float, `0` memory-`cmov`** (139,899 instr) | **Cleared for opt-in C99 FFI integration** (CNSA 2.0 interim curve tooling) |

## 3. Reproducible Commands

```bash
# Offline / CI pinned FIPS 203 cross-implementation verification
python3 scripts/optin_anthropic_crypto_interop.py --verify-pinned

# Live differential + mini_cirg.dudect against a local anthropics/crypto-notes clone
python3 scripts/optin_anthropic_crypto_interop.py \
  --crypto-notes-dir /path/to/anthropics/crypto-notes \
  --receipt-out /tmp/optin_interop_receipt.json
```

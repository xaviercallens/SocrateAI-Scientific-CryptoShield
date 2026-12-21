#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! RunuX Cryptographic Policy & RFC 8784 PPK Guard Crate (`v0.3.0-wave3`).
//!
//! Integrates with `xaviercallens/runux` (`7e60f35`) and `xaviercallens/rust-linux-mini-kernel`:
//! - `runux_kcore`: Verified pure-`core`, zero-alloc, zero-unsafe RunuX primitives (`Bitmap`, `LogRing`, `Queue`, `udp`) + L2/L3/L4 RFC 1071 checksum-verified frame guards.
//! - `fips202`: Pure-`core` NIST FIPS 202 (`Keccak-f[1600]`, `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`).
//! - `mlkem_fips203`: Pure-`core` reference NIST FIPS 203 (`ML-KEM-768`, `ML-KEM-1024`) — Lattice pillar.
//! - `hqc_code_kem`: Pure-`core` HQC parameter registry, toy `n=509` ring FO-KEM & NIST SP 800-227 dual-KEM combiner — Code pillar.
//! - `wots_hash_sig`: Pure-`core` WOTS+ & 2-leaf Merkle tree (`FIPS 205` / `SP 800-208` / `RFC 8391`) — Hash-only pillar.
//! - `chacha20_poly1305`: Pure-`core` RFC 8439 256-bit AEAD (`ChaCha20` + `Poly1305`, exact §2.8.2 KAT).
//! - `pqc_envelope`: RFC 10024 / NIST SP 800-227 hybrid combiner + RFC 8784 PPK + RunuX checksummed envelope.
//! - `pp26_4956_ebpf_guard`: Wire-level TLS 1.3 (incl. HRR) & IKEv2 filter + post-decrypt IKE_AUTH validator.
//! - `esp_rfc8784_ppk`: Fail-closed RFC 8784 PPK keyring (`AtomicU8` SeqCst Drop zeroize), `ct_eq` & ESP SA guard.

pub mod chacha20_poly1305;
pub mod esp_rfc8784_ppk;
pub mod fips202;
pub mod hqc_code_kem;
pub mod mlkem_fips203;
pub mod pp26_4956_ebpf_guard;
pub mod pqc_envelope;
pub mod runux_kcore;
pub mod wots_hash_sig;

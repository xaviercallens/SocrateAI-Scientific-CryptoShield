#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! RunuX Cryptographic Policy & RFC 8784 PPK Guard Crate (`v0.3.0-wave3`).
//!
//! Integrates with `xaviercallens/runux` (`7e60f35`) and `xaviercallens/rust-linux-mini-kernel`:
//! - `runux_kcore`: Verified pure-`core`, zero-alloc, zero-unsafe RunuX primitives (`Bitmap`, `LogRing`, `Queue`, `udp`) + L2/L3/L4 RFC 1071 checksum-verified frame guards.
//! - `fips202`: Pure-`core` NIST FIPS 202 (`Keccak-f[1600]`, `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`).
//! - `mlkem_fips203`: Pure-`core` reference NIST FIPS 203 (`ML-KEM-768`, `ML-KEM-1024`).
//! - `pqc_envelope`: RFC 10024 / NIST SP 800-227 hybrid combiner + RFC 8784 PPK + RunuX checksummed envelope.
//! - `pp26_4956_ebpf_guard`: Wire-level TLS 1.3 (incl. HRR) & IKEv2 filter + post-decrypt IKE_AUTH validator.
//! - `esp_rfc8784_ppk`: Fail-closed RFC 8784 PPK keyring (`AtomicU8` SeqCst Drop zeroize), `ct_eq` & ESP SA guard.

pub mod esp_rfc8784_ppk;
pub mod fips202;
pub mod mlkem_fips203;
pub mod pp26_4956_ebpf_guard;
pub mod pqc_envelope;
pub mod runux_kcore;

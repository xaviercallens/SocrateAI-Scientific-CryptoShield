#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! RunuX Cryptographic Policy & RFC 8784 PPK Guard Crate (`v0.3.0-wave3`).
//!
//! Integrates with `xaviercallens/runux` (`7e60f35`) and `xaviercallens/rust-linux-mini-kernel`:
//! - `runux_kcore`: Verified pure-`core`, zero-alloc, zero-unsafe RunuX primitives (`Bitmap`, `LogRing`, `Queue`, `udp`) + L2/L3/L4 RFC 1071 checksum-verified frame guards.
//! - `pp26_4956_ebpf_guard`: Wire-level TLS 1.3 (incl. HRR) & IKEv2 filter + post-decrypt IKE_AUTH validator.
//! - `esp_rfc8784_ppk`: Fail-closed RFC 8784 PPK keyring (`AtomicU8` SeqCst Drop zeroize), `ct_eq` & ESP SA guard.

pub mod esp_rfc8784_ppk;
pub mod pp26_4956_ebpf_guard;
pub mod runux_kcore;

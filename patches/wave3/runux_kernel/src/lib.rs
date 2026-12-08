#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! RunuX Cryptographic Policy & RFC 8784 PPK Guard Crate (`v0.3.0-wave3`).
//!
//! Integrates with `xaviercallens/rust-linux-mini-kernel`:
//! - `pp26_4956_ebpf_guard`: Wire-level TLS 1.3 (incl. HRR) & IKEv2 filter + post-decrypt IKE_AUTH validator.
//! - `esp_rfc8784_ppk`: Fail-closed RFC 8784 PPK keyring (`AtomicU8` SeqCst Drop zeroize), `ct_eq` & ESP SA guard.

pub mod esp_rfc8784_ppk;
pub mod pp26_4956_ebpf_guard;

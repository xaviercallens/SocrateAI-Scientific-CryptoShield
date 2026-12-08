//! RunuX `esp4`/`esp6` & `security_keyring` Extension — Fail-Closed RFC 8784 PPK Enforcement.
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`:
//! - Variable-length PPK support (`32..=128` bytes, never silently truncating Base64/long PPKs).
//! - Constant-time byte comparison (`ct_eq`) wired into `PpkSecret::verify_ppk_id`.
//! - Compiler-resistant Drop zeroization via `[AtomicU8; N]` (`Ordering::SeqCst`) + `compiler_fence(SeqCst)`.
//! - RFC 4303 §2.1 reserved SPI (`< 256`) rejection on `EspChildSa::install`.

use core::hint::black_box;
use core::sync::atomic::{compiler_fence, AtomicU8, Ordering};

pub const MIN_PPK_LEN: usize = 32;  // 256-bit symmetric floor
pub const MAX_PPK_LEN: usize = 128; // Supports 256-bit..1024-bit raw or Base64 RFC 8784 PPKs
pub const MIN_VALID_ESP_SPI: u32 = 256; // RFC 4303 §2.1: SPIs 0..255 are reserved

/// Constant-time byte-slice equality (XOR accumulator with black_box compiler barrier).
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    black_box(diff) == 0
}

/// Constant-time check that a secret buffer is NOT all-zero across its ENTIRE length.
#[inline(never)]
pub fn ct_is_nonzero(buf: &[u8]) -> bool {
    let mut acc: u8 = 0;
    let mut i = 0;
    while i < buf.len() {
        acc |= buf[i];
        i += 1;
    }
    black_box(acc) != 0
}

/// Zero-unsafe, LLVM dead-store-elimination-resistant zeroization via AtomicU8 SeqCst + compiler_fence.
#[inline(never)]
pub fn zeroize_atomic_buf(buf: &[AtomicU8]) {
    let mut i = 0;
    while i < buf.len() {
        buf[i].store(0, Ordering::SeqCst);
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpkError {
    PpkTooShort,
    PpkTooLong,
    PpkAllZero,
    PpkRequiredByPolicy,
    PpkIdMismatch,
    ReservedSpi,
}

/// Zeroize-on-Drop variable-length (32..=128 byte) RFC 8784 PPK holder for RunuX `security_keyring`.
pub struct PpkSecret {
    bytes: [AtomicU8; MAX_PPK_LEN],
    len: usize,
    ppk_id: [u8; 64],
    ppk_id_len: usize,
}

impl PpkSecret {
    pub fn from_slice(src: &[u8], ppk_id: &[u8]) -> Result<Self, PpkError> {
        if src.len() < MIN_PPK_LEN {
            return Err(PpkError::PpkTooShort);
        }
        if src.len() > MAX_PPK_LEN {
            return Err(PpkError::PpkTooLong);
        }
        if ppk_id.is_empty() || ppk_id.len() > 64 {
            return Err(PpkError::PpkIdMismatch);
        }
        if !ct_is_nonzero(src) {
            return Err(PpkError::PpkAllZero);
        }
        let bytes = [const { AtomicU8::new(0) }; MAX_PPK_LEN];
        let mut i = 0;
        while i < src.len() {
            bytes[i].store(src[i], Ordering::Relaxed);
            i += 1;
        }
        let mut id_buf = [0u8; 64];
        id_buf[..ppk_id.len()].copy_from_slice(ppk_id);
        Ok(Self {
            bytes,
            len: src.len(),
            ppk_id: id_buf,
            ppk_id_len: ppk_id.len(),
        })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Constant-time PPK_ID verification prior to RFC 8784 SK_d/SK_pi/SK_pr derivation.
    pub fn verify_ppk_id(&self, received_id: &[u8]) -> Result<(), PpkError> {
        if ct_eq(&self.ppk_id[..self.ppk_id_len], received_id) {
            Ok(())
        } else {
            Err(PpkError::PpkIdMismatch)
        }
    }

    /// Copy the full secret into a caller-provided stack buffer (returns copied length).
    pub fn copy_to(&self, dst: &mut [u8]) -> Result<usize, PpkError> {
        if dst.len() < self.len {
            return Err(PpkError::PpkTooLong);
        }
        let mut i = 0;
        while i < self.len {
            dst[i] = self.bytes[i].load(Ordering::Relaxed);
            i += 1;
        }
        Ok(self.len)
    }
}

impl Drop for PpkSecret {
    fn drop(&mut self) {
        zeroize_atomic_buf(&self.bytes);
        self.len = 0;
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XfrmPpkPolicy {
    Advisory = 0,
    RequirePpk256 = 1,
}

/// Fail-closed ESP Child SA descriptor verifying RFC 8784 PPK mixing & RFC 4303 SPI validity.
pub struct EspChildSa {
    pub spi: u32,
    pub ppk_mixed: bool,
    aead_key: [AtomicU8; 32],
}

impl EspChildSa {
    pub fn install(
        spi: u32,
        aead_key: &[u8; 32],
        ppk_mixed: bool,
        policy: XfrmPpkPolicy,
    ) -> Result<Self, PpkError> {
        if spi < MIN_VALID_ESP_SPI {
            return Err(PpkError::ReservedSpi);
        }
        if matches!(policy, XfrmPpkPolicy::RequirePpk256) && !ppk_mixed {
            return Err(PpkError::PpkRequiredByPolicy);
        }
        if !ct_is_nonzero(aead_key) {
            return Err(PpkError::PpkAllZero);
        }
        let key_buf = [const { AtomicU8::new(0) }; 32];
        let mut i = 0;
        while i < 32 {
            key_buf[i].store(aead_key[i], Ordering::Relaxed);
            i += 1;
        }
        Ok(Self { spi, ppk_mixed, aead_key: key_buf })
    }

    pub fn key_len(&self) -> usize {
        self.aead_key.len()
    }
}

impl Drop for EspChildSa {
    fn drop(&mut self) {
        zeroize_atomic_buf(&self.aead_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variable_length_ppk_ct_eq_zeroize_and_reserved_spi() {
        assert_eq!(PpkSecret::from_slice(&[1u8; 16], b"id").err(), Some(PpkError::PpkTooShort));
        assert_eq!(PpkSecret::from_slice(&[1u8; 129], b"id").err(), Some(PpkError::PpkTooLong));
        assert_eq!(PpkSecret::from_slice(&[0u8; 32], b"id").err(), Some(PpkError::PpkAllZero));

        // 48-byte PPK with 32 leading zeros MUST be accepted without truncation!
        let mut long_ppk = [0u8; 48];
        long_ppk[47] = 0x5A;
        let sec = PpkSecret::from_slice(&long_ppk, b"site-ab").unwrap();
        assert_eq!(sec.len(), 48);
        assert!(sec.verify_ppk_id(b"site-ab").is_ok());
        assert_eq!(sec.verify_ppk_id(b"site-ac").err(), Some(PpkError::PpkIdMismatch));

        let key = [0xAAu8; 32];
        assert_eq!(EspChildSa::install(0, &key, true, XfrmPpkPolicy::RequirePpk256).err(), Some(PpkError::ReservedSpi));
        assert_eq!(EspChildSa::install(0x1234, &key, false, XfrmPpkPolicy::RequirePpk256).err(), Some(PpkError::PpkRequiredByPolicy));
        let sa = EspChildSa::install(0x1234, &key, true, XfrmPpkPolicy::RequirePpk256).unwrap();
        assert_eq!(sa.key_len(), 32);

        let buf = [AtomicU8::new(0xFF), AtomicU8::new(0xAA)];
        zeroize_atomic_buf(&buf);
        assert_eq!(buf[0].load(Ordering::SeqCst), 0);
        assert_eq!(buf[1].load(Ordering::SeqCst), 0);
    }
}

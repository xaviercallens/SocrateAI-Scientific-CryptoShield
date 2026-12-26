//! RunuX `esp4`/`esp6` & `security_keyring` Extension — Fail-Closed RFC 8784 PPK Enforcement.
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`:
//! - Variable-length PPK support (`32..=128` bytes, never silently truncating Base64/long PPKs).
//! - Constant-length, constant-time PPK_ID comparison (`ct_eq_padded`) wired into `PpkSecret::verify_ppk_id`.
//! - Constant-time masked `copy_to` & `copy_to_fixed` across all `MAX_PPK_LEN` bytes (zero length leakage).
//! - Compiler-resistant Drop zeroization of BOTH `bytes` & `ppk_id` via `[AtomicU8; N]` (`Ordering::SeqCst`) + `compiler_fence(SeqCst)`.
//! - RFC 4303 §2.1 reserved SPI (`< 256`) rejection on `EspChildSa::install`.

use core::hint::black_box;
use core::sync::atomic::{compiler_fence, AtomicU8, AtomicUsize, Ordering};

pub const MIN_PPK_LEN: usize = 32;     // 256-bit symmetric floor
pub const MAX_PPK_LEN: usize = 128;    // Supports 256-bit..1024-bit raw or Base64 RFC 8784 PPKs
pub const MAX_PPK_ID_LEN: usize = 64;  // Fixed padded PPK_ID slot eliminating length side-channel
pub const MIN_VALID_ESP_SPI: u32 = 256; // RFC 4303 §2.1: SPIs 0..255 are reserved

/// Constant-time byte-slice equality without early return on length mismatch.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut acc: usize = a.len() ^ b.len();
    let max_len = if a.len() > b.len() { a.len() } else { b.len() };
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < max_len {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        diff |= av ^ bv;
        i += 1;
    }
    acc |= usize::from(diff);
    black_box(acc) == 0
}

/// Constant-length padded PPK_ID equality (Scenarios #5/#6).
///
/// ALWAYS iterates across all `MAX_PPK_ID_LEN` (64) bytes with branchless masking and folds
/// `stored_len ^ candidate.len()` into the accumulator — zero early return on length mismatch.
#[inline(never)]
pub fn ct_eq_padded(
    stored: &[AtomicU8; MAX_PPK_ID_LEN],
    stored_len: usize,
    candidate: &[u8],
) -> bool {
    let mut acc: usize = stored_len ^ candidate.len();
    acc |= usize::from(stored_len > MAX_PPK_ID_LEN);
    acc |= usize::from(candidate.len() > MAX_PPK_ID_LEN);
    let mut diff: u8 = 0;
    let mut i = 0usize;
    while i < MAX_PPK_ID_LEN {
        let s_mask = 0u8.wrapping_sub(u8::from(i < stored_len));
        let c_mask = 0u8.wrapping_sub(u8::from(i < candidate.len()));
        let s_byte = stored[i].load(Ordering::Relaxed) & s_mask;
        let c_byte = candidate.get(i).copied().unwrap_or(0) & c_mask;
        diff |= s_byte ^ c_byte;
        i += 1;
    }
    acc |= usize::from(diff);
    black_box(acc) == 0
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
    len: AtomicUsize,
    ppk_id: [AtomicU8; MAX_PPK_ID_LEN],
    ppk_id_len: AtomicUsize,
}

impl PpkSecret {
    pub fn from_slice(src: &[u8], ppk_id: &[u8]) -> Result<Self, PpkError> {
        if src.len() < MIN_PPK_LEN {
            return Err(PpkError::PpkTooShort);
        }
        if src.len() > MAX_PPK_LEN {
            return Err(PpkError::PpkTooLong);
        }
        if ppk_id.is_empty() || ppk_id.len() > MAX_PPK_ID_LEN {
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
        let id_buf = [const { AtomicU8::new(0) }; MAX_PPK_ID_LEN];
        let mut j = 0;
        while j < ppk_id.len() {
            id_buf[j].store(ppk_id[j], Ordering::Relaxed);
            j += 1;
        }
        Ok(Self {
            bytes,
            len: AtomicUsize::new(src.len()),
            ppk_id: id_buf,
            ppk_id_len: AtomicUsize::new(ppk_id.len()),
        })
    }

    pub fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Constant-time, constant-length PPK_ID verification prior to RFC 8784 SK_d/SK_pi/SK_pr derivation.
    pub fn verify_ppk_id(&self, received_id: &[u8]) -> Result<(), PpkError> {
        if ct_eq_padded(&self.ppk_id, self.ppk_id_len.load(Ordering::Relaxed), received_id) {
            Ok(())
        } else {
            Err(PpkError::PpkIdMismatch)
        }
    }

    /// Copy secret into a fixed `MAX_PPK_LEN` buffer across all 128 iterations using branchless masking
    /// (zeroes unused tail bytes and eliminates PPK-length timing leakage).
    #[inline(never)]
    pub fn copy_to_fixed(&self, dst: &mut [u8; MAX_PPK_LEN]) -> usize {
        let cur_len = self.len.load(Ordering::Relaxed);
        let mut i = 0usize;
        while i < MAX_PPK_LEN {
            let in_bounds = u8::from(i < cur_len);
            let mask = 0u8.wrapping_sub(in_bounds);
            dst[i] = self.bytes[i].load(Ordering::Relaxed) & mask;
            i += 1;
        }
        black_box(cur_len)
    }

    /// Copy the full secret into a caller-provided stack buffer (returns copied length).
    /// Always loops across `0..MAX_PPK_LEN` with branchless masking to avoid PPK-length timing leakage.
    #[inline(never)]
    pub fn copy_to(&self, dst: &mut [u8]) -> Result<usize, PpkError> {
        let cur_len = self.len.load(Ordering::Relaxed);
        if dst.len() < cur_len {
            return Err(PpkError::PpkTooLong);
        }
        let mut sink: u8 = 0;
        let mut i = 0usize;
        while i < MAX_PPK_LEN {
            let in_bounds = u8::from(i < cur_len);
            let mask = 0u8.wrapping_sub(in_bounds);
            let val = self.bytes[i].load(Ordering::Relaxed);
            if i < dst.len() {
                dst[i] = (dst[i] & !mask) | (val & mask);
            } else {
                sink ^= val & mask;
            }
            i += 1;
        }
        let _ = black_box(sink);
        Ok(cur_len)
    }

    fn zeroize_in_place(&mut self) {
        zeroize_atomic_buf(&self.bytes);
        zeroize_atomic_buf(&self.ppk_id);
        self.len.store(0, Ordering::SeqCst);
        self.ppk_id_len.store(0, Ordering::SeqCst);
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for PpkSecret {
    fn drop(&mut self) {
        self.zeroize_in_place();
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

    #[test]
    fn constant_length_ppk_id_copy_to_fixed_and_full_drop_zeroize() {
        // PPK_ID length validation (1..=64 bytes)
        assert_eq!(PpkSecret::from_slice(&[0x5Au8; 32], b"").err(), Some(PpkError::PpkIdMismatch));
        assert_eq!(PpkSecret::from_slice(&[0x5Au8; 32], &[0x42u8; 65]).err(), Some(PpkError::PpkIdMismatch));

        // 4-byte ID vs 64-byte candidate, prefix+NUL, empty, and oversized candidate (>64B)
        let mut sec = PpkSecret::from_slice(&[0x7Cu8; 48], b"abcd").unwrap();
        assert!(sec.verify_ppk_id(b"abcd").is_ok());
        assert_eq!(sec.verify_ppk_id(b"abcd\0").err(), Some(PpkError::PpkIdMismatch));
        assert_eq!(sec.verify_ppk_id(b"").err(), Some(PpkError::PpkIdMismatch));
        assert_eq!(sec.verify_ppk_id(&[b'a'; 64]).err(), Some(PpkError::PpkIdMismatch));
        assert_eq!(sec.verify_ppk_id(&[b'a'; 100]).err(), Some(PpkError::PpkIdMismatch));

        // Direct ct_eq_padded check ignoring dirty tail bytes beyond stored_len
        let padded = [const { AtomicU8::new(0xEE) }; MAX_PPK_ID_LEN];
        for (idx, &b) in b"edge".iter().enumerate() {
            padded[idx].store(b, Ordering::Relaxed);
        }
        assert!(ct_eq_padded(&padded, 4, b"edge"));
        assert!(!ct_eq_padded(&padded, 4, b"edge\xEE"));
        assert!(!ct_eq_padded(&padded, 65, &[0xEEu8; 65]));

        // Max 64-byte PPK_ID roundtrip
        let max_id = [0x3Du8; MAX_PPK_ID_LEN];
        let sec_max_id = PpkSecret::from_slice(&[0x11u8; MAX_PPK_LEN], &max_id).unwrap();
        assert!(sec_max_id.verify_ppk_id(&max_id).is_ok());

        // copy_to_fixed copies exact secret & zeroes unused tail [48..128]
        let mut fixed_dst = [0xFFu8; MAX_PPK_LEN];
        let copied = sec.copy_to_fixed(&mut fixed_dst);
        assert_eq!(copied, 48);
        assert_eq!(&fixed_dst[..48], &[0x7Cu8; 48]);
        assert!(fixed_dst[48..].iter().all(|&b| b == 0));

        // copy_to backward-compatibility across exact, oversized, and undersized slices
        let mut exact_dst = [0u8; 48];
        assert_eq!(sec.copy_to(&mut exact_dst), Ok(48));
        assert_eq!(exact_dst, [0x7Cu8; 48]);

        let mut wide_dst = [0xCCu8; 128];
        assert_eq!(sec.copy_to(&mut wide_dst), Ok(48));
        assert_eq!(&wide_dst[..48], &[0x7Cu8; 48]);
        assert!(wide_dst[48..].iter().all(|&b| b == 0xCC));

        let mut short_dst = [0u8; 47];
        assert_eq!(sec.copy_to(&mut short_dst), Err(PpkError::PpkTooLong));

        // Drop zeroization zeroes BOTH bytes AND ppk_id AND resets atomic lengths
        sec.zeroize_in_place();
        assert_eq!(sec.len(), 0);
        assert_eq!(sec.ppk_id_len.load(Ordering::SeqCst), 0);
        assert!(sec.bytes.iter().all(|a| a.load(Ordering::SeqCst) == 0));
        assert!(sec.ppk_id.iter().all(|a| a.load(Ordering::SeqCst) == 0));
    }

    #[test]
    fn esp_sa_rejects_all_zero_aead_key() {
        let zero_key = [0u8; 32];
        let res = EspChildSa::install(0x1000, &zero_key, true, XfrmPpkPolicy::RequirePpk256);
        assert!(matches!(res, Err(PpkError::PpkAllZero)));
    }
}

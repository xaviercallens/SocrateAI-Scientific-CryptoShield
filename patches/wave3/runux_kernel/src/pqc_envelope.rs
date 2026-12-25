//! Standardized Post-Quantum Authenticated Encryption Envelope integrated with RunuX `kcore`.
//!
//! Strictly `#![no_std]`, zero-`alloc`, `#![forbid(unsafe_code)]`, zero external dependencies.
//! Combines:
//! - **FIPS 203 (`ML-KEM-768` / `ML-KEM-1024`)** post-quantum key encapsulation (`crate::mlkem_fips203`)
//! - **RFC 10024 / NIST SP 800-227-style Hybrid Combiner** via **FIPS 202 `SHAKE256`** (`crate::fips202`)
//! - **RFC 8784** symmetric Pre-Shared Post-Quantum Key (`PPK`, 32..=128 bytes) defense-in-depth
//! - **Encrypt-then-MAC**: `SHAKE256` counter-mode stream XOR + 32-byte keyed `SHA3-256` tag (`ct_eq`)
//! - **RunuX `kcore::udp::checksum`** (RFC 1071) header integrity & replay-window protection
//! - **`AtomicU8` (`SeqCst`) Drop zeroization** on derived session keys (`crate::esp_rfc8784_ppk`)
//!
//! Epistemic tag: `EXPERIMENTAL_REFERENCE_CRYPTO / OFFICIAL_POLICY`.
//! Security notice: Do NOT use as a FIPS 140-3 validated module; production deployments should
//! pair this envelope policy with audited OpenSSL 3.5+ / BoringSSL / liboqs / RustCrypto `ml-kem`.

use crate::esp_rfc8784_ppk::{ct_eq, ct_is_nonzero, zeroize_atomic_buf, PpkSecret};
use crate::fips202::{keyed_sha3_256_mac, sha3_256, Sponge};
use crate::mlkem_fips203::{
    mlkem1024, mlkem768, MlKemError, MLKEM1024_CT_LEN, MLKEM1024_DK_LEN, MLKEM1024_EK_LEN,
    MLKEM768_CT_LEN, MLKEM768_DK_LEN, MLKEM768_EK_LEN,
};
use crate::runux_kcore::udp::checksum;
use core::sync::atomic::{AtomicU8, Ordering};

pub const ENVELOPE_MAGIC: [u8; 4] = *b"SXPQ";
pub const ENVELOPE_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 32; // magic(4) + ver(1) + flags(1) + suite(2) + epoch(8) + nonce(12) + ct_len(2) + hdr_csum(2)
pub const TAG_LEN: usize = 32;
pub const MAX_ENVELOPE_PAYLOAD: usize = 4096;
pub const NONCE_LEN: usize = 12;

/// Standardized post-quantum and hybrid KEM suite identifiers.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqcSuite {
    /// CNSA 2.0 / RFC 10024 / NSA PP-26-4956 hybrid (`SecP384r1 + ML-KEM-1024`).
    SecP384r1MlKem1024 = 0x0201,
    /// IETF RFC 10024 hybrid (`X25519 + ML-KEM-768`).
    X25519MlKem768 = 0x0202,
    /// Pure FIPS 203 Category 5 + RFC 8784 symmetric PPK-256 HNDL hedge.
    MlKem1024Ppk256 = 0x0203,
    /// Pure FIPS 203 Category 3 + RFC 8784 symmetric PPK-256 HNDL hedge.
    MlKem768Ppk256 = 0x0204,
}

impl PqcSuite {
    pub fn from_wire_id(id: u16) -> Result<Self, PqcError> {
        match id {
            0x0201 => Ok(Self::SecP384r1MlKem1024),
            0x0202 => Ok(Self::X25519MlKem768),
            0x0203 => Ok(Self::MlKem1024Ppk256),
            0x0204 => Ok(Self::MlKem768Ppk256),
            // Explicitly reject classical-only groups (P-256, P-384, X25519) fail-closed.
            0x0017 | 0x0018 | 0x0019 | 0x001D | 0x001E => Err(PqcError::ClassicalDowngradeRejected),
            _ => Err(PqcError::UnsupportedSuite),
        }
    }

    pub fn is_category_5(self) -> bool {
        matches!(self, Self::SecP384r1MlKem1024 | Self::MlKem1024Ppk256)
    }

    pub fn requires_ppk(self) -> bool {
        matches!(self, Self::MlKem1024Ppk256 | Self::MlKem768Ppk256)
    }

    pub fn kem_ct_len(self) -> usize {
        if self.is_category_5() {
            MLKEM1024_CT_LEN
        } else {
            MLKEM768_CT_LEN
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqcError {
    ClassicalDowngradeRejected,
    UnsupportedSuite,
    InvalidHeader,
    HeaderChecksumMismatch,
    AuthenticationFailed,
    ReplayDetected,
    MissingRequiredPpk,
    ZeroSecretRejected,
    BufferTooSmall,
    KemError(MlKemError),
}

impl From<MlKemError> for PqcError {
    fn from(e: MlKemError) -> Self {
        Self::KemError(e)
    }
}

/// Zeroize-on-Drop derived symmetric encryption + MAC keys.
pub struct DerivedKeys {
    enc_key: [AtomicU8; 32],
    mac_key: [AtomicU8; 32],
}

impl DerivedKeys {
    fn from_raw(enc: &[u8; 32], mac: &[u8; 32]) -> Self {
        Self {
            enc_key: core::array::from_fn(|i| AtomicU8::new(enc[i])),
            mac_key: core::array::from_fn(|i| AtomicU8::new(mac[i])),
        }
    }

    pub fn enc_bytes(&self) -> [u8; 32] {
        core::array::from_fn(|i| self.enc_key[i].load(Ordering::Relaxed))
    }

    pub fn mac_bytes(&self) -> [u8; 32] {
        core::array::from_fn(|i| self.mac_key[i].load(Ordering::Relaxed))
    }
}

impl Drop for DerivedKeys {
    fn drop(&mut self) {
        zeroize_atomic_buf(&self.enc_key);
        zeroize_atomic_buf(&self.mac_key);
    }
}

/// RFC 10024 / NIST SP 800-227 domain-separated hybrid key combiner via FIPS 202 `SHAKE256`.
///
/// Binds suite ID, PQ shared secret, PQ ciphertext, optional classical shared secret,
/// optional RFC 8784 PPK, epoch, nonce, and AAD hash into independent 256-bit enc & mac keys.
pub fn combine_hybrid_keys(
    suite: PqcSuite,
    ss_pq: &[u8; 32],
    ct_pq: &[u8],
    classical_ss: Option<&[u8]>,
    ppk: Option<&PpkSecret>,
    epoch: u64,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> Result<DerivedKeys, PqcError> {
    if !ct_is_nonzero(ss_pq) {
        return Err(PqcError::ZeroSecretRejected);
    }
    if suite.requires_ppk() && ppk.is_none() {
        return Err(PqcError::MissingRequiredPpk);
    }
    if let Some(css) = classical_ss {
        if css.is_empty() || !ct_is_nonzero(css) {
            return Err(PqcError::ZeroSecretRejected);
        }
    }

    let mut xof = Sponge::shake256();
    xof.absorb(b"SOCRATE-RUNUX-PQC-HYBRID-COMBINER-V1");
    xof.absorb(&(suite as u16).to_be_bytes());
    xof.absorb(ss_pq);
    xof.absorb(&(ct_pq.len() as u32).to_be_bytes());
    xof.absorb(ct_pq);
    match classical_ss {
        Some(css) => {
            xof.absorb(&[1]);
            xof.absorb(&(css.len() as u32).to_be_bytes());
            xof.absorb(css);
        }
        None => xof.absorb(&[0]),
    }
    match ppk {
        Some(p) => {
            xof.absorb(&[1]);
            let mut ppk_buf = [0u8; 128];
            let n = p.copy_to_fixed(&mut ppk_buf);
            xof.absorb(&(n as u32).to_be_bytes());
            xof.absorb(&ppk_buf[..n]);
            for b in ppk_buf.iter_mut() {
                *b = core::hint::black_box(0);
            }
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
        }
        None => xof.absorb(&[0]),
    }
    xof.absorb(&epoch.to_be_bytes());
    xof.absorb(nonce);
    let aad_hash = sha3_256(aad);
    xof.absorb(&aad_hash);

    let mut enc = [0u8; 32];
    let mut mac = [0u8; 32];
    xof.squeeze(&mut enc);
    xof.squeeze(&mut mac);
    xof.zeroize();

    let keys = DerivedKeys::from_raw(&enc, &mac);
    for b in enc.iter_mut().chain(mac.iter_mut()) {
        *b = core::hint::black_box(0);
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    Ok(keys)
}

/// Apply `SHAKE256` counter-mode keystream XOR to `buf` (in-place symmetric transform).
fn shake256_xor_stream(enc_key: &[u8; 32], nonce: &[u8; NONCE_LEN], buf: &mut [u8]) {
    let mut xof = Sponge::shake256();
    xof.absorb(b"SOCRATE-RUNUX-PQC-STREAM-V1");
    xof.absorb(enc_key);
    xof.absorb(nonce);
    let mut block = [0u8; 64];
    let mut offset = 0usize;
    while offset < buf.len() {
        let take = core::cmp::min(64, buf.len() - offset);
        xof.squeeze(&mut block[..take]);
        let mut i = 0usize;
        while i < take {
            buf[offset + i] ^= block[i];
            i += 1;
        }
        offset += take;
    }
    for b in block.iter_mut() {
        *b = core::hint::black_box(0);
    }
    xof.zeroize();
}

/// Encode the canonical 32-byte envelope header with a RunuX `kcore::udp::checksum` (RFC 1071).
pub fn encode_header(
    suite: PqcSuite,
    epoch: u64,
    nonce: &[u8; NONCE_LEN],
    ct_len: u16,
    has_ppk: bool,
) -> [u8; HEADER_LEN] {
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0..4].copy_from_slice(&ENVELOPE_MAGIC);
    hdr[4] = ENVELOPE_VERSION;
    hdr[5] = u8::from(has_ppk);
    hdr[6..8].copy_from_slice(&(suite as u16).to_be_bytes());
    hdr[8..16].copy_from_slice(&epoch.to_be_bytes());
    hdr[16..28].copy_from_slice(nonce);
    hdr[28..30].copy_from_slice(&ct_len.to_be_bytes());
    let csum = checksum(&hdr[0..30]);
    hdr[30..32].copy_from_slice(&csum.to_be_bytes());
    hdr
}

/// Verify and decode the canonical 32-byte envelope header (rejects classical downgrades & bad checksums).
pub fn decode_header(hdr: &[u8]) -> Result<(PqcSuite, bool, u64, [u8; NONCE_LEN], usize), PqcError> {
    if hdr.len() < HEADER_LEN || hdr[0..4] != ENVELOPE_MAGIC || hdr[4] != ENVELOPE_VERSION {
        return Err(PqcError::InvalidHeader);
    }
    let expected = u16::from_be_bytes([hdr[30], hdr[31]]);
    let actual = checksum(&hdr[0..30]);
    if actual != expected {
        return Err(PqcError::HeaderChecksumMismatch);
    }
    let suite = PqcSuite::from_wire_id(u16::from_be_bytes([hdr[6], hdr[7]]))?;
    let has_ppk = (hdr[5] & 1) != 0;
    if suite.requires_ppk() && !has_ppk {
        return Err(PqcError::MissingRequiredPpk);
    }
    let mut ep = [0u8; 8];
    ep.copy_from_slice(&hdr[8..16]);
    let epoch = u64::from_be_bytes(ep);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&hdr[16..28]);
    let ct_len = usize::from(u16::from_be_bytes([hdr[28], hdr[29]]));
    if ct_len > MAX_ENVELOPE_PAYLOAD {
        return Err(PqcError::InvalidHeader);
    }
    Ok((suite, has_ppk, epoch, nonce, ct_len))
}

/// Monotonic 64-slot anti-replay window for PQC envelope epochs.
pub struct ReplayWindow {
    highest: u64,
    initialized: bool,
    bitmap: u64,
}

impl ReplayWindow {
    pub const fn new() -> Self {
        Self {
            highest: 0,
            initialized: false,
            bitmap: 0,
        }
    }

    pub fn check_and_record(&mut self, epoch: u64) -> Result<(), PqcError> {
        if !self.initialized {
            self.initialized = true;
            self.highest = epoch;
            self.bitmap = 1;
            return Ok(());
        }
        if epoch > self.highest {
            let diff = epoch - self.highest;
            self.bitmap = if diff >= 64 { 1 } else { (self.bitmap << diff) | 1 };
            self.highest = epoch;
            Ok(())
        } else {
            let diff = self.highest - epoch;
            if diff >= 64 {
                return Err(PqcError::ReplayDetected);
            }
            let bit = 1u64 << diff;
            if (self.bitmap & bit) != 0 {
                return Err(PqcError::ReplayDetected);
            }
            self.bitmap |= bit;
            Ok(())
        }
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

/// Seal `plaintext` into `out` (`HEADER_LEN + kem_ct_len + plaintext.len() + TAG_LEN`)
/// using real FIPS 203 ML-KEM encapsulation + RFC 10024-style combiner + Encrypt-then-MAC.
#[allow(clippy::too_many_arguments)]
pub fn seal_envelope(
    suite: PqcSuite,
    ek: &[u8],
    kem_randomness: &[u8; 32],
    classical_ss: Option<&[u8]>,
    ppk: Option<&PpkSecret>,
    epoch: u64,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, PqcError> {
    if plaintext.len() > MAX_ENVELOPE_PAYLOAD {
        return Err(PqcError::BufferTooSmall);
    }
    let kem_len = suite.kem_ct_len();
    let total_len = HEADER_LEN + kem_len + plaintext.len() + TAG_LEN;
    if out.len() < total_len {
        return Err(PqcError::BufferTooSmall);
    }

    let hdr = encode_header(suite, epoch, nonce, plaintext.len() as u16, ppk.is_some());
    out[..HEADER_LEN].copy_from_slice(&hdr);

    let ss_bytes = if suite.is_category_5() {
        let ek_arr: &[u8; MLKEM1024_EK_LEN] = ek.try_into().map_err(|_| PqcError::InvalidHeader)?;
        let (ct, ss) = mlkem1024::encaps_internal(ek_arr, kem_randomness)?;
        out[HEADER_LEN..HEADER_LEN + MLKEM1024_CT_LEN].copy_from_slice(&ct);
        ss.to_bytes()
    } else {
        let ek_arr: &[u8; MLKEM768_EK_LEN] = ek.try_into().map_err(|_| PqcError::InvalidHeader)?;
        let (ct, ss) = mlkem768::encaps_internal(ek_arr, kem_randomness)?;
        out[HEADER_LEN..HEADER_LEN + MLKEM768_CT_LEN].copy_from_slice(&ct);
        ss.to_bytes()
    };

    let keys = combine_hybrid_keys(
        suite,
        &ss_bytes,
        &out[HEADER_LEN..HEADER_LEN + kem_len],
        classical_ss,
        ppk,
        epoch,
        nonce,
        aad,
    )?;

    let ct_start = HEADER_LEN + kem_len;
    let ct_end = ct_start + plaintext.len();
    out[ct_start..ct_end].copy_from_slice(plaintext);
    shake256_xor_stream(&keys.enc_bytes(), nonce, &mut out[ct_start..ct_end]);

    let tag = keyed_sha3_256_mac(
        &keys.mac_bytes(),
        b"ENVELOPE-AUTH-V1",
        &out[..HEADER_LEN + kem_len],
        &out[ct_start..ct_end],
    );
    out[ct_end..ct_end + TAG_LEN].copy_from_slice(&tag);
    Ok(total_len)
}

/// Verify header checksum, anti-replay epoch, KEM decapsulation (with IND-CCA2 implicit rejection),
/// constant-time MAC tag, and decrypt into `plaintext_out`.
#[allow(clippy::too_many_arguments)]
pub fn open_envelope(
    envelope: &[u8],
    dk: &[u8],
    classical_ss: Option<&[u8]>,
    ppk: Option<&PpkSecret>,
    aad: &[u8],
    replay: Option<&mut ReplayWindow>,
    plaintext_out: &mut [u8],
) -> Result<(PqcSuite, u64, usize), PqcError> {
    let (suite, _has_ppk, epoch, nonce, ct_len) = decode_header(envelope)?;
    let kem_len = suite.kem_ct_len();
    let expected_len = HEADER_LEN + kem_len + ct_len + TAG_LEN;
    if envelope.len() != expected_len {
        return Err(PqcError::InvalidHeader);
    }
    if plaintext_out.len() < ct_len {
        return Err(PqcError::BufferTooSmall);
    }

    let kem_ct = &envelope[HEADER_LEN..HEADER_LEN + kem_len];
    let body_ct = &envelope[HEADER_LEN + kem_len..HEADER_LEN + kem_len + ct_len];
    let tag = &envelope[HEADER_LEN + kem_len + ct_len..expected_len];

    let ss_bytes = if suite.is_category_5() {
        let dk_arr: &[u8; MLKEM1024_DK_LEN] = dk.try_into().map_err(|_| PqcError::InvalidHeader)?;
        let ct_arr: &[u8; MLKEM1024_CT_LEN] = kem_ct.try_into().map_err(|_| PqcError::InvalidHeader)?;
        mlkem1024::decaps_internal(dk_arr, ct_arr).to_bytes()
    } else {
        let dk_arr: &[u8; MLKEM768_DK_LEN] = dk.try_into().map_err(|_| PqcError::InvalidHeader)?;
        let ct_arr: &[u8; MLKEM768_CT_LEN] = kem_ct.try_into().map_err(|_| PqcError::InvalidHeader)?;
        mlkem768::decaps_internal(dk_arr, ct_arr).to_bytes()
    };

    let keys = combine_hybrid_keys(suite, &ss_bytes, kem_ct, classical_ss, ppk, epoch, &nonce, aad)?;
    let expected_tag = keyed_sha3_256_mac(
        &keys.mac_bytes(),
        b"ENVELOPE-AUTH-V1",
        &envelope[..HEADER_LEN + kem_len],
        body_ct,
    );
    if !ct_eq(tag, &expected_tag) {
        return Err(PqcError::AuthenticationFailed);
    }
    if let Some(rw) = replay {
        rw.check_and_record(epoch)?;
    }

    plaintext_out[..ct_len].copy_from_slice(body_ct);
    shake256_xor_stream(&keys.enc_bytes(), &nonce, &mut plaintext_out[..ct_len]);
    Ok((suite, epoch, ct_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_mlkem1024_ppk_roundtrip_and_tamper_resistance() {
        let (ek, dk) = mlkem1024::keygen_internal(&[0x12; 32], &[0x34; 32]);
        let ppk = PpkSecret::from_slice(&[0xAB; 32], b"ppk-runux-test").unwrap();
        let nonce = [0x09; NONCE_LEN];
        let msg = b"SocrateAI CryptoShield PQC envelope over RunuX kcore";
        let aad = b"tls13-cnsa2-session";
        let mut sealed = [0u8; 2048];
        let mut opened = [0u8; 256];
        let mut rw = ReplayWindow::new();

        let n = seal_envelope(
            PqcSuite::MlKem1024Ppk256,
            &ek,
            &[0x56; 32],
            None,
            Some(&ppk),
            1,
            &nonce,
            aad,
            msg,
            &mut sealed,
        )
        .unwrap();

        let (suite, epoch, plen) = open_envelope(
            &sealed[..n],
            &dk,
            None,
            Some(&ppk),
            aad,
            Some(&mut rw),
            &mut opened,
        )
        .unwrap();
        assert_eq!(suite, PqcSuite::MlKem1024Ppk256);
        assert_eq!(epoch, 1);
        assert_eq!(&opened[..plen], msg);

        // Replay rejected
        assert_eq!(
            open_envelope(&sealed[..n], &dk, None, Some(&ppk), aad, Some(&mut rw), &mut opened).err(),
            Some(PqcError::ReplayDetected)
        );

        // Flip 1 byte in KEM ciphertext -> implicit rejection causes AuthenticationFailed (zero oracle)
        let mut bad_kem = sealed;
        bad_kem[HEADER_LEN + 42] ^= 0x01;
        assert_eq!(
            open_envelope(&bad_kem[..n], &dk, None, Some(&ppk), aad, None, &mut opened).err(),
            Some(PqcError::AuthenticationFailed)
        );

        // Flip 1 byte in header -> RFC 1071 checksum mismatch
        let mut bad_hdr = sealed;
        bad_hdr[8] ^= 0x01;
        assert_eq!(
            open_envelope(&bad_hdr[..n], &dk, None, Some(&ppk), aad, None, &mut opened).err(),
            Some(PqcError::HeaderChecksumMismatch)
        );

        // Wrong PPK -> AuthenticationFailed
        let wrong_ppk = PpkSecret::from_slice(&[0xCD; 32], b"ppk-runux-test").unwrap();
        assert_eq!(
            open_envelope(&sealed[..n], &dk, None, Some(&wrong_ppk), aad, None, &mut opened).err(),
            Some(PqcError::AuthenticationFailed)
        );

        // Classical-only downgrade rejected fail-closed
        assert_eq!(PqcSuite::from_wire_id(0x0017).err(), Some(PqcError::ClassicalDowngradeRejected));
        assert_eq!(PqcSuite::from_wire_id(0x001D).err(), Some(PqcError::ClassicalDowngradeRejected));
    }

    #[test]
    fn hybrid_x25519_mlkem768_rejects_zero_classical_secret() {
        let (ek, _dk) = mlkem768::keygen_internal(&[0x77; 32], &[0x88; 32]);
        let mut sealed = [0u8; 2048];
        let zero_css = [0u8; 32];
        let res = seal_envelope(
            PqcSuite::X25519MlKem768,
            &ek,
            &[0x99; 32],
            Some(&zero_css),
            None,
            2,
            &[0x01; NONCE_LEN],
            b"aad",
            b"hello",
            &mut sealed,
        );
        assert_eq!(res.err(), Some(PqcError::ZeroSecretRejected));
    }

    #[test]
    fn envelope_refusal_checks_fail_closed() {
        let (ek, dk) = mlkem1024::keygen_internal(&[0x11; 32], &[0x22; 32]);
        let ppk = PpkSecret::from_slice(&[0x5Au8; 32], b"runux-ppk-id").unwrap();
        let nonce = [0x03u8; NONCE_LEN];

        // 1. Zero PQ shared secret rejected
        assert_eq!(
            combine_hybrid_keys(
                PqcSuite::MlKem1024Ppk256,
                &[0u8; 32],
                &[1u8; 32],
                None,
                Some(&ppk),
                1,
                &nonce,
                b"aad",
            )
            .err(),
            Some(PqcError::ZeroSecretRejected)
        );

        // 2. Missing required PPK rejected in combine_hybrid_keys
        assert_eq!(
            combine_hybrid_keys(
                PqcSuite::MlKem1024Ppk256,
                &[7u8; 32],
                &[1u8; 32],
                None,
                None,
                1,
                &nonce,
                b"aad",
            )
            .err(),
            Some(PqcError::MissingRequiredPpk)
        );

        // 3. Invalid header magic/version/short buffer rejected
        assert_eq!(decode_header(&[0u8; 10]).err(), Some(PqcError::InvalidHeader));
        let mut bad_magic = encode_header(PqcSuite::MlKem1024Ppk256, 1, &nonce, 4, true);
        bad_magic[0] ^= 0xFF;
        assert_eq!(decode_header(&bad_magic).err(), Some(PqcError::InvalidHeader));

        // 4. Header claiming PPK-required suite with has_ppk=false rejected
        let no_ppk_hdr = encode_header(PqcSuite::MlKem1024Ppk256, 1, &nonce, 4, false);
        assert_eq!(decode_header(&no_ppk_hdr).err(), Some(PqcError::MissingRequiredPpk));

        // 5. Header claiming ct_len > MAX_ENVELOPE_PAYLOAD rejected
        let oversized_hdr = encode_header(
            PqcSuite::MlKem1024Ppk256,
            1,
            &nonce,
            (MAX_ENVELOPE_PAYLOAD as u16) + 1,
            true,
        );
        assert_eq!(decode_header(&oversized_hdr).err(), Some(PqcError::InvalidHeader));

        // 6. ReplayWindow initialization + diff >= 64 stale-epoch rejection
        let mut rw = ReplayWindow::new();
        assert!(rw.check_and_record(0).is_ok());
        assert!(rw.check_and_record(100).is_ok());
        assert_eq!(rw.check_and_record(36).err(), Some(PqcError::ReplayDetected));
        assert!(rw.check_and_record(37).is_ok());

        // 7. seal_envelope rejects oversized plaintext & short output buffer
        let big_pt = [0x41u8; MAX_ENVELOPE_PAYLOAD + 1];
        let mut big_out = [0u8; HEADER_LEN + MLKEM1024_CT_LEN + MAX_ENVELOPE_PAYLOAD + TAG_LEN + 16];
        assert_eq!(
            seal_envelope(
                PqcSuite::MlKem1024Ppk256,
                &ek,
                &[0x33; 32],
                None,
                Some(&ppk),
                1,
                &nonce,
                b"aad",
                &big_pt,
                &mut big_out,
            )
            .err(),
            Some(PqcError::BufferTooSmall)
        );
        let mut short_out = [0u8; 64];
        assert_eq!(
            seal_envelope(
                PqcSuite::MlKem1024Ppk256,
                &ek,
                &[0x33; 32],
                None,
                Some(&ppk),
                1,
                &nonce,
                b"aad",
                b"hello",
                &mut short_out,
            )
            .err(),
            Some(PqcError::BufferTooSmall)
        );

        // 8. open_envelope rejects length mismatch and short plaintext_out buffer
        let mut valid_buf = [0u8; 2048];
        let n = seal_envelope(
            PqcSuite::MlKem1024Ppk256,
            &ek,
            &[0x33; 32],
            None,
            Some(&ppk),
            1,
            &nonce,
            b"aad",
            b"hello-world",
            &mut valid_buf,
        )
        .unwrap();
        let mut pt_out = [0u8; 64];
        assert_eq!(
            open_envelope(&valid_buf[..n - 1], &dk, None, Some(&ppk), b"aad", None, &mut pt_out).err(),
            Some(PqcError::InvalidHeader)
        );
        let mut tiny_pt = [0u8; 4];
        assert_eq!(
            open_envelope(&valid_buf[..n], &dk, None, Some(&ppk), b"aad", None, &mut tiny_pt).err(),
            Some(PqcError::BufferTooSmall)
        );
    }
}

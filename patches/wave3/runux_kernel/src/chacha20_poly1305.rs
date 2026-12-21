//! Pure-`core` RFC 8439 AEAD (`ChaCha20-Poly1305`) for RunuX `#![no_std]` PQC Envelopes.
//!
//! Strictly `#![no_std]`, zero-`alloc`, `#![forbid(unsafe_code)]`, `#![deny(clippy::all)]`,
//! zero external dependencies.
//!
//! Epistemic tag: `VERIFIED_MATH / OFFICIAL_POLICY` (RFC 8439 symmetric 256-bit AEAD;
//! Grover's algorithm reduces a 256-bit key to ~128 bits of quantum query complexity,
//! matching the CNSA 2.0 / NIST IR 8547 symmetric floor).
//!
//! Security notice: Reference `#![no_std]` implementation verified against exact RFC 8439
//! Known-Answer Tests; NOT independently FIPS 140-3 validated. For regulated production
//! deployments, pair with audited OpenSSL 3.5+ / BoringSSL / RustCrypto `chacha20poly1305`.

use crate::esp_rfc8784_ppk::{ct_eq, ct_is_nonzero, zeroize_atomic_buf};
use core::hint::black_box;
use core::sync::atomic::{compiler_fence, AtomicU8, Ordering};

pub const CHACHA20_KEY_LEN: usize = 32;
pub const CHACHA20_NONCE_LEN: usize = 12;
pub const CHACHA20_BLOCK_LEN: usize = 64;
pub const POLY1305_TAG_LEN: usize = 16;

const CHACHA20_SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadError {
    ZeroKeyRejected,
    AuthenticationFailed,
}

/// Zeroize-on-Drop 256-bit key holder for RFC 8439 `ChaCha20-Poly1305`.
pub struct ChaCha20Key {
    bytes: [AtomicU8; CHACHA20_KEY_LEN],
}

impl ChaCha20Key {
    /// Construct a key from raw bytes, rejecting all-zero keys in constant time.
    pub fn from_bytes(raw: &[u8; CHACHA20_KEY_LEN]) -> Result<Self, AeadError> {
        if !ct_is_nonzero(raw) {
            return Err(AeadError::ZeroKeyRejected);
        }
        Ok(Self {
            bytes: core::array::from_fn(|i| AtomicU8::new(raw[i])),
        })
    }

    #[inline]
    fn to_raw(&self) -> [u8; CHACHA20_KEY_LEN] {
        core::array::from_fn(|i| self.bytes[i].load(Ordering::Relaxed))
    }
}

impl Drop for ChaCha20Key {
    fn drop(&mut self) {
        zeroize_atomic_buf(&self.bytes);
    }
}

#[inline]
fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = black_box(0);
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

#[inline]
fn read_u32_le(src: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        src[offset],
        src[offset + 1],
        src[offset + 2],
        src[offset + 3],
    ])
}

/// Compute a single 64-byte RFC 8439 §2.3 `ChaCha20` keystream block.
pub fn chacha20_block(
    key: &[u8; CHACHA20_KEY_LEN],
    counter: u32,
    nonce: &[u8; CHACHA20_NONCE_LEN],
) -> [u8; CHACHA20_BLOCK_LEN] {
    let initial: [u32; 16] = [
        CHACHA20_SIGMA[0],
        CHACHA20_SIGMA[1],
        CHACHA20_SIGMA[2],
        CHACHA20_SIGMA[3],
        read_u32_le(key, 0),
        read_u32_le(key, 4),
        read_u32_le(key, 8),
        read_u32_le(key, 12),
        read_u32_le(key, 16),
        read_u32_le(key, 20),
        read_u32_le(key, 24),
        read_u32_le(key, 28),
        counter,
        read_u32_le(nonce, 0),
        read_u32_le(nonce, 4),
        read_u32_le(nonce, 8),
    ];

    let mut working = initial;
    let mut round = 0usize;
    while round < 10 {
        // Column rounds
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
        round += 1;
    }

    let mut out = [0u8; CHACHA20_BLOCK_LEN];
    let mut i = 0usize;
    while i < 16 {
        let word = working[i].wrapping_add(initial[i]);
        let le = word.to_le_bytes();
        out[i * 4] = le[0];
        out[i * 4 + 1] = le[1];
        out[i * 4 + 2] = le[2];
        out[i * 4 + 3] = le[3];
        i += 1;
    }
    out
}

/// Apply RFC 8439 §2.4 `ChaCha20` XOR keystream in place.
pub fn chacha20_xor(
    key: &[u8; CHACHA20_KEY_LEN],
    initial_counter: u32,
    nonce: &[u8; CHACHA20_NONCE_LEN],
    data: &mut [u8],
) {
    let mut counter = initial_counter;
    let mut offset = 0usize;
    while offset < data.len() {
        let mut block = chacha20_block(key, counter, nonce);
        let take = core::cmp::min(CHACHA20_BLOCK_LEN, data.len() - offset);
        let mut i = 0usize;
        while i < take {
            data[offset + i] ^= block[i];
            i += 1;
        }
        wipe_bytes(&mut block);
        offset += take;
        counter = counter.wrapping_add(1);
    }
}

/// Constant-time 5x26-bit radix `Poly1305` authenticator (mod `2^130 - 5`, RFC 8439 §2.5).
struct Poly1305 {
    r: [u32; 5],
    pad: [u32; 4],
    h: [u32; 5],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let r = [
            read_u32_le(key, 0) & 0x03ff_ffff,
            (read_u32_le(key, 3) >> 2) & 0x03ff_ff03,
            (read_u32_le(key, 6) >> 4) & 0x03ff_c0ff,
            (read_u32_le(key, 9) >> 6) & 0x03f0_3fff,
            (read_u32_le(key, 12) >> 8) & 0x000f_ffff,
        ];
        let pad = [
            read_u32_le(key, 16),
            read_u32_le(key, 20),
            read_u32_le(key, 24),
            read_u32_le(key, 28),
        ];
        Self {
            r,
            pad,
            h: [0u32; 5],
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 16], hibit: u32) {
        let r0 = u64::from(self.r[0]);
        let r1 = u64::from(self.r[1]);
        let r2 = u64::from(self.r[2]);
        let r3 = u64::from(self.r[3]);
        let r4 = u64::from(self.r[4]);

        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let h0 = u64::from(self.h[0] + (read_u32_le(block, 0) & 0x03ff_ffff));
        let h1 = u64::from(self.h[1] + ((read_u32_le(block, 3) >> 2) & 0x03ff_ffff));
        let h2 = u64::from(self.h[2] + ((read_u32_le(block, 6) >> 4) & 0x03ff_ffff));
        let h3 = u64::from(self.h[3] + ((read_u32_le(block, 9) >> 6) & 0x03ff_ffff));
        let h4 = u64::from(self.h[4] + ((read_u32_le(block, 12) >> 8) | hibit));

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        let mut nh0 = (d0 as u32) & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        let mut nh1 = (d1 as u32) & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        let nh2 = (d2 as u32) & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        let nh3 = (d3 as u32) & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        let nh4 = (d4 as u32) & 0x03ff_ffff;

        nh0 += (c as u32) * 5;
        let c0 = nh0 >> 26;
        nh0 &= 0x03ff_ffff;
        nh1 += c0;

        self.h = [nh0, nh1, nh2, nh3, nh4];
    }

    fn update(&mut self, data: &[u8]) {
        let mut offset = 0usize;
        while offset < data.len() {
            let take = core::cmp::min(16 - self.buf_len, data.len() - offset);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[offset..offset + take]);
            self.buf_len += take;
            offset += take;
            if self.buf_len == 16 {
                let blk = self.buf;
                self.process_block(&blk, 1 << 24);
                self.buf_len = 0;
            }
        }
    }

    fn pad16(&mut self, len: usize) {
        let rem = len % 16;
        if rem != 0 {
            let zeros = [0u8; 16];
            self.update(&zeros[..16 - rem]);
        }
    }

    fn finalize(mut self) -> [u8; POLY1305_TAG_LEN] {
        if self.buf_len > 0 {
            let mut blk = [0u8; 16];
            blk[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            blk[self.buf_len] = 1;
            self.process_block(&blk, 0);
        }

        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Compute g = h + 5 - 2^130; select g iff h >= 2^130 - 5 (constant-time).
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 31).wrapping_sub(1);
        let inv = !mask;
        h0 = (h0 & inv) | (g0 & mask);
        h1 = (h1 & inv) | (g1 & mask);
        h2 = (h2 & inv) | (g2 & mask);
        h3 = (h3 & inv) | (g3 & mask);
        h4 = (h4 & inv) | (g4 & mask);

        let f0 = (h0 | (h1 << 26)) as u64 + u64::from(self.pad[0]);
        let mut f1 = ((h1 >> 6) | (h2 << 20)) as u64 + u64::from(self.pad[1]);
        let mut f2 = ((h2 >> 12) | (h3 << 14)) as u64 + u64::from(self.pad[2]);
        let mut f3 = ((h3 >> 18) | (h4 << 8)) as u64 + u64::from(self.pad[3]);

        f1 += f0 >> 32;
        f2 += f1 >> 32;
        f3 += f2 >> 32;

        let mut tag = [0u8; POLY1305_TAG_LEN];
        tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());

        // Clear sensitive accumulator state before return.
        self.r = [0u32; 5];
        self.pad = [0u32; 4];
        self.h = [0u32; 5];
        wipe_bytes(&mut self.buf);
        tag
    }
}

/// Compute standalone RFC 8439 §2.5 `Poly1305` MAC for `msg` under a one-time 32-byte key.
pub fn poly1305_mac(one_time_key: &[u8; 32], msg: &[u8]) -> [u8; POLY1305_TAG_LEN] {
    let mut mac = Poly1305::new(one_time_key);
    mac.update(msg);
    mac.finalize()
}

fn poly1305_aead_tag(
    one_time_key: &[u8; 32],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; POLY1305_TAG_LEN] {
    let mut mac = Poly1305::new(one_time_key);
    mac.update(aad);
    mac.pad16(aad.len());
    mac.update(ciphertext);
    mac.pad16(ciphertext.len());
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.finalize()
}

fn derive_poly1305_key(key: &[u8; CHACHA20_KEY_LEN], nonce: &[u8; CHACHA20_NONCE_LEN]) -> [u8; 32] {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    wipe_bytes(&mut block0);
    otk
}

/// Encrypt `buf` in place and compute the 16-byte RFC 8439 AEAD authentication tag.
pub fn seal_in_place(
    key: &ChaCha20Key,
    nonce: &[u8; CHACHA20_NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; POLY1305_TAG_LEN] {
    let mut raw_key = key.to_raw();
    let mut otk = derive_poly1305_key(&raw_key, nonce);
    chacha20_xor(&raw_key, 1, nonce, buf);
    let tag = poly1305_aead_tag(&otk, aad, buf);
    wipe_bytes(&mut otk);
    wipe_bytes(&mut raw_key);
    tag
}

/// Verify the RFC 8439 AEAD tag in constant time BEFORE decrypting `buf` in place.
///
/// On tag mismatch, `buf` is left untouched (ciphertext never released as plaintext).
pub fn open_in_place(
    key: &ChaCha20Key,
    nonce: &[u8; CHACHA20_NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; POLY1305_TAG_LEN],
) -> Result<(), AeadError> {
    let mut raw_key = key.to_raw();
    let mut otk = derive_poly1305_key(&raw_key, nonce);
    let expected = poly1305_aead_tag(&otk, aad, buf);
    wipe_bytes(&mut otk);
    if !ct_eq(&expected, tag) {
        wipe_bytes(&mut raw_key);
        return Err(AeadError::AuthenticationFailed);
    }
    chacha20_xor(&raw_key, 1, nonce, buf);
    wipe_bytes(&mut raw_key);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes<const N: usize>(s: &[u8]) -> [u8; N] {
        fn val(b: u8) -> u8 {
            match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => panic!("invalid hex byte"),
            }
        }
        assert_eq!(s.len(), N * 2);
        let mut out = [0u8; N];
        let mut i = 0usize;
        while i < N {
            out[i] = (val(s[i * 2]) << 4) | val(s[i * 2 + 1]);
            i += 1;
        }
        out
    }

    #[test]
    fn rfc8439_section_2_5_2_poly1305_vector() {
        let key = hex_to_bytes::<32>(
            b"85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
        );
        let msg = b"Cryptographic Forum Research Group";
        let expected = hex_to_bytes::<16>(b"a8061dc1305136c6c22b8baf0c0127a9");
        assert_eq!(poly1305_mac(&key, msg), expected);
    }

    #[test]
    fn rfc8439_section_2_8_2_aead_vector_and_tamper_rejection() {
        let key_bytes = hex_to_bytes::<32>(
            b"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        );
        let nonce = hex_to_bytes::<12>(b"070000004041424344454647");
        let aad = hex_to_bytes::<12>(b"50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_tag = hex_to_bytes::<16>(b"1ae10b594f09e26a7e902ecbd0600691");
        let expected_ct = hex_to_bytes::<114>(
            b"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
              3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
              92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
              3ff4def08e4b7a9de576d26586cec64b6116",
        );

        let key = ChaCha20Key::from_bytes(&key_bytes).unwrap();
        let mut buf = *plaintext;
        let tag = seal_in_place(&key, &nonce, &aad, &mut buf);
        assert_eq!(buf, expected_ct);
        assert_eq!(tag, expected_tag);

        // Clean decrypt recovers plaintext verbatim
        assert_eq!(open_in_place(&key, &nonce, &aad, &mut buf, &tag), Ok(()));
        assert_eq!(&buf, plaintext);

        // Ciphertext tamper fails closed and leaves buffer untouched
        let mut ct_tampered = expected_ct;
        ct_tampered[17] ^= 0x01;
        let snapshot = ct_tampered;
        assert_eq!(
            open_in_place(&key, &nonce, &aad, &mut ct_tampered, &tag),
            Err(AeadError::AuthenticationFailed)
        );
        assert_eq!(ct_tampered, snapshot);

        // AAD tamper fails closed
        let mut bad_aad = aad;
        bad_aad[0] ^= 0x80;
        assert_eq!(
            open_in_place(&key, &nonce, &bad_aad, &mut ct_tampered, &tag),
            Err(AeadError::AuthenticationFailed)
        );

        // Nonce mismatch fails closed
        let mut bad_nonce = nonce;
        bad_nonce[11] ^= 0x01;
        assert_eq!(
            open_in_place(&key, &bad_nonce, &aad, &mut buf, &tag),
            Err(AeadError::AuthenticationFailed)
        );
    }

    #[test]
    fn zero_key_is_rejected() {
        let zero = [0u8; CHACHA20_KEY_LEN];
        assert!(matches!(
            ChaCha20Key::from_bytes(&zero),
            Err(AeadError::ZeroKeyRejected)
        ));
    }
}

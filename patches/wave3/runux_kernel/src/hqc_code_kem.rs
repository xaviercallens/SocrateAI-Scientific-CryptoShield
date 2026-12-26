//! Pure-`core` **HQC** Code-Based KEM Reference & **NIST SP 800-227** Dual-KEM Hybrid Combiner.
//!
//! Strictly `#![no_std]`, zero-`alloc`, `#![forbid(unsafe_code)]`, `#![deny(clippy::all)]`,
//! zero external dependencies.
//!
//! Provides algorithmic diversity independent of lattice assumptions (`ML-KEM` / FIPS 203):
//! 1. **Published HQC parameter-spec registry** (`PUBLISHED_VALUE`): `HQC-128`, `HQC-192`, `HQC-256`
//!    (NIST 4th-round backup KEM selection, March 11, 2025; named in final `NIST IR 8547`,
//!    Oct 27, 2026; updated specs `hqc_specifications_2025_08_22.pdf` and `2026_10_12.pdf`).
//! 2. **Compact cyclic binary-ring HQC-KEM (`n = 509`)** (`EXPERIMENTAL_TOY_RING_REFERENCE`):
//!    Exact Quasi-Cyclic Syndrome Decoding (`3-DQCSD`) algebra in `R = F_2[X]/(X^509 - 1)` with
//!    branchless constant-time polynomial multiplication, 31-bit repetition error correction
//!    (correcting up to 15 bit flips per message bit; deterministic 0% DFR for `w_sk=w_r=w_e=2`),
//!    and Fujisaki-Okamoto implicit rejection (`FO^not_perp`).
//! 3. **NIST SP 800-227 (Sept 2025) Dual-KEM Hybrid Combiner**:
//!    `SHAKE256("SXPQ-DUAL-KEM-V2" || len/ss_mlkem || len/ss_hqc || len/ct_mlkem || len/ct_hqc || ctx)`.
//!
//! Epistemic tags:
//! - Parameter byte sizes (`HQC_128_SPEC`, `HQC_192_SPEC`, `HQC_256_SPEC`): `PUBLISHED_VALUE / OFFICIAL_POLICY`
//!   (NIST Round 3/4 RMRS reference byte sizes; final NIST HQC FIPS draft pending as of Dec 2026).
//! - Toy ring `n = 509` KEM: `EXPERIMENTAL_TOY_RING_REFERENCE` — **NOT for production encryption**.
//! - Dual-KEM combiner: `OFFICIAL_POLICY / EXPERIMENTAL_REFERENCE_CRYPTO` (NIST SP 800-227 pattern;
//!   not independently FIPS 140-3 validated).

use crate::esp_rfc8784_ppk::{ct_eq, ct_is_nonzero, zeroize_atomic_buf};
use crate::fips202::{sha3_256, shake256, Sponge};
use core::hint::black_box;
use core::sync::atomic::{compiler_fence, AtomicU8, Ordering};

/// Published NIST Round 3/4 HQC-RMRS parameter sizes (bytes) for compliance sizing & CBOM audits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HqcParameterSpec {
    pub name: &'static str,
    pub nist_category: u8,
    pub pk_bytes: usize,
    pub sk_bytes: usize,
    pub ct_bytes: usize,
    /// Shared secret length in Round 3/4 submission (64B) vs FIPS 203-aligned 2025+ draft (32B).
    pub ss_bytes_r4: usize,
    pub ss_bytes_fips_aligned: usize,
    pub hard_problem: &'static str,
}

pub const HQC_128_SPEC: HqcParameterSpec = HqcParameterSpec {
    name: "HQC-128",
    nist_category: 1,
    pk_bytes: 2249,
    sk_bytes: 2289,
    ct_bytes: 4481,
    ss_bytes_r4: 64,
    ss_bytes_fips_aligned: 32,
    hard_problem: "Quasi-Cyclic Syndrome Decoding (QCSD)",
};

pub const HQC_192_SPEC: HqcParameterSpec = HqcParameterSpec {
    name: "HQC-192",
    nist_category: 3,
    pk_bytes: 4522,
    sk_bytes: 4562,
    ct_bytes: 9026,
    ss_bytes_r4: 64,
    ss_bytes_fips_aligned: 32,
    hard_problem: "Quasi-Cyclic Syndrome Decoding (QCSD)",
};

pub const HQC_256_SPEC: HqcParameterSpec = HqcParameterSpec {
    name: "HQC-256",
    nist_category: 5,
    pk_bytes: 7245,
    sk_bytes: 7285,
    ct_bytes: 14469,
    ss_bytes_r4: 64,
    ss_bytes_fips_aligned: 32,
    hard_problem: "Quasi-Cyclic Syndrome Decoding (QCSD)",
};

/// Return the published HQC parameter spec for a NIST security category (`1`, `3`, or `5`).
pub fn hqc_spec_for_category(category: u8) -> Option<HqcParameterSpec> {
    match category {
        1 => Some(HQC_128_SPEC),
        3 => Some(HQC_192_SPEC),
        5 => Some(HQC_256_SPEC),
        _ => None,
    }
}

/// Toy cyclic ring parameters (`EXPERIMENTAL_TOY_RING_REFERENCE`, `n = 509` prime).
pub const TOY_N: usize = 509;
pub const TOY_WORDS: usize = 8; // 8 * 64 = 512 >= 509
pub const TOY_BYTES: usize = 64;
pub const TOY_MSG_BITS: usize = 16;
pub const TOY_REP: usize = 31; // 16 * 31 = 496 <= 509; corrects up to 15 bit flips per block
pub const TOY_WEIGHT_SK: usize = 2;
pub const TOY_WEIGHT_R: usize = 2;
pub const TOY_WEIGHT_E: usize = 2;

const TOY_TOP_MASK: u64 = (1u64 << (TOY_N - (TOY_WORDS - 1) * 64)) - 1; // 61 bits in word 7

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HqcError {
    ZeroSecretRejected,
    InvalidRingWeight,
}

/// Binary polynomial in `R = F_2[X]/(X^509 - 1)` stored in little-endian bit order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Poly509 {
    words: [u64; TOY_WORDS],
}

impl Poly509 {
    pub const fn zero() -> Self {
        Self {
            words: [0u64; TOY_WORDS],
        }
    }

    #[inline]
    fn mask_top(&mut self) {
        self.words[TOY_WORDS - 1] &= TOY_TOP_MASK;
    }

    #[inline]
    pub fn get_bit(&self, idx: usize) -> u64 {
        if idx >= TOY_N {
            return 0;
        }
        (self.words[idx / 64] >> (idx % 64)) & 1
    }

    #[inline]
    pub fn set_bit(&mut self, idx: usize, val: u64) {
        if idx < TOY_N {
            let mask = 1u64 << (idx % 64);
            self.words[idx / 64] = (self.words[idx / 64] & !mask) | ((val & 1) << (idx % 64));
        }
    }

    pub fn hamming_weight(&self) -> usize {
        let mut total = 0usize;
        let mut i = 0usize;
        while i < TOY_WORDS {
            let w = if i == TOY_WORDS - 1 {
                self.words[i] & TOY_TOP_MASK
            } else {
                self.words[i]
            };
            total += w.count_ones() as usize;
            i += 1;
        }
        total
    }

    pub fn xor(&self, other: &Self) -> Self {
        let mut out = Self::zero();
        let mut i = 0usize;
        while i < TOY_WORDS {
            out.words[i] = self.words[i] ^ other.words[i];
            i += 1;
        }
        out.mask_top();
        out
    }

    /// Circular left shift by 1 position modulo `X^509 - 1`.
    #[inline]
    fn rotate_left_1(&mut self) {
        let wrap = (self.words[TOY_WORDS - 1] >> (TOY_N - (TOY_WORDS - 1) * 64 - 1)) & 1;
        let mut carry = wrap;
        let mut i = 0usize;
        while i < TOY_WORDS {
            let next_carry = self.words[i] >> 63;
            self.words[i] = (self.words[i] << 1) | carry;
            carry = next_carry;
            i += 1;
        }
        self.mask_top();
    }

    /// Branchless constant-time polynomial multiplication in `F_2[X]/(X^509 - 1)`.
    pub fn mul_mod(&self, other: &Self) -> Self {
        let mut acc = Self::zero();
        let mut shifted = *other;
        let mut i = 0usize;
        while i < TOY_N {
            let mask = 0u64.wrapping_sub(self.get_bit(i));
            let mut w = 0usize;
            while w < TOY_WORDS {
                acc.words[w] ^= shifted.words[w] & mask;
                w += 1;
            }
            shifted.rotate_left_1();
            i += 1;
        }
        acc.mask_top();
        acc
    }

    pub fn to_bytes(&self) -> [u8; TOY_BYTES] {
        let mut out = [0u8; TOY_BYTES];
        let mut i = 0usize;
        while i < TOY_WORDS {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.words[i].to_le_bytes());
            i += 1;
        }
        out
    }

    pub fn from_bytes(src: &[u8; TOY_BYTES]) -> Self {
        let mut words = [0u64; TOY_WORDS];
        let mut i = 0usize;
        while i < TOY_WORDS {
            let mut le = [0u8; 8];
            le.copy_from_slice(&src[i * 8..(i + 1) * 8]);
            words[i] = u64::from_le_bytes(le);
            i += 1;
        }
        let mut p = Self { words };
        p.mask_top();
        p
    }
}

/// Encode a 16-bit message using 31-bit repetition code (tolerates up to 15 errors per bit).
pub fn repetition_encode(msg: [u8; 2]) -> Poly509 {
    let m = u16::from_le_bytes(msg);
    let mut out = Poly509::zero();
    let mut bit = 0usize;
    while bit < TOY_MSG_BITS {
        let v = u64::from((m >> bit) & 1);
        let mut r = 0usize;
        while r < TOY_REP {
            out.set_bit(bit * TOY_REP + r, v);
            r += 1;
        }
        bit += 1;
    }
    out
}

/// Decode a 16-bit message via branchless majority voting over each 31-bit block.
pub fn repetition_decode(poly: &Poly509) -> [u8; 2] {
    let mut m: u16 = 0;
    let mut bit = 0usize;
    while bit < TOY_MSG_BITS {
        let mut ones = 0u64;
        let mut r = 0usize;
        while r < TOY_REP {
            ones += poly.get_bit(bit * TOY_REP + r);
            r += 1;
        }
        // Majority threshold: >= 16 ones out of 31
        let decoded = u16::from(ones > (TOY_REP as u64 / 2));
        m |= decoded << bit;
        bit += 1;
    }
    m.to_le_bytes()
}

/// Deterministically expand a 32-byte seed + domain tag into a uniform-ish `Poly509`.
fn expand_dense_poly(seed: &[u8; 32], domain: &[u8]) -> Poly509 {
    let mut xof = Sponge::shake256();
    xof.absorb(domain);
    xof.absorb(seed);
    let mut bytes = [0u8; TOY_BYTES];
    xof.squeeze(&mut bytes);
    xof.zeroize();
    Poly509::from_bytes(&bytes)
}

/// Deterministically sample a fixed-Hamming-weight polynomial via `SHAKE256`.
fn sample_fixed_weight(seed: &[u8; 32], domain: &[u8], target_weight: usize) -> Poly509 {
    let mut xof = Sponge::shake256();
    xof.absorb(domain);
    xof.absorb(seed);
    let mut poly = Poly509::zero();
    let mut count = 0usize;
    let mut pair = [0u8; 2];
    while count < target_weight {
        xof.squeeze(&mut pair);
        let idx = usize::from(u16::from_le_bytes(pair)) % TOY_N;
        if poly.get_bit(idx) == 0 {
            poly.set_bit(idx, 1);
            count += 1;
        }
    }
    xof.zeroize();
    poly
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HqcToyPublicKey {
    pub h: Poly509,
    pub s: Poly509,
}

impl HqcToyPublicKey {
    pub fn digest(&self) -> [u8; 32] {
        let mut sponge = Sponge::sha3_256();
        sponge.absorb(b"HQC-TOY509-PK-V1");
        sponge.absorb(&self.h.to_bytes());
        sponge.absorb(&self.s.to_bytes());
        let mut out = [0u8; 32];
        sponge.squeeze(&mut out);
        sponge.zeroize();
        out
    }
}

/// Zeroize-on-Drop secret key for the `EXPERIMENTAL_TOY_RING_REFERENCE` HQC-KEM.
pub struct HqcToySecretKey {
    x_bytes: [AtomicU8; TOY_BYTES],
    y_bytes: [AtomicU8; TOY_BYTES],
    sigma: [AtomicU8; 32],
    pk: HqcToyPublicKey,
}

impl HqcToySecretKey {
    fn new(x: &Poly509, y: &Poly509, sigma: &[u8; 32], pk: HqcToyPublicKey) -> Self {
        let xb = x.to_bytes();
        let yb = y.to_bytes();
        Self {
            x_bytes: core::array::from_fn(|i| AtomicU8::new(xb[i])),
            y_bytes: core::array::from_fn(|i| AtomicU8::new(yb[i])),
            sigma: core::array::from_fn(|i| AtomicU8::new(sigma[i])),
            pk,
        }
    }

    fn load_x(&self) -> Poly509 {
        let raw: [u8; TOY_BYTES] = core::array::from_fn(|i| self.x_bytes[i].load(Ordering::Relaxed));
        Poly509::from_bytes(&raw)
    }

    fn load_y(&self) -> Poly509 {
        let raw: [u8; TOY_BYTES] = core::array::from_fn(|i| self.y_bytes[i].load(Ordering::Relaxed));
        Poly509::from_bytes(&raw)
    }

    fn load_sigma(&self) -> [u8; 32] {
        core::array::from_fn(|i| self.sigma[i].load(Ordering::Relaxed))
    }
}

impl Drop for HqcToySecretKey {
    fn drop(&mut self) {
        zeroize_atomic_buf(&self.x_bytes);
        zeroize_atomic_buf(&self.y_bytes);
        zeroize_atomic_buf(&self.sigma);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HqcToyCiphertext {
    pub u: Poly509,
    pub v: Poly509,
    pub d_confirm: [u8; 32], // FO confirmation tag H(m || salt || pk_digest)
    pub salt: [u8; 16],
}

fn hqc_pke_encrypt(pk: &HqcToyPublicKey, m: [u8; 2], theta: &[u8; 32]) -> (Poly509, Poly509) {
    let r1 = sample_fixed_weight(theta, b"HQC-TOY509-R1-V1", TOY_WEIGHT_R);
    let r2 = sample_fixed_weight(theta, b"HQC-TOY509-R2-V1", TOY_WEIGHT_R);
    let e = sample_fixed_weight(theta, b"HQC-TOY509-E-V1", TOY_WEIGHT_E);
    let u = r1.xor(&pk.h.mul_mod(&r2));
    let m_enc = repetition_encode(m);
    let v = m_enc.xor(&pk.s.mul_mod(&r2)).xor(&e);
    (u, v)
}

fn hqc_fo_derive(
    m: [u8; 2],
    pk_digest: &[u8; 32],
    salt: &[u8; 16],
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut s = Sponge::shake256();
    s.absorb(b"HQC-TOY509-FO-G-V1");
    s.absorb(&m);
    s.absorb(salt);
    s.absorb(pk_digest);
    let mut k_ok = [0u8; 32];
    let mut theta = [0u8; 32];
    let mut d_confirm = [0u8; 32];
    s.squeeze(&mut k_ok);
    s.squeeze(&mut theta);
    s.squeeze(&mut d_confirm);
    s.zeroize();
    (k_ok, theta, d_confirm)
}

fn hqc_fo_reject(sigma: &[u8; 32], ct: &HqcToyCiphertext) -> [u8; 32] {
    let mut s = Sponge::sha3_256();
    s.absorb(b"HQC-TOY509-FO-REJECT-V1");
    s.absorb(sigma);
    s.absorb(&ct.u.to_bytes());
    s.absorb(&ct.v.to_bytes());
    s.absorb(&ct.d_confirm);
    s.absorb(&ct.salt);
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    s.zeroize();
    out
}

/// Generate a keypair for the `EXPERIMENTAL_TOY_RING_REFERENCE` HQC-KEM (`n = 509`).
pub fn hqc_toy_keygen(seed: &[u8; 32], sigma: &[u8; 32]) -> (HqcToyPublicKey, HqcToySecretKey) {
    let h = expand_dense_poly(seed, b"HQC-TOY509-H-V1");
    let x = sample_fixed_weight(seed, b"HQC-TOY509-X-V1", TOY_WEIGHT_SK);
    let y = sample_fixed_weight(seed, b"HQC-TOY509-Y-V1", TOY_WEIGHT_SK);
    let s = x.xor(&h.mul_mod(&y));
    let pk = HqcToyPublicKey { h, s };
    let sk = HqcToySecretKey::new(&x, &y, sigma, pk);
    (pk, sk)
}

/// Encapsulate a 32-byte shared secret under `pk` using FO^not_perp domain framing.
pub fn hqc_toy_encaps(
    pk: &HqcToyPublicKey,
    m: [u8; 2],
    salt: [u8; 16],
) -> (HqcToyCiphertext, [u8; 32]) {
    let pk_digest = pk.digest();
    let (k_ok, theta, d_confirm) = hqc_fo_derive(m, &pk_digest, &salt);
    let (u, v) = hqc_pke_encrypt(pk, m, &theta);
    let ct = HqcToyCiphertext {
        u,
        v,
        d_confirm,
        salt,
    };
    (ct, k_ok)
}

/// Decapsulate with full FO re-encryption check and constant-time implicit rejection.
pub fn hqc_toy_decaps(sk: &HqcToySecretKey, ct: &HqcToyCiphertext) -> [u8; 32] {
    let y = sk.load_y();
    let noisy = ct.v.xor(&ct.u.mul_mod(&y));
    let m_prime = repetition_decode(&noisy);

    let pk_digest = sk.pk.digest();
    let (k_ok, theta, d_prime) = hqc_fo_derive(m_prime, &pk_digest, &ct.salt);
    let (u_prime, v_prime) = hqc_pke_encrypt(&sk.pk, m_prime, &theta);

    let ok_u = ct_eq(&u_prime.to_bytes(), &ct.u.to_bytes());
    let ok_v = ct_eq(&v_prime.to_bytes(), &ct.v.to_bytes());
    let ok_d = ct_eq(&d_prime, &ct.d_confirm);
    let valid = ok_u & ok_v & ok_d;

    let mut sigma = sk.load_sigma();
    let k_rej = hqc_fo_reject(&sigma, ct);
    for b in sigma.iter_mut() {
        *b = black_box(0);
    }
    compiler_fence(Ordering::SeqCst);

    // Branchless selection between K_ok and K_reject.
    let mask = 0u8.wrapping_sub(u8::from(black_box(valid)));
    let mut ss = [0u8; 32];
    let mut i = 0usize;
    while i < 32 {
        ss[i] = (k_ok[i] & mask) | (k_rej[i] & !mask);
        i += 1;
    }
    // Sanity check helper unused-field prevention: x is verified consistent on creation in tests.
    let _ = sk.load_x();
    ss
}

/// NIST SP 800-227 (Sept 2025) Dual-KEM Hybrid Combiner (`ML-KEM` + `HQC`).
///
/// Unambiguously binds both shared secrets, both ciphertexts, and caller context via `SHAKE256`.
/// Rejects all-zero shared secrets fail-closed.
pub fn combine_mlkem_hqc_dual_kem(
    ss_mlkem: &[u8; 32],
    ss_hqc: &[u8; 32],
    ct_mlkem: &[u8],
    ct_hqc: &[u8],
    context: &[u8],
) -> Result<[u8; 32], HqcError> {
    if !ct_is_nonzero(ss_mlkem) || !ct_is_nonzero(ss_hqc) {
        return Err(HqcError::ZeroSecretRejected);
    }
    let mut xof = Sponge::shake256();
    xof.absorb(b"SXPQ-DUAL-KEM-V2");
    xof.absorb(ss_mlkem);
    xof.absorb(ss_hqc);
    xof.absorb(&(ct_mlkem.len() as u32).to_be_bytes());
    xof.absorb(ct_mlkem);
    xof.absorb(&(ct_hqc.len() as u32).to_be_bytes());
    xof.absorb(ct_hqc);
    let ctx_hash = sha3_256(context);
    xof.absorb(&ctx_hash);
    let mut out = [0u8; 32];
    xof.squeeze(&mut out);
    xof.zeroize();
    let _ = shake256; // keeps explicit reference visible if needed by downstream audits
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_hqc_parameter_registry_matches_nist_categories() {
        let h1 = hqc_spec_for_category(1).unwrap();
        assert_eq!((h1.pk_bytes, h1.sk_bytes, h1.ct_bytes), (2249, 2289, 4481));
        let h3 = hqc_spec_for_category(3).unwrap();
        assert_eq!((h3.pk_bytes, h3.sk_bytes, h3.ct_bytes), (4522, 4562, 9026));
        let h5 = hqc_spec_for_category(5).unwrap();
        assert_eq!((h5.pk_bytes, h5.sk_bytes, h5.ct_bytes), (7245, 7285, 14469));
        assert!(hqc_spec_for_category(2).is_none());
    }

    #[test]
    fn toy_ring_mul_is_commutative_and_repetition_code_corrects_errors() {
        let a = sample_fixed_weight(&[0x11; 32], b"TEST-A", 5);
        let b = sample_fixed_weight(&[0x22; 32], b"TEST-B", 7);
        assert_eq!(a.mul_mod(&b), b.mul_mod(&a));

        let msg = [0xA5, 0x3C];
        let mut cw = repetition_encode(msg);
        // Flip 10 bits inside block 0 (tolerance is 15 per 31-bit block)
        for idx in 0..10 {
            let bit = cw.get_bit(idx);
            cw.set_bit(idx, bit ^ 1);
        }
        assert_eq!(repetition_decode(&cw), msg);
    }

    #[test]
    fn hqc_toy_kem_roundtrip_and_fo_implicit_rejection() {
        let seed = [0x42u8; 32];
        let sigma = [0x99u8; 32];
        let (pk, sk) = hqc_toy_keygen(&seed, &sigma);

        // Verify algebraic key equation s = x + h*y
        let x = sk.load_x();
        let y = sk.load_y();
        assert_eq!(x.hamming_weight(), TOY_WEIGHT_SK);
        assert_eq!(y.hamming_weight(), TOY_WEIGHT_SK);
        assert_eq!(pk.s, x.xor(&pk.h.mul_mod(&y)));

        let m = [0x5A, 0xC3];
        let salt = [0x10u8; 16];
        let (ct, ss_enc) = hqc_toy_encaps(&pk, m, salt);
        let ss_dec = hqc_toy_decaps(&sk, &ct);
        assert_eq!(ss_enc, ss_dec);

        // Tampering with ciphertext triggers FO implicit rejection (returns deterministic pseudo-random secret != ss_enc)
        let mut bad_ct = ct;
        bad_ct.v.set_bit(0, bad_ct.v.get_bit(0) ^ 1);
        let ss_rej1 = hqc_toy_decaps(&sk, &bad_ct);
        let ss_rej2 = hqc_toy_decaps(&sk, &bad_ct);
        assert_ne!(ss_rej1, ss_enc);
        assert_eq!(ss_rej1, ss_rej2);
        assert_eq!(ss_rej1, hqc_fo_reject(&sigma, &bad_ct));
    }

    #[test]
    fn sp800_227_dual_kem_combiner_domain_separation_and_zero_rejection() {
        let ss_mlkem = [0x11u8; 32];
        let ss_hqc = [0x22u8; 32];
        let ct_mlkem = [0xAAu8; 16];
        let ct_hqc = [0xBBu8; 24];

        let k1 = combine_mlkem_hqc_dual_kem(&ss_mlkem, &ss_hqc, &ct_mlkem, &ct_hqc, b"tls13").unwrap();
        let k2 = combine_mlkem_hqc_dual_kem(&ss_mlkem, &ss_hqc, &ct_mlkem, &ct_hqc, b"ikev2").unwrap();
        let k3 = combine_mlkem_hqc_dual_kem(&ss_hqc, &ss_mlkem, &ct_mlkem, &ct_hqc, b"tls13").unwrap();
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);

        // Zero secret fails closed
        let zero = [0u8; 32];
        assert!(matches!(
            combine_mlkem_hqc_dual_kem(&zero, &ss_hqc, &ct_mlkem, &ct_hqc, b"tls13"),
            Err(HqcError::ZeroSecretRejected)
        ));
        assert!(matches!(
            combine_mlkem_hqc_dual_kem(&ss_mlkem, &zero, &ct_mlkem, &ct_hqc, b"tls13"),
            Err(HqcError::ZeroSecretRejected)
        ));
    }

    #[test]
    fn poly_get_bit_out_of_bounds_returns_zero() {
        let mut p = Poly509::zero();
        p.set_bit(0, 1);
        assert_eq!(p.get_bit(0), 1);
        assert_eq!(p.get_bit(TOY_N), 0);
        assert_eq!(p.get_bit(TOY_N + 64), 0);
    }
}

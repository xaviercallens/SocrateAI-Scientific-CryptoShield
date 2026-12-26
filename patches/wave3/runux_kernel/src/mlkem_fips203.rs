//! Pure-`core` NIST FIPS 203 (`ML-KEM-768` & `ML-KEM-1024`) reference implementation.
//!
//! Strictly `#![no_std]`, zero-`alloc`, `#![forbid(unsafe_code)]`, zero external dependencies.
//! Built directly on `crate::fips202` (`SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`) and
//! `crate::esp_rfc8784_ppk` (`ct_eq`, `zeroize_atomic_buf`).
//!
//! Epistemic tag: `EXPERIMENTAL_REFERENCE_CRYPTO / OFFICIAL_POLICY` (FIPS 203 parameter sets).
//! Security notice: Implements the exact FIPS 203 mathematical algorithms including modulus
//! check on encapsulation keys and IND-CCA2 implicit rejection `J(z || c)`, verified bit-for-bit
//! against `000003-fast-mlkem-mldsa` (`fastpq`) and gated for 0 floating-point / 0 memory-`cmov`
//! ELF instructions by `scripts/ci_runux_elf_ct_gate.py`. Static source/ELF checks do NOT rule out
//! target-silicon microarchitectural leaks (e.g., Apple M2 GoFetch DMP on decrypted messages or
//! AMD Zen 5 DVFS / Hertzbleed) or FIPS 140-3 validation requirements.
//! For regulated production deployments, pair with OpenSSL 3.5+, liboqs, BoringSSL, or RustCrypto `ml-kem`.

use crate::esp_rfc8784_ppk::{ct_eq, zeroize_atomic_buf};
use crate::fips202::{sha3_256, sha3_512, shake256, Sponge};
use core::sync::atomic::{AtomicU8, Ordering};

pub const Q: u16 = 3329;
pub const N: usize = 256;
pub const ETA1: usize = 2;
pub const ETA2: usize = 2;

pub const MLKEM768_K: usize = 3;
pub const MLKEM768_DU: usize = 10;
pub const MLKEM768_DV: usize = 4;
pub const MLKEM768_EK_LEN: usize = 384 * MLKEM768_K + 32; // 1184
pub const MLKEM768_DK_LEN: usize = 768 * MLKEM768_K + 96; // 2400
pub const MLKEM768_CT_LEN: usize = 32 * (MLKEM768_DU * MLKEM768_K + MLKEM768_DV); // 1088

pub const MLKEM1024_K: usize = 4;
pub const MLKEM1024_DU: usize = 11;
pub const MLKEM1024_DV: usize = 5;
pub const MLKEM1024_EK_LEN: usize = 384 * MLKEM1024_K + 32; // 1568
pub const MLKEM1024_DK_LEN: usize = 768 * MLKEM1024_K + 96; // 3168
pub const MLKEM1024_CT_LEN: usize = 32 * (MLKEM1024_DU * MLKEM1024_K + MLKEM1024_DV); // 1568

pub const SHARED_SECRET_LEN: usize = 32;

/// FIPS 203 Appendix A precomputed `zeta^{BitRev_7(i)} mod 3329` (`zeta = 17`).
const ZETAS: [u16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296,
    2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289,
    331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319,
    1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17,
    2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703,
    1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584,
    2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804,
    1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

/// FIPS 203 `ZETAS` squared pairs used by `BaseCaseMultiply` (`zeta^{2*BitRev_7(i)+1} mod 3329`).
#[inline]
const fn mod_add(a: u16, b: u16) -> u16 {
    let s = a + b;
    if s >= Q { s - Q } else { s }
}

#[inline]
const fn mod_sub(a: u16, b: u16) -> u16 {
    if a >= b { a - b } else { a + Q - b }
}

#[inline]
const fn mod_mul(a: u16, b: u16) -> u16 {
    ((a as u32 * b as u32) % (Q as u32)) as u16
}

#[inline]
const fn compress_coeff(x: u16, d: usize) -> u16 {
    // Round((2^d / q) * x) mod 2^d using exact integer division.
    let num = ((x as u32) << d) + ((Q as u32) / 2);
    ((num / (Q as u32)) & ((1u32 << d) - 1)) as u16
}

#[inline]
const fn decompress_coeff(y: u16, d: usize) -> u16 {
    // Round((q / 2^d) * y) using exact integer arithmetic.
    let num = (y as u32) * (Q as u32) + (1u32 << (d - 1));
    (num >> d) as u16
}

#[derive(Clone, Copy)]
struct Poly {
    c: [u16; N],
}

impl Poly {
    const fn zero() -> Self {
        Self { c: [0u16; N] }
    }

    fn add_assign(&mut self, rhs: &Poly) {
        let mut i = 0;
        while i < N {
            self.c[i] = mod_add(self.c[i], rhs.c[i]);
            i += 1;
        }
    }

    fn sub_assign(&mut self, rhs: &Poly) {
        let mut i = 0;
        while i < N {
            self.c[i] = mod_sub(self.c[i], rhs.c[i]);
            i += 1;
        }
    }

    /// FIPS 203 Algorithm 9 (`NTT`).
    fn ntt(&mut self) {
        let mut i = 1usize;
        let mut len = 128usize;
        while len >= 2 {
            let mut start = 0usize;
            while start < N {
                let zeta = ZETAS[i];
                i += 1;
                let mut j = start;
                while j < start + len {
                    let t = mod_mul(zeta, self.c[j + len]);
                    self.c[j + len] = mod_sub(self.c[j], t);
                    self.c[j] = mod_add(self.c[j], t);
                    j += 1;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
    }

    /// FIPS 203 Algorithm 10 (`NTT^{-1}`).
    fn inv_ntt(&mut self) {
        let mut i = 127usize;
        let mut len = 2usize;
        while len <= 128 {
            let mut start = 0usize;
            while start < N {
                let zeta = ZETAS[i];
                i = i.saturating_sub(1);
                let mut j = start;
                while j < start + len {
                    let t = self.c[j];
                    self.c[j] = mod_add(t, self.c[j + len]);
                    self.c[j + len] = mod_mul(zeta, mod_sub(self.c[j + len], t));
                    j += 1;
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        // 128^{-1} mod 3329 == 3303
        const INV_128: u16 = 3303;
        let mut j = 0usize;
        while j < N {
            self.c[j] = mod_mul(self.c[j], INV_128);
            j += 1;
        }
    }

    /// FIPS 203 Algorithm 11 (`MultiplyNTTs`) + Algorithm 12 (`BaseCaseMultiply`).
    fn mul_ntt(&self, rhs: &Poly) -> Poly {
        let mut out = Poly::zero();
        let mut i = 0usize;
        while i < 128 {
            let zeta = ZETAS[64 + (i >> 1)];
            let gamma = if (i & 1) == 0 {
                zeta
            } else {
                mod_sub(0, zeta)
            };
            let a0 = self.c[2 * i];
            let a1 = self.c[2 * i + 1];
            let b0 = rhs.c[2 * i];
            let b1 = rhs.c[2 * i + 1];
            out.c[2 * i] = mod_add(mod_mul(a0, b0), mod_mul(mod_mul(a1, b1), gamma));
            out.c[2 * i + 1] = mod_add(mod_mul(a0, b1), mod_mul(a1, b0));
            i += 1;
        }
        out
    }

    /// FIPS 203 Algorithm 5 (`ByteEncode_d`) for `d in {1, 4, 5, 10, 11, 12}`.
    fn encode(&self, d: usize, out: &mut [u8]) {
        let mut bit_pos = 0usize;
        let mut k = 0usize;
        while k < out.len() {
            out[k] = 0;
            k += 1;
        }
        let mut i = 0usize;
        while i < N {
            let mut val = self.c[i];
            let mut j = 0usize;
            while j < d {
                if (val & 1) != 0 {
                    out[bit_pos >> 3] |= 1u8 << (bit_pos & 7);
                }
                val >>= 1;
                bit_pos += 1;
                j += 1;
            }
            i += 1;
        }
    }

    /// FIPS 203 Algorithm 6 (`ByteDecode_d`).
    fn decode(d: usize, input: &[u8]) -> Self {
        let mut out = Poly::zero();
        let modulus = if d == 12 { Q as u32 } else { 1u32 << d };
        let mut bit_pos = 0usize;
        let mut i = 0usize;
        while i < N {
            let mut val = 0u32;
            let mut j = 0usize;
            while j < d {
                let bit = (input[bit_pos >> 3] >> (bit_pos & 7)) & 1;
                val |= (bit as u32) << j;
                bit_pos += 1;
                j += 1;
            }
            out.c[i] = (val % modulus) as u16;
            i += 1;
        }
        out
    }
}

/// FIPS 203 Algorithm 7 (`SampleNTT`): XOF(`rho || j || i`) rejection sampling mod `q`.
fn sample_ntt(rho: &[u8; 32], col: u8, row: u8) -> Poly {
    let mut xof = Sponge::shake128();
    xof.absorb(rho);
    xof.absorb(&[col, row]);
    let mut poly = Poly::zero();
    let mut j = 0usize;
    let mut buf = [0u8; 168];
    while j < N {
        xof.squeeze(&mut buf);
        let mut i = 0usize;
        while i + 2 < buf.len() && j < N {
            let d1 = u16::from(buf[i]) | (u16::from(buf[i + 1] & 0x0F) << 8);
            let d2 = (u16::from(buf[i + 1]) >> 4) | (u16::from(buf[i + 2]) << 4);
            if d1 < Q {
                poly.c[j] = d1;
                j += 1;
            }
            if d2 < Q && j < N {
                poly.c[j] = d2;
                j += 1;
            }
            i += 3;
        }
    }
    xof.zeroize();
    poly
}

/// FIPS 203 Algorithm 8 (`SamplePolyCBD_2`) fed by `PRF_2(sigma, nonce) = SHAKE256(sigma || nonce)`.
fn sample_cbd2(sigma: &[u8; 32], nonce: u8) -> Poly {
    let mut inp = [0u8; 33];
    inp[..32].copy_from_slice(sigma);
    inp[32] = nonce;
    let mut bytes = [0u8; 128];
    shake256(&inp, &mut bytes);
    let mut poly = Poly::zero();
    let mut i = 0usize;
    while i < N {
        let byte = bytes[i >> 1];
        let shift = (i & 1) * 4;
        let x = ((byte >> shift) & 1) + ((byte >> (shift + 1)) & 1);
        let y = ((byte >> (shift + 2)) & 1) + ((byte >> (shift + 3)) & 1);
        poly.c[i] = mod_sub(x as u16, y as u16);
        i += 1;
    }
    poly
}

/// Constant-time 32-byte select: returns `a` if `select_a == true`, else `b`.
#[inline(never)]
fn ct_select_32(a: &[u8; 32], b: &[u8; 32], select_a: bool) -> [u8; 32] {
    let mask = 0u8.wrapping_sub(u8::from(select_a));
    let mut out = [0u8; 32];
    let mut i = 0usize;
    while i < 32 {
        out[i] = (a[i] & mask) | (b[i] & !mask);
        i += 1;
    }
    out
}

/// FIPS 203 `G(x) = SHA3-512(x)` split into two 32-byte digests.
#[inline]
fn hash_g(data: &[u8]) -> ([u8; 32], [u8; 32]) {
    let h = sha3_512(data);
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    b.copy_from_slice(&h[32..]);
    (a, b)
}

/// FIPS 203 `J(z || c) = SHAKE256(z || c, 32)` for IND-CCA2 implicit rejection.
#[inline]
fn hash_j(z: &[u8; 32], c: &[u8]) -> [u8; 32] {
    let mut s = Sponge::shake256();
    s.absorb(z);
    s.absorb(c);
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    s.zeroize();
    out
}

/// Zeroize-on-Drop 32-byte shared secret using `AtomicU8` (`SeqCst`) + `compiler_fence`.
pub struct SharedSecret([AtomicU8; SHARED_SECRET_LEN]);

impl SharedSecret {
    pub fn from_bytes(bytes: &[u8; SHARED_SECRET_LEN]) -> Self {
        let arr: [AtomicU8; SHARED_SECRET_LEN] = core::array::from_fn(|i| AtomicU8::new(bytes[i]));
        Self(arr)
    }

    pub fn to_bytes(&self) -> [u8; SHARED_SECRET_LEN] {
        core::array::from_fn(|i| self.0[i].load(Ordering::Relaxed))
    }

    pub fn ct_eq_bytes(&self, other: &[u8; SHARED_SECRET_LEN]) -> bool {
        let me = self.to_bytes();
        ct_eq(&me, other)
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        zeroize_atomic_buf(&self.0);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlKemError {
    InvalidEncapsKeyModulus,
    InvalidLength,
}

macro_rules! impl_mlkem {
    (
        $mod_name:ident,
        $k:expr,
        $du:expr,
        $dv:expr,
        $ek_len:expr,
        $dk_len:expr,
        $ct_len:expr
    ) => {
        pub mod $mod_name {
            use super::*;

            pub const K: usize = $k;
            pub const DU: usize = $du;
            pub const DV: usize = $dv;
            pub const EK_LEN: usize = $ek_len;
            pub const DK_LEN: usize = $dk_len;
            pub const CT_LEN: usize = $ct_len;
            const PKE_DK_LEN: usize = 384 * K;
            const C1_LEN: usize = 32 * DU * K;

            fn kpke_keygen(d: &[u8; 32]) -> ([u8; EK_LEN], [u8; PKE_DK_LEN]) {
                let mut g_in = [0u8; 33];
                g_in[..32].copy_from_slice(d);
                g_in[32] = K as u8;
                let (rho, sigma) = hash_g(&g_in);

                let mut s = [Poly::zero(); K];
                let mut e = [Poly::zero(); K];
                let mut nonce = 0u8;
                let mut i = 0usize;
                while i < K {
                    s[i] = sample_cbd2(&sigma, nonce);
                    nonce += 1;
                    i += 1;
                }
                i = 0;
                while i < K {
                    e[i] = sample_cbd2(&sigma, nonce);
                    nonce += 1;
                    i += 1;
                }
                i = 0;
                while i < K {
                    s[i].ntt();
                    e[i].ntt();
                    i += 1;
                }

                let mut ek = [0u8; EK_LEN];
                let mut dk = [0u8; PKE_DK_LEN];
                i = 0;
                while i < K {
                    let mut t = e[i];
                    let mut j = 0usize;
                    while j < K {
                        let a_ij = sample_ntt(&rho, j as u8, i as u8);
                        let prod = a_ij.mul_ntt(&s[j]);
                        t.add_assign(&prod);
                        j += 1;
                    }
                    t.encode(12, &mut ek[i * 384..(i + 1) * 384]);
                    s[i].encode(12, &mut dk[i * 384..(i + 1) * 384]);
                    i += 1;
                }
                ek[384 * K..].copy_from_slice(&rho);
                (ek, dk)
            }

            fn kpke_encrypt(ek: &[u8; EK_LEN], m: &[u8; 32], r: &[u8; 32]) -> [u8; CT_LEN] {
                let mut t_hat = [Poly::zero(); K];
                let mut i = 0usize;
                while i < K {
                    t_hat[i] = Poly::decode(12, &ek[i * 384..(i + 1) * 384]);
                    i += 1;
                }
                let mut rho = [0u8; 32];
                rho.copy_from_slice(&ek[384 * K..]);

                let mut y = [Poly::zero(); K];
                let mut e1 = [Poly::zero(); K];
                let mut nonce = 0u8;
                i = 0;
                while i < K {
                    y[i] = sample_cbd2(r, nonce);
                    y[i].ntt();
                    nonce += 1;
                    i += 1;
                }
                i = 0;
                while i < K {
                    e1[i] = sample_cbd2(r, nonce);
                    nonce += 1;
                    i += 1;
                }
                let e2 = sample_cbd2(r, nonce);

                let mut ct = [0u8; CT_LEN];
                i = 0;
                while i < K {
                    let mut u_i = Poly::zero();
                    let mut j = 0usize;
                    while j < K {
                        let a_ji = sample_ntt(&rho, i as u8, j as u8);
                        let prod = a_ji.mul_ntt(&y[j]);
                        u_i.add_assign(&prod);
                        j += 1;
                    }
                    u_i.inv_ntt();
                    u_i.add_assign(&e1[i]);
                    let mut k = 0usize;
                    while k < N {
                        u_i.c[k] = compress_coeff(u_i.c[k], DU);
                        k += 1;
                    }
                    u_i.encode(DU, &mut ct[i * 32 * DU..(i + 1) * 32 * DU]);
                    i += 1;
                }

                let mut v = Poly::zero();
                i = 0;
                while i < K {
                    let prod = t_hat[i].mul_ntt(&y[i]);
                    v.add_assign(&prod);
                    i += 1;
                }
                v.inv_ntt();
                v.add_assign(&e2);
                let mut mu = Poly::decode(1, m);
                let mut k = 0usize;
                while k < N {
                    mu.c[k] = decompress_coeff(mu.c[k], 1);
                    k += 1;
                }
                v.add_assign(&mu);
                k = 0;
                while k < N {
                    v.c[k] = compress_coeff(v.c[k], DV);
                    k += 1;
                }
                v.encode(DV, &mut ct[C1_LEN..]);
                ct
            }

            fn kpke_decrypt(pke_dk: &[u8; PKE_DK_LEN], ct: &[u8; CT_LEN]) -> [u8; 32] {
                let mut s_hat = [Poly::zero(); K];
                let mut i = 0usize;
                while i < K {
                    s_hat[i] = Poly::decode(12, &pke_dk[i * 384..(i + 1) * 384]);
                    i += 1;
                }
                let mut inner = Poly::zero();
                i = 0;
                while i < K {
                    let mut u_i = Poly::decode(DU, &ct[i * 32 * DU..(i + 1) * 32 * DU]);
                    let mut k = 0usize;
                    while k < N {
                        u_i.c[k] = decompress_coeff(u_i.c[k], DU);
                        k += 1;
                    }
                    u_i.ntt();
                    let prod = s_hat[i].mul_ntt(&u_i);
                    inner.add_assign(&prod);
                    i += 1;
                }
                inner.inv_ntt();

                let mut v = Poly::decode(DV, &ct[C1_LEN..]);
                let mut k = 0usize;
                while k < N {
                    v.c[k] = decompress_coeff(v.c[k], DV);
                    k += 1;
                }
                v.sub_assign(&inner);
                k = 0;
                while k < N {
                    v.c[k] = compress_coeff(v.c[k], 1);
                    k += 1;
                }
                let mut m = [0u8; 32];
                v.encode(1, &mut m);
                m
            }

            /// FIPS 203 §7.2 encapsulation-key modulus check (`ByteEncode_12(ByteDecode_12(ek)) == ek`).
            pub fn validate_encaps_key(ek: &[u8; EK_LEN]) -> bool {
                let mut check = [0u8; 384];
                let mut i = 0usize;
                while i < K {
                    let slice = &ek[i * 384..(i + 1) * 384];
                    let p = Poly::decode(12, slice);
                    p.encode(12, &mut check);
                    if !ct_eq(slice, &check) {
                        return false;
                    }
                    i += 1;
                }
                true
            }

            /// FIPS 203 Algorithm 16 (`ML-KEM.KeyGen_internal`).
            pub fn keygen_internal(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_LEN], [u8; DK_LEN]) {
                let (ek, pke_dk) = kpke_keygen(d);
                let h_ek = sha3_256(&ek);
                let mut dk = [0u8; DK_LEN];
                dk[..PKE_DK_LEN].copy_from_slice(&pke_dk);
                dk[PKE_DK_LEN..PKE_DK_LEN + EK_LEN].copy_from_slice(&ek);
                dk[PKE_DK_LEN + EK_LEN..PKE_DK_LEN + EK_LEN + 32].copy_from_slice(&h_ek);
                dk[PKE_DK_LEN + EK_LEN + 32..].copy_from_slice(z);
                (ek, dk)
            }

            /// FIPS 203 Algorithm 17 (`ML-KEM.Encaps_internal`) with modulus check.
            pub fn encaps_internal(
                ek: &[u8; EK_LEN],
                m: &[u8; 32],
            ) -> Result<([u8; CT_LEN], SharedSecret), MlKemError> {
                if !validate_encaps_key(ek) {
                    return Err(MlKemError::InvalidEncapsKeyModulus);
                }
                let h_ek = sha3_256(ek);
                let mut g_in = [0u8; 64];
                g_in[..32].copy_from_slice(m);
                g_in[32..].copy_from_slice(&h_ek);
                let (k_ss, r) = hash_g(&g_in);
                let ct = kpke_encrypt(ek, m, &r);
                Ok((ct, SharedSecret::from_bytes(&k_ss)))
            }

            /// FIPS 203 Algorithm 18 (`ML-KEM.Decaps_internal`) with IND-CCA2 implicit rejection.
            pub fn decaps_internal(dk: &[u8; DK_LEN], ct: &[u8; CT_LEN]) -> SharedSecret {
                let mut pke_dk = [0u8; PKE_DK_LEN];
                pke_dk.copy_from_slice(&dk[..PKE_DK_LEN]);
                let mut ek = [0u8; EK_LEN];
                ek.copy_from_slice(&dk[PKE_DK_LEN..PKE_DK_LEN + EK_LEN]);
                let mut h_ek = [0u8; 32];
                h_ek.copy_from_slice(&dk[PKE_DK_LEN + EK_LEN..PKE_DK_LEN + EK_LEN + 32]);
                let mut z = [0u8; 32];
                z.copy_from_slice(&dk[PKE_DK_LEN + EK_LEN + 32..]);

                let mut m_prime = kpke_decrypt(&pke_dk, ct);
                let mut g_in = [0u8; 64];
                g_in[..32].copy_from_slice(&m_prime);
                g_in[32..].copy_from_slice(&h_ek);
                let (mut k_prime, mut r_prime) = hash_g(&g_in);
                let k_reject = hash_j(&z, ct);
                let ct_prime = kpke_encrypt(&ek, &m_prime, &r_prime);
                let ok = ct_eq(ct, &ct_prime);
                let out = ct_select_32(&k_prime, &k_reject, ok);
                // Zeroize temporary secret buffers on stack
                let mut i = 0usize;
                while i < pke_dk.len() {
                    *core::hint::black_box(&mut pke_dk[i]) = 0;
                    i += 1;
                }
                for b in m_prime.iter_mut()
                    .chain(g_in.iter_mut())
                    .chain(r_prime.iter_mut())
                    .chain(k_prime.iter_mut())
                    .chain(z.iter_mut())
                {
                    *b = core::hint::black_box(0);
                }
                core::sync::atomic::compiler_fence(Ordering::SeqCst);
                SharedSecret::from_bytes(&out)
            }
        }
    };
}

impl_mlkem!(
    mlkem768,
    MLKEM768_K,
    MLKEM768_DU,
    MLKEM768_DV,
    MLKEM768_EK_LEN,
    MLKEM768_DK_LEN,
    MLKEM768_CT_LEN
);

impl_mlkem!(
    mlkem1024,
    MLKEM1024_K,
    MLKEM1024_DU,
    MLKEM1024_DV,
    MLKEM1024_EK_LEN,
    MLKEM1024_DK_LEN,
    MLKEM1024_CT_LEN
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem768_roundtrip_implicit_rejection_and_modulus_check() {
        let d = [0x11u8; 32];
        let z = [0x22u8; 32];
        let m = [0x33u8; 32];
        let (ek, dk) = mlkem768::keygen_internal(&d, &z);
        assert!(mlkem768::validate_encaps_key(&ek));

        let (ct, ss_enc) = mlkem768::encaps_internal(&ek, &m).unwrap();
        let ss_dec = mlkem768::decaps_internal(&dk, &ct);
        assert!(ss_enc.ct_eq_bytes(&ss_dec.to_bytes()), "valid decaps must match encaps");

        // IND-CCA2 implicit rejection: flipping 1 bit returns J(z || ct'), NOT ss_enc
        let mut tampered_ct = ct;
        tampered_ct[17] ^= 0x01;
        let ss_tampered = mlkem768::decaps_internal(&dk, &tampered_ct);
        let expected_reject = hash_j(&z, &tampered_ct);
        assert!(!ss_enc.ct_eq_bytes(&ss_tampered.to_bytes()));
        assert!(ss_tampered.ct_eq_bytes(&expected_reject));

        // Modulus check rejects non-canonical encapsulation key (coeff 0xFFF = 4095 >= 3329)
        let mut bad_ek = ek;
        bad_ek[0] = 0xFF;
        bad_ek[1] = 0x0F;
        assert!(!mlkem768::validate_encaps_key(&bad_ek));
        assert_eq!(
            mlkem768::encaps_internal(&bad_ek, &m).err(),
            Some(MlKemError::InvalidEncapsKeyModulus)
        );
    }

    #[test]
    fn mlkem1024_roundtrip_and_implicit_rejection() {
        let d = [0xA5u8; 32];
        let z = [0x5Au8; 32];
        let m = [0x7Eu8; 32];
        let (ek, dk) = mlkem1024::keygen_internal(&d, &z);
        assert!(mlkem1024::validate_encaps_key(&ek));

        let (ct, ss_enc) = mlkem1024::encaps_internal(&ek, &m).unwrap();
        let ss_dec = mlkem1024::decaps_internal(&dk, &ct);
        assert!(ss_enc.ct_eq_bytes(&ss_dec.to_bytes()));

        let mut bad_ct = ct;
        bad_ct[MLKEM1024_CT_LEN - 1] ^= 0x80;
        let ss_bad = mlkem1024::decaps_internal(&dk, &bad_ct);
        assert!(ss_bad.ct_eq_bytes(&hash_j(&z, &bad_ct)));
        assert!(!ss_enc.ct_eq_bytes(&ss_bad.to_bytes()));
    }
}

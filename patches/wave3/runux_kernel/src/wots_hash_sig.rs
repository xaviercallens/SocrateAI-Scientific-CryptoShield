//! Pure-`core` **WOTS+** Hash-Based Post-Quantum Signature Building Block & 2-Leaf Merkle Tree.
//!
//! Strictly `#![no_std]`, zero-`alloc`, `#![forbid(unsafe_code)]`, `#![deny(clippy::all)]`,
//! zero external dependencies.
//!
//! Provides a **hash-only** post-quantum signature pillar (`FIPS 205` `SLH-DSA` /
//! `NIST SP 800-208` `XMSS`/`LMS` / `RFC 8391` construction):
//! - Zero lattice assumptions, zero coding-theory assumptions — relies exclusively on `SHA3-256`
//!   (`crate::fips202`).
//! - Winternitz parameter `w = 16` (`LOG_W = 4`), `n = 32` bytes (`SHA3-256`),
//!   `len1 = 64` message chains, `len2 = 3` checksum chains, `len = 67` total chains.
//! - Domain-separated `ADRS` framing per hash chain step preventing multi-target/cross-leaf reuse.
//! - Minimal 2-leaf (height-1) Merkle tree (`Merkle2Keypair` / `Merkle2Signature`) demonstrating
//!   authentication-path verification.
//!
//! Epistemic tag: `EXPERIMENTAL_REFERENCE_CRYPTO / OFFICIAL_POLICY` (hash-only WOTS+ structure per
//! RFC 8391 / FIPS 205). NOT independently FIPS 140-3 validated.
//! WARNING: Each WOTS+ one-time leaf keypair MUST sign **at most one** message digest.

use crate::esp_rfc8784_ppk::{ct_eq, zeroize_atomic_buf};
use crate::fips202::Sponge;
use core::hint::black_box;
use core::sync::atomic::{compiler_fence, AtomicU8, Ordering};

pub const WOTS_W: usize = 16;
pub const WOTS_LOG_W: usize = 4;
pub const WOTS_N_BYTES: usize = 32;
pub const WOTS_LEN1: usize = 64; // 256 / 4
pub const WOTS_LEN2: usize = 3; // ceil(log_16(64 * 15)) = 3 (max checksum 960 < 4096)
pub const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2; // 67

/// Domain-separated address structure inspired by RFC 8391 / FIPS 205 `ADRS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WotsAddress {
    pub layer: u32,
    pub tree: u64,
    pub keypair: u32,
    pub chain: u32,
    pub hash: u32,
    pub kind: u32,
}

impl WotsAddress {
    pub const fn new(layer: u32, tree: u64, keypair: u32) -> Self {
        Self {
            layer,
            tree,
            keypair,
            chain: 0,
            hash: 0,
            kind: 0,
        }
    }

    pub fn to_bytes(self) -> [u8; 28] {
        let mut out = [0u8; 28];
        out[0..4].copy_from_slice(&self.layer.to_be_bytes());
        out[4..12].copy_from_slice(&self.tree.to_be_bytes());
        out[12..16].copy_from_slice(&self.keypair.to_be_bytes());
        out[16..20].copy_from_slice(&self.chain.to_be_bytes());
        out[20..24].copy_from_slice(&self.hash.to_be_bytes());
        out[24..28].copy_from_slice(&self.kind.to_be_bytes());
        out
    }
}

/// Zeroize-on-Drop 256-bit WOTS+ secret seed.
pub struct WotsSecretSeed {
    bytes: [AtomicU8; WOTS_N_BYTES],
}

impl WotsSecretSeed {
    pub fn from_bytes(raw: &[u8; WOTS_N_BYTES]) -> Self {
        Self {
            bytes: core::array::from_fn(|i| AtomicU8::new(raw[i])),
        }
    }

    #[inline]
    fn to_raw(&self) -> [u8; WOTS_N_BYTES] {
        core::array::from_fn(|i| self.bytes[i].load(Ordering::Relaxed))
    }
}

impl Drop for WotsSecretSeed {
    fn drop(&mut self) {
        zeroize_atomic_buf(&self.bytes);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WotsPublicKey {
    pub elements: [[u8; WOTS_N_BYTES]; WOTS_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WotsSignature {
    pub elements: [[u8; WOTS_N_BYTES]; WOTS_LEN],
}

/// Expand the `i`-th chain secret element using domain-separated `SHA3-256`.
fn prf_sk(sk_seed: &[u8; WOTS_N_BYTES], addr: WotsAddress, chain_idx: usize) -> [u8; WOTS_N_BYTES] {
    let mut a = addr;
    a.chain = chain_idx as u32;
    a.hash = 0;
    a.kind = 1;
    let mut s = Sponge::sha3_256();
    s.absorb(b"WOTS-PLUS-SHA3-256-PRF-V1");
    s.absorb(sk_seed);
    s.absorb(&a.to_bytes());
    let mut out = [0u8; WOTS_N_BYTES];
    s.squeeze(&mut out);
    s.zeroize();
    out
}

/// Apply `steps` iterations of the tweaked WOTS+ hash chain starting at step `start`.
fn chain(
    input: &[u8; WOTS_N_BYTES],
    start: usize,
    steps: usize,
    pub_seed: &[u8; WOTS_N_BYTES],
    addr: WotsAddress,
) -> [u8; WOTS_N_BYTES] {
    let mut tmp = *input;
    let mut i = 0usize;
    while i < steps {
        let mut a = addr;
        a.hash = (start + i) as u32;
        a.kind = 2;
        let mut s = Sponge::sha3_256();
        s.absorb(b"WOTS-PLUS-SHA3-256-F-V1");
        s.absorb(pub_seed);
        s.absorb(&a.to_bytes());
        s.absorb(&tmp);
        s.squeeze(&mut tmp);
        s.zeroize();
        i += 1;
    }
    tmp
}

/// Split a 32-byte digest into 64 base-16 nibbles plus 3 base-16 checksum digits.
pub fn base_w_with_checksum(msg_digest: &[u8; WOTS_N_BYTES]) -> [u8; WOTS_LEN] {
    let mut out = [0u8; WOTS_LEN];
    let mut csum: u32 = 0;
    let mut i = 0usize;
    while i < WOTS_N_BYTES {
        let hi = (msg_digest[i] >> 4) & 0x0F;
        let lo = msg_digest[i] & 0x0F;
        out[i * 2] = hi;
        out[i * 2 + 1] = lo;
        csum += u32::from((WOTS_W as u8 - 1) - hi);
        csum += u32::from((WOTS_W as u8 - 1) - lo);
        i += 1;
    }
    // Encode 12-bit checksum as 3 base-16 digits (big-endian)
    out[WOTS_LEN1] = ((csum >> 8) & 0x0F) as u8;
    out[WOTS_LEN1 + 1] = ((csum >> 4) & 0x0F) as u8;
    out[WOTS_LEN1 + 2] = (csum & 0x0F) as u8;
    out
}

/// Generate a WOTS+ one-time public key.
pub fn wots_keygen(
    sk_seed: &WotsSecretSeed,
    pub_seed: &[u8; WOTS_N_BYTES],
    addr: WotsAddress,
) -> WotsPublicKey {
    let mut raw = sk_seed.to_raw();
    let mut pk = [[0u8; WOTS_N_BYTES]; WOTS_LEN];
    let mut i = 0usize;
    while i < WOTS_LEN {
        let mut a = addr;
        a.chain = i as u32;
        let mut sk_i = prf_sk(&raw, a, i);
        pk[i] = chain(&sk_i, 0, WOTS_W - 1, pub_seed, a);
        for b in sk_i.iter_mut() {
            *b = black_box(0);
        }
        i += 1;
    }
    for b in raw.iter_mut() {
        *b = black_box(0);
    }
    compiler_fence(Ordering::SeqCst);
    WotsPublicKey { elements: pk }
}

/// Sign a 32-byte message digest using a WOTS+ one-time keypair (**single-use only**).
pub fn wots_sign(
    sk_seed: &WotsSecretSeed,
    pub_seed: &[u8; WOTS_N_BYTES],
    addr: WotsAddress,
    msg_digest: &[u8; WOTS_N_BYTES],
) -> WotsSignature {
    let mut raw = sk_seed.to_raw();
    let digits = base_w_with_checksum(msg_digest);
    let mut sig = [[0u8; WOTS_N_BYTES]; WOTS_LEN];
    let mut i = 0usize;
    while i < WOTS_LEN {
        let mut a = addr;
        a.chain = i as u32;
        let mut sk_i = prf_sk(&raw, a, i);
        sig[i] = chain(&sk_i, 0, usize::from(digits[i]), pub_seed, a);
        for b in sk_i.iter_mut() {
            *b = black_box(0);
        }
        i += 1;
    }
    for b in raw.iter_mut() {
        *b = black_box(0);
    }
    compiler_fence(Ordering::SeqCst);
    WotsSignature { elements: sig }
}

/// Recompute the candidate WOTS+ public key from a signature and message digest.
pub fn wots_pk_from_sig(
    pub_seed: &[u8; WOTS_N_BYTES],
    addr: WotsAddress,
    msg_digest: &[u8; WOTS_N_BYTES],
    sig: &WotsSignature,
) -> WotsPublicKey {
    let digits = base_w_with_checksum(msg_digest);
    let mut pk = [[0u8; WOTS_N_BYTES]; WOTS_LEN];
    let mut i = 0usize;
    while i < WOTS_LEN {
        let mut a = addr;
        a.chain = i as u32;
        let start = usize::from(digits[i]);
        let rem = (WOTS_W - 1) - start;
        pk[i] = chain(&sig.elements[i], start, rem, pub_seed, a);
        i += 1;
    }
    WotsPublicKey { elements: pk }
}

/// Compress a 67-element WOTS+ public key into a single 32-byte Merkle leaf hash.
pub fn wots_pk_compress(
    pk: &WotsPublicKey,
    pub_seed: &[u8; WOTS_N_BYTES],
    addr: WotsAddress,
) -> [u8; WOTS_N_BYTES] {
    let mut a = addr;
    a.kind = 3;
    let mut s = Sponge::sha3_256();
    s.absorb(b"WOTS-PLUS-LEAF-V1");
    s.absorb(pub_seed);
    s.absorb(&a.to_bytes());
    let mut i = 0usize;
    while i < WOTS_LEN {
        s.absorb(&pk.elements[i]);
        i += 1;
    }
    let mut out = [0u8; WOTS_N_BYTES];
    s.squeeze(&mut out);
    s.zeroize();
    out
}

/// Verify a WOTS+ signature against `pk` in constant time.
pub fn wots_verify(
    pk: &WotsPublicKey,
    pub_seed: &[u8; WOTS_N_BYTES],
    addr: WotsAddress,
    msg_digest: &[u8; WOTS_N_BYTES],
    sig: &WotsSignature,
) -> bool {
    let expected = wots_pk_compress(pk, pub_seed, addr);
    let cand_pk = wots_pk_from_sig(pub_seed, addr, msg_digest, sig);
    let actual = wots_pk_compress(&cand_pk, pub_seed, addr);
    ct_eq(&expected, &actual)
}

fn merkle_parent(
    pub_seed: &[u8; WOTS_N_BYTES],
    left: &[u8; WOTS_N_BYTES],
    right: &[u8; WOTS_N_BYTES],
) -> [u8; WOTS_N_BYTES] {
    let mut s = Sponge::sha3_256();
    s.absorb(b"WOTS-PLUS-NODE-V1");
    s.absorb(pub_seed);
    s.absorb(left);
    s.absorb(right);
    let mut out = [0u8; WOTS_N_BYTES];
    s.squeeze(&mut out);
    s.zeroize();
    out
}

/// Minimal 2-leaf (height-1) stateful Merkle tree root built atop WOTS+.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Merkle2PublicKey {
    pub root: [u8; WOTS_N_BYTES],
    pub pub_seed: [u8; WOTS_N_BYTES],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Merkle2Signature {
    pub leaf_idx: u8, // 0 or 1
    pub wots_sig: WotsSignature,
    pub auth_sibling: [u8; WOTS_N_BYTES],
}

pub fn merkle2_keygen(
    sk_seed: &WotsSecretSeed,
    pub_seed: [u8; WOTS_N_BYTES],
) -> Merkle2PublicKey {
    let pk0 = wots_keygen(sk_seed, &pub_seed, WotsAddress::new(0, 0, 0));
    let pk1 = wots_keygen(sk_seed, &pub_seed, WotsAddress::new(0, 0, 1));
    let leaf0 = wots_pk_compress(&pk0, &pub_seed, WotsAddress::new(0, 0, 0));
    let leaf1 = wots_pk_compress(&pk1, &pub_seed, WotsAddress::new(0, 0, 1));
    let root = merkle_parent(&pub_seed, &leaf0, &leaf1);
    Merkle2PublicKey { root, pub_seed }
}

pub fn merkle2_sign(
    sk_seed: &WotsSecretSeed,
    pub_seed: &[u8; WOTS_N_BYTES],
    leaf_idx: u8,
    msg_digest: &[u8; WOTS_N_BYTES],
) -> Option<Merkle2Signature> {
    if leaf_idx > 1 {
        return None;
    }
    let sib_idx = u32::from(leaf_idx ^ 1);
    let sib_pk = wots_keygen(sk_seed, pub_seed, WotsAddress::new(0, 0, sib_idx));
    let auth_sibling = wots_pk_compress(&sib_pk, pub_seed, WotsAddress::new(0, 0, sib_idx));
    let wots_sig = wots_sign(
        sk_seed,
        pub_seed,
        WotsAddress::new(0, 0, u32::from(leaf_idx)),
        msg_digest,
    );
    Some(Merkle2Signature {
        leaf_idx,
        wots_sig,
        auth_sibling,
    })
}

pub fn merkle2_verify(
    pk: &Merkle2PublicKey,
    msg_digest: &[u8; WOTS_N_BYTES],
    sig: &Merkle2Signature,
) -> bool {
    if sig.leaf_idx > 1 {
        return false;
    }
    let addr = WotsAddress::new(0, 0, u32::from(sig.leaf_idx));
    let cand_pk = wots_pk_from_sig(&pk.pub_seed, addr, msg_digest, &sig.wots_sig);
    let leaf = wots_pk_compress(&cand_pk, &pk.pub_seed, addr);
    let computed_root = if sig.leaf_idx == 0 {
        merkle_parent(&pk.pub_seed, &leaf, &sig.auth_sibling)
    } else {
        merkle_parent(&pk.pub_seed, &sig.auth_sibling, &leaf)
    };
    ct_eq(&pk.root, &computed_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fips202::sha3_256;

    #[test]
    fn base_w_checksum_bounds_are_valid() {
        let zeros = [0x00u8; 32];
        let d0 = base_w_with_checksum(&zeros);
        // Max checksum = 64 * 15 = 960 = 0x3C0 -> [3, 12, 0]
        assert_eq!(&d0[WOTS_LEN1..], &[3, 12, 0]);

        let ones = [0xFFu8; 32];
        let d1 = base_w_with_checksum(&ones);
        assert_eq!(&d1[WOTS_LEN1..], &[0, 0, 0]);
    }

    #[test]
    fn wots_sign_verify_and_tamper_rejection() {
        let sk = WotsSecretSeed::from_bytes(&[0x33u8; 32]);
        let pub_seed = [0x77u8; 32];
        let addr = WotsAddress::new(0, 42, 7);
        let pk = wots_keygen(&sk, &pub_seed, addr);
        let digest = sha3_256(b"SocrateAI CryptoShield WOTS+ test message");

        let sig = wots_sign(&sk, &pub_seed, addr, &digest);
        assert!(wots_verify(&pk, &pub_seed, addr, &digest, &sig));

        // Tampered message rejected
        let bad_digest = sha3_256(b"SocrateAI CryptoShield WOTS+ TAMPERED");
        assert!(!wots_verify(&pk, &pub_seed, addr, &bad_digest, &sig));

        // Tampered signature byte rejected
        let mut bad_sig = sig;
        bad_sig.elements[10][5] ^= 0x01;
        assert!(!wots_verify(&pk, &pub_seed, addr, &digest, &bad_sig));

        // Cross-domain address reuse rejected
        let wrong_addr = WotsAddress::new(0, 42, 8);
        assert!(!wots_verify(&pk, &pub_seed, wrong_addr, &digest, &sig));
    }

    #[test]
    fn merkle2_both_leaves_verify_and_reject_swapped_leaf_idx() {
        let sk = WotsSecretSeed::from_bytes(&[0x55u8; 32]);
        let pub_seed = [0xAAu8; 32];
        let mpk = merkle2_keygen(&sk, pub_seed);

        let d0 = sha3_256(b"Leaf 0 signed payload");
        let d1 = sha3_256(b"Leaf 1 signed payload");
        let sig0 = merkle2_sign(&sk, &pub_seed, 0, &d0).unwrap();
        let sig1 = merkle2_sign(&sk, &pub_seed, 1, &d1).unwrap();

        assert!(merkle2_verify(&mpk, &d0, &sig0));
        assert!(merkle2_verify(&mpk, &d1, &sig1));
        assert!(merkle2_sign(&sk, &pub_seed, 2, &d0).is_none());

        // Swapping leaf_idx must fail verification, and out-of-range leaf_idx > 1 must fail closed
        // even if an attacker crafts a public key root directly from leaf address 2.
        let mut swapped = sig0;
        swapped.leaf_idx = 1;
        assert!(!merkle2_verify(&mpk, &d0, &swapped));
        let addr2 = WotsAddress::new(0, 0, 2);
        let sig2 = wots_sign(&sk, &pub_seed, addr2, &d0);
        let pk2 = wots_pk_from_sig(&pub_seed, addr2, &d0, &sig2);
        let leaf2 = wots_pk_compress(&pk2, &pub_seed, addr2);
        let forged_pk = Merkle2PublicKey {
            pub_seed,
            root: merkle_parent(&pub_seed, &sig0.auth_sibling, &leaf2),
        };
        let forged_sig = Merkle2Signature {
            leaf_idx: 2,
            wots_sig: sig2,
            auth_sibling: sig0.auth_sibling,
        };
        assert!(!merkle2_verify(&forged_pk, &d0, &forged_sig));
    }
}

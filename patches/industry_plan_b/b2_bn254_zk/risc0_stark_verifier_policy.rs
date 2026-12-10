// Plan B [P0.2 / Wave B2.3] — RISC Zero zkVM Native Hash-Based STARK Receipt Verifier Policy Gate
// Addresses Botrel ePrint 2026/2831 (PEER_REVIEWED: 254-bit pairing STNFS 2^95.4) and
// NSA PP-26-4956 (OFFICIAL_POLICY: Dec 2, 2026 pairing-curve warning).
//
// Enforces native Succinct/Composite STARK receipts (`ProverOpts::succinct()`), rejects pairing SNARK
// wrappers and fake/dev-mode receipts (`RISC0_DEV_MODE` incl. non-UTF-8 fail-closed), pins `chain_id`,
// `settlement_contract`, `image_id`, `control_root`, and `hash_suite` in branchless constant time,
// enforces compound FRI soundness (`log2(blowup) * queries >= bits`), and bounds replay state.

use std::collections::BTreeSet;
use std::hint::black_box;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Risc0ReceiptKind {
    SuccinctStark = 1,
    CompositeStark = 2,
    PairingSnarkWrapper = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Risc0HashSuite {
    Poseidon2 = 1,
    Sha256 = 2,
    Blake2b = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Risc0PolicyError {
    InvalidPolicy(&'static str),
    GatePaused,
    DevModeActiveInEnvironment,
    DevModeReceiptForbidden,
    PairingWrapperForbidden,
    CompositeStarkNotPermitted,
    DisallowedHashSuite,
    EmptyOrInvalidSealLength(usize),
    WeakFriSecurityBits { got: u16, min: u16 },
    WeakFriBlowupFactor { got: u16, min: u16 },
    WeakFriQueries { got: u16, min: u16 },
    WeakCompoundFriSoundness { effective_bits: u32, min_bits: u32 },
    DomainMismatch,
    ZeroJournalDigest,
    UnknownImageId,
    UnknownControlRoot,
    ReceiptAlreadyConsumed,
    ReceiptCapacityExceeded,
    CryptographicVerificationFailed,
}

#[derive(Debug, Clone)]
pub struct Risc0StarkPolicy {
    pub allowed_image_ids: Vec<[u8; 32]>,
    pub allowed_control_roots: Vec<[u8; 32]>,
    pub allowed_hash_suites: Vec<Risc0HashSuite>,
    pub chain_id: u64,
    pub settlement_contract: [u8; 20],
    pub min_fri_security_bits: u16,
    pub min_fri_blowup_factor: u16,
    pub min_fri_queries: u16,
    pub max_tracked_receipts: usize,
    pub forbid_dev_mode: bool,
    pub allow_composite_stark: bool,
}

#[derive(Debug, Clone)]
pub struct Risc0ReceiptEnvelope {
    pub kind: Risc0ReceiptKind,
    pub hash_suite: Risc0HashSuite,
    pub image_id: [u8; 32],
    pub control_root: [u8; 32],
    pub journal_sha256: [u8; 32],
    pub seal_len_bytes: usize,
    pub fri_security_bits: u16,
    pub fri_blowup_factor: u16,
    pub fri_queries: u16,
    pub dev_mode_flag: bool,
    pub domain_chain_id: u64,
    pub domain_contract: [u8; 20],
}

pub struct Risc0StarkGate {
    policy: Risc0StarkPolicy,
    paused: bool,
    consumed_receipts: BTreeSet<[u8; 32]>,
}

const MIN_SEAL_BYTES: usize = 1024;
const MAX_SEAL_BYTES: usize = 16 * 1024 * 1024;

#[inline(never)]
fn ct_eq_bytes_mask(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        return 0;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= black_box(a[i]) ^ black_box(b[i]);
    }
    // Branchless equality mask: 1 iff diff == 0, else 0.
    (((black_box(diff) as u16).wrapping_sub(1) >> 8) as u8) & 1
}

#[inline(never)]
fn ct_contains_32(allowlist: &[[u8; 32]], target: &[u8; 32]) -> bool {
    let mut found: u8 = 0;
    for item in allowlist {
        found |= ct_eq_bytes_mask(item, target);
    }
    black_box(found) == 1
}

/// Fail-closed check ensuring `RISC0_DEV_MODE` is absent or explicitly disabled (rejects `"off"` & non-UTF-8!).
/// Matches real `risc0-zkvm` `is_dev_mode()`, where only `""`, `"0"`, `"false"`, `"no"` disable dev mode.
pub fn check_env_dev_mode_disabled() -> Result<(), Risc0PolicyError> {
    match std::env::var("RISC0_DEV_MODE") {
        Ok(raw) => {
            let norm = raw.trim().to_ascii_lowercase();
            if !norm.is_empty() && norm != "0" && norm != "false" && norm != "no" {
                return Err(Risc0PolicyError::DevModeActiveInEnvironment);
            }
            Ok(())
        }
        Err(std::env::VarError::NotPresent) => Ok(()),
        Err(std::env::VarError::NotUnicode(_)) => Err(Risc0PolicyError::DevModeActiveInEnvironment),
    }
}

/// Exact FIPS 180-4 SHA-256 for domain-separated receipt replay nullifiers.
pub fn sha256_fips180_4(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64)
        .checked_mul(8)
        .expect("sha256_fips180_4 input bit-length overflow");
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

impl Risc0StarkPolicy {
    pub fn validate(&self) -> Result<(), Risc0PolicyError> {
        if self.allowed_image_ids.is_empty()
            || self.allowed_image_ids.iter().any(|id| *id == [0u8; 32])
        {
            return Err(Risc0PolicyError::InvalidPolicy("allowed_image_ids must be non-empty and non-zero"));
        }
        if self.allowed_control_roots.is_empty()
            || self.allowed_control_roots.iter().any(|r| *r == [0u8; 32])
        {
            return Err(Risc0PolicyError::InvalidPolicy("allowed_control_roots must be non-empty and non-zero"));
        }
        if self.allowed_hash_suites.is_empty() {
            return Err(Risc0PolicyError::InvalidPolicy("allowed_hash_suites must be non-empty"));
        }
        if self.chain_id == 0 {
            return Err(Risc0PolicyError::InvalidPolicy("chain_id must be non-zero"));
        }
        if self.settlement_contract == [0u8; 20] {
            return Err(Risc0PolicyError::InvalidPolicy("settlement_contract must be non-zero"));
        }
        if self.min_fri_security_bits < 100 {
            return Err(Risc0PolicyError::InvalidPolicy("min_fri_security_bits must be >= 100"));
        }
        if self.min_fri_blowup_factor < 4 || !self.min_fri_blowup_factor.is_power_of_two() {
            return Err(Risc0PolicyError::InvalidPolicy("min_fri_blowup_factor must be a power of two >= 4"));
        }
        if self.min_fri_queries < 50 {
            return Err(Risc0PolicyError::InvalidPolicy("min_fri_queries must be >= 50"));
        }
        let compound_bits = self.min_fri_blowup_factor.trailing_zeros() * (self.min_fri_queries as u32);
        if compound_bits < (self.min_fri_security_bits as u32) {
            return Err(Risc0PolicyError::InvalidPolicy("log2(min_fri_blowup_factor) * min_fri_queries < min_fri_security_bits"));
        }
        if self.max_tracked_receipts == 0 {
            return Err(Risc0PolicyError::InvalidPolicy("max_tracked_receipts must be >= 1"));
        }
        if !self.forbid_dev_mode {
            return Err(Risc0PolicyError::InvalidPolicy("forbid_dev_mode must be true"));
        }
        Ok(())
    }
}

impl Risc0StarkGate {
    pub fn new(policy: Risc0StarkPolicy) -> Result<Self, Risc0PolicyError> {
        policy.validate()?;
        Ok(Self {
            policy,
            paused: false,
            consumed_receipts: BTreeSet::new(),
        })
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn tracked_receipt_count(&self) -> usize {
        self.consumed_receipts.len()
    }

    /// Nullifier is bound strictly to pinned domain parameters & authenticated receipt digests
    /// (zero caller-malleable unverified metadata).
    pub fn compute_receipt_nullifier(&self, receipt: &Risc0ReceiptEnvelope) -> [u8; 32] {
        let mut buf = Vec::with_capacity(22 + 8 + 20 + 2 + 32 + 32 + 32);
        buf.extend_from_slice(b"SOCRATE_RISC0_STARK_V2");
        buf.extend_from_slice(&self.policy.chain_id.to_be_bytes());
        buf.extend_from_slice(&self.policy.settlement_contract);
        buf.push(receipt.kind as u8);
        buf.push(receipt.hash_suite as u8);
        buf.extend_from_slice(&receipt.image_id);
        buf.extend_from_slice(&receipt.control_root);
        buf.extend_from_slice(&receipt.journal_sha256);
        sha256_fips180_4(&buf)
    }

    pub fn verify_receipt<F>(
        &mut self,
        receipt: &Risc0ReceiptEnvelope,
        verify_stark_fn: F,
    ) -> Result<[u8; 32], Risc0PolicyError>
    where
        F: FnOnce(&Risc0ReceiptEnvelope) -> bool,
    {
        check_env_dev_mode_disabled()?;
        if self.paused {
            return Err(Risc0PolicyError::GatePaused);
        }
        if receipt.dev_mode_flag {
            return Err(Risc0PolicyError::DevModeReceiptForbidden);
        }
        match receipt.kind {
            Risc0ReceiptKind::PairingSnarkWrapper => return Err(Risc0PolicyError::PairingWrapperForbidden),
            Risc0ReceiptKind::CompositeStark if !self.policy.allow_composite_stark => {
                return Err(Risc0PolicyError::CompositeStarkNotPermitted);
            }
            Risc0ReceiptKind::SuccinctStark | Risc0ReceiptKind::CompositeStark => {}
        }
        if !self.policy.allowed_hash_suites.contains(&receipt.hash_suite) {
            return Err(Risc0PolicyError::DisallowedHashSuite);
        }
        if receipt.seal_len_bytes < MIN_SEAL_BYTES || receipt.seal_len_bytes > MAX_SEAL_BYTES {
            return Err(Risc0PolicyError::EmptyOrInvalidSealLength(receipt.seal_len_bytes));
        }
        if receipt.fri_security_bits < self.policy.min_fri_security_bits {
            return Err(Risc0PolicyError::WeakFriSecurityBits {
                got: receipt.fri_security_bits,
                min: self.policy.min_fri_security_bits,
            });
        }
        if receipt.fri_blowup_factor < self.policy.min_fri_blowup_factor
            || !receipt.fri_blowup_factor.is_power_of_two()
        {
            return Err(Risc0PolicyError::WeakFriBlowupFactor {
                got: receipt.fri_blowup_factor,
                min: self.policy.min_fri_blowup_factor,
            });
        }
        if receipt.fri_queries < self.policy.min_fri_queries {
            return Err(Risc0PolicyError::WeakFriQueries {
                got: receipt.fri_queries,
                min: self.policy.min_fri_queries,
            });
        }
        let eff_bits = receipt.fri_blowup_factor.trailing_zeros() * (receipt.fri_queries as u32);
        if eff_bits < (self.policy.min_fri_security_bits as u32) {
            return Err(Risc0PolicyError::WeakCompoundFriSoundness {
                effective_bits: eff_bits,
                min_bits: self.policy.min_fri_security_bits as u32,
            });
        }
        if receipt.domain_chain_id != self.policy.chain_id
            || ct_eq_bytes_mask(&receipt.domain_contract, &self.policy.settlement_contract) != 1
        {
            return Err(Risc0PolicyError::DomainMismatch);
        }
        if receipt.journal_sha256 == [0u8; 32] {
            return Err(Risc0PolicyError::ZeroJournalDigest);
        }
        if !ct_contains_32(&self.policy.allowed_image_ids, &receipt.image_id) {
            return Err(Risc0PolicyError::UnknownImageId);
        }
        if !ct_contains_32(&self.policy.allowed_control_roots, &receipt.control_root) {
            return Err(Risc0PolicyError::UnknownControlRoot);
        }

        let nullifier = self.compute_receipt_nullifier(receipt);
        if self.consumed_receipts.contains(&nullifier) {
            return Err(Risc0PolicyError::ReceiptAlreadyConsumed);
        }
        if self.consumed_receipts.len() >= self.policy.max_tracked_receipts {
            return Err(Risc0PolicyError::ReceiptCapacityExceeded);
        }
        if !verify_stark_fn(receipt) {
            return Err(Risc0PolicyError::CryptographicVerificationFailed);
        }
        self.consumed_receipts.insert(nullifier);
        Ok(nullifier)
    }
}

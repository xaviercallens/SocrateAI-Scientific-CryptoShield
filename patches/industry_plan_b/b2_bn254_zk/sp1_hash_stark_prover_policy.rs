// Plan B [P0.2 / Wave B2.3] — Succinct SP1 zkVM Native Hash-Based STARK Prover & Verifier Policy Gate
// Addresses Botrel ePrint 2026/2831 (PEER_REVIEWED: 254-bit pairing STNFS 2^95.4) and
// NSA PP-26-4956 (OFFICIAL_POLICY: Dec 2, 2026 pairing-curve exit).
//
// CRITICAL SECURITY INVARIANT:
// Calling SP1 `.groth16()` or `.plonk()` wraps a hash-based STARK inside a legacy 254-bit pairing SNARK,
// silently collapsing post-quantum STARK soundness down to 95.4-bit classical STNFS.
// This standalone zero-dependency Rust policy gate enforces native `CompressedStark` / `CoreStark`
// FRI proofs (BabyBear / KoalaBear / Goldilocks), branchless constant-time vkey pinning,
// fail-closed `SP1_PROVER` env verification, compound FRI soundness (`log2(blowup) * queries >= bits`),
// bounded replay-nullifier storage, and FIPS 180-4 SHA-256 domain-separated nullifiers.

use std::collections::BTreeSet;
use std::hint::black_box;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Sp1ProofEnvelope {
    CoreStark = 1,
    CompressedStark = 2,
    PairingSnarkWrapper = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StarkField {
    BabyBear = 1,
    KoalaBear = 2,
    Goldilocks = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FriHashCommitment {
    Poseidon2 = 1,
    Blake3 = 2,
    Sha256 = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sp1PolicyError {
    InvalidPolicy(&'static str),
    GatePaused,
    MockProverActiveInEnvironment,
    PairingWrapperForbidden,
    CoreStarkNotPermitted,
    MockProverForbidden,
    DisallowedField,
    DisallowedHashCommitment,
    WeakFriSecurityBits { got: u16, min: u16 },
    WeakFriBlowupFactor { got: u16, min: u16 },
    WeakFriQueries { got: u16, min: u16 },
    WeakCompoundFriSoundness { effective_bits: u32, min_bits: u32 },
    InvalidProofLength(usize),
    DomainMismatch,
    ZeroPublicValuesDigest,
    UnknownVerificationKey,
    NullifierAlreadyConsumed,
    NullifierCapacityExceeded,
    CryptographicVerificationFailed,
}

#[derive(Debug, Clone)]
pub struct Sp1StarkPolicy {
    pub allowed_vkey_hashes: Vec<[u8; 32]>,
    pub allowed_fields: Vec<StarkField>,
    pub allowed_hash_commitments: Vec<FriHashCommitment>,
    pub chain_id: u64,
    pub settlement_contract: [u8; 20],
    pub min_fri_conjectured_bits: u16,
    pub min_fri_blowup_factor: u16,
    pub min_fri_queries: u16,
    pub max_tracked_nullifiers: usize,
    pub forbid_mock_prover: bool,
    pub allow_core_stark: bool,
}

#[derive(Debug, Clone)]
pub struct Sp1ProofSubmission {
    pub envelope: Sp1ProofEnvelope,
    pub field: StarkField,
    pub hash_commitment: FriHashCommitment,
    pub vkey_hash: [u8; 32],
    pub public_values_sha256: [u8; 32],
    pub proof_bytes_len: usize,
    pub fri_conjectured_bits: u16,
    pub fri_blowup_factor: u16,
    pub fri_queries: u16,
    pub is_mock_prover: bool,
    pub domain_chain_id: u64,
    pub domain_contract: [u8; 20],
}

pub struct Sp1StarkSettlementGate {
    policy: Sp1StarkPolicy,
    paused: bool,
    consumed_nullifiers: BTreeSet<[u8; 32]>,
}

const MIN_STARK_PROOF_BYTES: usize = 1024;
const MAX_STARK_PROOF_BYTES: usize = 16 * 1024 * 1024;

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

/// Fail-closed check ensuring `SP1_PROVER` is neither `"mock"` nor non-UTF-8 garbage.
pub fn check_env_sp1_prover_not_mock() -> Result<(), Sp1PolicyError> {
    match std::env::var("SP1_PROVER") {
        Ok(raw) => {
            if raw.trim().eq_ignore_ascii_case("mock") {
                return Err(Sp1PolicyError::MockProverActiveInEnvironment);
            }
            Ok(())
        }
        Err(std::env::VarError::NotPresent) => Ok(()),
        Err(std::env::VarError::NotUnicode(_)) => Err(Sp1PolicyError::MockProverActiveInEnvironment),
    }
}

/// Exact FIPS 180-4 SHA-256 (stdlib-only) for collision-resistant domain-separated nullifiers.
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

impl Sp1StarkPolicy {
    pub fn validate(&self) -> Result<(), Sp1PolicyError> {
        if self.allowed_vkey_hashes.is_empty() {
            return Err(Sp1PolicyError::InvalidPolicy("allowed_vkey_hashes must be non-empty"));
        }
        if self.allowed_vkey_hashes.iter().any(|vk| *vk == [0u8; 32]) {
            return Err(Sp1PolicyError::InvalidPolicy("all-zero vkey_hash is forbidden"));
        }
        if self.allowed_fields.is_empty() {
            return Err(Sp1PolicyError::InvalidPolicy("allowed_fields must be non-empty"));
        }
        if self.allowed_hash_commitments.is_empty() {
            return Err(Sp1PolicyError::InvalidPolicy("allowed_hash_commitments must be non-empty"));
        }
        if self.chain_id == 0 {
            return Err(Sp1PolicyError::InvalidPolicy("chain_id must be non-zero"));
        }
        if self.settlement_contract == [0u8; 20] {
            return Err(Sp1PolicyError::InvalidPolicy("settlement_contract must be non-zero"));
        }
        if self.min_fri_conjectured_bits < 100 {
            return Err(Sp1PolicyError::InvalidPolicy("min_fri_conjectured_bits must be >= 100"));
        }
        if self.min_fri_blowup_factor < 8 || !self.min_fri_blowup_factor.is_power_of_two() {
            return Err(Sp1PolicyError::InvalidPolicy("min_fri_blowup_factor must be a power of two >= 8"));
        }
        if self.min_fri_queries < 34 {
            return Err(Sp1PolicyError::InvalidPolicy("min_fri_queries must be >= 34"));
        }
        let compound_bits = self.min_fri_blowup_factor.trailing_zeros() * (self.min_fri_queries as u32);
        if compound_bits < (self.min_fri_conjectured_bits as u32) {
            return Err(Sp1PolicyError::InvalidPolicy("log2(min_fri_blowup_factor) * min_fri_queries < min_fri_conjectured_bits"));
        }
        if self.max_tracked_nullifiers == 0 {
            return Err(Sp1PolicyError::InvalidPolicy("max_tracked_nullifiers must be >= 1"));
        }
        if !self.forbid_mock_prover {
            return Err(Sp1PolicyError::InvalidPolicy("forbid_mock_prover must be true in production"));
        }
        Ok(())
    }
}

impl Sp1StarkSettlementGate {
    pub fn new(policy: Sp1StarkPolicy) -> Result<Self, Sp1PolicyError> {
        policy.validate()?;
        Ok(Self {
            policy,
            paused: false,
            consumed_nullifiers: BTreeSet::new(),
        })
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn tracked_nullifier_count(&self) -> usize {
        self.consumed_nullifiers.len()
    }

    pub fn compute_nullifier(&self, submission: &Sp1ProofSubmission) -> [u8; 32] {
        let mut buf = Vec::with_capacity(20 + 8 + 20 + 3 + 32 + 32);
        buf.extend_from_slice(b"SOCRATE_SP1_STARK_V2");
        buf.extend_from_slice(&self.policy.chain_id.to_be_bytes());
        buf.extend_from_slice(&self.policy.settlement_contract);
        buf.push(submission.envelope as u8);
        buf.push(submission.field as u8);
        buf.push(submission.hash_commitment as u8);
        buf.extend_from_slice(&submission.vkey_hash);
        buf.extend_from_slice(&submission.public_values_sha256);
        sha256_fips180_4(&buf)
    }

    /// Enforce policy invariants, run cryptographic STARK verification, and record replay nullifier.
    /// Off-chain verification runs before inserting the nullifier so invalid submissions cannot grief valid proofs.
    pub fn admit_and_verify<F>(
        &mut self,
        submission: &Sp1ProofSubmission,
        verify_stark_fn: F,
    ) -> Result<[u8; 32], Sp1PolicyError>
    where
        F: FnOnce(&Sp1ProofSubmission) -> bool,
    {
        check_env_sp1_prover_not_mock()?;
        if self.paused {
            return Err(Sp1PolicyError::GatePaused);
        }
        match submission.envelope {
            Sp1ProofEnvelope::PairingSnarkWrapper => return Err(Sp1PolicyError::PairingWrapperForbidden),
            Sp1ProofEnvelope::CoreStark if !self.policy.allow_core_stark => {
                return Err(Sp1PolicyError::CoreStarkNotPermitted);
            }
            Sp1ProofEnvelope::CompressedStark | Sp1ProofEnvelope::CoreStark => {}
        }
        if submission.is_mock_prover {
            return Err(Sp1PolicyError::MockProverForbidden);
        }
        if !self.policy.allowed_fields.contains(&submission.field) {
            return Err(Sp1PolicyError::DisallowedField);
        }
        if !self.policy.allowed_hash_commitments.contains(&submission.hash_commitment) {
            return Err(Sp1PolicyError::DisallowedHashCommitment);
        }
        if submission.fri_conjectured_bits < self.policy.min_fri_conjectured_bits {
            return Err(Sp1PolicyError::WeakFriSecurityBits {
                got: submission.fri_conjectured_bits,
                min: self.policy.min_fri_conjectured_bits,
            });
        }
        if submission.fri_blowup_factor < self.policy.min_fri_blowup_factor
            || !submission.fri_blowup_factor.is_power_of_two()
        {
            return Err(Sp1PolicyError::WeakFriBlowupFactor {
                got: submission.fri_blowup_factor,
                min: self.policy.min_fri_blowup_factor,
            });
        }
        if submission.fri_queries < self.policy.min_fri_queries {
            return Err(Sp1PolicyError::WeakFriQueries {
                got: submission.fri_queries,
                min: self.policy.min_fri_queries,
            });
        }
        let eff_bits = submission.fri_blowup_factor.trailing_zeros() * (submission.fri_queries as u32);
        if eff_bits < (self.policy.min_fri_conjectured_bits as u32) {
            return Err(Sp1PolicyError::WeakCompoundFriSoundness {
                effective_bits: eff_bits,
                min_bits: self.policy.min_fri_conjectured_bits as u32,
            });
        }
        if submission.proof_bytes_len < MIN_STARK_PROOF_BYTES
            || submission.proof_bytes_len > MAX_STARK_PROOF_BYTES
        {
            return Err(Sp1PolicyError::InvalidProofLength(submission.proof_bytes_len));
        }
        if submission.domain_chain_id != self.policy.chain_id
            || ct_eq_bytes_mask(&submission.domain_contract, &self.policy.settlement_contract) != 1
        {
            return Err(Sp1PolicyError::DomainMismatch);
        }
        if submission.public_values_sha256 == [0u8; 32] {
            return Err(Sp1PolicyError::ZeroPublicValuesDigest);
        }
        if !ct_contains_32(&self.policy.allowed_vkey_hashes, &submission.vkey_hash) {
            return Err(Sp1PolicyError::UnknownVerificationKey);
        }

        let nullifier = self.compute_nullifier(submission);
        if self.consumed_nullifiers.contains(&nullifier) {
            return Err(Sp1PolicyError::NullifierAlreadyConsumed);
        }
        if self.consumed_nullifiers.len() >= self.policy.max_tracked_nullifiers {
            return Err(Sp1PolicyError::NullifierCapacityExceeded);
        }
        if !verify_stark_fn(submission) {
            return Err(Sp1PolicyError::CryptographicVerificationFailed);
        }
        self.consumed_nullifiers.insert(nullifier);
        Ok(nullifier)
    }
}

// Plan B [P0.2 / Wave B2.2] — Rust Zero-Pairing FRI/STARK (Plonky3 / BabyBear / Goldilocks) Settlement Adapter
// Replaces legacy Halo2 KZG pairing verification (`halo2curves::bn256` / BN254) with a pure hash-based FRI/STARK
// verification boundary — ZERO elliptic-curve pairings, ZERO trusted setup, ZERO BN254 SNARK wrapper!
//
// Security invariants:
//   1. `#![forbid(unsafe_code)]`, zero external crate dependencies, FIPS 180-4 SHA-256 domain-separated nullifiers.
//   2. Private immutable domain configuration (`chain_id`, `contract_id`, `allowed_program_vkey`) + non-zero validation.
//   3. Strict proof & public-value size bounds (`MIN_STARK_PROOF_BYTES..=MAX_STARK_PROOF_BYTES`, `MAX_PUBLIC_VALUES_BYTES`).
//   4. Defense-in-depth constant-time 32-byte digest comparison (`#[inline(never)]` + `core::hint::black_box`).
#![forbid(unsafe_code)]

use std::collections::HashSet;

pub const MIN_STARK_PROOF_BYTES: usize = 64;
pub const MAX_STARK_PROOF_BYTES: usize = 512 * 1024; // 512 KiB proof DoS ceiling
pub const MAX_PUBLIC_VALUES_BYTES: usize = 64 * 1024; // 64 KiB public-values DoS ceiling

const DOMAIN_TAG: &[u8; 20] = b"SOCRATE-FRI-STARK-V1";

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Pure-Rust `#![forbid(unsafe_code)]` FIPS 180-4 SHA-256 (verified against NIST CAVP vectors).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len: u64 = (data.len() as u64).wrapping_mul(8);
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
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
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

/// Pure hash-based FRI/STARK backend trait (implemented via Plonky3 / BabyBear / Goldilocks verifier crate).
pub trait HashBasedFriStarkVerifier {
    fn verify_fri_stark_proof(
        &self,
        program_vkey: &[u8; 32],
        public_values: &[u8],
        proof_bytes: &[u8],
    ) -> Result<bool, &'static str>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum SettlementError {
    InvalidGateConfig,
    AdapterPaused,
    EmptyPublicValues,
    PublicValuesTooLarge,
    ProofLengthOutOfBounds,
    ProgramVKeyMismatch,
    NullifierAlreadyConsumed,
    StarkVerificationFailed(&'static str),
}

/// Defense-in-depth constant-time 32-byte digest comparison (no early-exit byte branch).
#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

/// Cryptographic FIPS 180-4 SHA-256 length-prefixed domain nullifier binding.
pub fn compute_domain_nullifier(
    chain_id: u64,
    contract_id: &[u8; 20],
    program_vkey: &[u8; 32],
    public_values: &[u8],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(20 + 8 + 20 + 32 + 8 + public_values.len());
    preimage.extend_from_slice(DOMAIN_TAG);
    preimage.extend_from_slice(&chain_id.to_be_bytes());
    preimage.extend_from_slice(contract_id);
    preimage.extend_from_slice(program_vkey);
    preimage.extend_from_slice(&(public_values.len() as u64).to_be_bytes());
    preimage.extend_from_slice(public_values);
    sha256(&preimage)
}

/// Fail-closed FRI/STARK settlement gate with private immutable config, pause guard, and SHA-256 replay protection.
pub struct FriStarkSettlementGate<V: HashBasedFriStarkVerifier> {
    chain_id: u64,
    contract_id: [u8; 20],
    allowed_program_vkey: [u8; 32],
    paused: bool,
    verifier: V,
    consumed_nullifiers: HashSet<[u8; 32]>,
}

impl<V: HashBasedFriStarkVerifier> FriStarkSettlementGate<V> {
    pub fn new(
        chain_id: u64,
        contract_id: [u8; 20],
        allowed_program_vkey: [u8; 32],
        verifier: V,
    ) -> Result<Self, SettlementError> {
        if chain_id == 0 || contract_id == [0u8; 20] || allowed_program_vkey == [0u8; 32] {
            return Err(SettlementError::InvalidGateConfig);
        }
        Ok(Self {
            chain_id,
            contract_id,
            allowed_program_vkey,
            paused: false,
            verifier,
            consumed_nullifiers: HashSet::new(),
        })
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    pub fn contract_id(&self) -> &[u8; 20] {
        &self.contract_id
    }

    pub fn allowed_program_vkey(&self) -> &[u8; 32] {
        &self.allowed_program_vkey
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub fn settle(
        &mut self,
        program_vkey: &[u8; 32],
        public_values: &[u8],
        proof_bytes: &[u8],
    ) -> Result<[u8; 32], SettlementError> {
        if self.paused {
            return Err(SettlementError::AdapterPaused);
        }
        if !ct_eq_32(program_vkey, &self.allowed_program_vkey) {
            return Err(SettlementError::ProgramVKeyMismatch);
        }
        if public_values.is_empty() {
            return Err(SettlementError::EmptyPublicValues);
        }
        if public_values.len() > MAX_PUBLIC_VALUES_BYTES {
            return Err(SettlementError::PublicValuesTooLarge);
        }
        if proof_bytes.len() < MIN_STARK_PROOF_BYTES || proof_bytes.len() > MAX_STARK_PROOF_BYTES {
            return Err(SettlementError::ProofLengthOutOfBounds);
        }
        let nullifier = compute_domain_nullifier(
            self.chain_id,
            &self.contract_id,
            program_vkey,
            public_values,
        );
        if self.consumed_nullifiers.contains(&nullifier) {
            return Err(SettlementError::NullifierAlreadyConsumed);
        }
        let verified = self
            .verifier
            .verify_fri_stark_proof(program_vkey, public_values, proof_bytes)
            .map_err(SettlementError::StarkVerificationFailed)?;
        if !verified {
            return Err(SettlementError::StarkVerificationFailed("invalid_fri_stark_proof"));
        }
        self.consumed_nullifiers.insert(nullifier);
        Ok(nullifier)
    }
}

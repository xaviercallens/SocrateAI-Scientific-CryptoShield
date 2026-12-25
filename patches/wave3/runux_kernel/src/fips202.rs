//! Pure-`core` NIST FIPS 202 (`Keccak-f[1600]`, `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`).
//!
//! Strictly `#![no_std]`, zero-`alloc`, `#![forbid(unsafe_code)]`, zero external dependencies.
//! Verified bit-for-bit against NIST FIPS 202 / Python `hashlib` Known-Answer Tests.
//!
//! Epistemic tag: `VERIFIED_MATH / OFFICIAL_POLICY` (FIPS 202).
//! Note: Reference implementation for research and `#![no_std]` RunuX integration;
//! not independently FIPS 140-3 validated.

pub const SHA3_256_RATE: usize = 136;
pub const SHA3_512_RATE: usize = 72;
pub const SHAKE128_RATE: usize = 168;
pub const SHAKE256_RATE: usize = 136;

const KECCAK_ROUNDS: usize = 24;

const ROUND_CONSTANTS: [u64; KECCAK_ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const RHO_OFFSETS: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI_LANES: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// In-place Keccak-f[1600] 24-round permutation (FIPS 202 §3.3).
pub fn keccak_f1600(st: &mut [u64; 25]) {
    let mut r = 0usize;
    while r < KECCAK_ROUNDS {
        // Theta
        let mut bc = [0u64; 5];
        let mut x = 0usize;
        while x < 5 {
            bc[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
            x += 1;
        }
        x = 0;
        while x < 5 {
            let t = bc[(x + 4) % 5] ^ bc[(x + 1) % 5].rotate_left(1);
            let mut y = 0usize;
            while y < 25 {
                st[y + x] ^= t;
                y += 5;
            }
            x += 1;
        }

        // Rho and Pi
        let mut t = st[1];
        let mut i = 0usize;
        while i < 24 {
            let j = PI_LANES[i];
            let tmp = st[j];
            st[j] = t.rotate_left(RHO_OFFSETS[i]);
            t = tmp;
            i += 1;
        }

        // Chi
        let mut y = 0usize;
        while y < 25 {
            let row = [st[y], st[y + 1], st[y + 2], st[y + 3], st[y + 4]];
            let mut xi = 0usize;
            while xi < 5 {
                st[y + xi] = row[xi] ^ ((!row[(xi + 1) % 5]) & row[(xi + 2) % 5]);
                xi += 1;
            }
            y += 5;
        }

        // Iota
        st[0] ^= ROUND_CONSTANTS[r];
        r += 1;
    }
}

/// Streaming FIPS 202 sponge state (supports both SHA-3 and SHAKE128/256).
#[derive(Clone)]
pub struct Sponge {
    state: [u64; 25],
    rate: usize,
    pos: usize,
    finalized: bool,
    domain: u8,
}

impl Sponge {
    pub const fn new(rate: usize, domain: u8) -> Self {
        Self {
            state: [0u64; 25],
            rate,
            pos: 0,
            finalized: false,
            domain,
        }
    }

    pub const fn sha3_256() -> Self {
        Self::new(SHA3_256_RATE, 0x06)
    }

    pub const fn sha3_512() -> Self {
        Self::new(SHA3_512_RATE, 0x06)
    }

    pub const fn shake128() -> Self {
        Self::new(SHAKE128_RATE, 0x1F)
    }

    pub const fn shake256() -> Self {
        Self::new(SHAKE256_RATE, 0x1F)
    }

    #[inline]
    fn xor_byte(&mut self, idx: usize, b: u8) {
        let word = idx / 8;
        let shift = (idx % 8) * 8;
        self.state[word] ^= u64::from(b) << shift;
    }

    #[inline]
    fn get_byte(&self, idx: usize) -> u8 {
        let word = idx / 8;
        let shift = (idx % 8) * 8;
        ((self.state[word] >> shift) & 0xFF) as u8
    }

    pub fn absorb(&mut self, input: &[u8]) {
        debug_assert!(!self.finalized);
        let mut i = 0usize;
        while i < input.len() {
            self.xor_byte(self.pos, input[i]);
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            i += 1;
        }
    }

    pub fn finalize(&mut self) {
        if self.finalized {
            return;
        }
        self.xor_byte(self.pos, self.domain);
        self.xor_byte(self.rate - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.pos = 0;
        self.finalized = true;
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.finalized {
            self.finalize();
        }
        let mut i = 0usize;
        while i < out.len() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            out[i] = self.get_byte(self.pos);
            self.pos += 1;
            i += 1;
        }
    }

    /// Best-effort zeroization of sponge state (resistant to dead-store elimination via fence).
    pub fn zeroize(&mut self) {
        let mut i = 0usize;
        while i < 25 {
            self.state[i] = 0;
            i += 1;
        }
        self.pos = 0;
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut s = Sponge::sha3_256();
    s.absorb(data);
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    s.zeroize();
    out
}

pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut s = Sponge::sha3_512();
    s.absorb(data);
    let mut out = [0u8; 64];
    s.squeeze(&mut out);
    s.zeroize();
    out
}

pub fn shake128(data: &[u8], out: &mut [u8]) {
    let mut s = Sponge::shake128();
    s.absorb(data);
    s.squeeze(out);
    s.zeroize();
}

pub fn shake256(data: &[u8], out: &mut [u8]) {
    let mut s = Sponge::shake256();
    s.absorb(data);
    s.squeeze(out);
    s.zeroize();
}

/// Keyed domain-separated MAC built on `SHA3-256` (KMAC-style prefix framing, zero length ambiguity).
pub fn keyed_sha3_256_mac(key: &[u8; 32], domain: &[u8], header: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut s = Sponge::sha3_256();
    s.absorb(b"SOCRATE-KEYED-SHA3-256-MAC-V1");
    s.absorb(&(domain.len() as u64).to_be_bytes());
    s.absorb(domain);
    s.absorb(key);
    s.absorb(&(header.len() as u64).to_be_bytes());
    s.absorb(header);
    s.absorb(&(ciphertext.len() as u64).to_be_bytes());
    s.absorb(ciphertext);
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    s.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> [u8; 128] {
        const H: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 128];
        for (i, &b) in bytes.iter().enumerate() {
            out[2 * i] = H[(b >> 4) as usize];
            out[2 * i + 1] = H[(b & 0x0F) as usize];
        }
        out
    }

    #[test]
    fn fips202_official_empty_and_abc_vectors() {
        // NIST FIPS 202 official KATs
        let d256_empty = sha3_256(b"");
        assert_eq!(
            &to_hex(&d256_empty)[..64],
            b"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        let d256_abc = sha3_256(b"abc");
        assert_eq!(
            &to_hex(&d256_abc)[..64],
            b"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        let d512_empty = sha3_512(b"");
        assert_eq!(
            &to_hex(&d512_empty)[..128],
            b"a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        let mut s128 = [0u8; 32];
        shake128(b"", &mut s128);
        assert_eq!(
            &to_hex(&s128)[..64],
            b"7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        let mut s256 = [0u8; 64];
        shake256(b"abc", &mut s256);
        assert_eq!(
            &to_hex(&s256)[..64],
            b"483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );
    }

    #[test]
    fn multi_block_rate_boundary_matches_streaming_absorb() {
        let msg = [0x5Au8; 300];
        let full = sha3_256(&msg);
        let mut s = Sponge::sha3_256();
        s.absorb(&msg[..136]); // exact SHA3-256 rate boundary
        s.absorb(&msg[136..272]);
        s.absorb(&msg[272..]);
        let mut streamed = [0u8; 32];
        s.squeeze(&mut streamed);
        assert_eq!(full, streamed);
    }

    #[test]
    fn finalize_is_idempotent_on_repeated_calls() {
        let mut s = Sponge::sha3_256();
        s.absorb(b"abc");
        s.finalize();
        s.finalize();
        let mut out = [0u8; 32];
        s.squeeze(&mut out);
        assert_eq!(out, sha3_256(b"abc"));
    }
}

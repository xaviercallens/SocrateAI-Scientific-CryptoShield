#![forbid(unsafe_code)]
//! Phase 5C — Native `--release` Rust `dudect` Timing Harness for RunuX PQC Primitives.
//!
//! Runs random-interleaved measurements (`std::time::Instant`) on compiled native code for:
//!   1. `esp_rfc8784_ppk::ct_eq` (equal vs first-byte mismatch)
//!   2. `chacha20_poly1305::open_in_place` (valid tag vs tampered tag)
//!   3. `mlkem_fips203::mlkem768::decaps_internal` (valid ct vs tampered ct -> implicit reject)
//!
//! Emits JSON timing arrays (`class_a_ns`, `class_b_ns`) consumable directly by
//! `socrate_crypto.mini_cirg.detect_timing_leakage_welch()` along with host architecture
//! metadata (`cross_silicon_proven: false` — never substitutes for per-target hardware validation
//! against Apple Silicon GoFetch DMP or AMD Zen 5 Hertzbleed DVFS).

use core::hint::black_box;
use runux_pp26_4956_crypto_guard::chacha20_poly1305::{open_in_place, seal_in_place, ChaCha20Key};
use runux_pp26_4956_crypto_guard::esp_rfc8784_ppk::ct_eq;
use runux_pp26_4956_crypto_guard::mlkem_fips203::mlkem768;
use std::time::Instant;

struct XorShift64(u64);
impl XorShift64 {
    fn next_bit(&mut self) -> bool {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x & 1) == 1
    }
}

fn measure_interleaved<F>(n_total: usize, seed: u64, mut f: F) -> (Vec<u64>, Vec<u64>)
where
    F: FnMut(bool),
{
    let mut rng = XorShift64(seed);
    let mut classes = Vec::with_capacity(n_total);
    for _ in 0..n_total {
        classes.push(rng.next_bit());
    }
    // Untimed warmup
    for &c in classes.iter().take(64.min(n_total)) {
        f(c);
    }
    let mut class_a = Vec::with_capacity(n_total / 2 + 16);
    let mut class_b = Vec::with_capacity(n_total / 2 + 16);
    for &c in &classes {
        let t0 = Instant::now();
        f(c);
        let dt = t0.elapsed().as_nanos() as u64;
        if c {
            class_b.push(dt);
        } else {
            class_a.push(dt);
        }
    }
    (class_a, class_b)
}

fn fmt_u64_vec(v: &[u64]) -> String {
    let mut s = String::with_capacity(v.len() * 6 + 2);
    s.push('[');
    for (i, x) in v.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&x.to_string());
    }
    s.push(']');
    s
}

fn main() {
    let n_fast: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000);
    let n_kem: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(160);

    // 1. ct_eq (32 bytes)
    let a32 = [0x5Au8; 32];
    let mut b32 = [0x5Au8; 32];
    b32[0] ^= 0x01;
    let (ct_a, ct_b) = measure_interleaved(n_fast, 0x1111_2222_3333_4444, |is_b| {
        let rhs = if is_b { &b32 } else { &a32 };
        let res = ct_eq(black_box(&a32), black_box(rhs));
        black_box(res);
    });

    // 2. ChaCha20-Poly1305 open_in_place (valid vs tampered tag)
    let key = ChaCha20Key::from_bytes(&[0x33u8; 32]).unwrap();
    let nonce = [0x12u8; 12];
    let aad = b"runux-dudect-aad";
    let mut ct_valid = [0x42u8; 64];
    let tag_valid = seal_in_place(&key, &nonce, aad, &mut ct_valid);
    let mut tag_bad = tag_valid;
    tag_bad[0] ^= 0x80;
    let (aead_a, aead_b) = measure_interleaved(n_fast, 0x5555_6666_7777_8888, |is_b| {
        let mut buf = black_box(ct_valid);
        let tag = if is_b { &tag_bad } else { &tag_valid };
        let res = open_in_place(&key, &nonce, aad, &mut buf, black_box(tag));
        let _ = black_box(res);
    });

    // 3. ML-KEM-768 decaps_internal (valid ct vs tampered ct -> IND-CCA2 implicit reject)
    let (ek, dk) = mlkem768::keygen_internal(&[0x19u8; 32], &[0x2Au8; 32]);
    let (ct_ok, _) = mlkem768::encaps_internal(&ek, &[0x3Bu8; 32]).unwrap();
    let mut ct_tampered = ct_ok;
    ct_tampered[0] ^= 0x01;
    let (kem_a, kem_b) = measure_interleaved(n_kem, 0x9999_AAAA_BBBB_CCCC, |is_b| {
        let c = if is_b { &ct_tampered } else { &ct_ok };
        let ss = mlkem768::decaps_internal(black_box(&dk), black_box(c));
        black_box(ss.to_bytes());
    });

    println!(
        "{{\"schema\":\"socrateai.runux_native_dudect/v1\",\"arch\":\"{}\",\"os\":\"{}\",\"cross_silicon_proven\":false,\"benches\":{{\"ct_eq\":{{\"class_a_ns\":{},\"class_b_ns\":{}}},\"chacha20_poly1305_open\":{{\"class_a_ns\":{},\"class_b_ns\":{}}},\"mlkem768_decaps\":{{\"class_a_ns\":{},\"class_b_ns\":{}}}}}}}",
        std::env::consts::ARCH,
        std::env::consts::OS,
        fmt_u64_vec(&ct_a),
        fmt_u64_vec(&ct_b),
        fmt_u64_vec(&aead_a),
        fmt_u64_vec(&aead_b),
        fmt_u64_vec(&kem_a),
        fmt_u64_vec(&kem_b),
    );
}

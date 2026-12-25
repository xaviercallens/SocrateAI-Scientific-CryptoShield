//! Cross-implementation FIPS 203 ML-KEM-768 & ML-KEM-1024 differential test vectors.
//!
//! Expected digests and shared secrets were generated independently by compiling
//! `anthropics/crypto-notes` note `000003-fast-mlkem-mldsa` (`fastpq`, C11 + x86-64 AVX2,
//! commit `a9d52cd`, dual-licensed MIT / CC0 1.0) on deterministic inputs:
//!   - `d = 0x00, 0x01, ..., 0x1f`
//!   - `z = 0x20, 0x21, ..., 0x3f`
//!   - `m = [0x42; 32]`
//!   - tampered ciphertext: `ct_bad[0] = ct[0] ^ 0x01` (Fujisaki-Okamoto implicit rejection)
//!
//! Matching `ek`, `dk`, `ct` SHA3-256 digests plus both `ss_ok` and `ss_bad` proves
//! bit-for-bit FIPS 203 interoperability between CryptoShield's portable `#![no_std]` Rust
//! implementation and the independent C11/AVX2 `fastpq` implementation.

use runux_pp26_4956_crypto_guard::fips202::sha3_256;
use runux_pp26_4956_crypto_guard::mlkem_fips203::{mlkem1024, mlkem768};

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

fn deterministic_inputs() -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    for i in 0..32 {
        d[i] = i as u8;
        z[i] = (32 + i) as u8;
    }
    (d, z, [0x42u8; 32])
}

#[test]
fn mlkem768_matches_anthropic_000003_fastpq_bit_for_bit() {
    let (d, z, m) = deterministic_inputs();
    let (ek, dk) = mlkem768::keygen_internal(&d, &z);
    let (ct, ss_enc) = mlkem768::encaps_internal(&ek, &m).expect("valid ML-KEM-768 ek");
    let ss_ok = mlkem768::decaps_internal(&dk, &ct);
    assert_eq!(ss_enc.to_bytes(), ss_ok.to_bytes());

    let mut ct_bad = ct;
    ct_bad[0] ^= 0x01;
    let ss_bad = mlkem768::decaps_internal(&dk, &ct_bad);
    assert_ne!(ss_ok.to_bytes(), ss_bad.to_bytes());

    assert_eq!(
        to_hex(&sha3_256(&ek)),
        "a24e16d8f8f9383a95b77050f4d9fd2f5733eec1d63ef3c23ebf9918173669a7"
    );
    assert_eq!(
        to_hex(&sha3_256(&dk)),
        "1149f17c3c4ac6ab1e3e2d9d8bd0171355ac0fa31bb8855c48ceade874c0864b"
    );
    assert_eq!(
        to_hex(&sha3_256(&ct)),
        "e9a0824664dba3f8f3c86ecb43a0c889030947ff01d276d04d46c204b62fc221"
    );
    assert_eq!(
        to_hex(&ss_ok.to_bytes()),
        "b83e7f23b33f909715c7a50b0d4b1f6684d53e1f4b9056f803b29f058ccb5566"
    );
    assert_eq!(
        to_hex(&ss_bad.to_bytes()),
        "3816af13752429d4e8b800fd2c691b3254d09ed953cf287c99453d3d8057b41e"
    );
}

#[test]
fn mlkem1024_matches_anthropic_000003_fastpq_bit_for_bit() {
    let (d, z, m) = deterministic_inputs();
    let (ek, dk) = mlkem1024::keygen_internal(&d, &z);
    let (ct, ss_enc) = mlkem1024::encaps_internal(&ek, &m).expect("valid ML-KEM-1024 ek");
    let ss_ok = mlkem1024::decaps_internal(&dk, &ct);
    assert_eq!(ss_enc.to_bytes(), ss_ok.to_bytes());

    let mut ct_bad = ct;
    ct_bad[0] ^= 0x01;
    let ss_bad = mlkem1024::decaps_internal(&dk, &ct_bad);
    assert_ne!(ss_ok.to_bytes(), ss_bad.to_bytes());

    assert_eq!(
        to_hex(&sha3_256(&ek)),
        "61349e5c131a7e116a0463861d7d18663c5627c38c7147ddaadfd48acd7a4535"
    );
    assert_eq!(
        to_hex(&sha3_256(&dk)),
        "f0db5d938027fcd9bad87847d52c14cf0c4abcf0703b749793f212111ffb303b"
    );
    assert_eq!(
        to_hex(&sha3_256(&ct)),
        "332ad96959499e023f53a96dcb106525deb6a3fbcb674324fe432acca9b3d545"
    );
    assert_eq!(
        to_hex(&ss_ok.to_bytes()),
        "dde5bda1124813a06cdcc735df4926b412e014ec3271a3a2fb0340e667183279"
    );
    assert_eq!(
        to_hex(&ss_bad.to_bytes()),
        "3cf76b5d88b6b780cb21a8724e3cdc32c1a79c23fb59f401f80f13cedb19fd1a"
    );
}

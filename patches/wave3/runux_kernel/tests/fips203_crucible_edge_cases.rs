#![forbid(unsafe_code)]
//! Crucible-inspired FIPS 203 (`ML-KEM-768` & `ML-KEM-1024`) edge-case negative test suite.
//!
//! Independently verifies:
//! 1. FIPS 203 §7.2 encapsulation-key modulus validation (`validate_encaps_key` & `encaps_internal`)
//!    rejecting illegal coefficients `3329` (`q`), `3330`, `4095` in BOTH even and odd 12-bit slots
//!    across first, middle, and final polynomials, while accepting maximal legal coefficient `3328`.
//! 2. FIPS 203 Algorithm 18 IND-CCA2 implicit rejection (`decaps_internal`): bit-flips across every
//!    ciphertext region (`c1` start/middle/end, `c2` start/end) MUST return exact `SHAKE256(z || ct)`,
//!    never leak the real shared secret, and remain distinct across different tampered ciphertexts.
//! 3. Corrupted internal decapsulation-key components (`H(ek)` mismatch, `ek` mismatch, `z` change).
//! 4. Boundary deterministic seeds (`0x00`, `0xFF`), distinct-message isolation, and cross-keypair
//!    decapsulation rejection.

use runux_pp26_4956_crypto_guard::fips202::shake256;
use runux_pp26_4956_crypto_guard::mlkem_fips203::{
    mlkem1024, mlkem768, MlKemError, MLKEM1024_CT_LEN, MLKEM1024_EK_LEN, MLKEM1024_K,
    MLKEM768_CT_LEN, MLKEM768_EK_LEN, MLKEM768_K, Q,
};

/// Overwrite a single 12-bit coefficient at `(poly_idx, coeff_idx)` in a ByteEncode_12 buffer.
/// Pair `(c0, c1)` packs into 3 bytes as:
///   b0 = c0 & 0xFF
///   b1 = (c0 >> 8) | ((c1 & 0x0F) << 4)
///   b2 = c1 >> 4
fn set_12bit_coeff(ek: &mut [u8], poly_idx: usize, coeff_idx: usize, val: u16) {
    assert!(coeff_idx < 256);
    assert!(val < 4096);
    let pair = coeff_idx / 2;
    let base = poly_idx * 384 + pair * 3;
    if coeff_idx % 2 == 0 {
        ek[base] = (val & 0xFF) as u8;
        ek[base + 1] = (ek[base + 1] & 0xF0) | (((val >> 8) & 0x0F) as u8);
    } else {
        ek[base + 1] = (ek[base + 1] & 0x0F) | (((val & 0x0F) as u8) << 4);
        ek[base + 2] = ((val >> 4) & 0xFF) as u8;
    }
}

fn expected_implicit_reject(z: &[u8; 32], ct: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 + ct.len());
    buf.extend_from_slice(z);
    buf.extend_from_slice(ct);
    let mut out = [0u8; 32];
    shake256(&buf, &mut out);
    out
}

#[test]
fn mlkem768_modulus_check_rejects_noncanonical_coeffs_even_odd_and_all_polys() {
    let d = [0x11u8; 32];
    let z = [0x22u8; 32];
    let m = [0x33u8; 32];
    let (ek, _dk) = mlkem768::keygen_internal(&d, &z);
    assert!(mlkem768::validate_encaps_key(&ek));

    let positions = [0usize, 1, 126, 127, 254, 255];
    let illegal_vals = [Q, Q + 1, 4095u16];

    for poly_idx in 0..MLKEM768_K {
        for &coeff_idx in &positions {
            // Maximal legal coefficient q - 1 = 3328 MUST still pass §7.2 modulus check.
            let mut ek_max_legal = ek;
            set_12bit_coeff(&mut ek_max_legal, poly_idx, coeff_idx, Q - 1);
            assert!(
                mlkem768::validate_encaps_key(&ek_max_legal),
                "q-1=3328 must be accepted at poly={poly_idx}, coeff={coeff_idx}"
            );
            assert!(mlkem768::encaps_internal(&ek_max_legal, &m).is_ok());

            // Every non-canonical value >= q MUST fail both validate_encaps_key and encaps_internal.
            for &bad_val in &illegal_vals {
                let mut ek_bad = ek;
                set_12bit_coeff(&mut ek_bad, poly_idx, coeff_idx, bad_val);
                assert!(
                    !mlkem768::validate_encaps_key(&ek_bad),
                    "illegal coeff {bad_val} must be rejected at poly={poly_idx}, coeff={coeff_idx}"
                );
                assert!(
                    matches!(
                        mlkem768::encaps_internal(&ek_bad, &m),
                        Err(MlKemError::InvalidEncapsKeyModulus)
                    ),
                    "encaps_internal must return InvalidEncapsKeyModulus for {bad_val}"
                );
            }
        }
    }

    // Mutating trailing 32-byte seed rho preserves canonical coefficients -> still valid ek
    let mut ek_rho_mod = ek;
    ek_rho_mod[MLKEM768_EK_LEN - 1] ^= 0x80;
    assert!(mlkem768::validate_encaps_key(&ek_rho_mod));
    let (_, ss_orig) = mlkem768::encaps_internal(&ek, &m).unwrap();
    let (_, ss_rho) = mlkem768::encaps_internal(&ek_rho_mod, &m).unwrap();
    assert_ne!(ss_orig.to_bytes(), ss_rho.to_bytes());
}

#[test]
fn mlkem1024_modulus_check_rejects_noncanonical_coeffs_even_odd_and_all_polys() {
    let d = [0x44u8; 32];
    let z = [0x55u8; 32];
    let m = [0x66u8; 32];
    let (ek, _dk) = mlkem1024::keygen_internal(&d, &z);
    assert!(mlkem1024::validate_encaps_key(&ek));

    let positions = [0usize, 1, 127, 128, 254, 255];
    let illegal_vals = [Q, Q + 1, 4095u16];

    for poly_idx in 0..MLKEM1024_K {
        for &coeff_idx in &positions {
            let mut ek_max_legal = ek;
            set_12bit_coeff(&mut ek_max_legal, poly_idx, coeff_idx, Q - 1);
            assert!(mlkem1024::validate_encaps_key(&ek_max_legal));
            assert!(mlkem1024::encaps_internal(&ek_max_legal, &m).is_ok());

            for &bad_val in &illegal_vals {
                let mut ek_bad = ek;
                set_12bit_coeff(&mut ek_bad, poly_idx, coeff_idx, bad_val);
                assert!(!mlkem1024::validate_encaps_key(&ek_bad));
                assert!(matches!(
                    mlkem1024::encaps_internal(&ek_bad, &m),
                    Err(MlKemError::InvalidEncapsKeyModulus)
                ));
            }
        }
    }

    let mut ek_rho_mod = ek;
    ek_rho_mod[MLKEM1024_EK_LEN - 1] ^= 0x01;
    assert!(mlkem1024::validate_encaps_key(&ek_rho_mod));
}

#[test]
fn mlkem768_implicit_rejection_matches_exact_shake256_across_all_ct_and_dk_faults() {
    let d = [0x71u8; 32];
    let z = [0x82u8; 32];
    let m = [0x93u8; 32];
    let (ek, dk) = mlkem768::keygen_internal(&d, &z);
    let (ct, ss_enc) = mlkem768::encaps_internal(&ek, &m).unwrap();
    let ss_dec = mlkem768::decaps_internal(&dk, &ct);
    assert_eq!(ss_enc.to_bytes(), ss_dec.to_bytes());

    // c1 is bytes [0..960), c2 is bytes [960..1088)
    let flip_offsets = [0usize, 1, 480, 959, 960, 1024, MLKEM768_CT_LEN - 1];
    let mut seen_rejects = Vec::new();
    for &off in &flip_offsets {
        let mut ct_bad = ct;
        ct_bad[off] ^= 0x01;
        let ss_rej = mlkem768::decaps_internal(&dk, &ct_bad);
        let expected = expected_implicit_reject(&z, &ct_bad);
        assert_eq!(
            ss_rej.to_bytes(),
            expected,
            "ML-KEM-768 implicit rejection must equal exact SHAKE256(z || ct) at offset {off}"
        );
        assert_ne!(ss_rej.to_bytes(), ss_enc.to_bytes());
        assert!(!seen_rejects.contains(&expected));
        seen_rejects.push(expected);
    }

    // Corrupting H(ek) inside dk (offset 1152 + 1184 = 2336) must trigger exact SHAKE256(z || ct)
    let mut dk_bad_hek = dk;
    dk_bad_hek[1152 + MLKEM768_EK_LEN] ^= 0x40;
    let ss_bad_hek = mlkem768::decaps_internal(&dk_bad_hek, &ct);
    assert_eq!(ss_bad_hek.to_bytes(), expected_implicit_reject(&z, &ct));
    assert_ne!(ss_bad_hek.to_bytes(), ss_enc.to_bytes());

    // Corrupting embedded ek inside dk (offset 1152) must trigger exact SHAKE256(z || ct)
    let mut dk_bad_ek = dk;
    dk_bad_ek[1152] ^= 0x01;
    let ss_bad_ek = mlkem768::decaps_internal(&dk_bad_ek, &ct);
    assert_eq!(ss_bad_ek.to_bytes(), expected_implicit_reject(&z, &ct));
    assert_ne!(ss_bad_ek.to_bytes(), ss_enc.to_bytes());

    // Replacing z inside dk preserves valid decaps, but changes implicit rejection secret to SHAKE256(z' || ct)
    let z_alt = [0xA5u8; 32];
    let mut dk_alt_z = dk;
    dk_alt_z[dk.len() - 32..].copy_from_slice(&z_alt);
    assert_eq!(mlkem768::decaps_internal(&dk_alt_z, &ct).to_bytes(), ss_enc.to_bytes());
    let mut ct_bad = ct;
    ct_bad[0] ^= 0x80;
    assert_eq!(
        mlkem768::decaps_internal(&dk_alt_z, &ct_bad).to_bytes(),
        expected_implicit_reject(&z_alt, &ct_bad)
    );
}

#[test]
fn mlkem1024_implicit_rejection_and_cross_keypair_and_boundary_seeds() {
    // Boundary all-0x00 and all-0xFF seeds must roundtrip cleanly and yield non-zero secrets.
    for byte in [0x00u8, 0xFFu8] {
        let d = [byte; 32];
        let z = [byte ^ 0x5A; 32];
        let m = [byte ^ 0xA5; 32];
        let (ek, dk) = mlkem1024::keygen_internal(&d, &z);
        assert!(mlkem1024::validate_encaps_key(&ek));
        let (ct, ss_enc) = mlkem1024::encaps_internal(&ek, &m).unwrap();
        let ss_dec = mlkem1024::decaps_internal(&dk, &ct);
        assert_eq!(ss_enc.to_bytes(), ss_dec.to_bytes());
        assert_ne!(ss_enc.to_bytes(), [0u8; 32]);

        // c1 is bytes [0..1408), c2 is bytes [1408..1568)
        for off in [0usize, 704, 1407, 1408, MLKEM1024_CT_LEN - 1] {
            let mut ct_bad = ct;
            ct_bad[off] ^= 0x04;
            let ss_rej = mlkem1024::decaps_internal(&dk, &ct_bad);
            assert_eq!(ss_rej.to_bytes(), expected_implicit_reject(&z, &ct_bad));
            assert_ne!(ss_rej.to_bytes(), ss_enc.to_bytes());
        }
    }

    // Cross-keypair decapsulation: ct for keypair A decapsulated by dk_B yields SHAKE256(z_B || ct)
    let (ek_a, _dk_a) = mlkem1024::keygen_internal(&[0x01; 32], &[0x02; 32]);
    let z_b = [0x04; 32];
    let (_ek_b, dk_b) = mlkem1024::keygen_internal(&[0x03; 32], &z_b);
    let (ct_a, ss_a) = mlkem1024::encaps_internal(&ek_a, &[0x05; 32]).unwrap();
    let ss_cross = mlkem1024::decaps_internal(&dk_b, &ct_a);
    assert_eq!(ss_cross.to_bytes(), expected_implicit_reject(&z_b, &ct_a));
    assert_ne!(ss_cross.to_bytes(), ss_a.to_bytes());

    // Distinct messages under the same ek produce distinct ciphertexts and distinct secrets
    let (ct_m1, ss_m1) = mlkem1024::encaps_internal(&ek_a, &[0x10; 32]).unwrap();
    let (ct_m2, ss_m2) = mlkem1024::encaps_internal(&ek_a, &[0x11; 32]).unwrap();
    assert_ne!(ct_m1, ct_m2);
    assert_ne!(ss_m1.to_bytes(), ss_m2.to_bytes());
}

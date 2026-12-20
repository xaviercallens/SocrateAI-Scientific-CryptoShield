#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! `runux-pqc-probe` — Self-contained benchmark & adversarial verification binary for the
//! pure-`core` FIPS 202 / FIPS 203 / RFC 10024-style PQC encryption layer over RunuX `kcore`.
//!
//! Emits deterministic JSON lines consumed by `socrate_crypto.qc_resistance_bench`.

use runux_pp26_4956_crypto_guard::esp_rfc8784_ppk::PpkSecret;
use runux_pp26_4956_crypto_guard::fips202::{sha3_256, sha3_512, shake128, shake256};
use runux_pp26_4956_crypto_guard::mlkem_fips203::{mlkem1024, mlkem768, MlKemError};
use runux_pp26_4956_crypto_guard::pqc_envelope::{
    open_envelope, seal_envelope, PqcError, PqcSuite, ReplayWindow, HEADER_LEN, NONCE_LEN,
};
use runux_pp26_4956_crypto_guard::runux_kcore::{TelemetryRing, UPSTREAM_COMMIT as RUNUX_COMMIT};
use std::env;
use std::time::Instant;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let pair = core::str::from_utf8(&bytes[i..i + 2]).map_err(|_| "non-utf8".to_string())?;
        let val = u8::from_str_radix(pair, 16).map_err(|_| "invalid hex".to_string())?;
        out.push(val);
    }
    Ok(out)
}

fn run_fips202_kat(msg_hex: &str) -> Result<String, String> {
    let msg = from_hex(msg_hex)?;
    let d256 = sha3_256(&msg);
    let d512 = sha3_512(&msg);
    let mut s128 = [0u8; 32];
    shake128(&msg, &mut s128);
    let mut s256 = [0u8; 64];
    shake256(&msg, &mut s256);
    Ok(format!(
        "{{\"sha3_256\":\"{}\",\"sha3_512\":\"{}\",\"shake128_32\":\"{}\",\"shake256_64\":\"{}\"}}",
        to_hex(&d256),
        to_hex(&d512),
        to_hex(&s128),
        to_hex(&s256),
    ))
}

fn run_adversarial_and_bench(iters: usize) -> String {
    let d = [0x13u8; 32];
    let z = [0x37u8; 32];
    let m = [0x42u8; 32];
    let nonce = [0x07u8; NONCE_LEN];
    let aad = b"cryptoshield-qc-resistance-bench";
    let msg = b"Post-quantum confidentiality check over RunuX kcore";
    let ppk = PpkSecret::from_slice(&[0x9Au8; 32], b"qc-bench-ppk").unwrap();
    let css = [0x5Cu8; 32];
    let mut ring: TelemetryRing<4096> = TelemetryRing::new();

    // ML-KEM-768 timing & checks
    let t0 = Instant::now();
    let (ek768, dk768) = mlkem768::keygen_internal(&d, &z);
    for _ in 1..iters {
        let _ = core::hint::black_box(mlkem768::keygen_internal(&d, &z));
    }
    let kg768_us = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let t1 = Instant::now();
    let (ct768, ss768) = mlkem768::encaps_internal(&ek768, &m).unwrap();
    for _ in 1..iters {
        let _ = core::hint::black_box(mlkem768::encaps_internal(&ek768, &m));
    }
    let enc768_us = t1.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let t2 = Instant::now();
    let ss768_d = mlkem768::decaps_internal(&dk768, &ct768);
    for _ in 1..iters {
        let _ = core::hint::black_box(mlkem768::decaps_internal(&dk768, &ct768));
    }
    let dec768_us = t2.elapsed().as_secs_f64() * 1e6 / iters as f64;
    let mlkem768_ok = ss768.ct_eq_bytes(&ss768_d.to_bytes());

    // ML-KEM-1024 timing & checks
    let t3 = Instant::now();
    let (ek1024, dk1024) = mlkem1024::keygen_internal(&d, &z);
    for _ in 1..iters {
        let _ = core::hint::black_box(mlkem1024::keygen_internal(&d, &z));
    }
    let kg1024_us = t3.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let t4 = Instant::now();
    let (ct1024, ss1024) = mlkem1024::encaps_internal(&ek1024, &m).unwrap();
    for _ in 1..iters {
        let _ = core::hint::black_box(mlkem1024::encaps_internal(&ek1024, &m));
    }
    let enc1024_us = t4.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let t5 = Instant::now();
    let ss1024_d = mlkem1024::decaps_internal(&dk1024, &ct1024);
    for _ in 1..iters {
        let _ = core::hint::black_box(mlkem1024::decaps_internal(&dk1024, &ct1024));
    }
    let dec1024_us = t5.elapsed().as_secs_f64() * 1e6 / iters as f64;
    let mlkem1024_ok = ss1024.ct_eq_bytes(&ss1024_d.to_bytes());

    // Adversarial suite on live compiled PQC envelope
    let mut bad_ek = ek1024;
    bad_ek[0] = 0xFF;
    bad_ek[1] = 0x0F;
    let ek_modulus_rejected =
        mlkem1024::encaps_internal(&bad_ek, &m).err() == Some(MlKemError::InvalidEncapsKeyModulus);
    if ek_modulus_rejected {
        ring.push_event(b"REJECT:EK_MODULUS");
    }

    let mut bad_ct1024 = ct1024;
    bad_ct1024[10] ^= 0x01;
    let ss_reject = mlkem1024::decaps_internal(&dk1024, &bad_ct1024);
    let mut j_in = [0u8; 32 + 1568];
    j_in[..32].copy_from_slice(&z);
    j_in[32..].copy_from_slice(&bad_ct1024);
    let mut j_exp = [0u8; 32];
    shake256(&j_in, &mut j_exp);
    let ind_cca2_implicit_reject = !ss1024.ct_eq_bytes(&ss_reject.to_bytes()) && ss_reject.ct_eq_bytes(&j_exp);
    if ind_cca2_implicit_reject {
        ring.push_event(b"OK:IND_CCA2_IMPLICIT_REJECT");
    }

    // Hybrid SecP384r1MLKEM1024 + PPK envelope seal/open & tamper battery
    let mut sealed = [0u8; 2048];
    let mut opened = [0u8; 256];
    let mut rw = ReplayWindow::new();
    let sealed_len = seal_envelope(
        PqcSuite::SecP384r1MlKem1024,
        &ek1024,
        &m,
        Some(&css),
        Some(&ppk),
        10,
        &nonce,
        aad,
        msg,
        &mut sealed,
    )
    .unwrap();
    let (_, _, open_len) = open_envelope(
        &sealed[..sealed_len],
        &dk1024,
        Some(&css),
        Some(&ppk),
        aad,
        Some(&mut rw),
        &mut opened,
    )
    .unwrap();
    let envelope_roundtrip_ok = &opened[..open_len] == msg;

    let replay_rejected = open_envelope(
        &sealed[..sealed_len],
        &dk1024,
        Some(&css),
        Some(&ppk),
        aad,
        Some(&mut rw),
        &mut opened,
    )
    .err()
        == Some(PqcError::ReplayDetected);

    let mut tampered_body = sealed;
    tampered_body[sealed_len - 1] ^= 0x01;
    let tag_tamper_rejected = open_envelope(
        &tampered_body[..sealed_len],
        &dk1024,
        Some(&css),
        Some(&ppk),
        aad,
        None,
        &mut opened,
    )
    .err()
        == Some(PqcError::AuthenticationFailed);

    let mut tampered_kem = sealed;
    tampered_kem[HEADER_LEN + 5] ^= 0x02;
    let kem_tamper_rejected = open_envelope(
        &tampered_kem[..sealed_len],
        &dk1024,
        Some(&css),
        Some(&ppk),
        aad,
        None,
        &mut opened,
    )
    .err()
        == Some(PqcError::AuthenticationFailed);

    let mut tampered_hdr = sealed;
    tampered_hdr[8] ^= 0x01;
    let hdr_csum_rejected = open_envelope(
        &tampered_hdr[..sealed_len],
        &dk1024,
        Some(&css),
        Some(&ppk),
        aad,
        None,
        &mut opened,
    )
    .err()
        == Some(PqcError::HeaderChecksumMismatch);

    let classical_downgrade_rejected =
        PqcSuite::from_wire_id(0x0017).err() == Some(PqcError::ClassicalDowngradeRejected)
            && PqcSuite::from_wire_id(0x001D).err() == Some(PqcError::ClassicalDowngradeRejected);

    let zero_secret_rejected = seal_envelope(
        PqcSuite::X25519MlKem768,
        &ek768,
        &m,
        Some(&[0u8; 32]),
        None,
        11,
        &nonce,
        aad,
        msg,
        &mut sealed,
    )
    .err()
        == Some(PqcError::ZeroSecretRejected);

    let missing_ppk_rejected = seal_envelope(
        PqcSuite::MlKem1024Ppk256,
        &ek1024,
        &m,
        None,
        None,
        12,
        &nonce,
        aad,
        msg,
        &mut sealed,
    )
    .err()
        == Some(PqcError::MissingRequiredPpk);

    let all_passed = mlkem768_ok
        && mlkem1024_ok
        && ek_modulus_rejected
        && ind_cca2_implicit_reject
        && envelope_roundtrip_ok
        && replay_rejected
        && tag_tamper_rejected
        && kem_tamper_rejected
        && hdr_csum_rejected
        && classical_downgrade_rejected
        && zero_secret_rejected
        && missing_ppk_rejected;

    format!(
        concat!(
            "{{\"epistemic_tag\":\"EXPERIMENTAL_REFERENCE_CRYPTO\",\"runux_kcore_commit\":\"{}\",",
            "\"iterations\":{},\"all_passed\":{},",
            "\"mlkem768_ek_bytes\":{},\"mlkem768_ct_bytes\":{},",
            "\"mlkem1024_ek_bytes\":{},\"mlkem1024_ct_bytes\":{},",
            "\"timings_us\":{{\"mlkem768_keygen\":{:.2},\"mlkem768_encaps\":{:.2},\"mlkem768_decaps\":{:.2},",
            "\"mlkem1024_keygen\":{:.2},\"mlkem1024_encaps\":{:.2},\"mlkem1024_decaps\":{:.2}}},",
            "\"checks\":{{\"mlkem768_roundtrip\":{},\"mlkem1024_roundtrip\":{},",
            "\"ek_modulus_rejected\":{},\"ind_cca2_implicit_reject\":{},",
            "\"envelope_roundtrip\":{},\"replay_rejected\":{},",
            "\"tag_tamper_rejected\":{},\"kem_tamper_rejected\":{},",
            "\"hdr_csum_rejected\":{},\"classical_downgrade_rejected\":{},",
            "\"zero_secret_rejected\":{},\"missing_ppk_rejected\":{}}},",
            "\"runux_ring_events\":{},\"mlkem1024_ek_sha3_256\":\"{}\"}}"
        ),
        RUNUX_COMMIT,
        iters,
        all_passed,
        ek768.len(),
        ct768.len(),
        ek1024.len(),
        ct1024.len(),
        kg768_us,
        enc768_us,
        dec768_us,
        kg1024_us,
        enc1024_us,
        dec1024_us,
        mlkem768_ok,
        mlkem1024_ok,
        ek_modulus_rejected,
        ind_cca2_implicit_reject,
        envelope_roundtrip_ok,
        replay_rejected,
        tag_tamper_rejected,
        kem_tamper_rejected,
        hdr_csum_rejected,
        classical_downgrade_rejected,
        zero_secret_rejected,
        missing_ppk_rejected,
        ring.events_pushed(),
        to_hex(&sha3_256(&ek1024)),
    )
}

fn to_arr32(hex_str: &str) -> Result<[u8; 32], String> {
    let v = from_hex(hex_str)?;
    v.try_into().map_err(|_| "expected exactly 32 bytes (64 hex chars)".to_string())
}

fn run_mlkem_kat(variant: &str, d_hex: &str, z_hex: &str, m_hex: &str) -> Result<String, String> {
    let d = to_arr32(d_hex)?;
    let z = to_arr32(z_hex)?;
    let m = to_arr32(m_hex)?;
    match variant {
        "768" => {
            let (ek, dk) = mlkem768::keygen_internal(&d, &z);
            let (ct, ss_enc) = mlkem768::encaps_internal(&ek, &m).map_err(|e| format!("{e:?}"))?;
            let ss_dec = mlkem768::decaps_internal(&dk, &ct);
            let mut bad_ct = ct;
            bad_ct[0] ^= 0x01;
            let ss_rej = mlkem768::decaps_internal(&dk, &bad_ct);
            Ok(format!(
                concat!(
                    "{{\"variant\":\"ML-KEM-768\",\"ek_sha3_256\":\"{}\",\"dk_sha3_256\":\"{}\",",
                    "\"ct_sha3_256\":\"{}\",\"ss_hex\":\"{}\",\"ss_dec_matches\":{},\"ss_reject_hex\":\"{}\"}}"
                ),
                to_hex(&sha3_256(&ek)),
                to_hex(&sha3_256(&dk)),
                to_hex(&sha3_256(&ct)),
                to_hex(&ss_enc.to_bytes()),
                ss_enc.ct_eq_bytes(&ss_dec.to_bytes()),
                to_hex(&ss_rej.to_bytes()),
            ))
        }
        "1024" => {
            let (ek, dk) = mlkem1024::keygen_internal(&d, &z);
            let (ct, ss_enc) = mlkem1024::encaps_internal(&ek, &m).map_err(|e| format!("{e:?}"))?;
            let ss_dec = mlkem1024::decaps_internal(&dk, &ct);
            let mut bad_ct = ct;
            bad_ct[0] ^= 0x01;
            let ss_rej = mlkem1024::decaps_internal(&dk, &bad_ct);
            Ok(format!(
                concat!(
                    "{{\"variant\":\"ML-KEM-1024\",\"ek_sha3_256\":\"{}\",\"dk_sha3_256\":\"{}\",",
                    "\"ct_sha3_256\":\"{}\",\"ss_hex\":\"{}\",\"ss_dec_matches\":{},\"ss_reject_hex\":\"{}\"}}"
                ),
                to_hex(&sha3_256(&ek)),
                to_hex(&sha3_256(&dk)),
                to_hex(&sha3_256(&ct)),
                to_hex(&ss_enc.to_bytes()),
                ss_enc.ct_eq_bytes(&ss_dec.to_bytes()),
                to_hex(&ss_rej.to_bytes()),
            ))
        }
        other => Err(format!("unsupported ML-KEM variant: {other} (expected 768|1024)")),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("fips202-kat") => {
            let msg_hex = args.get(2).map(String::as_str).unwrap_or("");
            match run_fips202_kat(msg_hex) {
                Ok(json) => println!("{json}"),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            }
        }
        Some("mlkem-kat") => {
            if args.len() != 6 {
                eprintln!("Usage: runux-pqc-probe mlkem-kat <768|1024> <d_hex> <z_hex> <m_hex>");
                std::process::exit(2);
            }
            match run_mlkem_kat(&args[2], &args[3], &args[4], &args[5]) {
                Ok(json) => println!("{json}"),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            }
        }
        Some("bench-and-test") => {
            let iters = args
                .get(2)
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|&n| n >= 1)
                .unwrap_or(5);
            println!("{}", run_adversarial_and_bench(iters));
        }
        _ => {
            eprintln!("Usage: runux-pqc-probe <fips202-kat [hex] | mlkem-kat <768|1024> <d> <z> <m> | bench-and-test [iters]>");
            std::process::exit(2);
        }
    }
}

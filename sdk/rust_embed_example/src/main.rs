#![forbid(unsafe_code)]
//! Minimal Open-Source Embedding Example for `runux-pp26-4956-crypto-guard`.
//!
//! Demonstrates embedding the `#![no_std]` zero-unsafe NSA PP-26-4956 & RFC 8784 PPK
//! policy engine directly inside any Rust proxy, VPN, or service.

use runux_pp26_4956_crypto_guard::esp_rfc8784_ppk::{EspChildSa, PpkSecret, XfrmPpkPolicy};
use runux_pp26_4956_crypto_guard::pp26_4956_ebpf_guard::{
    inspect_ikev2_packet, inspect_tls_handshake, FilterVerdict, TLS_HRR_RANDOM,
};

fn build_sample_hrr(selected_group: u16) -> Vec<u8> {
    let mut exts = Vec::new();
    exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]); // supported_versions = TLS 1.3
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x02]);
    exts.extend_from_slice(&selected_group.to_be_bytes());
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&TLS_HRR_RANDOM);
    body.extend_from_slice(&[0x00, 0x13, 0x02, 0x00]); // sid_len=0, TLS_AES_256_GCM_SHA384, comp=0
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![0x02, 0x00, ((body.len() >> 8) & 0xFF) as u8, (body.len() & 0xFF) as u8];
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x03];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn main() {
    // 1. Block P-256 (0x0017) downgrade; allow RFC 10024 X25519MLKEM768 (0x11EC)
    let bad_hrr = build_sample_hrr(0x0017);
    let good_hrr = build_sample_hrr(0x11EC);
    assert_eq!(inspect_tls_handshake(&bad_hrr, false, false).verdict, FilterVerdict::Drop);
    assert_eq!(inspect_tls_handshake(&good_hrr, true, false).verdict, FilterVerdict::Allow);

    // 2. Enforce RFC 8784 PPK keyring + constant-time PPK_ID check + fail-closed ESP SA install
    let ppk = PpkSecret::from_slice(&[0x5Au8; 48], b"\x02site-alpha").expect("valid 48B PPK");
    ppk.verify_ppk_id(b"\x02site-alpha").expect("constant-time PPK_ID match");
    assert!(EspChildSa::install(0x1001, &[0xABu8; 32], false, XfrmPpkPolicy::RequirePpk256).is_err());
    let _sa = EspChildSa::install(0x1001, &[0xABu8; 32], true, XfrmPpkPolicy::RequirePpk256)
        .expect("PPK-mixed Child SA installed");

    // 3. Reject truncated IKEv2 packet cleanly
    assert_eq!(inspect_ikev2_packet(&[0u8; 12], true).verdict, FilterVerdict::Drop);

    println!("RUST_EMBED_EXAMPLE: PASS (zero-unsafe PP-26-4956 TLS + RFC 8784 PPK embedded cleanly)");
}

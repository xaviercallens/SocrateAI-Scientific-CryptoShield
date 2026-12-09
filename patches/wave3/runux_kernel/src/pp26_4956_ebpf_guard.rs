//! RunuX `ebpf_firewall` Extension — NSA PP-26-4956 Action 2/6 & RFC 8784 Wire Filter.
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, bounded loops, panic-free `.get()` indexing.
//! Maintains 1-to-1 behavioral parity with `socrate_crypto.runux_policy`.
//!
//! Decision model: TLS policy is decided on the server's selection (ServerHello / HRR group and
//! suite, which stay in the clear even with ECH). Legacy groups and suites that a client merely
//! offers are reported through [`TlsObservations`] and only dropped under the explicit strict
//! options of [`TlsPolicy`].

pub const MAX_TLS_EXTENSIONS: usize = 64;
pub const MAX_TLS_KEY_SHARES: usize = 16;
pub const MAX_TLS_LEGACY_SESSION_ID_LEN: usize = 32;
pub const MAX_IKE_PAYLOADS: usize = 32;
pub const MAX_IKE_TRANSFORMS: usize = 32;
pub const MAX_REASSEMBLED_HANDSHAKE_LEN: usize = 32_768;
pub const MAX_HANDSHAKE_FRAGMENTS: usize = 4;

pub const TLS_EXT_EARLY_DATA: u16 = 0x002A;
pub const TLS_EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xFE0D;
pub const TLS_SCSV_RENEGOTIATION: u16 = 0x00FF;

pub const IKE_PAYLOAD_SA: u8 = 33;
pub const IKE_PAYLOAD_KE: u8 = 34;
pub const IKE_PAYLOAD_NOTIFY: u8 = 41;
pub const IKE_PAYLOAD_VENDOR_ID: u8 = 43;
pub const IKE_PAYLOAD_SK: u8 = 46;
pub const IKE_PAYLOAD_SKF: u8 = 53;

pub const IKE_EXCHANGE_SA_INIT: u8 = 34;
pub const IKE_EXCHANGE_AUTH: u8 = 35;
pub const IKE_EXCHANGE_CREATE_CHILD_SA: u8 = 36;
pub const IKE_EXCHANGE_INFORMATIONAL: u8 = 37;
pub const IKE_EXCHANGE_INTERMEDIATE: u8 = 43;
pub const IKE_EXCHANGE_FOLLOWUP_KE: u8 = 44;
pub const IKE_FLAG_RESPONSE: u8 = 0x20;
pub const IKE_NOTIFY_INVALID_KE_PAYLOAD: u16 = 17;
pub const IKE_NOTIFY_COOKIE: u16 = 16390;
pub const IKE_TRANSFORM_TYPE_KE: u8 = 4;
pub const IKE_MLKEM_768: u16 = 36;
pub const IKE_MLKEM_1024: u16 = 37;

pub const RFC8784_USE_PPK: u16 = 16435;
pub const RFC8784_PPK_IDENTITY: u16 = 16436;
pub const RFC8784_NO_PPK_AUTH: u16 = 16437;
pub const RFC8784_PPK_ID_OPAQUE: u8 = 1;
pub const RFC8784_PPK_ID_FIXED: u8 = 2;

/// RFC 8446 §4.1.3 HelloRetryRequest sentinel random bytes.
pub const TLS_HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterVerdict {
    Allow = 0,
    Drop = 1,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    None = 0,
    MalformedPacket = 1,
    DuplicateTlsExtension = 2,
    LegacyTlsVersion = 3,
    ForbiddenCipherSuite = 4,
    ForbiddenLegacyGroup = 5,
    DisallowedGroupOrMissingAllowlist = 6,
    ForbiddenIkeDhGroup = 7,
    MissingRfc8784Ppk = 8,
    Rfc8784NoPpkDowngrade = 9,
    EncryptedClientHelloBypass = 10,
    ForbiddenEarlyData0Rtt = 11,
    QuicUninspectedBypass = 12,
    /// Key share length does not match the group (RFC 8446 §4.2.8, FIPS 203).
    MalformedKeyShare = 13,
    /// A ClientHello key share group is not listed in supported_groups (RFC 8446 §4.2.8).
    KeyShareNotInSupportedGroups = 14,
    /// `strict_client_ciphers`: a legacy (< 0x0100) suite was offered.
    StrictLegacyCipherOffered = 15,
    /// RFC 9370 ADDKE transform outside the ML-KEM allowlist.
    ForbiddenIkeAddKe = 16,
    UnsupportedIkeExchange = 17,
    /// UDP/4500 datagram without the non-ESP marker (ESP-in-UDP is not relayed).
    EspInUdpNotRelayed = 18,
    NatKeepalive = 19,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilterDecision {
    pub verdict: FilterVerdict,
    pub reason: DropReason,
}

impl FilterDecision {
    pub const fn allow() -> Self {
        Self { verdict: FilterVerdict::Allow, reason: DropReason::None }
    }
    pub const fn drop(reason: DropReason) -> Self {
        Self { verdict: FilterVerdict::Drop, reason }
    }
}

/// TLS inspection policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsPolicy {
    /// Server must select a hybrid or pure ML-KEM group (default ON).
    pub require_hybrid_pqc: bool,
    /// Lab option: drop a ClientHello that *offers* any group outside the allowlist.
    pub strict_client_groups: bool,
    /// Lab option: drop a ClientHello that *offers* any legacy (< 0x0100) cipher suite.
    pub strict_client_ciphers: bool,
    /// Allow the ECH extension (0xFE0D). Default ON: Chrome sends GREASE ECH.
    pub allow_ech: bool,
}

impl TlsPolicy {
    pub const fn new(require_hybrid_pqc: bool) -> Self {
        Self { require_hybrid_pqc, strict_client_groups: false, strict_client_ciphers: false, allow_ech: true }
    }
}

/// What a handshake offered or selected; filled in even when the verdict is Drop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlsObservations {
    pub hybrid_offered: bool,
    pub pq_or_hybrid_offered: bool,
    pub legacy_group_offered: bool,
    pub legacy_cipher_offered: bool,
    /// Forward-secret finite-field DHE suites offered (subset of legacy suites).
    pub dhe_cipher_offered: bool,
    pub ech_present: bool,
    pub key_share_requires_hrr: bool,
    /// Group selected by a ServerHello / HRR (0 if none).
    pub selected_group: u16,
}

#[inline]
fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let b0 = *buf.get(off)?;
    let b1 = *buf.get(off.checked_add(1)?)?;
    Some(u16::from_be_bytes([b0, b1]))
}

#[inline]
pub const fn is_tls_grease(v: u16) -> bool {
    (v & 0x0F0F) == 0x0A0A && ((v >> 8) as u8) == (v as u8)
}

#[inline]
pub const fn is_tls13_cipher(cs: u16) -> bool {
    matches!(cs, 0x1301..=0x1303)
}

#[inline]
pub const fn is_tls12_pfs_cipher(cs: u16) -> bool {
    matches!(cs, 0xC02B | 0xC02C | 0xC02F | 0xC030 | 0xCCA8 | 0xCCA9)
}

#[inline]
pub const fn is_tls_modern_pfs_cipher(cs: u16) -> bool {
    is_tls13_cipher(cs) || is_tls12_pfs_cipher(cs)
}

/// Finite-field DHE suites below 0x0100: forward-secret, but outside the modern AEAD allowlist.
#[inline]
pub const fn is_tls_dhe_pfs_cipher(cs: u16) -> bool {
    matches!(cs, 0x0033 | 0x0039 | 0x0067 | 0x006B | 0x009E | 0x009F)
}

/// Hybrid ECDHE + ML-KEM groups (SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024).
#[inline]
pub const fn is_tls_hybrid_group(group: u16) -> bool {
    matches!(group, 0x11EB..=0x11ED)
}

/// Pure ML-KEM groups (MLKEM768, MLKEM1024).
#[inline]
pub const fn is_tls_pure_mlkem_group(group: u16) -> bool {
    matches!(group, 0x0201 | 0x0202)
}

/// Hybrid or pure ML-KEM: the set accepted under `require_hybrid_pqc`.
#[inline]
pub const fn is_tls_pq_or_hybrid_group(group: u16) -> bool {
    is_tls_hybrid_group(group) || is_tls_pure_mlkem_group(group)
}

/// Deprecated name kept for API compatibility: despite the name it also matches pure ML-KEM.
/// Use [`is_tls_pq_or_hybrid_group`] or [`is_tls_hybrid_group`].
#[inline]
pub const fn is_tls_hybrid_pqc_group(group: u16) -> bool {
    is_tls_pq_or_hybrid_group(group)
}

#[inline]
pub const fn is_tls_pp26_4956_allowed(group: u16, require_hybrid_pqc: bool) -> bool {
    if require_hybrid_pqc {
        is_tls_pq_or_hybrid_group(group)
    } else {
        matches!(group, 0x0018 | 0x0019) || is_tls_pq_or_hybrid_group(group)
    }
}

#[inline]
pub const fn is_tls_forbidden_legacy_group(group: u16) -> bool {
    matches!(group, 0x0013 | 0x0015 | 0x0100)
}

/// Expected key_exchange length `(ClientHello share, ServerHello share)` per NamedGroup.
#[inline]
pub const fn tls_key_share_len(group: u16) -> Option<(u16, u16)> {
    match group {
        0x0017 => Some((65, 65)),
        0x0018 => Some((97, 97)),
        0x0019 => Some((133, 133)),
        0x001D => Some((32, 32)),
        0x001E => Some((56, 56)),
        0x0100 => Some((256, 256)),
        0x0101 => Some((384, 384)),
        0x0102 => Some((512, 512)),
        0x0103 => Some((768, 768)),
        0x0104 => Some((1024, 1024)),
        0x0201 => Some((1184, 1088)),
        0x0202 => Some((1568, 1568)),
        0x11EB => Some((1249, 1153)),
        0x11EC => Some((1216, 1120)),
        0x11ED => Some((1665, 1665)),
        _ => None,
    }
}

#[inline]
pub const fn is_ike_forbidden_dh(group: u16) -> bool {
    matches!(group, 1 | 2 | 5 | 14 | 15 | 19 | 22 | 23 | 24 | 25 | 26 | 27 | 28 | 31)
}

#[inline]
pub const fn is_ike_allowed_dh(group: u16) -> bool {
    matches!(group, 16 | 17 | 18 | 20 | 21)
}

/// RFC 9370 ADDKE transform types ADDKE1..ADDKE7.
#[inline]
pub const fn is_ike_addke_transform_type(ttype: u8) -> bool {
    ttype >= 6 && ttype <= 12
}

/// ADDKE transform IDs allowed: NONE (0, optional ADDKE), ML-KEM-768 (36), ML-KEM-1024 (37).
#[inline]
pub const fn is_ike_allowed_addke(id: u16) -> bool {
    matches!(id, 0 | IKE_MLKEM_768 | IKE_MLKEM_1024)
}

/// Exchanges whose sole outer payload must be SK (46) or SKF (53).
#[inline]
pub const fn is_ike_encrypted_exchange(exch: u8) -> bool {
    matches!(exch, 35 | 36 | 37 | 43 | 44)
}

/// Detect RFC 9000 §17.2 QUIC Long Header packets (Initial / 0-RTT / Handshake / Retry: >= 7 bytes).
#[inline]
pub const fn is_quic_long_header(pkt: &[u8]) -> bool {
    pkt.len() >= 7 && (pkt[0] & 0xC0) == 0xC0
}

/// Fail-closed QUIC bypass guard: drops ALL QUIC UDP datagrams (preventing UDP:443/8443 bypass).
pub fn inspect_quic_packet(pkt: &[u8]) -> FilterDecision {
    if pkt.is_empty() {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    FilterDecision::drop(DropReason::QuicUninspectedBypass)
}

/// Inspect one TLS handshake record (or bounded 2..=4 record reassembly) with the default
/// policy for the given flags: ECH allowed, no strict cipher check.
pub fn inspect_tls_handshake(
    record: &[u8],
    require_hybrid_pqc: bool,
    strict_client_groups: bool,
) -> FilterDecision {
    inspect_tls_handshake_with_policy(record, require_hybrid_pqc, strict_client_groups, true)
}

/// Inspect a single or bounded multi-record (1..=4 records, <= 32 KiB) TLS Handshake
/// (ClientHello, ServerHello, or HelloRetryRequest) with an explicit ECH policy (`allow_ech`).
pub fn inspect_tls_handshake_with_policy(
    record: &[u8],
    require_hybrid_pqc: bool,
    strict_client_groups: bool,
    allow_ech: bool,
) -> FilterDecision {
    let policy = TlsPolicy { require_hybrid_pqc, strict_client_groups, strict_client_ciphers: false, allow_ech };
    let mut obs = TlsObservations::default();
    inspect_tls_record_ex(record, &policy, &mut obs)
}

/// Record-level inspection with a full [`TlsPolicy`], reporting [`TlsObservations`].
pub fn inspect_tls_record_ex(record: &[u8], policy: &TlsPolicy, obs: &mut TlsObservations) -> FilterDecision {
    if record.len() < 9 || record[0] != 0x16 {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    let Some(rec_len_u16) = read_u16_be(record, 3) else {
        return FilterDecision::drop(DropReason::MalformedPacket);
    };
    let rec_len = usize::from(rec_len_u16);
    if rec_len == 0 || rec_len > 16_384 || 5usize.saturating_add(rec_len) > record.len() {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    if 5usize.saturating_add(rec_len) == record.len() {
        if rec_len < 4 {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        return inspect_tls_handshake_message_ex(&record[5..5 + rec_len], policy, obs);
    }
    inspect_tls_handshake_multirecord(record, policy, obs)
}

#[inline(never)]
fn inspect_tls_handshake_multirecord(
    records: &[u8],
    policy: &TlsPolicy,
    obs: &mut TlsObservations,
) -> FilterDecision {
    let mut reassembled = [0u8; MAX_REASSEMBLED_HANDSHAKE_LEN];
    let mut total = 0usize;
    let mut pos = 0usize;
    let mut frags = 0usize;

    while pos < records.len() {
        frags += 1;
        if frags > MAX_HANDSHAKE_FRAGMENTS || pos + 5 > records.len() {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        if records[pos] != 0x16 {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        let Some(rec_len_u16) = read_u16_be(records, pos + 3) else {
            return FilterDecision::drop(DropReason::MalformedPacket);
        };
        let rec_len = usize::from(rec_len_u16);
        if rec_len == 0 || rec_len > 16_384 || pos.saturating_add(5).saturating_add(rec_len) > records.len() {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        if total.saturating_add(rec_len) > MAX_REASSEMBLED_HANDSHAKE_LEN {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        reassembled[total..total + rec_len].copy_from_slice(&records[pos + 5..pos + 5 + rec_len]);
        total += rec_len;
        pos += 5 + rec_len;
    }

    inspect_tls_handshake_message_ex(&reassembled[..total], policy, obs)
}

/// Inspect a raw TLS Handshake message (`[hs_type, len_24b, body...]`) with positional flags.
pub fn inspect_tls_handshake_message(
    hs: &[u8],
    require_hybrid_pqc: bool,
    strict_client_groups: bool,
    allow_ech: bool,
) -> FilterDecision {
    let policy = TlsPolicy { require_hybrid_pqc, strict_client_groups, strict_client_ciphers: false, allow_ech };
    let mut obs = TlsObservations::default();
    inspect_tls_handshake_message_ex(hs, &policy, &mut obs)
}

/// Inspect a raw TLS Handshake message (single-record or reassembled, up to
/// `MAX_REASSEMBLED_HANDSHAKE_LEN`) under a full [`TlsPolicy`], filling [`TlsObservations`].
pub fn inspect_tls_handshake_message_ex(
    hs: &[u8],
    policy: &TlsPolicy,
    obs: &mut TlsObservations,
) -> FilterDecision {
    let require_hybrid_pqc = policy.require_hybrid_pqc;
    if hs.len() < 4 || hs.len() > MAX_REASSEMBLED_HANDSHAKE_LEN {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    let hs_type = hs[0];
    if hs_type != 1 && hs_type != 2 {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    let hs_len = ((usize::from(hs[1])) << 16) | ((usize::from(hs[2])) << 8) | usize::from(hs[3]);
    if 4usize.saturating_add(hs_len) != hs.len() {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    let body = &hs[4..];
    if body.len() < 35 {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    let Some(legacy_ver) = read_u16_be(body, 0) else {
        return FilterDecision::drop(DropReason::MalformedPacket);
    };
    let is_hrr = hs_type == 2 && body[2..34] == TLS_HRR_RANDOM;
    let sid_len = usize::from(body[34]);
    // RFC 8446 §4.1.2: legacy_session_id (and its echo) is at most 32 bytes
    if sid_len > MAX_TLS_LEGACY_SESSION_ID_LEN {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    let mut pos = match 35usize.checked_add(sid_len) {
        Some(p) if p <= body.len() => p,
        _ => return FilterDecision::drop(DropReason::MalformedPacket),
    };

    let mut saw_tls13_cipher = false;
    let mut saw_tls12_pfs_cipher = false;
    let mut saw_legacy_cipher = false;
    let mut selected_server_cipher: u16 = 0;

    if hs_type == 1 {
        let Some(cs_len_u16) = read_u16_be(body, pos) else {
            return FilterDecision::drop(DropReason::MalformedPacket);
        };
        let cs_len = usize::from(cs_len_u16);
        pos += 2;
        if cs_len < 2 || cs_len % 2 != 0 || pos.saturating_add(cs_len) > body.len() {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        let mut coff = pos;
        while coff < pos + cs_len {
            if let Some(cs) = read_u16_be(body, coff) {
                if !is_tls_grease(cs) {
                    if is_tls13_cipher(cs) {
                        saw_tls13_cipher = true;
                    }
                    if is_tls12_pfs_cipher(cs) {
                        saw_tls12_pfs_cipher = true;
                    }
                    // Offered legacy suites are observations (DHE is forward-secret, not "non-PFS")
                    if cs < 0x0100 && cs != TLS_SCSV_RENEGOTIATION {
                        saw_legacy_cipher = true;
                        obs.legacy_cipher_offered = true;
                        if is_tls_dhe_pfs_cipher(cs) {
                            obs.dhe_cipher_offered = true;
                        }
                    }
                }
            }
            coff += 2;
        }
        pos += cs_len;
        let Some(&comp_len_u8) = body.get(pos) else {
            return FilterDecision::drop(DropReason::MalformedPacket);
        };
        let comp_len = usize::from(comp_len_u8);
        pos += 1;
        if comp_len < 1 || pos.saturating_add(comp_len) > body.len() {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        pos += comp_len;
    } else {
        let Some(cs) = read_u16_be(body, pos) else {
            return FilterDecision::drop(DropReason::MalformedPacket);
        };
        selected_server_cipher = cs;
        pos = match pos.checked_add(3) {
            Some(p) if p <= body.len() => p,
            _ => return FilterDecision::drop(DropReason::MalformedPacket),
        };
    }

    let Some(ext_total_u16) = read_u16_be(body, pos) else {
        return FilterDecision::drop(DropReason::MalformedPacket);
    };
    pos += 2;
    let ext_end = match pos.checked_add(usize::from(ext_total_u16)) {
        Some(e) if e == body.len() => e,
        _ => return FilterDecision::drop(DropReason::MalformedPacket),
    };

    let mut seen_exts = [0u16; MAX_TLS_EXTENSIONS];
    let mut ext_count = 0usize;

    let mut saw_ver_ext = false;
    let mut saw_valid_client_ver = false;
    let mut saw_bad_client_ver = false;
    let mut saw_tls13 = false;
    let mut saw_tls12 = false;
    let mut server_ver: u16 = 0;

    let mut saw_supported_groups = false;
    let mut saw_allowed_group = false;
    let mut saw_disallowed_client_group = false;
    let mut saw_key_share = false;
    let mut saw_allowed_key_share = false;
    let mut server_key_share_group: u16 = 0;
    let mut server_key_share_len: u16 = 0;
    // supported_groups extension data range (non-overlapping, appears at most once)
    let mut sg_range: (usize, usize) = (0, 0);
    // Non-GREASE ClientHello key shares (group, key_exchange length)
    let mut client_shares = [(0u16, 0u16); MAX_TLS_KEY_SHARES];
    let mut client_share_count = 0usize;
    let mut total_share_entries = 0usize;

    while pos < ext_end {
        if ext_count >= MAX_TLS_EXTENSIONS || pos + 4 > ext_end {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        let Some(ext_type) = read_u16_be(body, pos) else {
            return FilterDecision::drop(DropReason::MalformedPacket);
        };
        let Some(ext_len_u16) = read_u16_be(body, pos + 2) else {
            return FilterDecision::drop(DropReason::MalformedPacket);
        };
        let ext_len = usize::from(ext_len_u16);
        let data_start = pos + 4;
        let data_end = match data_start.checked_add(ext_len) {
            Some(e) if e <= ext_end => e,
            _ => return FilterDecision::drop(DropReason::MalformedPacket),
        };

        // RFC 8446 §4.2: reject duplicate extension types
        let mut idx = 0usize;
        while idx < ext_count {
            if seen_exts[idx] == ext_type {
                return FilterDecision::drop(DropReason::DuplicateTlsExtension);
            }
            idx += 1;
        }
        seen_exts[ext_count] = ext_type;
        ext_count += 1;

        let edata = &body[data_start..data_end];
        pos = data_end;

        if ext_type == TLS_EXT_EARLY_DATA {
            return FilterDecision::drop(DropReason::ForbiddenEarlyData0Rtt);
        } else if ext_type == TLS_EXT_ENCRYPTED_CLIENT_HELLO {
            obs.ech_present = true;
            if !policy.allow_ech {
                return FilterDecision::drop(DropReason::EncryptedClientHelloBypass);
            }
        } else if ext_type == 0x002B {
            saw_ver_ext = true;
            if hs_type == 1 {
                let Some(&vlen) = edata.first() else {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                };
                if vlen == 0 || vlen % 2 != 0 || 1 + usize::from(vlen) != edata.len() {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                let mut off = 1usize;
                while off < edata.len() {
                    if let Some(v) = read_u16_be(edata, off) {
                        if !is_tls_grease(v) {
                            if v == 0x0303 || v == 0x0304 {
                                saw_valid_client_ver = true;
                                if v == 0x0304 { saw_tls13 = true; }
                                if v == 0x0303 { saw_tls12 = true; }
                            } else {
                                saw_bad_client_ver = true;
                            }
                        }
                    }
                    off += 2;
                }
            } else {
                if edata.len() != 2 {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                server_ver = read_u16_be(edata, 0).unwrap_or(0);
            }
        } else if ext_type == 0x000A && hs_type == 1 {
            let Some(glen_u16) = read_u16_be(edata, 0) else {
                return FilterDecision::drop(DropReason::MalformedPacket);
            };
            let glen = usize::from(glen_u16);
            if glen == 0 || glen % 2 != 0 || 2 + glen != edata.len() {
                return FilterDecision::drop(DropReason::MalformedPacket);
            }
            sg_range = (data_start + 2, data_end);
            let mut off = 2usize;
            while off < edata.len() {
                let Some(g) = read_u16_be(edata, off) else {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                };
                if !is_tls_grease(g) {
                    saw_supported_groups = true;
                    if is_tls_forbidden_legacy_group(g) {
                        obs.legacy_group_offered = true;
                    }
                    if is_tls_hybrid_group(g) {
                        obs.hybrid_offered = true;
                    }
                    if is_tls_pq_or_hybrid_group(g) {
                        obs.pq_or_hybrid_offered = true;
                    }
                    if is_tls_pp26_4956_allowed(g, require_hybrid_pqc) {
                        saw_allowed_group = true;
                    } else {
                        saw_disallowed_client_group = true;
                    }
                }
                off += 2;
            }
        } else if ext_type == 0x0033 {
            if hs_type == 1 {
                let Some(klen_u16) = read_u16_be(edata, 0) else {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                };
                if 2usize.saturating_add(usize::from(klen_u16)) != edata.len() {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                let mut kpos = 2usize;
                while kpos < edata.len() {
                    let Some(g) = read_u16_be(edata, kpos) else {
                        return FilterDecision::drop(DropReason::MalformedPacket);
                    };
                    let Some(entry_len) = read_u16_be(edata, kpos + 2) else {
                        return FilterDecision::drop(DropReason::MalformedPacket);
                    };
                    if entry_len == 0 {
                        return FilterDecision::drop(DropReason::MalformedPacket);
                    }
                    kpos = match kpos.checked_add(4).and_then(|p| p.checked_add(usize::from(entry_len))) {
                        Some(p) if p <= edata.len() => p,
                        _ => return FilterDecision::drop(DropReason::MalformedPacket),
                    };
                    if total_share_entries >= MAX_TLS_KEY_SHARES {
                        return FilterDecision::drop(DropReason::MalformedPacket);
                    }
                    total_share_entries += 1;
                    if !is_tls_grease(g) {
                        saw_key_share = true;
                        client_shares[client_share_count] = (g, entry_len);
                        client_share_count += 1;
                        if is_tls_forbidden_legacy_group(g) {
                            obs.legacy_group_offered = true;
                        }
                        if is_tls_pp26_4956_allowed(g, require_hybrid_pqc) {
                            saw_allowed_key_share = true;
                        } else {
                            saw_disallowed_client_group = true;
                        }
                    }
                }
            } else if is_hrr {
                if edata.len() != 2 {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                saw_key_share = true;
                server_key_share_group = read_u16_be(edata, 0).unwrap_or(0);
            } else {
                if edata.len() < 5 {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                let Some(g) = read_u16_be(edata, 0) else {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                };
                let Some(entry_len) = read_u16_be(edata, 2) else {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                };
                if entry_len == 0 || 4usize.saturating_add(usize::from(entry_len)) != edata.len() {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                saw_key_share = true;
                server_key_share_group = g;
                server_key_share_len = entry_len;
            }
        }
    }

    if hs_type == 2 {
        if !saw_ver_ext || is_tls_grease(server_ver) || server_ver != 0x0304 {
            return FilterDecision::drop(DropReason::LegacyTlsVersion);
        }
        // RFC 8446 §4.1.3: TLS 1.3 ServerHello MUST select a TLS 1.3 cipher suite
        if !is_tls13_cipher(selected_server_cipher) {
            return FilterDecision::drop(DropReason::ForbiddenCipherSuite);
        }
        obs.selected_group = server_key_share_group;
        if !saw_key_share || is_tls_grease(server_key_share_group)
            || !is_tls_pp26_4956_allowed(server_key_share_group, require_hybrid_pqc)
        {
            return FilterDecision::drop(DropReason::DisallowedGroupOrMissingAllowlist);
        }
        if !is_hrr {
            if let Some((_, expected)) = tls_key_share_len(server_key_share_group) {
                if server_key_share_len != expected {
                    return FilterDecision::drop(DropReason::MalformedKeyShare);
                }
            }
        }
        return FilterDecision::allow();
    }

    if saw_ver_ext {
        if !saw_valid_client_ver || saw_bad_client_ver || (require_hybrid_pqc && !saw_tls13) {
            return FilterDecision::drop(DropReason::LegacyTlsVersion);
        }
    } else if require_hybrid_pqc || legacy_ver != 0x0303 {
        return FilterDecision::drop(DropReason::LegacyTlsVersion);
    } else {
        saw_tls12 = true;
    }

    if policy.strict_client_ciphers && saw_legacy_cipher {
        return FilterDecision::drop(DropReason::StrictLegacyCipherOffered);
    }
    let cipher_ok = if require_hybrid_pqc || (saw_tls13 && !saw_tls12) {
        saw_tls13_cipher
    } else if saw_tls12 && !saw_tls13 {
        saw_tls12_pfs_cipher
    } else {
        saw_tls13_cipher || saw_tls12_pfs_cipher
    };
    if !cipher_ok {
        return FilterDecision::drop(DropReason::ForbiddenCipherSuite);
    }
    if !saw_supported_groups {
        return FilterDecision::drop(DropReason::DisallowedGroupOrMissingAllowlist);
    }
    let mut i = 0usize;
    while i < client_share_count {
        let (g, len) = client_shares[i];
        if let Some((expected, _)) = tls_key_share_len(g) {
            if len != expected {
                return FilterDecision::drop(DropReason::MalformedKeyShare);
            }
        }
        i += 1;
    }
    // RFC 8446 §4.2.8: each KeyShareEntry MUST correspond to a group in supported_groups
    let groups = &body[sg_range.0..sg_range.1];
    let mut i = 0usize;
    while i < client_share_count {
        let (g, _) = client_shares[i];
        let mut listed = false;
        let mut off = 0usize;
        while off + 1 < groups.len() {
            if read_u16_be(groups, off) == Some(g) {
                listed = true;
                break;
            }
            off += 2;
        }
        if !listed {
            return FilterDecision::drop(DropReason::KeyShareNotInSupportedGroups);
        }
        i += 1;
    }
    if policy.strict_client_groups && saw_disallowed_client_group {
        return FilterDecision::drop(DropReason::DisallowedGroupOrMissingAllowlist);
    }
    if !saw_allowed_group {
        return FilterDecision::drop(DropReason::DisallowedGroupOrMissingAllowlist);
    }
    if saw_key_share && !saw_allowed_key_share {
        // Not a drop: the server can send a HelloRetryRequest for an allowlisted group,
        // and that selection is policed.
        obs.key_share_requires_hrr = true;
    }
    FilterDecision::allow()
}

/// Inspect a wire IKEv2 packet under NSA PP-26-4956 & RFC 8784 (parity with
/// `socrate_crypto.runux_policy.inspect_ikev2_pp26_4956`):
///
/// - IKE_SA_INIT (34): SA/KE allowlist ({16,17,18,20,21}), RFC 9370 ADDKE transforms (types 6..12)
///   in the ML-KEM allowlist ({NONE, ML-KEM-768, ML-KEM-1024}), N(USE_PPK) when `ppk_mandatory`;
///   or a notify-only responder reply carrying N(INVALID_KE_PAYLOAD) (allowlisted group) or N(COOKIE).
/// - IKE_AUTH (35), CREATE_CHILD_SA (36), INFORMATIONAL (37), IKE_INTERMEDIATE (43),
///   IKE_FOLLOWUP_KE (44): sole outer SK (46) or RFC 7383 SKF (53) payload.
pub fn inspect_ikev2_packet(pkt: &[u8], ppk_mandatory: bool) -> FilterDecision {
    if pkt.len() < 28 {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    let next_p = pkt[16];
    let version = pkt[17];
    let exch = pkt[18];
    let flags = pkt[19];
    let total_len = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]) as usize;
    if version != 0x20 || total_len < 28 || total_len != pkt.len() {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }

    let mut pos = 28usize;
    let mut cur_p = next_p;
    let mut pcount = 0usize;
    let mut saw_sa = false;
    let mut saw_ke = false;
    let mut saw_sk = false;
    let mut saw_use_ppk = false;
    let mut saw_bad_addke = false;
    let mut saw_other_payload = false;
    let mut saw_invalid_ke_or_cookie = false;
    // First problem found in a notify-only reply, in payload order (parity with Python)
    let mut notify_only_err: Option<DropReason> = None;

    while cur_p != 0 {
        pcount += 1;
        if pcount > MAX_IKE_PAYLOADS || pos + 4 > total_len {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        let nxt = pkt[pos];
        let Some(plen_u16) = read_u16_be(pkt, pos + 2) else {
            return FilterDecision::drop(DropReason::MalformedPacket);
        };
        let plen = usize::from(plen_u16);
        if plen < 4 || pos.saturating_add(plen) > total_len {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        let pdata = &pkt[pos + 4..pos + plen];
        pos += plen;

        if cur_p == IKE_PAYLOAD_SK {
            if pos != total_len || pdata.len() < 16 {
                return FilterDecision::drop(DropReason::MalformedPacket);
            }
            saw_sk = true;
            break;
        }

        if cur_p == IKE_PAYLOAD_SKF {
            // RFC 7383 §2.5: Fragment Number | Total Fragments | IV | ciphertext | ICV
            if pos != total_len || pdata.len() < 4 + 16 {
                return FilterDecision::drop(DropReason::MalformedPacket);
            }
            let frag_num = read_u16_be(pdata, 0).unwrap_or(0);
            let frag_total = read_u16_be(pdata, 2).unwrap_or(0);
            if frag_num == 0 || frag_total == 0 || frag_num > frag_total || (frag_num != 1 && nxt != 0) {
                return FilterDecision::drop(DropReason::MalformedPacket);
            }
            saw_sk = true;
            break;
        }

        if cur_p == IKE_PAYLOAD_KE {
            if pdata.len() <= 4 {
                return FilterDecision::drop(DropReason::MalformedPacket);
            }
            let Some(dh) = read_u16_be(pdata, 0) else {
                return FilterDecision::drop(DropReason::MalformedPacket);
            };
            let Some(resv) = read_u16_be(pdata, 2) else {
                return FilterDecision::drop(DropReason::MalformedPacket);
            };
            if resv != 0 {
                return FilterDecision::drop(DropReason::MalformedPacket);
            }
            if is_ike_forbidden_dh(dh) || !is_ike_allowed_dh(dh) {
                return FilterDecision::drop(DropReason::ForbiddenIkeDhGroup);
            }
            saw_ke = true;
        } else if cur_p == IKE_PAYLOAD_NOTIFY {
            if pdata.len() < 4 {
                return FilterDecision::drop(DropReason::MalformedPacket);
            }
            let proto_id = pdata[0];
            let spi_sz = pdata[1];
            let Some(ntype) = read_u16_be(pdata, 2) else {
                return FilterDecision::drop(DropReason::MalformedPacket);
            };
            if ntype == RFC8784_USE_PPK {
                // RFC 8784 §3: USE_PPK requires protocol_id=0, spi_size=0, and 0 bytes of data
                if proto_id != 0 || spi_sz != 0 || pdata.len() != 4 {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                saw_use_ppk = true;
            }
            if ntype == IKE_NOTIFY_INVALID_KE_PAYLOAD || ntype == IKE_NOTIFY_COOKIE {
                if proto_id != 0 || spi_sz != 0 {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                saw_invalid_ke_or_cookie = true;
                let ndata = &pdata[4..];
                if notify_only_err.is_none() {
                    if ntype == IKE_NOTIFY_INVALID_KE_PAYLOAD {
                        match read_u16_be(ndata, 0) {
                            Some(g) if ndata.len() == 2 => {
                                if !is_ike_allowed_dh(g) {
                                    notify_only_err = Some(DropReason::ForbiddenIkeDhGroup);
                                }
                            }
                            _ => notify_only_err = Some(DropReason::MalformedPacket),
                        }
                    } else if ndata.is_empty() || ndata.len() > 64 {
                        notify_only_err = Some(DropReason::MalformedPacket);
                    }
                }
            }
        } else if cur_p == IKE_PAYLOAD_SA {
            saw_sa = true;
            if pdata.len() < 8 {
                return FilterDecision::drop(DropReason::MalformedPacket);
            }
            let mut spos = 0usize;
            let mut tcount = 0usize;
            let mut prop_count = 0usize;
            while spos < pdata.len() {
                prop_count += 1;
                if spos + 8 > pdata.len() {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                let more_p = pdata[spos];
                if more_p != 0 && more_p != 2 {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                let prop_len = usize::from(read_u16_be(pdata, spos + 2).unwrap_or(0));
                let spi_sz = usize::from(pdata[spos + 6]);
                let num_t = usize::from(pdata[spos + 7]);
                if prop_len < 8 + spi_sz || spos.saturating_add(prop_len) > pdata.len() {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                let mut tpos = spos + 8 + spi_sz;
                let tend = spos + prop_len;
                let mut prop_dh_count = 0usize;
                for t_idx in 0..num_t {
                    tcount += 1;
                    if tcount > MAX_IKE_TRANSFORMS || tpos + 8 > tend {
                        return FilterDecision::drop(DropReason::MalformedPacket);
                    }
                    let mt = pdata[tpos];
                    if (t_idx + 1 < num_t && mt != 3) || (t_idx + 1 == num_t && mt != 0) {
                        return FilterDecision::drop(DropReason::MalformedPacket);
                    }
                    let tlen = usize::from(read_u16_be(pdata, tpos + 2).unwrap_or(0));
                    let ttype = pdata[tpos + 4];
                    let tid = read_u16_be(pdata, tpos + 6).unwrap_or(0);
                    if tlen < 8 || tpos.saturating_add(tlen) > tend {
                        return FilterDecision::drop(DropReason::MalformedPacket);
                    }
                    if ttype == IKE_TRANSFORM_TYPE_KE {
                        prop_dh_count += 1;
                        if is_ike_forbidden_dh(tid) || !is_ike_allowed_dh(tid) {
                            return FilterDecision::drop(DropReason::ForbiddenIkeDhGroup);
                        }
                    } else if is_ike_addke_transform_type(ttype) && !is_ike_allowed_addke(tid) {
                        saw_bad_addke = true;
                    }
                    tpos += tlen;
                }
                if tpos != tend || prop_dh_count == 0 {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                spos += prop_len;
                if more_p == 0 {
                    if spos != pdata.len() {
                        return FilterDecision::drop(DropReason::MalformedPacket);
                    }
                    break;
                }
                if spos == pdata.len() {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
            }
            if prop_count == 0 {
                return FilterDecision::drop(DropReason::MalformedPacket);
            }
        } else if cur_p != IKE_PAYLOAD_VENDOR_ID {
            saw_other_payload = true;
        }
        cur_p = nxt;
    }

    if pos != total_len {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }

    if exch == IKE_EXCHANGE_SA_INIT {
        if saw_sk {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        if !saw_sa && !saw_ke && !saw_other_payload && (flags & IKE_FLAG_RESPONSE) != 0 && saw_invalid_ke_or_cookie {
            // Responder notify-only reply: N(INVALID_KE_PAYLOAD) or N(COOKIE) (RFC 7296 §1.2, §2.6, §2.7)
            return match notify_only_err {
                Some(reason) => FilterDecision::drop(reason),
                None => FilterDecision::allow(),
            };
        }
        if !saw_sa || !saw_ke {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        if saw_bad_addke {
            return FilterDecision::drop(DropReason::ForbiddenIkeAddKe);
        }
        if ppk_mandatory && !saw_use_ppk {
            return FilterDecision::drop(DropReason::MissingRfc8784Ppk);
        }
        return FilterDecision::allow();
    }
    if is_ike_encrypted_exchange(exch) {
        // RFC 7296 §1.2 / RFC 7383: SK or SKF MUST be the sole outer payload (pcount == 1)
        if !saw_sk || pcount != 1 {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        return FilterDecision::allow();
    }
    FilterDecision::drop(DropReason::UnsupportedIkeExchange)
}

/// Classification of a UDP/4500 datagram (RFC 3948 §2.2, RFC 7296 §2.23).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpEncapKind<'a> {
    /// IKE message with the 4-byte non-ESP marker stripped.
    Ike(&'a [u8]),
    Esp,
    NatKeepalive,
    Malformed,
}

/// Strip the 4-byte all-zero non-ESP marker from a UDP/4500 datagram.
pub fn strip_non_esp_marker(pkt: &[u8]) -> UdpEncapKind<'_> {
    if pkt.len() == 1 && pkt[0] == 0xFF {
        return UdpEncapKind::NatKeepalive;
    }
    if pkt.len() < 4 {
        return UdpEncapKind::Malformed;
    }
    if pkt[..4] == [0, 0, 0, 0] {
        UdpEncapKind::Ike(&pkt[4..])
    } else {
        UdpEncapKind::Esp
    }
}

/// Inspect a UDP/4500 datagram: strip the non-ESP marker, then apply [`inspect_ikev2_packet`].
pub fn inspect_ikev2_udp_encap(pkt: &[u8], ppk_mandatory: bool) -> FilterDecision {
    match strip_non_esp_marker(pkt) {
        UdpEncapKind::Ike(msg) => inspect_ikev2_packet(msg, ppk_mandatory),
        UdpEncapKind::Esp => FilterDecision::drop(DropReason::EspInUdpNotRelayed),
        UdpEncapKind::NatKeepalive => FilterDecision::drop(DropReason::NatKeepalive),
        UdpEncapKind::Malformed => FilterDecision::drop(DropReason::MalformedPacket),
    }
}

/// Post-decrypt inner IKE_AUTH payload validator enforcing RFC 8784 PPK_IDENTITY & blocking NO_PPK_AUTH.
///
/// - `is_responder == false`: requires non-empty `PPK_IDENTITY` (`Type 1|2 || ID`).
/// - `is_responder == true`: per RFC 8784 §3, requires empty `PPK_IDENTITY` (`len == 0`).
pub fn inspect_ikev2_decrypted_auth_payloads(
    first_inner_payload: u8,
    decrypted: &[u8],
    ppk_mandatory: bool,
    is_responder: bool,
) -> FilterDecision {
    let mut pos = 0usize;
    let mut cur_p = first_inner_payload;
    let mut pcount = 0usize;
    let mut saw_ppk_id = false;
    let mut saw_no_ppk_auth = false;

    while cur_p != 0 {
        pcount += 1;
        if pcount > MAX_IKE_PAYLOADS || pos + 4 > decrypted.len() {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        let nxt = decrypted[pos];
        let Some(plen_u16) = read_u16_be(decrypted, pos + 2) else {
            return FilterDecision::drop(DropReason::MalformedPacket);
        };
        let plen = usize::from(plen_u16);
        if plen < 4 || pos.saturating_add(plen) > decrypted.len() {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        let pdata = &decrypted[pos + 4..pos + plen];
        pos += plen;

        if cur_p == IKE_PAYLOAD_NOTIFY {
            if pdata.len() < 4 {
                return FilterDecision::drop(DropReason::MalformedPacket);
            }
            let proto_id = pdata[0];
            let spi_sz = usize::from(pdata[1]);
            let Some(ntype) = read_u16_be(pdata, 2) else {
                return FilterDecision::drop(DropReason::MalformedPacket);
            };
            if 4usize.saturating_add(spi_sz) > pdata.len() {
                return FilterDecision::drop(DropReason::MalformedPacket);
            }
            let ndata = &pdata[4 + spi_sz..];
            if ntype == RFC8784_NO_PPK_AUTH {
                if proto_id != 0 || spi_sz != 0 {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                saw_no_ppk_auth = true;
            } else if ntype == RFC8784_PPK_IDENTITY {
                if proto_id != 0 || spi_sz != 0 {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                if is_responder {
                    if !ndata.is_empty() {
                        return FilterDecision::drop(DropReason::MalformedPacket);
                    }
                } else if ndata.len() < 2
                    || (ndata[0] != RFC8784_PPK_ID_OPAQUE && ndata[0] != RFC8784_PPK_ID_FIXED)
                {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                }
                saw_ppk_id = true;
            }
        }
        cur_p = nxt;
    }

    if pos != decrypted.len() {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    if ppk_mandatory {
        if saw_no_ppk_auth {
            return FilterDecision::drop(DropReason::Rfc8784NoPpkDowngrade);
        }
        if !saw_ppk_id {
            return FilterDecision::drop(DropReason::MissingRfc8784Ppk);
        }
    }
    FilterDecision::allow()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_hrr(cipher: [u8; 2], dup_ext: bool) -> Vec<u8> {
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]); // supported_versions=TLS 1.3
        exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x02, 0x11, 0xEC]); // HRR key_share=X25519MLKEM768
        if dup_ext {
            exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]);
        }
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&TLS_HRR_RANDOM);
        body.push(0x00); // sid_len=0
        body.extend_from_slice(&cipher);
        body.push(0x00); // comp=0
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_len = body.len();
        let mut hs = vec![0x02, ((hs_len >> 16) & 0xFF) as u8, ((hs_len >> 8) & 0xFF) as u8, (hs_len & 0xFF) as u8];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn build_client_hello(vers: &[u16], cipher: u16, groups: &[u16]) -> Vec<u8> {
        let mut exts = Vec::new();
        // supported_versions
        let mut sv = vec![(vers.len() * 2) as u8];
        for &v in vers { sv.extend_from_slice(&v.to_be_bytes()); }
        exts.extend_from_slice(&[0x00, 0x2B]);
        exts.extend_from_slice(&(sv.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sv);
        // supported_groups
        let mut sg = ((groups.len() * 2) as u16).to_be_bytes().to_vec();
        for &g in groups { sg.extend_from_slice(&g.to_be_bytes()); }
        exts.extend_from_slice(&[0x00, 0x0A]);
        exts.extend_from_slice(&(sg.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sg);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0x00, 0x02]);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_len = body.len();
        let mut hs = vec![0x01, ((hs_len >> 16) & 0xFF) as u8, ((hs_len >> 8) & 0xFF) as u8, (hs_len & 0xFF) as u8];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn build_ike_sa_init(dh_group: u16, use_ppk_proto_id: Option<(u8, u8, &[u8])>) -> Vec<u8> {
        // SA (1 proposal, 1 DH transform)
        let mut sa = vec![0, 0, 0, 16, 1, 1, 0, 1, 0, 0, 0, 8, 4, 0];
        sa.extend_from_slice(&dh_group.to_be_bytes());
        // KE (dh_group + reserved=0 + 8B key)
        let mut ke = dh_group.to_be_bytes().to_vec();
        ke.extend_from_slice(&[0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);

        let mut payloads: Vec<(u8, Vec<u8>)> = vec![(IKE_PAYLOAD_SA, sa), (IKE_PAYLOAD_KE, ke)];
        if let Some((pid, ssz, extra)) = use_ppk_proto_id {
            let mut nb = vec![pid, ssz];
            nb.extend_from_slice(&RFC8784_USE_PPK.to_be_bytes());
            nb.extend_from_slice(extra);
            payloads.push((IKE_PAYLOAD_NOTIFY, nb));
        }

        let mut body = Vec::new();
        for (idx, (_, data)) in payloads.iter().enumerate() {
            let nxt = if idx + 1 < payloads.len() { payloads[idx + 1].0 } else { 0 };
            body.push(nxt);
            body.push(0);
            body.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
            body.extend_from_slice(data);
        }
        let total_len = (28 + body.len()) as u32;
        let mut hdr = vec![0x01; 16];
        hdr.push(payloads[0].0);
        hdr.push(0x20);
        hdr.push(34);
        hdr.push(0x08);
        hdr.extend_from_slice(&0u32.to_be_bytes());
        hdr.extend_from_slice(&total_len.to_be_bytes());
        hdr.extend_from_slice(&body);
        hdr
    }

    #[test]
    fn grease_and_group_allowlists() {
        assert!(is_tls_grease(0x0A0A));
        assert!(is_tls_grease(0xFAFA));
        assert!(!is_tls_grease(0x0304));
        assert!(is_tls_pp26_4956_allowed(0x11EC, true));
        assert!(!is_tls_pp26_4956_allowed(0x0017, false));
        assert!(is_ike_forbidden_dh(22));
        assert!(is_ike_forbidden_dh(25));
        assert!(is_ike_allowed_dh(20));
    }

    #[test]
    fn tls_hrr_dup_ext_grease_cipher_and_multi_record_checks() {
        let hrr_ok = build_hrr([0x13, 0x02], false);
        assert_eq!(inspect_tls_handshake(&hrr_ok, true, false).verdict, FilterVerdict::Allow);

        // Duplicate extension MUST drop
        let hrr_dup = build_hrr([0x13, 0x02], true);
        assert_eq!(
            inspect_tls_handshake(&hrr_dup, true, false),
            FilterDecision::drop(DropReason::DuplicateTlsExtension)
        );

        // TLS 1.3 ServerHello with TLS 1.2 cipher (0xC02F) MUST drop (W3-L2-M3)
        let hrr_bad_cs = build_hrr([0xC0, 0x2F], false);
        assert_eq!(
            inspect_tls_handshake(&hrr_bad_cs, true, false),
            FilterDecision::drop(DropReason::ForbiddenCipherSuite)
        );

        // Multi-record concatenation MUST drop
        let mut multi = hrr_ok.clone();
        multi.extend_from_slice(&hrr_ok);
        assert_eq!(
            inspect_tls_handshake(&multi, true, false),
            FilterDecision::drop(DropReason::MalformedPacket)
        );

        // GREASE + SSL 3.0 MUST drop; GREASE + TLS 1.3 MUST allow
        let ch_ssl3 = build_client_hello(&[0x0A0A, 0x0300], 0x1302, &[0x0018]);
        assert_eq!(
            inspect_tls_handshake(&ch_ssl3, false, false),
            FilterDecision::drop(DropReason::LegacyTlsVersion)
        );
        let ch_ok = build_client_hello(&[0x0A0A, 0x0304], 0x1302, &[0x0018]);
        assert_eq!(inspect_tls_handshake(&ch_ok, false, false).verdict, FilterVerdict::Allow);
    }

    #[test]
    fn ike_dh_groups_use_ppk_cleartext_auth_and_responder_ppk_checks() {
        // Group 20 + clean USE_PPK -> Allow
        let ok = build_ike_sa_init(20, Some((0, 0, &[])));
        assert_eq!(inspect_ikev2_packet(&ok, true).verdict, FilterVerdict::Allow);

        // Group 22 & Group 25 -> ForbiddenIkeDhGroup
        assert_eq!(
            inspect_ikev2_packet(&build_ike_sa_init(22, Some((0, 0, &[]))), true),
            FilterDecision::drop(DropReason::ForbiddenIkeDhGroup)
        );
        assert_eq!(
            inspect_ikev2_packet(&build_ike_sa_init(25, Some((0, 0, &[]))), true),
            FilterDecision::drop(DropReason::ForbiddenIkeDhGroup)
        );

        // Malformed USE_PPK (non-zero proto_id or trailing data) -> MalformedPacket (W3-L2-L1)
        assert_eq!(
            inspect_ikev2_packet(&build_ike_sa_init(20, Some((1, 0, &[]))), true),
            FilterDecision::drop(DropReason::MalformedPacket)
        );
        assert_eq!(
            inspect_ikev2_packet(&build_ike_sa_init(20, Some((0, 0, &[0x99]))), true),
            FilterDecision::drop(DropReason::MalformedPacket)
        );

        // Valid sole-SK IKE_AUTH -> Allow
        let mut sk_pkt = [0u8; 48];
        sk_pkt[16] = IKE_PAYLOAD_SK; sk_pkt[17] = 0x20; sk_pkt[18] = 35; sk_pkt[27] = 48;
        sk_pkt[28] = 35; sk_pkt[31] = 20;
        assert_eq!(inspect_ikev2_packet(&sk_pkt, true).verdict, FilterVerdict::Allow);

        // Cleartext Notify prepended before SK in IKE_AUTH -> DROP (W3-L2-H4)
        let mut smuggled = vec![0u8; 56];
        smuggled[16] = IKE_PAYLOAD_NOTIFY; smuggled[17] = 0x20; smuggled[18] = 35; smuggled[27] = 56;
        smuggled[28] = IKE_PAYLOAD_SK; smuggled[31] = 8; // 8B Notify pointing to SK
        smuggled[36] = 35; smuggled[39] = 20; // 20B SK
        assert_eq!(
            inspect_ikev2_packet(&smuggled, true),
            FilterDecision::drop(DropReason::MalformedPacket)
        );

        // Initiator valid PPK_IDENTITY -> Allow
        let inner_init_ok = [0u8, 0, 0, 12, 0, 0, 0x40, 0x34, RFC8784_PPK_ID_FIXED, b'a', b'b', b'c'];
        assert_eq!(
            inspect_ikev2_decrypted_auth_payloads(IKE_PAYLOAD_NOTIFY, &inner_init_ok, true, false).verdict,
            FilterVerdict::Allow
        );

        // Responder empty PPK_IDENTITY -> Allow; responder non-empty -> Drop (W3-L2-H5)
        let inner_resp_ok = [0u8, 0, 0, 8, 0, 0, 0x40, 0x34];
        assert_eq!(
            inspect_ikev2_decrypted_auth_payloads(IKE_PAYLOAD_NOTIFY, &inner_resp_ok, true, true).verdict,
            FilterVerdict::Allow
        );
        assert_eq!(
            inspect_ikev2_decrypted_auth_payloads(IKE_PAYLOAD_NOTIFY, &inner_init_ok, true, true),
            FilterDecision::drop(DropReason::MalformedPacket)
        );

        // Decrypted inner payload with NO_PPK_AUTH MUST drop
        let inner_bad = [0u8, 0, 0, 8, 0, 0, 0x40, 0x35];
        assert_eq!(
            inspect_ikev2_decrypted_auth_payloads(IKE_PAYLOAD_NOTIFY, &inner_bad, true, false),
            FilterDecision::drop(DropReason::Rfc8784NoPpkDowngrade)
        );
    }

    fn build_client_hello_with_extra_exts(
        vers: &[u16],
        cipher: u16,
        groups: &[u16],
        extra_exts: &[(u16, &[u8])],
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        let mut sv = vec![(vers.len() * 2) as u8];
        for &v in vers {
            sv.extend_from_slice(&v.to_be_bytes());
        }
        exts.extend_from_slice(&[0x00, 0x2B]);
        exts.extend_from_slice(&(sv.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sv);

        let mut sg = ((groups.len() * 2) as u16).to_be_bytes().to_vec();
        for &g in groups {
            sg.extend_from_slice(&g.to_be_bytes());
        }
        exts.extend_from_slice(&[0x00, 0x0A]);
        exts.extend_from_slice(&(sg.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sg);

        for &(etype, eval) in extra_exts {
            exts.extend_from_slice(&etype.to_be_bytes());
            exts.extend_from_slice(&(eval.len() as u16).to_be_bytes());
            exts.extend_from_slice(eval);
        }

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0x00, 0x02]);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_len = body.len();
        let mut hs = vec![
            0x01,
            ((hs_len >> 16) & 0xFF) as u8,
            ((hs_len >> 8) & 0xFF) as u8,
            (hs_len & 0xFF) as u8,
        ];
        hs.extend_from_slice(&body);
        hs
    }

    #[test]
    fn quic_bypass_ech_0rtt_and_large_reassembled_handshake_checks() {
        // Scenario #2: QUIC Long Header detection (RFC 9000 §17.2 >= 7 bytes) + fail-closed drop
        assert!(is_quic_long_header(&[0xC3, 0x00, 0x00, 0x00, 0x01, 0x08, 0xAA]));
        assert!(is_quic_long_header(&[0xD0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]));
        assert!(!is_quic_long_header(&[0x40, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00])); // Short Header
        assert!(!is_quic_long_header(&[0xC3, 0x00, 0x00, 0x00, 0x01, 0x00])); // < 7 bytes
        assert_eq!(
            inspect_quic_packet(&[0xC3, 0x00, 0x00, 0x00, 0x01, 0x08, 0xAA]),
            FilterDecision::drop(DropReason::QuicUninspectedBypass)
        );
        assert_eq!(
            inspect_quic_packet(&[0x40, 0x11, 0x22]),
            FilterDecision::drop(DropReason::QuicUninspectedBypass)
        );
        assert_eq!(
            inspect_quic_packet(&[]),
            FilterDecision::drop(DropReason::MalformedPacket)
        );

        // Scenario #2 (W2): TLS ECH (0xFE0D) allowed by default, blocked with allow_ech=false
        let hs_ech = build_client_hello_with_extra_exts(
            &[0x0304],
            0x1302,
            &[0x11ED], // SecP384r1MLKEM1024
            &[(TLS_EXT_ENCRYPTED_CLIENT_HELLO, &[0x00, 0x01, 0x02, 0x03])],
        );
        let mut rec_ech = vec![0x16, 0x03, 0x01];
        rec_ech.extend_from_slice(&(hs_ech.len() as u16).to_be_bytes());
        rec_ech.extend_from_slice(&hs_ech);
        assert_eq!(inspect_tls_handshake(&rec_ech, true, true).verdict, FilterVerdict::Allow);
        assert_eq!(
            inspect_tls_handshake_with_policy(&rec_ech, true, true, false),
            FilterDecision::drop(DropReason::EncryptedClientHelloBypass)
        );
        assert_eq!(
            inspect_tls_handshake_with_policy(&rec_ech, true, true, true).verdict,
            FilterVerdict::Allow
        );

        // Scenario #2 & #9: TLS 0-RTT early_data (0x002A) ALWAYS DROPPED even when allow_ech=true & classical interim
        let hs_0rtt = build_client_hello_with_extra_exts(
            &[0x0304],
            0x1302,
            &[0x11EC],
            &[(TLS_EXT_EARLY_DATA, &[])],
        );
        assert_eq!(
            inspect_tls_handshake_message(&hs_0rtt, false, false, true),
            FilterDecision::drop(DropReason::ForbiddenEarlyData0Rtt)
        );

        // Scenario #9: Large (>16 KiB, <32 KiB) reassembled SecP384r1MLKEM1024 ClientHello -> ALLOW!
        let large_pad = vec![0x00u8; 18_000];
        let hs_large = build_client_hello_with_extra_exts(
            &[0x0304],
            0x1302,
            &[0x11ED],
            &[(0x0015, &large_pad)], // padding extension pushing ClientHello past 16 KiB
        );
        assert!(hs_large.len() > 16_384 && hs_large.len() <= MAX_REASSEMBLED_HANDSHAKE_LEN);
        assert_eq!(
            inspect_tls_handshake_message(&hs_large, true, true, false).verdict,
            FilterVerdict::Allow
        );

        // > 32 KiB reassembled handshake -> MalformedPacket
        let huge_pad = vec![0x00u8; MAX_REASSEMBLED_HANDSHAKE_LEN];
        let hs_huge = build_client_hello_with_extra_exts(
            &[0x0304],
            0x1302,
            &[0x11ED],
            &[(0x0015, &huge_pad)],
        );
        assert!(hs_huge.len() > MAX_REASSEMBLED_HANDSHAKE_LEN);
        assert_eq!(
            inspect_tls_handshake_message(&hs_huge, true, true, false),
            FilterDecision::drop(DropReason::MalformedPacket)
        );

        // Loop 1 #5 parity: direct inspect_tls_handshake supports 2-record >16 KiB PQC ClientHello,
        // rejects single records >16,384B, and is_quic_long_header enforces RFC 9000 >= 7 bytes.
        assert!(!is_quic_long_header(&[0xC0, 0x00, 0x00, 0x00, 0x01, 0x00]));
        assert!(is_quic_long_header(&[0xC0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]));
        let split = 12_000usize;
        let mut frag_wire = Vec::new();
        frag_wire.extend_from_slice(&[0x16, 0x03, 0x03]);
        frag_wire.extend_from_slice(&(split as u16).to_be_bytes());
        frag_wire.extend_from_slice(&hs_large[..split]);
        frag_wire.extend_from_slice(&[0x16, 0x03, 0x03]);
        frag_wire.extend_from_slice(&((hs_large.len() - split) as u16).to_be_bytes());
        frag_wire.extend_from_slice(&hs_large[split..]);
        assert_eq!(
            inspect_tls_handshake(&frag_wire, true, true).verdict,
            FilterVerdict::Allow
        );
        // Oversized single TLS record (>16,384 bytes) MUST DROP per RFC 8446 §5.1
        let mut bad_single_rec = vec![0x16, 0x03, 0x03];
        bad_single_rec.extend_from_slice(&(hs_large.len() as u16).to_be_bytes());
        bad_single_rec.extend_from_slice(&hs_large);
        assert_eq!(
            inspect_tls_handshake(&bad_single_rec, true, true),
            FilterDecision::drop(DropReason::MalformedPacket)
        );
    }

    fn ch_with(groups: &[u16], shares: &[(u16, usize)], ciphers: &[u16], extra: &[(u16, &[u8])], sid_len: u8) -> Vec<u8> {
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
        let mut sg = ((groups.len() * 2) as u16).to_be_bytes().to_vec();
        for &g in groups { sg.extend_from_slice(&g.to_be_bytes()); }
        exts.extend_from_slice(&[0x00, 0x0A]);
        exts.extend_from_slice(&(sg.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sg);
        let mut ks = Vec::new();
        for &(g, n) in shares {
            ks.extend_from_slice(&g.to_be_bytes());
            ks.extend_from_slice(&(n as u16).to_be_bytes());
            ks.extend(std::iter::repeat_n(0x42u8, n));
        }
        exts.extend_from_slice(&[0x00, 0x33]);
        exts.extend_from_slice(&((ks.len() + 2) as u16).to_be_bytes());
        exts.extend_from_slice(&(ks.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ks);
        for &(t, v) in extra {
            exts.extend_from_slice(&t.to_be_bytes());
            exts.extend_from_slice(&(v.len() as u16).to_be_bytes());
            exts.extend_from_slice(v);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11u8; 32]);
        body.push(sid_len);
        body.extend(std::iter::repeat_n(0x01u8, usize::from(sid_len)));
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for &c in ciphers { body.extend_from_slice(&c.to_be_bytes()); }
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![0x01, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend_from_slice(&body);
        hs
    }

    #[test]
    fn w1_offered_legacy_suites_and_groups_are_observed_not_dropped() {
        // OpenSSL 3.x default shape: DHE (0x009E/0x009F/0x0033/...), static RSA (0x002F/0x0035), ffdhe2048
        let ciphers = [0x1302, 0x1303, 0x1301, 0xC02C, 0x009F, 0x009E, 0x006B, 0x0067, 0x0039, 0x0033, 0x009C, 0x002F, 0x0035, 0x00FF];
        let groups = [0x11EC, 0x001D, 0x0017, 0x0018, 0x0100, 0x0101];
        let hs = ch_with(&groups, &[(0x11EC, 1216), (0x001D, 32)], &ciphers, &[], 32);
        let mut obs = TlsObservations::default();
        let d = inspect_tls_handshake_message_ex(&hs, &TlsPolicy::new(true), &mut obs);
        assert_eq!(d, FilterDecision::allow());
        assert!(obs.legacy_cipher_offered && obs.dhe_cipher_offered && obs.legacy_group_offered);
        assert!(obs.hybrid_offered && obs.pq_or_hybrid_offered);
        // Explicit lab options keep dropping on offers
        let strict_c = TlsPolicy { strict_client_ciphers: true, ..TlsPolicy::new(true) };
        let strict_g = TlsPolicy { strict_client_groups: true, ..TlsPolicy::new(true) };
        let mut o = TlsObservations::default();
        assert_eq!(inspect_tls_handshake_message_ex(&hs, &strict_c, &mut o), FilterDecision::drop(DropReason::StrictLegacyCipherOffered));
        assert_eq!(inspect_tls_handshake_message_ex(&hs, &strict_g, &mut o), FilterDecision::drop(DropReason::DisallowedGroupOrMissingAllowlist));
        // DHE is classified as forward-secret
        assert!(is_tls_dhe_pfs_cipher(0x009E) && is_tls_dhe_pfs_cipher(0x0033) && !is_tls_dhe_pfs_cipher(0x002F));
        // Key share only for x25519 while X25519MLKEM768 is listed: allowed (server can HRR), observed
        let hs_hrr = ch_with(&[0x001D, 0x11EC], &[(0x001D, 32)], &[0x1301], &[], 0);
        let mut o2 = TlsObservations::default();
        assert_eq!(inspect_tls_handshake_message_ex(&hs_hrr, &TlsPolicy::new(true), &mut o2), FilterDecision::allow());
        assert!(o2.key_share_requires_hrr);
    }

    #[test]
    fn w2_grease_ech_allowed_by_default_and_blockable() {
        let ech: &[u8] = &[0x00, 0x00, 0x01, 0x00, 0x01, 0x7F, 0x00, 0x01, 0xAA, 0x00, 0x01, 0xBB];
        let hs = ch_with(&[0x4A4A, 0x11EC, 0x001D], &[(0x4A4A, 1), (0x11EC, 1216), (0x001D, 32)], &[0x5A5A, 0x1301, 0x1302], &[(0xFE0D, ech), (0x1A1A, &[0])], 32);
        let mut obs = TlsObservations::default();
        assert_eq!(inspect_tls_handshake_message_ex(&hs, &TlsPolicy::new(true), &mut obs), FilterDecision::allow());
        assert!(obs.ech_present);
        assert_eq!(inspect_tls_handshake_message(&hs, true, false, true), FilterDecision::allow());
        assert_eq!(inspect_tls_handshake_message(&hs, true, false, false), FilterDecision::drop(DropReason::EncryptedClientHelloBypass));
    }

    #[test]
    fn w6_key_share_lengths_session_id_and_group_sets() {
        let p = TlsPolicy::new(true);
        let mut o = TlsObservations::default();
        let bad_len = ch_with(&[0x11EC], &[(0x11EC, 32)], &[0x1301], &[], 0);
        assert_eq!(inspect_tls_handshake_message_ex(&bad_len, &p, &mut o), FilterDecision::drop(DropReason::MalformedKeyShare));
        let unlisted = ch_with(&[0x0018, 0x11ED], &[(0x11EC, 1216)], &[0x1301], &[], 0);
        assert_eq!(inspect_tls_handshake_message_ex(&unlisted, &p, &mut o), FilterDecision::drop(DropReason::KeyShareNotInSupportedGroups));
        let sid33 = ch_with(&[0x11EC], &[(0x11EC, 1216)], &[0x1301], &[], 33);
        assert_eq!(inspect_tls_handshake_message_ex(&sid33, &p, &mut o), FilterDecision::drop(DropReason::MalformedPacket));
        let sid32 = ch_with(&[0x11EC], &[(0x11EC, 1216)], &[0x1301], &[], 32);
        assert_eq!(inspect_tls_handshake_message_ex(&sid32, &p, &mut o), FilterDecision::allow());
        assert_eq!(tls_key_share_len(0x11EC), Some((1216, 1120)));
        assert_eq!(tls_key_share_len(0x11ED), Some((1665, 1665)));
        assert_eq!(tls_key_share_len(0x0201), Some((1184, 1088)));
        // Hybrid vs pure ML-KEM are distinct sets; the union is what require_hybrid_pqc accepts
        assert!(is_tls_hybrid_group(0x11EC) && !is_tls_hybrid_group(0x0201));
        assert!(is_tls_pure_mlkem_group(0x0202) && !is_tls_pure_mlkem_group(0x11ED));
        assert!(is_tls_pq_or_hybrid_group(0x0201) && is_tls_pq_or_hybrid_group(0x11EB));
        assert!(is_tls_pp26_4956_allowed(0x0202, true));
    }

    fn ike_msg(exch: u8, flags: u8, payloads: &[(u8, Vec<u8>)], next0: Option<u8>) -> Vec<u8> {
        let mut body = Vec::new();
        for (idx, (_, data)) in payloads.iter().enumerate() {
            let mut nxt = if idx + 1 < payloads.len() { payloads[idx + 1].0 } else { 0 };
            if idx == 0 {
                if let Some(n) = next0 { nxt = n; }
            }
            body.push(nxt);
            body.push(0);
            body.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
            body.extend_from_slice(data);
        }
        let mut pkt = vec![0x01; 16];
        pkt.push(payloads.first().map(|p| p.0).unwrap_or(0));
        pkt.extend_from_slice(&[0x20, exch, flags]);
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.extend_from_slice(&((28 + body.len()) as u32).to_be_bytes());
        pkt.extend_from_slice(&body);
        pkt
    }

    #[test]
    fn w5_ike_encrypted_exchanges_skf_notify_only_marker_and_addke() {
        let sk = (IKE_PAYLOAD_SK, vec![0xAAu8; 48]);
        for exch in [35u8, 36, 37, 43, 44] {
            assert_eq!(inspect_ikev2_packet(&ike_msg(exch, 0x08, std::slice::from_ref(&sk), None), true), FilterDecision::allow(), "exchange {exch}");
        }
        assert_eq!(inspect_ikev2_packet(&ike_msg(38, 0x08, std::slice::from_ref(&sk), None), true), FilterDecision::drop(DropReason::UnsupportedIkeExchange));
        let notify_ppk = (IKE_PAYLOAD_NOTIFY, vec![0, 0, 0x40, 0x33]);
        assert_eq!(inspect_ikev2_packet(&ike_msg(37, 0x08, &[notify_ppk.clone(), sk.clone()], None), true), FilterDecision::drop(DropReason::MalformedPacket));

        // RFC 7383 SKF
        let mut skf1 = vec![0, 1, 0, 2];
        skf1.extend_from_slice(&[0xBB; 40]);
        assert_eq!(inspect_ikev2_packet(&ike_msg(35, 0x08, &[(IKE_PAYLOAD_SKF, skf1.clone())], Some(35)), true), FilterDecision::allow());
        let mut skf2 = vec![0, 2, 0, 2];
        skf2.extend_from_slice(&[0xBB; 40]);
        assert_eq!(inspect_ikev2_packet(&ike_msg(43, 0x08, &[(IKE_PAYLOAD_SKF, skf2.clone())], Some(0)), true), FilterDecision::allow());
        assert_eq!(inspect_ikev2_packet(&ike_msg(35, 0x08, &[(IKE_PAYLOAD_SKF, skf2)], Some(35)), true), FilterDecision::drop(DropReason::MalformedPacket));

        // Responder notify-only SA_INIT replies
        let inv_ke = |g: u16| (IKE_PAYLOAD_NOTIFY, vec![0, 0, 0, 17, (g >> 8) as u8, g as u8]);
        assert_eq!(inspect_ikev2_packet(&ike_msg(34, IKE_FLAG_RESPONSE, &[inv_ke(20)], None), true), FilterDecision::allow());
        assert_eq!(inspect_ikev2_packet(&ike_msg(34, IKE_FLAG_RESPONSE, &[inv_ke(14)], None), true), FilterDecision::drop(DropReason::ForbiddenIkeDhGroup));
        assert_eq!(inspect_ikev2_packet(&ike_msg(34, 0x08, &[inv_ke(20)], None), true), FilterDecision::drop(DropReason::MalformedPacket));
        let mut cookie = vec![0, 0, 0x40, 0x06];
        cookie.extend_from_slice(&[0xC0; 16]);
        assert_eq!(inspect_ikev2_packet(&ike_msg(34, IKE_FLAG_RESPONSE, &[(IKE_PAYLOAD_NOTIFY, cookie)], None), true), FilterDecision::allow());

        // ADDKE transforms (RFC 9370) policed against ML-KEM
        let sa_with = |extra: &[(u8, u16)]| {
            let mut tr: Vec<(u8, u16)> = vec![(1, 20), (2, 7), (4, 20)];
            tr.extend_from_slice(extra);
            let mut t = Vec::new();
            for (i, &(ty, id)) in tr.iter().enumerate() {
                t.extend_from_slice(&[if i + 1 < tr.len() { 3 } else { 0 }, 0, 0, 8, ty, 0]);
                t.extend_from_slice(&id.to_be_bytes());
            }
            let mut prop = vec![0, 0];
            prop.extend_from_slice(&((8 + t.len()) as u16).to_be_bytes());
            prop.extend_from_slice(&[1, 1, 0, tr.len() as u8]);
            prop.extend_from_slice(&t);
            let mut ke = 20u16.to_be_bytes().to_vec();
            ke.extend_from_slice(&[0, 0]);
            ke.extend_from_slice(&[0x33; 96]);
            ike_msg(34, 0x08, &[(IKE_PAYLOAD_SA, prop), (IKE_PAYLOAD_KE, ke), (IKE_PAYLOAD_NOTIFY, vec![0, 0, 0x40, 0x33])], None)
        };
        assert_eq!(inspect_ikev2_packet(&sa_with(&[(6, 14)]), true), FilterDecision::drop(DropReason::ForbiddenIkeAddKe));
        assert_eq!(inspect_ikev2_packet(&sa_with(&[(6, IKE_MLKEM_768)]), true), FilterDecision::allow());
        assert_eq!(inspect_ikev2_packet(&sa_with(&[(6, IKE_MLKEM_1024), (7, 0)]), true), FilterDecision::allow());

        // UDP/4500 non-ESP marker
        let init = sa_with(&[]);
        let mut encap = vec![0u8; 4];
        encap.extend_from_slice(&init);
        assert_eq!(strip_non_esp_marker(&encap), UdpEncapKind::Ike(&init[..]));
        assert_eq!(inspect_ikev2_udp_encap(&encap, true), FilterDecision::allow());
        assert_eq!(inspect_ikev2_packet(&encap, true), FilterDecision::drop(DropReason::MalformedPacket));
        assert_eq!(inspect_ikev2_udp_encap(&[0, 0, 0x12, 0x34, 0, 0, 0, 7, 0xEE], true), FilterDecision::drop(DropReason::EspInUdpNotRelayed));
        assert_eq!(inspect_ikev2_udp_encap(&[0xFF], true), FilterDecision::drop(DropReason::NatKeepalive));
    }
}

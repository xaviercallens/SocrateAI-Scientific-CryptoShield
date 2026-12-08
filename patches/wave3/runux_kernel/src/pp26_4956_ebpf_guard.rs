//! RunuX `ebpf_firewall` Extension — NSA PP-26-4956 Action 2/6 & RFC 8784 Wire Filter.
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, bounded loops, panic-free `.get()` indexing.
//! Maintains 1-to-1 behavioral parity with `socrate_crypto.runux_policy`.

pub const MAX_TLS_EXTENSIONS: usize = 64;
pub const MAX_IKE_PAYLOADS: usize = 32;
pub const MAX_IKE_TRANSFORMS: usize = 32;

pub const IKE_PAYLOAD_SA: u8 = 33;
pub const IKE_PAYLOAD_KE: u8 = 34;
pub const IKE_PAYLOAD_NOTIFY: u8 = 41;
pub const IKE_PAYLOAD_SK: u8 = 46;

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
    matches!(cs, 0x1301 | 0x1302 | 0x1303)
}

#[inline]
pub const fn is_tls12_pfs_cipher(cs: u16) -> bool {
    matches!(cs, 0xC02B | 0xC02C | 0xC02F | 0xC030 | 0xCCA8 | 0xCCA9)
}

#[inline]
pub const fn is_tls_modern_pfs_cipher(cs: u16) -> bool {
    is_tls13_cipher(cs) || is_tls12_pfs_cipher(cs)
}

#[inline]
pub const fn is_tls_hybrid_pqc_group(group: u16) -> bool {
    matches!(group, 0x11EB | 0x11EC | 0x11ED | 0x0201 | 0x0202)
}

#[inline]
pub const fn is_tls_pp26_4956_allowed(group: u16, require_hybrid_pqc: bool) -> bool {
    if require_hybrid_pqc {
        is_tls_hybrid_pqc_group(group)
    } else {
        matches!(group, 0x0018 | 0x0019) || is_tls_hybrid_pqc_group(group)
    }
}

#[inline]
pub const fn is_tls_forbidden_legacy_group(group: u16) -> bool {
    matches!(group, 0x0013 | 0x0015 | 0x0100)
}

#[inline]
pub const fn is_ike_forbidden_dh(group: u16) -> bool {
    matches!(group, 1 | 2 | 5 | 14 | 15 | 19 | 22 | 23 | 24 | 25 | 26 | 27 | 28 | 31)
}

#[inline]
pub const fn is_ike_allowed_dh(group: u16) -> bool {
    matches!(group, 16 | 17 | 18 | 20 | 21)
}

/// Inspect a single TLS Record containing ClientHello (1), ServerHello (2), or HelloRetryRequest.
pub fn inspect_tls_handshake(
    record: &[u8],
    require_hybrid_pqc: bool,
    strict_client_groups: bool,
) -> FilterDecision {
    if record.len() < 9 || record[0] != 0x16 {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    let Some(rec_len_u16) = read_u16_be(record, 3) else {
        return FilterDecision::drop(DropReason::MalformedPacket);
    };
    let rec_len = usize::from(rec_len_u16);
    if rec_len < 4 || 5usize.saturating_add(rec_len) != record.len() {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    let hs = &record[5..5 + rec_len];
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
    let mut pos = match 35usize.checked_add(sid_len) {
        Some(p) if p <= body.len() => p,
        _ => return FilterDecision::drop(DropReason::MalformedPacket),
    };

    let mut saw_tls13_cipher = false;
    let mut saw_tls12_pfs_cipher = false;
    let mut saw_non_pfs_rsa_cipher = false;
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
                    if cs < 0x0100 && cs != 0x00FF {
                        saw_non_pfs_rsa_cipher = true;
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

        if ext_type == 0x002B {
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
            let mut off = 2usize;
            while off < edata.len() {
                let Some(g) = read_u16_be(edata, off) else {
                    return FilterDecision::drop(DropReason::MalformedPacket);
                };
                if !is_tls_grease(g) {
                    saw_supported_groups = true;
                    if is_tls_forbidden_legacy_group(g) {
                        return FilterDecision::drop(DropReason::ForbiddenLegacyGroup);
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
                    if !is_tls_grease(g) {
                        saw_key_share = true;
                        if is_tls_forbidden_legacy_group(g) {
                            return FilterDecision::drop(DropReason::ForbiddenLegacyGroup);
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
        if !saw_key_share || is_tls_grease(server_key_share_group)
            || !is_tls_pp26_4956_allowed(server_key_share_group, require_hybrid_pqc)
        {
            return FilterDecision::drop(DropReason::DisallowedGroupOrMissingAllowlist);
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

    if saw_non_pfs_rsa_cipher {
        return FilterDecision::drop(DropReason::ForbiddenCipherSuite);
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
    if !saw_supported_groups || !saw_allowed_group || (saw_key_share && !saw_allowed_key_share) {
        return FilterDecision::drop(DropReason::DisallowedGroupOrMissingAllowlist);
    }
    if strict_client_groups && saw_disallowed_client_group {
        return FilterDecision::drop(DropReason::DisallowedGroupOrMissingAllowlist);
    }
    FilterDecision::allow()
}

/// Inspect a wire IKEv2 IKE_SA_INIT (34) or SK-framed IKE_AUTH (35) packet under NSA PP-26-4956 & RFC 8784.
pub fn inspect_ikev2_packet(pkt: &[u8], ppk_mandatory: bool) -> FilterDecision {
    if pkt.len() < 28 {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }
    let next_p = pkt[16];
    let version = pkt[17];
    let exch = pkt[18];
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
                    if ttype == 4 {
                        prop_dh_count += 1;
                        if is_ike_forbidden_dh(tid) || !is_ike_allowed_dh(tid) {
                            return FilterDecision::drop(DropReason::ForbiddenIkeDhGroup);
                        }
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
        }
        cur_p = nxt;
    }

    if pos != total_len {
        return FilterDecision::drop(DropReason::MalformedPacket);
    }

    if exch == 34 {
        if saw_sk || !saw_sa || !saw_ke {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        if ppk_mandatory && !saw_use_ppk {
            return FilterDecision::drop(DropReason::MissingRfc8784Ppk);
        }
        return FilterDecision::allow();
    }
    if exch == 35 {
        // RFC 7296 §1.2: SK (payload 46) MUST be the sole outer payload of IKE_AUTH (pcount == 1)
        if !saw_sk || pcount != 1 {
            return FilterDecision::drop(DropReason::MalformedPacket);
        }
        return FilterDecision::allow();
    }
    FilterDecision::drop(DropReason::MalformedPacket)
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
}

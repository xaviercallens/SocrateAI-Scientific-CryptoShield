"""Wave 3 — RunuX Rust #[no_std] eBPF Firewall (NSA PP-26-4956 Action 6) & ESP RFC 8784 PPK Engine (Hardened).

Provides:
1. Bit-for-bit faithful Python wire-packet parsers & builders for:
   - TLS 1.3 ClientHello / ServerHello / HelloRetryRequest (RFC 8446 + RFC 8701 GREASE + RFC 10024).
   - IKEv2 IKE_SA_INIT (strict multi-proposal DH allowlist) & IKE_AUTH (RFC 7296 SK=46 wire framing
     + dedicated post-decrypt inner-payload RFC 8784 PPK_IDENTITY/NO_PPK_AUTH inspector).
   - Exact RFC 7296 §2.14 / RFC 8784 §3 HMAC-SHA-384 key schedule (defaulting to CNSA 2.0
     ENCR_AES_GCM_16 256-bit + PRF_HMAC_SHA2_384 with bidirectional 72-byte Child SA KEYMAT).
2. Standalone zero-unsafe `#![no_std]` RunuX Rust kernel crate (`patches/wave3/runux_kernel/`)
   with `AtomicU8`/`Ordering::SeqCst` + `compiler_fence` Drop zeroization, full-length PPK storage
   (32..128 bytes), constant-time `ct_eq` PPK-ID verification, reserved-SPI rejection (RFC 4303 §2.1),
   and embedded `#[cfg(test)]` suites in both modules.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Official IANA TLS NamedGroup IDs & RFC 8446 / RFC 10024 Constants
# ---------------------------------------------------------------------------
TLS_HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

TLS_GROUP_NAMES: Dict[int, str] = {
    0x0013: "secp192r1",
    0x0015: "secp224r1",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}

TLS_HYBRID_PQC_GROUPS = {0x11EB, 0x11EC, 0x11ED, 0x0201, 0x0202}
TLS_PP26_4956_ALLOWED_GROUPS = {0x0018, 0x0019} | TLS_HYBRID_PQC_GROUPS
TLS_FORBIDDEN_LEGACY_GROUPS = {0x0013, 0x0015, 0x0100}  # P-192, P-224, ffdhe2048

# Modern PFS / AEAD cipher suites (separated strictly by TLS 1.3 vs TLS 1.2 per RFC 8446 §4.1.3)
TLS13_CIPHERS = {0x1301, 0x1302, 0x1303}  # TLS 1.3 AES-128/256-GCM, ChaCha20-Poly1305
TLS12_PFS_CIPHERS = {
    0xC02B, 0xC02C, 0xC02F, 0xC030,  # TLS 1.2 ECDHE-ECDSA/RSA AES-GCM
    0xCCA8, 0xCCA9,  # TLS 1.2 ECDHE-RSA/ECDSA ChaCha20-Poly1305
}
TLS_MODERN_PFS_CIPHERS = TLS13_CIPHERS | TLS12_PFS_CIPHERS

# ---------------------------------------------------------------------------
# Official IANA IKEv2 DH Group IDs & RFC 8784 Constants
# ---------------------------------------------------------------------------
IKE_EXCHANGE_SA_INIT = 34
IKE_EXCHANGE_AUTH = 35
IKE_PAYLOAD_NONE = 0
IKE_PAYLOAD_SA = 33
IKE_PAYLOAD_KE = 34
IKE_PAYLOAD_IDI = 35
IKE_PAYLOAD_NOTIFY = 41
IKE_PAYLOAD_SK = 46  # RFC 7296 §3.14 Encrypted and Authenticated payload

RFC8784_NOTIFY_USE_PPK = 16435
RFC8784_NOTIFY_PPK_IDENTITY = 16436
RFC8784_NOTIFY_NO_PPK_AUTH = 16437
RFC8784_PPK_ID_OPAQUE = 1
RFC8784_PPK_ID_FIXED = 2

# NSA PP-26-4956 Action 2 + legacy ECC/DH groups outside P-384/P-521/MODP>=4096
IKE_FORBIDDEN_DH_GROUPS = {1, 2, 5, 14, 15, 19, 22, 23, 24, 25, 26, 27, 28, 31}
IKE_PP26_4956_ALLOWED_DH_GROUPS = {16, 17, 18, 20, 21}  # MODP-4096/6144/8192, ECP-384, ECP-521

MAX_TLS_EXTENSIONS = 64
MAX_REASSEMBLED_HANDSHAKE_LEN = 32_768
MAX_HANDSHAKE_FRAGMENTS = 4
TLS_EXT_EARLY_DATA = 0x002A
TLS_EXT_ENCRYPTED_CLIENT_HELLO = 0xFE0D
MAX_IKE_PAYLOADS = 32
MAX_IKE_TRANSFORMS = 32
MIN_PPK_LEN = 32
MAX_PPK_LEN = 128
MAX_PPK_ID_LEN = 64


def is_tls_grease(val: int) -> bool:
    """RFC 8701 GREASE check: 0x0A0A, 0x1A1A, ..., 0xFAFA."""
    return (val & 0x0F0F) == 0x0A0A and ((val >> 8) & 0xFF) == (val & 0xFF)


def is_quic_long_header(pkt: bytes) -> bool:
    """RFC 9000 §17.2: QUIC Long Header has bit 7 (Form=1) and bit 6 (Fixed=1) set and >= 7 bytes."""
    return len(pkt) >= 7 and (pkt[0] & 0xC0) == 0xC0


def inspect_quic_packet_pp26_4956(pkt: bytes) -> Dict[str, Any]:
    """Fail-closed QUIC/HTTP3 UDP:443 uninspected-bypass blocker (matches Rust `inspect_quic_packet` 1-to-1)."""
    if not pkt:
        return {
            "action": "DROP",
            "reason": "MALFORMED_PACKET",
            "protocol": "quic",
            "quic_long_header": False,
        }
    return {
        "action": "DROP",
        "reason": "QUIC_UNINSPECTED_BYPASS",
        "protocol": "quic",
        "quic_long_header": is_quic_long_header(pkt),
    }


# ---------------------------------------------------------------------------
# TLS 1.3 Wire-Format Builders & Hardened RunuX eBPF Action-6 Filter
# ---------------------------------------------------------------------------

def build_tls_handshake_record(
    handshake_type: int,
    groups: List[int],
    key_share_group: Optional[int] = None,
    tls_version: int = 0x0304,
    cipher_suite: int = 0x1302,  # TLS_AES_256_GCM_SHA384
    hello_retry_request: bool = False,
) -> bytes:
    """Build a valid RFC 8446 TLS Record containing a ClientHello (1), ServerHello (2), or HRR."""
    if handshake_type not in (1, 2):
        raise ValueError("handshake_type must be 1 (ClientHello) or 2 (ServerHello)")

    exts = bytearray()
    # Extension 0x002b: supported_versions
    if handshake_type == 1:
        sv_body = struct.pack("!BH", 2, tls_version)
    else:
        sv_body = struct.pack("!H", tls_version)
    exts += struct.pack("!HH", 0x002B, len(sv_body)) + sv_body

    # Extension 0x000a: supported_groups (ClientHello)
    if handshake_type == 1 and groups:
        grp_bytes = b"".join(struct.pack("!H", g) for g in groups)
        sg_body = struct.pack("!H", len(grp_bytes)) + grp_bytes
        exts += struct.pack("!HH", 0x000A, len(sg_body)) + sg_body

    # Extension 0x0033: key_share (2-byte selected_group on HRR; group+len+key otherwise)
    if key_share_group is not None:
        if handshake_type == 2 and hello_retry_request:
            ks_body = struct.pack("!H", key_share_group)
        else:
            dummy_key = b"\x42" * 32
            entry = struct.pack("!HH", key_share_group, len(dummy_key)) + dummy_key
            ks_body = (struct.pack("!H", len(entry)) + entry) if handshake_type == 1 else entry
        exts += struct.pack("!HH", 0x0033, len(ks_body)) + ks_body

    body = bytearray()
    body += struct.pack("!H", 0x0303)  # legacy_version = TLS 1.2
    body += TLS_HRR_RANDOM if (handshake_type == 2 and hello_retry_request) else (b"\x11" * 32)
    body += b"\x00"                    # legacy_session_id len = 0
    if handshake_type == 1:
        body += struct.pack("!HH", 2, cipher_suite)
        body += b"\x01\x00"
    else:
        body += struct.pack("!H", cipher_suite)
        body += b"\x00"
    body += struct.pack("!H", len(exts)) + exts

    hs_len = len(body)
    hs = bytes([handshake_type, (hs_len >> 16) & 0xFF, (hs_len >> 8) & 0xFF, hs_len & 0xFF]) + bytes(body)
    return struct.pack("!BHH", 0x16, 0x0303, len(hs)) + hs


def inspect_tls_handshake_pp26_4956(
    record: bytes,
    require_hybrid_pqc: bool = True,
    strict_client_groups: bool = False,
    allow_ech: bool = False,
) -> Dict[str, Any]:
    """Fail-closed RunuX eBPF wire inspector enforcing NSA PP-26-4956 Action 6 on TLS handshakes.

    Security invariants (matching Rust `pp26_4956_ebpf_guard::inspect_tls_handshake` 1-to-1):
    - Default-ON `require_hybrid_pqc=True` (anti-HNDL; pass `require_hybrid_pqc=False` explicitly for P-384 interim).
    - Bounded multi-record TLS `0x16` reassembly (1..=4 records, <= 32 KiB) for large PQC ClientHello,
      while still enforcing exact single-handshake framing (`4 + hs_len == len(reassembled_hs)`) to block smuggling.
    - Rejects TLS 1.3 0-RTT `early_data` (`0x002A`), uninspected `ECH` (`0xFE0D`, unless `allow_ech=True`),
      and ALL duplicate extension types (RFC 8446 §4.2).
    - Properly filters RFC 8701 GREASE values while blocking SSL 3.0 / TLS 1.0 / TLS 1.1 & non-PFS ciphers.
    - Supports RFC 8446 / RFC 10024 HelloRetryRequest (`HRR_RANDOM`, 2-byte `key_share`).
    """
    allowed_set = TLS_HYBRID_PQC_GROUPS if require_hybrid_pqc else TLS_PP26_4956_ALLOWED_GROUPS

    def drop(reason: str, **extra: Any) -> Dict[str, Any]:
        out: Dict[str, Any] = {"action": "DROP", "reason": reason, "protocol": "tls"}
        out.update(extra)
        return out

    if len(record) < 9:
        return drop("TRUNCATED_TLS_RECORD")

    # Bounded reassembly of 1..=MAX_HANDSHAKE_FRAGMENTS consecutive TLS 0x16 records (<= 32 KiB)
    hs_chunks: List[bytes] = []
    total_hs_bytes = 0
    rec_pos = 0
    frag_count = 0
    while rec_pos < len(record):
        frag_count += 1
        if frag_count > MAX_HANDSHAKE_FRAGMENTS or rec_pos + 5 > len(record):
            return drop("MALFORMED_TLS_RECORD_LENGTH")
        content_type, _rec_ver, rec_len = struct.unpack_from("!BHH", record, rec_pos)
        if content_type != 0x16:
            return drop("NOT_TLS_HANDSHAKE_RECORD")
        if rec_len == 0 or rec_len > 16384 or rec_pos + 5 + rec_len > len(record):
            return drop("MALFORMED_TLS_RECORD_LENGTH")
        total_hs_bytes += rec_len
        if total_hs_bytes > MAX_REASSEMBLED_HANDSHAKE_LEN:
            return drop("MALFORMED_TLS_RECORD_LENGTH")
        hs_chunks.append(record[rec_pos + 5 : rec_pos + 5 + rec_len])
        rec_pos += 5 + rec_len

    hs = b"".join(hs_chunks)
    if len(hs) < 4:
        return drop("MALFORMED_TLS_RECORD_LENGTH")
    hs_type = hs[0]
    hs_len = (hs[1] << 16) | (hs[2] << 8) | hs[3]
    if hs_type not in (1, 2):
        return drop("UNSUPPORTED_HANDSHAKE_TYPE", handshake_type=hs_type)
    # Exact framing: reject truncated handshakes AND coalesced/concatenated multi-handshake smuggling
    if 4 + hs_len != len(hs):
        return drop("MALFORMED_HANDSHAKE_LENGTH")

    body = hs[4:]
    end = len(body)
    if end < 35:
        return drop("TRUNCATED_HELLO_HEADER")
    legacy_ver = struct.unpack_from("!H", body, 0)[0]
    hello_random = body[2:34]
    is_hrr = (hs_type == 2 and hello_random == TLS_HRR_RANDOM)
    sid_len = body[34]
    pos = 35 + sid_len
    if pos > end:
        return drop("TRUNCATED_SESSION_ID")

    cipher_suites: List[int] = []
    if hs_type == 1:
        if pos + 2 > end:
            return drop("TRUNCATED_CIPHER_SUITES")
        cs_len = struct.unpack_from("!H", body, pos)[0]
        pos += 2
        if cs_len < 2 or cs_len % 2 != 0 or pos + cs_len > end:
            return drop("MALFORMED_CIPHER_SUITES")
        for off in range(pos, pos + cs_len, 2):
            cipher_suites.append(struct.unpack_from("!H", body, off)[0])
        pos += cs_len
        if pos + 1 > end:
            return drop("TRUNCATED_COMPRESSION")
        comp_len = body[pos]
        pos += 1
        if comp_len < 1 or pos + comp_len > end:
            return drop("MALFORMED_COMPRESSION")
        pos += comp_len
    else:
        if pos + 3 > end:
            return drop("TRUNCATED_SERVER_HELLO_CIPHER")
        cipher_suites.append(struct.unpack_from("!H", body, pos)[0])
        pos += 3

    if pos + 2 > end:
        return drop("MISSING_TLS_EXTENSIONS")
    ext_total_len = struct.unpack_from("!H", body, pos)[0]
    pos += 2
    ext_end = pos + ext_total_len
    if ext_end != end:
        return drop("MALFORMED_EXTENSIONS_LENGTH")

    seen_ext_types: set = set()
    offered_versions: List[int] = []
    saw_ver_ext = False
    supported_groups: List[int] = []
    key_share_groups: List[int] = []

    ext_count = 0
    while pos < ext_end:
        ext_count += 1
        if ext_count > MAX_TLS_EXTENSIONS or pos + 4 > ext_end:
            return drop("MALFORMED_OR_EXCESSIVE_EXTENSIONS")
        ext_type, ext_len = struct.unpack_from("!HH", body, pos)
        pos += 4
        if pos + ext_len > ext_end:
            return drop("TRUNCATED_EXTENSION_VALUE")
        # RFC 8446 §4.2: duplicate extensions in the same block are strictly forbidden
        if ext_type in seen_ext_types:
            return drop("DUPLICATE_TLS_EXTENSION", extension_type=hex(ext_type))
        seen_ext_types.add(ext_type)

        # Scenario #2 / #9: fail-closed on uninspected TLS 1.3 0-RTT early_data & ECH outer ClientHello
        if ext_type == TLS_EXT_EARLY_DATA:
            return drop("FORBIDDEN_EARLY_DATA_0RTT", extension_type=hex(ext_type))
        if ext_type == TLS_EXT_ENCRYPTED_CLIENT_HELLO and not allow_ech:
            return drop("ENCRYPTED_CLIENT_HELLO_BYPASS", extension_type=hex(ext_type))

        ext_data = body[pos : pos + ext_len]
        pos += ext_len

        if ext_type == 0x002B:  # supported_versions
            saw_ver_ext = True
            if hs_type == 1:
                if len(ext_data) < 3 or ext_data[0] == 0 or ext_data[0] % 2 != 0 or 1 + ext_data[0] != len(ext_data):
                    return drop("MALFORMED_SUPPORTED_VERSIONS")
                for off in range(1, 1 + ext_data[0], 2):
                    offered_versions.append(struct.unpack_from("!H", ext_data, off)[0])
            else:
                if len(ext_data) != 2:
                    return drop("MALFORMED_SERVER_VERSION")
                offered_versions.append(struct.unpack_from("!H", ext_data, 0)[0])
        elif ext_type == 0x000A and hs_type == 1:  # supported_groups
            if len(ext_data) < 4:
                return drop("MALFORMED_SUPPORTED_GROUPS")
            list_len = struct.unpack_from("!H", ext_data, 0)[0]
            if list_len == 0 or list_len % 2 != 0 or 2 + list_len != len(ext_data):
                return drop("MALFORMED_SUPPORTED_GROUPS_LENGTH")
            for off in range(2, 2 + list_len, 2):
                supported_groups.append(struct.unpack_from("!H", ext_data, off)[0])
        elif ext_type == 0x0033:  # key_share
            if hs_type == 1:
                if len(ext_data) < 2:
                    return drop("MALFORMED_CLIENT_KEY_SHARE")
                ks_len = struct.unpack_from("!H", ext_data, 0)[0]
                if 2 + ks_len != len(ext_data):
                    return drop("TRUNCATED_CLIENT_KEY_SHARE")
                kpos = 2
                kend = 2 + ks_len
                while kpos < kend:
                    if kpos + 4 > kend:
                        return drop("MALFORMED_KEY_SHARE_ENTRY")
                    grp, klen = struct.unpack_from("!HH", ext_data, kpos)
                    kpos += 4 + klen
                    if klen == 0 or kpos > kend:
                        return drop("TRUNCATED_KEY_SHARE_KEY")
                    key_share_groups.append(grp)
            elif is_hrr:
                # RFC 8446 §4.2.8: HelloRetryRequest key_share is exactly 2 bytes (selected_group)
                if len(ext_data) != 2:
                    return drop("MALFORMED_HRR_KEY_SHARE")
                key_share_groups.append(struct.unpack_from("!H", ext_data, 0)[0])
            else:
                if len(ext_data) < 5:
                    return drop("MALFORMED_SERVER_KEY_SHARE")
                grp, klen = struct.unpack_from("!HH", ext_data, 0)
                if klen == 0 or 4 + klen != len(ext_data):
                    return drop("TRUNCATED_SERVER_KEY_SHARE")
                key_share_groups.append(grp)

    # Strict version validation (RFC 8701 GREASE-safe; blocks SSL 3.0 / TLS 1.0 / TLS 1.1)
    if hs_type == 2:
        if not saw_ver_ext or len(offered_versions) != 1:
            return drop("SERVER_HELLO_REQUIRES_TLS13_SUPPORTED_VERSIONS")
        sel_ver = offered_versions[0]
        if is_tls_grease(sel_ver) or sel_ver != 0x0304:
            return drop("FORBIDDEN_LEGACY_TLS_VERSION", selected_version=hex(sel_ver))
        # RFC 8446 §4.1.3: TLS 1.3 ServerHello MUST select a TLS 1.3 cipher suite (0x1301..0x1303)
        if cipher_suites[0] not in TLS13_CIPHERS:
            return drop("FORBIDDEN_TLS_CIPHER_SUITE", cipher_suite=hex(cipher_suites[0]))
        if len(key_share_groups) != 1:
            return drop("SERVER_HELLO_MISSING_KEY_SHARE")
        selected = key_share_groups[0]
        if is_tls_grease(selected) or selected not in allowed_set:
            return drop(
                "PP26_4956_DISALLOWED_SERVER_GROUP",
                selected_group=TLS_GROUP_NAMES.get(selected, hex(selected)),
            )
        return {
            "action": "ALLOW",
            "protocol": "tls",
            "handshake_type": "HelloRetryRequest" if is_hrr else "ServerHello",
            "selected_group": TLS_GROUP_NAMES.get(selected, hex(selected)),
            "hybrid_pqc": selected in TLS_HYBRID_PQC_GROUPS,
        }

    # ClientHello version & cipher validation
    client_offers_tls13 = False
    client_offers_tls12 = False
    if saw_ver_ext:
        non_grease_vers = [v for v in offered_versions if not is_tls_grease(v)]
        if not non_grease_vers:
            return drop("FORBIDDEN_LEGACY_TLS_VERSION", versions=[])
        if any(v not in (0x0303, 0x0304) for v in non_grease_vers):
            return drop("FORBIDDEN_LEGACY_TLS_VERSION", versions=[hex(v) for v in non_grease_vers])
        client_offers_tls13 = 0x0304 in non_grease_vers
        client_offers_tls12 = 0x0303 in non_grease_vers
        if require_hybrid_pqc and not client_offers_tls13:
            return drop("HYBRID_PQC_REQUIRES_TLS13", versions=[hex(v) for v in non_grease_vers])
    else:
        if require_hybrid_pqc or legacy_ver != 0x0303:
            return drop("FORBIDDEN_LEGACY_TLS_VERSION", legacy_version=hex(legacy_ver))
        client_offers_tls12 = True

    non_grease_ciphers = [c for c in cipher_suites if not is_tls_grease(c)]
    if not non_grease_ciphers:
        return drop("FORBIDDEN_NON_PFS_CIPHER_SUITES")
    # Reject explicit legacy non-PFS RSA-kex cipher suites (< 0x0100), excluding RFC 5746 SCSV (0x00FF)
    if any(c < 0x0100 and c != 0x00FF for c in non_grease_ciphers):
        return drop("FORBIDDEN_NON_PFS_RSA_CIPHER_SUITE")
    if require_hybrid_pqc or (client_offers_tls13 and not client_offers_tls12):
        if not (set(non_grease_ciphers) & TLS13_CIPHERS):
            return drop("FORBIDDEN_NON_PFS_CIPHER_SUITES")
    elif client_offers_tls12 and not client_offers_tls13:
        if not (set(non_grease_ciphers) & TLS12_PFS_CIPHERS):
            return drop("FORBIDDEN_NON_PFS_CIPHER_SUITES")
    else:
        if not (set(non_grease_ciphers) & TLS_MODERN_PFS_CIPHERS):
            return drop("FORBIDDEN_NON_PFS_CIPHER_SUITES")

    # ClientHello group validation (ignoring GREASE NamedGroups)
    ng_supported = [g for g in supported_groups if not is_tls_grease(g)]
    ng_key_shares = [g for g in key_share_groups if not is_tls_grease(g)]
    all_client_groups = set(ng_supported) | set(ng_key_shares)

    forbidden_seen = sorted(all_client_groups & TLS_FORBIDDEN_LEGACY_GROUPS)
    if forbidden_seen:
        return drop(
            "PP26_4956_FORBIDDEN_LEGACY_GROUP_OFFERED",
            forbidden_groups=[TLS_GROUP_NAMES.get(g, hex(g)) for g in forbidden_seen],
        )
    if not ng_supported:
        return drop("CLIENT_HELLO_MISSING_SUPPORTED_GROUPS")
    if strict_client_groups:
        disallowed = sorted(g for g in all_client_groups if g not in allowed_set)
        if disallowed:
            return drop(
                "PP26_4956_STRICT_DISALLOWED_CLIENT_GROUP",
                disallowed_groups=[TLS_GROUP_NAMES.get(g, hex(g)) for g in disallowed],
            )
    allowed_offered = sorted(set(ng_supported) & allowed_set)
    if not allowed_offered:
        return drop(
            "PP26_4956_NO_ALLOWLISTED_GROUP",
            offered_groups=[TLS_GROUP_NAMES.get(g, hex(g)) for g in ng_supported],
        )
    if ng_key_shares and not (set(ng_key_shares) & allowed_set):
        return drop(
            "PP26_4956_KEY_SHARE_NOT_ALLOWLISTED",
            key_share_groups=[TLS_GROUP_NAMES.get(g, hex(g)) for g in ng_key_shares],
        )
    return {
        "action": "ALLOW",
        "protocol": "tls",
        "handshake_type": "ClientHello",
        "allowlisted_groups": [TLS_GROUP_NAMES.get(g, hex(g)) for g in allowed_offered],
        "hybrid_pqc_offered": bool(set(ng_supported) & TLS_HYBRID_PQC_GROUPS),
    }


# ---------------------------------------------------------------------------
# IKEv2 Wire-Format Builders, Hardened RunuX eBPF Filter & Post-Decrypt Hook
# ---------------------------------------------------------------------------

def build_ikev2_inner_auth_payloads(notify_types: List[int]) -> Tuple[int, bytes]:
    """Build RFC 7296 / RFC 8784 decrypted inner IKE_AUTH payloads (with RFC 8784 §5.1 PPK_ID type byte)."""
    payloads: List[Tuple[int, bytes]] = []
    # Minimal IDi payload (type 35) followed by Notify payloads
    payloads.append((IKE_PAYLOAD_IDI, b"\x02\x00\x00\x00vpn-a.example.com"))
    for ntype in notify_types:
        if ntype == RFC8784_NOTIFY_PPK_IDENTITY:
            # RFC 8784 §5.1: first octet MUST be PPK_ID_OPAQUE (1) or PPK_ID_FIXED (2)
            ndata = bytes([RFC8784_PPK_ID_FIXED]) + b"ppk-site-ab"
        elif ntype == RFC8784_NOTIFY_NO_PPK_AUTH:
            ndata = b"\x99" * 32
        else:
            ndata = b""
        nbody = struct.pack("!BBH", 0, 0, ntype) + ndata
        payloads.append((IKE_PAYLOAD_NOTIFY, nbody))

    first_next = payloads[0][0]
    out = bytearray()
    for idx, (ptype, pdata) in enumerate(payloads):
        nxt = payloads[idx + 1][0] if idx + 1 < len(payloads) else IKE_PAYLOAD_NONE
        out += struct.pack("!BBH", nxt, 0, 4 + len(pdata)) + pdata
    return first_next, bytes(out)


def build_ikev2_encrypted_auth_packet(
    first_inner_payload: int = IKE_PAYLOAD_IDI,
    ciphertext: bytes = b"\xaa" * 64,
    version: int = 0x20,
) -> bytes:
    """Build a RFC 7296 §3.14 / RFC 8784 compliant wire IKE_AUTH packet wrapped in SK (payload 46)."""
    sk = struct.pack("!BBH", first_inner_payload, 0, 4 + len(ciphertext)) + ciphertext
    total_len = 28 + len(sk)
    hdr = struct.pack(
        "!8s8sBBBBII",
        b"\x01" * 8,
        b"\x02" * 8,
        IKE_PAYLOAD_SK,
        version,
        IKE_EXCHANGE_AUTH,
        0x08,
        1,
        total_len,
    )
    return hdr + sk


def build_ikev2_packet(
    exchange_type: int,
    dh_groups_sa: Optional[List[int]] = None,
    ke_dh_group: Optional[int] = None,
    notify_types: Optional[List[int]] = None,
    version: int = 0x20,
) -> bytes:
    """Build a valid RFC 7296 / RFC 8784 IKEv2 wire packet (IKE_SA_INIT=34 or SK-wrapped IKE_AUTH=35)."""
    if exchange_type == IKE_EXCHANGE_AUTH:
        first_inner, inner_bytes = build_ikev2_inner_auth_payloads(notify_types or [])
        return build_ikev2_encrypted_auth_packet(first_inner_payload=first_inner, ciphertext=inner_bytes, version=version)

    payloads: List[Tuple[int, bytes]] = []
    if dh_groups_sa:
        transforms = bytearray()
        for idx, grp in enumerate(dh_groups_sa):
            more = 3 if idx < len(dh_groups_sa) - 1 else 0
            transforms += struct.pack("!BBHBBH", more, 0, 8, 4, 0, grp)
        prop_len = 8 + len(transforms)
        proposal = struct.pack("!BBHBBBB", 0, 0, prop_len, 1, 1, 0, len(dh_groups_sa)) + transforms
        payloads.append((IKE_PAYLOAD_SA, bytes(proposal)))

    if ke_dh_group is not None:
        ke_body = struct.pack("!HH", ke_dh_group, 0) + (b"\x33" * 32)
        payloads.append((IKE_PAYLOAD_KE, ke_body))

    for ntype in (notify_types or []):
        ndata = (bytes([RFC8784_PPK_ID_FIXED]) + b"ppk-site-ab") if ntype == RFC8784_NOTIFY_PPK_IDENTITY else b""
        nbody = struct.pack("!BBH", 0, 0, ntype) + ndata
        payloads.append((IKE_PAYLOAD_NOTIFY, nbody))

    first_next = payloads[0][0] if payloads else IKE_PAYLOAD_NONE
    body = bytearray()
    for idx, (ptype, pdata) in enumerate(payloads):
        nxt = payloads[idx + 1][0] if idx + 1 < len(payloads) else IKE_PAYLOAD_NONE
        body += struct.pack("!BBH", nxt, 0, 4 + len(pdata)) + pdata

    total_len = 28 + len(body)
    hdr = struct.pack(
        "!8s8sBBBBII",
        b"\x01" * 8,
        b"\x02" * 8,
        first_next,
        version,
        exchange_type,
        0x08,
        0,
        total_len,
    )
    return hdr + bytes(body)


def inspect_ikev2_pp26_4956(packet: bytes, ppk_mandatory: bool = True) -> Dict[str, Any]:
    """Fail-closed RunuX eBPF wire inspector enforcing NSA PP-26-4956 Action 2 & RFC 8784 framing.

    - On IKE_SA_INIT (34): strictly validates exact lengths, requires >=1 SA proposal with >=1 DH
      transform, enforces ALL DH transforms across ALL proposals AND KE payload are in the strict
      PP-26-4956 allowlist ({16,17,18,20,21}), and requires N(USE_PPK)=16435 when `ppk_mandatory=True`.
    - On IKE_AUTH (35): validates RFC 7296 §3.14 SK (payload 46) encrypted framing (SK MUST be final
      payload with non-empty ciphertext). Because wire eBPF cannot decrypt SK, inner PPK_IDENTITY /
      NO_PPK_AUTH validation MUST run post-decrypt via `inspect_ikev2_decrypted_auth_payloads()`.
    """
    def drop(reason: str, **extra: Any) -> Dict[str, Any]:
        out: Dict[str, Any] = {"action": "DROP", "reason": reason, "protocol": "ikev2"}
        out.update(extra)
        return out

    if len(packet) < 28:
        return drop("TRUNCATED_IKEV2_HEADER")
    _spii, _spir, next_p, version, exch, _flags, _msg_id, total_len = struct.unpack_from("!8s8sBBBBII", packet, 0)
    if version != 0x20:
        return drop("NOT_IKEV2_VERSION", version=hex(version))
    # Exact framing: reject both truncation AND trailing unparsed garbage
    if total_len < 28 or total_len != len(packet):
        return drop("MALFORMED_IKEV2_LENGTH")

    sa_count = 0
    sa_dh_groups: List[int] = []
    ke_dh_groups: List[int] = []
    notify_types: List[int] = []
    saw_sk = False

    pos = 28
    cur_p = next_p
    pcount = 0
    while cur_p != IKE_PAYLOAD_NONE:
        pcount += 1
        if pcount > MAX_IKE_PAYLOADS or pos + 4 > total_len:
            return drop("MALFORMED_OR_EXCESSIVE_IKE_PAYLOADS")
        nxt, _pflags, plen = struct.unpack_from("!BBH", packet, pos)
        if plen < 4 or pos + plen > total_len:
            return drop("TRUNCATED_IKE_PAYLOAD")
        pdata = packet[pos + 4 : pos + plen]
        pos += plen

        if cur_p == IKE_PAYLOAD_SK:
            # RFC 7296 §3.14: SK MUST be the last outer payload; `nxt` names the first encrypted inner payload!
            if pos != total_len or len(pdata) < 16:
                return drop("MALFORMED_SK_ENCRYPTED_PAYLOAD")
            saw_sk = True
            break

        if cur_p == IKE_PAYLOAD_KE:
            # RFC 7296 §3.4: 2B DH Group + 2B ZERO reserved + >=1B key exchange data
            if len(pdata) <= 4:
                return drop("MALFORMED_KE_PAYLOAD")
            dh_grp, reserved = struct.unpack_from("!HH", pdata, 0)
            if reserved != 0:
                return drop("MALFORMED_KE_RESERVED")
            ke_dh_groups.append(dh_grp)
        elif cur_p == IKE_PAYLOAD_NOTIFY:
            if len(pdata) < 4:
                return drop("MALFORMED_NOTIFY_PAYLOAD")
            proto_id, spi_sz, ntype = struct.unpack_from("!BBH", pdata, 0)
            if ntype == RFC8784_NOTIFY_USE_PPK:
                # RFC 8784 §3: USE_PPK requires protocol_id=0, spi_size=0, and 0 bytes of data
                if proto_id != 0 or spi_sz != 0 or len(pdata) != 4:
                    return drop("MALFORMED_RFC8784_USE_PPK")
            notify_types.append(ntype)
        elif cur_p == IKE_PAYLOAD_SA:
            sa_count += 1
            if len(pdata) < 8:
                return drop("EMPTY_SA_PAYLOAD")
            spos = 0
            tcount = 0
            prop_count = 0
            while spos < len(pdata):
                prop_count += 1
                if spos + 8 > len(pdata):
                    return drop("MALFORMED_SA_PROPOSAL")
                more_p, _, prop_len, _pnum, _proto, spi_sz, num_t = struct.unpack_from("!BBHBBBB", pdata, spos)
                if more_p not in (0, 2):
                    return drop("MALFORMED_SA_PROPOSAL_LAST_SUBSTRUCT")
                if prop_len < 8 + spi_sz or spos + prop_len > len(pdata):
                    return drop("TRUNCATED_SA_PROPOSAL")
                tpos = spos + 8 + spi_sz
                tend = spos + prop_len
                prop_dh_count = 0
                for t_idx in range(num_t):
                    tcount += 1
                    if tcount > MAX_IKE_TRANSFORMS or tpos + 8 > tend:
                        return drop("MALFORMED_SA_TRANSFORM")
                    mt, _, tlen, ttype, _, tid = struct.unpack_from("!BBHBBH", pdata, tpos)
                    if (t_idx < num_t - 1 and mt != 3) or (t_idx == num_t - 1 and mt != 0):
                        return drop("MALFORMED_SA_TRANSFORM_LAST_SUBSTRUCT")
                    if tlen < 8 or tpos + tlen > tend:
                        return drop("TRUNCATED_SA_TRANSFORM")
                    if ttype == 4:
                        prop_dh_count += 1
                        sa_dh_groups.append(tid)
                    tpos += tlen
                if tpos != tend or prop_dh_count == 0:
                    return drop("MALFORMED_OR_DH_LESS_SA_PROPOSAL")
                spos += prop_len
                if more_p == 0:
                    if spos != len(pdata):
                        return drop("SMUGGLED_TRAILING_SA_PROPOSAL")
                    break
                if spos == len(pdata):
                    return drop("TRUNCATED_SA_PROPOSAL_CHAIN")
            if prop_count == 0:
                return drop("EMPTY_SA_PAYLOAD")
        cur_p = nxt

    if pos != total_len:
        return drop("TRAILING_UNPARSED_IKE_BYTES")

    if exch == IKE_EXCHANGE_SA_INIT:
        if saw_sk:
            return drop("UNEXPECTED_SK_IN_SA_INIT")
        if sa_count == 0 or not sa_dh_groups or not ke_dh_groups:
            return drop("MISSING_SA_OR_KE_PAYLOAD")
        all_dh = set(sa_dh_groups) | set(ke_dh_groups)
        forbidden = sorted(all_dh & IKE_FORBIDDEN_DH_GROUPS)
        if forbidden:
            return drop("PP26_4956_ACTION2_FORBIDDEN_DH_GROUP", forbidden_dh_groups=forbidden)
        disallowed = sorted(g for g in all_dh if g not in IKE_PP26_4956_ALLOWED_DH_GROUPS)
        if disallowed:
            return drop("PP26_4956_DISALLOWED_DH_GROUP", disallowed_dh_groups=disallowed)
        if ppk_mandatory and RFC8784_NOTIFY_USE_PPK not in notify_types:
            return drop("RFC8784_MISSING_USE_PPK_NOTIFY")
        return {
            "action": "ALLOW",
            "protocol": "ikev2",
            "exchange": "IKE_SA_INIT",
            "sa_dh_groups": sa_dh_groups,
            "ke_dh_groups": ke_dh_groups,
            "use_ppk_negotiated": RFC8784_NOTIFY_USE_PPK in notify_types,
        }

    if exch == IKE_EXCHANGE_AUTH:
        # RFC 7296 §1.2: SK (payload 46) MUST be the sole outer payload of IKE_AUTH (pcount == 1)
        if not saw_sk or pcount != 1:
            return drop("IKE_AUTH_MUST_BE_SOLE_SK_PAYLOAD")
        return {
            "action": "ALLOW",
            "protocol": "ikev2",
            "exchange": "IKE_AUTH",
            "sk_encrypted_framing_valid": True,
            "post_decrypt_ppk_check_required": ppk_mandatory,
        }

    return drop("UNSUPPORTED_IKE_EXCHANGE", exchange_type=exch)


def inspect_ikev2_decrypted_auth_payloads(
    first_inner_payload: int,
    decrypted_payloads: bytes,
    ppk_mandatory: bool = True,
    is_responder: bool = False,
) -> Dict[str, Any]:
    """Post-decrypt inner IKE_AUTH RFC 8784 validator (runs inside IKE daemon / XFRM hook).

    - Initiator (`is_responder=False`): requires N(PPK_IDENTITY)=16436 with proto_id=0, spi_size=0,
      RFC 8784 §5.1 PPK_ID type byte (1=OPAQUE or 2=FIXED) + >=1 byte ID; drops N(NO_PPK_AUTH)=16437.
    - Responder (`is_responder=True`): per RFC 8784 §3, N(PPK_IDENTITY) carries EMPTY notify data
      (`len(ndata) == 0`, proto_id=0, spi_size=0); drops N(NO_PPK_AUTH)=16437.
    """
    def drop(reason: str, **extra: Any) -> Dict[str, Any]:
        out: Dict[str, Any] = {"action": "DROP", "reason": reason, "protocol": "ikev2_inner_auth"}
        out.update(extra)
        return out

    pos = 0
    total_len = len(decrypted_payloads)
    cur_p = first_inner_payload
    pcount = 0
    saw_ppk_id = False
    saw_no_ppk_auth = False

    while cur_p != IKE_PAYLOAD_NONE:
        pcount += 1
        if pcount > MAX_IKE_PAYLOADS or pos + 4 > total_len:
            return drop("MALFORMED_INNER_IKE_AUTH_PAYLOADS")
        nxt, _pflags, plen = struct.unpack_from("!BBH", decrypted_payloads, pos)
        if plen < 4 or pos + plen > total_len:
            return drop("TRUNCATED_INNER_IKE_AUTH_PAYLOAD")
        pdata = decrypted_payloads[pos + 4 : pos + plen]
        pos += plen

        if cur_p == IKE_PAYLOAD_NOTIFY:
            if len(pdata) < 4:
                return drop("MALFORMED_INNER_NOTIFY")
            proto_id, spi_sz, ntype = struct.unpack_from("!BBH", pdata, 0)
            if 4 + spi_sz > len(pdata):
                return drop("TRUNCATED_INNER_NOTIFY_SPI")
            ndata = pdata[4 + spi_sz :]
            if ntype == RFC8784_NOTIFY_NO_PPK_AUTH:
                if proto_id != 0 or spi_sz != 0:
                    return drop("MALFORMED_RFC8784_NO_PPK_AUTH")
                saw_no_ppk_auth = True
            elif ntype == RFC8784_NOTIFY_PPK_IDENTITY:
                if proto_id != 0 or spi_sz != 0:
                    return drop("MALFORMED_RFC8784_PPK_IDENTITY")
                if is_responder:
                    # RFC 8784 §3: Responder N(PPK_IDENTITY) has empty notification data
                    if len(ndata) != 0:
                        return drop("MALFORMED_RFC8784_RESPONDER_PPK_IDENTITY")
                else:
                    # RFC 8784 §5.1: Initiator N(PPK_IDENTITY) = Type (1|2) || PPK_ID (>=1 byte)
                    if len(ndata) < 2 or ndata[0] not in (RFC8784_PPK_ID_OPAQUE, RFC8784_PPK_ID_FIXED):
                        return drop("MALFORMED_RFC8784_PPK_IDENTITY")
                saw_ppk_id = True
        cur_p = nxt

    if pos != total_len:
        return drop("TRAILING_INNER_IKE_AUTH_BYTES")

    if ppk_mandatory:
        if saw_no_ppk_auth:
            return drop("RFC8784_NO_PPK_AUTH_DOWNGRADE_BLOCKED")
        if not saw_ppk_id:
            return drop("RFC8784_MISSING_PPK_IDENTITY")

    return {
        "action": "ALLOW",
        "protocol": "ikev2_inner_auth",
        "ppk_identity_valid": saw_ppk_id,
        "no_ppk_auth_present": saw_no_ppk_auth,
    }


def _prf_hmac_sha384(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha384).digest()


def _prf_plus_sha384(key: bytes, seed: bytes, out_len: int) -> bytes:
    """RFC 7296 Section 2.13 prf+(K, S) using HMAC-SHA-384 (48-byte blocks)."""
    if out_len <= 0 or out_len > 48 * 255:
        raise ValueError("Invalid prf+ output length")
    out = bytearray()
    t_prev = b""
    counter = 1
    while len(out) < out_len:
        t_prev = _prf_hmac_sha384(key, t_prev + seed + bytes([counter]))
        out.extend(t_prev)
        counter += 1
    return bytes(out[:out_len])


def derive_rfc8784_ikev2_keys(
    ni: bytes,
    nr: bytes,
    g_ir: bytes,
    spii: bytes,
    spir: bytes,
    ppk: Optional[bytes],
    ppk_mandatory: bool = True,
    prf_key_len: int = 48,
    integ_key_len: int = 0,
    encr_key_len: int = 36,  # CNSA 2.0 ENCR_AES_GCM_16 (32B AES-256 + 4B salt)
) -> Dict[str, Any]:
    """Exact RFC 7296 §2.14 & RFC 8784 §3 HMAC-SHA-384 IKEv2 key schedule.

    Defaults to CNSA 2.0 AEAD profile (ENCR_AES_GCM_16 256-bit + PRF_HMAC_SHA2_384):
    - `SK_ai = SK_ar = b""` (0 bytes for AEAD), `SK_ei = SK_er = 36` bytes (32B key + 4B salt),
      `SK_d' = SK_pi' = SK_pr' = 48` bytes -> total 216 bytes from `prf+(SKEYSEED, Ni|Nr|SPIi|SPIr)`.
    - Bidirectional Child SA KEYMAT: `72` bytes (`36B i->r` + `36B r->i`).
    """
    if len(spii) != 8 or len(spir) != 8 or not ni or not nr or not g_ir:
        raise ValueError("Invalid IKEv2 nonces, SPIs, or DH shared secret")
    if prf_key_len != 48 or integ_key_len < 0 or encr_key_len <= 0:
        raise ValueError("Invalid RFC 7296 key-length profile")

    skeyseed = _prf_hmac_sha384(ni + nr, g_ir)
    total_mat = prf_key_len + 2 * integ_key_len + 2 * encr_key_len + 2 * prf_key_len
    mat = _prf_plus_sha384(skeyseed, ni + nr + spii + spir, total_mat)

    off = 0
    sk_d_prime = mat[off : off + prf_key_len]; off += prf_key_len
    sk_ai = mat[off : off + integ_key_len]; off += integ_key_len
    sk_ar = mat[off : off + integ_key_len]; off += integ_key_len
    sk_ei = mat[off : off + encr_key_len]; off += encr_key_len
    sk_er = mat[off : off + encr_key_len]; off += encr_key_len
    sk_pi_prime = mat[off : off + prf_key_len]; off += prf_key_len
    sk_pr_prime = mat[off : off + prf_key_len]

    if ppk is None:
        if ppk_mandatory:
            raise ValueError("RFC 8784 PPK is mandatory; refusing non-PPK SA installation")
        km = _prf_plus_sha384(sk_d_prime, ni + nr, 2 * encr_key_len)
        return {
            "ppk_mixed": False,
            "sk_d": sk_d_prime,
            "sk_ai": sk_ai,
            "sk_ar": sk_ar,
            "sk_ei": sk_ei,
            "sk_er": sk_er,
            "sk_pi": sk_pi_prime,
            "sk_pr": sk_pr_prime,
            "child_sa_esp_key_i": km[0:encr_key_len],
            "child_sa_esp_key_r": km[encr_key_len : 2 * encr_key_len],
            "child_sa_esp_key": km[0:32],
        }

    if len(ppk) < MIN_PPK_LEN:
        raise ValueError("RFC 8784 PPK must be at least 256 bits (32 bytes)")
    if len(ppk) > MAX_PPK_LEN:
        raise ValueError(f"RFC 8784 PPK exceeds MAX_PPK_LEN ({MAX_PPK_LEN} bytes)")
    if all(b == 0 for b in ppk):
        raise ValueError("Refusing all-zero RFC 8784 PPK")

    # RFC 8784 §3: SK_d = prf+(PPK, SK_d'), SK_pi = prf+(PPK, SK_pi'), SK_pr = prf+(PPK, SK_pr')
    sk_d = _prf_plus_sha384(ppk, sk_d_prime, prf_key_len)
    sk_pi = _prf_plus_sha384(ppk, sk_pi_prime, prf_key_len)
    sk_pr = _prf_plus_sha384(ppk, sk_pr_prime, prf_key_len)
    km = _prf_plus_sha384(sk_d, ni + nr, 2 * encr_key_len)

    return {
        "ppk_mixed": True,
        "sk_d": sk_d,
        "sk_ai": sk_ai,
        "sk_ar": sk_ar,
        "sk_ei": sk_ei,
        "sk_er": sk_er,
        "sk_pi": sk_pi,
        "sk_pr": sk_pr,
        "child_sa_esp_key_i": km[0:encr_key_len],
        "child_sa_esp_key_r": km[encr_key_len : 2 * encr_key_len],
        "child_sa_esp_key": km[0:32],
    }


# ---------------------------------------------------------------------------
# RunuX #[no_std] Zero-Unsafe Rust Kernel Crate Templates (1-to-1 Parity)
# ---------------------------------------------------------------------------

RUNUX_CARGO_TOML = """[package]
name = "runux-pp26-4956-crypto-guard"
version = "0.3.0"
edition = "2021"
license = "MIT"
description = "RunuX #[no_std] zero-unsafe eBPF NSA PP-26-4956 Action 6 filter, ESP RFC 8784 PPK mixer & intelligent firewall daemon"

[lib]
name = "runux_pp26_4956_crypto_guard"
path = "src/lib.rs"

[[bin]]
name = "runux-crypto-fw"
path = "src/bin/runux_crypto_fw.rs"
"""

RUNUX_LIB_RS = """#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! RunuX Cryptographic Policy & RFC 8784 PPK Guard Crate (`v0.3.0-wave3`).
//!
//! Integrates with `xaviercallens/rust-linux-mini-kernel`:
//! - `pp26_4956_ebpf_guard`: Wire-level TLS 1.3 (incl. HRR) & IKEv2 filter + post-decrypt IKE_AUTH validator.
//! - `esp_rfc8784_ppk`: Fail-closed RFC 8784 PPK keyring (`AtomicU8` SeqCst Drop zeroize), `ct_eq` & ESP SA guard.

pub mod esp_rfc8784_ppk;
pub mod pp26_4956_ebpf_guard;
"""

RUNUX_EBPF_GUARD_RS = r"""//! RunuX `ebpf_firewall` Extension — NSA PP-26-4956 Action 2/6 & RFC 8784 Wire Filter.
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, bounded loops, panic-free `.get()` indexing.
//! Maintains 1-to-1 behavioral parity with `socrate_crypto.runux_policy`.

pub const MAX_TLS_EXTENSIONS: usize = 64;
pub const MAX_IKE_PAYLOADS: usize = 32;
pub const MAX_IKE_TRANSFORMS: usize = 32;
pub const MAX_REASSEMBLED_HANDSHAKE_LEN: usize = 32_768;
pub const MAX_HANDSHAKE_FRAGMENTS: usize = 4;

pub const TLS_EXT_EARLY_DATA: u16 = 0x002A;
pub const TLS_EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xFE0D;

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
    EncryptedClientHelloBypass = 10,
    ForbiddenEarlyData0Rtt = 11,
    QuicUninspectedBypass = 12,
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

/// Inspect one TLS handshake (single-record fast path OR bounded 2..=4 record fragmented PQC
/// reassembly up to `MAX_REASSEMBLED_HANDSHAKE_LEN`) with default ECH blocking (`allow_ech = false`).
pub fn inspect_tls_handshake(
    record: &[u8],
    require_hybrid_pqc: bool,
    strict_client_groups: bool,
) -> FilterDecision {
    inspect_tls_handshake_with_policy(record, require_hybrid_pqc, strict_client_groups, false)
}

#[inline(never)]
fn inspect_tls_handshake_multirecord(
    records: &[u8],
    require_hybrid_pqc: bool,
    strict_client_groups: bool,
    allow_ech: bool,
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

    inspect_tls_handshake_message(
        &reassembled[..total],
        require_hybrid_pqc,
        strict_client_groups,
        allow_ech,
    )
}

/// Inspect a single or bounded multi-record (1..=4 records, <= 32 KiB) TLS Handshake
/// (ClientHello, ServerHello, or HelloRetryRequest) with configurable ECH policy (`allow_ech`).
pub fn inspect_tls_handshake_with_policy(
    record: &[u8],
    require_hybrid_pqc: bool,
    strict_client_groups: bool,
    allow_ech: bool,
) -> FilterDecision {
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
        return inspect_tls_handshake_message(
            &record[5..5 + rec_len],
            require_hybrid_pqc,
            strict_client_groups,
            allow_ech,
        );
    }
    inspect_tls_handshake_multirecord(record, require_hybrid_pqc, strict_client_groups, allow_ech)
}

/// Inspect a raw TLS Handshake message (`[hs_type, len_24b, body...]`), supporting both single-record
/// and multi-record reassembled ClientHello/ServerHello messages up to `MAX_REASSEMBLED_HANDSHAKE_LEN`.
pub fn inspect_tls_handshake_message(
    hs: &[u8],
    require_hybrid_pqc: bool,
    strict_client_groups: bool,
    allow_ech: bool,
) -> FilterDecision {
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

        if ext_type == TLS_EXT_EARLY_DATA {
            return FilterDecision::drop(DropReason::ForbiddenEarlyData0Rtt);
        } else if ext_type == TLS_EXT_ENCRYPTED_CLIENT_HELLO && !allow_ech {
            return FilterDecision::drop(DropReason::EncryptedClientHelloBypass);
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

        // Scenario #2: TLS ECH (0xFE0D) blocked by default, allowed with allow_ech=true
        let hs_ech = build_client_hello_with_extra_exts(
            &[0x0304],
            0x1302,
            &[0x11ED], // SecP384r1MLKEM1024
            &[(TLS_EXT_ENCRYPTED_CLIENT_HELLO, &[0x00, 0x01, 0x02, 0x03])],
        );
        let mut rec_ech = vec![0x16, 0x03, 0x01];
        rec_ech.extend_from_slice(&(hs_ech.len() as u16).to_be_bytes());
        rec_ech.extend_from_slice(&hs_ech);
        assert_eq!(
            inspect_tls_handshake(&rec_ech, true, true),
            FilterDecision::drop(DropReason::EncryptedClientHelloBypass)
        );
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
}
"""

RUNUX_ESP_PPK_RS = r"""//! RunuX `esp4`/`esp6` & `security_keyring` Extension — Fail-Closed RFC 8784 PPK Enforcement.
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`:
//! - Variable-length PPK support (`32..=128` bytes, never silently truncating Base64/long PPKs).
//! - Constant-length, constant-time PPK_ID comparison (`ct_eq_padded`) wired into `PpkSecret::verify_ppk_id`.
//! - Constant-time masked `copy_to` & `copy_to_fixed` across all `MAX_PPK_LEN` bytes (zero length leakage).
//! - Compiler-resistant Drop zeroization of BOTH `bytes` & `ppk_id` via `[AtomicU8; N]` (`Ordering::SeqCst`) + `compiler_fence(SeqCst)`.
//! - RFC 4303 §2.1 reserved SPI (`< 256`) rejection on `EspChildSa::install`.

use core::hint::black_box;
use core::sync::atomic::{compiler_fence, AtomicU8, AtomicUsize, Ordering};

pub const MIN_PPK_LEN: usize = 32;     // 256-bit symmetric floor
pub const MAX_PPK_LEN: usize = 128;    // Supports 256-bit..1024-bit raw or Base64 RFC 8784 PPKs
pub const MAX_PPK_ID_LEN: usize = 64;  // Fixed padded PPK_ID slot eliminating length side-channel
pub const MIN_VALID_ESP_SPI: u32 = 256; // RFC 4303 §2.1: SPIs 0..255 are reserved

/// Constant-time byte-slice equality without early return on length mismatch.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut acc: usize = a.len() ^ b.len();
    let max_len = if a.len() > b.len() { a.len() } else { b.len() };
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < max_len {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        diff |= av ^ bv;
        i += 1;
    }
    acc |= usize::from(diff);
    black_box(acc) == 0
}

/// Constant-length padded PPK_ID equality (Scenarios #5/#6).
///
/// ALWAYS iterates across all `MAX_PPK_ID_LEN` (64) bytes with branchless masking and folds
/// `stored_len ^ candidate.len()` into the accumulator — zero early return on length mismatch.
#[inline(never)]
pub fn ct_eq_padded(
    stored: &[AtomicU8; MAX_PPK_ID_LEN],
    stored_len: usize,
    candidate: &[u8],
) -> bool {
    let mut acc: usize = stored_len ^ candidate.len();
    acc |= usize::from(stored_len > MAX_PPK_ID_LEN);
    acc |= usize::from(candidate.len() > MAX_PPK_ID_LEN);
    let mut diff: u8 = 0;
    let mut i = 0usize;
    while i < MAX_PPK_ID_LEN {
        let s_mask = 0u8.wrapping_sub(u8::from(i < stored_len));
        let c_mask = 0u8.wrapping_sub(u8::from(i < candidate.len()));
        let s_byte = stored[i].load(Ordering::Relaxed) & s_mask;
        let c_byte = candidate.get(i).copied().unwrap_or(0) & c_mask;
        diff |= s_byte ^ c_byte;
        i += 1;
    }
    acc |= usize::from(diff);
    black_box(acc) == 0
}

/// Constant-time check that a secret buffer is NOT all-zero across its ENTIRE length.
#[inline(never)]
pub fn ct_is_nonzero(buf: &[u8]) -> bool {
    let mut acc: u8 = 0;
    let mut i = 0;
    while i < buf.len() {
        acc |= buf[i];
        i += 1;
    }
    black_box(acc) != 0
}

/// Zero-unsafe, LLVM dead-store-elimination-resistant zeroization via AtomicU8 SeqCst + compiler_fence.
#[inline(never)]
pub fn zeroize_atomic_buf(buf: &[AtomicU8]) {
    let mut i = 0;
    while i < buf.len() {
        buf[i].store(0, Ordering::SeqCst);
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpkError {
    PpkTooShort,
    PpkTooLong,
    PpkAllZero,
    PpkRequiredByPolicy,
    PpkIdMismatch,
    ReservedSpi,
}

/// Zeroize-on-Drop variable-length (32..=128 byte) RFC 8784 PPK holder for RunuX `security_keyring`.
pub struct PpkSecret {
    bytes: [AtomicU8; MAX_PPK_LEN],
    len: AtomicUsize,
    ppk_id: [AtomicU8; MAX_PPK_ID_LEN],
    ppk_id_len: AtomicUsize,
}

impl PpkSecret {
    pub fn from_slice(src: &[u8], ppk_id: &[u8]) -> Result<Self, PpkError> {
        if src.len() < MIN_PPK_LEN {
            return Err(PpkError::PpkTooShort);
        }
        if src.len() > MAX_PPK_LEN {
            return Err(PpkError::PpkTooLong);
        }
        if ppk_id.is_empty() || ppk_id.len() > MAX_PPK_ID_LEN {
            return Err(PpkError::PpkIdMismatch);
        }
        if !ct_is_nonzero(src) {
            return Err(PpkError::PpkAllZero);
        }
        let bytes = [const { AtomicU8::new(0) }; MAX_PPK_LEN];
        let mut i = 0;
        while i < src.len() {
            bytes[i].store(src[i], Ordering::Relaxed);
            i += 1;
        }
        let id_buf = [const { AtomicU8::new(0) }; MAX_PPK_ID_LEN];
        let mut j = 0;
        while j < ppk_id.len() {
            id_buf[j].store(ppk_id[j], Ordering::Relaxed);
            j += 1;
        }
        Ok(Self {
            bytes,
            len: AtomicUsize::new(src.len()),
            ppk_id: id_buf,
            ppk_id_len: AtomicUsize::new(ppk_id.len()),
        })
    }

    pub fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Constant-time, constant-length PPK_ID verification prior to RFC 8784 SK_d/SK_pi/SK_pr derivation.
    pub fn verify_ppk_id(&self, received_id: &[u8]) -> Result<(), PpkError> {
        if ct_eq_padded(&self.ppk_id, self.ppk_id_len.load(Ordering::Relaxed), received_id) {
            Ok(())
        } else {
            Err(PpkError::PpkIdMismatch)
        }
    }

    /// Copy secret into a fixed `MAX_PPK_LEN` buffer across all 128 iterations using branchless masking
    /// (zeroes unused tail bytes and eliminates PPK-length timing leakage).
    #[inline(never)]
    pub fn copy_to_fixed(&self, dst: &mut [u8; MAX_PPK_LEN]) -> usize {
        let cur_len = self.len.load(Ordering::Relaxed);
        let mut i = 0usize;
        while i < MAX_PPK_LEN {
            let in_bounds = u8::from(i < cur_len);
            let mask = 0u8.wrapping_sub(in_bounds);
            dst[i] = self.bytes[i].load(Ordering::Relaxed) & mask;
            i += 1;
        }
        black_box(cur_len)
    }

    /// Copy the full secret into a caller-provided stack buffer (returns copied length).
    /// Always loops across `0..MAX_PPK_LEN` with branchless masking to avoid PPK-length timing leakage.
    #[inline(never)]
    pub fn copy_to(&self, dst: &mut [u8]) -> Result<usize, PpkError> {
        let cur_len = self.len.load(Ordering::Relaxed);
        if dst.len() < cur_len {
            return Err(PpkError::PpkTooLong);
        }
        let mut sink: u8 = 0;
        let mut i = 0usize;
        while i < MAX_PPK_LEN {
            let in_bounds = u8::from(i < cur_len);
            let mask = 0u8.wrapping_sub(in_bounds);
            let val = self.bytes[i].load(Ordering::Relaxed);
            if i < dst.len() {
                dst[i] = (dst[i] & !mask) | (val & mask);
            } else {
                sink ^= val & mask;
            }
            i += 1;
        }
        let _ = black_box(sink);
        Ok(cur_len)
    }

    fn zeroize_in_place(&mut self) {
        zeroize_atomic_buf(&self.bytes);
        zeroize_atomic_buf(&self.ppk_id);
        self.len.store(0, Ordering::SeqCst);
        self.ppk_id_len.store(0, Ordering::SeqCst);
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for PpkSecret {
    fn drop(&mut self) {
        self.zeroize_in_place();
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XfrmPpkPolicy {
    Advisory = 0,
    RequirePpk256 = 1,
}

/// Fail-closed ESP Child SA descriptor verifying RFC 8784 PPK mixing & RFC 4303 SPI validity.
pub struct EspChildSa {
    pub spi: u32,
    pub ppk_mixed: bool,
    aead_key: [AtomicU8; 32],
}

impl EspChildSa {
    pub fn install(
        spi: u32,
        aead_key: &[u8; 32],
        ppk_mixed: bool,
        policy: XfrmPpkPolicy,
    ) -> Result<Self, PpkError> {
        if spi < MIN_VALID_ESP_SPI {
            return Err(PpkError::ReservedSpi);
        }
        if matches!(policy, XfrmPpkPolicy::RequirePpk256) && !ppk_mixed {
            return Err(PpkError::PpkRequiredByPolicy);
        }
        if !ct_is_nonzero(aead_key) {
            return Err(PpkError::PpkAllZero);
        }
        let key_buf = [const { AtomicU8::new(0) }; 32];
        let mut i = 0;
        while i < 32 {
            key_buf[i].store(aead_key[i], Ordering::Relaxed);
            i += 1;
        }
        Ok(Self { spi, ppk_mixed, aead_key: key_buf })
    }

    pub fn key_len(&self) -> usize {
        self.aead_key.len()
    }
}

impl Drop for EspChildSa {
    fn drop(&mut self) {
        zeroize_atomic_buf(&self.aead_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variable_length_ppk_ct_eq_zeroize_and_reserved_spi() {
        assert_eq!(PpkSecret::from_slice(&[1u8; 16], b"id").err(), Some(PpkError::PpkTooShort));
        assert_eq!(PpkSecret::from_slice(&[1u8; 129], b"id").err(), Some(PpkError::PpkTooLong));
        assert_eq!(PpkSecret::from_slice(&[0u8; 32], b"id").err(), Some(PpkError::PpkAllZero));

        // 48-byte PPK with 32 leading zeros MUST be accepted without truncation!
        let mut long_ppk = [0u8; 48];
        long_ppk[47] = 0x5A;
        let sec = PpkSecret::from_slice(&long_ppk, b"site-ab").unwrap();
        assert_eq!(sec.len(), 48);
        assert!(sec.verify_ppk_id(b"site-ab").is_ok());
        assert_eq!(sec.verify_ppk_id(b"site-ac").err(), Some(PpkError::PpkIdMismatch));

        let key = [0xAAu8; 32];
        assert_eq!(EspChildSa::install(0, &key, true, XfrmPpkPolicy::RequirePpk256).err(), Some(PpkError::ReservedSpi));
        assert_eq!(EspChildSa::install(0x1234, &key, false, XfrmPpkPolicy::RequirePpk256).err(), Some(PpkError::PpkRequiredByPolicy));
        let sa = EspChildSa::install(0x1234, &key, true, XfrmPpkPolicy::RequirePpk256).unwrap();
        assert_eq!(sa.key_len(), 32);

        let buf = [AtomicU8::new(0xFF), AtomicU8::new(0xAA)];
        zeroize_atomic_buf(&buf);
        assert_eq!(buf[0].load(Ordering::SeqCst), 0);
        assert_eq!(buf[1].load(Ordering::SeqCst), 0);
    }

    #[test]
    fn constant_length_ppk_id_copy_to_fixed_and_full_drop_zeroize() {
        // PPK_ID length validation (1..=64 bytes)
        assert_eq!(PpkSecret::from_slice(&[0x5Au8; 32], b"").err(), Some(PpkError::PpkIdMismatch));
        assert_eq!(PpkSecret::from_slice(&[0x5Au8; 32], &[0x42u8; 65]).err(), Some(PpkError::PpkIdMismatch));

        // 4-byte ID vs 64-byte candidate, prefix+NUL, empty, and oversized candidate (>64B)
        let mut sec = PpkSecret::from_slice(&[0x7Cu8; 48], b"abcd").unwrap();
        assert!(sec.verify_ppk_id(b"abcd").is_ok());
        assert_eq!(sec.verify_ppk_id(b"abcd\0").err(), Some(PpkError::PpkIdMismatch));
        assert_eq!(sec.verify_ppk_id(b"").err(), Some(PpkError::PpkIdMismatch));
        assert_eq!(sec.verify_ppk_id(&[b'a'; 64]).err(), Some(PpkError::PpkIdMismatch));
        assert_eq!(sec.verify_ppk_id(&[b'a'; 100]).err(), Some(PpkError::PpkIdMismatch));

        // Direct ct_eq_padded check ignoring dirty tail bytes beyond stored_len
        let padded = [const { AtomicU8::new(0xEE) }; MAX_PPK_ID_LEN];
        for (idx, &b) in b"edge".iter().enumerate() {
            padded[idx].store(b, Ordering::Relaxed);
        }
        assert!(ct_eq_padded(&padded, 4, b"edge"));
        assert!(!ct_eq_padded(&padded, 4, b"edge\xEE"));
        assert!(!ct_eq_padded(&padded, 65, &[0xEEu8; 65]));

        // Max 64-byte PPK_ID roundtrip
        let max_id = [0x3Du8; MAX_PPK_ID_LEN];
        let sec_max_id = PpkSecret::from_slice(&[0x11u8; MAX_PPK_LEN], &max_id).unwrap();
        assert!(sec_max_id.verify_ppk_id(&max_id).is_ok());

        // copy_to_fixed copies exact secret & zeroes unused tail [48..128]
        let mut fixed_dst = [0xFFu8; MAX_PPK_LEN];
        let copied = sec.copy_to_fixed(&mut fixed_dst);
        assert_eq!(copied, 48);
        assert_eq!(&fixed_dst[..48], &[0x7Cu8; 48]);
        assert!(fixed_dst[48..].iter().all(|&b| b == 0));

        // copy_to backward-compatibility across exact, oversized, and undersized slices
        let mut exact_dst = [0u8; 48];
        assert_eq!(sec.copy_to(&mut exact_dst), Ok(48));
        assert_eq!(exact_dst, [0x7Cu8; 48]);

        let mut wide_dst = [0xCCu8; 128];
        assert_eq!(sec.copy_to(&mut wide_dst), Ok(48));
        assert_eq!(&wide_dst[..48], &[0x7Cu8; 48]);
        assert!(wide_dst[48..].iter().all(|&b| b == 0xCC));

        let mut short_dst = [0u8; 47];
        assert_eq!(sec.copy_to(&mut short_dst), Err(PpkError::PpkTooLong));

        // Drop zeroization zeroes BOTH bytes AND ppk_id AND resets atomic lengths
        sec.zeroize_in_place();
        assert_eq!(sec.len(), 0);
        assert_eq!(sec.ppk_id_len.load(Ordering::SeqCst), 0);
        assert!(sec.bytes.iter().all(|a| a.load(Ordering::SeqCst) == 0));
        assert!(sec.ppk_id.iter().all(|a| a.load(Ordering::SeqCst) == 0));
    }
}
"""


RUNUX_FIREWALL_BIN_RS = r"""#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! `runux-crypto-fw` — Zero-Unsafe Intelligent Cryptographic Firewall Daemon (Local & Low-Cost GCP VM).
//!
//! Enforces NSA PP-26-4956 Action 2/6, RFC 10024 hybrid PQC, RFC 8446 §D.4 HRR+CCS, and RFC 8784 PPK
//! policies at L4/L5 with ZERO TLS termination (never handles private keys or plaintext; < 4 MB RSS).
//!
//! Usage:
//!   runux-crypto-fw \
//!     --tls-listen 0.0.0.0:8443 --tls-upstream 127.0.0.1:9443 \
//!     --ike-listen 0.0.0.0:8500 --ike-upstream 127.0.0.1:9500 \
//!     --health-listen 0.0.0.0:8080 \
//!     [--quic-block-listen 0.0.0.0:8443] \
//!     [--require-hybrid-pqc | --allow-classical-p384-interim] \
//!     [--strict-client-groups] [--allow-ech] [--no-ppk-mandatory]

use runux_pp26_4956_crypto_guard::pp26_4956_ebpf_guard::{
    inspect_ikev2_packet, inspect_quic_packet, inspect_tls_handshake_message, FilterVerdict,
    MAX_HANDSHAKE_FRAGMENTS, MAX_REASSEMBLED_HANDSHAKE_LEN, TLS_HRR_RANDOM,
};
use std::env;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_TLS_RECORD_LEN: usize = 16_384;
const MAX_CONCURRENT_CONNS: usize = 256;
const MAX_IKE_INFLIGHT: usize = 64;
const MAX_HEALTH_CONNS: usize = 8;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const IKE_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(1);
const HEALTH_IO_TIMEOUT: Duration = Duration::from_secs(1);

/// RFC 8446 §D.4 Middlebox Compatibility dummy ChangeCipherSpec record (6 bytes exact).
const DUMMY_CCS_RECORD: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

#[derive(Debug, PartialEq, Eq)]
struct Config {
    tls_listen: Option<SocketAddr>,
    tls_upstream: Option<SocketAddr>,
    ike_listen: Option<SocketAddr>,
    ike_upstream: Option<SocketAddr>,
    quic_block_listen: Option<SocketAddr>,
    health_listen: Option<SocketAddr>,
    require_hybrid_pqc: bool,
    strict_client_groups: bool,
    ppk_mandatory: bool,
    allow_ech: bool,
}

struct Metrics {
    tls_allowed: AtomicU64,
    tls_dropped: AtomicU64,
    ike_allowed: AtomicU64,
    ike_dropped: AtomicU64,
    quic_dropped: AtomicU64,
    active_conns: AtomicUsize,
    ike_inflight: AtomicUsize,
    health_conns: AtomicUsize,
}

impl Metrics {
    fn new() -> Self {
        Self {
            tls_allowed: AtomicU64::new(0),
            tls_dropped: AtomicU64::new(0),
            ike_allowed: AtomicU64::new(0),
            ike_dropped: AtomicU64::new(0),
            quic_dropped: AtomicU64::new(0),
            active_conns: AtomicUsize::new(0),
            ike_inflight: AtomicUsize::new(0),
            health_conns: AtomicUsize::new(0),
        }
    }
}

struct ConnGuard(Arc<Metrics>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

struct IkeInflightGuard(Arc<Metrics>);
impl Drop for IkeInflightGuard {
    fn drop(&mut self) {
        self.0.ike_inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

struct HealthConnGuard(Arc<Metrics>);
impl Drop for HealthConnGuard {
    fn drop(&mut self) {
        self.0.health_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

fn unix_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn log_event(proto: &str, dir: &str, peer: SocketAddr, verdict: &str, reason: &str) {
    eprintln!(
        "{{\"ts\":{},\"proto\":\"{}\",\"dir\":\"{}\",\"peer\":\"{}\",\"verdict\":\"{}\",\"reason\":\"{}\"}}",
        unix_ts(), proto, dir, peer, verdict, reason
    );
}

fn is_dummy_ccs(rec: &[u8]) -> bool {
    rec == DUMMY_CCS_RECORD
}

fn is_hs_client_hello(hs: &[u8]) -> bool {
    !hs.is_empty() && hs[0] == 0x01
}

fn is_hs_server_hello(hs: &[u8]) -> bool {
    !hs.is_empty() && hs[0] == 0x02
}

fn is_hs_server_hrr(hs: &[u8]) -> bool {
    hs.len() >= 38 && hs[0] == 0x02 && hs[6..38] == TLS_HRR_RANDOM
}

fn has_unsolicited_client_bytes(client: &mut TcpStream) -> bool {
    if client.set_nonblocking(true).is_err() {
        return false;
    }
    let mut peek_byte = [0u8; 1];
    let has_pipelined = matches!(client.peek(&mut peek_byte), Ok(n) if n > 0);
    let _ = client.set_nonblocking(false);
    has_pipelined
}

/// Read exact bytes under a cumulative wall-clock deadline (defeats 1-byte/4s Slowloris).
fn read_exact_deadline(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "handshake deadline exceeded"));
        };
        if rem.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "handshake deadline exceeded"));
        }
        stream.set_read_timeout(Some(rem))?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_tls_record_deadline(stream: &mut TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 5];
    read_exact_deadline(stream, &mut hdr, deadline)?;
    let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    if rec_len > MAX_TLS_RECORD_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "TLS record exceeds 16 KiB"));
    }
    let mut buf = vec![0u8; 5 + rec_len];
    buf[..5].copy_from_slice(&hdr);
    read_exact_deadline(stream, &mut buf[5..], deadline)?;
    Ok(buf)
}

/// Continue reassembling up to `MAX_HANDSHAKE_FRAGMENTS` (4) TLS `0x16` records into `(raw_wire, assembled_hs)`.
fn finish_tls_handshake_reassembly(
    first_rec: Vec<u8>,
    stream: &mut TcpStream,
    deadline: Instant,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut raw_wire = Vec::new();
    let mut assembled_hs = Vec::new();
    let mut expected_total_hs_len: Option<usize> = None;
    let mut current_rec = Some(first_rec);

    for _frag in 0..MAX_HANDSHAKE_FRAGMENTS {
        let rec = match current_rec.take() {
            Some(r) => r,
            None => read_tls_record_deadline(stream, deadline)?,
        };
        if rec[0] != 0x16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected TLS handshake record (0x16)",
            ));
        }
        let frag_payload = &rec[5..];
        if frag_payload.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty TLS handshake fragment",
            ));
        }
        if assembled_hs.len().saturating_add(frag_payload.len()) > MAX_REASSEMBLED_HANDSHAKE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reassembled TLS handshake exceeds 32 KiB",
            ));
        }
        raw_wire.extend_from_slice(&rec);
        assembled_hs.extend_from_slice(frag_payload);

        if expected_total_hs_len.is_none() && assembled_hs.len() >= 4 {
            let hs_len = ((usize::from(assembled_hs[1])) << 16)
                | ((usize::from(assembled_hs[2])) << 8)
                | usize::from(assembled_hs[3]);
            let total = 4usize.saturating_add(hs_len);
            if total > MAX_REASSEMBLED_HANDSHAKE_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "declared TLS handshake length exceeds 32 KiB",
                ));
            }
            expected_total_hs_len = Some(total);
        }

        if let Some(total) = expected_total_hs_len {
            if assembled_hs.len() > total {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "coalesced excess bytes overshoot TLS handshake boundary",
                ));
            }
            if assembled_hs.len() == total {
                return Ok((raw_wire, assembled_hs));
            }
        }
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "TLS handshake exceeded MAX_HANDSHAKE_FRAGMENTS (4)",
    ))
}

/// Read 1..=4 consecutive TLS `0x16` records forming one handshake message, preserving exact wire bytes.
fn read_tls_handshake_message_deadline(
    stream: &mut TcpStream,
    deadline: Instant,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let first = read_tls_record_deadline(stream, deadline)?;
    finish_tls_handshake_reassembly(first, stream, deadline)
}

/// Read next reassembled handshake message, transparently forwarding AT MOST ONE RFC 8446 §D.4 dummy CCS record.
fn read_handshake_allowing_one_ccs(
    src: &mut TcpStream,
    dst: &mut TcpStream,
    deadline: Instant,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let first = read_tls_record_deadline(src, deadline)?;
    if is_dummy_ccs(&first) {
        dst.write_all(&first)?;
        read_tls_handshake_message_deadline(src, deadline)
    } else {
        finish_tls_handshake_reassembly(first, src, deadline)
    }
}

fn handle_tls_client(
    mut client: TcpStream,
    peer: SocketAddr,
    upstream_addr: SocketAddr,
    cfg: &Config,
    metrics: Arc<Metrics>,
) {
    let _guard = ConnGuard(Arc::clone(&metrics));
    let deadline = Instant::now() + IO_TIMEOUT;
    let _ = client.set_write_timeout(Some(IO_TIMEOUT));

    // 1. Reassemble & inspect ClientHello BEFORE opening upstream socket (strict handshake direction check)
    let (ch_raw, ch_hs) = match read_tls_handshake_message_deadline(&mut client, deadline) {
        Ok(pair) => pair,
        Err(_) => {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client", peer, "DROP", "READ_CLIENT_HELLO_FAILED");
            return;
        }
    };
    if !is_hs_client_hello(&ch_hs) {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "client", peer, "DROP", "EXPECTED_CLIENT_HELLO");
        return;
    }
    let ch_dec = inspect_tls_handshake_message(
        &ch_hs,
        cfg.require_hybrid_pqc,
        cfg.strict_client_groups,
        cfg.allow_ech,
    );
    if ch_dec.verdict != FilterVerdict::Allow {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "client", peer, "DROP", &format!("{:?}", ch_dec.reason));
        return;
    }

    // Barrier #1: reject pipelined/coalesced trailing client bytes BEFORE connecting upstream (blocks 0-RTT/smuggling)
    if has_unsolicited_client_bytes(&mut client) {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "client", peer, "DROP", "UNEXPECTED_PIPELINED_CLIENT_BYTES");
        return;
    }

    // 2. Connect upstream within remaining deadline & forward verbatim ClientHello wire records
    let connect_timeout = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::from_millis(1));
    let mut upstream = match TcpStream::connect_timeout(&upstream_addr, connect_timeout) {
        Ok(u) => u,
        Err(_) => {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "upstream", peer, "DROP", "UPSTREAM_CONNECT_FAILED");
            return;
        }
    };
    let _ = upstream.set_write_timeout(Some(IO_TIMEOUT));
    if upstream.write_all(&ch_raw).is_err() {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }

    // 3. Reassemble & inspect ServerHello (and optional RFC 8446 §4.1.4 / §D.4 HelloRetryRequest + dummy CCS!)
    let (sh_raw, sh_hs) = match read_tls_handshake_message_deadline(&mut upstream, deadline) {
        Ok(pair) => pair,
        Err(_) => {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "server", peer, "DROP", "READ_SERVER_HELLO_FAILED");
            return;
        }
    };
    if !is_hs_server_hello(&sh_hs) {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "server", peer, "DROP", "EXPECTED_SERVER_HELLO");
        return;
    }
    let sh_dec = inspect_tls_handshake_message(&sh_hs, cfg.require_hybrid_pqc, false, cfg.allow_ech);
    if sh_dec.verdict != FilterVerdict::Allow {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "server", peer, "DROP", &format!("{:?}", sh_dec.reason));
        return;
    }

    // Barrier #2: re-check BEFORE writing ServerHello to client (catches delayed TCP / 0-RTT smuggling with zero FP)
    if has_unsolicited_client_bytes(&mut client) {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "client", peer, "DROP", "UNEXPECTED_POST_SH_EARLY_BYTES");
        return;
    }

    if client.write_all(&sh_raw).is_err() {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }

    // If ServerHello was a HelloRetryRequest, inspect the second ClientHello + ServerHello
    // while transparently forwarding at most 1 RFC 8446 §D.4 dummy ChangeCipherSpec per direction.
    if is_hs_server_hrr(&sh_hs) {
        let (ch2_raw, ch2_hs) = match read_handshake_allowing_one_ccs(&mut client, &mut upstream, deadline) {
            Ok(pair) => pair,
            Err(_) => {
                metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
                log_event("tls", "client_hrr2", peer, "DROP", "READ_HRR_CLIENT_HELLO_FAILED");
                return;
            }
        };
        if !is_hs_client_hello(&ch2_hs) {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client_hrr2", peer, "DROP", "EXPECTED_HRR_CLIENT_HELLO");
            return;
        }
        let d2 = inspect_tls_handshake_message(
            &ch2_hs,
            cfg.require_hybrid_pqc,
            cfg.strict_client_groups,
            cfg.allow_ech,
        );
        if d2.verdict != FilterVerdict::Allow {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client_hrr2", peer, "DROP", &format!("{:?}", d2.reason));
            return;
        }
        if has_unsolicited_client_bytes(&mut client) {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client_hrr2", peer, "DROP", "UNEXPECTED_PIPELINED_CLIENT_BYTES");
            return;
        }
        if upstream.write_all(&ch2_raw).is_err() {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let (sh2_raw, sh2_hs) = match read_handshake_allowing_one_ccs(&mut upstream, &mut client, deadline) {
            Ok(pair) => pair,
            Err(_) => {
                metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
                log_event("tls", "server_hrr2", peer, "DROP", "READ_HRR_SERVER_HELLO_FAILED");
                return;
            }
        };
        // RFC 8446 §4.1.4: second ServerHello MUST be a real ServerHello (reject double HRR!)
        if !is_hs_server_hello(&sh2_hs) || is_hs_server_hrr(&sh2_hs) {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "server_hrr2", peer, "DROP", "UNEXPECTED_DOUBLE_HRR_OR_TYPE");
            return;
        }
        let ds2 = inspect_tls_handshake_message(&sh2_hs, cfg.require_hybrid_pqc, false, cfg.allow_ech);
        if ds2.verdict != FilterVerdict::Allow {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "server_hrr2", peer, "DROP", &format!("{:?}", ds2.reason));
            return;
        }
        if has_unsolicited_client_bytes(&mut client) {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client_hrr2", peer, "DROP", "UNEXPECTED_POST_SH_EARLY_BYTES");
            return;
        }
        if client.write_all(&sh2_raw).is_err() {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }

    metrics.tls_allowed.fetch_add(1, Ordering::Relaxed);
    log_event("tls", "handshake", peer, "ALLOW", "PP26_4956_COMPLIANT");

    // 4. Transparent zero-termination bidirectional stream relay
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(30)));
    let (Ok(mut c_read), Ok(mut u_write)) = (client.try_clone(), upstream.try_clone()) else {
        return;
    };
    let t = thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = t.join();
}

fn run_tls_proxy(listener: TcpListener, upstream: SocketAddr, cfg: Arc<Config>, metrics: Arc<Metrics>) {
    let listen = listener.local_addr().unwrap_or(upstream);
    eprintln!("{{\"ts\":{},\"event\":\"tls_proxy_listening\",\"addr\":\"{}\"}}", unix_ts(), listen);
    for conn in listener.incoming() {
        let Ok((stream, peer)) = conn.map(|s| {
            let p = s.peer_addr().unwrap_or(listen);
            (s, p)
        }) else {
            continue;
        };
        if metrics.active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_CONNS {
            metrics.active_conns.fetch_sub(1, Ordering::AcqRel);
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client", peer, "DROP", "MAX_CONCURRENT_CONNS");
            continue;
        }
        let cfg_c = Arc::clone(&cfg);
        let met_c = Arc::clone(&metrics);
        thread::spawn(move || handle_tls_client(stream, peer, upstream, &cfg_c, met_c));
    }
}

fn ephemeral_bind_for_upstream(upstream: SocketAddr) -> SocketAddr {
    if upstream.is_ipv6() {
        if upstream.ip().is_loopback() {
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        }
    } else if upstream.ip().is_loopback() {
        SocketAddr::from(([127, 0, 0, 1], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    }
}

fn run_ike_proxy(sock: UdpSocket, upstream: SocketAddr, cfg: Arc<Config>, metrics: Arc<Metrics>) {
    let listen = sock.local_addr().unwrap_or(upstream);
    eprintln!("{{\"ts\":{},\"event\":\"ike_proxy_listening\",\"addr\":\"{}\"}}", unix_ts(), listen);
    let mut buf = [0u8; 4096];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let dec = inspect_ikev2_packet(&buf[..n], cfg.ppk_mandatory);
        if dec.verdict != FilterVerdict::Allow {
            metrics.ike_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("ikev2", "client", peer, "DROP", &format!("{:?}", dec.reason));
            continue;
        }
        if metrics.ike_inflight.fetch_add(1, Ordering::AcqRel) >= MAX_IKE_INFLIGHT {
            metrics.ike_inflight.fetch_sub(1, Ordering::AcqRel);
            metrics.ike_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("ikev2", "client", peer, "DROP", "MAX_IKE_INFLIGHT");
            continue;
        }
        metrics.ike_allowed.fetch_add(1, Ordering::Relaxed);
        log_event("ikev2", "client", peer, "ALLOW", "PP26_4956_RFC8784_OK");

        let Ok(reply_sock) = sock.try_clone() else {
            metrics.ike_inflight.fetch_sub(1, Ordering::AcqRel);
            continue;
        };
        let pkt = buf[..n].to_vec();
        let ppk_mandatory = cfg.ppk_mandatory;
        let met_c = Arc::clone(&metrics);
        thread::spawn(move || {
            let _guard = IkeInflightGuard(Arc::clone(&met_c));
            let bind_addr = ephemeral_bind_for_upstream(upstream);
            if let Ok(up) = UdpSocket::bind(bind_addr) {
                let _ = up.set_read_timeout(Some(IKE_UPSTREAM_TIMEOUT));
                let _ = up.set_write_timeout(Some(IKE_UPSTREAM_TIMEOUT));
                // Connected UDP socket enforces kernel-level peer-IP/port filtering on replies
                if up.connect(upstream).is_ok() && up.send(&pkt).is_ok() {
                    let mut resp = [0u8; 4096];
                    if let Ok(rn) = up.recv(&mut resp) {
                        let rdec = inspect_ikev2_packet(&resp[..rn], ppk_mandatory);
                        if rdec.verdict == FilterVerdict::Allow {
                            let _ = reply_sock.send_to(&resp[..rn], peer);
                        } else {
                            met_c.ike_dropped.fetch_add(1, Ordering::Relaxed);
                            log_event("ikev2", "server", peer, "DROP", &format!("{:?}", rdec.reason));
                        }
                    }
                }
            }
        });
    }
}

/// Fail-closed QUIC bypass blocker (Scenario #2): inspects incoming UDP datagrams and NEVER forwards.
fn run_quic_drop_listener(sock: UdpSocket, metrics: Arc<Metrics>) {
    let listen = sock.local_addr().map(|a| a.to_string()).unwrap_or_default();
    eprintln!("{{\"ts\":{},\"event\":\"quic_block_listening\",\"addr\":\"{}\"}}", unix_ts(), listen);
    let mut buf = [0u8; 4096];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let dec = inspect_quic_packet(&buf[..n]);
        if dec.verdict != FilterVerdict::Allow {
            metrics.quic_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("quic", "client", peer, "DROP", "QUIC_BYPASS_BLOCKED");
        }
    }
}

fn health_route_response(req_str: &str, cfg: &Config, metrics: &Metrics) -> (&'static str, String) {
    let first_line = req_str.lines().next().unwrap_or("").trim_end_matches('\r');
    if matches!(first_line, "GET /metrics HTTP/1.1" | "GET /metrics HTTP/1.0") {
        (
            "200 OK",
            format!(
                "{{\"tls_allowed\":{},\"tls_dropped\":{},\"ike_allowed\":{},\"ike_dropped\":{},\"quic_dropped\":{},\"active_conns\":{},\"ike_inflight\":{},\"require_hybrid_pqc\":{},\"strict_client_groups\":{},\"ppk_mandatory\":{},\"allow_ech\":{}}}",
                metrics.tls_allowed.load(Ordering::Relaxed),
                metrics.tls_dropped.load(Ordering::Relaxed),
                metrics.ike_allowed.load(Ordering::Relaxed),
                metrics.ike_dropped.load(Ordering::Relaxed),
                metrics.quic_dropped.load(Ordering::Relaxed),
                metrics.active_conns.load(Ordering::Relaxed),
                metrics.ike_inflight.load(Ordering::Relaxed),
                cfg.require_hybrid_pqc,
                cfg.strict_client_groups,
                cfg.ppk_mandatory,
                cfg.allow_ech,
            ),
        )
    } else if matches!(first_line, "GET /healthz HTTP/1.1" | "GET /healthz HTTP/1.0") {
        (
            "200 OK",
            "{\"status\":\"ok\",\"service\":\"runux-crypto-fw\"}".to_string(),
        )
    } else {
        ("404 Not Found", "{\"error\":\"not_found\"}".to_string())
    }
}

fn run_health_server(listener: TcpListener, cfg: Arc<Config>, metrics: Arc<Metrics>) {
    let listen = listener.local_addr().map(|a| a.to_string()).unwrap_or_default();
    eprintln!("{{\"ts\":{},\"event\":\"health_listening\",\"addr\":\"{}\"}}", unix_ts(), listen);
    for conn in listener.incoming().flatten() {
        // Bounded concurrent health workers defeat single-socket HoL blocking (LIVE-RT-M2)
        if metrics.health_conns.fetch_add(1, Ordering::AcqRel) >= MAX_HEALTH_CONNS {
            metrics.health_conns.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let cfg_c = Arc::clone(&cfg);
        let met_c = Arc::clone(&metrics);
        thread::spawn(move || {
            let _guard = HealthConnGuard(Arc::clone(&met_c));
            let mut s = conn;
            let _ = s.set_read_timeout(Some(HEALTH_IO_TIMEOUT));
            let _ = s.set_write_timeout(Some(HEALTH_IO_TIMEOUT));
            let mut req = [0u8; 512];
            let n = s.read(&mut req).unwrap_or(0);
            let req_str = core::str::from_utf8(&req[..n]).unwrap_or("");
            let (status, body) = health_route_response(req_str, &cfg_c, &met_c);
            let resp = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status,
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
        });
    }
}

fn parse_socket_arg(flag: &str, val: Option<&String>) -> Result<SocketAddr, String> {
    let raw = val.ok_or_else(|| format!("missing value for {flag}"))?;
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(addr);
    }
    // Support DNS hostnames (e.g. host.docker.internal:9443 in Docker Compose) cleanly (W4-L1-C3)
    let mut resolved = raw
        .to_socket_addrs()
        .map_err(|_| format!("invalid socket address or unresolvable host for {flag}: {raw}"))?;
    let mut fallback: Option<SocketAddr> = None;
    for addr in &mut resolved {
        if addr.is_ipv4() {
            return Ok(addr);
        }
        if fallback.is_none() {
            fallback = Some(addr);
        }
    }
    fallback.ok_or_else(|| format!("no socket addresses resolved for {flag}: {raw}"))
}

fn parse_args_from(args: &[String]) -> Result<Config, String> {
    let mut cfg = Config {
        tls_listen: None,
        tls_upstream: None,
        ike_listen: None,
        ike_upstream: None,
        quic_block_listen: None,
        health_listen: None,
        require_hybrid_pqc: true,
        strict_client_groups: false,
        ppk_mandatory: true,
        allow_ech: false,
    };
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--tls-listen" => { i += 1; cfg.tls_listen = Some(parse_socket_arg("--tls-listen", args.get(i))?); }
            "--tls-upstream" => { i += 1; cfg.tls_upstream = Some(parse_socket_arg("--tls-upstream", args.get(i))?); }
            "--ike-listen" => { i += 1; cfg.ike_listen = Some(parse_socket_arg("--ike-listen", args.get(i))?); }
            "--ike-upstream" => { i += 1; cfg.ike_upstream = Some(parse_socket_arg("--ike-upstream", args.get(i))?); }
            "--quic-block-listen" => { i += 1; cfg.quic_block_listen = Some(parse_socket_arg("--quic-block-listen", args.get(i))?); }
            "--health-listen" => { i += 1; cfg.health_listen = Some(parse_socket_arg("--health-listen", args.get(i))?); }
            "--require-hybrid-pqc" => cfg.require_hybrid_pqc = true,
            "--allow-classical-p384-interim" => cfg.require_hybrid_pqc = false,
            "--strict-client-groups" => cfg.strict_client_groups = true,
            "--allow-ech" => cfg.allow_ech = true,
            "--no-ppk-mandatory" => cfg.ppk_mandatory = false,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    if cfg.tls_listen.is_some() != cfg.tls_upstream.is_some() {
        return Err("--tls-listen and --tls-upstream must be provided together".to_string());
    }
    if cfg.ike_listen.is_some() != cfg.ike_upstream.is_some() {
        return Err("--ike-listen and --ike-upstream must be provided together".to_string());
    }
    if cfg.tls_listen.is_none()
        && cfg.ike_listen.is_none()
        && cfg.quic_block_listen.is_none()
        && cfg.health_listen.is_none()
    {
        return Err(
            "at least one listener (--tls-listen/--ike-listen/--quic-block-listen/--health-listen) is required"
                .to_string(),
        );
    }
    Ok(cfg)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cfg = match parse_args_from(&args) {
        Ok(c) => Arc::new(c),
        Err(msg) => {
            eprintln!("Configuration error: {msg}");
            eprintln!("Usage: runux-crypto-fw --tls-listen IP:PORT --tls-upstream IP:PORT [--ike-listen IP:PORT --ike-upstream IP:PORT] [--quic-block-listen IP:PORT] [--health-listen IP:PORT]");
            std::process::exit(2);
        }
    };

    if !cfg.require_hybrid_pqc {
        eprintln!(
            "{{\"event\":\"hndl_warning\",\"reason\":\"ALLOW_CLASSICAL_P384_INTERIM_OPT_OUT\",\"warning\":\"P-384 standalone is NOT HNDL-safe; enable hybrid PQC ASAP\"}}"
        );
    }

    // Bind ALL sockets synchronously before spawning worker threads (fail-closed startup)
    let tls_bound = cfg.tls_listen.map(|l| match TcpListener::bind(l) {
        Ok(listener) => (listener, cfg.tls_upstream.expect("paired upstream")),
        Err(e) => {
            eprintln!("Fatal: failed to bind --tls-listen {l}: {e}");
            std::process::exit(1);
        }
    });
    let ike_bound = cfg.ike_listen.map(|l| match UdpSocket::bind(l) {
        Ok(sock) => (sock, cfg.ike_upstream.expect("paired upstream")),
        Err(e) => {
            eprintln!("Fatal: failed to bind --ike-listen {l}: {e}");
            std::process::exit(1);
        }
    });
    let quic_bound = cfg.quic_block_listen.map(|l| match UdpSocket::bind(l) {
        Ok(sock) => sock,
        Err(e) => {
            eprintln!("Fatal: failed to bind --quic-block-listen {l}: {e}");
            std::process::exit(1);
        }
    });
    let health_bound = cfg.health_listen.map(|h| match TcpListener::bind(h) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("Fatal: failed to bind --health-listen {h}: {e}");
            std::process::exit(1);
        }
    });

    let metrics = Arc::new(Metrics::new());
    let mut handles = Vec::new();

    if let Some((listener, upstream)) = tls_bound {
        let (c, m) = (Arc::clone(&cfg), Arc::clone(&metrics));
        handles.push(thread::spawn(move || run_tls_proxy(listener, upstream, c, m)));
    }
    if let Some((sock, upstream)) = ike_bound {
        let (c, m) = (Arc::clone(&cfg), Arc::clone(&metrics));
        handles.push(thread::spawn(move || run_ike_proxy(sock, upstream, c, m)));
    }
    if let Some(sock) = quic_bound {
        let m = Arc::clone(&metrics);
        handles.push(thread::spawn(move || run_quic_drop_listener(sock, m)));
    }
    if let Some(listener) = health_bound {
        let (c, m) = (Arc::clone(&cfg), Arc::clone(&metrics));
        handles.push(thread::spawn(move || run_health_server(listener, c, m)));
    }

    for h in handles {
        let _ = h.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runux_pp26_4956_crypto_guard::pp26_4956_ebpf_guard::{
        TLS_EXT_EARLY_DATA, TLS_EXT_ENCRYPTED_CLIENT_HELLO,
    };

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    fn is_tls_client_hello(rec: &[u8]) -> bool {
        rec.len() >= 6 && rec[0] == 0x16 && is_hs_client_hello(&rec[5..])
    }

    fn is_tls_server_hello(rec: &[u8]) -> bool {
        rec.len() >= 6 && rec[0] == 0x16 && is_hs_server_hello(&rec[5..])
    }

    fn is_server_hrr(rec: &[u8]) -> bool {
        rec.len() >= 43 && rec[0] == 0x16 && is_hs_server_hrr(&rec[5..])
    }

    fn build_hs_client_hello(group: u16, extra_exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]); // supported_versions=TLS1.3
        exts.extend_from_slice(&[0x00, 0x0A, 0x00, 0x04, 0x00, 0x02]);
        exts.extend_from_slice(&group.to_be_bytes());
        for &(etype, eval) in extra_exts {
            exts.extend_from_slice(&etype.to_be_bytes());
            exts.extend_from_slice(&(eval.len() as u16).to_be_bytes());
            exts.extend_from_slice(eval);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11u8; 32]);
        body.push(0x00); // sid_len=0
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x02]); // TLS_AES_256_GCM_SHA384
        body.extend_from_slice(&[0x01, 0x00]); // comp=0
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

    fn build_hs_server_hello(group: u16) -> Vec<u8> {
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]);
        exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x06]);
        exts.extend_from_slice(&group.to_be_bytes());
        exts.extend_from_slice(&[0x00, 0x02, 0xAB, 0xCD]);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x22u8; 32]);
        body.extend_from_slice(&[0x00, 0x13, 0x02, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_len = body.len();
        let mut hs = vec![
            0x02,
            ((hs_len >> 16) & 0xFF) as u8,
            ((hs_len >> 8) & 0xFF) as u8,
            (hs_len & 0xFF) as u8,
        ];
        hs.extend_from_slice(&body);
        hs
    }

    fn fragment_as_tls_records(hs: &[u8], chunk_sizes: &[usize]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut off = 0usize;
        for (idx, &sz) in chunk_sizes.iter().enumerate() {
            let end = if idx + 1 == chunk_sizes.len() {
                hs.len()
            } else {
                (off + sz).min(hs.len())
            };
            let frag = &hs[off..end];
            out.extend_from_slice(&[0x16, 0x03, 0x03]);
            out.extend_from_slice(&(frag.len() as u16).to_be_bytes());
            out.extend_from_slice(frag);
            off = end;
        }
        out
    }

    fn stream_pair_writing(payload: &[u8]) -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let data = payload.to_vec();
        let writer = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.write_all(&data);
            let _ = s.shutdown(Shutdown::Write);
            s
        });
        let (reader, _) = listener.accept().unwrap();
        let client_handle = writer.join().unwrap();
        (reader, client_handle)
    }

    #[test]
    fn parse_args_is_fail_closed() {
        assert!(parse_args_from(&s(&["bin"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--unknown-flag"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--tls-listen", "not-an-ip"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--tls-listen", "127.0.0.1:8443"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--ike-upstream", "127.0.0.1:9500"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--quic-block-listen", "bad-ip"])).is_err());

        // Scenario #1: require_hybrid_pqc defaults to TRUE (fail-closed)
        let cfg_default = parse_args_from(&s(&[
            "bin",
            "--tls-listen", "127.0.0.1:8443",
            "--tls-upstream", "localhost:9443",
        ])).unwrap();
        assert!(cfg_default.require_hybrid_pqc);
        assert!(cfg_default.ppk_mandatory);
        assert!(!cfg_default.allow_ech);
        assert!(cfg_default.quic_block_listen.is_none());
        assert_eq!(cfg_default.tls_upstream.unwrap().port(), 9443);

        // Explicit --require-hybrid-pqc remains idempotent
        let cfg_explicit = parse_args_from(&s(&[
            "bin",
            "--tls-listen", "127.0.0.1:8443",
            "--tls-upstream", "127.0.0.1:9443",
            "--require-hybrid-pqc",
        ])).unwrap();
        assert!(cfg_explicit.require_hybrid_pqc);

        // Opt-out --allow-classical-p384-interim & --allow-ech & --quic-block-listen
        let cfg_optout = parse_args_from(&s(&[
            "bin",
            "--quic-block-listen", "127.0.0.1:8443",
            "--allow-classical-p384-interim",
            "--allow-ech",
        ])).unwrap();
        assert!(!cfg_optout.require_hybrid_pqc);
        assert!(cfg_optout.allow_ech);
        assert_eq!(cfg_optout.quic_block_listen.unwrap().port(), 8443);
    }

    #[test]
    fn dummy_ccs_hrr_and_health_routes_are_strict() {
        assert!(is_dummy_ccs(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]));
        assert!(!is_dummy_ccs(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x02]));
        assert!(!is_dummy_ccs(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x01]));

        let mut hrr = [0u8; 43];
        hrr[0] = 0x16; hrr[5] = 0x02;
        hrr[11..43].copy_from_slice(&TLS_HRR_RANDOM);
        assert!(is_tls_server_hello(&hrr));
        assert!(is_server_hrr(&hrr));
        assert!(!is_tls_client_hello(&hrr));

        let cfg = parse_args_from(&s(&["bin", "--health-listen", "127.0.0.1:8080"])).unwrap();
        let m = Metrics::new();
        m.quic_dropped.fetch_add(3, Ordering::Relaxed);
        assert_eq!(health_route_response("GET /healthz HTTP/1.1\r\n", &cfg, &m).0, "200 OK");
        let (st, body) = health_route_response("GET /metrics HTTP/1.0\r\n", &cfg, &m);
        assert_eq!(st, "200 OK");
        assert!(body.contains("\"quic_dropped\":3"));
        assert!(body.contains("\"allow_ech\":false"));
        assert!(body.contains("\"require_hybrid_pqc\":true"));
        assert!(body.contains("\"tls_allowed\":0"));
        assert!(body.contains("\"ppk_mandatory\":true"));
        assert_eq!(health_route_response("GET /metrics JUNK_NO_HTTP\r\n", &cfg, &m).0, "404 Not Found");
        assert_eq!(health_route_response("GET /secret HTTP/1.1\r\n", &cfg, &m).0, "404 Not Found");
        assert_eq!(health_route_response("POST /healthz HTTP/1.1\r\n", &cfg, &m).0, "404 Not Found");
    }

    #[test]
    fn multi_record_tls_handshake_reassembly_and_limits() {
        let pad = vec![0x00u8; 18_000];
        let hs = build_hs_client_hello(0x11ED, &[(0x0015, &pad)]);
        assert!(hs.len() > 16_384 && hs.len() < MAX_REASSEMBLED_HANDSHAKE_LEN);

        // Split across 2 records (10 KiB + rest) -> ALLOW
        let wire_2 = fragment_as_tls_records(&hs, &[10_000, hs.len() - 10_000]);
        let (mut r2, _w2) = stream_pair_writing(&wire_2);
        let (raw2, got2) = read_tls_handshake_message_deadline(&mut r2, Instant::now() + IO_TIMEOUT).unwrap();
        assert_eq!(raw2, wire_2);
        assert_eq!(got2, hs);
        assert_eq!(
            inspect_tls_handshake_message(&got2, true, true, false).verdict,
            FilterVerdict::Allow
        );

        // Split across 3 records (including 2-byte header split) -> ALLOW
        let wire_3 = fragment_as_tls_records(&hs, &[2, 9_000, hs.len() - 9_002]);
        let (mut r3, _w3) = stream_pair_writing(&wire_3);
        let (raw3, got3) = read_tls_handshake_message_deadline(&mut r3, Instant::now() + IO_TIMEOUT).unwrap();
        assert_eq!(raw3, wire_3);
        assert_eq!(got3, hs);

        // Split across 4 records (exact max MAX_HANDSHAKE_FRAGMENTS) -> ALLOW
        let wire_4 = fragment_as_tls_records(&hs, &[4, 5_000, 6_000, hs.len() - 11_004]);
        let (mut r4, _w4) = stream_pair_writing(&wire_4);
        assert!(read_tls_handshake_message_deadline(&mut r4, Instant::now() + IO_TIMEOUT).is_ok());

        // Split across 5 records (> MAX_HANDSHAKE_FRAGMENTS) -> DROP/Err
        let wire_5 = fragment_as_tls_records(&hs, &[4, 1_000, 2_000, 3_000, hs.len() - 6_004]);
        let (mut r5, _w5) = stream_pair_writing(&wire_5);
        assert!(read_tls_handshake_message_deadline(&mut r5, Instant::now() + IO_TIMEOUT).is_err());

        // Excess bytes overshooting 4 + hs_len -> DROP/Err
        let mut hs_smug = hs.clone();
        hs_smug.extend_from_slice(&[0xAA, 0xBB]);
        let wire_smug = fragment_as_tls_records(&hs_smug, &[10_000, hs_smug.len() - 10_000]);
        let (mut rs, _ws) = stream_pair_writing(&wire_smug);
        assert!(read_tls_handshake_message_deadline(&mut rs, Instant::now() + IO_TIMEOUT).is_err());

        // > 32 KiB total -> DROP/Err
        let huge_pad = vec![0u8; MAX_REASSEMBLED_HANDSHAKE_LEN];
        let hs_huge = build_hs_client_hello(0x11ED, &[(0x0015, &huge_pad)]);
        let wire_huge = fragment_as_tls_records(&hs_huge, &[12_000, 12_000, hs_huge.len() - 24_000]);
        let (mut rh, _wh) = stream_pair_writing(&wire_huge);
        assert!(read_tls_handshake_message_deadline(&mut rh, Instant::now() + IO_TIMEOUT).is_err());

        // 1 dummy CCS followed by 2-record reassembled ClientHello -> ALLOW & forwards CCS
        let mut ccs_then_ch = DUMMY_CCS_RECORD.to_vec();
        ccs_then_ch.extend_from_slice(&wire_2);
        let (mut r_ccs, _w_ccs) = stream_pair_writing(&ccs_then_ch);
        let sink_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sink_addr = sink_listener.local_addr().unwrap();
        let mut dst_writer = TcpStream::connect(sink_addr).unwrap();
        let (mut dst_reader, _) = sink_listener.accept().unwrap();
        let (raw_ccs_ch, hs_ccs_ch) =
            read_handshake_allowing_one_ccs(&mut r_ccs, &mut dst_writer, Instant::now() + IO_TIMEOUT)
                .unwrap();
        assert_eq!(raw_ccs_ch, wire_2);
        assert_eq!(hs_ccs_ch, hs);
        let mut ccs_got = [0u8; 6];
        dst_reader.read_exact(&mut ccs_got).unwrap();
        assert_eq!(ccs_got, DUMMY_CCS_RECORD);
    }

    #[test]
    fn handle_tls_client_enforces_pqc_ech_0rtt_smuggling_and_fragmentation() {
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let sh = build_hs_server_hello(0x11ED);
        let sh_wire = fragment_as_tls_records(&sh, &[sh.len()]);
        let srv_handle = thread::spawn(move || {
            if let Ok((mut s, _)) = up_listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut ch_buf = vec![0u8; 20_000];
                let _ = s.read(&mut ch_buf);
                let _ = s.write_all(&sh_wire);
                let _ = s.write_all(b"\x17\x03\x03\x00\x04PING");
                let _ = s.shutdown(Shutdown::Write);
                // Drain the rest of the ClientHello until the proxy closes: dropping a socket with
                // unread bytes sends a TCP RST that can race the proxy's ServerHello read.
                let _ = io::copy(&mut s, &mut io::sink());
            }
        });

        let cfg = Config {
            tls_listen: None,
            tls_upstream: None,
            ike_listen: None,
            ike_upstream: None,
            quic_block_listen: None,
            health_listen: None,
            require_hybrid_pqc: true,
            strict_client_groups: true,
            ppk_mandatory: true,
            allow_ech: false,
        };
        let metrics = Arc::new(Metrics::new());

        // 1. Valid fragmented 2-record SecP384r1MLKEM1024 ClientHello -> ALLOW end-to-end
        let pad = vec![0x00u8; 17_000];
        let ch_ok = build_hs_client_hello(0x11ED, &[(0x0015, &pad)]);
        let ch_ok_wire = fragment_as_tls_records(&ch_ok, &[9_000, ch_ok.len() - 9_000]);
        let fe_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fe_addr = fe_listener.local_addr().unwrap();
        let c_thread = thread::spawn(move || {
            let mut c = TcpStream::connect(fe_addr).unwrap();
            c.write_all(&ch_ok_wire).unwrap();
            let mut resp = Vec::new();
            let _ = c.read_to_end(&mut resp);
            resp
        });
        let (fe_stream, peer) = fe_listener.accept().unwrap();
        handle_tls_client(fe_stream, peer, up_addr, &cfg, Arc::clone(&metrics));
        let got_resp = c_thread.join().unwrap();
        assert!(got_resp.ends_with(b"PING"));
        assert_eq!(metrics.tls_allowed.load(Ordering::Relaxed), 1);
        let _ = srv_handle.join();

        // 2. Smuggled early client bytes after ClientHello -> Barrier #1 DROP
        let mut ch_smug = fragment_as_tls_records(&build_hs_client_hello(0x11ED, &[]), &[1_000]);
        ch_smug.extend_from_slice(b"\x17\x03\x03\x00\x05SMUGG");
        let (s_smug, _keep) = stream_pair_writing(&ch_smug);
        handle_tls_client(s_smug, up_addr, up_addr, &cfg, Arc::clone(&metrics));
        assert_eq!(metrics.tls_dropped.load(Ordering::Relaxed), 1);

        // 3. ECH (0xFE0D) & 0-RTT early_data (0x002A) -> DROP
        let ch_ech = fragment_as_tls_records(
            &build_hs_client_hello(0x11ED, &[(TLS_EXT_ENCRYPTED_CLIENT_HELLO, &[1, 2])]),
            &[1_000],
        );
        let (s_ech, _k1) = stream_pair_writing(&ch_ech);
        handle_tls_client(s_ech, up_addr, up_addr, &cfg, Arc::clone(&metrics));
        assert_eq!(metrics.tls_dropped.load(Ordering::Relaxed), 2);

        let ch_0rtt = fragment_as_tls_records(
            &build_hs_client_hello(0x11ED, &[(TLS_EXT_EARLY_DATA, &[])]),
            &[1_000],
        );
        let (s_0rtt, _k2) = stream_pair_writing(&ch_0rtt);
        handle_tls_client(s_0rtt, up_addr, up_addr, &cfg, Arc::clone(&metrics));
        assert_eq!(metrics.tls_dropped.load(Ordering::Relaxed), 3);

        // 4. Barrier #2: delayed client smuggling bytes arriving AFTER CH & BEFORE ServerHello write -> DROP
        let up_b2_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_b2_addr = up_b2_listener.local_addr().unwrap();
        let sh2_wire = fragment_as_tls_records(&build_hs_server_hello(0x11ED), &[1_000]);
        let (tx_ready, rx_ready) = std::sync::mpsc::channel::<()>();
        let b2_srv = thread::spawn(move || {
            let (mut s, _) = up_b2_listener.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf);
            // Wait until client sends delayed early bytes before returning ServerHello
            let _ = rx_ready.recv();
            let _ = s.write_all(&sh2_wire);
            let _ = s.shutdown(Shutdown::Write);
        });
        let ch_b2_wire = fragment_as_tls_records(&build_hs_client_hello(0x11ED, &[]), &[1_000]);
        let fe_b2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let fe_b2_addr = fe_b2.local_addr().unwrap();
        let b2_cli = thread::spawn(move || {
            let mut c = TcpStream::connect(fe_b2_addr).unwrap();
            c.write_all(&ch_b2_wire).unwrap();
            thread::sleep(Duration::from_millis(40));
            // Smuggle early app-data BEFORE ServerHello was ever sent back!
            let _ = c.write_all(b"\x17\x03\x03\x00\x05EARLY");
            let _ = tx_ready.send(());
            let mut resp = Vec::new();
            let _ = c.read_to_end(&mut resp);
            resp
        });
        let (fe_b2_stream, b2_peer) = fe_b2.accept().unwrap();
        handle_tls_client(fe_b2_stream, b2_peer, up_b2_addr, &cfg, Arc::clone(&metrics));
        let b2_resp = b2_cli.join().unwrap();
        assert!(b2_resp.is_empty(), "ServerHello must NOT be written to smuggling client");
        assert_eq!(metrics.tls_dropped.load(Ordering::Relaxed), 4);
        let _ = b2_srv.join();
    }
}
"""


def generate_wave3_patch_kit(out_dir: Path) -> Dict[str, Any]:
    """Write all Wave 3 RunuX Rust #[no_std] kernel modules, firewall daemon & specs to out_dir."""
    rk = out_dir / "runux_kernel"
    (rk / "src" / "bin").mkdir(parents=True, exist_ok=True)
    files_map = {
        "runux_kernel/Cargo.toml": RUNUX_CARGO_TOML,
        "runux_kernel/src/lib.rs": RUNUX_LIB_RS,
        "runux_kernel/src/pp26_4956_ebpf_guard.rs": RUNUX_EBPF_GUARD_RS,
        "runux_kernel/src/esp_rfc8784_ppk.rs": RUNUX_ESP_PPK_RS,
        "runux_kernel/src/bin/runux_crypto_fw.rs": RUNUX_FIREWALL_BIN_RS,
        "runux_kernel/policy_manifest.json": json.dumps(
            {
                "schema": "socrateai.runux_pp26_4956_policy/v3",
                "epistemic_basis": {
                    "tls_groups": "OFFICIAL_POLICY (NSA PP-26-4956 Action 6, IETF RFC 8446, RFC 8701, RFC 10024)",
                    "ikev2_ppk": "OFFICIAL_POLICY (NSA PP-26-4956 Action 2, IETF RFC 7296, RFC 8784, RFC 4303)",
                    "reconciliation_proof": "VERIFIED_MATH (lean/GolayLeechReconciliation.lean)",
                },
                "rust_crate_properties": {
                    "no_std_lib": True,
                    "forbid_unsafe_code": True,
                    "firewall_daemon_binary": "runux-crypto-fw (L4/L5 zero-termination TLS 1.3 + IKEv2 proxy + /metrics)",
                    "ppk_length_range_bytes": [MIN_PPK_LEN, MAX_PPK_LEN],
                    "constant_time_compare": "ct_eq wired into PpkSecret::verify_ppk_id",
                    "drop_zeroize": "AtomicU8 Ordering::SeqCst + compiler_fence(SeqCst) on PpkSecret & EspChildSa",
                    "reserved_spi_rejected": "spi < 256 (RFC 4303 §2.1)",
                    "host_toolchain_verified": "rustc 1.100.1 / cargo 1.100.1 (x86_64-unknown-linux-gnu)",
                },
                "tls_allowed_groups_strict_interim": [TLS_GROUP_NAMES[g] for g in sorted(TLS_PP26_4956_ALLOWED_GROUPS)],
                "tls_forbidden_legacy_groups": [TLS_GROUP_NAMES[g] for g in sorted(TLS_FORBIDDEN_LEGACY_GROUPS)],
                "ike_allowed_dh_groups": sorted(IKE_PP26_4956_ALLOWED_DH_GROUPS),
                "ike_forbidden_dh_groups": sorted(IKE_FORBIDDEN_DH_GROUPS),
                "rfc8784_notify_types": {
                    "USE_PPK": RFC8784_NOTIFY_USE_PPK,
                    "PPK_IDENTITY": RFC8784_NOTIFY_PPK_IDENTITY,
                    "NO_PPK_AUTH": RFC8784_NOTIFY_NO_PPK_AUTH,
                },
            },
            indent=2,
        )
        + "\n",
    }

    written: List[str] = []
    for rel, content in files_map.items():
        p = out_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        written.append(rel)

    manifest = {
        "kit_version": "0.3.0-wave3",
        "scope": "Wave 3 RunuX Rust #[no_std] eBPF PP-26-4956 Filter, ESP RFC 8784 PPK Mixer & E_8/Golay Bounds",
        "file_count": len(written),
        "files": sorted(written),
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest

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

# Hybrid (ECDHE + ML-KEM) groups, pure ML-KEM groups, and their union. The union is what
# `require_hybrid_pqc=True` accepts: both provide a post-quantum key exchange, but only the
# first set is a hybrid. (Earlier releases named the union `TLS_HYBRID_PQC_GROUPS`; that name is
# kept as a deprecated alias of `TLS_PQ_OR_HYBRID_GROUPS`.)
TLS_HYBRID_GROUPS = {0x11EB, 0x11EC, 0x11ED}
TLS_PURE_MLKEM_GROUPS = {0x0201, 0x0202}
TLS_PQ_OR_HYBRID_GROUPS = TLS_HYBRID_GROUPS | TLS_PURE_MLKEM_GROUPS
TLS_HYBRID_PQC_GROUPS = TLS_PQ_OR_HYBRID_GROUPS  # deprecated alias (contains pure ML-KEM)
TLS_PP26_4956_ALLOWED_GROUPS = {0x0018, 0x0019} | TLS_PQ_OR_HYBRID_GROUPS
# Groups below the policy floor. When a client merely *offers* them they are logged as
# observations; they cause a drop only if the server selects them, or under `strict_client_groups`.
TLS_FORBIDDEN_LEGACY_GROUPS = {0x0013, 0x0015, 0x0100}  # P-192, P-224, ffdhe2048

# RFC 8446 §4.2.8 / RFC 7919 / FIPS 203 key_share key_exchange lengths per NamedGroup:
# (ClientHello share, ServerHello share). Unknown groups are not length-checked.
TLS_KEY_SHARE_LENGTHS: Dict[int, Tuple[int, int]] = {
    0x0017: (65, 65),       # secp256r1 uncompressed point
    0x0018: (97, 97),       # secp384r1
    0x0019: (133, 133),     # secp521r1
    0x001D: (32, 32),       # x25519
    0x001E: (56, 56),       # x448
    0x0100: (256, 256),     # ffdhe2048
    0x0101: (384, 384),     # ffdhe3072
    0x0102: (512, 512),     # ffdhe4096
    0x0103: (768, 768),     # ffdhe6144
    0x0104: (1024, 1024),   # ffdhe8192
    0x0201: (1184, 1088),   # MLKEM768: encapsulation key / ciphertext
    0x0202: (1568, 1568),   # MLKEM1024
    0x11EB: (1249, 1153),   # SecP256r1MLKEM768: 65 + 1184 / 65 + 1088
    0x11EC: (1216, 1120),   # X25519MLKEM768: 1184 + 32 / 1088 + 32
    0x11ED: (1665, 1665),   # SecP384r1MLKEM1024: 97 + 1568 / 97 + 1568
}
TLS_MAX_LEGACY_SESSION_ID_LEN = 32  # RFC 8446 §4.1.2

# Modern PFS / AEAD cipher suites (separated strictly by TLS 1.3 vs TLS 1.2 per RFC 8446 §4.1.3)
TLS13_CIPHERS = {0x1301, 0x1302, 0x1303}  # TLS 1.3 AES-128/256-GCM, ChaCha20-Poly1305
TLS12_PFS_CIPHERS = {
    0xC02B, 0xC02C, 0xC02F, 0xC030,  # TLS 1.2 ECDHE-ECDSA/RSA AES-GCM
    0xCCA8, 0xCCA9,  # TLS 1.2 ECDHE-RSA/ECDSA ChaCha20-Poly1305
}
TLS_MODERN_PFS_CIPHERS = TLS13_CIPHERS | TLS12_PFS_CIPHERS
# Finite-field DHE suites below 0x0100: forward-secret (ephemeral DH), but not in the modern AEAD
# allowlist above. Offered DHE suites are logged; they are never reported as "non-PFS".
TLS_DHE_PFS_CIPHERS = {0x0033, 0x0039, 0x0067, 0x006B, 0x009E, 0x009F}
TLS_SCSV_RENEGOTIATION = 0x00FF  # RFC 5746 signalling value, not a real suite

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
IKE_PAYLOAD_VENDOR_ID = 43
IKE_PAYLOAD_SK = 46  # RFC 7296 §3.14 Encrypted and Authenticated payload
IKE_PAYLOAD_SKF = 53  # RFC 7383 Encrypted and Authenticated Fragment payload

IKE_EXCHANGE_CREATE_CHILD_SA = 36
IKE_EXCHANGE_INFORMATIONAL = 37
IKE_EXCHANGE_INTERMEDIATE = 43  # RFC 9242
IKE_EXCHANGE_FOLLOWUP_KE = 44  # RFC 9370
IKE_EXCHANGE_NAMES = {
    34: "IKE_SA_INIT",
    35: "IKE_AUTH",
    36: "CREATE_CHILD_SA",
    37: "INFORMATIONAL",
    43: "IKE_INTERMEDIATE",
    44: "IKE_FOLLOWUP_KE",
}
# Exchanges whose only outer payload is SK/SKF (rekey, DPD/delete, RFC 9370 additional key exchanges)
IKE_ENCRYPTED_EXCHANGES = {35, 36, 37, 43, 44}
IKE_FLAG_RESPONSE = 0x20
IKE_NOTIFY_INVALID_KE_PAYLOAD = 17
IKE_NOTIFY_COOKIE = 16390
IKE_NON_ESP_MARKER = b"\x00\x00\x00\x00"  # RFC 3948 §2.2 / RFC 7296 §2.23 (UDP/4500)

IKE_TRANSFORM_TYPE_KE = 4
IKE_TRANSFORM_TYPES_ADDKE = set(range(6, 13))  # RFC 9370 ADDKE1..ADDKE7
IKE_MLKEM_768 = 36
IKE_MLKEM_1024 = 37
# RFC 9370 additional key exchanges must be ML-KEM-768/1024; NONE (0) marks the ADDKE as optional
IKE_ADDKE_ALLOWED_IDS = {0, IKE_MLKEM_768, IKE_MLKEM_1024}

RFC8784_NOTIFY_USE_PPK = 16435
RFC8784_NOTIFY_PPK_IDENTITY = 16436
RFC8784_NOTIFY_NO_PPK_AUTH = 16437
RFC8784_PPK_ID_OPAQUE = 1
RFC8784_PPK_ID_FIXED = 2

# NSA PP-26-4956 Action 2 + legacy ECC/DH groups outside P-384/P-521/MODP>=4096
IKE_FORBIDDEN_DH_GROUPS = {1, 2, 5, 14, 15, 19, 22, 23, 24, 25, 26, 27, 28, 31}
IKE_PP26_4956_ALLOWED_DH_GROUPS = {16, 17, 18, 20, 21}  # MODP-4096/6144/8192, ECP-384, ECP-521

MAX_TLS_EXTENSIONS = 64
MAX_TLS_KEY_SHARES = 16  # bound on ClientHello KeyShareEntry count (real clients send <= 4)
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
            # Use the RFC-correct key_exchange length for the group (32 bytes for unknown groups)
            lens = TLS_KEY_SHARE_LENGTHS.get(key_share_group, (32, 32))
            dummy_key = b"\x42" * (lens[0] if handshake_type == 1 else lens[1])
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


def _tls_group_name(group: int) -> str:
    return TLS_GROUP_NAMES.get(group, hex(group))


def inspect_tls_handshake_pp26_4956(
    record: bytes,
    require_hybrid_pqc: bool = True,
    strict_client_groups: bool = False,
    allow_ech: bool = True,
    strict_client_ciphers: bool = False,
) -> Dict[str, Any]:
    """RunuX eBPF wire inspector enforcing NSA PP-26-4956 Action 6 on TLS handshakes.

    Decision model (matching Rust `pp26_4956_ebpf_guard::inspect_tls_handshake_message` 1-to-1):
    - The policy decision is taken on the **server's selection**: a ServerHello must select TLS 1.3,
      a TLS 1.3 cipher suite and an allowlisted group (`require_hybrid_pqc=True`: hybrid or pure
      ML-KEM only; `False`: also P-384/P-521). That message is in the clear even when ECH is used.
    - A ClientHello is dropped only when it is malformed, offers no allowlisted group or cipher
      suite, or uses forbidden versions / 0-RTT. Legacy groups (P-192, P-224, ffdhe2048) and
      legacy cipher suites (< 0x0100, including forward-secret DHE suites) that a client merely
      *offers* are reported under `observations` and logged, not dropped, unless the explicit
      lab options `strict_client_groups=True` / `strict_client_ciphers=True` are set.
    - ECH (`0xFE0D`) is allowed by default (`allow_ech=True`; Chrome sends GREASE ECH); pass
      `allow_ech=False` to block it. 0-RTT `early_data` (`0x002A`) and duplicate extensions
      (RFC 8446 §4.2) are always dropped.
    - Structural checks: bounded multi-record reassembly (1..=4 records, <= 32 KiB) with exact
      single-handshake framing, `legacy_session_id` <= 32 bytes, per-group key_share lengths
      (`TLS_KEY_SHARE_LENGTHS`), and every ClientHello key_share group listed in supported_groups.
    """
    allowed_set = TLS_PQ_OR_HYBRID_GROUPS if require_hybrid_pqc else TLS_PP26_4956_ALLOWED_GROUPS
    observations: Dict[str, Any] = {}

    def drop(reason: str, **extra: Any) -> Dict[str, Any]:
        out: Dict[str, Any] = {"action": "DROP", "reason": reason, "protocol": "tls"}
        out.update(extra)
        if observations:
            out["observations"] = dict(observations)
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
    # RFC 8446 §4.1.2: legacy_session_id (and its ServerHello echo) is at most 32 bytes
    if sid_len > TLS_MAX_LEGACY_SESSION_ID_LEN:
        return drop("MALFORMED_SESSION_ID_LENGTH", session_id_length=sid_len)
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
    key_shares: List[Tuple[int, int]] = []  # (group, key_exchange length; 0 for HRR)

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

        # 0-RTT early_data is always dropped (replayable, uninspected application data)
        if ext_type == TLS_EXT_EARLY_DATA:
            return drop("FORBIDDEN_EARLY_DATA_0RTT", extension_type=hex(ext_type))
        if ext_type == TLS_EXT_ENCRYPTED_CLIENT_HELLO:
            observations["ech_present"] = True
            if not allow_ech:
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
                    if len(key_shares) >= MAX_TLS_KEY_SHARES:
                        return drop("EXCESSIVE_KEY_SHARES")
                    key_shares.append((grp, klen))
            elif is_hrr:
                # RFC 8446 §4.2.8: HelloRetryRequest key_share is exactly 2 bytes (selected_group)
                if len(ext_data) != 2:
                    return drop("MALFORMED_HRR_KEY_SHARE")
                key_shares.append((struct.unpack_from("!H", ext_data, 0)[0], 0))
            else:
                if len(ext_data) < 5:
                    return drop("MALFORMED_SERVER_KEY_SHARE")
                grp, klen = struct.unpack_from("!HH", ext_data, 0)
                if klen == 0 or 4 + klen != len(ext_data):
                    return drop("TRUNCATED_SERVER_KEY_SHARE")
                key_shares.append((grp, klen))

    key_share_groups = [g for g, _ in key_shares]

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
        if len(key_shares) != 1:
            return drop("SERVER_HELLO_MISSING_KEY_SHARE")
        selected, sel_len = key_shares[0]
        if is_tls_grease(selected) or selected not in allowed_set:
            return drop(
                "PP26_4956_DISALLOWED_SERVER_GROUP",
                selected_group=_tls_group_name(selected),
            )
        if not is_hrr and selected in TLS_KEY_SHARE_LENGTHS and sel_len != TLS_KEY_SHARE_LENGTHS[selected][1]:
            return drop(
                "INVALID_KEY_SHARE_LENGTH",
                group=_tls_group_name(selected),
                key_share_length=sel_len,
                expected_length=TLS_KEY_SHARE_LENGTHS[selected][1],
            )
        return {
            "action": "ALLOW",
            "protocol": "tls",
            "handshake_type": "HelloRetryRequest" if is_hrr else "ServerHello",
            "selected_group": _tls_group_name(selected),
            "hybrid_pqc": selected in TLS_HYBRID_GROUPS,
            "pq_key_exchange": selected in TLS_PQ_OR_HYBRID_GROUPS,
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
    # Suites below 0x0100 (static RSA, DHE, legacy CBC) are observations, not drop reasons:
    # the ServerHello check above decides on the suite the server actually selects.
    legacy_ciphers = [c for c in non_grease_ciphers if c < 0x0100 and c != TLS_SCSV_RENEGOTIATION]
    if legacy_ciphers:
        observations["legacy_cipher_suites_offered"] = [hex(c) for c in legacy_ciphers]
        dhe = [c for c in legacy_ciphers if c in TLS_DHE_PFS_CIPHERS]
        if dhe:
            observations["dhe_cipher_suites_offered"] = [hex(c) for c in dhe]
    if not non_grease_ciphers:
        return drop("NO_ALLOWLISTED_CIPHER_SUITE")
    if strict_client_ciphers and legacy_ciphers:
        return drop(
            "STRICT_LEGACY_CIPHER_SUITE_OFFERED",
            legacy_cipher_suites=[hex(c) for c in legacy_ciphers],
            forward_secret_dhe_suites=[hex(c) for c in legacy_ciphers if c in TLS_DHE_PFS_CIPHERS],
        )
    if require_hybrid_pqc or (client_offers_tls13 and not client_offers_tls12):
        if not (set(non_grease_ciphers) & TLS13_CIPHERS):
            return drop("NO_ALLOWLISTED_CIPHER_SUITE")
    elif client_offers_tls12 and not client_offers_tls13:
        if not (set(non_grease_ciphers) & TLS12_PFS_CIPHERS):
            return drop("NO_ALLOWLISTED_CIPHER_SUITE")
    else:
        if not (set(non_grease_ciphers) & TLS_MODERN_PFS_CIPHERS):
            return drop("NO_ALLOWLISTED_CIPHER_SUITE")

    # ClientHello group validation (ignoring GREASE NamedGroups)
    ng_supported = [g for g in supported_groups if not is_tls_grease(g)]
    ng_key_shares = [(g, kl) for g, kl in key_shares if not is_tls_grease(g)]
    ng_key_share_groups = [g for g, _ in ng_key_shares]
    all_client_groups = set(ng_supported) | set(ng_key_share_groups)

    observations["hybrid_offered"] = bool(set(ng_supported) & TLS_HYBRID_GROUPS)
    observations["pq_or_hybrid_offered"] = bool(set(ng_supported) & TLS_PQ_OR_HYBRID_GROUPS)
    legacy_groups = sorted(all_client_groups & TLS_FORBIDDEN_LEGACY_GROUPS)
    if legacy_groups:
        observations["legacy_groups_offered"] = [_tls_group_name(g) for g in legacy_groups]

    if not ng_supported:
        return drop("CLIENT_HELLO_MISSING_SUPPORTED_GROUPS")
    for grp, klen in ng_key_shares:
        if grp in TLS_KEY_SHARE_LENGTHS and klen != TLS_KEY_SHARE_LENGTHS[grp][0]:
            return drop(
                "INVALID_KEY_SHARE_LENGTH",
                group=_tls_group_name(grp),
                key_share_length=klen,
                expected_length=TLS_KEY_SHARE_LENGTHS[grp][0],
            )
    # RFC 8446 §4.2.8: each KeyShareEntry MUST correspond to a group offered in supported_groups
    unlisted = sorted(set(ng_key_share_groups) - set(ng_supported))
    if unlisted:
        return drop(
            "KEY_SHARE_GROUP_NOT_IN_SUPPORTED_GROUPS",
            key_share_groups=[_tls_group_name(g) for g in unlisted],
        )
    if strict_client_groups:
        disallowed = sorted(g for g in all_client_groups if g not in allowed_set)
        if disallowed:
            return drop(
                "PP26_4956_STRICT_DISALLOWED_CLIENT_GROUP",
                disallowed_groups=[_tls_group_name(g) for g in disallowed],
            )
    allowed_offered = sorted(set(ng_supported) & allowed_set)
    if not allowed_offered:
        return drop(
            "PP26_4956_NO_ALLOWLISTED_GROUP",
            offered_groups=[_tls_group_name(g) for g in ng_supported],
        )
    if ng_key_share_groups and not (set(ng_key_share_groups) & allowed_set):
        # Not a drop: the server can answer with a HelloRetryRequest for an allowlisted group,
        # and the ServerHello / HRR selection is policed.
        observations["key_share_requires_hrr"] = True
    return {
        "action": "ALLOW",
        "protocol": "tls",
        "handshake_type": "ClientHello",
        "allowlisted_groups": [_tls_group_name(g) for g in allowed_offered],
        "hybrid_pqc_offered": observations["hybrid_offered"],
        "pq_or_hybrid_offered": observations["pq_or_hybrid_offered"],
        "observations": dict(observations),
    }


def apply_firewall_mode(decision: Dict[str, Any], mode: str = "monitor") -> Dict[str, Any]:
    """Map an inspector decision to a firewall action (parity with Rust `runux_crypto_fw::mode_action`).

    - `mode="enforce"`: DROP decisions are dropped (`firewall_action="DROP"`).
    - `mode="monitor"`: DROP decisions are logged as `would_drop` and forwarded (`FORWARD`).
    ALLOW decisions are always forwarded.
    """
    if mode not in ("monitor", "enforce"):
        raise ValueError("mode must be 'monitor' or 'enforce'")
    out = dict(decision)
    if decision.get("action") == "ALLOW":
        out["firewall_action"] = "FORWARD"
        out["log_verdict"] = "ALLOW"
    elif mode == "enforce":
        out["firewall_action"] = "DROP"
        out["log_verdict"] = "DROP"
    else:
        out["firewall_action"] = "FORWARD"
        out["log_verdict"] = "WOULD_DROP"
    return out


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

    Matches Rust `pp26_4956_ebpf_guard::inspect_ikev2_packet` 1-to-1.

    - IKE_SA_INIT (34) request or full response: exact lengths, >=1 SA proposal with >=1 KE
      (transform type 4) transform, every type-4 transform and the KE payload in the
      PP-26-4956 allowlist ({16,17,18,20,21}), every RFC 9370 ADDKE transform (types 6..12) in the
      ML-KEM allowlist ({NONE=0, ML-KEM-768=36, ML-KEM-1024=37}), and N(USE_PPK)=16435 when
      `ppk_mandatory=True`.
    - IKE_SA_INIT notify-only responder replies (Response flag set, only Notify / Vendor ID
      payloads): N(INVALID_KE_PAYLOAD)=17 naming an allowlisted group, or N(COOKIE)=16390 with
      1..64 bytes of data (RFC 7296 §1.2, §2.6, §2.7).
    - IKE_AUTH (35), CREATE_CHILD_SA (36), INFORMATIONAL (37), IKE_INTERMEDIATE (43, RFC 9242) and
      IKE_FOLLOWUP_KE (44, RFC 9370): the sole outer payload must be SK (46) or an RFC 7383 SKF (53)
      fragment, as the final payload with non-empty ciphertext. The wire filter cannot decrypt;
      inner PPK checks run post-decrypt via `inspect_ikev2_decrypted_auth_payloads()`.
    - UDP/4500 datagrams carry a 4-byte non-ESP marker: use `inspect_ikev2_udp_encap_pp26_4956()`.
    """
    def drop(reason: str, **extra: Any) -> Dict[str, Any]:
        out: Dict[str, Any] = {"action": "DROP", "reason": reason, "protocol": "ikev2"}
        out.update(extra)
        return out

    if len(packet) < 28:
        return drop("TRUNCATED_IKEV2_HEADER")
    _spii, _spir, next_p, version, exch, flags, _msg_id, total_len = struct.unpack_from("!8s8sBBBBII", packet, 0)
    if version != 0x20:
        return drop("NOT_IKEV2_VERSION", version=hex(version))
    # Exact framing: reject both truncation AND trailing unparsed garbage
    if total_len < 28 or total_len != len(packet):
        return drop("MALFORMED_IKEV2_LENGTH")

    sa_count = 0
    sa_dh_groups: List[int] = []
    addke_ids: List[int] = []
    ke_dh_groups: List[int] = []
    notifies: List[Tuple[int, bytes]] = []
    saw_sk = False
    saw_skf = False
    saw_other_payload = False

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

        if cur_p == IKE_PAYLOAD_SKF:
            # RFC 7383 §2.5: Fragment Number (2) | Total Fragments (2) | IV | ciphertext | ICV
            if pos != total_len or len(pdata) < 4 + 16:
                return drop("MALFORMED_SKF_FRAGMENT")
            frag_num, frag_total = struct.unpack_from("!HH", pdata, 0)
            if frag_num == 0 or frag_total == 0 or frag_num > frag_total:
                return drop("MALFORMED_SKF_FRAGMENT")
            # Only the first fragment names the first inner payload; the others MUST carry 0
            if frag_num != 1 and nxt != IKE_PAYLOAD_NONE:
                return drop("MALFORMED_SKF_FRAGMENT")
            saw_skf = True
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
            if ntype in (IKE_NOTIFY_INVALID_KE_PAYLOAD, IKE_NOTIFY_COOKIE) and (proto_id != 0 or spi_sz != 0):
                return drop("MALFORMED_NOTIFY_PAYLOAD")
            notifies.append((ntype, pdata[4 + spi_sz :] if 4 + spi_sz <= len(pdata) else b""))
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
                    if ttype == IKE_TRANSFORM_TYPE_KE:
                        prop_dh_count += 1
                        sa_dh_groups.append(tid)
                    elif ttype in IKE_TRANSFORM_TYPES_ADDKE:
                        addke_ids.append(tid)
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
        elif cur_p != IKE_PAYLOAD_VENDOR_ID:
            saw_other_payload = True
        cur_p = nxt

    if pos != total_len:
        return drop("TRAILING_UNPARSED_IKE_BYTES")

    notify_types = [n for n, _ in notifies]

    if exch == IKE_EXCHANGE_SA_INIT:
        if saw_sk or saw_skf:
            return drop("UNEXPECTED_SK_IN_SA_INIT")
        if (
            sa_count == 0
            and not ke_dh_groups
            and not saw_other_payload
            and flags & IKE_FLAG_RESPONSE
            and (IKE_NOTIFY_INVALID_KE_PAYLOAD in notify_types or IKE_NOTIFY_COOKIE in notify_types)
        ):
            # Responder notify-only reply: N(INVALID_KE_PAYLOAD) or N(COOKIE)
            for ntype, ndata in notifies:
                if ntype == IKE_NOTIFY_INVALID_KE_PAYLOAD:
                    if len(ndata) != 2:
                        return drop("MALFORMED_INVALID_KE_PAYLOAD_NOTIFY")
                    wanted = struct.unpack_from("!H", ndata, 0)[0]
                    # The responder's requested group is its selection: police it like a KE payload
                    if wanted not in IKE_PP26_4956_ALLOWED_DH_GROUPS:
                        return drop("PP26_4956_DISALLOWED_DH_GROUP", disallowed_dh_groups=[wanted])
                elif ntype == IKE_NOTIFY_COOKIE:
                    if not 1 <= len(ndata) <= 64:
                        return drop("MALFORMED_COOKIE_NOTIFY")
            return {
                "action": "ALLOW",
                "protocol": "ikev2",
                "exchange": "IKE_SA_INIT",
                "notify_only_response": True,
                "notify_types": notify_types,
            }
        if sa_count == 0 or not sa_dh_groups or not ke_dh_groups:
            return drop("MISSING_SA_OR_KE_PAYLOAD")
        all_dh = set(sa_dh_groups) | set(ke_dh_groups)
        forbidden = sorted(all_dh & IKE_FORBIDDEN_DH_GROUPS)
        if forbidden:
            return drop("PP26_4956_ACTION2_FORBIDDEN_DH_GROUP", forbidden_dh_groups=forbidden)
        disallowed = sorted(g for g in all_dh if g not in IKE_PP26_4956_ALLOWED_DH_GROUPS)
        if disallowed:
            return drop("PP26_4956_DISALLOWED_DH_GROUP", disallowed_dh_groups=disallowed)
        bad_addke = sorted(set(t for t in addke_ids if t not in IKE_ADDKE_ALLOWED_IDS))
        if bad_addke:
            return drop("PP26_4956_DISALLOWED_ADDKE_TRANSFORM", disallowed_addke_ids=bad_addke)
        if ppk_mandatory and RFC8784_NOTIFY_USE_PPK not in notify_types:
            return drop("RFC8784_MISSING_USE_PPK_NOTIFY")
        return {
            "action": "ALLOW",
            "protocol": "ikev2",
            "exchange": "IKE_SA_INIT",
            "sa_dh_groups": sa_dh_groups,
            "ke_dh_groups": ke_dh_groups,
            "addke_transform_ids": addke_ids,
            "use_ppk_negotiated": RFC8784_NOTIFY_USE_PPK in notify_types,
        }

    if exch in IKE_ENCRYPTED_EXCHANGES:
        # RFC 7296 §1.2 / §3.14, RFC 7383: SK (46) or SKF (53) MUST be the sole outer payload (pcount == 1)
        if not (saw_sk or saw_skf) or pcount != 1:
            if exch == IKE_EXCHANGE_AUTH:
                return drop("IKE_AUTH_MUST_BE_SOLE_SK_PAYLOAD")
            return drop("ENCRYPTED_EXCHANGE_MUST_BE_SOLE_SK_PAYLOAD", exchange_type=exch)
        return {
            "action": "ALLOW",
            "protocol": "ikev2",
            "exchange": IKE_EXCHANGE_NAMES[exch],
            "sk_encrypted_framing_valid": True,
            "sk_fragmented": saw_skf,
            "post_decrypt_ppk_check_required": ppk_mandatory and exch == IKE_EXCHANGE_AUTH,
        }

    return drop("UNSUPPORTED_IKE_EXCHANGE", exchange_type=exch)


def strip_ike_non_esp_marker(datagram: bytes) -> Tuple[str, bytes]:
    """Classify a UDP/4500 datagram (RFC 3948 §2.2, RFC 7296 §2.23); parity with Rust `strip_non_esp_marker`.

    Returns `("ike", message_without_marker)`, `("esp", datagram)`, `("nat_keepalive", b"")` or
    `("malformed", b"")`.
    """
    if len(datagram) == 1 and datagram[0] == 0xFF:
        return "nat_keepalive", b""
    if len(datagram) < 4:
        return "malformed", b""
    if datagram[:4] == IKE_NON_ESP_MARKER:
        return "ike", datagram[4:]
    return "esp", datagram


def inspect_ikev2_udp_encap_pp26_4956(datagram: bytes, ppk_mandatory: bool = True) -> Dict[str, Any]:
    """Inspect a UDP/4500 datagram: strip the 4-byte non-ESP marker, then run `inspect_ikev2_pp26_4956`.

    ESP-in-UDP and NAT keepalives are not IKE messages and are not relayed by this IKE proxy.
    """
    kind, msg = strip_ike_non_esp_marker(datagram)
    if kind == "ike":
        res = inspect_ikev2_pp26_4956(msg, ppk_mandatory=ppk_mandatory)
        res["non_esp_marker_stripped"] = True
        return res
    if kind == "esp":
        return {"action": "DROP", "reason": "ESP_IN_UDP_NOT_RELAYED", "protocol": "ikev2"}
    if kind == "nat_keepalive":
        return {"action": "DROP", "reason": "NAT_KEEPALIVE", "protocol": "ikev2"}
    return {"action": "DROP", "reason": "TRUNCATED_IKEV2_HEADER", "protocol": "ikev2"}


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

[[bin]]
name = "runux-pqc-probe"
path = "src/bin/runux_pqc_probe.rs"
"""

RUNUX_LIB_RS = """#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! RunuX Cryptographic Policy & RFC 8784 PPK Guard Crate (`v0.3.0-wave3`).
//!
//! Integrates with `xaviercallens/runux` (`7e60f35`) and `xaviercallens/rust-linux-mini-kernel`:
//! - `runux_kcore`: Verified pure-`core`, zero-alloc, zero-unsafe RunuX primitives (`Bitmap`, `LogRing`, `Queue`, `udp`) + L2/L3/L4 RFC 1071 checksum-verified frame guards.
//! - `fips202`: Pure-`core` NIST FIPS 202 (`Keccak-f[1600]`, `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`).
//! - `mlkem_fips203`: Pure-`core` reference NIST FIPS 203 (`ML-KEM-768`, `ML-KEM-1024`) — Lattice pillar.
//! - `hqc_code_kem`: Pure-`core` HQC parameter registry, toy `n=509` ring FO-KEM & NIST SP 800-227 dual-KEM combiner — Code pillar.
//! - `wots_hash_sig`: Pure-`core` WOTS+ & 2-leaf Merkle tree (`FIPS 205` / `SP 800-208` / `RFC 8391`) — Hash-only pillar.
//! - `chacha20_poly1305`: Pure-`core` RFC 8439 256-bit AEAD (`ChaCha20` + `Poly1305`, exact §2.8.2 KAT).
//! - `pqc_envelope`: RFC 10024 / NIST SP 800-227 hybrid combiner + RFC 8784 PPK + RunuX checksummed envelope.
//! - `pp26_4956_ebpf_guard`: Wire-level TLS 1.3 (incl. HRR) & IKEv2 filter + post-decrypt IKE_AUTH validator.
//! - `esp_rfc8784_ppk`: Fail-closed RFC 8784 PPK keyring (`AtomicU8` SeqCst Drop zeroize), `ct_eq` & ESP SA guard.

pub mod chacha20_poly1305;
pub mod esp_rfc8784_ppk;
pub mod fips202;
pub mod hqc_code_kem;
pub mod mlkem_fips203;
pub mod pp26_4956_ebpf_guard;
pub mod pqc_envelope;
pub mod runux_kcore;
pub mod wots_hash_sig;
"""

RUNUX_EBPF_GUARD_RS = r"""//! RunuX `ebpf_firewall` Extension — NSA PP-26-4956 Action 2/6 & RFC 8784 Wire Filter.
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

    fn hrr_selecting(group: u16) -> Vec<u8> {
        let mut rec = build_hrr([0x13, 0x01], false);
        // build_hrr ends with the key_share extension carrying 0x11EC; swap in `group`
        let n = rec.len();
        rec[n - 2..].copy_from_slice(&group.to_be_bytes());
        rec
    }

    fn as_record(hs: &[u8]) -> Vec<u8> {
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(hs);
        rec
    }

    #[test]
    fn classic_then_hybrid_client_hello_then_hybrid_hrr_is_allowed() {
        // OpenSSL `-groups X25519:X25519MLKEM768`: both groups listed, key share only for X25519.
        let ch = as_record(&ch_with(&[0x001D, 0x11EC], &[(0x001D, 32)], &[0x1301, 0x1302], &[], 32));
        let policy = TlsPolicy::new(true);
        let mut obs = TlsObservations::default();
        assert_eq!(inspect_tls_record_ex(&ch, &policy, &mut obs), FilterDecision::allow());
        assert!(obs.key_share_requires_hrr);
        // Legacy record-level wrapper used by the wire firewall gives the same verdict
        assert_eq!(inspect_tls_handshake(&ch, true, false), FilterDecision::allow());

        // Server answers with an HRR for X25519MLKEM768: allowed, selection recorded
        let hrr_hybrid = hrr_selecting(0x11EC);
        let mut obs_hrr = TlsObservations::default();
        assert_eq!(inspect_tls_record_ex(&hrr_hybrid, &policy, &mut obs_hrr), FilterDecision::allow());
        assert_eq!(obs_hrr.selected_group, 0x11EC);

        // Server selecting the classic group (HRR or ServerHello path) is still dropped
        assert_eq!(
            inspect_tls_handshake(&hrr_selecting(0x001D), true, false),
            FilterDecision::drop(DropReason::DisallowedGroupOrMissingAllowlist)
        );

        // Pure-classic offer (no allowlisted group listed at all) still drops at the ClientHello
        let ch_classic = as_record(&ch_with(&[0x001D], &[(0x001D, 32)], &[0x1301], &[], 32));
        assert_eq!(
            inspect_tls_handshake(&ch_classic, true, false),
            FilterDecision::drop(DropReason::DisallowedGroupOrMissingAllowlist)
        );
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

    #[test]
    fn esp_sa_rejects_all_zero_aead_key() {
        let zero_key = [0u8; 32];
        let res = EspChildSa::install(0x1000, &zero_key, true, XfrmPpkPolicy::RequirePpk256);
        assert!(matches!(res, Err(PpkError::PpkAllZero)));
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
//!     [--mode monitor|enforce] \
//!     [--quic-block-listen 0.0.0.0:8443] \
//!     [--require-hybrid-pqc | --allow-classical-p384-interim] \
//!     [--block-ech] [--no-ppk-mandatory] [--ike-udp-encap] \
//!     [--max-conns N] [--max-conns-per-ip N] [--max-ike-inflight N] \
//!     [--handshake-timeout-secs N] [--idle-timeout-secs N] [--ike-upstream-timeout-ms N] \
//!     [--strict-client-groups] [--strict-client-ciphers]   (lab-only: drop on client *offers*)
//!
//! `--mode monitor` (the default) logs every policy failure as `WOULD_DROP` and forwards the
//! connection or datagram; `--mode enforce` drops it. See `docs/wire-policy.md`.

use runux_pp26_4956_crypto_guard::pp26_4956_ebpf_guard::{
    inspect_ikev2_packet, inspect_ikev2_udp_encap, inspect_quic_packet, inspect_tls_handshake_message_ex,
    is_tls_hybrid_group, is_tls_pq_or_hybrid_group, FilterVerdict, TlsObservations, TlsPolicy,
    MAX_HANDSHAKE_FRAGMENTS, MAX_REASSEMBLED_HANDSHAKE_LEN, TLS_HRR_RANDOM,
};
use runux_pp26_4956_crypto_guard::runux_kcore::{
    AuditEventQueue, TelemetryRing, UPSTREAM_COMMIT as RUNUX_KCORE_COMMIT,
    UPSTREAM_REPO as RUNUX_KCORE_REPO,
};
use std::collections::HashMap;
use std::env;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_TLS_RECORD_LEN: usize = 16_384;
const DEFAULT_MAX_CONCURRENT_CONNS: usize = 256;
const DEFAULT_MAX_CONNS_PER_IP: usize = 32;
const DEFAULT_MAX_IKE_INFLIGHT: usize = 64;
const MAX_HEALTH_CONNS: usize = 8;
const RUNUX_RING_BYTES: usize = 16_384;
const RUNUX_AUDIT_QUEUE_CAP: usize = 256;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_IKE_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(1);
const HEALTH_IO_TIMEOUT: Duration = Duration::from_secs(1);
#[cfg(test)]
const IO_TIMEOUT: Duration = DEFAULT_HANDSHAKE_TIMEOUT;

/// RFC 8446 §D.4 Middlebox Compatibility dummy ChangeCipherSpec record (6 bytes exact).
const DUMMY_CCS_RECORD: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

/// Firewall mode: `Monitor` logs policy failures as `WOULD_DROP` and forwards; `Enforce` drops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Monitor,
    Enforce,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::Monitor => "monitor",
            Mode::Enforce => "enforce",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FwAction {
    Forward,
    Drop,
}

/// Map an inspector verdict to `(action, log verdict)`; parity with Python `apply_firewall_mode`.
fn mode_action(mode: Mode, verdict: FilterVerdict) -> (FwAction, &'static str) {
    match (verdict, mode) {
        (FilterVerdict::Allow, _) => (FwAction::Forward, "ALLOW"),
        (FilterVerdict::Drop, Mode::Enforce) => (FwAction::Drop, "DROP"),
        (FilterVerdict::Drop, Mode::Monitor) => (FwAction::Forward, "WOULD_DROP"),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Config {
    tls_listen: Option<SocketAddr>,
    tls_upstream: Option<SocketAddr>,
    ike_listen: Option<SocketAddr>,
    ike_upstream: Option<SocketAddr>,
    quic_block_listen: Option<SocketAddr>,
    health_listen: Option<SocketAddr>,
    mode: Mode,
    require_hybrid_pqc: bool,
    strict_client_groups: bool,
    strict_client_ciphers: bool,
    ppk_mandatory: bool,
    allow_ech: bool,
    ike_udp_encap: bool,
    max_conns: usize,
    /// 0 disables the per-source-IP cap (e.g. behind an L4 load balancer that hides client IPs).
    max_conns_per_ip: usize,
    max_ike_inflight: usize,
    handshake_timeout: Duration,
    /// `None` disables the relay idle timeout (long-lived connections).
    idle_timeout: Option<Duration>,
    ike_upstream_timeout: Duration,
}

impl Config {
    fn tls_policy(&self) -> TlsPolicy {
        TlsPolicy {
            require_hybrid_pqc: self.require_hybrid_pqc,
            strict_client_groups: self.strict_client_groups,
            strict_client_ciphers: self.strict_client_ciphers,
            allow_ech: self.allow_ech,
        }
    }

    /// ServerHello policy: strict *client-offer* options never apply to the server's selection.
    fn server_tls_policy(&self) -> TlsPolicy {
        TlsPolicy {
            require_hybrid_pqc: self.require_hybrid_pqc,
            strict_client_groups: false,
            strict_client_ciphers: false,
            allow_ech: self.allow_ech,
        }
    }
}

struct Metrics {
    tls_allowed: AtomicU64,
    tls_dropped: AtomicU64,
    tls_would_drop: AtomicU64,
    ike_allowed: AtomicU64,
    ike_dropped: AtomicU64,
    ike_would_drop: AtomicU64,
    quic_dropped: AtomicU64,
    per_ip_rejected: AtomicU64,
    /// ClientHello offer counters (hybrid-offer share = ch_hybrid_offered / ch_inspected).
    ch_inspected: AtomicU64,
    ch_hybrid_offered: AtomicU64,
    ch_pq_or_hybrid_offered: AtomicU64,
    ch_legacy_group_offered: AtomicU64,
    ch_legacy_cipher_offered: AtomicU64,
    ch_ech_present: AtomicU64,
    sh_hybrid_selected: AtomicU64,
    sh_pq_or_hybrid_selected: AtomicU64,
    active_conns: AtomicUsize,
    ike_inflight: AtomicUsize,
    health_conns: AtomicUsize,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    max_tracked_ips: AtomicUsize,
    telemetry_ring: Mutex<TelemetryRing<RUNUX_RING_BYTES>>,
    audit_queue: Mutex<AuditEventQueue<RUNUX_AUDIT_QUEUE_CAP>>,
}

impl Metrics {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_max_tracked_ips(DEFAULT_MAX_CONCURRENT_CONNS)
    }

    fn with_max_tracked_ips(max_tracked_ips: usize) -> Self {
        Self {
            tls_allowed: AtomicU64::new(0),
            tls_dropped: AtomicU64::new(0),
            tls_would_drop: AtomicU64::new(0),
            ike_allowed: AtomicU64::new(0),
            ike_dropped: AtomicU64::new(0),
            ike_would_drop: AtomicU64::new(0),
            quic_dropped: AtomicU64::new(0),
            per_ip_rejected: AtomicU64::new(0),
            ch_inspected: AtomicU64::new(0),
            ch_hybrid_offered: AtomicU64::new(0),
            ch_pq_or_hybrid_offered: AtomicU64::new(0),
            ch_legacy_group_offered: AtomicU64::new(0),
            ch_legacy_cipher_offered: AtomicU64::new(0),
            ch_ech_present: AtomicU64::new(0),
            sh_hybrid_selected: AtomicU64::new(0),
            sh_pq_or_hybrid_selected: AtomicU64::new(0),
            active_conns: AtomicUsize::new(0),
            ike_inflight: AtomicUsize::new(0),
            health_conns: AtomicUsize::new(0),
            per_ip: Mutex::new(HashMap::new()),
            max_tracked_ips: AtomicUsize::new(max_tracked_ips.max(1)),
            telemetry_ring: Mutex::new(TelemetryRing::new()),
            audit_queue: Mutex::new(AuditEventQueue::new()),
        }
    }

    fn record_audit_event(&self, proto: &str, verdict: &str, reason: &str) {
        let proto_code = match proto {
            "tls" => 1u32,
            "ikev2" => 2u32,
            "quic" => 3u32,
            _ => 0u32,
        };
        let reason_code = match verdict {
            "DROP" => 100u32,
            "WOULD_DROP" => 200u32,
            "ALLOW" => 300u32,
            _ => 0u32,
        };
        if let Ok(mut ring) = self.telemetry_ring.lock() {
            ring.push_event(proto.as_bytes());
            ring.push_event(verdict.as_bytes());
            ring.push_event(reason.as_bytes());
        }
        if let Ok(mut q) = self.audit_queue.lock() {
            let _ = q.push_code(proto_code, reason_code);
        }
    }

    fn runux_ring_events(&self) -> u64 {
        self.telemetry_ring.lock().map(|r| r.events_pushed()).unwrap_or(0)
    }

    fn runux_queue_stats(&self) -> (usize, u64) {
        self.audit_queue
            .lock()
            .map(|q| (q.len(), q.dropped_overflow()))
            .unwrap_or((0, 0))
    }

    fn record_client_hello(&self, obs: &TlsObservations) {
        self.ch_inspected.fetch_add(1, Ordering::Relaxed);
        if obs.hybrid_offered {
            self.ch_hybrid_offered.fetch_add(1, Ordering::Relaxed);
        }
        if obs.pq_or_hybrid_offered {
            self.ch_pq_or_hybrid_offered.fetch_add(1, Ordering::Relaxed);
        }
        if obs.legacy_group_offered {
            self.ch_legacy_group_offered.fetch_add(1, Ordering::Relaxed);
        }
        if obs.legacy_cipher_offered {
            self.ch_legacy_cipher_offered.fetch_add(1, Ordering::Relaxed);
        }
        if obs.ech_present {
            self.ch_ech_present.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record_server_hello(&self, obs: &TlsObservations) {
        if is_tls_hybrid_group(obs.selected_group) {
            self.sh_hybrid_selected.fetch_add(1, Ordering::Relaxed);
        }
        if is_tls_pq_or_hybrid_group(obs.selected_group) {
            self.sh_pq_or_hybrid_selected.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Reserve one connection slot for `ip` (0 = unlimited); returns false when the cap or hard IP-table bound is reached.
    fn try_acquire_ip(&self, ip: IpAddr, cap: usize) -> bool {
        if cap == 0 {
            return true;
        }
        let Ok(mut map) = self.per_ip.lock() else {
            return false;
        };
        let max_ips = self.max_tracked_ips.load(Ordering::Relaxed);
        if !map.contains_key(&ip) && map.len() >= max_ips {
            return false;
        }
        let n = map.entry(ip).or_insert(0);
        if *n >= cap {
            return false;
        }
        *n += 1;
        true
    }

    fn release_ip(&self, ip: IpAddr) {
        if let Ok(mut map) = self.per_ip.lock() {
            if let Some(n) = map.get_mut(&ip) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    map.remove(&ip);
                }
            }
        }
    }
}

struct PerIpGuard(Arc<Metrics>, IpAddr, bool);
impl Drop for PerIpGuard {
    fn drop(&mut self) {
        if self.2 {
            self.0.release_ip(self.1);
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

/// Apply the firewall mode to a policy failure: count, record in the bounded RunuX audit ring/queue,
/// log it, and return `true` when the connection or datagram may continue (monitor mode).
fn policy_gate(
    cfg: &Config,
    metrics: &Metrics,
    dropped: &AtomicU64,
    would_drop: &AtomicU64,
    proto: &str,
    dir: &str,
    peer: SocketAddr,
    reason: &str,
) -> bool {
    let (action, verdict) = mode_action(cfg.mode, FilterVerdict::Drop);
    if action == FwAction::Drop {
        dropped.fetch_add(1, Ordering::Relaxed);
    } else {
        would_drop.fetch_add(1, Ordering::Relaxed);
    }
    metrics.record_audit_event(proto, verdict, reason);
    log_event(proto, dir, peer, verdict, reason);
    action == FwAction::Forward
}

/// Log the legacy offers of a ClientHello (W1: offers are observed, not dropped).
fn log_client_offers(peer: SocketAddr, dir: &str, obs: &TlsObservations) {
    if obs.legacy_group_offered || obs.legacy_cipher_offered {
        let reason = format!(
            "LEGACY_OFFER(legacy_group={},legacy_cipher={},dhe_pfs_cipher={},hybrid_offered={})",
            obs.legacy_group_offered, obs.legacy_cipher_offered, obs.dhe_cipher_offered, obs.hybrid_offered
        );
        log_event("tls", dir, peer, "OBSERVE", &reason);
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
    let deadline = Instant::now() + cfg.handshake_timeout;
    let _ = client.set_write_timeout(Some(cfg.handshake_timeout));
    let m = &*metrics;
    let would_dropped = std::cell::Cell::new(false);
    let gate = |dir: &str, reason: &str| {
        would_dropped.set(true);
        policy_gate(cfg, m, &m.tls_dropped, &m.tls_would_drop, "tls", dir, peer, reason)
    };
    let client_policy = cfg.tls_policy();
    let server_policy = cfg.server_tls_policy();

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
    let mut ch_obs = TlsObservations::default();
    let ch_dec = inspect_tls_handshake_message_ex(&ch_hs, &client_policy, &mut ch_obs);
    metrics.record_client_hello(&ch_obs);
    log_client_offers(peer, "client", &ch_obs);
    if ch_dec.verdict != FilterVerdict::Allow && !gate("client", &format!("{:?}", ch_dec.reason)) {
        return;
    }

    // Barrier #1: reject pipelined/coalesced trailing client bytes BEFORE connecting upstream (blocks 0-RTT/smuggling)
    if has_unsolicited_client_bytes(&mut client) && !gate("client", "UNEXPECTED_PIPELINED_CLIENT_BYTES") {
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
    let _ = upstream.set_write_timeout(Some(cfg.handshake_timeout));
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
    // The policy decision: the server's selected group and suite
    let mut sh_obs = TlsObservations::default();
    let sh_dec = inspect_tls_handshake_message_ex(&sh_hs, &server_policy, &mut sh_obs);
    let is_hrr = is_hs_server_hrr(&sh_hs);
    if !is_hrr {
        metrics.record_server_hello(&sh_obs);
    }
    if sh_dec.verdict != FilterVerdict::Allow && !gate("server", &format!("{:?}", sh_dec.reason)) {
        return;
    }

    // Barrier #2: re-check BEFORE writing ServerHello to client (catches delayed TCP / 0-RTT smuggling with zero FP)
    if has_unsolicited_client_bytes(&mut client) && !gate("client", "UNEXPECTED_POST_SH_EARLY_BYTES") {
        return;
    }

    if client.write_all(&sh_raw).is_err() {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }

    // If ServerHello was a HelloRetryRequest, inspect the second ClientHello + ServerHello
    // while transparently forwarding at most 1 RFC 8446 §D.4 dummy ChangeCipherSpec per direction.
    if is_hrr {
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
        let mut ch2_obs = TlsObservations::default();
        let d2 = inspect_tls_handshake_message_ex(&ch2_hs, &client_policy, &mut ch2_obs);
        if d2.verdict != FilterVerdict::Allow && !gate("client_hrr2", &format!("{:?}", d2.reason)) {
            return;
        }
        if has_unsolicited_client_bytes(&mut client) && !gate("client_hrr2", "UNEXPECTED_PIPELINED_CLIENT_BYTES") {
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
        let mut sh2_obs = TlsObservations::default();
        let ds2 = inspect_tls_handshake_message_ex(&sh2_hs, &server_policy, &mut sh2_obs);
        metrics.record_server_hello(&sh2_obs);
        if ds2.verdict != FilterVerdict::Allow && !gate("server_hrr2", &format!("{:?}", ds2.reason)) {
            return;
        }
        if has_unsolicited_client_bytes(&mut client) && !gate("client_hrr2", "UNEXPECTED_POST_SH_EARLY_BYTES") {
            return;
        }
        if client.write_all(&sh2_raw).is_err() {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }

    if would_dropped.get() {
        log_event("tls", "handshake", peer, "WOULD_DROP", "RELAYED_IN_MONITOR_MODE");
    } else {
        metrics.tls_allowed.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "handshake", peer, "ALLOW", "PP26_4956_COMPLIANT");
    }

    // 4. Transparent zero-termination bidirectional stream relay (configurable idle timeout)
    let _ = client.set_read_timeout(cfg.idle_timeout);
    let _ = upstream.set_read_timeout(cfg.idle_timeout);
    let _ = client.set_write_timeout(cfg.idle_timeout);
    let _ = upstream.set_write_timeout(cfg.idle_timeout);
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
    eprintln!("{{\"ts\":{},\"event\":\"tls_proxy_listening\",\"addr\":\"{}\",\"mode\":\"{}\"}}", unix_ts(), listen, cfg.mode.as_str());
    for conn in listener.incoming() {
        let Ok((stream, peer)) = conn.map(|s| {
            let p = s.peer_addr().unwrap_or(listen);
            (s, p)
        }) else {
            continue;
        };
        // Resource limits are availability controls, enforced in both modes.
        if !metrics.try_acquire_ip(peer.ip(), cfg.max_conns_per_ip) {
            metrics.per_ip_rejected.fetch_add(1, Ordering::Relaxed);
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            metrics.record_audit_event("tls", "DROP", "MAX_CONNS_PER_IP");
            log_event("tls", "client", peer, "DROP", "MAX_CONNS_PER_IP");
            continue;
        }
        let ip_guard = PerIpGuard(Arc::clone(&metrics), peer.ip(), cfg.max_conns_per_ip != 0);
        if metrics.active_conns.fetch_add(1, Ordering::AcqRel) >= cfg.max_conns {
            metrics.active_conns.fetch_sub(1, Ordering::AcqRel);
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            metrics.record_audit_event("tls", "DROP", "MAX_CONCURRENT_CONNS");
            log_event("tls", "client", peer, "DROP", "MAX_CONCURRENT_CONNS");
            continue;
        }
        let cfg_c = Arc::clone(&cfg);
        let met_c = Arc::clone(&metrics);
        thread::spawn(move || {
            let _ip_guard = ip_guard;
            handle_tls_client(stream, peer, upstream, &cfg_c, met_c)
        });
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

/// Inspect one IKE datagram; with `--ike-udp-encap` (UDP/4500) the non-ESP marker is stripped first.
fn inspect_ike_datagram(cfg: &Config, pkt: &[u8]) -> runux_pp26_4956_crypto_guard::pp26_4956_ebpf_guard::FilterDecision {
    if cfg.ike_udp_encap {
        inspect_ikev2_udp_encap(pkt, cfg.ppk_mandatory)
    } else {
        inspect_ikev2_packet(pkt, cfg.ppk_mandatory)
    }
}

fn run_ike_proxy(sock: UdpSocket, upstream: SocketAddr, cfg: Arc<Config>, metrics: Arc<Metrics>) {
    let listen = sock.local_addr().unwrap_or(upstream);
    eprintln!("{{\"ts\":{},\"event\":\"ike_proxy_listening\",\"addr\":\"{}\",\"mode\":\"{}\",\"udp_encap\":{}}}", unix_ts(), listen, cfg.mode.as_str(), cfg.ike_udp_encap);
    let mut buf = [0u8; 4096];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let dec = inspect_ike_datagram(&cfg, &buf[..n]);
        if dec.verdict != FilterVerdict::Allow
            && !policy_gate(&cfg, &metrics, &metrics.ike_dropped, &metrics.ike_would_drop, "ikev2", "client", peer, &format!("{:?}", dec.reason))
        {
            continue;
        }
        if metrics.ike_inflight.fetch_add(1, Ordering::AcqRel) >= cfg.max_ike_inflight {
            metrics.ike_inflight.fetch_sub(1, Ordering::AcqRel);
            metrics.ike_dropped.fetch_add(1, Ordering::Relaxed);
            metrics.record_audit_event("ikev2", "DROP", "MAX_IKE_INFLIGHT");
            log_event("ikev2", "client", peer, "DROP", "MAX_IKE_INFLIGHT");
            continue;
        }
        if dec.verdict == FilterVerdict::Allow {
            metrics.ike_allowed.fetch_add(1, Ordering::Relaxed);
            log_event("ikev2", "client", peer, "ALLOW", "PP26_4956_RFC8784_OK");
        }

        let Ok(reply_sock) = sock.try_clone() else {
            metrics.ike_inflight.fetch_sub(1, Ordering::AcqRel);
            continue;
        };
        let pkt = buf[..n].to_vec();
        let met_c = Arc::clone(&metrics);
        let cfg_c = Arc::clone(&cfg);
        thread::spawn(move || {
            let _guard = IkeInflightGuard(Arc::clone(&met_c));
            let bind_addr = ephemeral_bind_for_upstream(upstream);
            if let Ok(up) = UdpSocket::bind(bind_addr) {
                let _ = up.set_read_timeout(Some(cfg_c.ike_upstream_timeout));
                let _ = up.set_write_timeout(Some(cfg_c.ike_upstream_timeout));
                // Connected UDP socket enforces kernel-level peer-IP/port filtering on replies
                if up.connect(upstream).is_ok() && up.send(&pkt).is_ok() {
                    let mut resp = [0u8; 4096];
                    if let Ok(rn) = up.recv(&mut resp) {
                        let rdec = inspect_ike_datagram(&cfg_c, &resp[..rn]);
                        if rdec.verdict == FilterVerdict::Allow
                            || policy_gate(&cfg_c, &met_c, &met_c.ike_dropped, &met_c.ike_would_drop, "ikev2", "server", peer, &format!("{:?}", rdec.reason))
                        {
                            let _ = reply_sock.send_to(&resp[..rn], peer);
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
            metrics.record_audit_event("quic", "DROP", "QUIC_BYPASS_BLOCKED");
            log_event("quic", "client", peer, "DROP", "QUIC_BYPASS_BLOCKED");
        }
    }
}

fn health_route_response(req_str: &str, cfg: &Config, metrics: &Metrics) -> (&'static str, String) {
    let first_line = req_str.lines().next().unwrap_or("").trim_end_matches('\r');
    if matches!(first_line, "GET /metrics HTTP/1.1" | "GET /metrics HTTP/1.0") {
        let (queue_len, queue_dropped) = metrics.runux_queue_stats();
        (
            "200 OK",
            format!(
                concat!(
                    "{{\"mode\":\"{}\",\"tls_allowed\":{},\"tls_dropped\":{},\"tls_would_drop\":{},",
                    "\"ike_allowed\":{},\"ike_dropped\":{},\"ike_would_drop\":{},\"quic_dropped\":{},",
                    "\"per_ip_rejected\":{},\"ch_inspected\":{},\"ch_hybrid_offered\":{},",
                    "\"ch_pq_or_hybrid_offered\":{},\"ch_legacy_group_offered\":{},\"ch_legacy_cipher_offered\":{},",
                    "\"ch_ech_present\":{},\"sh_hybrid_selected\":{},\"sh_pq_or_hybrid_selected\":{},",
                    "\"active_conns\":{},\"ike_inflight\":{},\"require_hybrid_pqc\":{},\"strict_client_groups\":{},",
                    "\"strict_client_ciphers\":{},\"ppk_mandatory\":{},\"allow_ech\":{},\"ike_udp_encap\":{},",
                    "\"max_conns\":{},\"max_conns_per_ip\":{},\"max_ike_inflight\":{},",
                    "\"handshake_timeout_secs\":{},\"idle_timeout_secs\":{},",
                    "\"runux_kcore_commit\":\"{}\",\"runux_ring_events\":{},\"runux_queue_len\":{},\"runux_queue_dropped\":{}}}"
                ),
                cfg.mode.as_str(),
                metrics.tls_allowed.load(Ordering::Relaxed),
                metrics.tls_dropped.load(Ordering::Relaxed),
                metrics.tls_would_drop.load(Ordering::Relaxed),
                metrics.ike_allowed.load(Ordering::Relaxed),
                metrics.ike_dropped.load(Ordering::Relaxed),
                metrics.ike_would_drop.load(Ordering::Relaxed),
                metrics.quic_dropped.load(Ordering::Relaxed),
                metrics.per_ip_rejected.load(Ordering::Relaxed),
                metrics.ch_inspected.load(Ordering::Relaxed),
                metrics.ch_hybrid_offered.load(Ordering::Relaxed),
                metrics.ch_pq_or_hybrid_offered.load(Ordering::Relaxed),
                metrics.ch_legacy_group_offered.load(Ordering::Relaxed),
                metrics.ch_legacy_cipher_offered.load(Ordering::Relaxed),
                metrics.ch_ech_present.load(Ordering::Relaxed),
                metrics.sh_hybrid_selected.load(Ordering::Relaxed),
                metrics.sh_pq_or_hybrid_selected.load(Ordering::Relaxed),
                metrics.active_conns.load(Ordering::Relaxed),
                metrics.ike_inflight.load(Ordering::Relaxed),
                cfg.require_hybrid_pqc,
                cfg.strict_client_groups,
                cfg.strict_client_ciphers,
                cfg.ppk_mandatory,
                cfg.allow_ech,
                cfg.ike_udp_encap,
                cfg.max_conns,
                cfg.max_conns_per_ip,
                cfg.max_ike_inflight,
                cfg.handshake_timeout.as_secs(),
                cfg.idle_timeout.map(|d| d.as_secs()).unwrap_or(0),
                RUNUX_KCORE_COMMIT,
                metrics.runux_ring_events(),
                queue_len,
                queue_dropped,
            ),
        )
    } else if matches!(first_line, "GET /runux-status HTTP/1.1" | "GET /runux-status HTTP/1.0") {
        let (queue_len, queue_dropped) = metrics.runux_queue_stats();
        (
            "200 OK",
            format!(
                concat!(
                    "{{\"engine\":\"runux-kcore\",\"upstream_repo\":\"{}\",\"commit\":\"{}\",",
                    "\"ring_capacity_bytes\":{},\"events_pushed\":{},\"queue_capacity\":{},",
                    "\"queue_len\":{},\"queue_dropped\":{},\"max_tracked_ips\":{}}}"
                ),
                RUNUX_KCORE_REPO,
                RUNUX_KCORE_COMMIT,
                RUNUX_RING_BYTES,
                metrics.runux_ring_events(),
                RUNUX_AUDIT_QUEUE_CAP,
                queue_len,
                queue_dropped,
                metrics.max_tracked_ips.load(Ordering::Relaxed),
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

fn parse_num_arg(flag: &str, val: Option<&String>) -> Result<u64, String> {
    let raw = val.ok_or_else(|| format!("missing value for {flag}"))?;
    raw.parse::<u64>().map_err(|_| format!("invalid non-negative integer for {flag}: {raw}"))
}

fn parse_args_from(args: &[String]) -> Result<Config, String> {
    let mut cfg = Config {
        tls_listen: None,
        tls_upstream: None,
        ike_listen: None,
        ike_upstream: None,
        quic_block_listen: None,
        health_listen: None,
        // Conservative default for a drop-in edge: observe first, enforce explicitly.
        mode: Mode::Monitor,
        require_hybrid_pqc: true,
        strict_client_groups: false,
        strict_client_ciphers: false,
        ppk_mandatory: true,
        allow_ech: true,
        ike_udp_encap: false,
        max_conns: DEFAULT_MAX_CONCURRENT_CONNS,
        max_conns_per_ip: DEFAULT_MAX_CONNS_PER_IP,
        max_ike_inflight: DEFAULT_MAX_IKE_INFLIGHT,
        handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
        ike_upstream_timeout: DEFAULT_IKE_UPSTREAM_TIMEOUT,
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
            "--mode" => {
                i += 1;
                cfg.mode = match args.get(i).map(String::as_str) {
                    Some("monitor") => Mode::Monitor,
                    Some("enforce") => Mode::Enforce,
                    Some(other) => return Err(format!("invalid --mode {other} (expected monitor|enforce)")),
                    None => return Err("missing value for --mode".to_string()),
                };
            }
            "--require-hybrid-pqc" => cfg.require_hybrid_pqc = true,
            "--allow-classical-p384-interim" => cfg.require_hybrid_pqc = false,
            "--strict-client-groups" => cfg.strict_client_groups = true,
            "--strict-client-ciphers" => cfg.strict_client_ciphers = true,
            // ECH is allowed by default; `--allow-ech` is kept as an accepted no-op for old configs.
            "--allow-ech" => cfg.allow_ech = true,
            "--block-ech" => cfg.allow_ech = false,
            "--no-ppk-mandatory" => cfg.ppk_mandatory = false,
            "--ike-udp-encap" => cfg.ike_udp_encap = true,
            "--max-conns" => {
                i += 1;
                cfg.max_conns = usize::try_from(parse_num_arg("--max-conns", args.get(i))?).map_err(|_| "--max-conns too large".to_string())?;
                if cfg.max_conns == 0 {
                    return Err("--max-conns must be >= 1".to_string());
                }
            }
            "--max-conns-per-ip" => {
                i += 1;
                cfg.max_conns_per_ip = usize::try_from(parse_num_arg("--max-conns-per-ip", args.get(i))?).map_err(|_| "--max-conns-per-ip too large".to_string())?;
            }
            "--max-ike-inflight" => {
                i += 1;
                cfg.max_ike_inflight = usize::try_from(parse_num_arg("--max-ike-inflight", args.get(i))?).map_err(|_| "--max-ike-inflight too large".to_string())?;
                if cfg.max_ike_inflight == 0 {
                    return Err("--max-ike-inflight must be >= 1".to_string());
                }
            }
            "--handshake-timeout-secs" => {
                i += 1;
                let v = parse_num_arg("--handshake-timeout-secs", args.get(i))?;
                if v == 0 || v > 300 {
                    return Err("--handshake-timeout-secs must be in 1..=300".to_string());
                }
                cfg.handshake_timeout = Duration::from_secs(v);
            }
            "--idle-timeout-secs" => {
                i += 1;
                let v = parse_num_arg("--idle-timeout-secs", args.get(i))?;
                cfg.idle_timeout = if v == 0 { None } else { Some(Duration::from_secs(v)) };
            }
            "--ike-upstream-timeout-ms" => {
                i += 1;
                let v = parse_num_arg("--ike-upstream-timeout-ms", args.get(i))?;
                if v == 0 || v > 60_000 {
                    return Err("--ike-upstream-timeout-ms must be in 1..=60000".to_string());
                }
                cfg.ike_upstream_timeout = Duration::from_millis(v);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    if cfg.max_conns_per_ip > cfg.max_conns {
        cfg.max_conns_per_ip = cfg.max_conns;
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
            eprintln!("Usage: runux-crypto-fw --tls-listen IP:PORT --tls-upstream IP:PORT [--ike-listen IP:PORT --ike-upstream IP:PORT] [--quic-block-listen IP:PORT] [--health-listen IP:PORT] [--mode monitor|enforce] (see docs/wire-policy.md)");
            std::process::exit(2);
        }
    };

    eprintln!(
        "{{\"ts\":{},\"event\":\"startup\",\"mode\":\"{}\",\"require_hybrid_pqc\":{},\"allow_ech\":{}}}",
        unix_ts(), cfg.mode.as_str(), cfg.require_hybrid_pqc, cfg.allow_ech
    );
    if cfg.strict_client_groups || cfg.strict_client_ciphers {
        eprintln!(
            "{{\"event\":\"lab_only_warning\",\"reason\":\"STRICT_CLIENT_OFFER_CHECKS\",\"warning\":\"--strict-client-groups/--strict-client-ciphers drop mainstream browsers and OpenSSL clients; lab use only\"}}"
        );
    }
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

    let metrics = Arc::new(Metrics::with_max_tracked_ips(cfg.max_conns));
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
        inspect_tls_handshake_message, tls_key_share_len, TLS_EXT_EARLY_DATA, TLS_EXT_ENCRYPTED_CLIENT_HELLO,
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
        // key_share with the RFC-correct ServerHello key_exchange length for the group
        let klen = tls_key_share_len(group).map(|(_, sh)| sh).unwrap_or(2);
        exts.extend_from_slice(&[0x00, 0x33]);
        exts.extend_from_slice(&(4 + klen).to_be_bytes());
        exts.extend_from_slice(&group.to_be_bytes());
        exts.extend_from_slice(&klen.to_be_bytes());
        exts.extend(std::iter::repeat_n(0xABu8, usize::from(klen)));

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
        // W2: ECH allowed by default; W4: monitor mode by default; W3: no strict client-offer checks
        assert!(cfg_default.allow_ech);
        assert_eq!(cfg_default.mode, Mode::Monitor);
        assert!(!cfg_default.strict_client_groups);
        assert!(!cfg_default.strict_client_ciphers);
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
        assert!(body.contains("\"allow_ech\":true"));
        assert!(body.contains("\"mode\":\"monitor\""));
        assert!(body.contains("\"ch_hybrid_offered\":0"));
        assert!(body.contains("\"max_conns_per_ip\":32"));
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

        // Explicit enforce mode with ECH blocked and strict client groups: this test exercises the
        // drop paths of the relay (the shipped defaults are monitor mode with ECH allowed).
        let mut cfg = parse_args_from(&s(&["bin", "--health-listen", "127.0.0.1:0"])).unwrap();
        cfg.mode = Mode::Enforce;
        cfg.strict_client_groups = true;
        cfg.allow_ech = false;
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

    #[test]
    fn w4_mode_action_and_new_flags() {
        assert_eq!(mode_action(Mode::Monitor, FilterVerdict::Drop), (FwAction::Forward, "WOULD_DROP"));
        assert_eq!(mode_action(Mode::Enforce, FilterVerdict::Drop), (FwAction::Drop, "DROP"));
        assert_eq!(mode_action(Mode::Monitor, FilterVerdict::Allow), (FwAction::Forward, "ALLOW"));
        assert_eq!(mode_action(Mode::Enforce, FilterVerdict::Allow), (FwAction::Forward, "ALLOW"));

        let base = ["bin", "--health-listen", "127.0.0.1:8080"];
        let with = |extra: &[&str]| {
            let mut v: Vec<&str> = base.to_vec();
            v.extend_from_slice(extra);
            parse_args_from(&s(&v))
        };
        let c = with(&[]).unwrap();
        assert_eq!(c.mode, Mode::Monitor);
        assert_eq!(c.max_conns, DEFAULT_MAX_CONCURRENT_CONNS);
        assert_eq!(c.max_conns_per_ip, DEFAULT_MAX_CONNS_PER_IP);
        assert_eq!(c.idle_timeout, Some(DEFAULT_IDLE_TIMEOUT));
        assert!(!c.ike_udp_encap);
        assert_eq!(with(&["--mode", "enforce"]).unwrap().mode, Mode::Enforce);
        assert!(with(&["--mode", "block"]).is_err());
        assert!(with(&["--mode"]).is_err());
        assert!(!with(&["--block-ech"]).unwrap().allow_ech);
        assert!(with(&["--allow-ech"]).unwrap().allow_ech);
        assert!(with(&["--strict-client-ciphers"]).unwrap().strict_client_ciphers);
        assert!(with(&["--ike-udp-encap"]).unwrap().ike_udp_encap);
        let lim = with(&[
            "--max-conns", "1000", "--max-conns-per-ip", "0", "--max-ike-inflight", "8",
            "--handshake-timeout-secs", "10", "--idle-timeout-secs", "0", "--ike-upstream-timeout-ms", "250",
        ]).unwrap();
        assert_eq!(lim.max_conns, 1000);
        assert_eq!(lim.max_conns_per_ip, 0);
        assert_eq!(lim.max_ike_inflight, 8);
        assert_eq!(lim.handshake_timeout, Duration::from_secs(10));
        assert_eq!(lim.idle_timeout, None);
        assert_eq!(lim.ike_upstream_timeout, Duration::from_millis(250));
        assert!(with(&["--max-conns", "0"]).is_err());
        assert!(with(&["--max-conns", "-1"]).is_err());
        assert!(with(&["--handshake-timeout-secs", "0"]).is_err());
        assert!(with(&["--max-ike-inflight", "0"]).is_err());
        // Per-IP cap never exceeds the global cap
        assert_eq!(with(&["--max-conns", "4", "--max-conns-per-ip", "64"]).unwrap().max_conns_per_ip, 4);
    }

    #[test]
    fn w7_per_ip_connection_cap() {
        let m = Metrics::new();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        assert!(m.try_acquire_ip(a, 2));
        assert!(m.try_acquire_ip(a, 2));
        assert!(!m.try_acquire_ip(a, 2), "third connection from one IP is refused");
        assert!(m.try_acquire_ip(b, 2), "other clients are not locked out");
        m.release_ip(a);
        assert!(m.try_acquire_ip(a, 2));
        assert!(m.try_acquire_ip(a, 0), "0 disables the cap");
        m.release_ip(a);
        m.release_ip(a);
        m.release_ip(b);
        assert!(m.per_ip.lock().unwrap().is_empty());
    }

    #[test]
    fn w4_monitor_mode_forwards_would_drop_and_counts_offers() {
        // Upstream answers with a classical x25519 ServerHello, which the policy rejects.
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let sh_wire = fragment_as_tls_records(&build_hs_server_hello(0x001D), &[1_000]);
        let srv = thread::spawn(move || {
            if let Ok((mut s, _)) = up_listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&sh_wire);
                let _ = s.write_all(b"\x17\x03\x03\x00\x04PING");
                let _ = s.shutdown(Shutdown::Write);
                let _ = io::copy(&mut s, &mut io::sink());
            }
        });
        // Default config: monitor mode, hybrid PQC required. Client offers x25519 only.
        let cfg = parse_args_from(&s(&["bin", "--health-listen", "127.0.0.1:0"])).unwrap();
        assert_eq!(cfg.mode, Mode::Monitor);
        let metrics = Arc::new(Metrics::new());
        let mut ks = vec![0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20];
        ks.extend_from_slice(&[0x42; 32]);
        let ch = build_hs_client_hello(0x001D, &[(0x0033, &ks[4..])]);
        let ch_wire = fragment_as_tls_records(&ch, &[1_000]);
        let fe = TcpListener::bind("127.0.0.1:0").unwrap();
        let fe_addr = fe.local_addr().unwrap();
        let cli = thread::spawn(move || {
            let mut c = TcpStream::connect(fe_addr).unwrap();
            c.write_all(&ch_wire).unwrap();
            let mut resp = Vec::new();
            let _ = c.read_to_end(&mut resp);
            resp
        });
        let (stream, peer) = fe.accept().unwrap();
        handle_tls_client(stream, peer, up_addr, &cfg, Arc::clone(&metrics));
        let resp = cli.join().unwrap();
        let _ = srv.join();
        assert!(resp.ends_with(b"PING"), "monitor mode relays the connection");
        assert_eq!(metrics.tls_would_drop.load(Ordering::Relaxed), 2, "ClientHello and ServerHello would drop");
        assert_eq!(metrics.tls_dropped.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.tls_allowed.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.ch_inspected.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.ch_hybrid_offered.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.sh_hybrid_selected.load(Ordering::Relaxed), 0);
        assert!(metrics.runux_ring_events() >= 6, "both WOULD_DROP events recorded in RunuX ring");
        assert_eq!(metrics.runux_queue_stats(), (2, 0));
    }

    #[test]
    fn runux_kcore_bounded_ip_table_queue_overflow_and_status_route() {
        let cfg = parse_args_from(&s(&["bin", "--health-listen", "127.0.0.1:0"])).unwrap();
        let m = Metrics::with_max_tracked_ips(2);
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();
        let ip3: IpAddr = "192.0.2.3".parse().unwrap();
        assert!(m.try_acquire_ip(ip1, 4));
        assert!(m.try_acquire_ip(ip2, 4));
        assert!(!m.try_acquire_ip(ip3, 4), "hard max_tracked_ips bound must reject new IP");
        assert!(m.try_acquire_ip(ip1, 4), "existing tracked IP remains usable below per-IP cap");
        m.release_ip(ip1);
        m.release_ip(ip1);
        assert!(m.try_acquire_ip(ip3, 4), "freed IP slot must accept a new IP");

        for _ in 0..(RUNUX_AUDIT_QUEUE_CAP + 5) {
            m.record_audit_event("quic", "DROP", "QUIC_BYPASS_BLOCKED");
        }
        assert_eq!(m.runux_queue_stats(), (RUNUX_AUDIT_QUEUE_CAP, 5));
        assert_eq!(m.runux_ring_events(), (RUNUX_AUDIT_QUEUE_CAP as u64 + 5) * 3);

        let (st_m, body_m) = health_route_response("GET /metrics HTTP/1.1\r\n", &cfg, &m);
        assert_eq!(st_m, "200 OK");
        assert!(body_m.contains("\"runux_kcore_commit\":\"7e60f35\""));
        assert!(body_m.contains("\"runux_queue_dropped\":5"));

        let (st_r, body_r) = health_route_response("GET /runux-status HTTP/1.1\r\n", &cfg, &m);
        assert_eq!(st_r, "200 OK");
        assert!(body_r.contains("\"engine\":\"runux-kcore\""));
        assert!(body_r.contains("\"upstream_repo\":\"xaviercallens/runux\""));
        assert!(body_r.contains("\"max_tracked_ips\":2"));
        assert!(body_r.contains("\"queue_dropped\":5"));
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
                    "runux_kcore_integration": {
                        "upstream_repo": "xaviercallens/runux",
                        "upstream_commit": "7e60f35",
                        "license": "MIT",
                        "modules": ["bitmap", "logring", "queue", "udp"],
                        "provenance_file": "src/runux_kcore/UPSTREAM_PROVENANCE.json",
                        "daemon_hardening": [
                            "TelemetryRing<16384> fixed-size zero-alloc forensic ring",
                            "AuditEventQueue<256> non-blocking bounded FIFO queue with overflow counter",
                            "max_tracked_ips explicit hard cap on per_ip HashMap",
                            "GET /runux-status read-only kernel telemetry endpoint",
                        ],
                    },
                },
                "tls_allowed_groups_strict_interim": [TLS_GROUP_NAMES[g] for g in sorted(TLS_PP26_4956_ALLOWED_GROUPS)],
                "tls_forbidden_legacy_groups": [TLS_GROUP_NAMES[g] for g in sorted(TLS_FORBIDDEN_LEGACY_GROUPS)],
                "tls_decision_basis": "server selection (ServerHello/HRR group and suite); client offers are observed",
                "tls_hybrid_groups": [TLS_GROUP_NAMES[g] for g in sorted(TLS_HYBRID_GROUPS)],
                "tls_pure_mlkem_groups": [TLS_GROUP_NAMES[g] for g in sorted(TLS_PURE_MLKEM_GROUPS)],
                "tls_ech_allowed_by_default": True,
                "ike_allowed_dh_groups": sorted(IKE_PP26_4956_ALLOWED_DH_GROUPS),
                "ike_addke_allowed_transform_ids": sorted(IKE_ADDKE_ALLOWED_IDS),
                "ike_encrypted_exchanges": sorted(IKE_ENCRYPTED_EXCHANGES),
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

    from .runux_kcore_bundle import RUNUX_KCORE_BUNDLE_FILES

    files_map.update(RUNUX_KCORE_BUNDLE_FILES)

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

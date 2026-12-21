"""Non-regression verification suite for independent-validation findings W1-W3.

Tests only (zero behavioral changes to `src/` or `patches/`).

Scope (see `reports/independent_validation_2026-12.md` §4.1 and `verification/W1_W3_STATUS.md`):
- **W1 (CRITICAL):** Realistic OpenSSL 3.x ClientHello offering `ffdhe2048` (`0x0100`), DHE &
  static-RSA suites, and `X25519MLKEM768` (`0x11EC`) MUST NOT be dropped in default mode when
  the server selects a compliant group; weak offers and weak server selections MUST be dropped.
  ClientHello generation method:
    1. Live `openssl s_client -msg` capture against an ephemeral loopback socket when `openssl`
       is installed (`OpenSSL 3.0.13` on the verification host produces a real OpenSSL 3.x
       ClientHello with `ffdhe2048`, DHE suites, and TLS 1.2+1.3; because OpenSSL < 3.5 does not
       natively support `X25519MLKEM768`, the test both verifies the unmodified live OpenSSL 3.0.13
       capture under interim P-384 mode AND verifies a documented byte-annotated ClientHello
       combining `ffdhe2048` + `X25519MLKEM768`, plus a live-spliced capture or native OpenSSL >= 3.5
       capture when supported).
    2. Hand-constructed, byte-documented RFC 8446 / RFC 9849 ClientHello & ServerHello records
       so the suite remains deterministic offline even without OpenSSL >= 3.5.
- **W2 (CRITICAL):** Chrome-like ClientHello carrying GREASE ECH extension `0xFE0D` MUST NOT be
  dropped by default (Python inspector, Rust `TlsPolicy::new`, and `runux-crypto-fw` defaults).
- **W3 (CRITICAL):** Every shipped deployment configuration (`sdk/docker/`, `deploy/systemd/`,
  `deploy/gcp_firewall/`, quickstart scripts) MUST NOT activate `--strict-client-groups` (or
  `--strict-client-ciphers`) by default.
- **Witnesses & Non-Vacuity:** Truly weak ClientHello (TLS 1.2 without hybrid group, both
  hand-crafted and live `openssl s_client -msg -tls1_2 -groups P-256`) and weak ServerHello
  selecting `secp256r1` (`0x0017`) MUST be dropped in `enforce` mode. Explicit case counters
  fail if zero cases are exercised.
- **Epistemic Guard:** Confirms existing `EXTERNAL_CLAIM_UNVERIFIED` / `unverifiable from public
  sources at time of review` markers in `src/socrate_crypto/epistemic.py` remain intact.
"""

from __future__ import annotations

import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto import epistemic  # noqa: E402
from socrate_crypto.runux_policy import (  # noqa: E402
    TLS_DHE_PFS_CIPHERS,
    TLS_EXT_ENCRYPTED_CLIENT_HELLO,
    apply_firewall_mode,
    inspect_tls_handshake_pp26_4956,
)

# ---------------------------------------------------------------------------
# Documented RFC 8446 / RFC 9849 wire-byte builders (deterministic, offline)
# ---------------------------------------------------------------------------

# RFC 8446 §4.1.2 / §4.2 constants
TLS_CONTENT_HANDSHAKE = 0x16
TLS_LEGACY_RECORD_VERSION = 0x0301
TLS_LEGACY_CLIENT_VERSION = 0x0303
TLS_VERSION_1_2 = 0x0303
TLS_VERSION_1_3 = 0x0304

EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_EC_POINT_FORMATS = 0x000B
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_PSK_KEY_EXCHANGE_MODES = 0x002D
EXT_KEY_SHARE = 0x0033
EXT_ECH = 0xFE0D  # RFC 9849 Encrypted Client Hello (used for Chrome GREASE ECH)

GROUP_SECP256R1 = 0x0017
GROUP_SECP384R1 = 0x0018
GROUP_X25519 = 0x001D
GROUP_FFDHE2048 = 0x0100
GROUP_FFDHE3072 = 0x0101
GROUP_X25519MLKEM768 = 0x11EC  # IANA 0x11EC: 1184B ML-KEM-768 ek + 32B X25519 = 1216B (SH: 1088+32=1120B)

# OpenSSL 3.x default cipher offer (TLS 1.3 AEAD + ECDHE + forward-secret DHE + static RSA + SCSV)
OPENSSL3_DEFAULT_CIPHERS: Tuple[int, ...] = (
    0x1302,  # TLS_AES_256_GCM_SHA384
    0x1303,  # TLS_CHACHA20_POLY1305_SHA256
    0x1301,  # TLS_AES_128_GCM_SHA256
    0xC02C,  # TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xC030,  # TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0x009F,  # TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 (forward-secret DHE)
    0xCCA9,  # TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    0xCCA8,  # TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    0xC02B,  # TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0x009E,  # TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 (forward-secret DHE)
    0x006B,  # TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 (forward-secret DHE)
    0x0067,  # TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 (forward-secret DHE)
    0x0039,  # TLS_DHE_RSA_WITH_AES_256_CBC_SHA (forward-secret DHE)
    0x0033,  # TLS_DHE_RSA_WITH_AES_128_CBC_SHA (forward-secret DHE)
    0x009D,  # TLS_RSA_WITH_AES_256_GCM_SHA384
    0x009C,  # TLS_RSA_WITH_AES_128_GCM_SHA256
    0x0035,  # TLS_RSA_WITH_AES_256_CBC_SHA
    0x002F,  # TLS_RSA_WITH_AES_128_CBC_SHA
    0x00FF,  # TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746)
)

# Chrome-like GREASE ECH outer payload (RFC 9849 §6.2):
#   type=0 (outer), kdf_id=0x0001 (HKDF-SHA256), aead_id=0x0001 (AES-128-GCM),
#   config_id=0x7F, enc_len=32 (+ 32B enc), payload_len=144 (+ 144B grease payload).
CHROME_GREASE_ECH_BODY = (
    b"\x00"
    + struct.pack("!HHB", 0x0001, 0x0001, 0x7F)
    + struct.pack("!H", 32)
    + (b"\x5c" * 32)
    + struct.pack("!H", 144)
    + (b"\x6d" * 144)
)

SHIPPED_CONFIG_PATHS: Tuple[str, ...] = (
    "sdk/docker/Dockerfile.runux-crypto-fw",
    "sdk/docker/docker-compose.quickstart.yml",
    "sdk/docker/docker-compose.shield-gui.yml",
    "deploy/systemd/runux-crypto-fw.service",
    "deploy/gcp_firewall/runux-crypto-fw.service",
    "deploy/cloud_quickstart.sh",
    "deploy/shield_quickstart.sh",
    "deploy/local_validate_firewall.sh",
)


def _pack_ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _wrap_tls_record(handshake_msg: bytes) -> bytes:
    return struct.pack("!BHH", TLS_CONTENT_HANDSHAKE, TLS_LEGACY_RECORD_VERSION, len(handshake_msg)) + handshake_msg


def build_documented_client_hello(
    *,
    ciphers: Sequence[int],
    groups: Sequence[int],
    key_shares: Sequence[Tuple[int, int]],
    supported_versions: Optional[Sequence[int]] = (TLS_VERSION_1_3, TLS_VERSION_1_2),
    extra_extensions: Sequence[Tuple[int, bytes]] = (),
    sni: bytes = b"verify.example",
) -> bytes:
    """Build a documented RFC 8446 / RFC 5246 ClientHello wrapped in a TLS 0x16 record."""
    sni_entry = struct.pack("!BH", 0, len(sni)) + sni
    sni_ext = _pack_ext(EXT_SERVER_NAME, struct.pack("!H", len(sni_entry)) + sni_entry)

    sg_entries = b"".join(struct.pack("!H", g) for g in groups)
    sg_ext = _pack_ext(EXT_SUPPORTED_GROUPS, struct.pack("!H", len(sg_entries)) + sg_entries)

    exts = bytearray()
    exts += sni_ext
    exts += _pack_ext(EXT_EC_POINT_FORMATS, b"\x01\x00")
    exts += sg_ext
    exts += _pack_ext(
        EXT_SIGNATURE_ALGORITHMS,
        struct.pack("!H", 8) + struct.pack("!HHHH", 0x0403, 0x0804, 0x0503, 0x0805),
    )

    if supported_versions is not None:
        sv_entries = b"".join(struct.pack("!H", v) for v in supported_versions)
        exts += _pack_ext(EXT_SUPPORTED_VERSIONS, bytes([len(sv_entries)]) + sv_entries)
        exts += _pack_ext(EXT_PSK_KEY_EXCHANGE_MODES, b"\x01\x01")

    if key_shares:
        ks_entries = b"".join(
            struct.pack("!HH", grp, klen) + (b"\x42" * klen) for grp, klen in key_shares
        )
        exts += _pack_ext(EXT_KEY_SHARE, struct.pack("!H", len(ks_entries)) + ks_entries)

    for etype, ebody in extra_extensions:
        exts += _pack_ext(etype, ebody)

    cs_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
    sid = b"\x5e" * 32
    body = (
        struct.pack("!H", TLS_LEGACY_CLIENT_VERSION)
        + (b"\x11" * 32)  # client_random
        + bytes([len(sid)])
        + sid
        + struct.pack("!H", len(cs_bytes))
        + cs_bytes
        + b"\x01\x00"  # legacy_compression_methods = [null]
        + struct.pack("!H", len(exts))
        + bytes(exts)
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return _wrap_tls_record(hs)


def build_documented_server_hello(
    *,
    selected_group: int,
    key_share_len: int,
    cipher: int = 0x1302,
    tls_version: int = TLS_VERSION_1_3,
) -> bytes:
    """Build a documented RFC 8446 TLS 1.3 ServerHello wrapped in a TLS 0x16 record."""
    exts = _pack_ext(EXT_SUPPORTED_VERSIONS, struct.pack("!H", tls_version))
    exts += _pack_ext(
        EXT_KEY_SHARE,
        struct.pack("!HH", selected_group, key_share_len) + (b"\x24" * key_share_len),
    )
    body = (
        struct.pack("!H", TLS_LEGACY_CLIENT_VERSION)
        + (b"\x22" * 32)  # server_random
        + b"\x20"
        + (b"\x33" * 32)  # legacy_session_id_echo
        + struct.pack("!HB", cipher, 0)
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return _wrap_tls_record(hs)


def capture_live_openssl_client_hello(extra_args: Sequence[str]) -> Optional[Tuple[bytes, str]]:
    """Capture a real ClientHello from local `openssl s_client -msg` against a loopback socket.

    Returns `(wire_record_bytes, openssl_version_string)` if `openssl` succeeds in sending a
    ClientHello record, or `None` if `openssl` is unavailable or rejects the requested flags
    (e.g. OpenSSL 3.0.x does not support `-groups X25519MLKEM768`).
    """
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return None
    ver_proc = subprocess.run([openssl_bin, "version"], capture_output=True, text=True, check=False)
    ver_str = (ver_proc.stdout or "").strip()

    captured: List[bytes] = []
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(1)
    srv.settimeout(0.05)
    stop_evt = threading.Event()

    def _accept_once() -> None:
        try:
            while not stop_evt.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                conn.settimeout(2.0)
                try:
                    data = conn.recv(16384)
                    if data:
                        captured.append(data)
                finally:
                    conn.close()
                break
        except OSError:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=_accept_once, daemon=True)
    t.start()
    try:
        subprocess.run(
            [
                openssl_bin,
                "s_client",
                "-connect",
                f"127.0.0.1:{port}",
                "-servername",
                "verify.example",
                "-msg",
                *extra_args,
            ],
            input=b"",
            capture_output=True,
            timeout=5,
            check=False,
        )
    finally:
        stop_evt.set()
        t.join(timeout=2.0)

    if not captured:
        return None
    raw = captured[0]
    if len(raw) < 9 or raw[0] != TLS_CONTENT_HANDSHAKE:
        return None
    rec_len = struct.unpack_from("!H", raw, 3)[0]
    if 5 + rec_len > len(raw):
        return None
    return raw[: 5 + rec_len], ver_str


def splice_x25519mlkem768_into_client_hello(record: bytes) -> bytes:
    """Take a live OpenSSL 3.0.x ClientHello record and prepend `X25519MLKEM768` (`0x11EC`).

    Inserts `0x11EC` at the head of `supported_groups` (`0x000A`) and prepends a 1216-byte
    `0x11EC` key_share entry into `key_share` (`0x0033`), recomputing all RFC 8446 length fields
    while preserving OpenSSL's exact cipher suites, extensions, and `ffdhe2048` offer verbatim.
    """
    assert record[0] == TLS_CONTENT_HANDSHAKE
    rec_hdr = record[:3]
    rec_len = struct.unpack_from("!H", record, 3)[0]
    hs = record[5 : 5 + rec_len]
    assert hs[0] == 0x01  # ClientHello
    body = hs[4:]

    # Walk ClientHello header up to extensions block
    sid_len = body[34]
    pos = 35 + sid_len
    cs_len = struct.unpack_from("!H", body, pos)[0]
    pos += 2 + cs_len
    comp_len = body[pos]
    pos += 1 + comp_len
    prefix = body[:pos]
    ext_total_len = struct.unpack_from("!H", body, pos)[0]
    pos += 2
    ext_end = pos + ext_total_len
    assert ext_end == len(body)

    rebuilt_exts = bytearray()
    patched_sg = False
    patched_ks = False
    while pos < ext_end:
        etype, elen = struct.unpack_from("!HH", body, pos)
        edata = body[pos + 4 : pos + 4 + elen]
        pos += 4 + elen
        if etype == EXT_SUPPORTED_GROUPS:
            glist_len = struct.unpack_from("!H", edata, 0)[0]
            new_glist = struct.pack("!H", GROUP_X25519MLKEM768) + edata[2 : 2 + glist_len]
            edata = struct.pack("!H", len(new_glist)) + new_glist
            patched_sg = True
        elif etype == EXT_KEY_SHARE:
            ks_len = struct.unpack_from("!H", edata, 0)[0]
            mlkem_share = struct.pack("!HH", GROUP_X25519MLKEM768, 1216) + (b"\x42" * 1216)
            new_ks = mlkem_share + edata[2 : 2 + ks_len]
            edata = struct.pack("!H", len(new_ks)) + new_ks
            patched_ks = True
        rebuilt_exts += _pack_ext(etype, edata)

    assert patched_sg and patched_ks, "OpenSSL ClientHello missing supported_groups or key_share"
    new_body = prefix + struct.pack("!H", len(rebuilt_exts)) + bytes(rebuilt_exts)
    new_hs = b"\x01" + len(new_body).to_bytes(3, "big") + new_body
    return rec_hdr + struct.pack("!H", len(new_hs)) + new_hs


def _strip_shell_or_yaml_comments(text: str) -> str:
    """Return non-comment active lines from YAML, Dockerfile, systemd, or shell configs."""
    active_lines: List[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        # Remove trailing inline comments preceded by whitespace (outside quotes)
        in_single = False
        in_double = False
        cut = len(raw_line)
        for idx, ch in enumerate(raw_line):
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double and (idx == 0 or raw_line[idx - 1].isspace()):
                cut = idx
                break
        active_lines.append(raw_line[:cut])
    return "\n".join(active_lines)


class TestW1W3NonRegression(unittest.TestCase):
    """Independent non-regression tests for W1, W2, W3 + negative witnesses + non-vacuity."""

    def test_w1_realistic_openssl_ffdhe2048_plus_x25519mlkem768_and_server_selection(self) -> None:
        cases_checked = 0

        # Case 1 (documented bytes): realistic OpenSSL 3.x ClientHello offering ffdhe2048 + X25519MLKEM768
        # plus OpenSSL default DHE and static-RSA suites.
        ch_openssl_doc = build_documented_client_hello(
            ciphers=OPENSSL3_DEFAULT_CIPHERS,
            groups=(GROUP_X25519MLKEM768, GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1, GROUP_FFDHE2048, GROUP_FFDHE3072),
            key_shares=((GROUP_X25519MLKEM768, 1216), (GROUP_X25519, 32)),
        )
        res_ch = inspect_tls_handshake_pp26_4956(ch_openssl_doc)
        self.assertEqual(res_ch["action"], "ALLOW", f"W1 regression: OpenSSL 3.x ClientHello dropped: {res_ch}")
        obs = res_ch["observations"]
        self.assertIn("ffdhe2048", obs.get("legacy_groups_offered", []))
        self.assertTrue(obs.get("hybrid_offered"))
        # Forward-secret DHE suites must be recorded under dhe_cipher_suites_offered (not dropped, not NON_PFS)
        dhe_seen = {int(h, 16) for h in obs.get("dhe_cipher_suites_offered", [])}
        self.assertEqual(dhe_seen, TLS_DHE_PFS_CIPHERS)
        self.assertEqual(apply_firewall_mode(res_ch, "enforce")["firewall_action"], "FORWARD")
        cases_checked += 1

        # Case 2: Compliant ServerHello selecting X25519MLKEM768 -> ALLOW & FORWARD in enforce mode
        sh_compliant = build_documented_server_hello(
            selected_group=GROUP_X25519MLKEM768,
            key_share_len=1120,
            cipher=0x1302,
        )
        res_sh_ok = inspect_tls_handshake_pp26_4956(sh_compliant)
        self.assertEqual(res_sh_ok["action"], "ALLOW")
        self.assertEqual(res_sh_ok["selected_group"], "X25519MLKEM768")
        self.assertTrue(res_sh_ok["hybrid_pqc"])
        self.assertEqual(apply_firewall_mode(res_sh_ok, "enforce")["firewall_action"], "FORWARD")
        cases_checked += 1

        # Case 3: Weak ClientHello (only ffdhe2048 + P-256, no hybrid group) -> DROP in default & enforce
        ch_weak_groups = build_documented_client_hello(
            ciphers=OPENSSL3_DEFAULT_CIPHERS,
            groups=(GROUP_FFDHE2048, GROUP_SECP256R1),
            key_shares=((GROUP_SECP256R1, 65),),
        )
        res_weak_ch = inspect_tls_handshake_pp26_4956(ch_weak_groups)
        self.assertEqual(res_weak_ch["action"], "DROP")
        self.assertEqual(res_weak_ch["reason"], "PP26_4956_NO_ALLOWLISTED_GROUP")
        self.assertEqual(apply_firewall_mode(res_weak_ch, "enforce")["firewall_action"], "DROP")
        cases_checked += 1

        # Case 4: Weak ServerHello selecting ffdhe2048 or secp256r1 -> DROP in default & enforce
        for grp, klen in ((GROUP_FFDHE2048, 256), (GROUP_SECP256R1, 65)):
            sh_weak = build_documented_server_hello(selected_group=grp, key_share_len=klen)
            res_sh_weak = inspect_tls_handshake_pp26_4956(sh_weak)
            self.assertEqual(res_sh_weak["action"], "DROP")
            self.assertEqual(res_sh_weak["reason"], "PP26_4956_DISALLOWED_SERVER_GROUP")
            self.assertEqual(apply_firewall_mode(res_sh_weak, "enforce")["firewall_action"], "DROP")
            cases_checked += 1

        # Case 5 (live `openssl s_client -msg` if OpenSSL is installed):
        # First try native `-groups X25519MLKEM768:ffdhe2048` (OpenSSL >= 3.5); if unavailable
        # (OpenSSL 3.0.x), capture live `-groups P-384:ffdhe2048` and verify BOTH the raw capture
        # under interim P-384 AND the X25519MLKEM768-spliced live capture under default hybrid mode.
        native_hybrid = capture_live_openssl_client_hello(["-groups", "X25519MLKEM768:ffdhe2048"])
        if native_hybrid is not None:
            raw_ch, _ver = native_hybrid
            res_live = inspect_tls_handshake_pp26_4956(raw_ch)
            self.assertEqual(res_live["action"], "ALLOW", f"Live OpenSSL hybrid ClientHello dropped: {res_live}")
            self.assertIn("ffdhe2048", res_live["observations"].get("legacy_groups_offered", []))
            cases_checked += 1
        else:
            live_o30 = capture_live_openssl_client_hello(["-groups", "P-384:ffdhe2048"])
            if live_o30 is not None:
                raw_ch, _ver = live_o30
                res_interim = inspect_tls_handshake_pp26_4956(raw_ch, require_hybrid_pqc=False)
                self.assertEqual(res_interim["action"], "ALLOW", f"Live OpenSSL 3.0 capture dropped: {res_interim}")
                self.assertIn("ffdhe2048", res_interim["observations"].get("legacy_groups_offered", []))
                spliced = splice_x25519mlkem768_into_client_hello(raw_ch)
                res_spliced = inspect_tls_handshake_pp26_4956(spliced, require_hybrid_pqc=True)
                self.assertEqual(res_spliced["action"], "ALLOW", f"Spliced OpenSSL 3.0+MLKEM768 dropped: {res_spliced}")
                self.assertIn("ffdhe2048", res_spliced["observations"].get("legacy_groups_offered", []))
                self.assertTrue(res_spliced["observations"].get("hybrid_offered"))
                cases_checked += 2

        self.assertGreaterEqual(cases_checked, 5, "Non-vacuity guard: W1 suite ran too few cases")

    def test_w2_chrome_grease_ech_0xfe0d_allowed_by_default(self) -> None:
        cases_checked = 0

        ch_grease_ech = build_documented_client_hello(
            ciphers=(0x5A5A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0x009C, 0x002F),
            groups=(0x4A4A, GROUP_X25519MLKEM768, GROUP_X25519, GROUP_SECP256R1),
            key_shares=((0x4A4A, 1), (GROUP_X25519MLKEM768, 1216), (GROUP_X25519, 32)),
            supported_versions=(0x3A3A, TLS_VERSION_1_3, TLS_VERSION_1_2),
            extra_extensions=((EXT_ECH, CHROME_GREASE_ECH_BODY),),
        )
        self.assertEqual(EXT_ECH, TLS_EXT_ENCRYPTED_CLIENT_HELLO)

        # Default policy MUST allow GREASE ECH and record observation
        res_default = inspect_tls_handshake_pp26_4956(ch_grease_ech)
        self.assertEqual(res_default["action"], "ALLOW", f"W2 regression: GREASE ECH 0xFE0D dropped by default: {res_default}")
        self.assertTrue(res_default["observations"].get("ech_present"))
        self.assertEqual(apply_firewall_mode(res_default, "enforce")["firewall_action"], "FORWARD")
        cases_checked += 1

        # Explicit opt-in block (`allow_ech=False`) MUST still drop
        res_blocked = inspect_tls_handshake_pp26_4956(ch_grease_ech, allow_ech=False)
        self.assertEqual(res_blocked["action"], "DROP")
        self.assertEqual(res_blocked["reason"], "ENCRYPTED_CLIENT_HELLO_BYPASS")
        cases_checked += 1

        # Rust guard and daemon defaults MUST keep `allow_ech: true`
        guard_src = (ROOT / "patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs").read_text(encoding="utf-8")
        fw_src = (ROOT / "patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs").read_text(encoding="utf-8")
        self.assertRegex(
            guard_src,
            r"pub\s+const\s+fn\s+new\([^)]*\)\s*->\s*Self\s*\{[^}]*allow_ech:\s*true",
            "Rust TlsPolicy::new must default to allow_ech: true (W2)",
        )
        self.assertIn("allow_ech: true,", fw_src, "Rust daemon Config must default to allow_ech: true (W2)")
        cases_checked += 2

        self.assertGreaterEqual(cases_checked, 4, "Non-vacuity guard: W2 suite ran too few cases")

    def test_w3_no_strict_client_groups_enabled_in_shipped_configs(self) -> None:
        configs_checked = 0
        for rel in SHIPPED_CONFIG_PATHS:
            path = ROOT / rel
            self.assertTrue(path.is_file(), f"Missing expected shipped config: {rel}")
            active = _strip_shell_or_yaml_comments(path.read_text(encoding="utf-8"))
            with self.subTest(config=rel):
                self.assertNotIn(
                    "--strict-client-groups",
                    active,
                    f"W3 regression: --strict-client-groups active in {rel}",
                )
                self.assertNotIn(
                    "--strict-client-ciphers",
                    active,
                    f"W3 regression: --strict-client-ciphers active in {rel}",
                )
            configs_checked += 1

        # Also check that the Rust daemon binary itself defaults to strict_client_groups: false
        fw_src = (ROOT / "patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs").read_text(encoding="utf-8")
        self.assertIn("strict_client_groups: false,", fw_src)
        self.assertGreaterEqual(configs_checked, len(SHIPPED_CONFIG_PATHS))
        self.assertGreater(configs_checked, 0, "Non-vacuity guard: zero configs checked")

    def test_witnesses_weak_tls12_and_p256_rejected_in_enforce_and_non_vacuity(self) -> None:
        """Negative controls: truly weak TLS 1.2 / P-256 traffic must still DROP in enforce mode."""
        witness_count = 0

        # Witness 1: Documented TLS 1.2-only ClientHello without hybrid group (only P-256)
        ch_tls12_p256 = build_documented_client_hello(
            ciphers=(0xC02F, 0xC030, 0x002F),
            groups=(GROUP_SECP256R1,),
            key_shares=(),
            supported_versions=None,  # Pure TLS 1.2 (no supported_versions ext)
        )
        for req_hybrid in (True, False):
            dec = inspect_tls_handshake_pp26_4956(ch_tls12_p256, require_hybrid_pqc=req_hybrid)
            self.assertEqual(dec["action"], "DROP", f"Witness failed (require_hybrid_pqc={req_hybrid}): {dec}")
            enforced = apply_firewall_mode(dec, "enforce")
            self.assertEqual(enforced["firewall_action"], "DROP")
            self.assertEqual(enforced["log_verdict"], "DROP")
            monitored = apply_firewall_mode(dec, "monitor")
            self.assertEqual(monitored["firewall_action"], "FORWARD")
            self.assertEqual(monitored["log_verdict"], "WOULD_DROP")
            witness_count += 1

        # Witness 2: ServerHello selecting P-256 (secp256r1, 0x0017) -> DROP in enforce under BOTH modes
        sh_p256 = build_documented_server_hello(selected_group=GROUP_SECP256R1, key_share_len=65)
        for req_hybrid in (True, False):
            dec = inspect_tls_handshake_pp26_4956(sh_p256, require_hybrid_pqc=req_hybrid)
            self.assertEqual(dec["action"], "DROP")
            self.assertEqual(dec["reason"], "PP26_4956_DISALLOWED_SERVER_GROUP")
            enforced = apply_firewall_mode(dec, "enforce")
            self.assertEqual(enforced["firewall_action"], "DROP")
            self.assertEqual(enforced["log_verdict"], "DROP")
            witness_count += 1

        # Witness 3: Live `openssl s_client -msg -tls1_2 -groups P-256` if OpenSSL is available
        live_tls12 = capture_live_openssl_client_hello(["-tls1_2", "-groups", "P-256"])
        if live_tls12 is not None:
            raw_tls12, _ver = live_tls12
            dec = inspect_tls_handshake_pp26_4956(raw_tls12, require_hybrid_pqc=True)
            self.assertEqual(dec["action"], "DROP", f"Live OpenSSL TLS 1.2 P-256 witness was not dropped: {dec}")
            self.assertEqual(apply_firewall_mode(dec, "enforce")["firewall_action"], "DROP")
            witness_count += 1

        self.assertGreaterEqual(witness_count, 4, "Non-vacuity guard: insufficient witness cases executed")

    def test_external_claim_unverified_markers_remain_intact(self) -> None:
        """Acceptance criterion: existing EXTERNAL_CLAIM_UNVERIFIED / unverifiable markers stay intact."""
        reg: Dict[str, Dict[str, str]] = epistemic.SOURCE_REGISTRY
        for claim_id in ("NSA-PP-26-4956", "CHROME-164-P256-CA"):
            self.assertIn(claim_id, reg)
            self.assertEqual(reg[claim_id]["tag"], epistemic.EXTERNAL_CLAIM_UNVERIFIED)
            self.assertIn(epistemic.UNVERIFIABLE_LABEL, reg[claim_id].get("note", ""))
        for preprint_id in ("ePrint2026/280", "ePrint2026/2831", "arXiv:2603.28846"):
            self.assertIn(preprint_id, reg)
            self.assertEqual(reg[preprint_id].get("source_status"), epistemic.UNVERIFIABLE_OFFLINE)
            self.assertIn(epistemic.UNVERIFIABLE_LABEL, reg[preprint_id].get("note", ""))


if __name__ == "__main__":
    unittest.main()

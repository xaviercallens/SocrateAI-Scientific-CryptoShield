"""Wire policy and firewall availability regressions (findings W1-W7).

Complements `test_validation_wire_vectors.py` (shared Python/Rust byte vectors) with checks of the
Python result fields, the firewall mode mapping, the Rust sources that the Python module embeds,
and the shipped deployment configurations.
"""

from __future__ import annotations

import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from socrate_crypto import runux_policy as rp  # noqa: E402
from socrate_crypto.runux_policy import (  # noqa: E402
    apply_firewall_mode,
    build_tls_handshake_record,
    inspect_ikev2_pp26_4956,
    inspect_ikev2_udp_encap_pp26_4956,
    inspect_tls_handshake_pp26_4956,
    strip_ike_non_esp_marker,
)
from test_validation_wire_vectors import (  # noqa: E402
    KE20,
    NONCE,
    OPENSSL_DEFAULT_CH,
    SK,
    USE_PPK,
    chrome_like,
    client_hello,
    ike,
    notify,
    records,
    sa,
    sa_init,
    skf,
)

GUARD_RS = ROOT / "patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs"
FW_RS = ROOT / "patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs"
SHIPPED_CONFIGS = (
    "sdk/docker/docker-compose.quickstart.yml",
    "sdk/docker/docker-compose.shield-gui.yml",
    "sdk/docker/Dockerfile.runux-crypto-fw",
    "deploy/systemd/runux-crypto-fw.service",
    "deploy/gcp_firewall/runux-crypto-fw.service",
)


class TestW1ServerSelectionDecides(unittest.TestCase):
    def test_offered_legacy_suites_and_groups_are_observed(self) -> None:
        res = inspect_tls_handshake_pp26_4956(OPENSSL_DEFAULT_CH)
        self.assertEqual(res["action"], "ALLOW")
        obs = res["observations"]
        # DHE suites are reported separately as forward-secret, never as "non-PFS"
        self.assertEqual(set(obs["dhe_cipher_suites_offered"]), {"0x9f", "0x9e", "0x6b", "0x67", "0x39", "0x33"})
        self.assertTrue(set(obs["dhe_cipher_suites_offered"]) <= set(obs["legacy_cipher_suites_offered"]))
        self.assertEqual(rp.TLS_DHE_PFS_CIPHERS, {0x0033, 0x0039, 0x0067, 0x006B, 0x009E, 0x009F})
        self.assertNotIn("NON_PFS", repr(res))

    def test_strict_options_are_explicit_and_name_dhe_correctly(self) -> None:
        res = inspect_tls_handshake_pp26_4956(OPENSSL_DEFAULT_CH, strict_client_ciphers=True)
        self.assertEqual(res["reason"], "STRICT_LEGACY_CIPHER_SUITE_OFFERED")
        self.assertIn("0x9e", res["forward_secret_dhe_suites"])
        res = inspect_tls_handshake_pp26_4956(OPENSSL_DEFAULT_CH, strict_client_groups=True)
        self.assertEqual(res["reason"], "PP26_4956_STRICT_DISALLOWED_CLIENT_GROUP")
        self.assertIn("ffdhe2048", res["disallowed_groups"])

    def test_server_selection_is_the_policy_decision(self) -> None:
        ok = inspect_tls_handshake_pp26_4956(build_tls_handshake_record(2, [], key_share_group=0x11EC))
        self.assertEqual((ok["action"], ok["selected_group"], ok["hybrid_pqc"]), ("ALLOW", "X25519MLKEM768", True))
        for group in (0x0100, 0x0017, 0x001D, 0x0013):
            sh = build_tls_handshake_record(2, [], key_share_group=group)
            self.assertEqual(inspect_tls_handshake_pp26_4956(sh)["reason"], "PP26_4956_DISALLOWED_SERVER_GROUP")
        pure = inspect_tls_handshake_pp26_4956(build_tls_handshake_record(2, [], key_share_group=0x0202))
        self.assertEqual((pure["hybrid_pqc"], pure["pq_key_exchange"]), (False, True))

    def test_key_share_without_allowlisted_group_relies_on_hrr(self) -> None:
        res = inspect_tls_handshake_pp26_4956(records(client_hello(groups=(0x001D, 0x11EC), shares=((0x001D, 32),))))
        self.assertEqual(res["action"], "ALLOW")
        self.assertTrue(res["observations"]["key_share_requires_hrr"])
        hrr = build_tls_handshake_record(2, [], key_share_group=0x11EC, hello_retry_request=True)
        self.assertEqual(inspect_tls_handshake_pp26_4956(hrr)["handshake_type"], "HelloRetryRequest")


class TestW2EchAllowedByDefault(unittest.TestCase):
    def test_grease_ech_chrome_like_allowed_and_blockable(self) -> None:
        rec = records(chrome_like())
        res = inspect_tls_handshake_pp26_4956(rec)
        self.assertEqual(res["action"], "ALLOW")
        self.assertTrue(res["observations"]["ech_present"])
        self.assertEqual(inspect_tls_handshake_pp26_4956(rec, allow_ech=False)["reason"], "ENCRYPTED_CLIENT_HELLO_BYPASS")
        fw = FW_RS.read_text(encoding="utf-8")
        self.assertIn('"--block-ech" => cfg.allow_ech = false', fw)
        self.assertIn("allow_ech: true,", fw)


class TestW3ShippedConfigs(unittest.TestCase):
    def test_no_strict_client_groups_in_shipped_configs(self) -> None:
        for rel in SHIPPED_CONFIGS:
            txt = (ROOT / rel).read_text(encoding="utf-8")
            code = "\n".join(line for line in txt.splitlines() if not line.lstrip().startswith("#"))
            with self.subTest(config=rel):
                self.assertNotIn("--strict-client-groups", code)
                self.assertNotIn("--strict-client-ciphers", code)
                self.assertIn("--mode", code, "shipped configs state the firewall mode explicitly")


class TestW4MonitorMode(unittest.TestCase):
    def test_apply_firewall_mode(self) -> None:
        drop = {"action": "DROP", "reason": "PP26_4956_NO_ALLOWLISTED_GROUP", "protocol": "tls"}
        allow = {"action": "ALLOW", "protocol": "tls"}
        self.assertEqual(apply_firewall_mode(drop, "monitor")["firewall_action"], "FORWARD")
        self.assertEqual(apply_firewall_mode(drop, "monitor")["log_verdict"], "WOULD_DROP")
        self.assertEqual(apply_firewall_mode(drop, "enforce")["firewall_action"], "DROP")
        self.assertEqual(apply_firewall_mode(allow, "enforce")["firewall_action"], "FORWARD")
        self.assertEqual(apply_firewall_mode(allow)["log_verdict"], "ALLOW")
        with self.assertRaises(ValueError):
            apply_firewall_mode(drop, "block")

    def test_rust_firewall_mode_default_and_counters(self) -> None:
        fw = FW_RS.read_text(encoding="utf-8")
        self.assertIn("mode: Mode::Monitor,", fw)
        self.assertIn('Some("enforce") => Mode::Enforce', fw)
        self.assertIn('(FilterVerdict::Drop, Mode::Monitor) => (FwAction::Forward, "WOULD_DROP")', fw)
        for counter in ("tls_would_drop", "ike_would_drop", "ch_inspected", "ch_hybrid_offered",
                        "ch_pq_or_hybrid_offered", "sh_hybrid_selected", "ch_legacy_cipher_offered"):
            self.assertIn(f'\\"{counter}\\":{{}}', fw, counter)

    def test_docs_explain_default_and_blocked_populations(self) -> None:
        doc = (ROOT / "docs/wire-policy.md").read_text(encoding="utf-8")
        for needle in ("--mode monitor", "--mode enforce", "WOULD_DROP", "OpenSSL", "Go", "Java",
                       "P-384", "--strict-client-groups", "PROXY protocol", "fail-open", "ECH"):
            self.assertIn(needle, doc, needle)


class TestW5IkeExchanges(unittest.TestCase):
    def test_encrypted_exchanges_and_fields(self) -> None:
        for exch, name in ((35, "IKE_AUTH"), (36, "CREATE_CHILD_SA"), (37, "INFORMATIONAL"),
                           (43, "IKE_INTERMEDIATE"), (44, "IKE_FOLLOWUP_KE")):
            res = inspect_ikev2_pp26_4956(ike(exch, [SK]))
            self.assertEqual((res["action"], res["exchange"]), ("ALLOW", name))
            self.assertEqual(res["post_decrypt_ppk_check_required"], exch == 35)
        self.assertTrue(inspect_ikev2_pp26_4956(skf(1, 3, 35))["sk_fragmented"])
        self.assertEqual(inspect_ikev2_pp26_4956(ike(37, [USE_PPK, SK]))["reason"], "ENCRYPTED_EXCHANGE_MUST_BE_SOLE_SK_PAYLOAD")
        smuggled_auth = ike(35, [USE_PPK, SK])
        self.assertEqual(inspect_ikev2_pp26_4956(smuggled_auth)["reason"], "IKE_AUTH_MUST_BE_SOLE_SK_PAYLOAD")

    def test_notify_only_responder_replies(self) -> None:
        res = inspect_ikev2_pp26_4956(ike(34, [notify(17, struct.pack("!H", 21))], flags=0x20))
        self.assertTrue(res["notify_only_response"])
        self.assertEqual(res["notify_types"], [17])
        cookie = inspect_ikev2_pp26_4956(ike(34, [notify(16390, b"\x01" * 64)], flags=0x20))
        self.assertEqual(cookie["action"], "ALLOW")
        # A COOKIE/INVALID_KE notify with a non-zero protocol id is malformed
        bad = ike(34, [(41, struct.pack("!BBH", 1, 0, 16390) + b"\x01" * 8)], flags=0x20)
        self.assertEqual(inspect_ikev2_pp26_4956(bad)["reason"], "MALFORMED_NOTIFY_PAYLOAD")

    def test_non_esp_marker_and_addke(self) -> None:
        pkt = sa_init()
        self.assertEqual(strip_ike_non_esp_marker(b"\x00\x00\x00\x00" + pkt), ("ike", pkt))
        self.assertEqual(strip_ike_non_esp_marker(b"\xff"), ("nat_keepalive", b""))
        self.assertEqual(strip_ike_non_esp_marker(b"\x00\x01"), ("malformed", b""))
        self.assertEqual(strip_ike_non_esp_marker(b"\x00\x00\x12\x34\x00"), ("esp", b"\x00\x00\x12\x34\x00"))
        res = inspect_ikev2_udp_encap_pp26_4956(b"\x00\x00\x00\x00" + pkt)
        self.assertEqual((res["action"], res["non_esp_marker_stripped"]), ("ALLOW", True))
        modp = inspect_ikev2_pp26_4956(ike(34, [sa([(1, 20), (2, 7), (4, 20), (6, 14)]), KE20, NONCE, USE_PPK]))
        self.assertEqual(modp["reason"], "PP26_4956_DISALLOWED_ADDKE_TRANSFORM")
        self.assertEqual(modp["disallowed_addke_ids"], [14])
        ok = inspect_ikev2_pp26_4956(ike(34, [sa([(1, 20), (2, 7), (4, 20), (6, 36)]), KE20, NONCE, USE_PPK]))
        self.assertEqual(ok["addke_transform_ids"], [36])
        self.assertEqual(rp.IKE_ADDKE_ALLOWED_IDS, {0, 36, 37})
        self.assertEqual(rp.IKE_TRANSFORM_TYPES_ADDKE, set(range(6, 13)))


class TestW6GroupSetsAndLengths(unittest.TestCase):
    def test_hybrid_and_pure_mlkem_sets_are_split(self) -> None:
        self.assertEqual(rp.TLS_HYBRID_GROUPS, {0x11EB, 0x11EC, 0x11ED})
        self.assertEqual(rp.TLS_PURE_MLKEM_GROUPS, {0x0201, 0x0202})
        self.assertEqual(rp.TLS_PQ_OR_HYBRID_GROUPS, rp.TLS_HYBRID_GROUPS | rp.TLS_PURE_MLKEM_GROUPS)
        self.assertIs(rp.TLS_HYBRID_PQC_GROUPS, rp.TLS_PQ_OR_HYBRID_GROUPS)  # deprecated alias
        self.assertFalse(rp.TLS_HYBRID_GROUPS & rp.TLS_PURE_MLKEM_GROUPS)

    def test_key_share_length_table_matches_rust(self) -> None:
        guard = GUARD_RS.read_text(encoding="utf-8")
        body = guard[guard.index("pub const fn tls_key_share_len"):]
        body = body[: body.index("_ => None")]
        rust = {int(g, 16): (int(c), int(s)) for g, c, s in re.findall(r"0x([0-9A-F]{4}) => Some\(\((\d+), (\d+)\)\)", body)}
        self.assertEqual(rust, rp.TLS_KEY_SHARE_LENGTHS)
        # FIPS 203: ML-KEM-768 ek 1184 / ct 1088; ML-KEM-1024 ek 1568 / ct 1568
        self.assertEqual(rp.TLS_KEY_SHARE_LENGTHS[0x11EC], (1184 + 32, 1088 + 32))
        self.assertEqual(rp.TLS_KEY_SHARE_LENGTHS[0x11EB], (65 + 1184, 65 + 1088))
        self.assertEqual(rp.TLS_KEY_SHARE_LENGTHS[0x11ED], (97 + 1568, 97 + 1568))

    def test_session_id_bound_and_builder_lengths(self) -> None:
        self.assertEqual(inspect_tls_handshake_pp26_4956(records(client_hello(sid=b"\x00" * 32)))["action"], "ALLOW")
        self.assertEqual(inspect_tls_handshake_pp26_4956(records(client_hello(sid=b"\x00" * 33)))["reason"], "MALFORMED_SESSION_ID_LENGTH")
        # The record builder now emits RFC-correct key_exchange lengths
        ch = build_tls_handshake_record(1, [0x11EC], key_share_group=0x11EC)
        self.assertEqual(inspect_tls_handshake_pp26_4956(ch)["action"], "ALLOW")
        self.assertIn(struct.pack("!HH", 0x11EC, 1216), ch)


class TestW7LimitsAndParity(unittest.TestCase):
    def test_limits_are_configurable(self) -> None:
        fw = FW_RS.read_text(encoding="utf-8")
        for flag in ("--max-conns", "--max-conns-per-ip", "--max-ike-inflight", "--handshake-timeout-secs",
                     "--idle-timeout-secs", "--ike-upstream-timeout-ms", "--ike-udp-encap"):
            self.assertIn(f'"{flag}" =>', fw, flag)
        self.assertIn("const DEFAULT_MAX_CONNS_PER_IP: usize = 32;", fw)
        self.assertIn("const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);", fw)
        self.assertIn('"MAX_CONNS_PER_IP"', fw)
        self.assertNotIn("Duration::from_secs(30))", fw)

    def test_embedded_rust_kit_matches_crate_sources(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rp.generate_wave3_patch_kit(Path(td))
            for rel in ("src/pp26_4956_ebpf_guard.rs", "src/bin/runux_crypto_fw.rs", "policy_manifest.json"):
                with self.subTest(file=rel):
                    gen = (Path(td) / "runux_kernel" / rel).read_text(encoding="utf-8")
                    self.assertEqual(gen, (ROOT / "patches/wave3/runux_kernel" / rel).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

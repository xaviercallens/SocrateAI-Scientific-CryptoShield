"""A real pre-3.5 OpenSSL ClientHello against the wire policy (findings W1, W3, W4).

`test_validation_wire_vectors.py` carries ClientHellos captured from OpenSSL 3.6, which already
offers `X25519MLKEM768`. The most widely deployed OpenSSL does not: 3.0.x (Ubuntu 22.04 LTS) has no
hybrid or ML-KEM group at all, and it is the client population the W4 note about enforcement is
about. The vector below was captured from `openssl s_client -tls1_3` of OpenSSL 3.0.2 against a
loopback listener; `scripts/verify_w1_w7_e2e.py` drives the daemon itself with the same client.

What is asserted here is the availability chain, not a policy change: the handshake is rejected by
the policy (no allowlisted group is offered at all, which `docs/wire-policy.md` states as intended),
and the shipped default `--mode monitor` nevertheless forwards it.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.runux_policy import (  # noqa: E402
    apply_firewall_mode,
    inspect_tls_handshake_pp26_4956,
)

# openssl s_client -connect 127.0.0.1:PORT -tls1_3, OpenSSL 3.0.2 (15 Mar 2022), 225 bytes.
OPENSSL_302_TLS13_CH = bytes.fromhex(
    "16030100dc010000d803030b3328a9c918c0f8c00573c90d1d8552a2b596fe88eaac13af9143f3759bfc1620ae5fcadd"
    "82999e5eac309ab7952fa8a39685be486239778348b2a17da29cb3a1000813021303130100ff01000087000b00040300"
    "0102000a00160014001d0017001e0019001801000101010201030104002300000016000000170000000d001e001c0403"
    "05030603080708080809080a080b080408050806040105010601002b0003020304002d00020101003300260024001d00"
    "203445d2a3e6b037afd05ac24df76b9c8868f415cb8314c92ca184bb7ecfaa8f57"
)


class TestRealPre35OpenSslClient(unittest.TestCase):
    def test_vector_is_a_tls13_client_hello(self) -> None:
        res = inspect_tls_handshake_pp26_4956(OPENSSL_302_TLS13_CH, require_hybrid_pqc=False)
        self.assertEqual(res["handshake_type"], "ClientHello")
        self.assertEqual(res["protocol"], "tls")
        # The groups OpenSSL 3.0.2 actually offers, in its own order.
        self.assertEqual(
            inspect_tls_handshake_pp26_4956(OPENSSL_302_TLS13_CH)["offered_groups"][:5],
            ["x25519", "secp256r1", "x448", "secp521r1", "secp384r1"],
        )

    def test_drop_result_omits_handshake_type(self) -> None:
        # Observability nit, not a policy problem: the ALLOW path reports `handshake_type` and the
        # DROP path does not, so a monitor-mode WOULD_DROP line cannot name the message by it.
        res = inspect_tls_handshake_pp26_4956(OPENSSL_302_TLS13_CH)
        self.assertEqual(res["action"], "DROP")
        self.assertNotIn("handshake_type", res)

    def test_no_hybrid_group_is_offered_at_all(self) -> None:
        obs = inspect_tls_handshake_pp26_4956(OPENSSL_302_TLS13_CH)["observations"]
        self.assertFalse(obs["hybrid_offered"])
        self.assertFalse(obs["pq_or_hybrid_offered"])

    def test_policy_rejects_it_for_the_documented_reason(self) -> None:
        # Not a W1 regression: W1 is about dropping a hello that *also* offers an allowlisted
        # group. This one offers none, which docs/wire-policy.md gives as a drop reason.
        res = inspect_tls_handshake_pp26_4956(OPENSSL_302_TLS13_CH)
        self.assertEqual(res["action"], "DROP")
        self.assertEqual(res["reason"], "PP26_4956_NO_ALLOWLISTED_GROUP")

    def test_shipped_default_mode_keeps_the_client_online(self) -> None:
        res = inspect_tls_handshake_pp26_4956(OPENSSL_302_TLS13_CH)
        monitor = apply_firewall_mode(res, "monitor")
        self.assertEqual(monitor["firewall_action"], "FORWARD")
        self.assertEqual(monitor["log_verdict"], "WOULD_DROP")
        self.assertEqual(apply_firewall_mode(res, "enforce")["firewall_action"], "DROP")

    def test_interim_classical_option_admits_it_through_hello_retry(self) -> None:
        # --allow-classical-p384-interim admits P-384/P-521, which OpenSSL 3.0.2 does offer. Its
        # key share is x25519 only, so this is the W1 branch where an allowlisted group appears in
        # supported_groups and the server is expected to answer with a HelloRetryRequest. A real
        # client exercises it here; the committed vectors only build it synthetically.
        res = inspect_tls_handshake_pp26_4956(OPENSSL_302_TLS13_CH, require_hybrid_pqc=False)
        self.assertEqual(res["action"], "ALLOW")
        self.assertEqual(res["allowlisted_groups"], ["secp384r1", "secp521r1"])
        self.assertTrue(res["observations"]["key_share_requires_hrr"])
        self.assertFalse(res["hybrid_pqc_offered"])

    def test_ffdhe2048_is_observed_not_a_drop_reason(self) -> None:
        # The W1 core: OpenSSL's default ffdhe2048 is recorded, never a reason to drop.
        res = inspect_tls_handshake_pp26_4956(OPENSSL_302_TLS13_CH, require_hybrid_pqc=False)
        self.assertEqual(res["observations"]["legacy_groups_offered"], ["ffdhe2048"])
        self.assertEqual(res["action"], "ALLOW")
        strict = inspect_tls_handshake_pp26_4956(
            OPENSSL_302_TLS13_CH, require_hybrid_pqc=False, strict_client_groups=True
        )
        self.assertEqual(strict["reason"], "PP26_4956_STRICT_DISALLOWED_CLIENT_GROUP")


if __name__ == "__main__":
    unittest.main()

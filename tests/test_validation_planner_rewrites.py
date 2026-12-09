"""Validation findings P1/P2: Plan B dry-run planner rewrite rules (SSH, nginx, IKE/IPsec, TLS ffdhe).

Each rule follows "add first, keep fallbacks, version-gate": nothing that clients still need is removed,
ssh-rsa never becomes an ECDSA-only list, and MODP-2048 is never rewritten onto ECP-384.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.industry_plan_b import (  # noqa: E402
    NGINX_HYBRID_GROUPS,
    SSH_HYBRID_KEX_PREPEND,
    _rewrite_config_line_safely,
    generate_industry_remediation_plan,
)


def rw(line: str) -> str:
    return _rewrite_config_line_safely(line)[0]


def notes(line: str) -> list:
    return _rewrite_config_line_safely(line)[1]


class TestSshRewrite(unittest.TestCase):
    """P1: ssh-rsa -> rsa-sha2-512,rsa-sha2-256; KexAlgorithms gets the hybrids prepended."""

    def test_ssh_rsa_becomes_sha2_rsa_not_ecdsa(self) -> None:
        for directive in ("HostKeyAlgorithms", "PubkeyAcceptedAlgorithms", "PubkeyAcceptedKeyTypes", "CASignatureAlgorithms"):
            out = rw(f"{directive} ssh-rsa,ssh-ed25519\n")
            self.assertEqual(out, f"{directive} rsa-sha2-512,rsa-sha2-256,ssh-ed25519\n")
            self.assertNotIn("nistp384", out)

    def test_ssh_rsa_dedup_with_existing_sha2_entries(self) -> None:
        self.assertEqual(rw("HostKeyAlgorithms ssh-rsa,rsa-sha2-512\n"), "HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256\n")

    def test_ssh_dss_dropped_and_empty_list_falls_back_to_rsa_sha2(self) -> None:
        self.assertEqual(rw("HostKeyAlgorithms ssh-ed25519,ssh-dss\n"), "HostKeyAlgorithms ssh-ed25519\n")
        self.assertEqual(rw("HostKeyAlgorithms ssh-dss\n"), "HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256\n")

    def test_ssh_rsa_cert_variant(self) -> None:
        self.assertEqual(
            rw("HostKeyAlgorithms ssh-rsa-cert-v01@openssh.com\n"),
            "HostKeyAlgorithms rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com\n",
        )

    def test_prefix_operators_and_negation(self) -> None:
        self.assertEqual(rw("HostKeyAlgorithms +ssh-rsa\n"), "HostKeyAlgorithms +rsa-sha2-512,rsa-sha2-256\n")
        self.assertEqual(rw("HostKeyAlgorithms ^ssh-rsa\n"), "HostKeyAlgorithms ^rsa-sha2-512,rsa-sha2-256\n")
        self.assertEqual(rw("HostKeyAlgorithms -ssh-rsa\n"), "HostKeyAlgorithms -ssh-rsa\n")

    def test_comment_and_crlf_preserved(self) -> None:
        self.assertEqual(
            rw("PubkeyAcceptedAlgorithms ssh-rsa # legacy\r\n"),
            "PubkeyAcceptedAlgorithms rsa-sha2-512,rsa-sha2-256 # legacy\r\n",
        )

    def test_kex_hybrids_prepended_existing_kept_in_order(self) -> None:
        self.assertEqual(SSH_HYBRID_KEX_PREPEND, ("mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"))
        out = rw("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n")
        self.assertEqual(
            out,
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256\n",
        )
        self.assertTrue(any("ssh -Q kex" in n and "9.9" in n for n in notes("KexAlgorithms curve25519-sha256\n")))

    def test_kex_only_missing_hybrid_added(self) -> None:
        self.assertEqual(
            rw("KexAlgorithms sntrup761x25519-sha512,curve25519-sha256\n"),
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n",
        )
        done = "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
        self.assertEqual(rw(done), done)
        self.assertEqual(rw("KexAlgorithms ^curve25519-sha256\n"),
                         "KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n")

    def test_kex_append_and_remove_forms_untouched(self) -> None:
        for line in ("KexAlgorithms +diffie-hellman-group14-sha1\n", "KexAlgorithms -diffie-hellman-group14-sha1\n"):
            self.assertEqual(rw(line), line)


class TestNginxGroupsRewrite(unittest.TestCase):
    """P2: hybrid first, fallbacks kept, version gate documented."""

    def test_target_value(self) -> None:
        self.assertEqual(NGINX_HYBRID_GROUPS, ("X25519MLKEM768", "X25519", "secp384r1", "prime256v1"))
        self.assertEqual(
            rw("ssl_ecdh_curve X25519:prime256v1:secp384r1;\n"),
            "ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1:prime256v1;\n",
        )

    def test_p256_only_gains_hybrid_and_fallbacks(self) -> None:
        self.assertEqual(rw("    ssl_ecdh_curve prime256v1;\n"), "    ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1:prime256v1;\n")

    def test_extra_groups_kept_after_target_ffdhe2048_dropped(self) -> None:
        self.assertEqual(
            rw("ssl_ecdh_curve secp521r1:prime256v1:ffdhe2048;\n"),
            "ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1:prime256v1:secp521r1;\n",
        )

    def test_never_drops_secp521r1_or_rewrites_compliant_lists(self) -> None:
        for line in ("ssl_ecdh_curve secp384r1;\n", "ssl_ecdh_curve X25519MLKEM768:X25519;\n"):
            self.assertEqual(rw(line), line)

    def test_version_gate_note(self) -> None:
        n = notes("ssl_ecdh_curve X25519:prime256v1;\n")
        self.assertTrue(any("OpenSSL >= 3.5" in x and "nginx -V" in x and "nginx -t" in x for x in n), n)


class TestIkeRewrite(unittest.TestCase):
    """P2: MODP<=2048 -> MODP-3072 (non-ECC fallback), never ECP-384; esp_proposals handled like proposals."""

    def test_strongswan_proposals_and_nested_esp_proposals(self) -> None:
        self.assertEqual(rw("    proposals = aes256-sha256-modp2048\n"), "    proposals = aes256-sha256-modp3072\n")
        self.assertEqual(
            rw("    children { net { esp_proposals = aes256gcm16-modp2048 } }\n"),
            "    children { net { esp_proposals = aes256gcm16-modp3072 } }\n",
        )
        self.assertEqual(rw("ah_proposals = sha256-modp1024\n"), "ah_proposals = sha256-modp3072\n")

    def test_rfc5114_groups_and_libreswan_forms(self) -> None:
        self.assertEqual(rw("proposals = aes256-sha256-modp2048s256\n"), "proposals = aes256-sha256-modp3072\n")
        self.assertEqual(rw("ike=aes256-sha2;modp2048,aes128-sha1;dh14\n"), "ike=aes256-sha2;modp3072,aes128-sha1;dh15\n")
        self.assertEqual(rw("esp=aes_gcm256;dh2 # x\n"), "esp=aes_gcm256;dh15 # x\n")
        self.assertEqual(rw("ike=aes256-sha256-modp2048!\n"), "ike=aes256-sha256-modp3072!\n")

    def test_never_moves_to_ecp384_and_keeps_strong_groups(self) -> None:
        for line in ("proposals = aes256-sha256-modp2048\n", "ike=aes256-sha2;dh14\n", "esp=aes256-modp1536\n"):
            self.assertNotIn("ecp384", rw(line))
            self.assertNotIn("dh20", rw(line))
        keep = "proposals = aes256-sha384-modp4096,aes256-sha384-ecp384\n"
        self.assertEqual(rw(keep), keep)

    def test_prose_is_not_rewritten(self) -> None:
        for line in ("description: esp = modp2048 rocks\n", "# proposals = modp2048\n"):
            self.assertEqual(rw(line), line)

    def test_ike_note_recommends_rfc9370_and_staged_ppk(self) -> None:
        n = " ".join(notes("proposals = aes256-sha256-modp2048\n"))
        for needle in ("MODP-3072", "RFC 9370", "RFC 8784", "permit", "insist"):
            self.assertIn(needle, n)

    def test_tls_ffdhe2048_to_ffdhe3072(self) -> None:
        self.assertEqual(rw("Groups = ffdhe2048:secp384r1\n"), "Groups = ffdhe3072:secp384r1\n")


class TestPlannerEndToEnd(unittest.TestCase):
    """The independent-validation synthetic tree, rebuilt at run time."""

    def test_synthetic_tree_diffs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            (t / "ssh").mkdir()
            (t / "ssh/sshd_config").write_text(
                "HostKey /etc/ssh/ssh_host_rsa_key\n"
                "HostKeyAlgorithms ssh-rsa,rsa-sha2-512\n"
                "PubkeyAcceptedAlgorithms ssh-rsa,ssh-ed25519\n"
                "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n",
                encoding="utf-8",
            )
            (t / "nginx").mkdir()
            (t / "nginx/site.conf").write_text(
                "server {\n  ssl_ecdh_curve X25519:prime256v1:secp384r1;\n}\n", encoding="utf-8"
            )
            (t / "ipsec").mkdir()
            (t / "ipsec/swanctl.conf").write_text(
                "connections {\n  corp {\n    proposals = aes256-sha256-modp2048\n"
                "    children { net { esp_proposals = aes256gcm16-modp2048 } }\n  }\n}\n",
                encoding="utf-8",
            )
            plan = generate_industry_remediation_plan(t)
            diffs = {d["file"]: d["unified_diff"] for d in plan["dry_run_patch_diffs"]}
            ssh = diffs["ssh/sshd_config"]
            self.assertIn("+HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256\n", ssh)
            self.assertIn("+PubkeyAcceptedAlgorithms rsa-sha2-512,rsa-sha2-256,ssh-ed25519\n", ssh)
            self.assertIn(
                "+KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256\n",
                ssh,
            )
            self.assertNotIn("+HostKeyAlgorithms ecdsa", ssh)
            self.assertIn("+  ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1:prime256v1;\n", diffs["nginx/site.conf"])
            ipsec = diffs["ipsec/swanctl.conf"]
            self.assertIn("+    proposals = aes256-sha256-modp3072\n", ipsec)
            self.assertIn("+    children { net { esp_proposals = aes256gcm16-modp3072 } }\n", ipsec)
            self.assertNotIn("ecp384", ipsec)
            self.assertEqual(plan["version"], "1.3.0-planner-recommendations")


if __name__ == "__main__":
    unittest.main()

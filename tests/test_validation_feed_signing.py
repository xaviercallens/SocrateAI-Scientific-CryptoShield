"""Validation tests for threat-feed freshness, key-set rotation and fail-closed signing defaults (F1).

All signing keys are generated at run time (OpenSSL, in memory or in a temporary directory) and are
discarded at the end of each test. No key material is stored in the repository.
"""

from __future__ import annotations

import copy
import inspect
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto import threat_feed as tf  # noqa: E402

SHIPPED_FEED = ROOT / "feeds" / "cryptoshield_threat_feed_v1.json"
UTC = "%Y-%m-%dT%H:%M:%SZ"
_SIG_FIELDS = ("feed_sha256", "feed_hmac_sha384", "feed_sig_alg", "feed_signature_b64", "feed_signer_key_id")


def _ephemeral_p384() -> tuple[str, str]:
    priv = subprocess.run(
        ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout"],
        check=True, capture_output=True,
    ).stdout
    pub = subprocess.run(["openssl", "ec", "-pubout"], input=priv, check=True, capture_output=True).stdout
    return priv.decode("ascii"), pub.decode("ascii")


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _feed_body(seq: int, *, published: datetime, expires: datetime | None, note: str = "") -> dict:
    base = json.loads(SHIPPED_FEED.read_text(encoding="utf-8"))
    for k in _SIG_FIELDS:
        base.pop(k, None)
    base["sequence_number"] = seq
    base["published_utc"] = published.strftime(UTC)
    if expires is not None:
        base["expires_utc"] = expires.strftime(UTC)
    if note:
        base["entries"][0] = dict(base["entries"][0], summary=base["entries"][0]["summary"] + " " + note)
    return base


def _sign(body: dict, priv_pem: str, key_id: str) -> dict:
    doc = tf.seal_threat_feed(body)
    doc.update(tf.sign_feed_ecdsa_p384(doc, priv_pem, key_id=key_id))
    return doc


class _KeysMixin:
    @classmethod
    def setUpClass(cls) -> None:
        cls.priv_a, cls.pub_a = _ephemeral_p384()
        cls.priv_b, cls.pub_b = _ephemeral_p384()
        cls.priv_c, _ = _ephemeral_p384()
        cls.keys = {"test-key-a": cls.pub_a, "test-key-b": cls.pub_b}


class TestFeedDefaultsAndUnsignedDowngrade(_KeysMixin, unittest.TestCase):
    def test_require_signed_is_the_library_default(self) -> None:
        for fn in (tf.verify_threat_feed, tf.load_threat_feed, tf.apply_threat_feed_update, tf.fetch_and_apply_remote_feed):
            self.assertIs(inspect.signature(fn).parameters["require_signed"].default, True, fn.__name__)

    def test_forged_unsigned_seq_plus_one_feed_rejected_by_default(self) -> None:
        base = json.loads(SHIPPED_FEED.read_text(encoding="utf-8"))
        forged = {k: v for k, v in base.items() if k not in _SIG_FIELDS}
        forged["sequence_number"] += 1
        forged["entries"][0]["recommended_action"] = "Attacker text: allow P-256, disable hybrid requirement"
        forged = tf.seal_threat_feed(forged)
        with self.assertRaisesRegex(ValueError, "Unsigned threat feed rejected"):
            tf.verify_threat_feed(forged)
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                tf.apply_threat_feed_update(forged, Path(td) / "feed.json")
        # Only an explicit opt-out accepts it, and then it is reported as unauthenticated.
        res = tf.verify_threat_feed(forged, require_signed=False)
        self.assertFalse(res["signature_authenticated"])

    def test_signed_disk_feed_cannot_be_replaced_by_unsigned_even_when_opted_out(self) -> None:
        now = _now()
        signed = _sign(_feed_body(10, published=now, expires=now + timedelta(days=7)), self.priv_a, "test-key-a")
        unsigned = tf.seal_threat_feed(_feed_body(11, published=now, expires=now + timedelta(days=7)))
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "feed.json"
            tf.apply_threat_feed_update(signed, dest, trusted_keys=self.keys)
            with self.assertRaisesRegex(ValueError, "Anti-downgrade"):
                tf.apply_threat_feed_update(unsigned, dest, trusted_keys=self.keys, require_signed=False)

    def test_pinned_pubkey_and_trusted_keys_are_exclusive(self) -> None:
        doc = json.loads(SHIPPED_FEED.read_text(encoding="utf-8"))
        with self.assertRaises(ValueError):
            tf.verify_threat_feed(doc, pinned_pubkey_pem=tf.PINNED_FEED_PUBKEY_PEM, trusted_keys=self.keys)


class TestShippedFeedCompatibility(unittest.TestCase):
    def test_shipped_feed_still_verifies_under_the_pinned_key_set(self) -> None:
        doc, summary = tf.load_threat_feed(SHIPPED_FEED)
        self.assertTrue(summary["asymmetric_sig_verified"])
        self.assertEqual(summary["signer_key_id"], tf.FEED_SIGNER_KEY_ID)
        self.assertEqual(summary["freshness"], "NO_EXPIRY_LEGACY")
        self.assertIsNone(summary["expires_utc"])
        self.assertIn(tf.FEED_SIGNER_KEY_ID, tf.TRUSTED_FEED_KEYS)
        _, builtin = tf.load_threat_feed(None)
        self.assertTrue(builtin["signature_authenticated"])

    def test_applying_a_legacy_feed_needs_an_explicit_opt_in(self) -> None:
        doc = json.loads(SHIPPED_FEED.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "feed.json"
            with self.assertRaisesRegex(ValueError, "expires_utc"):
                tf.apply_threat_feed_update(doc, dest)
            self.assertFalse(dest.exists())
            receipt = tf.apply_threat_feed_update(doc, dest, allow_legacy_no_expiry=True)
            self.assertTrue(receipt["asymmetric_sig_verified"])

    def test_cli_apply_legacy_feed_fails_closed_with_upgrade_hint(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "active.json"
            base = [sys.executable, "-m", "socrate_crypto.cli", "threat-feed", "--feed", str(dest), "--apply", str(SHIPPED_FEED)]
            p1 = subprocess.run(base, capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(p1.returncode, 2)
            self.assertIn("allow-legacy-no-expiry", p1.stdout)
            p2 = subprocess.run(base + ["--allow-legacy-no-expiry"], capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(p2.returncode, 0, p2.stdout)

    def test_cli_verify_unsigned_feed_requires_allow_unsigned(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        doc = json.loads(SHIPPED_FEED.read_text(encoding="utf-8"))
        unsigned = tf.seal_threat_feed({k: v for k, v in doc.items() if k not in _SIG_FIELDS})
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "unsigned.json"
            path.write_text(json.dumps(unsigned), encoding="utf-8")
            cmd = [sys.executable, "-m", "socrate_crypto.cli", "threat-feed", "--feed", str(path), "--verify"]
            self.assertEqual(subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60).returncode, 2)
            ok = subprocess.run(cmd + ["--allow-unsigned"], capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(ok.returncode, 0, ok.stdout)
            self.assertFalse(json.loads(ok.stdout)["signature_authenticated"])


class TestFreshnessFreezeAndReplay(_KeysMixin, unittest.TestCase):
    def test_freeze_expired_feed_is_rejected(self) -> None:
        now = _now()
        doc = _sign(_feed_body(20, published=now - timedelta(days=40), expires=now - timedelta(days=10)), self.priv_a, "test-key-a")
        with self.assertRaisesRegex(ValueError, "Stale threat feed"):
            tf.verify_threat_feed(doc, trusted_keys=self.keys)
        # The same signed bytes were fine while fresh: the signature is valid, only time moved on.
        res = tf.verify_threat_feed(doc, trusted_keys=self.keys, now_utc=now - timedelta(days=20))
        self.assertEqual(res["freshness"], "FRESH")
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError, "Stale"):
                tf.apply_threat_feed_update(doc, Path(td) / "f.json", trusted_keys=self.keys)

    def test_freeze_expired_feed_on_disk_fails_closed_on_load(self) -> None:
        now = _now()
        doc = _sign(_feed_body(21, published=now - timedelta(days=3), expires=now + timedelta(days=1)), self.priv_a, "test-key-a")
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "f.json"
            tf.apply_threat_feed_update(doc, dest, trusted_keys=self.keys)
            tf.load_threat_feed(dest, trusted_keys=self.keys)
            with self.assertRaisesRegex(ValueError, "Stale"):
                tf.load_threat_feed(dest, trusted_keys=self.keys, now_utc=now + timedelta(days=2))

    def test_expiry_sanity_bounds(self) -> None:
        now = _now()
        cases = {
            "later than published_utc": _feed_body(22, published=now, expires=now),
            "more than": _feed_body(22, published=now, expires=now + timedelta(days=tf.MAX_FEED_VALIDITY_DAYS + 1)),
            "in the future": _feed_body(22, published=now + timedelta(days=1), expires=now + timedelta(days=5)),
        }
        for msg, body in cases.items():
            with self.subTest(msg=msg), self.assertRaisesRegex(ValueError, msg):
                tf.verify_threat_feed(_sign(body, self.priv_a, "test-key-a"), trusted_keys=self.keys)
        bad = _feed_body(22, published=now, expires=now + timedelta(days=1))
        bad["expires_utc"] = "tomorrow"
        with self.assertRaisesRegex(ValueError, "strict UTC"):
            tf.verify_threat_feed(_sign(bad, self.priv_a, "test-key-a"), trusted_keys=self.keys)

    def test_replay_and_rollback_rejected(self) -> None:
        now = _now()
        exp = now + timedelta(days=7)
        v1 = _sign(_feed_body(100, published=now, expires=exp), self.priv_a, "test-key-a")
        v2 = _sign(_feed_body(101, published=now, expires=exp), self.priv_a, "test-key-a")
        v2_other = _sign(_feed_body(101, published=now, expires=exp, note="substituted"), self.priv_a, "test-key-a")
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "f.json"
            tf.apply_threat_feed_update(v1, dest, trusted_keys=self.keys)
            tf.apply_threat_feed_update(v2, dest, trusted_keys=self.keys)
            # Rollback: an older, validly signed, still-fresh feed is refused.
            with self.assertRaisesRegex(ValueError, "Anti-rollback"):
                tf.apply_threat_feed_update(v1, dest, trusted_keys=self.keys)
            # Replay with substitution: same sequence number, different signed content.
            with self.assertRaisesRegex(ValueError, "already active"):
                tf.apply_threat_feed_update(v2_other, dest, trusted_keys=self.keys)
            # Re-applying the identical active feed is an idempotent no-op, not a state change.
            receipt = tf.apply_threat_feed_update(v2, dest, trusted_keys=self.keys)
            self.assertEqual(receipt["new_sequence"], 101)
            self.assertEqual(json.loads(dest.read_text(encoding="utf-8"))["feed_sha256"], v2["feed_sha256"])
            # Once it expires, even the identical feed is refused (freeze/replay window is bounded).
            with self.assertRaisesRegex(ValueError, "Stale"):
                tf.apply_threat_feed_update(v2, dest, trusted_keys=self.keys, now_utc=exp + timedelta(seconds=1))

    def test_rollback_via_in_memory_verify(self) -> None:
        now = _now()
        v1 = _sign(_feed_body(5, published=now, expires=now + timedelta(days=7)), self.priv_a, "test-key-a")
        with self.assertRaisesRegex(ValueError, "Anti-rollback"):
            tf.verify_threat_feed(v1, trusted_keys=self.keys, current_sequence=6)


class TestKeySetRotation(_KeysMixin, unittest.TestCase):
    def _doc(self, priv: str, kid: str, seq: int = 300) -> dict:
        now = _now()
        return _sign(_feed_body(seq, published=now, expires=now + timedelta(days=7)), priv, kid)

    def test_rotation_accepts_any_trusted_key_id(self) -> None:
        for priv, kid in ((self.priv_a, "test-key-a"), (self.priv_b, "test-key-b")):
            res = tf.verify_threat_feed(self._doc(priv, kid), trusted_keys=self.keys)
            self.assertEqual(res["signer_key_id"], kid)

    def test_rotation_across_updates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "f.json"
            tf.apply_threat_feed_update(self._doc(self.priv_a, "test-key-a", 300), dest, trusted_keys=self.keys)
            r = tf.apply_threat_feed_update(self._doc(self.priv_b, "test-key-b", 301), dest, trusted_keys=self.keys)
            self.assertEqual(r["signer_key_id"], "test-key-b")
            # After the old key is retired, its feeds are refused even with a higher sequence number.
            with self.assertRaisesRegex(ValueError, "revoked"):
                tf.apply_threat_feed_update(
                    self._doc(self.priv_a, "test-key-a", 302), dest,
                    trusted_keys={"test-key-b": self.pub_b}, revoked_key_ids=["test-key-a"],
                )

    def test_unknown_and_revoked_key_ids_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "unknown key id"):
            tf.verify_threat_feed(self._doc(self.priv_c, "test-key-c"), trusted_keys=self.keys)
        with self.assertRaisesRegex(ValueError, "revoked"):
            tf.verify_threat_feed(self._doc(self.priv_a, "test-key-a"), trusted_keys=self.keys, revoked_key_ids={"test-key-a"})
        # A feed signed by an unpinned key is refused by the built-in key set as well.
        with self.assertRaisesRegex(ValueError, "unknown key id"):
            tf.verify_threat_feed(self._doc(self.priv_c, "test-key-c"))

    def test_key_id_relabel_breaks_signature(self) -> None:
        doc = self._doc(self.priv_b, "test-key-b")
        doc["feed_signer_key_id"] = "test-key-a"  # claim the other trusted key
        with self.assertRaisesRegex(ValueError, "signature verification FAILED"):
            tf.verify_threat_feed(doc, trusted_keys=self.keys)

    def test_signature_by_wrong_key_under_trusted_id_rejected(self) -> None:
        doc = self._doc(self.priv_c, "test-key-a")  # attacker key, trusted label
        with self.assertRaisesRegex(ValueError, "signature verification FAILED"):
            tf.verify_threat_feed(doc, trusted_keys=self.keys)


@unittest.skipUnless(tf.pq_cosignature_supported("ML-DSA-87"), "system OpenSSL has no ML-DSA-87 (needs >= 3.5)")
class TestOptionalPqCosignature(_KeysMixin, unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        kpath = Path(self._td.name) / "pq.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-87", "-out", str(kpath)], check=True, capture_output=True)
        self.pq_priv = kpath.read_text(encoding="ascii")
        self.pq_pub = subprocess.run(["openssl", "pkey", "-in", str(kpath), "-pubout"], check=True, capture_output=True, text=True).stdout
        kpath.unlink()

    def tearDown(self) -> None:
        self._td.cleanup()

    def _cosigned(self) -> dict:
        now = _now()
        doc = _sign(_feed_body(400, published=now, expires=now + timedelta(days=7)), self.priv_a, "test-key-a")
        doc.update(tf.sign_feed_pq_cosignature(doc, self.pq_priv, "test-pq-1"))
        return doc

    def test_pq_cosignature_verifies_and_binds_the_body(self) -> None:
        doc = self._cosigned()
        pq_keys = {"test-pq-1": self.pq_pub}
        res = tf.verify_threat_feed(doc, trusted_keys=self.keys, trusted_pq_keys=pq_keys, require_pq_cosignature=True)
        self.assertTrue(res["pq_cosignature_verified"])
        self.assertTrue(res["asymmetric_sig_verified"])
        tampered = copy.deepcopy(doc)
        tampered["feed_pq_signature_b64"] = doc["feed_pq_signature_b64"][:-8] + "AAAAAAA="
        with self.assertRaisesRegex(ValueError, "post-quantum"):
            tf.verify_threat_feed(tampered, trusted_keys=self.keys, trusted_pq_keys=pq_keys)

    def test_required_pq_cosignature_missing_fails(self) -> None:
        now = _now()
        doc = _sign(_feed_body(401, published=now, expires=now + timedelta(days=7)), self.priv_a, "test-key-a")
        with self.assertRaisesRegex(ValueError, "post-quantum"):
            tf.verify_threat_feed(doc, trusted_keys=self.keys, trusted_pq_keys={"test-pq-1": self.pq_pub}, require_pq_cosignature=True)

    def test_pq_cosignature_is_optional_by_default(self) -> None:
        res = tf.verify_threat_feed(self._cosigned(), trusted_keys=self.keys)
        self.assertFalse(res["pq_cosignature_verified"])  # no PQ key pinned: ignored, ECDSA still required
        self.assertTrue(res["signature_authenticated"])


if __name__ == "__main__":
    unittest.main()

"""Regression tests for Dec 2026 AI-math epistemic updates, L_q[1/2, c] sensitivity, and P3/P5/P6 fixes."""

from __future__ import annotations

import datetime
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from socrate_crypto import cbom as CBOM  # noqa: E402
from socrate_crypto import classical_models as CM  # noqa: E402
from socrate_crypto import epistemic as EP  # noqa: E402
from socrate_crypto import patch_kit as PK  # noqa: E402
from socrate_crypto import risk_engine as RE  # noqa: E402
from socrate_crypto import siem_governance as SG  # noqa: E402
from socrate_crypto import standard_matcher as SM  # noqa: E402
from socrate_crypto import threat_feed as TF  # noqa: E402
from socrate_crypto.curves import CURVE_CATALOG  # noqa: E402


class TestDec2026AiMathAndP3P5P6Fixes(unittest.TestCase):
    def test_new_dec2026_epistemic_sources_are_valid_and_legacy_intact(self) -> None:
        expected_new = (
            "DOW-CSA-PQC-2026-12-01",
            "NIST-AI-CRYPTO-STATEMENT-2026-12-03",
            "ANSSI-AI-CRYPTO-2026-12-04",
            "ANTHROPIC-OPENAI-JOINT-2026-12-05",
            "BSI-AI-CRYPTO-2026-12-18",
            "ANTHROPIC-LATTICES-2026-11-30",
            "SUTHERLAND-MIT-BSD-2026-12-24",
            "GOOGLE-COGENTIC-GEMINI4-2026-12-18",
            "HARVARD-SEAS-VP-VNP-2026-12-17",
            "hexagon:2610.00577v1",
            "ePrint2026/3187",
            "ePrint2026/3020",
            "ePrint2026/3145",
            "hexagon:2612.02490v1",
            "hexagon:2612.03048v1",
            "hexagon:2612.02475v1",
        )
        for sid in expected_new:
            self.assertIn(sid, EP.SOURCE_REGISTRY, sid)
            entry = EP.SOURCE_REGISTRY[sid]
            self.assertEqual(EP.source_entry_problems(sid, entry), [], sid)
            self.assertTrue(entry["source_url"].startswith("https://"), sid)
            datetime.datetime.strptime(entry["retrieved_utc"], "%Y-%m-%dT%H:%M:%SZ")

        # Legacy EXTERNAL_CLAIM_UNVERIFIED markers remain untouched
        for legacy_id in ("NSA-PP-26-4956", "CHROME-164-P256-CA", "RFC10024", "ALPOGE-CLAUDE-RH-GRH", "CIRG-2026-LATTICE"):
            self.assertEqual(EP.SOURCE_REGISTRY[legacy_id]["tag"], EP.EXTERNAL_CLAIM_UNVERIFIED, legacy_id)

    def test_l_half_ecdlp_sensitivity_math_and_m4_isolation(self) -> None:
        p256 = CM.evaluate_subexponential_ecdlp_sensitivity(CURVE_CATALOG["P-256"])
        p384 = CM.evaluate_subexponential_ecdlp_sensitivity(CURVE_CATALOG["P-384"])
        p521 = CM.evaluate_subexponential_ecdlp_sensitivity(CURVE_CATALOG["P-521"])

        self.assertAlmostEqual(p256.leading_term_c_sqrt12_log2, 151.5, delta=0.1)
        self.assertAlmostEqual(p256.leading_term_c_2_log2, 87.47, delta=0.1)
        self.assertAlmostEqual(p384.leading_term_c_2_log2, 111.25, delta=0.1)
        self.assertAlmostEqual(p521.leading_term_c_2_log2, 133.07, delta=0.1)
        # Diminishing marginal returns vs Pollard rho (+64 bits for P-256 -> P-384)
        self.assertLess(p384.marginal_gain_over_256b_c_2_bits, 25.0)
        self.assertFalse(p256.practical_break_at_deployed_sizes)
        self.assertEqual(p256.epistemic_tag, EP.HYPOTHETICAL)
        self.assertEqual(EP.unknown_sources(p256.sources), [])
        # Strict M4 isolation: risk_engine composite scores remain unaffected
        self.assertEqual(RE.assess_curve(CURVE_CATALOG["P-384"]).risk_tier, "INTERIM_STOPGAP")

    def test_p3_wave1_templates_drop_r_over_3_and_use_hybrid_kex(self) -> None:
        pairs = [
            ("p0_webpki_tls/nginx_p384_tls13.conf", "patches/wave1/p0_webpki_tls/nginx_p384_tls13.conf"),
            ("p1_ssh_jwt_signing/sshd_p384_hardened.conf", "patches/wave1/p1_ssh_jwt_signing/sshd_p384_hardened.conf"),
        ]
        for key, rel in pairs:
            kit_text = PK.PATCH_FILES[key]
            disk_text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertEqual(kit_text, disk_text, rel)
            self.assertNotIn("128b at r/3", disk_text)
            self.assertIn("does not mitigate", disk_text.lower().replace("do not", "does not"))
        self.assertIn("ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:secp384r1:secp521r1;", PK.PATCH_FILES["p0_webpki_tls/nginx_p384_tls13.conf"])
        self.assertIn("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,", PK.PATCH_FILES["p1_ssh_jwt_signing/sshd_p384_hardened.conf"])

    def test_p5_siem_governance_and_policy_nist_ir8547_dates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "app.conf").write_text("ssl_ecdh_curve X25519;\n", encoding="utf-8")
            doc = CBOM.build_cyclonedx_cbom(target_dir=Path(td))
            fw = SG.evaluate_compliance_frameworks(doc)
            nist = next(f for f in fw["frameworks"] if f["framework_id"] == "NIST-IR-8547")
            joined = " ".join(nist["gaps"])
            self.assertIn("2035", joined)
            self.assertNotIn("before 2030", joined)
        for rel in (
            "src/socrate_crypto/siem_governance.py",
            "patches/industry_plan_b/b6_cbom_siem_governance/cbom_governance_policy.json",
            "docs/PQC_RUNUX_AND_QC_RESISTANCE.md",
        ):
            txt = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("NIST IR 8547 (Oct 27, 2026)", txt, rel)
            self.assertNotIn("`NIST IR 8547` Oct 2026", txt, rel)

    def test_p6_cbom_rfc8410_oids_and_d5_secrets_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            (work / "nginx.conf").write_text("ssl_ecdh_curve prime256v1:X25519;\n", encoding="utf-8")
            synth = hashlib.sha256(b"dec2026-p6-secret-test").hexdigest()
            (work / "wallet.env").write_text(f"ETH_PRIVATE_KEY=0x{synth}\n", encoding="utf-8")
            doc = CBOM.build_cyclonedx_cbom(target_dir=work)

            by_name = {c["name"]: c for c in doc["components"]}
            self.assertEqual(by_name["Curve25519"]["cryptoProperties"].get("oid"), "1.3.101.110")
            self.assertEqual(
                by_name["Curve25519"]["cryptoProperties"]["algorithmProperties"].get("parameterSetIdentifier"),
                "255",
            )
            self.assertEqual(CBOM._resolve_curve_oid("Curve25519", "signature"), "1.3.101.112")
            self.assertEqual(CBOM._resolve_curve_oid("Curve448", "key-agree"), "1.3.101.111")
            self.assertEqual(CBOM._resolve_curve_oid("Curve448", "signature"), "1.3.101.113")
            self.assertEqual(CBOM._resolve_curve_oid("BrainpoolP384r1", "key-agree"), "1.3.36.3.3.2.8.1.1.11")

            sec_comps = [
                c for c in doc["components"]
                if c["cryptoProperties"]["assetType"] == "related-crypto-material"
            ]
            self.assertEqual(len(sec_comps), 1)
            self.assertEqual(sec_comps[0]["cryptoProperties"]["relatedCryptoMaterialProperties"]["state"], "compromised")

            matched = SM.match_cbom_to_plan_b(doc)
            self.assertEqual(matched["unmapped_count"], 0)
            self.assertGreaterEqual(matched["priority_counts"].get("P0", 0), 1)

    def test_dec2026_threat_feed_proposal_and_signed_feed_intact(self) -> None:
        prop_path = ROOT / "feeds/proposals/dec2026_ai_math_advisories_draft.json"
        prop = json.loads(prop_path.read_text(encoding="utf-8"))
        self.assertEqual(prop["status"], "UNSIGNED_DRAFT_PROPOSAL")
        pub = datetime.datetime.strptime(prop["proposed_published_utc"], "%Y-%m-%dT%H:%M:%SZ")
        exp = datetime.datetime.strptime(prop["proposed_expires_utc"], "%Y-%m-%dT%H:%M:%SZ")
        self.assertLessEqual((exp - pub).days, 180)
        self.assertGreaterEqual(len(prop["entries"]), 3)
        for entry in prop["entries"]:
            self.assertEqual(EP.unknown_sources(entry["sources"]), [], entry["entry_id"])

        # Shipped signed feed remains intact and verifies cleanly
        shipped = json.loads((ROOT / "feeds/cryptoshield_threat_feed_v1.json").read_text(encoding="utf-8"))
        summary = TF.verify_threat_feed(shipped)
        self.assertTrue(summary["verified"])
        self.assertTrue(summary["signature_authenticated"])


if __name__ == "__main__":
    unittest.main()

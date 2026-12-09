"""Validation findings P3-P6 (matcher side): new OIDs and aliases, family-only identifiers, and wording.

OIDs were checked against FIPS 203/204/205 and the NIST CSOR registry (sigAlgs arc 2.16.840.1.101.3.4.3,
kems arc 2.16.840.1.101.3.4.4), PKCS #1 / RFC 8017 and RFC 5758.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.standard_matcher import (  # noqa: E402
    STANDARD_ALGORITHM_CATALOG,
    match_cbom_to_plan_b,
    match_standard_algorithm,
    match_worst_case_standards,
)


def name_of(q: str) -> str:
    hit = match_standard_algorithm(q)
    assert hit is not None, q
    return hit["canonical_name"]


def entry(name: str):
    return next(e for e in STANDARD_ALGORITHM_CATALOG if e.canonical_name == name)


class TestNewSpecificIdentifiers(unittest.TestCase):
    def test_catalog_size_unchanged(self) -> None:
        # New identifiers are aliases of existing profiles; the 43-profile catalog is unchanged.
        self.assertEqual(len(STANDARD_ALGORITHM_CATALOG), 43)

    def test_ssh_kex_and_key_names(self) -> None:
        cases = {
            "curve25519-sha256": "Curve25519-X25519",
            "curve25519-sha256@libssh.org": "Curve25519-X25519",
            "ecdh-sha2-nistp256": "NIST-P256",
            "ecdh-sha2-nistp384": "NIST-P384",
            "ecdh-sha2-nistp521": "NIST-P521",
            "mlkem768x25519-sha256": "OPENSSH-HYBRID-PQC-KEX",
            "sntrup761x25519-sha512": "OPENSSH-HYBRID-PQC-KEX",
            "sntrup761x25519-sha512@openssh.com": "OPENSSH-HYBRID-PQC-KEX",
            "diffie-hellman-group14-sha1": "MODP-1536-2048-FFDHE2048",
            "diffie-hellman-group14-sha256": "MODP-1536-2048-FFDHE2048",
        }
        for q, expected in cases.items():
            self.assertEqual(name_of(q), expected, q)
        self.assertTrue(match_standard_algorithm("mlkem768x25519-sha256")["quantum_resistant_or_hndl_safe"])

    def test_ml_kem_and_ml_dsa_oids(self) -> None:
        cases = {
            "2.16.840.1.101.3.4.4.1": "NIST-PQC-CAT1-CAT3",       # ML-KEM-512
            "2.16.840.1.101.3.4.4.2": "RFC10024-X25519MLKEM768",  # ML-KEM-768 (grouped with the 768 hybrid)
            "2.16.840.1.101.3.4.4.3": "CNSA2-MLKEM1024-MLDSA87",  # ML-KEM-1024 (pre-existing)
            "2.16.840.1.101.3.4.3.17": "NIST-PQC-CAT1-CAT3",      # ML-DSA-44
            "2.16.840.1.101.3.4.3.18": "NIST-PQC-CAT1-CAT3",      # ML-DSA-65
            "2.16.840.1.101.3.4.3.19": "CNSA2-MLKEM1024-MLDSA87", # ML-DSA-87 (pre-existing)
            "id-alg-ml-kem-512": "NIST-PQC-CAT1-CAT3",
            "id-ml-dsa-65": "NIST-PQC-CAT1-CAT3",
        }
        for q, expected in cases.items():
            self.assertEqual(name_of(q), expected, q)

    def test_slh_dsa_oids_20_to_31(self) -> None:
        names = [
            "sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s", "sha2-256f",
            "shake-128s", "shake-128f", "shake-192s", "shake-192f", "shake-256s", "shake-256f",
        ]
        for i, ps in enumerate(names):
            oid = f"2.16.840.1.101.3.4.3.{20 + i}"
            self.assertEqual(name_of(oid), "SLH-DSA-FIPS205", oid)
            self.assertEqual(name_of(f"slh-dsa-{ps}"), "SLH-DSA-FIPS205")
            self.assertEqual(name_of(f"id-slh-dsa-{ps}"), "SLH-DSA-FIPS205")
        # HashSLH-DSA / unassigned arcs are NOT claimed
        self.assertIsNone(match_standard_algorithm("2.16.840.1.101.3.4.3.32"))

    def test_modp3072_and_ffdhe3072_are_the_non_ecc_fallback(self) -> None:
        for q in ("modp3072", "group15", "dh15", "ffdhe3072", "ffdhe4096"):
            self.assertEqual(name_of(q), "RSA-3072-4096", q)


class TestFamilyOnlyIdentifiers(unittest.TestCase):
    """rsaEncryption / sha*WithRSAEncryption / ecdsa-with-SHA* / rsa-sha2-* name a family, not a size or curve."""

    RSA_IDS = (
        "rsaEncryption", "1.2.840.113549.1.1.1",
        "sha256WithRSAEncryption", "1.2.840.113549.1.1.11",
        "sha384WithRSAEncryption", "1.2.840.113549.1.1.12",
        "sha512WithRSAEncryption", "1.2.840.113549.1.1.13",
        "rsassaPss", "1.2.840.113549.1.1.10",
        "rsa-sha2-256", "rsa-sha2-512",
        "rsa-sha2-512-cert-v01@openssh.com",
    )
    ECDSA_IDS = (
        "id-ecPublicKey", "1.2.840.10045.2.1",
        "ecdsa-with-SHA224", "1.2.840.10045.4.3.1",
        "ecdsa-with-SHA256", "1.2.840.10045.4.3.2",
        "ecdsa-with-SHA384", "1.2.840.10045.4.3.3",
        "ecdsa-with-SHA512", "1.2.840.10045.4.3.4",
    )

    def test_alone_they_fall_back_fail_closed_and_say_so(self) -> None:
        for q in self.RSA_IDS:
            hit = match_standard_algorithm(q)
            self.assertEqual(hit["canonical_name"], "RSA-2048", q)
            self.assertTrue(hit["generic_identifier"])
            self.assertEqual(hit["identifier_family"], "RSA")
            self.assertIn("modulus", hit["generic_note"])
        for q in self.ECDSA_IDS:
            hit = match_standard_algorithm(q)
            self.assertEqual(hit["canonical_name"], "NIST-P256", q)
            self.assertTrue(hit["generic_identifier"])
            self.assertIn("does not imply the P-384 curve", hit["generic_note"])

    def test_ecdsa_with_sha384_is_not_the_p384_curve(self) -> None:
        # Regression: ecdsa-with-SHA384 used to resolve to NIST-P384 (signature algorithm confused with curve).
        self.assertNotEqual(name_of("ecdsa-with-SHA384"), "NIST-P384")
        self.assertNotIn("ecdsa-with-sha384", entry("NIST-P384").aliases)
        self.assertNotIn("ecdsa-with-sha256", entry("NIST-P256").aliases)

    def test_specific_identifier_of_same_family_wins(self) -> None:
        worst, hits = match_worst_case_standards(["ecdsa-with-SHA384", "secp384r1"])
        self.assertEqual(worst["canonical_name"], "NIST-P384")
        self.assertEqual([h["canonical_name"] for h in hits], ["NIST-P384"])
        worst, _ = match_worst_case_standards(["sha256WithRSAEncryption", "RSA-4096"])
        self.assertEqual(worst["canonical_name"], "RSA-3072-4096")
        worst, _ = match_worst_case_standards(["rsa-sha2-512", "RSA-2048"])
        self.assertEqual(worst["canonical_name"], "RSA-2048")
        self.assertFalse(worst["generic_identifier"])
        # A different family does not suppress the generic hit
        worst, hits = match_worst_case_standards(["ecdsa-with-SHA384", "RSA-4096"])
        self.assertIn("NIST-P256", [h["canonical_name"] for h in hits])

    def test_cbom_component_with_family_oid_and_specific_curve(self) -> None:
        doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "type": "cryptographic-asset", "name": "ecdsa-with-SHA384",
                    "cryptoProperties": {"assetType": "algorithm", "oid": "1.2.840.10045.4.3.3",
                                         "algorithmProperties": {"primitive": "signature", "curve": "P-384"}},
                },
                {
                    "type": "cryptographic-asset", "name": "rsaEncryption",
                    "cryptoProperties": {"assetType": "algorithm", "oid": "1.2.840.113549.1.1.1",
                                         "algorithmProperties": {"primitive": "signature"}},
                },
            ],
        }
        res = match_cbom_to_plan_b(doc)
        by_name = {m["cbom_component"]: m for m in res["matches"]}
        self.assertEqual(by_name["ecdsa-with-SHA384"]["matched_standard"], "NIST-P384")
        self.assertFalse(by_name["ecdsa-with-SHA384"]["generic_identifier_only"])
        self.assertEqual(by_name["rsaEncryption"]["matched_standard"], "RSA-2048")
        self.assertTrue(by_name["rsaEncryption"]["generic_identifier_only"])
        # P-384 is INTERIM_OK for compliance but still HNDL-exposed
        self.assertEqual(res["hndl_exposed_count"], 2)


class TestRecommendationWording(unittest.TestCase):
    def test_p3_p384_is_not_presented_as_an_ecdlp_hedge(self) -> None:
        p384 = entry("NIST-P384")
        self.assertIn("does NOT mitigate a structural ECDLP advance", p384.plan_b_quick_match)
        self.assertIn("CNSA 1.0", p384.plan_b_quick_match)
        self.assertIn("RSA-3072/4096", p384.plan_b_quick_match)
        self.assertIn("ML-DSA/SLH-DSA/LMS", p384.plan_b_quick_match)
        self.assertFalse(p384.quantum_resistant_or_hndl_safe)
        for name in ("NIST-P256", "RSA-2048", "LEGACY-ECC-SUB256", "BRAINPOOL-P256", "Ed448-SIGNATURE"):
            qm = entry(name).plan_b_quick_match
            self.assertIn("RSA-3072/4096", qm, name)
            self.assertFalse(qm.startswith("NIST-P384"), name)
        self.assertIn("non-ECC", entry("RSA-3072-4096").plan_b_quick_match)

    def test_p3_no_secp384r1_x448_hardening_claim(self) -> None:
        for e in STANDARD_ALGORITHM_CATALOG:
            blob = " ".join((e.plan_b_quick_match, e.long_term_pqc_target, e.rationale)).lower()
            self.assertNotIn("secp384r1:x448", blob, e.canonical_name)

    def test_p4_hmac_only_single_issuer_single_verifier(self) -> None:
        for name in ("JWS-ES256-HS256-RS256", "JWT-ALG-NONE"):
            e = entry(name)
            self.assertIn("ES384 -> PS384", e.plan_b_quick_match)
            self.assertIn("ML-DSA", e.plan_b_quick_match)
            self.assertIn("single issuer is also the single verifier", e.plan_b_quick_match)
            self.assertNotIn("HS384", e.long_term_pqc_target.split(";")[0])
        hs = entry("JWS-HS384-HS512")
        self.assertIn("single issuer is also the single verifier", hs.plan_b_quick_match)
        self.assertIn("ES384 -> PS384 -> ML-DSA", hs.plan_b_quick_match)

    def test_p1_ssh_recommendation(self) -> None:
        qm = entry("SSH-SHA1-DSA-FORBIDDEN").plan_b_quick_match
        self.assertIn("rsa-sha2-512,rsa-sha2-256", qm)
        self.assertIn("mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com", qm)
        self.assertNotIn("ecdsa-sha2-nistp384", qm)

    def test_p2_ike_recommendation(self) -> None:
        for name in ("LEGACY-DH-IKE-GROUPS-FORBIDDEN", "MODP-1536-2048-FFDHE2048"):
            qm = entry(name).plan_b_quick_match
            self.assertIn("RFC 9370", qm)
            self.assertIn("RFC 8784", qm)
            self.assertIn("MODP-3072", qm)
            self.assertNotIn("ECP-384 (Group 20) or", qm)

    def test_p5_ir8547_cites_draft_and_cnsa2_firmware(self) -> None:
        rsa2048 = entry("RSA-2048").standard_ids["policy"]
        self.assertIn("NIST IR 8547 ipd (initial public draft, Nov 2024)", rsa2048)
        self.assertIn("deprecated after 2030, disallowed after 2035", rsa2048)
        p384 = entry("NIST-P384")
        self.assertIn(">=128-bit ECC disallowed after 2035", p384.standard_ids["policy"])
        self.assertNotIn("2030 deprecation", p384.long_term_pqc_target)
        lms = entry("STATEFUL-HASH-SIG-LMS-XMSS").plan_b_quick_match
        self.assertIn("CNSA 2.0 firmware", lms)
        self.assertIn("ML-DSA-87", lms)
        self.assertIn("non-CNSA", lms)
        self.assertIn("not on the CNSA 2.0 list", entry("SLH-DSA-FIPS205").plan_b_quick_match)


if __name__ == "__main__":
    unittest.main()

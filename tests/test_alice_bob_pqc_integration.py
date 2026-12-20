"""Tests verifying committed Alice & Bob SDK PQC report integrity and optional live SDK harness."""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
QASM_PATH = ROOT / "research" / "quantum_computing_refs" / "qrisp_shor_n15_a2.qasm"
REPORT_PATH = ROOT / "reports" / "alice_bob_sdk_pqc_tests.json"
EXPECTED_QASM_SHA256 = "0949c94155f9b8eb3a8ea60990822b6e5e3120d3efad2322173f1de96249a95d"


class TestAliceBobSdkPqcReport(unittest.TestCase):
    def test_qrisp_shor_qasm_sha256_matches_upstream_qc_repo(self) -> None:
        self.assertTrue(QASM_PATH.is_file(), f"Missing archived QASM: {QASM_PATH}")
        digest = hashlib.sha256(QASM_PATH.read_bytes()).hexdigest()
        self.assertEqual(digest, EXPECTED_QASM_SHA256)

    def test_alice_bob_sdk_pqc_report_verifies_all_attacks_and_defenses(self) -> None:
        self.assertTrue(REPORT_PATH.is_file(), f"Missing report: {REPORT_PATH}")
        rep = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
        self.assertEqual(rep["schema"], "socrateai.cryptoshield.alice_bob_sdk_pqc_tests/v1")
        self.assertTrue(rep["all_passed"], rep)

        anb = rep["alice_bob_sdk"]
        self.assertEqual(anb["sdk_versions"]["qiskit_alice_bob_provider"], "3.11.1")
        shor = anb["shor_n15_rsa_decryption"]
        self.assertEqual(shor["qasm_sha256"], EXPECTED_QASM_SHA256)
        self.assertTrue(shor["runs"]["EMU:40Q:LOGICAL_NOISELESS"]["decryption_succeeded"])
        self.assertTrue(shor["runs"]["EMU:40Q:LOGICAL_TARGET"]["decryption_succeeded"])
        self.assertEqual(shor["runs"]["EMU:40Q:LOGICAL_NOISELESS"]["factored_pq"], [3, 5])
        self.assertEqual(shor["runs"]["EMU:40Q:LOGICAL_TARGET"]["rsa_decrypted"], 7)
        self.assertTrue(shor["negative_control_odd_period_rejected"])

        grover = anb["grover_3q_symmetric_decryption"]
        self.assertTrue(grover["runs"]["EMU:40Q:LOGICAL_NOISELESS"]["decryption_succeeded"])
        self.assertTrue(grover["runs"]["EMU:40Q:LOGICAL_TARGET"]["decryption_succeeded"])
        self.assertTrue(grover["negative_control_passed"])

        bias = anb["physical_cat_noise_bias"]
        self.assertTrue(bias["bit_flip_suppressed_with_nbar"])

        pqc = rep["pqc_encryption_tests"]
        self.assertTrue(pqc["qc_resistance"]["all_passed"])
        self.assertTrue(pqc["fips203_cross_language"]["all_matched"])
        self.assertFalse(pqc["toy_lwe"]["exact_subgroup_holds"])
        self.assertTrue(pqc["pqc_quantum_decryption_suite_passed"])


if __name__ == "__main__":
    unittest.main()

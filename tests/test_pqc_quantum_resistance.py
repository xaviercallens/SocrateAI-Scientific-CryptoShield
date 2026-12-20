"""Unit, integration, epistemic-provenance, and Lean 4 kernel tests for PQC quantum decryption resistance."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto import cli, pqc_quantum_resistance as pqr  # noqa: E402
from socrate_crypto.epistemic import (  # noqa: E402
    EPISTEMIC_TAGS,
    unknown_sources,
    validate_tag,
)


def _walk_dicts(obj):
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _walk_dicts(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _walk_dicts(v)


def _find_lean_binary() -> str | None:
    lean_bin = shutil.which("lean")
    if lean_bin:
        return lean_bin
    elan_lean = Path.home() / ".elan" / "bin" / "lean"
    if elan_lean.is_file():
        return str(elan_lean)
    return None


class TestPqcQuantumResistanceSuite(unittest.TestCase):
    def test_shor_qft_decrypts_all_toy_rsa_and_dlp(self) -> None:
        res = pqr.run_shor_qft_decryption_test()
        self.assertTrue(res["all_toy_rsa_decrypted"])
        self.assertEqual(len(res["toy_rsa_decryption_cases"]), 4)
        for case in res["toy_rsa_decryption_cases"]:
            self.assertTrue(case["classical_rsa_broken"])
            self.assertEqual(case["rsa_decrypted_via_shor"], case["rsa_plaintext"])
            self.assertAlmostEqual(case["qft_unitarity_sum"], 1.0, places=9)
        dlp = res["toy_dlp_2d_qft"]
        self.assertTrue(dlp["classical_dlp_broken"])
        self.assertEqual(dlp["recovered_secret_x"], 7)

    def test_grover_statevector_recovers_keys_and_rejects_broken_oracle(self) -> None:
        res = pqr.run_grover_key_search_test()
        self.assertTrue(res["all_toy_keys_recovered"])
        self.assertTrue(res["negative_control_passed"])
        for run in res["live_toy_grover_recoveries"]:
            self.assertAlmostEqual(run["unitarity_norm_sum"], 1.0, places=9)
            self.assertGreater(run["target_key_probability"], 0.94)
        # AES-128 fails 128-bit ideal Grover floor; AES-256 and RFC 8784 PPK pass
        sym = {r["profile"]: r for r in res["symmetric_maxdepth_table"]}
        self.assertFalse(sym["AES-128-GCM"]["meets_128bit_ideal_grover_floor"])
        self.assertTrue(sym["AES-256-GCM-SIV"]["meets_128bit_ideal_grover_floor"])
        self.assertTrue(sym["IKEv2-RFC8784-PPK-256"]["meets_128bit_ideal_grover_floor"])
        # MAXDEPTH=2^40 raises total gate cost above MAXDEPTH=2^96 for AES-256
        self.assertGreater(
            sym["AES-256-GCM-SIV"]["maxdepth_2_40_total_gate_log2"],
            sym["AES-256-GCM-SIV"]["maxdepth_2_96_total_gate_log2"],
        )

    def test_lattice_lll_decrypts_weak_lwe_and_nist_coresvp_passes(self) -> None:
        res = pqr.run_lattice_quantum_resistance_test()
        self.assertTrue(res["lll_positive_and_negative_controls_passed"])
        self.assertTrue(res["live_weak_toy_lwe_lll_attack"]["secret_recovered"])
        self.assertTrue(res["live_weak_toy_lwe_lll_attack"]["lwe_bit_decrypted_correctly"])
        self.assertFalse(res["live_hardened_noise_lwe_negative_control"]["secret_recovered"])
        self.assertTrue(res["all_nist_lattice_schemes_pass"])
        by_scheme = {p["scheme"]: p for p in res["nist_pqc_coresvp_profiles"]}
        # Monotonicity across sieving exponents & parameter sets
        for p in by_scheme.values():
            self.assertLessEqual(p["quantum_random_walk_bits"], p["quantum_grover_sieve_bits"])
            self.assertLessEqual(p["quantum_grover_sieve_bits"], p["classical_bdgl_bits"])
        self.assertGreaterEqual(by_scheme["ML-KEM-768"]["quantum_random_walk_bits"], 160.0)
        self.assertGreaterEqual(by_scheme["ML-KEM-1024"]["quantum_random_walk_bits"], 224.0)
        self.assertGreaterEqual(by_scheme["ML-DSA-87"]["quantum_random_walk_bits"], 228.0)

    def test_code_isd_and_hash_quantum_resistance(self) -> None:
        res = pqr.run_code_and_hash_pqc_resistance_test()
        self.assertTrue(res["all_hqc_pass_category_floors"])
        hqc = {p["scheme"]: p for p in res["hqc_quantum_isd_profiles"]}
        self.assertGreaterEqual(hqc["HQC-128"]["quantum_grover_prange_bits"], 64.0)
        self.assertGreaterEqual(hqc["HQC-192"]["quantum_grover_prange_bits"], 96.0)
        self.assertGreaterEqual(hqc["HQC-256"]["quantum_grover_prange_bits"], 128.0)
        hashes = {p["scheme"]: p for p in res["hash_pqc_profiles"]}
        self.assertGreaterEqual(hashes["SLH-DSA-256 (FIPS 205)"]["effective_quantum_bits"], 128.0)
        self.assertGreaterEqual(hashes["SHA-384 (CNSA 2.0 Hash)"]["quantum_cns_collision_bits"], 128.0)

    def test_full_suite_gates_epistemic_tags_and_receipt_determinism(self) -> None:
        rep1 = pqr.run_full_pqc_resistance_suite()
        rep2 = pqr.run_full_pqc_resistance_suite()
        self.assertTrue(rep1["all_gates_passed"])
        self.assertEqual(rep1["receipt_sha256"], rep2["receipt_sha256"])
        self.assertEqual(len(rep1["profile_resistance_matrix"]), 15)
        for d in _walk_dicts(rep1):
            if "epistemic_tag" in d:
                validate_tag(d["epistemic_tag"])
            for tag in (d.get("field_tags") or {}).values():
                self.assertIn(tag, EPISTEMIC_TAGS)
            if "sources" in d:
                self.assertEqual(unknown_sources(d["sources"]), [], d)

    def test_cli_pqc_resistance_json_md_and_out_file(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["pqc-resistance", "--strict", "--format", "json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["all_gates_passed"])
        self.assertEqual(parsed["schema"], "cryptoshield_pqc_quantum_resistance/1.0")

        with tempfile.TemporaryDirectory() as tmpdir:
            out_md = Path(tmpdir) / "pqc_resistance.md"
            rc_md = cli.main(["pqc-resistance", "--strict", "--format", "md", "--out", str(out_md)])
            self.assertEqual(rc_md, 0)
            text = out_md.read_text(encoding="utf-8")
            self.assertIn("X25519MLKEM768", text)
            self.assertIn("SecP384r1MLKEM1024", text)
            self.assertIn("VULNERABLE_QUANTUM", text)


class TestPqcQuantumResistanceLeanProof(unittest.TestCase):
    LEAN_FILE = ROOT / "lean" / "PqcQuantumResistanceBounds.lean"

    def test_lean_source_hygiene(self) -> None:
        src = self.LEAN_FILE.read_text(encoding="utf-8")
        self.assertNotRegex(src, r"\bsorry\b")
        self.assertNotRegex(src, r"\baxiom\b")
        self.assertNotRegex(src, r"\bnative_decide\b")
        theorems = re.findall(r"^\s*theorem\s+([A-Za-z0-9_]+)", src, flags=re.MULTILINE)
        self.assertGreaterEqual(len(theorems), 16)

    def test_lean_kernel_compile_and_zero_classical_choice(self) -> None:
        lean_bin = _find_lean_binary()
        if not lean_bin:
            self.skipTest("lean binary not installed")
        proc = subprocess.run(
            [lean_bin, str(self.LEAN_FILE)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        stderr_filtered = "\n".join(
            ln for ln in proc.stderr.splitlines() if not ln.startswith("info: ")
        ).strip()
        self.assertEqual(stderr_filtered, "", proc.stderr)

        # Print axioms on key theorems via stdin check to confirm 0 sorryAx & 0 Classical.choice
        src = self.LEAN_FILE.read_text(encoding="utf-8")
        check_snippet = src + "\n" + "\n".join(
            [
                "#print axioms CryptoShield.PqcQuantumResistance.hybrid_survives_shor_collapse",
                "#print axioms CryptoShield.PqcQuantumResistance.coreSvp_exponent_ordering",
                "#print axioms CryptoShield.PqcQuantumResistance.coreSvp_499_clears_128bit_quantum",
                "#print axioms CryptoShield.PqcQuantumResistance.mlkem1024_clears_224bit_quantum",
                "#print axioms CryptoShield.PqcQuantumResistance.cns_collision_sha_thresholds",
                "#print axioms CryptoShield.PqcQuantumResistance.cryptoshield_hybrid_secp384_mlkem1024_survives",
            ]
        ) + "\n"
        with tempfile.NamedTemporaryFile("w", suffix=".lean", dir=str(ROOT / "lean"), delete=False) as tf:
            tf.write(check_snippet)
            tmp_path = Path(tf.name)
        try:
            ax = subprocess.run(
                [lean_bin, str(tmp_path)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ax.returncode, 0, ax.stderr + ax.stdout)
            combined = ax.stdout + "\n" + ax.stderr
            self.assertNotIn("sorryAx", combined)
            self.assertNotIn("Classical.choice", combined)
        finally:
            if tmp_path.exists():
                tmp_path.unlink()


if __name__ == "__main__":
    unittest.main()

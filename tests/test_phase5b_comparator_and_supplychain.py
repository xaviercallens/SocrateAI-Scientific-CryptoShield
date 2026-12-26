"""Phase 5B tests: Comparator-grade Lean 4 specs & AI-crypto supply-chain audit rule."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
SCRIPTS_DIR = ROOT / "scripts"
for p in (SRC_DIR, SCRIPTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import ci_lean4_spec_comparator as COMP  # noqa: E402
from socrate_crypto.rule_catalog import get_rule_record, render_rule_explanation  # noqa: E402
from socrate_crypto.rules.ai_crypto_supplychain import AI_CRYPTO_SUPPLYCHAIN_RULE_ID  # noqa: E402
from socrate_crypto.tls_pki_auditor import audit_config_directory  # noqa: E402


class TestPhase5BComparatorAndSupplyChain(unittest.TestCase):
    def test_lean4_spec_comparator_passes_on_repo(self) -> None:
        rep = COMP.run_comparator(ROOT / "lean", ROOT / "lean" / "specs" / "CryptoShieldSpecs.lean")
        self.assertTrue(rep["passed"], rep)
        self.assertLessEqual(rep["spec_line_count"], 150)
        self.assertGreaterEqual(rep["proof_files_checked"], 9)
        self.assertEqual(rep["errors"], [])

    def test_lean4_spec_comparator_rejects_constant_drift_and_vacuity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            lean_copy = work / "lean"
            shutil.copytree(ROOT / "lean", lean_copy)
            spec = lean_copy / "specs" / "CryptoShieldSpecs.lean"

            # Negative control 1: alter Chailloux-Loyer exponent in spec (257 -> 299) -> MUST fail
            tampered_spec = spec.read_text(encoding="utf-8").replace(
                "def SPEC_CHAILLOUX_LOYER_MILLI : Nat := 257",
                "def SPEC_CHAILLOUX_LOYER_MILLI : Nat := 299",
            )
            spec.write_text(tampered_spec, encoding="utf-8")
            rep_drift = COMP.run_comparator(lean_copy, spec)
            self.assertFalse(rep_drift["passed"])
            self.assertTrue(any("Constant drift" in e for e in rep_drift["errors"]), rep_drift["errors"])

            # Restore spec, then inject a purely vacuous symbolic-only proof file -> MUST fail
            shutil.copy2(ROOT / "lean" / "specs" / "CryptoShieldSpecs.lean", spec)
            (lean_copy / "VacuousOnly.lean").write_text(
                "theorem sym_only (a b : Nat) (h : a = b) : b = a := h.symm\n",
                encoding="utf-8",
            )
            rep_vac = COMP.run_comparator(lean_copy, spec)
            self.assertFalse(rep_vac["passed"])
            self.assertTrue(any("Vacuity warning" in e for e in rep_vac["errors"]), rep_vac["errors"])

    def test_supplychain_ai_crypto_rule_detection_zero_fp_and_explain(self) -> None:
        rec = get_rule_record(AI_CRYPTO_SUPPLYCHAIN_RULE_ID)
        self.assertEqual(rec.severity, "HIGH")
        self.assertIn("Verification Facade", render_rule_explanation(AI_CRYPTO_SUPPLYCHAIN_RULE_ID))

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            # Vulnerable manifests MUST trigger
            (work / "Cargo.toml").write_text(
                '[package]\nname = "svc"\n[dependencies]\nfastpq = { git = "https://github.com/anthropics/crypto-notes" }\n',
                encoding="utf-8",
            )
            (work / "requirements.txt").write_text(
                "shannonkem==0.1.0\n",
                encoding="utf-8",
            )
            rep_vuln = audit_config_directory(work)
            sc_hits = [f for f in rep_vuln["findings"] if f["rule_id"] == AI_CRYPTO_SUPPLYCHAIN_RULE_ID]
            self.assertGreaterEqual(len(sc_hits), 2, rep_vuln["findings"])

        with tempfile.TemporaryDirectory() as td:
            clean = Path(td)
            # Audited production libraries MUST produce 0 findings for this rule
            (clean / "Cargo.toml").write_text(
                '[package]\nname = "prod"\n[dependencies]\nml-kem = "0.2"\naes-gcm-siv = "0.11"\nrustls = "0.23"\nring = "0.17"\n',
                encoding="utf-8",
            )
            (clean / "requirements.txt").write_text(
                "cryptography>=44.0.0\n# do not use fastpq in prod\n",
                encoding="utf-8",
            )
            (clean / "package.json").write_text(
                '{"dependencies": {"jose": "^5.9.0"}}\n',
                encoding="utf-8",
            )
            rep_clean = audit_config_directory(clean)
            sc_clean = [f for f in rep_clean["findings"] if f["rule_id"] == AI_CRYPTO_SUPPLYCHAIN_RULE_ID]
            self.assertEqual(sc_clean, [], sc_clean)

    def test_comparator_cli_exits_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "ci_lean4_spec_comparator.py")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()

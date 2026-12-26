"""Regression tests for the Binary ELF CT, Lean 4 #print axioms, RunuX mutation, and opt-in FIPS 203 interop gates."""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from socrate_crypto.epistemic import PREPRINT, SOURCE_REGISTRY, VERIFIED_MATH, source_entry_problems  # noqa: E402


class TestVendoredAnthropicCtAndMutationTools(unittest.TestCase):
    def test_vendored_mit_cc0_files_and_attribution_present(self) -> None:
        tools_dir = ROOT / "tools" / "anthropic_ct"
        for name in (
            "NOTICE.md",
            "LICENSE-MIT",
            "LICENSE-CC0",
            "listing.py",
            "float.py",
            "float_plants.S",
            "cmov.py",
            "cmov_plants.S",
            "sites.py",
            "record.py",
        ):
            self.assertTrue((tools_dir / name).is_file(), f"Missing vendored file {name}")

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64", "x86_64 Linux ELF only")
    def test_runux_elf_ct_gate_selftests_and_zero_violations(self) -> None:
        if not shutil.which("cargo"):
            self.skipTest("cargo not installed")
        import ci_runux_elf_ct_gate as gate  # noqa: E402

        res = gate.run_elf_ct_gate(skip_build=False, skip_selftest=False)
        self.assertTrue(res["passed"], res)
        self.assertEqual(res["selftests"]["float"]["plants_detected"], 18)
        self.assertEqual(res["selftests"]["cmov"]["plants_detected"], 8)
        self.assertGreater(res["float"]["instructions"], 10000)
        self.assertEqual(res["float"]["violations"], 0)
        self.assertEqual(res["cmov"]["violations"], 0)

    def test_runux_mutation_inventory_and_survivor_allowlist(self) -> None:
        import ci_runux_mutate_guard_check as mut  # noqa: E402

        inv = mut.inventory_runux_sites()
        self.assertGreaterEqual(inv["total_sites"], 2500)
        self.assertGreaterEqual(inv["guard_count"], 79)
        self.assertGreaterEqual(inv["check_count"], 33)

        surv_path = ROOT / "verification" / "runux_mutants_survivors.json"
        self.assertTrue(surv_path.is_file())
        surv = json.loads(surv_path.read_text(encoding="utf-8"))
        self.assertEqual(surv["schema"], "cryptoshield.runux.mutants-survivors.v1")
        self.assertTrue(any(e["class"] == "equivalent" for e in surv["allowed_check_survivors"]))


class TestLean4StrictAxiomGateAndReceipts(unittest.TestCase):
    def test_every_lean_file_contains_print_axioms(self) -> None:
        lean_files = sorted((ROOT / "lean").glob("*.lean"))
        self.assertGreaterEqual(len(lean_files), 9)
        for lf in lean_files:
            txt = lf.read_text(encoding="utf-8")
            self.assertIn("#print axioms", txt, f"{lf.name} missing mandatory #print axioms directive")

    def test_lean4_gate_passes_when_lean_installed(self) -> None:
        lean_bin = shutil.which("lean") or str(Path.home() / ".elan/bin/lean")
        if not Path(lean_bin).exists():
            self.skipTest("lean binary not installed")
        import ci_lean4_axiom_gate as lg  # noqa: E402

        res = lg.run_lean_axiom_gate(min_files=9)
        self.assertTrue(res["passed"], res)
        self.assertGreaterEqual(res["total_theorems_audited"], 120)
        for entry in res["files"]:
            self.assertFalse(entry["missing_print_axioms"], entry)
            self.assertEqual(entry["disallowed_axioms"], {}, entry)

    def test_optin_fips203_pinned_interop_and_epistemic_receipts(self) -> None:
        if shutil.which("cargo"):
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "optin_anthropic_crypto_interop.py"), "--verify-pinned"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["pinned_fips203_runux_test"]["vectors_checked"], [768, 1024])

        for sid, expected_tag in (
            ("ANTHROPIC-CRYPTO-NOTES-2026-12-22", PREPRINT),
            ("SYMBOLIC-SOFTWARE-CRYPTO-DUMP-AUDIT-2026-12-23", PREPRINT),
            ("UWATERLOO-RUBINSTEIN-CRYPTO-NOTES-2026-12-25", PREPRINT),
            ("ANTHROPIC-FORMAL-MATH-LATTICES-LOCAL-2026-12-25", VERIFIED_MATH),
            ("CRYPTOSHIELD-RUNUX-CT-FASTPQ-INTEROP-2026-12-25", VERIFIED_MATH),
        ):
            self.assertIn(sid, SOURCE_REGISTRY)
            self.assertEqual(SOURCE_REGISTRY[sid]["tag"], expected_tag)
            self.assertEqual(source_entry_problems(sid, SOURCE_REGISTRY[sid]), [])

        receipt_path = ROOT / "verification" / "receipts" / "dec2026_anthropic_repos_and_runux_ct_receipt.json"
        self.assertTrue(receipt_path.is_file())
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertTrue(receipt["lean4_local_builds"]["formal_math_lattices_trusted_statements"]["passed"])
        self.assertEqual(receipt["elf_constant_time_audit_matrix"]["targets"]["cryptoshield_runux_pqc"]["memory_cmov"], 0)
        self.assertTrue(receipt["fips203_differential_interop_and_benchmarks"]["mlkem768_bit_for_bit_match"])
        self.assertTrue(receipt["fips203_differential_interop_and_benchmarks"]["mlkem1024_bit_for_bit_match"])


if __name__ == "__main__":
    unittest.main()

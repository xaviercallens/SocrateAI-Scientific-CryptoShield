"""End-to-end verification test for the unified Phase 5 evolution loop runner."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import run_phase5_evolution_loop as P5  # noqa: E402

try:
    import numpy as _np  # noqa: F401

    HAVE_NUMPY = True
except ImportError:  # pragma: no cover
    HAVE_NUMPY = False

STRICT = os.environ.get("CRYPTOSHIELD_REQUIRE_TOOLCHAINS", "") == "1"


class TestPhase5EvolutionLoop(unittest.TestCase):
    def test_unified_phase5_loop_end_to_end_json_and_markdown(self) -> None:
        if not HAVE_NUMPY or not shutil.which("cargo") or not (shutil.which("objdump") or shutil.which("llvm-objdump")):
            if STRICT:
                self.fail("numpy, cargo, and objdump required when CRYPTOSHIELD_REQUIRE_TOOLCHAINS=1")
            self.skipTest("numpy, cargo, or objdump unavailable")

        with tempfile.TemporaryDirectory() as td:
            out_json = Path(td) / "phase5.json"
            out_md = Path(td) / "phase5.md"
            rc = P5.main([
                "--opt-levels",
                "2,s",
                "--dudect-samples",
                "200",
                "--dudect-kem-samples",
                "60",
                "--out-json",
                str(out_json),
                "--out-md",
                str(out_md),
            ])
            self.assertEqual(rc, 0, out_json.read_text(encoding="utf-8") if out_json.exists() else "no output")
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(rep["all_gates_passed"], rep)
            for key in ("wave_5a", "wave_5b", "wave_5c", "wave_5d"):
                self.assertTrue(rep["waves"][key]["passed"], rep["waves"][key])
            self.assertFalse(rep["waves"]["wave_5c"]["cross_silicon_proven"])
            self.assertTrue(rep["waves"]["wave_5c"]["native_dudect"]["planted_leak_neg_control_detected"])
            self.assertTrue(rep["waves"]["wave_5d"]["jepa_seclm_v4"]["seal_verified"])

            md = out_md.read_text(encoding="utf-8")
            self.assertIn("PASS", md)
            self.assertIn("cross_silicon_proven=False", md)


if __name__ == "__main__":
    unittest.main()

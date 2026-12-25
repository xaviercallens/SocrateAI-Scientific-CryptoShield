"""Phase 5C tests: Multi-opt-level/multi-ISA ELF CT gate, native Rust dudect & Apple Silicon DMP rule."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
SCRIPTS_DIR = ROOT / "scripts"
TOOLS_DIR = ROOT / "tools" / "multi_isa_ct"
for p in (SRC_DIR, SCRIPTS_DIR, TOOLS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import ci_runux_multi_isa_ct_gate as MICT  # noqa: E402
import disasm_ct as DCT  # noqa: E402
from socrate_crypto import mini_cirg as MC  # noqa: E402
from socrate_crypto.rule_catalog import get_rule_record, render_rule_explanation  # noqa: E402
from socrate_crypto.rules.apple_silicon_dmp import APPLE_SILICON_DMP_RULE_ID  # noqa: E402
from socrate_crypto.tls_pki_auditor import audit_config_directory  # noqa: E402

try:
    import numpy as _np  # noqa: F401

    HAVE_NUMPY = True
except ImportError:  # pragma: no cover
    HAVE_NUMPY = False

STRICT = os.environ.get("CRYPTOSHIELD_REQUIRE_TOOLCHAINS", "") == "1"


class TestPhase5CMultiIsaCtAndNativeDudect(unittest.TestCase):
    def test_planted_leak_selftests_x86_64_and_aarch64(self) -> None:
        res = DCT.run_planted_leak_selftests()
        self.assertTrue(res["passed"], res)
        self.assertEqual(res["x86_64_planted"]["float_hits"], 2)
        self.assertEqual(res["x86_64_planted"]["cmov_mem_hits"], 2)
        self.assertEqual(res["aarch64_planted"]["float_hits"], 2)
        self.assertEqual(res["aarch64_planted"]["div_hits"], 1)

    def test_runux_multi_opt_level_elf_ct_zero_violations(self) -> None:
        if not shutil.which("cargo") or not (shutil.which("objdump") or shutil.which("llvm-objdump")):
            if STRICT:
                self.fail("cargo/objdump required when CRYPTOSHIELD_REQUIRE_TOOLCHAINS=1")
            self.skipTest("cargo or objdump unavailable")
        rep = MICT.run_multi_isa_ct_gate(["2", "3", "s"])
        self.assertTrue(rep["passed"], rep)
        self.assertFalse(rep["cross_silicon_proven"])
        self.assertEqual(len(rep["x86_64_results"]), 3)
        for r in rep["x86_64_results"]:
            self.assertTrue(r["passed"], r)
            self.assertEqual(r["float_hits"], 0)
            self.assertEqual(r["cmov_mem_hits"], 0)
            self.assertGreater(r["instructions_scanned"], 500)

    def test_native_rust_dudect_bench_pipes_into_mini_cirg(self) -> None:
        cargo = shutil.which("cargo")
        if not cargo or not HAVE_NUMPY:
            if STRICT:
                self.fail("cargo and numpy required when CRYPTOSHIELD_REQUIRE_TOOLCHAINS=1")
            self.skipTest("cargo or numpy unavailable")

        with tempfile.TemporaryDirectory(prefix="runux_dudect_") as td:
            env = dict(os.environ)
            env["CARGO_TARGET_DIR"] = td
            proc = subprocess.run(
                [
                    cargo,
                    "run",
                    "--release",
                    "--quiet",
                    "--example",
                    "runux_dudect_bench",
                    "--manifest-path",
                    str(ROOT / "patches" / "wave3" / "runux_kernel" / "Cargo.toml"),
                    "--",
                    "400",
                    "40",
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["schema"], "socrateai.runux_native_dudect/v1")
            self.assertFalse(payload["cross_silicon_proven"])
            for name in ("ct_eq", "chacha20_poly1305_open", "mlkem768_decaps"):
                b = payload["benches"][name]
                w = MC.detect_timing_leakage_welch(
                    b["class_a_ns"],
                    b["class_b_ns"],
                    threshold=MC.DUDECT_STRICT_T_THRESHOLD,
                )
                self.assertIn(w["verdict"], ("PASS_CONSTANT_TIME", "FAIL_TIMING_LEAK"))
                self.assertGreaterEqual(w["samples_a"], 10)
                self.assertGreaterEqual(w["samples_b"], 10)

    def test_apple_silicon_dmp_rule_positive_and_zero_fp(self) -> None:
        rec = get_rule_record(APPLE_SILICON_DMP_RULE_ID)
        self.assertEqual(rec.severity, "MEDIUM")
        self.assertIn("GoFetch", render_rule_explanation(APPLE_SILICON_DMP_RULE_ID))

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            (work / "deploy.yml").write_text(
                "runner: macos-15\ntarget: aarch64-apple-darwin\ntls_groups: X25519MLKEM768\n",
                encoding="utf-8",
            )
            rep = audit_config_directory(work)
            hits = [f for f in rep["findings"] if f["rule_id"] == APPLE_SILICON_DMP_RULE_ID]
            self.assertEqual(len(hits), 1, rep["findings"])

        with tempfile.TemporaryDirectory() as td:
            clean = Path(td)
            # Linux x86_64 with ML-KEM MUST NOT fire
            (clean / "linux.yml").write_text(
                "runner: ubuntu-latest\ntarget: x86_64-unknown-linux-gnu\ntls_groups: X25519MLKEM768\n",
                encoding="utf-8",
            )
            # macOS arm64 with explicit active CryptoKit/DMP mitigation setting MUST NOT fire
            (clean / "macos_mitigated.yml").write_text(
                "runner: macos-15\ncrypto_provider: apple-cryptokit\ntls_groups: X25519MLKEM768\n",
                encoding="utf-8",
            )
            rep_clean = audit_config_directory(clean)
            hits_clean = [f for f in rep_clean["findings"] if f["rule_id"] == APPLE_SILICON_DMP_RULE_ID]
            self.assertEqual(hits_clean, [], hits_clean)


if __name__ == "__main__":
    unittest.main()

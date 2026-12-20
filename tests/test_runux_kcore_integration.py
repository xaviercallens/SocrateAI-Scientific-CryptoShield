"""Tests verifying RunuX kcore (`xaviercallens/runux@7e60f35`) integration, provenance, and parity."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from socrate_crypto.runux_kcore_bundle import (
    RUNUX_KCORE_UPSTREAM_COMMIT,
    RUNUX_KCORE_UPSTREAM_REPO,
    verify_runux_kcore_provenance,
)
from socrate_crypto.runux_policy import generate_wave3_patch_kit

ROOT = Path(__file__).resolve().parents[1]
RUNUX_KERNEL = ROOT / "patches" / "wave3" / "runux_kernel"


class TestRunuxKcoreIntegration(unittest.TestCase):
    def test_upstream_provenance_sha256_and_zero_unsafe_pure_core(self) -> None:
        res = verify_runux_kcore_provenance(RUNUX_KERNEL)
        self.assertTrue(res["passed"], f"RunuX provenance check failed: {res}")
        self.assertEqual(res["files_verified"], 4)
        self.assertEqual(res["upstream_commit"], RUNUX_KCORE_UPSTREAM_COMMIT)
        self.assertIn(RUNUX_KCORE_UPSTREAM_REPO, res["upstream_repo"])

    def test_generated_patch_kit_matches_runux_kcore_and_deny_toml(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            manifest = generate_wave3_patch_kit(out)
            self.assertIn("runux_kernel/deny.toml", manifest["files"])
            self.assertIn("runux_kernel/src/runux_kcore/mod.rs", manifest["files"])
            self.assertIn("runux_kernel/src/runux_kcore/UPSTREAM_PROVENANCE.json", manifest["files"])

            for rel in (
                "deny.toml",
                "src/lib.rs",
                "src/runux_kcore/UPSTREAM_PROVENANCE.json",
                "src/runux_kcore/mod.rs",
                "src/runux_kcore/bitmap.rs",
                "src/runux_kcore/logring.rs",
                "src/runux_kcore/queue.rs",
                "src/runux_kcore/udp.rs",
            ):
                with self.subTest(file=rel):
                    self.assertEqual(
                        (out / "runux_kernel" / rel).read_text(encoding="utf-8"),
                        (RUNUX_KERNEL / rel).read_text(encoding="utf-8"),
                    )

            gen_prov = verify_runux_kcore_provenance(out / "runux_kernel")
            self.assertTrue(gen_prov["passed"], gen_prov)

    def test_policy_manifest_and_docs_match_provenance(self) -> None:
        pm = json.loads((RUNUX_KERNEL / "policy_manifest.json").read_text(encoding="utf-8"))
        rk_meta = pm["rust_crate_properties"]["runux_kcore_integration"]
        self.assertEqual(rk_meta["upstream_repo"], RUNUX_KCORE_UPSTREAM_REPO)
        self.assertEqual(rk_meta["upstream_commit"], RUNUX_KCORE_UPSTREAM_COMMIT)
        self.assertEqual(rk_meta["license"], "MIT")
        self.assertEqual(rk_meta["modules"], ["bitmap", "logring", "queue", "udp"])

        doc = (ROOT / "docs" / "RUNUX_KERNEL_INTEGRATION.md").read_text(encoding="utf-8")
        self.assertIn(RUNUX_KCORE_UPSTREAM_COMMIT, doc)
        self.assertIn("GET /runux-status", doc)
        self.assertIn("funnel.rs", doc)

    def test_cargo_unit_tests_cover_runux_kcore_module(self) -> None:
        cargo = shutil.which("cargo")
        if not cargo:
            self.skipTest("cargo toolchain unavailable")
        proc = subprocess.run(
            [cargo, "test", "--manifest-path", str(RUNUX_KERNEL / "Cargo.toml"), "runux_kcore", "--quiet"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)
        self.assertIn("test result: ok.", proc.stdout)


if __name__ == "__main__":
    unittest.main()

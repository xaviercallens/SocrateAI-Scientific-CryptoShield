"""Verification tests for multi-family pure-`core` Rust PQC modules in Wave 3 RunuX crate.

Covers:
- `chacha20_poly1305.rs` (RFC 8439 256-bit AEAD)
- `hqc_code_kem.rs` (HQC parameter registry, toy `n=509` ring FO-KEM, SP 800-227 dual-KEM combiner)
- `wots_hash_sig.rs` (WOTS+ hash-only signature & 2-leaf Merkle tree)

Checks zero-`unsafe`/zero-`alloc`/zero-`std` invariants, byte-for-byte parity between
`patches/wave3/runux_kernel/`, `runux_kcore_bundle.py`, and `generate_wave3_patch_kit()`,
manifest `file_count == 20`, epistemic disclosures, and `cargo test` execution.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from socrate_crypto.runux_kcore_bundle import RUNUX_KCORE_BUNDLE_FILES
from socrate_crypto.runux_policy import generate_wave3_patch_kit

ROOT = Path(__file__).resolve().parents[1]
WAVE3 = ROOT / "patches" / "wave3"
RUNUX_KERNEL = WAVE3 / "runux_kernel"

NEW_MODULES = (
    "runux_kernel/src/chacha20_poly1305.rs",
    "runux_kernel/src/hqc_code_kem.rs",
    "runux_kernel/src/wots_hash_sig.rs",
)

FORBIDDEN_PATTERNS = (
    ("unsafe", re.compile(r"\bunsafe\b")),
    ("alloc::", re.compile(r"\balloc::")),
    ("std::", re.compile(r"\bstd::")),
)


def _strip_rust_comments(text: str) -> str:
    return "\n".join(re.sub(r"//.*$", "", line) for line in text.splitlines())


class TestPqcMultiFamilyRust(unittest.TestCase):
    def test_manifest_and_bundle_parity_for_20_files(self) -> None:
        manifest = json.loads((WAVE3 / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["file_count"], 20)
        self.assertEqual(len(manifest["files"]), 20)
        for rel in NEW_MODULES:
            self.assertIn(rel, manifest["files"])
            self.assertIn(rel, RUNUX_KCORE_BUNDLE_FILES)
            disk_text = (WAVE3 / rel).read_text(encoding="utf-8")
            self.assertEqual(RUNUX_KCORE_BUNDLE_FILES[rel], disk_text)

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "w3"
            gen_manifest = generate_wave3_patch_kit(out)
            self.assertEqual(gen_manifest["file_count"], 20)
            self.assertEqual(gen_manifest["files"], manifest["files"])
            for rel in (*NEW_MODULES, "runux_kernel/src/lib.rs"):
                self.assertEqual(
                    (out / rel).read_text(encoding="utf-8"),
                    (WAVE3 / rel).read_text(encoding="utf-8"),
                )

    def test_new_modules_are_pure_core_zero_unsafe_and_disclose_epistemic_tier(self) -> None:
        for rel in NEW_MODULES:
            text = (WAVE3 / rel).read_text(encoding="utf-8")
            code_only = _strip_rust_comments(text)
            for label, pat in FORBIDDEN_PATTERNS:
                self.assertIsNone(pat.search(code_only), f"Forbidden {label!r} in {rel}")
            self.assertIn("zeroize_atomic_buf", text, f"Missing Drop zeroization in {rel}")
            self.assertIn("NOT independently FIPS 140-3 validated", text.replace("not independently FIPS 140-3 validated", "NOT independently FIPS 140-3 validated"))

        hqc_text = (WAVE3 / "runux_kernel/src/hqc_code_kem.rs").read_text(encoding="utf-8")
        self.assertIn("EXPERIMENTAL_TOY_RING_REFERENCE", hqc_text)
        self.assertIn("PUBLISHED_VALUE", hqc_text)
        self.assertIn("NIST SP 800-227", hqc_text)
        for expected in ("2249", "2289", "4481", "4522", "4562", "9026", "7245", "7285", "14469"):
            self.assertIn(expected, hqc_text)

        chacha_text = (WAVE3 / "runux_kernel/src/chacha20_poly1305.rs").read_text(encoding="utf-8")
        self.assertIn("rfc8439_section_2_8_2_aead_vector_and_tamper_rejection", chacha_text)
        self.assertIn("1ae10b594f09e26a7e902ecbd0600691", chacha_text)

        wots_text = (WAVE3 / "runux_kernel/src/wots_hash_sig.rs").read_text(encoding="utf-8")
        self.assertIn("WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2", wots_text)
        self.assertIn("merkle2_verify", wots_text)

    def test_cargo_tests_pass_for_all_new_modules(self) -> None:
        cargo = shutil.which("cargo")
        if not cargo:
            if os.environ.get("CRYPTOSHIELD_REQUIRE_TOOLCHAINS") == "1":
                self.fail("cargo toolchain required when CRYPTOSHIELD_REQUIRE_TOOLCHAINS=1")
            self.skipTest("cargo toolchain unavailable")

        for mod in ("chacha20_poly1305", "hqc_code_kem", "wots_hash_sig"):
            proc = subprocess.run(
                [cargo, "test", "--manifest-path", str(RUNUX_KERNEL / "Cargo.toml"), mod, "--quiet"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{mod} failed:\n{proc.stdout}\n{proc.stderr}")
            self.assertIn("test result: ok.", proc.stdout)


if __name__ == "__main__":
    unittest.main()

"""Regression & negative-control tests for anti-Verification-Facade hardening.

Covers:
1. `mini_cirg.py` silicon-dependent constant-time scope caveat (Apple M2 GoFetch DMP,
   AMD Zen 5 Hertzbleed/DVFS, `cross_silicon_proven: False`) and Lean proof scope caveat.
2. `docs/SOUNDNESS_SCOPE.md` explicit separation of Lean 4 proofs vs empirical gates vs
   out-of-scope hardware/certification claims.
3. `jepa_seclm_v3.py` anti-LLM-as-Judge provenance guard and de-anonymization canary audit
   (with both positive PASS on the 208-row dataset and fail-closed negative controls on
   injected LLM-judge metadata, verdict-leaking bodies, train->test fn-name leaks, and
   unbalanced metadata shortcuts), preserving `candidate_set_sha256` bit-for-bit.
4. `patches/wave3/runux_kernel/tests/fips203_crucible_edge_cases.rs` Crucible-inspired
   FIPS 203 ML-KEM-768/1024 edge-case integration tests via `cargo test`.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from socrate_crypto import jepa_seclm_v3 as J3  # noqa: E402
from socrate_crypto import mini_cirg as MC  # noqa: E402

try:
    import numpy as np

    HAVE_NUMPY = True
except ImportError:  # pragma: no cover
    HAVE_NUMPY = False

STRICT = os.environ.get("CRYPTOSHIELD_REQUIRE_TOOLCHAINS", "") == "1"


class TestAntiVerificationFacadeHardening(unittest.TestCase):
    def test_soundness_scope_doc_covers_lean_gates_and_out_of_scope_claims(self) -> None:
        doc_path = ROOT / "docs" / "SOUNDNESS_SCOPE.md"
        self.assertTrue(doc_path.is_file())
        text = doc_path.read_text(encoding="utf-8")
        for required in (
            "Verification Facade",
            "PqcQuantumResistanceBounds.lean",
            "GoFetch",
            "Hertzbleed",
            "Zen 5",
            "FIPS 140-3",
            "cross_silicon_proven",
            "llm_judge_used",
            "fips203_crucible_edge_cases.rs",
        ):
            self.assertIn(required, text, f"Missing {required!r} in docs/SOUNDNESS_SCOPE.md")

    def test_mini_cirg_silicon_and_lean_scope_caveats(self) -> None:
        caveat = MC.SILICON_CT_SCOPE_CAVEAT
        self.assertTrue(caveat["silicon_dependent"])
        self.assertFalse(caveat["cross_silicon_proven"])
        self.assertEqual(caveat["scope_doc"], "docs/SOUNDNESS_SCOPE.md")
        joined = " ".join(caveat["known_out_of_scope_microarch_channels"])
        self.assertIn("GoFetch", joined)
        self.assertIn("Zen 5", joined)
        self.assertIn("Hertzbleed", joined)

        lean_caveat = MC.LEAN_PROOF_SCOPE_CAVEAT
        self.assertEqual(lean_caveat["scope_doc"], "docs/SOUNDNESS_SCOPE.md")
        self.assertTrue(any("runux_kernel" in item for item in lean_caveat["does_not_certify"]))

        if not HAVE_NUMPY:
            if STRICT:
                self.fail("CRYPTOSHIELD_REQUIRE_TOOLCHAINS=1 but numpy unavailable")
            self.skipTest("numpy not installed")

        rng = np.random.default_rng(42)
        a = rng.normal(1000.0, 5.0, 200).tolist()
        b = rng.normal(1000.0, 5.0, 200).tolist()
        res = MC.detect_timing_leakage_welch(a, b, threshold=MC.DUDECT_STRICT_T_THRESHOLD)
        self.assertEqual(res["verdict"], "PASS_CONSTANT_TIME")
        self.assertFalse(res["silicon_scope_caveat"]["cross_silicon_proven"])
        self.assertTrue(res["silicon_scope_caveat"]["silicon_dependent"])
        self.assertFalse(res["measured_host_platform"]["cross_silicon_proven"])
        self.assertTrue(res["measured_host_platform"]["machine"])

    def test_jepa_seclm_v3_anti_llm_judge_and_deanonymization_canaries(self) -> None:
        ds = J3.build_jepa_seclm_pqc_dataset_v3(verify_rustc=False)
        audits = ds["audits"]

        prov = audits["oracle_no_llm_judge"]
        self.assertTrue(prov["passed"], prov)
        self.assertIs(prov["llm_judge_used"], False)
        self.assertIs(prov["deterministic_verifier"], True)

        canary = audits["deanonymization_canary"]
        self.assertTrue(canary["passed"], canary)
        self.assertEqual(canary["verdict_token_hits"], 0)
        self.assertEqual(canary["train_test_fn_name_overlap"], [])
        self.assertTrue(canary["metadata_canary_balanced"])
        self.assertTrue(canary["historical_scheme_canary_ok"])
        for meta_key, auroc in canary["metadata_only_aurocs"].items():
            self.assertAlmostEqual(auroc, 0.5, places=4, msg=f"Unbalanced metadata key {meta_key}")

        # Negative control 1: reject LLM-as-Judge provenance fail-closed
        bad_llm_prov = J3.audit_oracle_provenance_no_llm_judge({
            "llm_judge_used": True,
            "deterministic_verifier": False,
            "labeling_method": "claude_llm_as_judge",
        })
        self.assertFalse(bad_llm_prov["passed"])
        self.assertGreaterEqual(len(bad_llm_prov["violations"]), 3)

        # Negative control 2: reject disguised judge_model even if booleans claim False/True
        sneaky_prov = J3.audit_oracle_provenance_no_llm_judge({
            "llm_judge_used": False,
            "deterministic_verifier": True,
            "labeling_method": "hybrid_check",
            "judge_model": "gpt-5",
        })
        self.assertFalse(sneaky_prov["passed"])

        # Negative control 3: canary catches verdict-leaking token in body
        poisoned_verdict = [dict(r) for r in ds["rows"]]
        poisoned_verdict[0] = dict(poisoned_verdict[0], body="pub fn known_broken_case() -> bool { false }")
        c_verdict = J3.run_deanonymization_canary_audit(poisoned_verdict)
        self.assertFalse(c_verdict["passed"])
        self.assertGreaterEqual(c_verdict["verdict_token_hits"], 1)

        # Negative control 4: canary catches train -> test function-name overlap
        poisoned_overlap = [dict(r) for r in ds["rows"]]
        first_test_idx = next(i for i, r in enumerate(poisoned_overlap) if r["split"] == "test")
        poisoned_overlap[first_test_idx] = dict(
            poisoned_overlap[first_test_idx],
            body="pub fn hybrid_floor(a: u32, b: u32) -> u32 { a }",
        )
        c_overlap = J3.run_deanonymization_canary_audit(poisoned_overlap)
        self.assertFalse(c_overlap["passed"])
        self.assertIn("hybrid_floor", c_overlap["train_test_fn_name_overlap"])

        # Negative control 5: canary catches unbalanced metadata shortcut
        skewed_meta = [
            {"task_id": "t1", "split": "train", "family": "broken_fam", "cwe": "CWE-1", "standard": "S", "title": "T1", "body": "pub fn f1() {}", "passed": False},
            {"task_id": "t2", "split": "train", "family": "safe_fam", "cwe": "CWE-2", "standard": "S", "title": "T2", "body": "pub fn f2() {}", "passed": True},
        ]
        c_meta = J3.run_deanonymization_canary_audit(skewed_meta)
        self.assertFalse(c_meta["passed"])
        self.assertFalse(c_meta["metadata_canary_balanced"])

    def test_runux_fips203_crucible_edge_cases_pass_cargo_test(self) -> None:
        cargo = shutil.which("cargo")
        if not cargo:
            if STRICT:
                self.fail("CRYPTOSHIELD_REQUIRE_TOOLCHAINS=1 but cargo unavailable")
            self.skipTest("cargo not installed")
        manifest = ROOT / "patches" / "wave3" / "runux_kernel" / "Cargo.toml"
        proc = subprocess.run(
            [cargo, "test", "--manifest-path", str(manifest), "--test", "fips203_crucible_edge_cases", "--quiet"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)
        self.assertIn("test result: ok.", proc.stdout)


if __name__ == "__main__":
    unittest.main()

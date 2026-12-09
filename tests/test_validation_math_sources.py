"""Independent validation: per-output epistemic tags and source provenance (M5, M7, C2).

The registry check is the CI gate required by the validation: every PUBLISHED_VALUE /
OFFICIAL_POLICY source must carry ``source_url`` + ``retrieved_utc``, or an explicit
``source_status: "unverifiable_offline"``.
"""

from __future__ import annotations

import datetime
import inspect
import re
import sys
import unittest
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto import ai_math_risk, classical_models, nist_seeds, quantum_models  # noqa: E402
from socrate_crypto.cli import run_math_simulations  # noqa: E402
from socrate_crypto.curves import CURVE_CATALOG  # noqa: E402
from socrate_crypto.epistemic import (  # noqa: E402
    EPISTEMIC_TAGS,
    EXTERNAL_CLAIM_UNVERIFIED,
    EXTRAPOLATED,
    HYPOTHETICAL,
    PREPRINT,
    SOURCE_REGISTRY,
    SOURCED_TAGS,
    UNVERIFIABLE_OFFLINE,
    source_entry_problems,
    unknown_sources,
    validate_tag,
)


def _walk(obj):
    """Yield every dict nested in obj (lists/tuples/dicts)."""
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _walk(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _walk(v)


def _all_outputs():
    outs = []
    for spec in CURVE_CATALOG.values():
        outs.append(asdict(classical_models.evaluate_classical_security(spec)))
        outs.append(asdict(quantum_models.estimate_chevignard_2026(spec)))
        outs.append(asdict(quantum_models.estimate_google_qai_2026(spec)))
        outs.append(asdict(quantum_models.estimate_regev_curve_extension(spec)))
    outs.append(run_math_simulations())
    outs.append(nist_seeds.summary_dict())
    return outs


class TestSourceRegistry(unittest.TestCase):
    def test_published_and_policy_sources_carry_provenance(self) -> None:
        problems = []
        for sid, entry in SOURCE_REGISTRY.items():
            problems.extend(source_entry_problems(sid, entry))
            if entry["tag"] in SOURCED_TAGS:
                has_retrieval = bool(entry.get("source_url")) and bool(entry.get("retrieved_utc"))
                self.assertTrue(
                    has_retrieval or entry.get("source_status") == UNVERIFIABLE_OFFLINE,
                    f"{sid} lacks source_url+retrieved_utc or source_status",
                )
            if entry.get("retrieved_utc"):
                datetime.datetime.strptime(entry["retrieved_utc"], "%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual(problems, [])

    def test_checker_rejects_an_unsourced_policy_entry(self) -> None:
        bad = {"tag": "OFFICIAL_POLICY", "citation": "x"}
        self.assertTrue(source_entry_problems("bad", bad))
        self.assertTrue(source_entry_problems("bad", dict(bad, source_url="https://example.invalid/x")))
        self.assertFalse(source_entry_problems("ok", dict(bad, source_status=UNVERIFIABLE_OFFLINE)))
        self.assertFalse(
            source_entry_problems(
                "ok", dict(bad, source_url="https://example.invalid/x", retrieved_utc="2026-12-09T00:00:00Z")
            )
        )

    def test_preprints_and_unverifiable_claims_are_tagged(self) -> None:
        for sid in ("ePrint2026/280", "ePrint2026/2831", "arXiv:2603.28846", "arXiv:2505.15917", "ePrint2016/1123"):
            self.assertEqual(SOURCE_REGISTRY[sid]["tag"], PREPRINT, sid)
        for sid in (
            "NSA-PP-26-4956",
            "CHROME-164-P256-CA",
            "RFC10024",
            "ALPOGE-CLAUDE-RH-GRH",
            "CIRG-2026-LATTICE",
            "SEED-DISCOVERY-ATTRIBUTION",
        ):
            self.assertEqual(SOURCE_REGISTRY[sid]["tag"], EXTERNAL_CLAIM_UNVERIFIED, sid)
            self.assertIn("unverifiable from public sources at time of review", SOURCE_REGISTRY[sid]["note"])
        self.assertIn("not in the CNSA 2.0 list", SOURCE_REGISTRY["CNSA2.0"]["citation"])


class TestPerOutputTags(unittest.TestCase):
    def test_every_tag_is_known_and_every_source_registered(self) -> None:
        for out in _all_outputs():
            for d in _walk(out):
                if "epistemic_tag" in d:
                    validate_tag(d["epistemic_tag"])
                for tag in (d.get("field_tags") or {}).values():
                    self.assertIn(tag, EPISTEMIC_TAGS)
                if "sources" in d:
                    self.assertEqual(unknown_sources(d["sources"]), [], d.get("curve_name"))

    def test_no_peer_reviewed_tag_left_in_math_modules(self) -> None:
        for mod in (classical_models, quantum_models, ai_math_risk, nist_seeds):
            with self.subTest(module=mod.__name__):
                self.assertNotIn("PEER_REVIEWED", inspect.getsource(mod))
        for out in _all_outputs():
            self.assertNotIn("PEER_REVIEWED", repr(out))

    def test_chevignard_tags(self) -> None:
        for name in ("P-224", "P-256", "P-384", "P-521"):
            est = quantum_models.estimate_chevignard_2026(CURVE_CATALOG[name])
            self.assertEqual(est.epistemic_tag, PREPRINT)
            self.assertEqual(est.field_tags["quartic_gate_log2"], HYPOTHETICAL)
        k233 = quantum_models.estimate_chevignard_2026(CURVE_CATALOG["K-233"])
        self.assertEqual(k233.field_tags["binary_factor"], HYPOTHETICAL)
        self.assertEqual(k233.field_tags["logical_qubits_chevignard"], HYPOTHETICAL)
        s256 = quantum_models.estimate_chevignard_2026(CURVE_CATALOG["secp256k1"])
        self.assertEqual(s256.epistemic_tag, EXTRAPOLATED)

    def test_chevignard_docstring_matches_code(self) -> None:
        doc = inspect.getdoc(quantum_models.estimate_chevignard_2026)
        src = inspect.getsource(quantum_models.estimate_chevignard_2026)
        self.assertIn("2.68 * n + 498", doc)
        self.assertIn("2.68 * n + 498", src)
        self.assertNotIn("2.75", doc)
        # The stated fit error bound must hold on the four published points
        for name, q in quantum_models.CHEVIGNARD_2026_PUBLISHED_LOGICAL_QUBITS.items():
            n = CURVE_CATALOG[name].field_bits
            self.assertLess(abs((2.68 * n + 498) - q) / q, 0.023, name)

    def test_regev_and_google_tags(self) -> None:
        rg = quantum_models.estimate_regev_curve_extension(CURVE_CATALOG["P-256"])
        self.assertEqual(rg.epistemic_tag, HYPOTHETICAL)
        self.assertEqual(rg.field_tags["depth_reduction_factor_vs_shor"], HYPOTHETICAL)
        self.assertEqual(rg.field_tags["parallel_runs_d"], EXTRAPOLATED)
        self.assertEqual(quantum_models.estimate_google_qai_2026(CURVE_CATALOG["secp256k1"]).epistemic_tag, PREPRINT)
        self.assertEqual(quantum_models.estimate_google_qai_2026(CURVE_CATALOG["P-384"]).epistemic_tag, EXTRAPOLATED)

    def test_classical_tags(self) -> None:
        bls461 = classical_models.evaluate_classical_security(CURVE_CATALOG["BLS12-461"])
        self.assertEqual(bls461.field_tags["stnfs_scalar_log2"], EXTRAPOLATED)
        bn = classical_models.evaluate_classical_security(CURVE_CATALOG["BN254"])
        self.assertEqual(bn.field_tags["stnfs_scalar_log2"], PREPRINT)
        self.assertEqual(bn.field_tags["stnfs_effective_warning_range"], EXTERNAL_CLAIM_UNVERIFIED)
        self.assertEqual(bn.field_tags["hypothetical_cube_root_bits"], HYPOTHETICAL)

    def test_rh_grh_claim_is_external_unverified(self) -> None:
        src = inspect.getsource(ai_math_risk)
        self.assertNotRegex(src, r"\[VERIFIED_MATH\][^\"]*(Alpoge|Alpöge|GRH)")
        md = ai_math_risk.ai_math_markdown_report(ai_math_risk.evaluate_all_deployed_algorithms())
        self.assertIn("**`EXTERNAL_CLAIM_UNVERIFIED` (claimed Nov 20, 2026, Alpöge & Claude", md)
        vdf = [a for a in ai_math_risk.evaluate_all_deployed_algorithms() if "VDF" in a.algorithm][0]
        self.assertIn("[EXTERNAL_CLAIM_UNVERIFIED] Claimed Alpoge+Claude GRH proof", vdf.key_evidence_and_epistemic_tier)

    def test_cnsa_slh_dsa_wording(self) -> None:
        slh = [a for a in ai_math_risk.evaluate_all_deployed_algorithms() if a.algorithm.startswith("SLH-DSA")][0]
        self.assertIn("it does not list SLH-DSA", slh.key_evidence_and_epistemic_tier)

    def test_no_backdoor_overstatement(self) -> None:
        for spec in CURVE_CATALOG.values():
            self.assertNotIn("backdoor", spec.notes.lower())
        for a in ai_math_risk.evaluate_all_deployed_algorithms():
            self.assertNotIn("backdoor", a.direct_rh_grh_effect.lower())


class TestGrobnerExtensionDegree(unittest.TestCase):
    """M5: the extension-degree path requires d | m; the CLI no longer uses d=8 for degree 233."""

    def test_d_must_divide_extension_degree(self) -> None:
        with self.assertRaises(ValueError):
            classical_models.grobner_basis_pdp_scaling(233, m_arity=3, extension_degree_d=8)
        ok = classical_models.grobner_basis_pdp_scaling(232, m_arity=3, extension_degree_d=8)
        self.assertEqual(ok["subfield_degree"], 29)
        ok233 = classical_models.grobner_basis_pdp_scaling(233, m_arity=3, extension_degree_d=233)
        self.assertEqual(ok233["subfield_degree"], 1)
        self.assertEqual(ok233["epistemic_tag"], HYPOTHETICAL)

    def test_barrier_and_d_reg_are_hypothetical(self) -> None:
        prime = classical_models.grobner_basis_pdp_scaling(256, m_arity=3, extension_degree_d=1)
        self.assertEqual(prime["field_tags"]["fb_encoding_barrier_log2"], HYPOTHETICAL)
        self.assertEqual(prime["field_tags"]["d_reg"], HYPOTHETICAL)

    def test_cli_simulation_uses_a_valid_degree(self) -> None:
        gb = run_math_simulations()["grobner_basis_scaling"]["binary_extension_233_m3"]
        self.assertEqual(233 % gb["extension_degree_d"], 0)


class TestLegendreCheckWording(unittest.TestCase):
    """M7: the Legendre check is a toy identity check with measured inversion counts."""

    def test_counts_are_measured(self) -> None:
        res = quantum_models.verify_legendre_compression_invariant(p=1009, a=0, b=7)
        self.assertEqual(res["inversions_used_in_jacobian_walk"], 0)
        self.assertEqual(res["inversions_used_for_affine_reference"], res["subgroup_points_checked"])
        self.assertIn("not a verification of ePrint 2026/280", res["scope"])
        src = inspect.getsource(quantum_models.verify_legendre_compression_invariant)
        self.assertNotRegex(src, r'"inversions_used_in_jacobian_walk":\s*0\b')

    def test_inversion_in_walk_would_be_counted(self) -> None:
        orig = quantum_models._jacobian_add

        def leaky_add(p1, p2, a, p, inv=None):
            if inv is not None:
                inv.inverse(3, p)
            return orig(p1, p2, a, p, inv)

        quantum_models._jacobian_add = leaky_add
        try:
            res = quantum_models.verify_legendre_compression_invariant(p=1009, a=0, b=7)
        finally:
            quantum_models._jacobian_add = orig
        self.assertGreater(res["inversions_used_in_jacobian_walk"], 0)

    def test_module_docstring_scope(self) -> None:
        self.assertRegex(inspect.getdoc(quantum_models), re.compile(r"not a\s+verification of ePrint 2026/280"))


if __name__ == "__main__":
    unittest.main()

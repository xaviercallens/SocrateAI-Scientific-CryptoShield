"""Independent non-regression verification suite for Change Set B (findings M1-M9, C1-C3).

Target baseline: ``origin/main`` (``11138e6``, v2.25.1) vs.
``reports/independent_validation_2026-12.md`` (§4.2 and §4.5).

Design rules:
- Tests and verification ONLY: never modifies ``src/``, ``patches/``, ``lean/``, or ``reports/``.
- Recomputes pairing curve cofactors, subgroup orders, Pollard rho log2(r), risk composites,
  and step-by-step POSIX ``drand48`` NIST seeds from first principles.
- Includes explicit negative controls (witnesses) and non-vacuity case counters.
- Preserves all ``EXTERNAL_CLAIM_UNVERIFIED`` / ``PREPRINT`` markers in ``epistemic.py``.
"""

from __future__ import annotations

import json
import math
import re
import shutil
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from socrate_crypto import ai_math_risk as AMR  # noqa: E402
from socrate_crypto import classical_models as CM  # noqa: E402
from socrate_crypto import curves as CV  # noqa: E402
from socrate_crypto import epistemic as EP  # noqa: E402
from socrate_crypto import nist_seeds as NS  # noqa: E402
from socrate_crypto import quantum_models as QM  # noqa: E402
from socrate_crypto import risk_engine as RE  # noqa: E402

HAS_OPENSSL = shutil.which("openssl") is not None


def _bls12_params_from_seed(x: int) -> tuple[int, int, int, int]:
    """Return (p, r, t, h1) for a BLS12 curve from Barreto-Lynn-Scott seed x."""
    r = x**4 - x**2 + 1
    t = x + 1
    assert (x - 1) ** 2 % 3 == 0
    h1 = ((x - 1) ** 2) // 3
    p = h1 * r + x
    # Verify #E(F_p) = p + 1 - t == h1 * r
    assert (p + 1 - t) == h1 * r
    return p, r, t, h1


def _naive_drand48_seed(unix_ts: int, candidate_idx_1based: int) -> str:
    """Plain step-by-step POSIX srand48(ts) + drand48() without jump-ahead."""
    state = ((unix_ts & 0xFFFFFFFF) << 16) | 0x330E
    mask = (1 << 48) - 1
    skip_steps = (candidate_idx_1based - 1) * 20
    for _ in range(skip_steps):
        state = (0x5DEECE66D * state + 0xB) & mask
    out = bytearray(20)
    for i in range(20):
        state = (0x5DEECE66D * state + 0xB) & mask
        out[i] = (state >> 40) & 0xFF
    return out.hex()


def _openssl_ec_order_and_cofactor(openssl_name: str) -> tuple[int, int]:
    out = subprocess.run(
        ["openssl", "ecparam", "-name", openssl_name, "-param_enc", "explicit", "-text", "-noout"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    m_ord = re.search(r"Order:\s*\n((?:\s+[0-9a-fA-F:]+\n)+)", out)
    assert m_ord is not None, f"Could not parse Order for {openssl_name}"
    order_hex = re.sub(r"[^0-9a-fA-F]", "", m_ord.group(1))
    m_cof = re.search(r"Cofactor:\s*(\d+)", out)
    assert m_cof is not None, f"Could not parse Cofactor for {openssl_name}"
    return int(order_hex, 16), int(m_cof.group(1))


class TestVerifyM1ToC3NonRegression(unittest.TestCase):
    """Independent non-regression verification for Change Set B (M1-M9, C1-C3)."""

    # ------------------------------------------------------------------
    # M1 & M2: BLS12-381 / BLS12-461 G1 cofactors, B-233 subgroup_bits,
    #          and exact subgroup orders across all 15 curves
    # ------------------------------------------------------------------
    def test_m1_m2_curve_cofactors_orders_and_b233(self) -> None:
        cases = 0

        # M1: Recompute BLS12-381 from x = -0xd201000000010000
        _, r381, _, h381 = _bls12_params_from_seed(-0xD201000000010000)
        c381 = CV.get_curve("BLS12-381")
        self.assertEqual(c381.cofactor, h381)
        self.assertEqual(c381.cofactor, 0x396C8C005555E1568C00AAAB0000AAAB)
        self.assertEqual(c381.subgroup_order, r381)
        self.assertEqual(c381.subgroup_bits, r381.bit_length())
        cases += 1

        # M1: Recompute BLS12-461 from x = -2^77 + 2^50 + 2^33
        _, r461, _, h461 = _bls12_params_from_seed(-(2**77) + 2**50 + 2**33)
        c461 = CV.get_curve("BLS12-461")
        self.assertEqual(c461.cofactor, h461)
        self.assertEqual(c461.cofactor, 0x1555554FFFFD55AAAB01556AAA7FFFEAAAAAAAB)
        self.assertEqual(c461.subgroup_order, r461)
        self.assertEqual(c461.subgroup_bits, r461.bit_length())
        cases += 1

        # M2: B-233 subgroup_bits == 233 (not 232) and cofactor == 2
        b233 = CV.get_curve("B-233")
        self.assertEqual(b233.subgroup_bits, 233)
        self.assertEqual(b233.cofactor, 2)
        self.assertEqual(b233.subgroup_order.bit_length(), 233)
        cases += 1

        # All 15 curves have positive subgroup_order consistent with subgroup_bits
        self.assertEqual(len(CV.CURVE_CATALOG), 15)
        for spec in CV.CURVE_CATALOG.values():
            self.assertGreater(spec.subgroup_order, 0, spec.name)
            self.assertEqual(spec.subgroup_order.bit_length(), spec.subgroup_bits, spec.name)
            cases += 1

        # Cross-check named curves against system OpenSSL when available
        if HAS_OPENSSL:
            for cname, ossl in (
                ("P-256", "prime256v1"),
                ("P-384", "secp384r1"),
                ("P-521", "secp521r1"),
                ("B-233", "sect233r1"),
                ("K-233", "sect233k1"),
                ("secp256k1", "secp256k1"),
                ("BrainpoolP256r1", "brainpoolP256r1"),
            ):
                ord_ossl, cof_ossl = _openssl_ec_order_and_cofactor(ossl)
                spec = CV.get_curve(cname)
                self.assertEqual(spec.subgroup_order, ord_ossl, cname)
                self.assertEqual(spec.cofactor, cof_ossl, cname)
                cases += 1

        self.assertGreaterEqual(cases, 18, "Non-vacuity guard failed for M1/M2")

    # ------------------------------------------------------------------
    # M3: No BLS12 subgroup-gap "trap" bonus
    # ------------------------------------------------------------------
    def test_m3_no_bls12_subgroup_trap_bonus(self) -> None:
        cases = 0
        bls = CV.get_curve("BLS12-381")
        a_bls = RE.assess_curve(bls)
        # Expected algebraic score: 10 (base) + 38 (pairing) + 18 (endomorphism) + 10 (small coeff) + 4 (non-twist-secure) = 80.0
        self.assertEqual(a_bls.algebraic_optimization_score, 80.0)
        self.assertEqual(a_bls.risk_tier, "ELEVATED")
        self.assertAlmostEqual(a_bls.composite_risk_score, 60.9, places=1)
        joined_vecs = " ".join(a_bls.optimization_vectors).lower()
        self.assertNotIn("subgroup trap", joined_vecs)
        cases += 1

        # Witness: increasing field_bits alone (widening rho = p/r) must NOT add an algebraic gap bonus
        wider = replace(bls, field_bits=512)
        a_wider = RE.assess_curve(wider)
        self.assertEqual(a_wider.algebraic_optimization_score, a_bls.algebraic_optimization_score)
        cases += 1

        self.assertGreaterEqual(cases, 2, "Non-vacuity guard failed for M3")

    # ------------------------------------------------------------------
    # M4: Hypothetical r/3 stress term excluded from composite & tiers
    # ------------------------------------------------------------------
    def test_m4_hypothetical_r_over_3_excluded_from_tiers_and_scores(self) -> None:
        cases = 0

        # 1. Exact formula check & perturbation invariance across all 15 curves
        base_ranked = RE.rank_all_curves()
        self.assertEqual(len(base_ranked), 15)
        for a in base_ranked:
            expected_comp = round(
                0.30 * a.classical_peer_score
                + 0.25 * a.algebraic_optimization_score
                + 0.20 * a.quantum_compression_score
                + 0.25 * a.policy_score,
                2,
            )
            self.assertAlmostEqual(a.composite_risk_score, expected_comp, delta=0.05, msg=a.curve_name)
            cases += 1

        # Perturb hypothetical_cube_root_bits to extreme values (1.0 vs 500.0): tiers & scores MUST stay identical
        orig_eval = RE.evaluate_classical_security
        for forced_cube in (1.0, 500.0):
            with mock.patch.object(
                RE,
                "evaluate_classical_security",
                side_effect=lambda c, fc=forced_cube: replace(orig_eval(c), hypothetical_cube_root_bits=fc),
            ):
                perturbed = RE.rank_all_curves()
            self.assertEqual(
                [(x.curve_name, x.risk_tier, x.composite_risk_score, x.policy_score) for x in perturbed],
                [(x.curve_name, x.risk_tier, x.composite_risk_score, x.policy_score) for x in base_ranked],
            )
            # Witness: hypothetical_stress_score itself DOES reflect the perturbation
            if forced_cube == 1.0:
                self.assertTrue(all(x.hypothetical_stress_score == 38.0 for x in perturbed))
            else:
                self.assertTrue(all(x.hypothetical_stress_score == 0.0 for x in perturbed))
            cases += 1

        # BN254 no longer has hard-coded 100 classical score override and is HIGH (77.9), not CRITICAL
        bn = RE.assess_curve(CV.get_curve("BN254"))
        self.assertEqual(bn.classical_peer_score, 98.0)
        self.assertEqual(bn.risk_tier, "HIGH")
        cases += 1

        # 2. Algorithm ranking (ai_math_risk.py): exact formula excludes hypothetical_stress_score
        algos = AMR.evaluate_all_deployed_algorithms()
        self.assertEqual(len(algos), 16)
        for item in algos:
            exp_algo_comp = round(
                0.35 * item.ai_algebraic_surface_score
                + 0.35 * item.peer_cryptanalysis_quantum_score
                + 0.30 * item.official_policy_score,
                1,
            )
            self.assertEqual(item.composite_risk_score, exp_algo_comp, item.algorithm)
            self.assertEqual(item.direct_rh_grh_break_risk, 0.0, item.algorithm)
            cases += 1

        # 3. Regenerated JSON reports agree with live model outputs (zero drift)
        ecc_rep = json.loads((ROOT / "reports" / "ecc_risk_matrix.json").read_text(encoding="utf-8"))
        rep_curves = {r["curve_name"]: (r["risk_tier"], r["composite_risk_score"]) for r in ecc_rep["curve_risk_ranking"]}
        for a in base_ranked:
            self.assertEqual(rep_curves[a.curve_name], (a.risk_tier, a.composite_risk_score), a.curve_name)
        ai_rep = json.loads((ROOT / "reports" / "ai_math_algorithm_risk.json").read_text(encoding="utf-8"))
        rep_algos = {r["algorithm"]: (r["risk_tier"], r["composite_risk_score"]) for r in ai_rep}
        for item in algos:
            self.assertEqual(rep_algos[item.algorithm], (item.risk_tier, item.composite_risk_score), item.algorithm)
        cases += 2

        self.assertGreaterEqual(cases, 35, "Non-vacuity guard failed for M4")

    # ------------------------------------------------------------------
    # M5: Per-output epistemic tags, source registry, and d | m enforcement
    # ------------------------------------------------------------------
    def test_m5_per_output_epistemic_tags_source_registry_and_grobner_divisibility(self) -> None:
        cases = 0

        # 1. Source registry compliance & negative control witness
        self.assertGreaterEqual(len(EP.SOURCE_REGISTRY), 25)
        for sid, entry in EP.SOURCE_REGISTRY.items():
            self.assertEqual(EP.source_entry_problems(sid, entry), [], sid)
            cases += 1
        bad_problems = EP.source_entry_problems(
            "TEST-BAD", {"tag": EP.PUBLISHED_VALUE, "citation": "Unsourced test"}
        )
        self.assertTrue(len(bad_problems) > 0, "Witness failed: unsourced PUBLISHED_VALUE was accepted")
        cases += 1

        # 2. Math modules use granular per-output tags (zero legacy "PEER_REVIEWED" in math outputs)
        cl_bn = CM.evaluate_classical_security(CV.get_curve("BN254"))
        self.assertEqual(cl_bn.field_tags["stnfs_scalar_log2"], EP.PREPRINT)
        self.assertEqual(cl_bn.field_tags["stnfs_effective_warning_range"], EP.EXTERNAL_CLAIM_UNVERIFIED)
        self.assertEqual(cl_bn.field_tags["hypothetical_cube_root_bits"], EP.HYPOTHETICAL)
        cl_461 = CM.evaluate_classical_security(CV.get_curve("BLS12-461"))
        self.assertEqual(cl_461.field_tags["stnfs_scalar_log2"], EP.EXTRAPOLATED)

        ch_p256 = QM.estimate_chevignard_2026(CV.get_curve("P-256"))
        self.assertEqual(ch_p256.field_tags["logical_qubits_chevignard"], EP.PREPRINT)
        self.assertEqual(ch_p256.field_tags["logical_qubits_haner_baseline"], EP.PUBLISHED_VALUE)
        self.assertEqual(ch_p256.field_tags["quartic_gate_log2"], EP.HYPOTHETICAL)
        self.assertIn("2.68 * n + 498", QM.estimate_chevignard_2026.__doc__ or "")

        ch_k233 = QM.estimate_chevignard_2026(CV.get_curve("K-233"))
        self.assertEqual(ch_k233.field_tags["binary_factor"], EP.HYPOTHETICAL)
        self.assertEqual(ch_k233.field_tags["logical_qubits_chevignard"], EP.HYPOTHETICAL)

        gq_secp = QM.estimate_google_qai_2026(CV.get_curve("secp256k1"))
        gq_p384 = QM.estimate_google_qai_2026(CV.get_curve("P-384"))
        self.assertEqual(gq_secp.epistemic_tag, EP.PREPRINT)
        self.assertEqual(gq_p384.epistemic_tag, EP.EXTRAPOLATED)
        self.assertEqual(gq_p384.field_tags["coeff_overhead_1.12"], EP.HYPOTHETICAL)

        rg_p256 = QM.estimate_regev_curve_extension(CV.get_curve("P-256"))
        self.assertEqual(rg_p256.field_tags["depth_reduction_factor_vs_shor"], EP.HYPOTHETICAL)
        cases += 6

        # 3. Grobner extension-degree divisibility (reject d=8 for prime degree 233!)
        with self.assertRaisesRegex(ValueError, "must divide"):
            CM.grobner_basis_pdp_scaling(field_bits=233, m_arity=3, extension_degree_d=8)
        g_prime = CM.grobner_basis_pdp_scaling(field_bits=256, m_arity=3, extension_degree_d=1)
        g_bin = CM.grobner_basis_pdp_scaling(field_bits=233, m_arity=3, extension_degree_d=233)
        self.assertEqual(g_prime["field_tags"]["d_reg"], EP.HYPOTHETICAL)
        self.assertEqual(g_prime["field_tags"]["fb_encoding_barrier_log2"], EP.HYPOTHETICAL)
        self.assertEqual(g_bin["subfield_degree"], 1)
        # Ensure CLI no longer passes d=8 for 233
        cli_txt = (SRC_DIR / "socrate_crypto" / "cli.py").read_text(encoding="utf-8")
        self.assertNotIn("field_bits=233, m_arity=3, extension_degree_d=8", cli_txt)
        self.assertIn("field_bits=233, m_arity=3, extension_degree_d=233", cli_txt)
        cases += 3

        self.assertGreaterEqual(cases, 35, "Non-vacuity guard failed for M5")

    # ------------------------------------------------------------------
    # M6: Pollard rho uses exact log2(r); USD cost constants HYPOTHETICAL
    # ------------------------------------------------------------------
    def test_m6_exact_pollard_rho_log2_and_hypothetical_usd_costs(self) -> None:
        cases = 0
        for spec in CV.CURVE_CATALOG.values():
            cl = CM.evaluate_classical_security(spec)
            exact_rho = round(
                0.5 * math.log2(spec.subgroup_order)
                + 0.5 * math.log2(math.pi / 2.0)
                - math.log2(spec.endomorphism_speedup),
                2,
            )
            self.assertEqual(cl.pollard_rho_bits, exact_rho, spec.name)
            self.assertEqual(cl.field_tags["pollard_rho_bits"], EP.PUBLISHED_VALUE)
            self.assertEqual(cl.field_tags["hypothetical_asic_cost_usd_range"], EP.HYPOTHETICAL)
            cases += 1

        # Witness: curves whose r is well below 2^(subgroup_bits) must differ from ceil(log2 r)
        for cname in ("BrainpoolP256r1", "BN254"):
            spec = CV.get_curve(cname)
            cl = CM.evaluate_classical_security(spec)
            overstated = round(
                0.5 * spec.subgroup_bits
                + 0.5 * math.log2(math.pi / 2.0)
                - math.log2(spec.endomorphism_speedup),
                2,
            )
            self.assertLess(cl.pollard_rho_bits, overstated, cname)
            cases += 1

        self.assertGreaterEqual(cases, 17, "Non-vacuity guard failed for M6")

    # ------------------------------------------------------------------
    # M7: Legendre check scoped as toy identity; inversions measured
    # ------------------------------------------------------------------
    def test_m7_legendre_toy_identity_and_measured_inversions(self) -> None:
        cases = 0
        res = QM.verify_legendre_compression_invariant()
        self.assertTrue(res["invariant_holds_100_pct"], res)
        self.assertEqual(res["inversions_used_in_jacobian_walk"], 0)
        self.assertEqual(res["inversions_used_for_affine_reference"], res["subgroup_points_checked"])
        self.assertGreater(res["subgroup_points_checked"], 10)
        self.assertIn("not a verification of eprint 2026/280", str(res["scope"]).lower())
        cases += 1

        # Witness: injecting an inversion inside _jacobian_add MUST increment inversions_used_in_jacobian_walk
        orig_add = QM._jacobian_add

        def _add_with_inv(p1, p2, a, p, inv=None):
            if inv is not None:
                inv.inverse(2, p)
            return orig_add(p1, p2, a, p, inv)

        with mock.patch.object(QM, "_jacobian_add", side_effect=_add_with_inv):
            res_inv = QM.verify_legendre_compression_invariant()
        self.assertGreater(res_inv["inversions_used_in_jacobian_walk"], 0)
        cases += 1

        self.assertGreaterEqual(cases, 2, "Non-vacuity guard failed for M7")

    # ------------------------------------------------------------------
    # M8: Lean scope disclaimers, CMjZero comment, & static Lean hygiene
    # ------------------------------------------------------------------
    def test_m8_lean_hardness_disclaimer_and_static_lean_audit(self) -> None:
        cases = 0
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("do not establish or bound the hardness of any cryptographic problem", readme.lower())
        self.assertIn("do not establish or bound the hardness of any cryptographic problem", security.lower())
        cases += 2

        cmj = (ROOT / "lean" / "CMjZero.lean").read_text(encoding="utf-8")
        self.assertIn("phi(G) = lambda*G is not proved here", cmj)
        # Independently verify the GLV cyclotomic constants recorded in lean/CMjZero.lean
        constants = (
            ("secp256k1", 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
             0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
             0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EE,
             0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72),
            ("BN254", 0x30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47,
             0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001,
             0x30644E72E131A0295E6DD9E7E0ACCCB0C28F069FBB966E3DE4BD44E5607CFD48,
             0x30644E72E131A029048B6E193FD84104CC37A73FEC2BC5E9B8CA0B2D36636F23),
            ("BLS12-381",
             0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB,
             0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001,
             0x5F19672FDF76CE51BA69C6076A0F77EADDB3A93BE6F89688DE17D813620A00022E01FFFFFFFEFFFE,
             0x73EDA753299D7D483339D80809A1D804A7780001FFFCB7FCFFFFFFFE00000001),
        )
        for name, p, n, beta, lam in constants:
            self.assertEqual((beta * beta + beta + 1) % p, 0, name)
            self.assertEqual((lam * lam + lam + 1) % n, 0, name)
            cases += 1

        # Static audit of all lean/*.lean files (strip comments)
        lean_files = sorted((ROOT / "lean").glob("*.lean"))
        self.assertGreaterEqual(len(lean_files), 5)
        for lf in lean_files:
            no_blk = re.sub(r"/-.*?-/", "", lf.read_text(encoding="utf-8"), flags=re.S)
            code = "\n".join(re.sub(r"--.*$", "", ln) for ln in no_blk.splitlines())
            for forbidden in (r"\bsorry\b", r"\badmit\b", r"\bnative_decide\b", r"^\s*axiom\b", r"\bClassical\.choice\b"):
                self.assertIsNone(re.search(forbidden, code, flags=re.M), f"{lf.name} matched {forbidden}")
            cases += 1

        self.assertGreaterEqual(cases, 10, "Non-vacuity guard failed for M8")

    # ------------------------------------------------------------------
    # M9: Independent naive drand48 seed regeneration & honest wording
    # ------------------------------------------------------------------
    def test_m9_nist_seeds_naive_drand48_and_accurate_interpretation(self) -> None:
        cases = 0
        self.assertEqual(len(NS.NIST_SEED_RECORDS), 10)
        for rec in NS.NIST_SEED_RECORDS:
            naive_hex = _naive_drand48_seed(rec.unix_timestamp, rec.candidate_index_1based)
            fast_hex = NS.generate_drand48_seed(rec.unix_timestamp, rec.candidate_index_1based)
            self.assertEqual(naive_hex, rec.expected_seed_hex, rec.curve_name)
            self.assertEqual(fast_hex, naive_hex, rec.curve_name)
            self.assertTrue(
                NS.verify_fips186_sha1_derivation(naive_hex, int(rec.prime_hex, 16), int(rec.b_hex, 16)),
                rec.curve_name,
            )
            cases += 1

        # Witness: shifting timestamp by +1 breaks seed reproduction
        p256_rec = next(r for r in NS.NIST_SEED_RECORDS if r.curve_name == "P-256")
        self.assertNotEqual(
            _naive_drand48_seed(p256_rec.unix_timestamp + 1, p256_rec.candidate_index_1based),
            p256_rec.expected_seed_hex,
        )
        cases += 1

        # Accurate interpretation & unverifiable attribution; no "no NSA backdoor" overstatement
        summ = NS.summary_dict()
        self.assertEqual(summ["chance_match_log2_per_curve"], -115)
        self.assertIn("does not by itself exclude", str(summ["interpretation"]).lower())
        self.assertIn(EP.EXTERNAL_CLAIM_UNVERIFIED, str(summ["discovery_attribution"]))
        self.assertNotIn("no nsa backdoor", (SRC_DIR / "socrate_crypto" / "nist_seeds.py").read_text(encoding="utf-8").lower())
        self.assertNotIn("no nsa backdoor", (ROOT / "README.md").read_text(encoding="utf-8").lower())
        cases += 1

        self.assertGreaterEqual(cases, 12, "Non-vacuity guard failed for M9")

    # ------------------------------------------------------------------
    # C1, C2, C3: Core doc claims, unverifiable labels, GCP Markdown caveat
    # ------------------------------------------------------------------
    def test_c1_c2_c3_core_docs_wording_and_epistemic_preservation(self) -> None:
        cases = 0

        # C1: Core top-level docs attribute prior reviews to authors' AI agents (no "Independent Red-Team APPROVED")
        for rel in ("README.md", "SECURITY.md", "RELEASE_NOTES_v2.0.0.md", "reports/gcp_live_validation_report.md"):
            txt = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotRegex(txt, re.compile(r"Independent Red-Team\s+APPROVED", re.I), rel)
            self.assertRegex(txt, re.compile(r"internal reviews? by the authors' ai agents", re.I), rel)
            cases += 1

        # C2: All 8 unverifiable external items remain present and labelled in epistemic.SOURCE_REGISTRY
        expected_c2 = {
            "ePrint2026/280": EP.PREPRINT,
            "ePrint2026/2831": EP.PREPRINT,
            "arXiv:2603.28846": EP.PREPRINT,
            "RFC10024": EP.EXTERNAL_CLAIM_UNVERIFIED,
            "NSA-PP-26-4956": EP.EXTERNAL_CLAIM_UNVERIFIED,
            "CHROME-164-P256-CA": EP.EXTERNAL_CLAIM_UNVERIFIED,
            "ALPOGE-CLAUDE-RH-GRH": EP.EXTERNAL_CLAIM_UNVERIFIED,
            "CIRG-2026-LATTICE": EP.EXTERNAL_CLAIM_UNVERIFIED,
        }
        for sid, exp_tag in expected_c2.items():
            entry = EP.SOURCE_REGISTRY[sid]
            self.assertEqual(entry["tag"], exp_tag, sid)
            self.assertIn(EP.UNVERIFIABLE_LABEL, entry.get("note", ""), sid)
            cases += 1

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("unverifiable from public sources at time of review", readme)
        cases += 1

        # C3: GCP Markdown validation report redacts VM IP and carries the non-default configuration caveat
        gcp_md = (ROOT / "reports" / "gcp_live_validation_report.md").read_text(encoding="utf-8")
        self.assertIn("<VM public IP, redacted>", gcp_md)
        self.assertIn("require_hybrid_pqc=false", gcp_md)
        self.assertIn("strict_client_groups=false", gcp_md)
        self.assertIsNone(re.search(r"\b35\.239\.115\.37\b", gcp_md))
        cases += 1

        self.assertGreaterEqual(cases, 14, "Non-vacuity guard failed for C1/C2/C3")


if __name__ == "__main__":
    unittest.main()

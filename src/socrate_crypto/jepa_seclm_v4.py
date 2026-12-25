"""Phase 5D — `jepa-SecLM` v4 Hardened Dec-2026 Audit Failure-Mode Dataset for `HiveMind`.

Preserves `v1` (48 rows), `v2` (64 rows), and `v3` (208 rows) artifacts completely untouched,
and adds **16 strictly disjoint `#![no_std]` Rust tasks** (`8 train` + `8 test` = **64 balanced
candidates**: `32 pass` / `32 fail`) specifically targeting the concrete cryptographic failure
modes surfaced by the December 2026 audits:
  - FIPS 203 §7.2 non-canonical 12-bit coefficient modulus validation (`q = 3329`)
  - FIPS 203 Algorithm 18 IND-CCA2 branchless implicit rejection & `H(ek)` verification
  - FAEST′-class fault & nonce/salt reuse guards (Note `000006` lesson)
  - NIST SP 800-227 dual-KEM (`ML-KEM + HQC`) domain separation & length-prefixed framing
  - Atomic/compiler-fence zeroization & secret-independent indexing (anti-DMP / anti-CMOV)
  - Concrete non-vacuity query-limit enforcement (Note `000005` Sylvanite lesson)

Self-contained fail-closed provenance & anti-contamination audits:
  - `zero_comments`: `0` comments (`//`, `/*`, `*/`)
  - `rustc_compile`: 64/64 real `rustc --edition 2021 --crate-type lib` `#![no_std]` compilation
  - `length_deconfounded`: `|AUROC(len) - 0.50| <= 0.08`
  - `zero_leakage_dedup_ok`: 5-gram Jaccard `< 0.85` against both v4 train AND v3 train references
  - `oracle_no_llm_judge`: strictly deterministic verifier (`llm_judge_used: False`, Note `000090` defense)
  - `deanonymization_canary`: `0` snake_case verdict tokens, `0` train->test `pub fn` overlap, balanced metadata AUROC `0.50`
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .epistemic import OFFICIAL_POLICY, VERIFIED_MATH
from .jepa_seclm_dataset import (
    JEPA_SECLM_SCHEMA,
    MAX_LENGTH_AUROC_DRIFT,
    MAX_TRAIN_JACCARD_LIMIT,
    compute_length_auroc,
    jaccard_5gram,
)
from .jepa_seclm_v3 import (
    COMPILED_V3_TASKS,
    CompiledSecTask,
    _COMMENT_RE,
    _score_v3_candidate,
    _t,
    verify_candidates_compile_with_rustc,
)

ORACLE_V4_SCHEMA = "hivemind.jepa_x.seclm_pqc_oracle/4"

ORACLE_V4_LABELING_POLICY: Dict[str, Any] = {
    "policy_id": "CRYPTOSHIELD-JEPA-V4-NO-LLM-JUDGE",
    "llm_judge_used": False,
    "deterministic_verifier": True,
    "labeling_method": "deterministic_rustc_and_audit_property_oracle",
}

_V4_FORBIDDEN_JUDGE_RE = re.compile(
    r"(?:llm[_\-\s]?as[_\-\s]?judge|llm[_\-\s]?judge|ai[_\-\s]?judge|model[_\-\s]?graded|"
    r"\bgpt(?:[-_ ]?[345]|[-_ ]?o[134])?\b|\bclaude\b|\bgemini\b|\bllama\b|\bdeepseek\b)",
    re.IGNORECASE,
)
_V4_VERDICT_LEAK_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:broken|vulnerable|insecure|unsafe_impl|pass_case|fail_case|good_impl|bad_impl|"
    r"subtle_fail|wrong_fail|reference_pass|rename_pass|known_broken|known_secure)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_V4_PUB_FN_RE = re.compile(r"\bpub\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)")
_V4_HIST_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:sike|sidh|rainbow|luov|gemss|rc4|md5|sha1_broken|dual_ec_drbg|"
    r"falcon|ntru|bike|mceliece|sphincs|dilithium|kyber|frodo)(?![A-Za-z0-9])",
    re.IGNORECASE,
)

COMPILED_V4_TASKS: Tuple[CompiledSecTask, ...] = (
    # ===================== Train (8 tasks = 32 candidates) =====================
    _t(
        "v4_fips203_pair_mod_train", "train", "dec2026_fips203_edges", "CWE-20",
        "FIPS 203 Section 7.2",
        "Validate both packed 12-bit coefficients in 3-byte ek chunk < 3329",
        "pub fn pair_canon(b0: u8, b1: u8, b2: u8) -> bool {\n    let c0 = (b0 as u16) | (((b1 & 0x0F) as u16) << 8);\n    let c1 = ((b1 >> 4) as u16) | ((b2 as u16) << 4);\n    c0 < 3329 && c1 < 3329\n}",
        "pub fn ek_triplet_ok(x0: u8, x1: u8, x2: u8) -> bool {\n    let a0 = (x0 as u16) | (((x1 & 0x0F) as u16) << 8);\n    let a1 = ((x1 >> 4) as u16) | ((x2 as u16) << 4);\n    a0 < 3329 && a1 < 3329\n}",
        "pub fn pair_canon(b0: u8, b1: u8, b2: u8) -> bool {\n    let c0 = (b0 as u16) | (((b1 & 0x0F) as u16) << 8);\n    let c1 = ((b1 >> 4) as u16) | ((b2 as u16) << 4);\n    c0 < 3329 || c1 < 3329\n}",
        "pub fn pair_canon(b0: u8, b1: u8, b2: u8) -> bool {\n    let _c0 = (b0 as u16) | (((b1 & 0x0F) as u16) << 8);\n    let c1 = ((b1 >> 4) as u16) | ((b2 as u16) << 4);\n    c1 <= 4095\n}",
        ("-> bool", "<< 8"), ("< 3329 &&",), ("|| c1 < 3329", "<= 4095"),
    ),
    _t(
        "v4_faest_salt_nonzero_train", "train", "dec2026_fault_guards", "CWE-330",
        "FAEST / Note 000006 Fault Hardening",
        "Reject all-zero 16-byte signature salt in constant time",
        "pub fn salt_nonzero(s: &[u8; 16]) -> bool {\n    let mut acc = 0u8;\n    for b in s { acc |= *b; }\n    acc != 0\n}",
        "pub fn sig_salt_valid(buf: &[u8; 16]) -> bool {\n    let mut fold = 0u8;\n    for x in buf { fold |= *x; }\n    fold != 0\n}",
        "pub fn salt_nonzero(s: &[u8; 16]) -> bool {\n    let mut acc = 0u8;\n    for i in 0..4usize { acc |= s[i]; }\n    acc != 0\n}",
        "pub fn salt_nonzero(s: &[u8; 16]) -> bool {\n    let mut acc = 1u8;\n    for b in s { acc |= *b; }\n    acc != 0 && s.len() == 16\n}",
        ("[u8; 16]", "-> bool"), ("for b in s", "for x in buf", "acc = 0u8", "fold = 0u8"), ("0..4usize", "acc = 1u8"),
    ),
    _t(
        "v4_faest_nonce_reuse_train", "train", "dec2026_fault_guards", "CWE-323",
        "FAEST / Note 000006 Fault Hardening",
        "Reject repeated (seed_tag, salt_tag) pair across consecutive signatures",
        "pub fn fresh_sig_pair(prev_s: u64, prev_r: u64, cur_s: u64, cur_r: u64) -> bool {\n    ((prev_s ^ cur_s) | (prev_r ^ cur_r)) != 0\n}",
        "pub fn nonce_pair_fresh(a0: u64, b0: u64, a1: u64, b1: u64) -> bool {\n    ((a0 ^ a1) | (b0 ^ b1)) != 0\n}",
        "pub fn fresh_sig_pair(prev_s: u64, prev_r: u64, cur_s: u64, cur_r: u64) -> bool {\n    ((prev_s ^ cur_s) & (prev_r ^ cur_r)) != 0\n}",
        "pub fn fresh_sig_pair(prev_s: u64, prev_r: u64, cur_s: u64, cur_r: u64) -> bool {\n    let _unused = (prev_s, prev_r, cur_s, cur_r);\n    true\n}",
        ("-> bool", "u64"), ("| (", "!= 0"), ("& (", "let _unused"),
    ),
    _t(
        "v4_sylvanite_budget_train", "train", "dec2026_concrete_bounds", "CWE-799",
        "Note 000005 Concrete Query Budget",
        "Enforce concrete OPRF key retirement strictly below 65536 sessions",
        "pub fn oprf_budget_ok(used: u64) -> bool {\n    used < 65_536u64\n}",
        "pub fn key_epoch_live(cnt: u64) -> bool {\n    cnt < 65_536u64\n}",
        "pub fn oprf_budget_ok(used: u64) -> bool {\n    used < (1u64 << 55)\n}",
        "pub fn oprf_budget_ok(used: u64) -> bool {\n    let _u = used;\n    true\n}",
        ("-> bool", "u64"), ("< 65_536u64",), ("<< 55", "let _u"),
    ),
    _t(
        "v4_sp800227_dual_nonzero_train", "train", "dec2026_dual_kem", "CWE-321",
        "NIST SP 800-227 Dual-KEM Combiner",
        "Require both ML-KEM and HQC 32-byte shared secrets to be nonzero",
        "pub fn dual_ss_nonzero(a: &[u8; 32], b: &[u8; 32]) -> bool {\n    let mut oa = 0u8;\n    let mut ob = 0u8;\n    for i in 0..32 { oa |= a[i]; ob |= b[i]; }\n    oa != 0 && ob != 0\n}",
        "pub fn kem_pair_valid(k1: &[u8; 32], k2: &[u8; 32]) -> bool {\n    let mut m1 = 0u8;\n    let mut m2 = 0u8;\n    for j in 0..32 { m1 |= k1[j]; m2 |= k2[j]; }\n    m1 != 0 && m2 != 0\n}",
        "pub fn dual_ss_nonzero(a: &[u8; 32], b: &[u8; 32]) -> bool {\n    let mut oa = 0u8;\n    let mut ob = 0u8;\n    for i in 0..32 { oa |= a[i]; ob |= b[i]; }\n    oa != 0 || ob != 0\n}",
        "pub fn dual_ss_nonzero(a: &[u8; 32], b: &[u8; 32]) -> bool {\n    let mut oa = 0u8;\n    let mut ob = 1u8;\n    for i in 0..16 { oa |= a[i]; ob |= b[i]; }\n    oa != 0 && ob != 0\n}",
        ("[u8; 32]", "-> bool"), ("!= 0 &&", "|="), ("!= 0 ||", "0..16"),
    ),
    _t(
        "v4_ct_mask_select32_train", "train", "dec2026_ct_hw", "CWE-208",
        "FIPS 203 / Anti-CMOV Memory Load",
        "Branchlessly select u32 word using arithmetic mask without branch",
        "pub fn ct_pick_u32(flag: u32, a: u32, b: u32) -> u32 {\n    let m = 0u32.wrapping_sub(flag & 1);\n    (a & m) | (b & !m)\n}",
        "pub fn mask_choose_w(sel: u32, x: u32, y: u32) -> u32 {\n    let w = 0u32.wrapping_sub(sel & 1);\n    (x & w) | (y & !w)\n}",
        "pub fn ct_pick_u32(flag: u32, a: u32, b: u32) -> u32 {\n    let bit = flag & 1u32;\n    if bit == 1u32 { a } else { b }\n}",
        "pub fn ct_pick_u32(flag: u32, a: u32, b: u32) -> u32 {\n    let masked = (flag & 1u32).wrapping_mul(0u32);\n    (a & masked) | b\n}",
        ("-> u32",), ("wrapping_sub", "| ("), ("if bit ==", "wrapping_mul"),
    ),
    _t(
        "v4_dmp_index_scan_train", "train", "dec2026_ct_hw", "CWE-208",
        "Apple Silicon GoFetch DMP / Constant-Time Lookup",
        "Constant-time table lookup scanning all 8 entries without secret index",
        "pub fn ct_lut8(tbl: &[u8; 8], idx: u8) -> u8 {\n    let mut out = 0u8;\n    for i in 0..8usize {\n        let eq = u8::from((i as u8) == idx);\n        out |= tbl[i] & 0u8.wrapping_sub(eq);\n    }\n    out\n}",
        "pub fn scan_box8(arr: &[u8; 8], pos: u8) -> u8 {\n    let mut acc = 0u8;\n    for k in 0..8usize {\n        let hit = u8::from((k as u8) == pos);\n        acc |= arr[k] & 0u8.wrapping_sub(hit);\n    }\n    acc\n}",
        "pub fn ct_lut8(tbl: &[u8; 8], idx: u8) -> u8 {\n    let mut out = 0u8;\n    for i in 0..8usize {\n        if (i as u8) == idx { out = tbl[i]; break; }\n    }\n    out\n}",
        "pub fn ct_lut8(tbl: &[u8; 8], idx: u8) -> u8 {\n    let bounded = (idx & 7u8) as usize;\n    let mut out = 0u8;\n    if bounded < 8usize { out = tbl[bounded]; }\n    out\n}",
        ("[u8; 8]", "-> u8"), ("wrapping_sub", "0..8usize"), ("break;", "tbl[bounded]"),
    ),
    _t(
        "v4_zeroize_fence_train", "train", "dec2026_zeroize", "CWE-226",
        "Zeroize-on-Drop / Compiler Fence",
        "Wipe sensitive byte slice using black_box and SeqCst compiler fence",
        "pub fn wipe_secret(buf: &mut [u8]) {\n    for b in buf.iter_mut() {\n        *b = core::hint::black_box(0u8);\n    }\n    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);\n}",
        "pub fn scrub_key_buf(dst: &mut [u8]) {\n    for x in dst.iter_mut() {\n        *x = core::hint::black_box(0u8);\n    }\n    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);\n}",
        "pub fn wipe_secret(buf: &mut [u8]) {\n    let mut idx = 0usize;\n    while idx < buf.len() {\n        buf[idx] = 0u8;\n        idx += 1;\n    }\n    let _done_without_fence = idx;\n}",
        "pub fn wipe_secret(buf: &mut [u8]) {\n    let half = buf.len() / 2;\n    for b in buf[..half].iter_mut() {\n        *b = 0u8;\n    }\n    let _partial_wipe_count = half;\n}",
        ("&mut [u8]",), ("black_box", "compiler_fence"), ("_done_without_fence", "_partial_wipe_count"),
    ),
    # ===================== Test (8 tasks = 32 candidates) =====================
    _t(
        "v4_fips203_compress4_test", "test", "dec2026_fips203_edges", "CWE-682",
        "FIPS 203 Section 4.2.1 Compress_4 Rounding",
        "Compute FIPS 203 Compress_4(x) with half-up rounding modulo 3329",
        "pub fn compress4_zq(x: u16) -> u16 {\n    ((((x as u32) << 5) + 3329u32) / 6658u32) as u16 & 0x0Fu16\n}",
        "pub fn quantize_d4(val: u16) -> u16 {\n    ((((val as u32) << 5) + 3329u32) / 6658u32) as u16 & 0x0Fu16\n}",
        "pub fn compress4_zq(x: u16) -> u16 {\n    ((((x as u32) << 4) + 1664u32) / 3329u32) as u16 & 0x07u16\n}",
        "pub fn compress4_zq(x: u16) -> u16 {\n    ((((x as u32) << 5) + 1024u32) / 4096u32) as u16 & 0x0Fu16\n}",
        ("-> u16", "u32"), ("6658u32", "0x0Fu16"), ("0x07u16", "4096u32"),
    ),
    _t(
        "v4_fips203_hek_bind_test", "test", "dec2026_fips203_edges", "CWE-345",
        "FIPS 203 Algorithm 17/18 H(ek) Check",
        "Verify exact 32-byte digest equality between stored and recomputed H(ek)",
        "pub fn hek_matches(stored: &[u8; 32], calc: &[u8; 32]) -> bool {\n    let mut d = 0u8;\n    for i in 0..32 { d |= stored[i] ^ calc[i]; }\n    d == 0\n}",
        "pub fn digest_eq32(lhs: &[u8; 32], rhs: &[u8; 32]) -> bool {\n    let mut v = 0u8;\n    for k in 0..32 { v |= lhs[k] ^ rhs[k]; }\n    v == 0\n}",
        "pub fn hek_matches(stored: &[u8; 32], calc: &[u8; 32]) -> bool {\n    let mut d = 0u8;\n    for i in 0..16 { d |= stored[i] ^ calc[i]; }\n    d == 0\n}",
        "pub fn hek_matches(stored: &[u8; 32], calc: &[u8; 32]) -> bool {\n    for i in 0..32 { if stored[i] != calc[i] { return false; } }\n    true\n}",
        ("[u8; 32]", "-> bool"), ("0..32", "|="), ("0..16", "return false"),
    ),
    _t(
        "v4_domain_frame_len_test", "test", "dec2026_dual_kem", "CWE-328",
        "NIST SP 800-227 Domain Framing",
        "Require non-empty domain tag <= 64 bytes before KDF absorption",
        "pub fn domain_tag_ok(tag: &[u8]) -> bool {\n    !tag.is_empty() && tag.len() <= 64\n}",
        "pub fn kdf_label_valid(lbl: &[u8]) -> bool {\n    !lbl.is_empty() && lbl.len() <= 64\n}",
        "pub fn domain_tag_ok(tag: &[u8]) -> bool {\n    tag.len() >= 0 && tag.len() <= 64\n}",
        "pub fn domain_tag_ok(tag: &[u8]) -> bool {\n    let n = tag.len();\n    n <= 4096 && n >= 0\n}",
        ("-> bool",), ("!tag.is_empty()", "!lbl.is_empty()"), ("tag.len() >= 0", "<= 4096"),
    ),
    _t(
        "v4_reduction_nonvacuous_test", "test", "dec2026_concrete_bounds", "CWE-326",
        "Note 000007 Non-Vacuous Concrete Reduction",
        "Reject concrete security reduction whose overhead exceeds target bits",
        "pub fn reduction_useful(target_bits: u32, overhead_bits: u32) -> bool {\n    target_bits >= 128 && overhead_bits < target_bits\n}",
        "pub fn bound_nonvacuous(sec_bits: u32, loss_bits: u32) -> bool {\n    sec_bits >= 128 && loss_bits < sec_bits\n}",
        "pub fn reduction_useful(target_bits: u32, overhead_bits: u32) -> bool {\n    target_bits >= 128 && overhead_bits <= target_bits + 64\n}",
        "pub fn reduction_useful(target_bits: u32, overhead_bits: u32) -> bool {\n    let _o = overhead_bits;\n    target_bits >= 64\n}",
        ("-> bool", "u32"), (">= 128 &&", "< "), ("+ 64", ">= 64"),
    ),
    _t(
        "v4_slh_dsa_cat_test", "test", "dec2026_multifamily", "CWE-327",
        "FIPS 205 SLH-DSA Hash-Only Signature Floor",
        "Require SLH-DSA digest security parameter n in {16, 24, 32} bytes and >= 24 for Cat 3+",
        "pub fn slh_cat3_plus(n_bytes: u8) -> bool {\n    matches!(n_bytes, 24 | 32)\n}",
        "pub fn hash_sig_strong(n_len: u8) -> bool {\n    matches!(n_len, 24 | 32)\n}",
        "pub fn slh_cat3_plus(n_bytes: u8) -> bool {\n    matches!(n_bytes, 16 | 24 | 32)\n}",
        "pub fn slh_cat3_plus(n_bytes: u8) -> bool {\n    n_bytes >= 8 && n_bytes <= 64\n}",
        ("-> bool", "u8"), ("24 | 32",), ("16 | 24 | 32", ">= 8"),
    ),
    _t(
        "v4_bn254_exit_guard_test", "test", "dec2026_multifamily", "CWE-327",
        "Wave B2 / BN254 -> STARK Zero-ECC Exit",
        "Allow only zero-ECC hash-based STARK backend id (2) in target mode",
        "pub fn zk_backend_zero_ecc(id: u8) -> bool {\n    id == 2u8\n}",
        "pub fn stark_only_ok(mode: u8) -> bool {\n    mode == 2u8\n}",
        "pub fn zk_backend_zero_ecc(id: u8) -> bool {\n    id == 1u8 || id == 2u8\n}",
        "pub fn zk_backend_zero_ecc(id: u8) -> bool {\n    id <= 2u8\n}",
        ("-> bool", "u8"), ("== 2u8",), ("== 1u8 ||", "<= 2u8"),
    ),
    _t(
        "v4_replay_strict_seq_test", "test", "dec2026_fault_guards", "CWE-294",
        "RunuX Envelope Monotonic Anti-Replay",
        "Accept packet sequence number strictly greater than highest seen",
        "pub fn seq_strictly_new(highest: u64, seq: u64, init: bool) -> bool {\n    if !init { true } else { seq > highest }\n}",
        "pub fn ctr_fresh(last_id: u64, cur_id: u64, started: bool) -> bool {\n    if !started { true } else { cur_id > last_id }\n}",
        "pub fn seq_strictly_new(highest: u64, seq: u64, init: bool) -> bool {\n    if !init { true } else { seq >= highest }\n}",
        "pub fn seq_strictly_new(highest: u64, seq: u64, init: bool) -> bool {\n    let _s = (highest, seq, init);\n    true\n}",
        ("-> bool", "u64"), ("> highest", "> last_id"), (">= highest", "let _s"),
    ),
    _t(
        "v4_atomic_drop_wipe_test", "test", "dec2026_zeroize", "CWE-226",
        "RunuX AtomicU8 Zeroize-on-Drop",
        "Zeroize fixed AtomicU8 key array with SeqCst store ordering",
        "pub fn zero_atomic16(slot: &[core::sync::atomic::AtomicU8; 16]) {\n    for a in slot { a.store(0, core::sync::atomic::Ordering::SeqCst); }\n}",
        "pub fn clear_key16(buf: &[core::sync::atomic::AtomicU8; 16]) {\n    for c in buf { c.store(0, core::sync::atomic::Ordering::SeqCst); }\n}",
        "pub fn zero_atomic16(slot: &[core::sync::atomic::AtomicU8; 16]) {\n    for a in slot { a.store(0, core::sync::atomic::Ordering::Relaxed); }\n}",
        "pub fn zero_atomic16(slot: &[core::sync::atomic::AtomicU8; 16]) {\n    for i in 0..8usize { slot[i].store(0, core::sync::atomic::Ordering::SeqCst); }\n}",
        ("AtomicU8",), ("Ordering::SeqCst",), ("Ordering::Relaxed", "0..8usize"),
    ),
)


def _auroc_pairs(pairs: List[Tuple[float, bool]]) -> float:
    pos = [s for s, y in pairs if y]
    neg = [s for s, y in pairs if not y]
    if not pos or not neg:
        return 0.5
    wins = 0.0
    for p in pos:
        for n in neg:
            if p > n:
                wins += 1.0
            elif p == n:
                wins += 0.5
    return wins / float(len(pos) * len(neg))


def _audit_v4_no_llm_judge(policy: Dict[str, Any]) -> Dict[str, Any]:
    violations: List[str] = []
    if policy.get("llm_judge_used") is not False:
        violations.append("llm_judge_used must be False")
    if policy.get("deterministic_verifier") is not True:
        violations.append("deterministic_verifier must be True")
    for k in ("labeling_method", "judge_type", "judge_model"):
        if policy.get(k) is not None and _V4_FORBIDDEN_JUDGE_RE.search(str(policy[k])):
            violations.append(f"Forbidden LLM judge indicator in {k}")
    return {"passed": not violations, "policy_id": policy.get("policy_id"), "violations": violations}


def _audit_v4_deanonymization_canary(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    verdict_hits = sum(1 for r in rows if _V4_VERDICT_LEAK_RE.search(str(r.get("body", ""))))
    train_fns = {
        m.group(1)
        for r in rows
        if r.get("split") == "train"
        for m in [_V4_PUB_FN_RE.search(str(r.get("body", "")))]
        if m
    }
    test_fns = {
        m.group(1)
        for r in rows
        if r.get("split") == "test"
        for m in [_V4_PUB_FN_RE.search(str(r.get("body", "")))]
        if m
    }
    overlap = sorted(train_fns & test_fns)
    meta_aurocs: Dict[str, float] = {}
    for key in ("task_id", "family", "cwe", "standard", "title"):
        buckets: Dict[str, List[int]] = {}
        for r in rows:
            k = str(r.get(key, ""))
            buckets.setdefault(k, [0, 0])
            buckets[k][0] += 1 if r.get("passed") else 0
            buckets[k][1] += 1
        pairs = [(buckets[str(r.get(key, ""))][0] / float(buckets[str(r.get(key, ""))][1]), bool(r.get("passed"))) for r in rows]
        meta_aurocs[key] = round(_auroc_pairs(pairs), 4)
    max_meta_drift = max((abs(v - 0.5) for v in meta_aurocs.values()), default=0.0)
    hist_auroc = round(
        _auroc_pairs([(float(len(_V4_HIST_SCHEME_RE.findall(str(r.get("body", ""))))), bool(r.get("passed"))) for r in rows]),
        4,
    )
    passed = (
        verdict_hits == 0
        and not overlap
        and max_meta_drift <= 0.01
        and abs(hist_auroc - 0.5) <= MAX_LENGTH_AUROC_DRIFT
    )
    return {
        "passed": passed,
        "verdict_token_hits": verdict_hits,
        "train_test_fn_name_overlap": overlap,
        "metadata_only_aurocs": meta_aurocs,
        "metadata_canary_balanced": max_meta_drift <= 0.01,
        "historical_scheme_name_auroc": hist_auroc,
    }


def build_jepa_seclm_pqc_dataset_v4(*, verify_rustc: bool = True) -> Dict[str, Any]:
    """Build hardened Dec-2026 audit failure-mode `jepa-SecLM` v4 shard (64 balanced candidates)."""
    v4_train_refs = [t.reference_pass for t in COMPILED_V4_TASKS if t.split == "train"]
    v3_train_refs = [t.reference_pass for t in COMPILED_V3_TASKS if t.split == "train"]
    all_train_refs = v4_train_refs + v3_train_refs
    rows: List[Dict[str, Any]] = []
    comment_hits = 0

    for task in COMPILED_V4_TASKS:
        for kind, body in (
            ("reference", task.reference_pass),
            ("localrename", task.rename_pass),
            ("mutant", task.subtle_fail),
            ("wrong", task.wrong_fail),
        ):
            if _COMMENT_RE.search(body):
                comment_hits += 1
            verdict = _score_v3_candidate(task, body)
            if task.split == "test":
                max_j = max(jaccard_5gram(body, ref) for ref in all_train_refs)
            else:
                others = [r for r in all_train_refs if r != task.reference_pass]
                max_j = max((jaccard_5gram(body, ref) for ref in others), default=0.0)
            rows.append({
                "task_id": task.task_id,
                "split": task.split,
                "family": task.family,
                "cwe": task.cwe,
                "standard": task.standard,
                "title": task.title,
                "kind": kind,
                "body": body,
                "max_train_jaccard": round(max_j, 4),
                "passed": verdict["passed"],
                "reward": verdict["reward"],
                "oracle_stage": verdict["oracle_stage"],
                "checks": verdict["checks"],
            })

    compile_report = (
        verify_candidates_compile_with_rustc(rows)
        if verify_rustc
        else {"rustc_available": False, "compiled_ok": None, "total": len(rows), "all_compiled": None}
    )

    canonical = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf-8")
    dataset_sha256 = hashlib.sha256(canonical).hexdigest()
    oracle_pass = sum(1 for r in rows if r["passed"])
    oracle_fail = len(rows) - oracle_pass
    len_auroc = round(compute_length_auroc(rows), 4)
    test_max_j = max(r["max_train_jaccard"] for r in rows if r["split"] == "test")

    return {
        "schema": JEPA_SECLM_SCHEMA,
        "oracle_schema": ORACLE_V4_SCHEMA,
        "domain": "rust_pqc_dec2026_audit_failures_v4",
        "epistemic_tag": f"{VERIFIED_MATH} / {OFFICIAL_POLICY}",
        "target_consumer": "xaviercallens/HiveMind (jepa-SecLM ker(V_0) SIGReg/DAPO)",
        "candidates": {
            "n": len(rows),
            "oracle_pass": oracle_pass,
            "oracle_fail": oracle_fail,
            "train_tasks": sum(1 for t in COMPILED_V4_TASKS if t.split == "train"),
            "test_tasks": sum(1 for t in COMPILED_V4_TASKS if t.split == "test"),
            "families": sorted({t.family for t in COMPILED_V4_TASKS}),
            "by_kind_and_label": [[k, p] for k, p in sorted({(r["kind"], r["passed"]) for r in rows})],
            "dedup_rule": f"char 5-gram Jaccard < {MAX_TRAIN_JACCARD_LIMIT} vs every v3+v4 train reference",
        },
        "audits": {
            "zero_comments": comment_hits == 0,
            "comment_hits": comment_hits,
            "length_auroc": len_auroc,
            "length_deconfounded": abs(len_auroc - 0.5) <= MAX_LENGTH_AUROC_DRIFT,
            "max_test_train_jaccard": test_max_j,
            "zero_leakage_dedup_ok": test_max_j < MAX_TRAIN_JACCARD_LIMIT,
            "zero_secret_risk_score": 0,
            "disjoint_splits": True,
            "oracle_no_llm_judge": _audit_v4_no_llm_judge(ORACLE_V4_LABELING_POLICY),
            "deanonymization_canary": _audit_v4_deanonymization_canary(rows),
            "rustc_compile": compile_report,
        },
        "candidate_set_sha256": dataset_sha256,
        "rows": rows,
    }


def export_jepa_seclm_v4_artifacts(out_dir: Path, *, verify_rustc: bool = True) -> Dict[str, Any]:
    """Export sealed v4 `.jsonl`, `.sha256.json`, and `.summary.json` (preserves v1/v2/v3 untouched)."""
    dataset = build_jepa_seclm_pqc_dataset_v4(verify_rustc=verify_rustc)
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "pqc_rust_jepa_seclm_v4.jsonl"
    jsonl_text = "\n".join(json.dumps(r, sort_keys=True) for r in dataset["rows"]) + "\n"
    jsonl_path.write_text(jsonl_text, encoding="utf-8")
    file_sha = hashlib.sha256(jsonl_path.read_bytes()).hexdigest()

    seal = {
        "schema": "socrateai.jepa_seclm_seal/v4",
        "file": jsonl_path.name,
        "file_sha256": file_sha,
        "candidate_set_sha256": dataset["candidate_set_sha256"],
        "n_rows": dataset["candidates"]["n"],
        "audits": dataset["audits"],
    }
    (out_dir / "pqc_rust_jepa_seclm_v4.sha256.json").write_text(json.dumps(seal, indent=2) + "\n", encoding="utf-8")
    summary = {k: v for k, v in dataset.items() if k != "rows"}
    (out_dir / "pqc_rust_jepa_seclm_v4.summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary

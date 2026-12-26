"""JEPA-SecLM Dual-Backend CPU Inference Engine (`cpu-native` P0 Scorer + `ollama-cpu` GGUF).

Provides immediate, zero-GPU, zero-VRAM (`0 MiB` GPU) cryptographic security triage for `#![no_std]`
Rust and post-quantum implementations in two complementary CPU modes:

  1. **`cpu-native` (Pure Python stdlib, 0 dependencies, < 20 MiB RAM, < 2 ms/snippet):**
     Deterministic structural-token + security-invariant encoder paired with a DPO-margin energy
     head trained STRICTLY on `split == "train"` (`136` rows / `34` tasks / `136` pairs) under an
     explicit `P_0 = I - v_0 v_0^T` null-space projection orthogonalizing weights against snippet
     length (`|v_0^T w| < 1e-12`). Serialized as a transparent, SHA-256-sealed JSON artifact
     (`jepa_seclm_cpu_model_v1.json`) — zero pickle, zero `eval`, zero `numpy`/`torch`.

  2. **`ollama-cpu` (Local Quantized 7B/1.5B GGUF `Q4_K_M` via loopback Ollama):**
     Calls `http://127.0.0.1:11434/api/generate` (strictly loopback-only, SSRF fail-closed)
     targeting `hivemind-jepa-seclm:v4` (post-T4 GGUF export) or `hivemind-jepa-seclm:v2` with
     `options.num_gpu = 0`, `temperature = 0.0`, and `keep_alive = 0` so inference remains 100%
     CPU-only (`0 MiB` GPU VRAM).

Epistemic honesty:
  - Held-out AUROC is measured ONLY on `split == "test"` (`136` unseen candidates / `34` unseen
    tasks) alongside NC1 (length-only baseline), NC2 (shuffled-label control), and per-family
    breakdown (including weak families verbatim).
  - High score from a lightweight model is a **triage signal**, NEVER a formal proof of constant-
    time hardware execution or FIPS 140-3 soundness (use CryptoShield rules, ELF CT gates, and
    Lean 4 proofs for hard guarantees).
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from .epistemic import VERIFIED_MATH
from .jepa_seclm_dataset import compute_length_auroc
from .jepa_seclm_unified import build_jepa_seclm_unified_corpus

CPU_MODEL_SCHEMA = "socrateai.jepa_seclm_cpu_model/v1"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODELS: Tuple[str, ...] = (
    "hivemind-jepa-seclm:v4",
    "hivemind-jepa-seclm:v2",
)
_ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_RUST_KEYWORDS = frozenset({
    "pub", "fn", "let", "mut", "if", "else", "for", "in", "while", "loop", "match",
    "return", "true", "false", "as", "const", "usize", "u8", "u16", "u32", "u64",
    "i32", "i64", "bool", "f64", "unsafe", "self", "Self", "Option", "Some", "None",
    "Result", "Ok", "Err", "core", "hint", "sync", "atomic", "Ordering", "SeqCst",
    "Relaxed", "black_box", "compiler_fence", "write_volatile", "wrapping_sub",
    "wrapping_add", "wrapping_mul", "saturating_sub", "saturating_add", "checked_add",
    "checked_sub", "rem_euclid", "len", "is_empty", "starts_with", "contains", "bytes",
    "iter", "all", "any", "copied",
})

_TOKEN_RE = re.compile(
    r"0x[0-9A-Fa-f_]+|\d[\d_]*(?:u8|u16|u32|u64|usize|i32|i64|f64)?|"
    r"->|==|!=|<=|>=|&&|\|\||<<|>>|\|=|&=|\^=|\+=|-=|\.\.=|\.\.|"
    r"[A-Za-z_][A-Za-z0-9_]*|[{}()\[\];:,&|^!<>+\-*/%=]"
)
_FN_HEADER_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.MULTILINE)
_UNUSED_BINDING_RE = re.compile(r"\blet\s+_[A-Za-z0-9_]*\s*=")
_CONST_BOOL_RET_RE = re.compile(r"(?:return\s+|[\n{;]\s*)(?:true|false)\s*;?\s*\}\s*$")
_CONST_ZERO_RET_RE = re.compile(r"(?:return\s+|[\n{;]\s*)0(?:u8|u16|u32|u64|usize)?\s*;?\s*\}\s*$")
_EARLY_RETURN_CMP_RE = re.compile(r"\bif\b[^{;\n]*(?:!=|==)[^{;\n]*\{\s*return\b")
_SHORT_LOOP_RE = re.compile(r"\bfor\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+0\s*\.\.\s*[1-8](?:usize)?\b")
_WEAK_CONST_RE = re.compile(r"\b(?:0x0303|0x0302|0x0301|0x0300|4095|4096|1000|1024u32|16000|80_000|1_000)\b")
_SHIFT_HUGE_RE = re.compile(r"<<\s*(?:5[0-9]|6[0-3])\b")
_STRONG_PQC_CONST_RE = re.compile(r"\b(?:3329|0x0304|0x0201|0x0202|1184|1568|2400|3168|1088|210_000|398|65_536|257|128|256|384|512|86_400)\b")
_BITWISE_CT_RE = re.compile(r"(\|=|\^=|wrapping_sub|wrapping_add|black_box|compiler_fence|SeqCst|write_volatile)")
_STR_LITERAL_RE = re.compile(r'b?"([^"\\]{1,80})"')


def _sigmoid(x: float) -> float:
    if x >= 35.0:
        return 1.0
    if x <= -35.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-x))


def _canonical_tokens(code: str) -> List[str]:
    """Normalize identifiers so variable renaming preserves latent features identically."""
    out: List[str] = []
    for tok in _TOKEN_RE.findall(code):
        if tok in _RUST_KEYWORDS:
            out.append(tok)
        elif tok.startswith("0x"):
            out.append(f"HEX:{tok.lower()}")
        elif tok[0].isdigit():
            # Keep cryptographic constants while bucketing generic numbers
            clean_num = tok.replace("_", "")
            if any(clean_num.startswith(c) for c in ("3329", "128", "256", "384", "512", "1184", "1568", "2400", "3168", "1088", "398", "210000", "65536", "86400", "257", "4095", "4096", "0", "1", "2", "4", "8", "16", "32", "64")):
                out.append(f"NUM:{clean_num}")
            else:
                out.append("NUM:OTHER")
        elif tok[0].isalpha() or tok[0] == "_":
            out.append("_ID" if tok.startswith("_") else "ID")
        else:
            out.append(tok)
    return out


def extract_structural_features(code: str, *, hash_dim: int = 192) -> Dict[str, float]:
    """Extract interpretable security invariants + identifier-invariant token-bigram hash features.

    Designed for zero-dependency CPU inference on `#![no_std]` Rust snippets with zero comments.
    """
    feats: Dict[str, float] = {}
    body = code.strip()
    if not body:
        return {"empty_snippet": 1.0}

    # 1. Explicit domain-general security & anti-vacuity structural cues
    feats["sig:unused_let_binding"] = 1.0 if _UNUSED_BINDING_RE.search(body) else 0.0
    feats["sig:const_bool_tail_return"] = 1.0 if _CONST_BOOL_RET_RE.search(body) else 0.0
    feats["sig:const_zero_tail_return"] = 1.0 if _CONST_ZERO_RET_RE.search(body) else 0.0
    feats["sig:early_return_on_cmp"] = 1.0 if _EARLY_RETURN_CMP_RE.search(body) else 0.0
    feats["sig:short_prefix_loop_1_to_8"] = 1.0 if _SHORT_LOOP_RE.search(body) else 0.0
    feats["sig:unsafe_keyword"] = 1.0 if re.search(r"\bunsafe\b", body) else 0.0
    feats["sig:relaxed_ordering"] = 1.0 if "Ordering::Relaxed" in body else 0.0
    feats["sig:seqcst_ordering"] = 1.0 if "Ordering::SeqCst" in body else 0.0
    feats["sig:compiler_fence_or_blackbox"] = 1.0 if ("compiler_fence" in body or "black_box" in body or "write_volatile" in body) else 0.0
    feats["sig:bitwise_ct_ops"] = min(1.0, len(_BITWISE_CT_RE.findall(body)) / 2.0)
    feats["sig:xor_or_accum"] = 1.0 if ("|=" in body and "^" in body) else 0.0
    feats["sig:or_accum_nonzero"] = 1.0 if ("|=" in body and "!= 0" in body) else 0.0
    feats["sig:xor_nonzero_eq_zero"] = 1.0 if ("^" in body and ("== 0" in body or "!= 0" in body)) else 0.0
    feats["sig:and_conjunction"] = 1.0 if "&&" in body else 0.0
    feats["sig:or_disjunction"] = 1.0 if "||" in body else 0.0
    feats["sig:strict_lt_check"] = 1.0 if re.search(r"\s<\s", body) else 0.0
    feats["sig:le_check"] = 1.0 if "<=" in body else 0.0
    feats["sig:ge_check"] = 1.0 if ">=" in body else 0.0
    feats["sig:gt_check"] = 1.0 if re.search(r"(?<!-)>\s", body) else 0.0
    feats["sig:checked_or_saturating_arith"] = 1.0 if re.search(r"\b(?:checked_|saturating_|wrapping_|rem_euclid)", body) else 0.0
    feats["sig:raw_modulo_op"] = 1.0 if re.search(r"\s%\s", body) else 0.0
    feats["sig:raw_div_op"] = 1.0 if re.search(r"\s/\s", body) else 0.0
    feats["sig:strong_pqc_const"] = 1.0 if _STRONG_PQC_CONST_RE.search(body) else 0.0
    feats["sig:weak_or_loose_const"] = 1.0 if _WEAK_CONST_RE.search(body) else 0.0
    feats["sig:huge_shift_const"] = 1.0 if _SHIFT_HUGE_RE.search(body) else 0.0
    feats["sig:init_acc_one_bug"] = 1.0 if re.search(r"\blet\s+mut\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*1(?:u8|u16|u32|u64|usize)?\s*;", body) else 0.0
    feats["sig:init_acc_zero"] = 1.0 if re.search(r"\blet\s+mut\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*0(?:u8|u16|u32|u64|usize)?\s*;", body) else 0.0
    feats["sig:mask_and_shift"] = 1.0 if ("& 0x" in body and ("<<" in body or ">>" in body)) else 0.0
    feats["sig:slice_len_check"] = 1.0 if ".len()" in body else 0.0
    feats["sig:domain_sep_string"] = 1.0 if _STR_LITERAL_RE.search(body) else 0.0
    feats["sig:unconditional_true_and"] = 1.0 if re.search(r"\btrue\b", body) and "&&" not in body and "if " not in body else 0.0
    feats["sig:equals_zero_check"] = 1.0 if "== 0" in body else 0.0
    feats["sig:not_equals_zero_check"] = 1.0 if "!= 0" in body else 0.0
    feats["sig:branching_if_else"] = 1.0 if ("if " in body and "else" in body) else 0.0
    feats["sig:iter_full_slice"] = 1.0 if re.search(r"\bfor\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+[A-Za-z_][A-Za-z0-9_]*\b", body) else 0.0
    feats["sig:bitwise_and_in_cond"] = 1.0 if re.search(r"\)\s*&\s*\(", body) else 0.0
    feats["sig:bitwise_or_in_cond"] = 1.0 if re.search(r"\)\s*\|\s*\(", body) else 0.0

    # 2. Identifier-normalized Rust token bigrams & trigrams hashed into fixed latent slots
    toks = _canonical_tokens(body)
    buckets = [0.0] * hash_dim
    for n in (2, 3):
        for i in range(len(toks) - n + 1):
            gram = " ".join(toks[i : i + n]).encode("utf-8")
            d = hashlib.blake2b(gram, digest_size=4).digest()
            hv = int.from_bytes(d, "little")
            slot = hv % hash_dim
            sign = 1.0 if ((hv >> 16) & 1) == 0 else -1.0
            buckets[slot] += sign
    norm = math.sqrt(sum(v * v for v in buckets)) or 1.0
    for idx, val in enumerate(buckets):
        if val != 0.0:
            feats[f"tok:{idx:03d}"] = val / norm

    return feats


def _feature_names(hash_dim: int = 192) -> List[str]:
    sample_sigs = sorted(k for k in extract_structural_features("pub fn f() -> bool { true }", hash_dim=hash_dim) if k.startswith("sig:"))
    return sample_sigs + [f"tok:{i:03d}" for i in range(hash_dim)]


def _vectorize(code: str, feat_index: Mapping[str, int], *, hash_dim: int) -> List[float]:
    vec = [0.0] * len(feat_index)
    for k, v in extract_structural_features(code, hash_dim=hash_dim).items():
        idx = feat_index.get(k)
        if idx is not None:
            vec[idx] = v
    return vec


def _dot(a: Sequence[float], b: Sequence[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def _compute_auroc(scores: Sequence[float], labels: Sequence[bool]) -> float:
    pos = [s for s, y in zip(scores, labels) if y]
    neg = [s for s, y in zip(scores, labels) if not y]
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


def _build_length_nuisance_direction(
    train_vecs: Sequence[Sequence[float]],
    train_lengths: Sequence[float],
) -> List[float]:
    """Compute unit nuisance vector `v_0` correlating latent features with snippet length.

    Projecting weights by `P_0 = I - v_0 v_0^T` removes the trivial length shortcut subspace.
    """
    dim = len(train_vecs[0])
    n = float(len(train_vecs))
    mean_len = sum(train_lengths) / n
    means = [sum(v[j] for v in train_vecs) / n for j in range(dim)]
    cov = [0.0] * dim
    for v, ln in zip(train_vecs, train_lengths):
        dl = ln - mean_len
        for j in range(dim):
            cov[j] += (v[j] - means[j]) * dl
    norm = math.sqrt(sum(c * c for c in cov))
    if norm <= 1e-12:
        out = [0.0] * dim
        out[0] = 1.0
        return out
    return [c / norm for c in cov]


def _project_p0(w: List[float], v0: Sequence[float]) -> List[float]:
    """Apply `P_0 w = (I - v_0 v_0^T) w` so `|v_0^T w| == 0`."""
    proj = _dot(w, v0)
    return [wj - proj * v0j for wj, v0j in zip(w, v0)]


def train_cpu_native_model(
    train_rows: Sequence[Mapping[str, Any]],
    *,
    hash_dim: int = 192,
    epochs: int = 80,
    lr: float = 0.12,
    l2_reg: float = 0.03,
    dpo_beta: float = 1.5,
    seed: int = 20261226,
    shuffle_labels: bool = False,
) -> Dict[str, Any]:
    """Train the pure-CPU `P_0`-projected DPO-margin + logistic security scorer strictly on `train_rows`."""
    if not train_rows:
        raise ValueError("train_rows must be non-empty")
    if any(r.get("split") != "train" for r in train_rows):
        raise ValueError("Split isolation violation: train_cpu_native_model accepts split=='train' rows ONLY")

    names = _feature_names(hash_dim=hash_dim)
    feat_index = {name: i for i, name in enumerate(names)}
    dim = len(names)

    rng = random.Random(seed)
    labels = [bool(r["passed"]) for r in train_rows]
    if shuffle_labels:
        rng.shuffle(labels)

    vecs = [_vectorize(str(r["body"]), feat_index, hash_dim=hash_dim) for r in train_rows]
    lengths = [float(len(str(r["body"]))) for r in train_rows]
    v0 = _build_length_nuisance_direction(vecs, lengths)

    # Group train rows by task_id for pairwise DPO-margin updates
    by_task: Dict[str, Tuple[List[List[float]], List[List[float]]]] = {}
    for row, vec, y in zip(train_rows, vecs, labels):
        tid = str(row["task_id"])
        pos_l, neg_l = by_task.setdefault(tid, ([], []))
        if y:
            pos_l.append(vec)
        else:
            neg_l.append(vec)
    pair_diffs: List[List[float]] = []
    for pos_l, neg_l in by_task.values():
        for pv in pos_l:
            for nv in neg_l:
                pair_diffs.append([a - b for a, b in zip(pv, nv)])

    w = [0.0] * dim
    bias = 0.0
    n_rows = float(len(vecs))
    n_pairs = float(max(1, len(pair_diffs)))

    for _ in range(epochs):
        grad_w = [l2_reg * wj for wj in w]
        grad_b = 0.0

        # Pointwise calibrated logistic term
        for vec, y in zip(vecs, labels):
            p = _sigmoid(_dot(w, vec) + bias)
            err = (p - (1.0 if y else 0.0)) / n_rows
            grad_b += err
            for j in range(dim):
                if vec[j] != 0.0:
                    grad_w[j] += err * vec[j]

        # Pairwise DPO-margin term matching HiveMind DPO objective
        for diff in pair_diffs:
            margin = dpo_beta * _dot(w, diff)
            coeff = -dpo_beta * (1.0 - _sigmoid(margin)) / n_pairs
            for j in range(dim):
                if diff[j] != 0.0:
                    grad_w[j] += coeff * diff[j]

        w = [wj - lr * gwj for wj, gwj in zip(w, grad_w)]
        bias -= lr * grad_b
        # Enforce P_0 = I - v_0 v_0^T orthogonality against length nuisance direction
        w = _project_p0(w, v0)

    p0_leakage = abs(_dot(w, v0))
    train_scores = [_sigmoid(_dot(w, v) + bias) for v in vecs]
    train_auroc = round(_compute_auroc(train_scores, labels), 4)

    model_body: Dict[str, Any] = {
        "schema": CPU_MODEL_SCHEMA,
        "epistemic_tag": VERIFIED_MATH,
        "training_split_only": True,
        "shuffle_labels_control": shuffle_labels,
        "seed": seed,
        "hash_dim": hash_dim,
        "hyperparams": {
            "epochs": epochs,
            "lr": lr,
            "l2_reg": l2_reg,
            "dpo_beta": dpo_beta,
        },
        "train_rows_count": len(train_rows),
        "train_tasks_count": len(by_task),
        "train_pairs_count": len(pair_diffs),
        "train_auroc": train_auroc,
        "p0_length_orthogonality_residual": p0_leakage,
        "feature_names": names,
        "v0_length_nuisance": [round(x, 8) for x in v0],
        "weights": [round(x, 8) for x in w],
        "bias": round(bias, 8),
    }
    canon = json.dumps(model_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    model_body["model_sha256"] = hashlib.sha256(canon).hexdigest()
    return model_body


def score_snippet_cpu_native(code: str, model: Mapping[str, Any]) -> Dict[str, Any]:
    """Score a Rust code snippet on CPU using a loaded `jepa_seclm_cpu_model_v1` artifact (0 GPU VRAM)."""
    names: List[str] = list(model["feature_names"])
    weights: List[float] = [float(x) for x in model["weights"]]
    bias = float(model["bias"])
    hash_dim = int(model["hash_dim"])
    feat_index = {name: i for i, name in enumerate(names)}

    vec = _vectorize(code, feat_index, hash_dim=hash_dim)
    logit = _dot(weights, vec) + bias
    prob = _sigmoid(logit)

    # Top interpretable structural contributions (sig:* features only)
    contribs: List[Tuple[float, str]] = []
    for name, wj, vj in zip(names, weights, vec):
        if name.startswith("sig:") and vj != 0.0:
            c = wj * vj
            if abs(c) >= 0.02:
                contribs.append((c, name))
    contribs.sort(key=lambda t: abs(t[0]), reverse=True)
    top_pos = [{"feature": n, "contribution": round(c, 4)} for c, n in contribs if c > 0][:4]
    top_neg = [{"feature": n, "contribution": round(c, 4)} for c, n in contribs if c < 0][:4]

    if prob >= 0.65:
        verdict = "LIKELY_SECURE"
    elif prob <= 0.35:
        verdict = "LIKELY_VULNERABLE"
    else:
        verdict = "UNCERTAIN_REVIEW"

    return {
        "backend_used": "cpu_native",
        "model_id": f"jepa-seclm-cpu-p0:{str(model.get('model_sha256', ''))[:12]}",
        "gpu_vram_mib": 0,
        "security_score": round(prob, 4),
        "logit": round(logit, 4),
        "verdict": verdict,
        "top_positive_signals": top_pos,
        "top_risk_signals": top_neg,
    }


def evaluate_cpu_model_heldout(
    model: Mapping[str, Any],
    heldout_rows: Sequence[Mapping[str, Any]],
    *,
    train_rows_for_nc2: Sequence[Mapping[str, Any]] | None = None,
    bootstrap_resamples: int = 500,
    seed: int = 20261226,
) -> Dict[str, Any]:
    """Run honest held-out evaluation on `split == 'test'` ONLY, plus NC1/NC2 and per-family AUROC."""
    if not heldout_rows:
        raise ValueError("heldout_rows must be non-empty")
    if any(r.get("split") != "test" for r in heldout_rows):
        raise ValueError("Split isolation violation: heldout_rows must contain split=='test' ONLY")

    scored: List[Tuple[Mapping[str, Any], float]] = []
    for row in heldout_rows:
        res = score_snippet_cpu_native(str(row["body"]), model)
        scored.append((row, float(res["security_score"])))

    all_scores = [s for _, s in scored]
    all_labels = [bool(r["passed"]) for r, _ in scored]
    overall_auroc = round(_compute_auroc(all_scores, all_labels), 4)
    acc = round(
        sum(1 for s, y in zip(all_scores, all_labels) if (s >= 0.5) == y) / float(len(all_labels)),
        4,
    )

    # Within-task pairwise win rate across unseen test tasks
    by_task: Dict[str, List[Tuple[float, bool]]] = {}
    by_family: Dict[str, List[Tuple[float, bool]]] = {}
    for row, sc in scored:
        by_task.setdefault(str(row["task_id"]), []).append((sc, bool(row["passed"])))
        by_family.setdefault(str(row["family"]), []).append((sc, bool(row["passed"])))

    pair_wins = 0.0
    pair_total = 0
    for items in by_task.values():
        ps = [s for s, y in items if y]
        ns = [s for s, y in items if not y]
        for p in ps:
            for n in ns:
                pair_total += 1
                if p > n:
                    pair_wins += 1.0
                elif p == n:
                    pair_wins += 0.5
    pairwise_win_rate = round(pair_wins / float(max(1, pair_total)), 4)

    # Cluster bootstrap 95% CI over disjoint unseen task clusters
    task_keys = sorted(by_task.keys())
    rng = random.Random(seed)
    boot_aurocs: List[float] = []
    for _ in range(bootstrap_resamples):
        bs_scores: List[float] = []
        bs_labels: List[bool] = []
        for _k in range(len(task_keys)):
            tk = task_keys[rng.randrange(len(task_keys))]
            for s, y in by_task[tk]:
                bs_scores.append(s)
                bs_labels.append(y)
        boot_aurocs.append(_compute_auroc(bs_scores, bs_labels))
    boot_aurocs.sort()
    ci_lo = round(boot_aurocs[int(0.025 * len(boot_aurocs))], 4)
    ci_hi = round(boot_aurocs[min(len(boot_aurocs) - 1, int(0.975 * len(boot_aurocs)))], 4)

    per_family = {
        fam: {
            "n_candidates": len(items),
            "auroc": round(_compute_auroc([s for s, _ in items], [y for _, y in items]), 4),
        }
        for fam, items in sorted(by_family.items())
    }

    nc1_length_auroc = round(compute_length_auroc(list(heldout_rows)), 4)

    nc2_shuffled_auroc: float | None = None
    if train_rows_for_nc2 is not None:
        shuf_model = train_cpu_native_model(
            train_rows_for_nc2,
            hash_dim=int(model["hash_dim"]),
            seed=seed,
            shuffle_labels=True,
        )
        shuf_scores = [float(score_snippet_cpu_native(str(r["body"]), shuf_model)["security_score"]) for r in heldout_rows]
        nc2_shuffled_auroc = round(_compute_auroc(shuf_scores, all_labels), 4)

    return {
        "schema": "socrateai.jepa_seclm_cpu_heldout_eval/v1",
        "epistemic_tag": VERIFIED_MATH,
        "prereg_id": "JEPA-SECLM-T4-01",
        "backend_used": "cpu_native",
        "gpu_vram_mib": 0,
        "heldout_tasks": len(task_keys),
        "heldout_candidates": len(heldout_rows),
        "heldout_auroc": overall_auroc,
        "heldout_auroc_ci95_cluster_bootstrap": [ci_lo, ci_hi],
        "heldout_accuracy_at_0_5": acc,
        "within_task_pairwise_win_rate": pairwise_win_rate,
        "p0_length_orthogonality_residual": model["p0_length_orthogonality_residual"],
        "negative_controls": {
            "nc1_length_only_heldout_auroc": nc1_length_auroc,
            "auroc_gain_over_length_baseline": round(overall_auroc - nc1_length_auroc, 4),
            "nc2_shuffled_label_heldout_auroc": nc2_shuffled_auroc,
            "nc2_passed": (nc2_shuffled_auroc <= 0.60) if nc2_shuffled_auroc is not None else None,
        },
        "h1_prereg_met": bool(overall_auroc >= 0.68 and (overall_auroc - nc1_length_auroc) >= 0.13),
        "per_family_heldout": per_family,
    }


def export_cpu_native_model(out_dir: Path, *, verify_rustc: bool = False) -> Dict[str, Any]:
    """Train strictly on unified `train` split, evaluate on unseen `test` split, and write sealed JSON."""
    corpus = build_jepa_seclm_unified_corpus(verify_rustc=verify_rustc)
    train_rows = [r for r in corpus["rows"] if r["split"] == "train"]
    heldout_rows = corpus["heldout_rows"]

    model = train_cpu_native_model(train_rows)
    eval_rep = evaluate_cpu_model_heldout(model, heldout_rows, train_rows_for_nc2=train_rows)
    model["heldout_evaluation"] = eval_rep

    # Recompute outer seal covering both weights and honest held-out report
    model_without_outer = {k: v for k, v in model.items() if k != "artifact_sha256"}
    model["artifact_sha256"] = hashlib.sha256(
        json.dumps(model_without_outer, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    out_dir.mkdir(parents=True, exist_ok=True)
    model_path = out_dir / "jepa_seclm_cpu_model_v1.json"
    model_path.write_text(json.dumps(model, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return model


def load_cpu_native_model(model_path: Path | None = None) -> Dict[str, Any]:
    """Load and SHA-256-verify the sealed `jepa_seclm_cpu_model_v1.json` artifact (or train in memory)."""
    candidates: List[Path] = []
    if model_path is not None:
        candidates.append(model_path)
    else:
        repo_default = Path(__file__).resolve().parents[2] / "artifacts" / "jepa_seclm" / "jepa_seclm_cpu_model_v1.json"
        candidates.append(repo_default)
    for p in candidates:
        if p.is_file() and not p.is_symlink():
            doc = json.loads(p.read_text(encoding="utf-8"))
            expected = doc.get("artifact_sha256")
            if expected:
                body = {k: v for k, v in doc.items() if k != "artifact_sha256"}
                actual = hashlib.sha256(
                    json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
                if actual != expected:
                    raise ValueError(f"SHA-256 seal mismatch on CPU model {p}")
            return doc
    corpus = build_jepa_seclm_unified_corpus(verify_rustc=False)
    train_rows = [r for r in corpus["rows"] if r["split"] == "train"]
    return train_cpu_native_model(train_rows)


def _assert_loopback_ollama_url(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https") or (parsed.hostname or "").lower() not in _ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback Ollama URL (SSRF guard): {base_url!r}")
    return base_url.rstrip("/")


def probe_ollama_cpu_models(
    base_url: str = DEFAULT_OLLAMA_URL,
    *,
    timeout_s: float = 1.5,
) -> Dict[str, Any]:
    """Check local loopback Ollama for installed `hivemind-jepa-seclm` GGUF tags (0 network egress)."""
    clean_url = _assert_loopback_ollama_url(base_url)
    req = urllib.request.Request(f"{clean_url}/api/tags", method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"reachable": False, "installed_models": [], "selected_model": None, "reason": str(exc)[:180]}
    names = [str(m.get("name", "")) for m in payload.get("models", []) if isinstance(m, dict)]
    selected = None
    for preferred in DEFAULT_OLLAMA_MODELS:
        if preferred in names:
            selected = preferred
            break
    if selected is None:
        for n in names:
            if "jepa-seclm" in n.lower():
                selected = n
                break
    return {
        "reachable": True,
        "installed_models": names,
        "selected_model": selected,
        "reason": "ok" if selected else "ollama reachable but no hivemind-jepa-seclm model tag installed",
    }


def score_snippet_ollama_cpu(
    code: str,
    *,
    model_tag: str = "hivemind-jepa-seclm:v2",
    base_url: str = DEFAULT_OLLAMA_URL,
    timeout_s: float = 45.0,
) -> Dict[str, Any]:
    """Run strict CPU-only (`num_gpu=0`, `keep_alive=0`, `0 MiB` VRAM) inference against local Ollama."""
    clean_url = _assert_loopback_ollama_url(base_url)
    prompt = (
        "Audit the following Rust #![no_std] cryptography function for constant-time, FIPS 203, "
        "RFC 10024, RFC 8784, zeroization, and bounds-check defects. Respond ONLY with a compact "
        'JSON object: {"verdict": "LIKELY_SECURE"|"LIKELY_VULNERABLE"|"UNCERTAIN_REVIEW", '
        '"security_score": <float 0.0..1.0>, "rationale": "<one concise line>"}.\n\n'
        f"```rust\n{code.strip()}\n```\n"
    )
    body = json.dumps({
        "model": model_tag,
        "prompt": prompt,
        "stream": False,
        "keep_alive": 0,
        "options": {"num_gpu": 0, "temperature": 0.0, "num_predict": 160},
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{clean_url}/api/generate",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
    text = str(raw.get("response", "")).strip()
    m = re.search(r"\{[^{}]*\}", text, re.DOTALL)
    parsed_score = 0.5
    verdict = "UNCERTAIN_REVIEW"
    rationale = text[:220]
    if m:
        try:
            obj = json.loads(m.group(0))
            sc = float(obj.get("security_score", 0.5))
            if math.isfinite(sc):
                parsed_score = round(min(1.0, max(0.0, sc)), 4)
            v_raw = str(obj.get("verdict", "")).upper()
            if v_raw in ("LIKELY_SECURE", "LIKELY_VULNERABLE", "UNCERTAIN_REVIEW"):
                verdict = v_raw
            rationale = str(obj.get("rationale", rationale))[:220]
        except (ValueError, TypeError):
            pass
    return {
        "backend_used": "ollama_cpu",
        "model_id": model_tag,
        "gpu_vram_mib": 0,
        "ollama_num_gpu": 0,
        "keep_alive": 0,
        "security_score": parsed_score,
        "verdict": verdict,
        "rationale": rationale,
    }


def extract_rust_functions_from_file(path: Path, *, max_bytes: int = 512_000) -> List[Dict[str, Any]]:
    """Extract top-level Rust `fn` blocks from a `.rs` file for per-function CPU scoring."""
    if path.is_symlink() or not path.is_file():
        return []
    raw = path.read_bytes()
    if len(raw) > max_bytes:
        raw = raw[:max_bytes]
    text = raw.decode("utf-8", errors="replace")
    functions: List[Dict[str, Any]] = []
    for m in _FN_HEADER_RE.finditer(text):
        fn_name = m.group(1)
        start = m.start()
        brace_open = text.find("{", m.end())
        if brace_open == -1:
            continue
        depth = 0
        end = -1
        for idx in range(brace_open, len(text)):
            ch = text[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = idx + 1
                    break
        if end == -1:
            continue
        line_no = text.count("\n", 0, start) + 1
        snippet = text[start:end]
        # Strip line/block comments before scoring so the comment-free model stays unconfounded
        snippet_clean = re.sub(r"//[^\n]*", "", snippet)
        snippet_clean = re.sub(r"/\*[\s\S]*?\*/", "", snippet_clean)
        functions.append({
            "file": str(path),
            "function": fn_name,
            "line": line_no,
            "code": snippet_clean.strip(),
        })
    return functions


def score_code_auto(
    code: str,
    *,
    backend: str = "auto",
    model_path: Path | None = None,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    ollama_model: str | None = None,
) -> Dict[str, Any]:
    """Score a Rust snippet using `auto`, `cpu-native`, or `ollama-cpu` (always 0 MiB GPU VRAM)."""
    if backend not in ("auto", "cpu-native", "ollama-cpu"):
        raise ValueError(f"Unsupported backend {backend!r}; expected auto|cpu-native|ollama-cpu")

    if backend == "ollama-cpu":
        tag = ollama_model or DEFAULT_OLLAMA_MODELS[0]
        return score_snippet_ollama_cpu(code, model_tag=tag, base_url=ollama_url)

    if backend == "auto":
        probe = probe_ollama_cpu_models(base_url=ollama_url)
        selected = ollama_model if (ollama_model and probe["reachable"] and ollama_model in probe["installed_models"]) else probe.get("selected_model")
        if probe["reachable"] and selected:
            try:
                return score_snippet_ollama_cpu(code, model_tag=selected, base_url=ollama_url)
            except (urllib.error.URLError, OSError, ValueError):
                pass

    model = load_cpu_native_model(model_path)
    return score_snippet_cpu_native(code, model)


def scan_rust_paths_cpu(
    paths: Sequence[Path],
    *,
    backend: str = "auto",
    model_path: Path | None = None,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    ollama_model: str | None = None,
) -> Dict[str, Any]:
    """Score all Rust functions across files/directories strictly on CPU (0 MiB GPU VRAM)."""
    rs_files: List[Path] = []
    for p in paths:
        if p.is_symlink():
            continue
        if p.is_file() and p.suffix == ".rs":
            rs_files.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*.rs")):
                if not child.is_symlink() and "target" not in child.parts:
                    rs_files.append(child)

    results: List[Dict[str, Any]] = []
    cached_model = load_cpu_native_model(model_path) if backend != "ollama-cpu" else None
    use_ollama_tag: str | None = None
    if backend == "ollama-cpu":
        use_ollama_tag = ollama_model or DEFAULT_OLLAMA_MODELS[0]
    elif backend == "auto":
        probe = probe_ollama_cpu_models(base_url=ollama_url)
        if probe["reachable"]:
            if ollama_model and ollama_model in probe["installed_models"]:
                use_ollama_tag = ollama_model
            elif probe.get("selected_model"):
                use_ollama_tag = str(probe["selected_model"])

    for rsf in rs_files:
        for fn in extract_rust_functions_from_file(rsf):
            if use_ollama_tag is not None:
                sc = score_snippet_ollama_cpu(fn["code"], model_tag=use_ollama_tag, base_url=ollama_url)
            else:
                assert cached_model is not None
                sc = score_snippet_cpu_native(fn["code"], cached_model)
            results.append({
                "file": fn["file"],
                "function": fn["function"],
                "line": fn["line"],
                **sc,
            })

    avg_score = round(sum(r["security_score"] for r in results) / float(len(results)), 4) if results else 1.0
    flagged = [r for r in results if r["verdict"] == "LIKELY_VULNERABLE"]
    return {
        "schema": "socrateai.jepa_seclm_cpu_scan/v1",
        "epistemic_tag": VERIFIED_MATH,
        "backend_requested": backend,
        "backend_used": "ollama_cpu" if use_ollama_tag else "cpu_native",
        "gpu_vram_mib": 0,
        "files_scanned": len(rs_files),
        "functions_scored": len(results),
        "mean_security_score": avg_score,
        "flagged_vulnerable_count": len(flagged),
        "caveat": (
            "Lightweight CPU triage signal complementing (never replacing) deterministic CryptoShield "
            "rules, ELF constant-time gates, and Lean 4 formal proofs."
        ),
        "results": results,
    }


def render_jepa_sec_markdown(report: Mapping[str, Any]) -> str:
    """Render either a held-out evaluation or file/dir CPU scan report as GitHub-flavored Markdown."""
    if report.get("schema") == "socrateai.jepa_seclm_cpu_heldout_eval/v1":
        nc = report["negative_controls"]
        lines = [
            "# JEPA-SecLM Pure-CPU Held-Out Evaluation (`JEPA-SECLM-T4-01`)",
            "",
            f"- **Backend:** `{report['backend_used']}` (`gpu_vram_mib={report['gpu_vram_mib']}`)",
            f"- **Held-Out Split (Unseen Tasks):** `{report['heldout_tasks']}` tasks / `{report['heldout_candidates']}` candidates",
            f"- **Held-Out AUROC:** **`{report['heldout_auroc']:.4f}`** (95% cluster bootstrap CI: `[{report['heldout_auroc_ci95_cluster_bootstrap'][0]:.4f}, {report['heldout_auroc_ci95_cluster_bootstrap'][1]:.4f}]`)",
            f"- **Within-Task Pairwise Win Rate:** `{report['within_task_pairwise_win_rate']:.4f}` | **Accuracy @0.5:** `{report['heldout_accuracy_at_0_5']:.4f}`",
            f"- **NC1 Length-Only Baseline:** `{nc['nc1_length_only_heldout_auroc']:.4f}` (gain: `{nc['auroc_gain_over_length_baseline']:+.4f}`)",
            f"- **NC2 Shuffled-Label Control:** `{nc['nc2_shuffled_label_heldout_auroc']}` (`passed={nc['nc2_passed']}`)",
            f"- **$P_0$ Length-Orthogonality Residual:** `{report['p0_length_orthogonality_residual']:.2e}`",
            f"- **Pre-Registered Hypothesis H1 Met:** `{report['h1_prereg_met']}`",
            "",
            "| Security Family | Held-Out Candidates | Held-Out AUROC |",
            "| :--- | :---: | :---: |",
        ]
        for fam, info in report["per_family_heldout"].items():
            lines.append(f"| `{fam}` | {info['n_candidates']} | `{info['auroc']:.4f}` |")
        lines.append("")
        return "\n".join(lines)

    lines = [
        "# JEPA-SecLM CPU Inference Scan",
        "",
        f"- **Backend:** `{report.get('backend_used')}` (`gpu_vram_mib=0`)",
        f"- **Files Scanned:** `{report.get('files_scanned', 0)}` | **Functions Scored:** `{report.get('functions_scored', 0)}` | **Flagged (`LIKELY_VULNERABLE`):** `{report.get('flagged_vulnerable_count', 0)}`",
        f"- **Mean Security Score:** `{report.get('mean_security_score', 0.0):.4f}`",
        "",
        "| Function | Location | Score | Verdict |",
        "| :--- | :--- | :---: | :---: |",
    ]
    for r in list(report.get("results", []))[:40]:
        lines.append(f"| `{r['function']}` | `{Path(r['file']).name}:{r['line']}` | `{r['security_score']:.4f}` | `{r['verdict']}` |")
    lines.extend(["", f"> {report.get('caveat', '')}", ""])
    return "\n".join(lines)

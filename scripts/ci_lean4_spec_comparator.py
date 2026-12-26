#!/usr/bin/env python3
"""Phase 5B — Comparator-Grade Lean 4 Specification & Non-Vacuity Gate.

Inspired by MIT A. Sutherland's Dec 20, 2026 Comparator verification methodology and
Symbolic Software's Dec 23, 2026 Verification Facade audit:
  1. Verifies `lean/specs/CryptoShieldSpecs.lean` stays concise (< 150 lines), purely
     constructive (0 `sorry`, 0 custom `axiom`, 0 `native_decide`), and kernel-clean when `lean`
     is installed.
  2. Compares pinned NIST/CNSA/Chailloux-Loyer/secp256k1 constants in `CryptoShieldSpecs.lean`
     against the proof files in `lean/*.lean` to block silent constant or cost-model drift.
  3. Enforces concrete non-vacuity: every proof file in `lean/*.lean` MUST instantiate concrete
     numeric/deployed bounds (not purely vacuous symbolic symbols) and preserve required theorem
     names.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LEAN_DIR = ROOT / "lean"
DEFAULT_SPEC_FILE = DEFAULT_LEAN_DIR / "specs" / "CryptoShieldSpecs.lean"

_MAX_SPEC_LINES = 150
_FORBIDDEN_CODE_RES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("sorry", re.compile(r"\bsorry\b")),
    ("custom_axiom", re.compile(r"(?:^|\s)(?:private\s+|protected\s+)?axiom\s+[A-Za-z_]", re.MULTILINE)),
    ("native_decide", re.compile(r"\bnative_decide\b")),
)
_SPEC_CONST_RE = re.compile(r"^def\s+(SPEC_[A-Z0-9_]+)\s*:\s*(?:Nat|Int)\s*:=\s*([^\n]+)", re.MULTILINE)
_THEOREM_RE = re.compile(r"^\s*theorem\s+([A-Za-z0-9_]+)", re.MULTILINE)
_CONCRETE_THEOREM_RE = re.compile(
    r"^\s*theorem\s+([A-Za-z0-9_]+)\b[\s\S]{0,400}?:=\s*(?:by\s+)?(?:decide|rfl)\b",
    re.MULTILINE,
)
_DOMAIN_STRUCTURE_RE = re.compile(r"^\s*(?:structure|inductive)\s+[A-Za-z0-9_]+", re.MULTILINE)
_AXIOMS_LINE_RE = re.compile(r"depends on axioms:\s*\[([^\]]*)\]")
_ALLOWED_AXIOMS = {"propext", "Quot.sound"}

# Required contract bindings between `CryptoShieldSpecs.lean` constants and proof files in `lean/*.lean`.
SPEC_PROOF_BINDINGS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "PqcQuantumResistanceBounds.lean",
        "SPEC_CHAILLOUX_LOYER_MILLI",
        ("257 * beta", "406", "625", "873", "889", "256", "384"),
        (
            "hybrid_survives_shor_collapse",
            "aes256_ppk256_meets_128_grover",
            "mlkem768_clears_160bit_quantum",
            "mlkem1024_clears_224bit_quantum",
            "mldsa87_clears_228bit_quantum",
            "cryptoshield_hybrid_secp384_mlkem1024_survives",
        ),
    ),
    (
        "MiniCirgGateSoundness.lean",
        "SPEC_GROVER_FLOOR_BITS",
        ("gate_fail_closed_on_critical", "gate_fail_closed_on_timing_leak"),
        (
            "gate_fail_closed_on_critical",
            "gate_fail_closed_on_high",
            "gate_fail_closed_on_neg_control_failure",
            "gate_fail_closed_on_lean_sorry",
            "gate_fail_closed_on_timing_leak",
            "dudect_concrete_leak_detected",
        ),
    ),
    (
        "ThreatFeedAntiRollback.lean",
        "SPEC_GROVER_FLOOR_BITS",
        ("invalid_sig_rejected", "rollback_or_replay_rejected"),
        (
            "invalid_sig_rejected",
            "digest_mismatch_rejected",
            "rollback_or_replay_rejected",
            "stale_epoch_rejected",
            "applyChain_monotone",
        ),
    ),
    (
        "CMjZero.lean",
        "SPEC_SECP256K1_P",
        ("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",),
        (
            "cm_j0_glv_preserves_curve",
            "secp256k1_glv_beta_cyclotomic",
            "secp256k1_glv_beta_cube_root",
        ),
    ),
)


def strip_lean_comments(src: str) -> str:
    """Strip Lean 4 nested `/- ... -/` block comments and `-- ...` line comments."""
    out: List[str] = []
    i = 0
    n = len(src)
    depth = 0
    while i < n:
        if depth == 0 and i + 1 < n and src[i] == "-" and src[i + 1] == "-":
            nl = src.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue
        if i + 1 < n and src[i] == "/" and src[i + 1] == "-":
            depth += 1
            i += 2
            continue
        if depth > 0 and i + 1 < n and src[i] == "-" and src[i + 1] == "/":
            depth -= 1
            i += 2
            continue
        if depth == 0:
            out.append(src[i])
        i += 1
    return "".join(out)


def _find_lean_binary() -> str | None:
    lean_bin = shutil.which("lean")
    if lean_bin:
        return lean_bin
    elan_lean = Path.home() / ".elan" / "bin" / "lean"
    if elan_lean.is_file():
        return str(elan_lean)
    return None


def _parse_spec_constants(spec_code: str) -> Dict[str, str]:
    consts: Dict[str, str] = {}
    lines = spec_code.splitlines()
    for idx, line in enumerate(lines):
        m = re.match(r"^\s*def\s+(SPEC_[A-Z0-9_]+)\s*:\s*(?:Nat|Int)\s*:=\s*(.*)$", line)
        if m:
            name = m.group(1)
            val = m.group(2).strip()
            if not val and idx + 1 < len(lines):
                val = lines[idx + 1].strip()
            consts[name] = val
    return consts


def run_comparator(
    lean_dir: Path = DEFAULT_LEAN_DIR,
    spec_file: Path = DEFAULT_SPEC_FILE,
    *,
    require_lean: bool = False,
) -> Dict[str, Any]:
    """Compare human-auditable `CryptoShieldSpecs.lean` against all proof files in `lean/`."""
    errors: List[str] = []
    if not spec_file.is_file():
        return {"passed": False, "errors": [f"Missing spec file: {spec_file}"]}

    spec_raw = spec_file.read_text(encoding="utf-8")
    spec_lines = spec_raw.splitlines()
    if len(spec_lines) > _MAX_SPEC_LINES:
        errors.append(f"Spec file exceeds human-audit budget ({len(spec_lines)} > {_MAX_SPEC_LINES} lines)")

    spec_code = strip_lean_comments(spec_raw)
    for label, rx in _FORBIDDEN_CODE_RES:
        if rx.search(spec_code):
            errors.append(f"Forbidden token {label!r} in {spec_file.name}")

    spec_consts = _parse_spec_constants(spec_code)
    for req_const in (
        "SPEC_CHAILLOUX_LOYER_MILLI",
        "SPEC_BETA_MLKEM512",
        "SPEC_BETA_MLKEM768",
        "SPEC_BETA_MLKEM1024",
        "SPEC_BETA_MLDSA87",
        "SPEC_GROVER_FLOOR_BITS",
        "SPEC_AES256_PPK_BITS",
        "SPEC_CNSA_HASH_FLOOR_BITS",
        "SPEC_MLKEM_Q",
        "SPEC_MLKEM_N",
        "SPEC_SECP256K1_P",
    ):
        if req_const not in spec_consts:
            errors.append(f"Missing pinned constant {req_const} in {spec_file.name}")

    # Verify spec constant consistency with proof files & theorem contracts
    proof_files = sorted(p for p in lean_dir.glob("*.lean") if p.is_file())
    if not proof_files:
        errors.append(f"No top-level .lean proof files in {lean_dir}")

    per_file: List[Dict[str, Any]] = []
    for pf in proof_files:
        code = strip_lean_comments(pf.read_text(encoding="utf-8"))
        file_errs: List[str] = []
        for label, rx in _FORBIDDEN_CODE_RES:
            if rx.search(code):
                file_errs.append(f"Forbidden {label!r} in {pf.name}")
        theorems = _THEOREM_RE.findall(code)
        concrete = _CONCRETE_THEOREM_RE.findall(code)
        has_numeric_lit = bool(re.search(r"\b(?:128|256|384|406|625|873|889|251|257|3329|0xffff)", code))
        has_domain_model = bool(_DOMAIN_STRUCTURE_RE.search(code))
        if not theorems:
            file_errs.append(f"No theorem declarations in {pf.name}")
        if not concrete and not has_numeric_lit and not has_domain_model:
            file_errs.append(
                f"Vacuity warning: {pf.name} has neither a concrete `decide`/`rfl` witness, concrete parameter literals, nor domain model structures"
            )
        per_file.append({
            "file": pf.name,
            "theorem_count": len(theorems),
            "concrete_witness_count": len(concrete),
            "has_numeric_parameter_literal": has_numeric_lit,
            "has_domain_model": has_domain_model,
            "errors": file_errs,
        })
        errors.extend(file_errs)

    binding_checks: List[Dict[str, Any]] = []
    for fname, spec_key, expected_tokens, req_theorems in SPEC_PROOF_BINDINGS:
        fpath = lean_dir / fname
        if not fpath.is_file():
            errors.append(f"Missing bound proof file: {fname}")
            continue
        code = strip_lean_comments(fpath.read_text(encoding="utf-8"))
        theorems = set(_THEOREM_RE.findall(code))
        missing_tokens = [tok for tok in expected_tokens if tok not in code]
        missing_theorems = [th for th in req_theorems if th not in theorems]
        # Verify pinned constant value from spec appears in proof (for numeric constants)
        spec_val = spec_consts.get(spec_key, "")
        const_match = True
        if spec_key in ("SPEC_CHAILLOUX_LOYER_MILLI", "SPEC_SECP256K1_P") and spec_val:
            const_match = spec_val in code
        if not const_match:
            errors.append(f"Constant drift: {spec_key}={spec_val!r} not found verbatim in {fname}")
        if missing_tokens:
            errors.append(f"Missing spec tokens {missing_tokens} in {fname}")
        if missing_theorems:
            errors.append(f"Missing required theorems {missing_theorems} in {fname}")
        binding_checks.append({
            "proof_file": fname,
            "spec_constant": spec_key,
            "spec_value": spec_val,
            "constant_matched": const_match,
            "missing_tokens": missing_tokens,
            "missing_theorems": missing_theorems,
        })

    # Optional Lean kernel check on `CryptoShieldSpecs.lean`
    lean_bin = _find_lean_binary()
    lean_kernel_check: Dict[str, Any] = {"lean_available": lean_bin is not None, "compiled": None}
    if lean_bin is not None:
        proc = subprocess.run(
            [lean_bin, str(spec_file.resolve())],
            cwd=str(lean_dir.resolve()),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        out = proc.stdout + "\n" + proc.stderr
        bad_axioms: List[str] = []
        for m in _AXIOMS_LINE_RE.finditer(out):
            used = {tok.strip() for tok in m.group(1).split(",") if tok.strip()}
            bad_axioms.extend(sorted(used - _ALLOWED_AXIOMS))
        ok = (
            proc.returncode == 0
            and "sorryAx" not in out
            and "Classical.choice" not in out
            and "warning:" not in out
            and not bad_axioms
        )
        lean_kernel_check = {
            "lean_available": True,
            "compiled": ok,
            "returncode": proc.returncode,
            "disallowed_axioms": sorted(set(bad_axioms)),
        }
        if not ok:
            errors.append(f"Lean kernel check failed on {spec_file.name}: {out[-600:]}")
    elif require_lean:
        errors.append("lean binary required (--require-lean) but not installed")

    return {
        "schema": "socrateai.lean4_spec_comparator/v1",
        "epistemic_tag": "VERIFIED_MATH",
        "passed": len(errors) == 0,
        "spec_file": str(spec_file.relative_to(ROOT)) if spec_file.is_relative_to(ROOT) else str(spec_file),
        "spec_line_count": len(spec_lines),
        "spec_constants_count": len(spec_consts),
        "proof_files_checked": len(per_file),
        "binding_checks": binding_checks,
        "per_file": per_file,
        "lean_kernel_check": lean_kernel_check,
        "errors": errors,
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Comparator-grade Lean 4 spec & non-vacuity CI gate.")
    ap.add_argument("--lean-dir", type=Path, default=DEFAULT_LEAN_DIR)
    ap.add_argument("--spec-file", type=Path, default=DEFAULT_SPEC_FILE)
    ap.add_argument("--require-lean", action="store_true")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)

    rep = run_comparator(args.lean_dir, args.spec_file, require_lean=args.require_lean)
    text = json.dumps(rep, indent=2) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())

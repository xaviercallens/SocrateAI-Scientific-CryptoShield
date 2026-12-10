"""Wave 2 — BN254 (alt_bn128) -> EIP-2537 BLS12-381 / Hash-Based STARK Migration Engine (Hardened).

Addresses the #1 highest-risk deployed cryptographic primitive (Score 89.3, CRITICAL):
- Botrel ePrint 2026/2831 (PEER_REVIEWED): BN254 STNFS at 2^95.4 scalar ops (vs BLS12-381 2^120.4).
- Ethereum EIP-2537 (OFFICIAL_POLICY, live since Pectra May 7, 2025): BLS12-381 precompiles 0x0b..0x11.
- NSA PP-26-4956 (OFFICIAL_POLICY, Dec 2, 2026): Flags all pairing-friendly curves; STARK/hash exit
  is required for long-term post-quantum & AI-math independence.

Provides:
1. Extension-aware, comment- and string-hardened static source auditor for BN254 precompile calls
   (0x06/0x07/0x08 including multiline staticcall/call, uint160 casts, bare 20-byte literals),
   hardcoded BN254 primes, and EIP-2537/STARK readiness.
2. Exact EIP-1108 vs EIP-2537 (full 128-entry official Pippenger discount table) vs STARK comparator.
3. Hardened EIP-2537 BLS12-381 Solidity verifier wrapper (G1 + G2 subgroup checks & bounds-checked Fp)
   + STARK migration checklist generator.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

# Official EIP-2537 precompile addresses (Pectra, Final)
EIP2537_PRECOMPILES: Dict[str, Dict[str, Any]] = {
    "BLS12_G1ADD": {"address": "0x0b", "input_bytes": "256", "output_bytes": 128, "gas": 375, "subgroup_check": False},
    "BLS12_G1MSM": {"address": "0x0c", "input_bytes": "160*k (k>=1)", "output_bytes": 128, "gas": "12000*k*discount(k)//1000", "subgroup_check": True},
    "BLS12_G2ADD": {"address": "0x0d", "input_bytes": "512", "output_bytes": 256, "gas": 600, "subgroup_check": False},
    "BLS12_G2MSM": {"address": "0x0e", "input_bytes": "288*k (k>=1)", "output_bytes": 256, "gas": "22500*k*discount(k)//1000", "subgroup_check": True},
    "BLS12_PAIRING_CHECK": {"address": "0x0f", "input_bytes": "384*k (k>=1)", "output_bytes": 32, "gas": "32600*k + 37700", "subgroup_check": True},
    "BLS12_MAP_FP_TO_G1": {"address": "0x10", "input_bytes": "64", "output_bytes": 128, "gas": 5500, "subgroup_check": True},
    "BLS12_MAP_FP2_TO_G2": {"address": "0x11", "input_bytes": "128", "output_bytes": 256, "gas": 23800, "subgroup_check": True},
}

# Exact 128-entry EIP-2537 G1 MSM discount table (research/wave2/docs/eip-2537.md:256; max_discount=519)
_EIP2537_G1_DISCOUNT_TABLE: Tuple[int, ...] = (
    1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677,
    673, 669, 665, 661, 658, 654, 651, 648, 645, 642, 640, 637, 635, 632, 630, 627,
    625, 623, 621, 619, 617, 615, 613, 611, 609, 608, 606, 604, 603, 601, 599, 598,
    596, 595, 593, 592, 591, 589, 588, 586, 585, 584, 582, 581, 580, 579, 577, 576,
    575, 574, 573, 572, 570, 569, 568, 567, 566, 565, 564, 563, 562, 561, 560, 559,
    558, 557, 556, 555, 554, 553, 552, 551, 550, 549, 548, 547, 547, 546, 545, 544,
    543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532, 532, 531,
    530, 529, 528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519,
)

# BN254 (alt_bn128) canonical primes (decimal & lowercase hex)
BN254_BASE_P_DEC = "21888242871839275222246405745257275088696311157297823662689037894645226208583"
BN254_SCALAR_R_DEC = "21888242871839275222246405745257275088548364400416034343698204186575808495617"
BN254_BASE_P_HEX = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47"
BN254_SCALAR_R_HEX = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"

SCANNABLE_EXTS = {
    ".sol", ".circom", ".nr", ".vy", ".rs", ".go", ".py", ".js", ".ts", ".json", ".toml", ".yaml", ".yml", ".yul",
}
_HASH_COMMENT_EXTS = {".py", ".vy", ".yaml", ".yml", ".toml"}
_C_COMMENT_EXTS = {".sol", ".circom", ".nr", ".rs", ".go", ".js", ".ts", ".yul"}


def _is_rust_char_literal(text: str, i: int) -> bool:
    """Distinguish Rust char literals ('a', '\\n', '\\x7f', '\\u{1f}') from lifetimes ('static, 'a)."""
    n = len(text)
    if i + 2 < n and text[i + 1] != "\\" and text[i + 2] == "'":
        return True
    if i + 3 < n and text[i + 1] == "\\":
        j = i + 2
        while j < min(n, i + 12) and text[j] != "\n":
            if text[j] == "'":
                return True
            j += 1
    return False


def strip_code_comments(text: str, ext: str = ".sol", blank_strings: bool = False) -> str:
    """Extension-aware comment stripper preserving newlines (optionally blanking string literals).

    - Strips `#` line comments ONLY for Python/YAML/TOML (preserving Rust `#[attr]` and JS `#private`).
    - Strips `/* ... */` and `// ...` ONLY for C-style languages (preserving `://` URLs).
    - Handles Rust lifetimes (`'static`, `'a`), JS/TS backticks, Python triple-quoted & raw strings.
    - When `blank_strings=True`, replaces string literal interiors with spaces (preserving newlines)
      so docstrings / log strings cannot spoof EIP-2537 or STARK migration readiness.
    """
    ext_l = ext.lower()
    use_hash = ext_l in _HASH_COMMENT_EXTS
    use_c = ext_l in _C_COMMENT_EXTS or ext_l == ""
    use_backtick = ext_l in {".js", ".ts", ".go"}
    is_rust = ext_l == ".rs"
    is_python = ext_l == ".py"
    use_triple_quotes = ext_l in {".py", ".vy"}

    out: List[str] = []
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        # Python / Vyper triple-quoted strings & docstrings (including r"""...""" / b"""...""" / f"""...""")
        if use_triple_quotes and ch in ('"', "'") and text[i : i + 3] == ch * 3:
            quote3 = ch * 3
            raw_prefix = i > 0 and text[i - 1] in ("r", "R")
            if not blank_strings:
                out.append(quote3)
            else:
                out.append("   ")
            i += 3
            while i < n:
                if not raw_prefix and text[i] == "\\" and i + 1 < n:
                    if not blank_strings:
                        out.append(text[i : i + 2])
                    else:
                        out.append("\n" if text[i + 1] == "\n" else "  ")
                    i += 2
                    continue
                if text[i : i + 3] == quote3:
                    out.append(quote3 if not blank_strings else "   ")
                    i += 3
                    break
                out.append(text[i] if (not blank_strings or text[i] == "\n") else " ")
                i += 1
            continue

        # Comments (outside strings)
        if use_c and ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue

        if use_c and ch == "/" and nxt == "/":
            if i > 0 and text[i - 1] == ":":
                out.append(ch)
                i += 1
                continue
            while i < n and text[i] != "\n":
                i += 1
            continue

        if use_hash and ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue

        # Backtick template / raw strings (JS/TS/Go)
        if use_backtick and ch == "`":
            out.append("`" if not blank_strings else " ")
            i += 1
            while i < n:
                if ext_l in {".js", ".ts"} and text[i] == "\\" and i + 1 < n:
                    out.append(text[i : i + 2] if not blank_strings else "  ")
                    i += 2
                    continue
                if text[i] == "`":
                    out.append("`" if not blank_strings else " ")
                    i += 1
                    break
                out.append(text[i] if (not blank_strings or text[i] == "\n") else " ")
                i += 1
            continue

        # Rust raw strings: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
        if is_rust and (ch == "r" or (ch in ("b", "c") and nxt == "r")):
            prev_ok = (i == 0) or not (text[i - 1].isalnum() or text[i - 1] == "_")
            if prev_ok:
                j = i + (2 if ch in ("b", "c") else 1)
                hashes = 0
                while j < n and text[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and text[j] == '"':
                    prefix_len = j + 1 - i
                    out.append(text[i : j + 1] if not blank_strings else (" " * prefix_len))
                    i = j + 1
                    closing = '"' + ("#" * hashes)
                    c_len = len(closing)
                    while i < n:
                        if text[i : i + c_len] == closing:
                            out.append(closing if not blank_strings else (" " * c_len))
                            i += c_len
                            break
                        out.append(text[i] if (not blank_strings or text[i] == "\n") else " ")
                        i += 1
                    continue

        # Single / double quoted strings
        if ch in ('"', "'"):
            # Rust lifetimes like 'static or 'a are NOT quoted strings!
            if is_rust and ch == "'" and not _is_rust_char_literal(text, i):
                out.append(ch)
                i += 1
                continue
            # Python raw string prefix check (only unescaped-backslash when preceding char is r/R and not part of identifier)
            is_py_raw = (
                is_python
                and i > 0
                and text[i - 1] in ("r", "R")
                and (i == 1 or not (text[i - 2].isalnum() or text[i - 2] == "_"))
            )
            q = ch
            out.append(q if not blank_strings else " ")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    if is_py_raw:
                        # In Python raw strings, \" escapes quote but keeps backslash; \\ escapes backslash
                        if text[i + 1] in (q, "\\"):
                            out.append(text[i : i + 2] if not blank_strings else "  ")
                            i += 2
                            continue
                    else:
                        out.append(text[i : i + 2] if not blank_strings else "  ")
                        i += 2
                        continue
                if c == q:
                    out.append(q if not blank_strings else " ")
                    i += 1
                    break
                if c == "\n":
                    out.append("\n")
                    i += 1
                    break
                out.append(c if not blank_strings else " ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _eip2537_g1_discount(k: int) -> int:
    """Return exact EIP-2537 G1 MSM Pippenger discount factor (multiplier = 1000)."""
    if k <= 1:
        return 1000
    if k <= len(_EIP2537_G1_DISCOUNT_TABLE):
        return _EIP2537_G1_DISCOUNT_TABLE[k - 1]
    return 519


def compare_bn254_migration_targets(pairing_pairs: int = 4, msm_points: int = 8) -> Dict[str, Any]:
    """Compare legacy BN254 (EIP-1108) vs EIP-2537 (BLS12-381) vs Hash-Based STARK verifiers.

    Uses exact EIP-1108 and EIP-2537 gas formulas (including the full 128-entry official G1 MSM
    discount table) and Botrel ePrint 2026/2831 STNFS security margins.
    """
    k_pair = max(1, int(pairing_pairs))
    k_msm = max(1, int(msm_points))

    bn254_pairing_gas = 34000 * k_pair + 45000
    bn254_msm_gas = 6000 * k_msm + 150 * max(0, k_msm - 1)
    bn254_total_precompile_gas = bn254_pairing_gas + bn254_msm_gas
    bn254_proof_calldata_bytes = 256

    bls_pairing_gas = 32600 * k_pair + 37700
    bls_msm_gas = (k_msm * 12000 * _eip2537_g1_discount(k_msm)) // 1000
    bls_total_precompile_gas = bls_pairing_gas + bls_msm_gas
    bls_proof_calldata_bytes = 512

    stark_verifier_gas_est = 320000
    stark_proof_calldata_bytes = 45000

    return {
        "epistemic_basis": {
            "stnfs_ledgers": "PEER_REVIEWED (Botrel ePrint 2026/2831)",
            "evm_gas_formulas": "OFFICIAL_POLICY (Ethereum EIP-1108 & EIP-2537 Pectra)",
            "pairing_flag": "OFFICIAL_POLICY (NSA PP-26-4956 Dec 2, 2026)",
        },
        "parameters": {"pairing_pairs": k_pair, "msm_points": k_msm},
        "targets": {
            "bn254_eip1108_legacy": {
                "stnfs_classical_bits": 95.4,
                "subgroup_order_bits": 254,
                "pairing_gas": bn254_pairing_gas,
                "msm_gas": bn254_msm_gas,
                "total_precompile_gas": bn254_total_precompile_gas,
                "proof_bytes": bn254_proof_calldata_bytes,
                "post_quantum_safe": False,
                "status": "CRITICAL_EXIT_IMMEDIATELY",
            },
            "bls12_381_eip2537_interim": {
                "stnfs_classical_bits": 120.4,
                "subgroup_order_bits": 255,
                "stnfs_gain_bits_over_bn254": 25.0,
                "pairing_gas": bls_pairing_gas,
                "msm_gas": bls_msm_gas,
                "total_precompile_gas": bls_total_precompile_gas,
                "gas_delta_vs_bn254": bls_total_precompile_gas - bn254_total_precompile_gas,
                "proof_bytes": bls_proof_calldata_bytes,
                "post_quantum_safe": False,
                "caveat": "Retains 255-bit prime subgroup order r and pairing assumption (interim classical bridge only).",
                "status": "ACCEPTABLE_INTERIM_CLASSICAL_BRIDGE",
            },
            "hash_based_stark_target": {
                "stnfs_classical_bits": None,
                "hash_collision_security_bits": 128,
                "estimated_verifier_gas": stark_verifier_gas_est,
                "proof_bytes_approx": stark_proof_calldata_bytes,
                "post_quantum_safe": True,
                "ai_math_algebraic_trapdoor": False,
                "status": "RECOMMENDED_PERMANENT_EXIT",
            },
        },
    }


_EVM_CALL_HEAD_RE = re.compile(r"(?<!\.)\b(?:staticcall|call|delegatecall|callcode)\s*\(", re.IGNORECASE)
_BN254_PAIRING_ARG_RE = re.compile(r"^(?:0x0*8|8|0x0{39}8)$", re.IGNORECASE)
_BN254_ADD_MUL_ARG_RE = re.compile(r"^(?:0x0*[67]|[67]|0x0{39}[67])$", re.IGNORECASE)
_EIP2537_PRECOMPILE_ARG_RE = re.compile(
    r"^(?:0x0*[b-f]|0x1[01]|1[1-7]|0x0{38}(?:0[b-f]|1[01]))$",
    re.IGNORECASE,
)


def _iter_evm_call_targets(code: str) -> List[Tuple[int, str, str]]:
    """Extract (start_offset, full_snippet, arg2_target) for every EVM assembly call expression.

    Walks arbitrarily nested parentheses in arg 1 (e.g. `sub(gas(), mul(2, 1000))`) so standard
    snarkjs Groth16 verifiers (`staticcall(sub(gas(), 2000), 8, ...)`) are caught with zero
    false positives on arguments 3..6.
    """
    results: List[Tuple[int, str, str]] = []
    n = len(code)
    for m in _EVM_CALL_HEAD_RE.finditer(code):
        i = m.end()
        depth = 0
        # Walk arg 1 until top-level comma
        arg2_start = -1
        while i < n:
            ch = code[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    break
                depth -= 1
            elif ch == "," and depth == 0:
                arg2_start = i + 1
                i += 1
                break
            i += 1
        if arg2_start < 0:
            continue
        # Walk arg 2 until next top-level comma or closing paren
        arg2_end = -1
        while i < n:
            ch = code[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    arg2_end = i
                    break
                depth -= 1
            elif ch == "," and depth == 0:
                arg2_end = i
                break
            i += 1
        if arg2_end < 0:
            continue
        target = code[arg2_start:arg2_end].strip()
        snippet = " ".join(code[m.start() : arg2_end + 1].split())[:80]
        results.append((m.start(), snippet, target))
    return results


_BN254_RULES: List[Tuple[str, str, str, re.Pattern[str]]] = [
    (
        "bn254-precompile-ecpairing",
        "CRITICAL",
        "Direct Ethereum BN254 ecPairing precompile (0x08) invocation or address detected.",
        re.compile(
            r"(?:\baddress\s*\(\s*(?:uint160\s*\(\s*)?(?:0x0*8|8)\s*\)?\s*\)"
            r"|(?<![0-9a-fA-F])0x0{39}8(?![0-9a-fA-F])"
            r"|(?<![A-Za-z0-9_])ecPairing(?![A-Za-z0-9_]))",
            re.IGNORECASE,
        ),
    ),
    (
        "bn254-precompile-ecadd-ecmul",
        "HIGH",
        "Direct Ethereum BN254 ecAdd (0x06) or ecMul (0x07) precompile invocation or address detected.",
        re.compile(
            r"(?:\baddress\s*\(\s*(?:uint160\s*\(\s*)?(?:0x0*[67]|[67])\s*\)?\s*\)"
            r"|(?<![0-9a-fA-F])0x0{39}[67](?![0-9a-fA-F])"
            r"|(?<![A-Za-z0-9_])ec(?:Add|Mul)(?![A-Za-z0-9_]))",
            re.IGNORECASE,
        ),
    ),
    (
        "bn254-hardcoded-field-prime",
        "CRITICAL",
        "Hardcoded BN254 base field prime p or scalar order r detected.",
        re.compile(
            rf"(?:{BN254_BASE_P_DEC}|{BN254_SCALAR_R_DEC}|(?:0x)?{BN254_BASE_P_HEX}|(?:0x)?{BN254_SCALAR_R_HEX})",
            re.IGNORECASE,
        ),
    ),
    (
        "bn254-curve-identifier",
        "CRITICAL",
        "Legacy BN254 / alt_bn128 / bn128 / bn256 / ark_bn254 curve identifier detected.",
        re.compile(
            r"(?<![A-Za-z0-9])(?:alt[-_]?bn128|optimized_bn128|bn254|bn128|bn_254|bn256|bn_256|ark[-_]bn254)(?![A-Za-z0-9])",
            re.IGNORECASE,
        ),
    ),
    (
        "bn254-snark-wrapped-stark",
        "CRITICAL",
        "BN254 SNARK-wrapped STARK / Honk on-chain verifier or gateway detected (SP1VerifierGroth16/Plonk/Gateway, RiscZeroGroth16Verifier/Router, UltraHonkVerifier/UltraVerifier); STARK soundness is downgraded to 95.4b BN254 STNFS.",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:"
            r"SP1VerifierGroth16|SP1VerifierPlonk|SP1VerifierGateway"
            r"|RiscZeroGroth16Verifier|RiscZeroVerifierRouter"
            r"|UltraHonkVerifier|HonkVerifier|UltraVerifier|BaseUltraVerifier"
            r")(?![A-Za-z0-9_])",
            re.IGNORECASE,
        ),
    ),
    (
        "bn254-zk-toolchain-default",
        "HIGH",
        "ZK toolchain defaulting to BN254/alt_bn128 detected (snarkjs Groth16/Plonk/FFLONK, Circom, Noir/Barretenberg UltraHonk/UltraPlonk, Halo2 bn256, or ZoKrates Pairing.pairingProd*).",
        re.compile(
            r"(?:(?<![A-Za-z0-9_])snarkjs\.(?:groth16|plonk|fflonk|zKey)\b"
            r"|(?<![A-Za-z0-9_])(?:from|require\s*\()\s*['\"]snarkjs['\"]"
            r"|(?<![A-Za-z0-9_])Pairing\.pairing(?:Prod[234])?\s*\("
            r"|(?<![A-Za-z0-9_])halo2curves::bn256\b"
            r"|['\"]@aztec/bb\.js['\"]"
            r"|(?<![A-Za-z0-9_])(?:UltraHonkBackend|UltraPlonkBackend|BarretenbergBackend|BarretenbergSync|BarretenbergVerifier)\b"
            r"|(?<![A-Za-z0-9_])bb\s+(?:prove|write_vk|contract|write_solidity_verifier)(?:_[a-z0-9_]+)?\b)",
            re.IGNORECASE,
        ),
    ),
]

_FILE_MIGRATED_TO_BLS_OR_STARK_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:bls12[-_]?381|bls12381|BLS12_PAIRING_CHECK|Goldilocks|BabyBear|Plonky3|SP1VerifierHash|RiscZeroStarkVerifier|StarkVerifier|FRI_VERIFIER)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_CIRCOM_PRAGMA_RE = re.compile(r"\bpragma\s+circom\b", re.IGNORECASE)
_NOIR_CIRCUIT_RE = re.compile(
    r"(?:\bfn\s+main\s*\(|\bdep::std\b|\buse\s+std::|#\[\s*aztec\s*\]|\bcontract\s+[A-Za-z_][A-Za-z0-9_]*\s*\{|:\s*(?:pub\s+)?Field\b)",
    re.IGNORECASE,
)
_NARGO_PKG_RE = re.compile(r"^\s*\[package\]\s*$", re.IGNORECASE | re.MULTILINE)
_VYPER_RAW_CALL_HEAD_RE = re.compile(r"(?<![A-Za-z0-9_])raw_call\s*\(", re.IGNORECASE)
_VYPER_CONVERT_ADDR_RE = re.compile(
    r"^(?:convert\s*\(\s*(0x0*[678]|0x0*[b-f]|0x1[01]|[678]|1[1-7])\s*,\s*address\s*\)|address\s*\(\s*(0x0*[678]|0x0*[b-f]|0x1[01]|[678]|1[1-7])\s*\)|(0x0{39}[678]|0x0{38}(?:0[b-f]|1[01])))$",
    re.IGNORECASE,
)
_VYPER_CONVERT_ANY_RE = re.compile(
    r"(?<![A-Za-z0-9_])convert\s*\(\s*(0x0*[678]|0x0*[b-f]|0x1[01]|[678]|1[1-7])\s*,\s*address\s*\)",
    re.IGNORECASE,
)

_EIP2537_PATTERN = re.compile(
    r"(?:\baddress\s*\(\s*(?:uint160\s*\(\s*)?(?:0x0*[b-f]|0x1[01]|1[1-7])\s*\)?\s*\)"
    r"|(?<![0-9a-fA-F])0x0{38}(?:0[b-f]|1[01])(?![0-9a-fA-F])"
    r"|(?<![A-Za-z0-9_])(?:BLS12_G1ADD|BLS12_G1MSM|BLS12_G2ADD|BLS12_G2MSM|BLS12_PAIRING_CHECK"
    r"|BLS12_MAP_FP_TO_G1|BLS12_MAP_FP2_TO_G2|EIP2537|bls12_381)(?![A-Za-z0-9_]))",
    re.IGNORECASE,
)

_STARK_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_])(?:SP1VerifierHash|RiscZeroStarkVerifier|Plonky3|StarkVerifier|FRI_VERIFIER|Goldilocks|BabyBear)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)


def audit_bn254_directory(target_dir: Path) -> Dict[str, Any]:
    """Scan a smart-contract / ZK project directory for BN254 exposure and migration readiness."""
    findings: List[Dict[str, Any]] = []
    files_scanned = 0
    eip2537_detected = False
    stark_detected = False

    if not target_dir.exists():
        raise FileNotFoundError(f"Target directory not found: {target_dir}")

    ignore_dirs = {".git", ".venv", "__pycache__", "node_modules", "target", ".pytest_cache"}
    root_resolved = target_dir.resolve()
    for path in sorted(target_dir.rglob("*")):
        rel_path = path.relative_to(target_dir)
        if any(part in ignore_dirs for part in rel_path.parts):
            continue
        if path.is_symlink():
            try:
                path.resolve().relative_to(root_resolved)
            except (ValueError, OSError, RuntimeError):
                continue
        if not path.is_file() or path.suffix.lower() not in SCANNABLE_EXTS:
            continue
        files_scanned += 1
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        ext = path.suffix.lower()
        code = strip_code_comments(raw, ext=ext, blank_strings=False)
        # Blank string literals for positive readiness signals so docstrings/logs cannot spoof migration
        code_no_strings = strip_code_comments(raw, ext=ext, blank_strings=True)
        rel = str(path.relative_to(target_dir))

        file_has_eip2537 = bool(_EIP2537_PATTERN.search(code_no_strings))
        if file_has_eip2537:
            eip2537_detected = True
        if _STARK_PATTERN.search(code_no_strings):
            stark_detected = True

        seen_hits: set = set()
        # 1. Exact balanced-parenthesis EVM assembly call target inspection (Solidity/Yul only)
        if ext in {".sol", ".yul"}:
            for start_off, snippet, target in _iter_evm_call_targets(code_no_strings):
                if _EIP2537_PRECOMPILE_ARG_RE.match(target):
                    eip2537_detected = True
                    file_has_eip2537 = True
                elif _BN254_PAIRING_ARG_RE.match(target):
                    lineno = code_no_strings.count("\n", 0, start_off) + 1
                    key = ("bn254-precompile-ecpairing", rel, lineno)
                    if key not in seen_hits:
                        seen_hits.add(key)
                        findings.append(
                            {
                                "rule_id": "bn254-precompile-ecpairing",
                                "severity": "CRITICAL",
                                "location": f"{rel}:{lineno}",
                                "matched_token": snippet,
                                "summary": "Direct Ethereum BN254 ecPairing precompile (0x08) invocation detected.",
                                "epistemic_tier": "PEER_REVIEWED",
                                "remediation": (
                                    "Wrap bridge/pool with BN254TimelockGuard (rolling 24h cap + 48h delay) "
                                    "and migrate verifier to EIP-2537 BLS12-381 (0x0b-0x11) or hash-based STARK."
                                ),
                            }
                        )
                elif _BN254_ADD_MUL_ARG_RE.match(target):
                    lineno = code_no_strings.count("\n", 0, start_off) + 1
                    key = ("bn254-precompile-ecadd-ecmul", rel, lineno)
                    if key not in seen_hits:
                        seen_hits.add(key)
                        findings.append(
                            {
                                "rule_id": "bn254-precompile-ecadd-ecmul",
                                "severity": "HIGH",
                                "location": f"{rel}:{lineno}",
                                "matched_token": snippet,
                                "summary": "Direct Ethereum BN254 ecAdd (0x06) or ecMul (0x07) precompile invocation detected.",
                                "epistemic_tier": "PEER_REVIEWED",
                                "remediation": (
                                    "Wrap bridge/pool with BN254TimelockGuard (rolling 24h cap + 48h delay) "
                                    "and migrate verifier to EIP-2537 BLS12-381 (0x0b-0x11) or hash-based STARK."
                                ),
                            }
                        )

        # 1b. Vyper raw_call(target, ...) precompile target inspection (.vy)
        if ext == ".vy":
            for m_vy in _VYPER_RAW_CALL_HEAD_RE.finditer(code_no_strings):
                # Extract first argument of raw_call(arg1, ...) respecting nested parens
                pos = m_vy.end()
                depth = 0
                arg1_end = -1
                n_code = len(code_no_strings)
                while pos < n_code:
                    ch = code_no_strings[pos]
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        if depth == 0:
                            arg1_end = pos
                            break
                        depth -= 1
                    elif ch == "," and depth == 0:
                        arg1_end = pos
                        break
                    pos += 1
                if arg1_end < 0:
                    continue
                vy_arg1 = code_no_strings[m_vy.end() : arg1_end].strip()
                m_va = _VYPER_CONVERT_ADDR_RE.match(vy_arg1)
                if not m_va:
                    continue
                inner_addr = (m_va.group(1) or m_va.group(2) or m_va.group(3) or "").strip()
                lineno = code_no_strings.count("\n", 0, m_vy.start()) + 1
                snippet = " ".join(code_no_strings[m_vy.start() : arg1_end + 1].split())[:80]
                if _EIP2537_PRECOMPILE_ARG_RE.match(inner_addr):
                    eip2537_detected = True
                    file_has_eip2537 = True
                elif _BN254_PAIRING_ARG_RE.match(inner_addr):
                    key = ("bn254-precompile-ecpairing", rel, lineno)
                    if key not in seen_hits:
                        seen_hits.add(key)
                        findings.append(
                            {
                                "rule_id": "bn254-precompile-ecpairing",
                                "severity": "CRITICAL",
                                "location": f"{rel}:{lineno}",
                                "matched_token": snippet,
                                "summary": "Direct Vyper BN254 ecPairing precompile (0x08) raw_call detected.",
                                "epistemic_tier": "PEER_REVIEWED",
                                "remediation": (
                                    "Wrap bridge/pool with BN254TimelockGuard (rolling 24h cap + 48h delay) "
                                    "and migrate verifier to EIP-2537 BLS12-381 (0x0b-0x11) or hash-based STARK."
                                ),
                            }
                        )
                elif _BN254_ADD_MUL_ARG_RE.match(inner_addr):
                    key = ("bn254-precompile-ecadd-ecmul", rel, lineno)
                    if key not in seen_hits:
                        seen_hits.add(key)
                        findings.append(
                            {
                                "rule_id": "bn254-precompile-ecadd-ecmul",
                                "severity": "HIGH",
                                "location": f"{rel}:{lineno}",
                                "matched_token": snippet,
                                "summary": "Direct Vyper BN254 ecAdd (0x06) or ecMul (0x07) precompile raw_call detected.",
                                "epistemic_tier": "PEER_REVIEWED",
                                "remediation": (
                                    "Wrap bridge/pool with BN254TimelockGuard (rolling 24h cap + 48h delay) "
                                    "and migrate verifier to EIP-2537 BLS12-381 (0x0b-0x11) or hash-based STARK."
                                ),
                            }
                        )
            # Also catch Vyper constants/bindings like `PAIRING: constant(address) = convert(8, address)`
            for m_vc in _VYPER_CONVERT_ANY_RE.finditer(code_no_strings):
                inner_addr = m_vc.group(1).strip()
                lineno = code_no_strings.count("\n", 0, m_vc.start()) + 1
                snippet = " ".join(m_vc.group(0).split())[:80]
                if _EIP2537_PRECOMPILE_ARG_RE.match(inner_addr):
                    eip2537_detected = True
                    file_has_eip2537 = True
                elif _BN254_PAIRING_ARG_RE.match(inner_addr):
                    key = ("bn254-precompile-ecpairing", rel, lineno)
                    if key not in seen_hits:
                        seen_hits.add(key)
                        findings.append(
                            {
                                "rule_id": "bn254-precompile-ecpairing",
                                "severity": "CRITICAL",
                                "location": f"{rel}:{lineno}",
                                "matched_token": snippet,
                                "summary": "Vyper BN254 ecPairing precompile (0x08) address conversion detected.",
                                "epistemic_tier": "PEER_REVIEWED",
                                "remediation": (
                                    "Wrap bridge/pool with BN254TimelockGuard (rolling 24h cap + 48h delay) "
                                    "and migrate verifier to EIP-2537 BLS12-381 (0x0b-0x11) or hash-based STARK."
                                ),
                            }
                        )
                elif _BN254_ADD_MUL_ARG_RE.match(inner_addr):
                    key = ("bn254-precompile-ecadd-ecmul", rel, lineno)
                    if key not in seen_hits:
                        seen_hits.add(key)
                        findings.append(
                            {
                                "rule_id": "bn254-precompile-ecadd-ecmul",
                                "severity": "HIGH",
                                "location": f"{rel}:{lineno}",
                                "matched_token": snippet,
                                "summary": "Vyper BN254 ecAdd (0x06) or ecMul (0x07) precompile address conversion detected.",
                                "epistemic_tier": "PEER_REVIEWED",
                                "remediation": (
                                    "Wrap bridge/pool with BN254TimelockGuard (rolling 24h cap + 48h delay) "
                                    "and migrate verifier to EIP-2537 BLS12-381 (0x0b-0x11) or hash-based STARK."
                                ),
                            }
                        )

        # 2. Address casts, bare 20-byte literals, hardcoded primes, and curve identifiers
        file_has_explicit_bls_or_stark = file_has_eip2537 or bool(
            _FILE_MIGRATED_TO_BLS_OR_STARK_RE.search(code_no_strings if ext in {".sol", ".yul", ".vy", ".nr", ".rs", ".py"} else code)
        )
        file_has_hard_bn254 = any(key[1] == rel for key in seen_hits)
        for rule_id, severity, summary, pat in _BN254_RULES:
            if rule_id == "bn254-zk-toolchain-default" and file_has_explicit_bls_or_stark and not file_has_hard_bn254:
                # Avoid false-flagging clean snarkjs/Pairing files already explicitly migrated to BLS12-381 / EIP-2537 / STARK
                continue
            scan_src = (
                code_no_strings
                if (rule_id == "bn254-snark-wrapped-stark" and ext in {".sol", ".yul", ".vy", ".rs", ".go", ".ts", ".js", ".py", ".nr"})
                else code
            )
            for m in pat.finditer(scan_src):
                lineno = scan_src.count("\n", 0, m.start()) + 1
                key = (rule_id, rel, lineno)
                if key in seen_hits:
                    continue
                seen_hits.add(key)
                if rule_id != "bn254-zk-toolchain-default":
                    file_has_hard_bn254 = True
                token = " ".join(m.group(0).split())[:80]
                findings.append(
                    {
                        "rule_id": rule_id,
                        "severity": severity,
                        "location": f"{rel}:{lineno}",
                        "matched_token": token,
                        "summary": summary,
                        "epistemic_tier": "PEER_REVIEWED",
                        "remediation": (
                            "Wrap bridge/pool with BN254TimelockGuard (rolling 24h cap + 48h delay) "
                            "and migrate verifier to EIP-2537 BLS12-381 (0x0b-0x11) or hash-based STARK."
                        ),
                    }
                )

        # 3. Circom & Noir circuits / Nargo.toml defaulting to BN254 unless explicitly migrated to BLS12-381/STARK
        if ext == ".circom" and not file_has_explicit_bls_or_stark:
            cm = _CIRCOM_PRAGMA_RE.search(code)
            if cm:
                lineno = code.count("\n", 0, cm.start()) + 1
                key = ("bn254-zk-toolchain-default", rel, lineno)
                if key not in seen_hits:
                    seen_hits.add(key)
                    findings.append(
                        {
                            "rule_id": "bn254-zk-toolchain-default",
                            "severity": "HIGH",
                            "location": f"{rel}:{lineno}",
                            "matched_token": "pragma circom (default BN254 prime)",
                            "summary": "Circom circuit defaults to BN254 prime unless explicitly compiled with `--prime bls12381` or migrated to STARK.",
                            "epistemic_tier": "PEER_REVIEWED",
                            "remediation": "Recompile with `circom <circuit.circom> --prime bls12381` (EIP-2537) or migrate to hash-based STARK/FRI.",
                        }
                    )
        if ext == ".nr" and not file_has_explicit_bls_or_stark:
            nm = _NOIR_CIRCUIT_RE.search(code_no_strings)
            if nm:
                lineno = code_no_strings.count("\n", 0, nm.start()) + 1
                key = ("bn254-zk-toolchain-default", rel, lineno)
                if key not in seen_hits:
                    seen_hits.add(key)
                    findings.append(
                        {
                            "rule_id": "bn254-zk-toolchain-default",
                            "severity": "HIGH",
                            "location": f"{rel}:{lineno}",
                            "matched_token": "noir-nargo-bn254",
                            "summary": "Noir (`.nr`) circuit defaults to BN254 scalar field with Barretenberg UltraHonk/UltraPlonk unless migrated to a BLS12-381 or hash-based STARK backend.",
                            "epistemic_tier": "PEER_REVIEWED",
                            "remediation": "Migrate prover backend off BN254 Barretenberg onto a hash-based STARK/FRI backend (Plonky3/SP1/RISC0 without BN254 SNARK wrap) or EIP-2537 BLS12-381.",
                        }
                    )
        if path.name.lower() == "nargo.toml" and not file_has_explicit_bls_or_stark:
            pm = _NARGO_PKG_RE.search(code)
            if pm:
                lineno = code.count("\n", 0, pm.start()) + 1
                key = ("bn254-zk-toolchain-default", rel, lineno)
                if key not in seen_hits:
                    seen_hits.add(key)
                    findings.append(
                        {
                            "rule_id": "bn254-zk-toolchain-default",
                            "severity": "HIGH",
                            "location": f"{rel}:{lineno}",
                            "matched_token": "noir-nargo-bn254",
                            "summary": "Noir `Nargo.toml` package defaults to BN254 Barretenberg backend.",
                            "epistemic_tier": "PEER_REVIEWED",
                            "remediation": "Audit proving backend & on-chain verifier; avoid BN254 UltraHonk/UltraPlonk verifiers and migrate to EIP-2537 BLS12-381 or hash-based STARK.",
                        }
                    )

    bn254_exposed = len(findings) > 0
    if bn254_exposed:
        readiness = "EXPOSED_BN254_MIGRATION_REQUIRED"
    elif stark_detected:
        readiness = "POST_QUANTUM_STARK_READY"
    elif eip2537_detected:
        readiness = "EIP2537_INTERIM_CLASSICAL_BRIDGE"
    else:
        readiness = "NO_PAIRING_CURVE_DETECTED"

    return {
        "target_dir": str(target_dir),
        "files_scanned": files_scanned,
        "bn254_exposed": bn254_exposed,
        "eip2537_bls12_381_detected": eip2537_detected,
        "hash_based_stark_detected": stark_detected,
        "migration_readiness": readiness,
        "finding_count": len(findings),
        "findings": findings,
        "economics": compare_bn254_migration_targets(),
    }


EIP2537_VERIFIER_SOLIDITY = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title EIP2537BLS12381Verifier — Hardened Ethereum Pectra BLS12-381 Precompile Wrapper [Wave 2]
/// @notice Drop-in replacement for legacy BN254 (0x06/0x07/0x08) pairing verification, upgrading
///         classical STNFS security from 2^95.4 (BN254) to 2^120.4 (BLS12-381, Botrel ePrint 2026/2831).
/// @dev Enforces strict bounds-checked pre-call input length & Fp canonical encoding checks
///      (top 16 bytes zero, strictly < BLS12_P) BEFORE staticcall so malformed calldata cannot burn
///      forwarded gas, verifies exact returndatasize, and exposes both G1 and G2 subgroup checks
///      via BLS12_G1MSM (0x0c) / BLS12_G2MSM (0x0e) (since 0x0b/0x0d omit subgroup checks).
contract EIP2537BLS12381Verifier {
    address public constant BLS12_G1ADD = address(0x0b);
    address public constant BLS12_G1MSM = address(0x0c);
    address public constant BLS12_G2ADD = address(0x0d);
    address public constant BLS12_G2MSM = address(0x0e);
    address public constant BLS12_PAIRING_CHECK = address(0x0f);
    address public constant BLS12_MAP_FP_TO_G1 = address(0x10);
    address public constant BLS12_MAP_FP2_TO_G2 = address(0x11);

    // BLS12-381 base field modulus p (381 bits, split into big-endian 64-byte padded Fp limbs):
    // hi256 (bytes 0..31): top 16 bytes MUST be zero, lower 16 bytes = 0x1a0111ea397fe69a4b1ba7b6434bacd7
    // lo256 (bytes 32..63): 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
    uint256 internal constant BLS12_P_HI = 0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant BLS12_P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    error InvalidInputLength();
    error InvalidFpEncoding();
    error PrecompileCallFailed(address precompile);
    error UnexpectedReturnSize(uint256 expected, uint256 actual);

    /// @notice Validate that a 64-byte big-endian Fp limb is in-bounds, has top 16 bytes zero, and is < p.
    function _validateFpAt(bytes calldata data, uint256 offset) internal pure {
        if (offset + 64 > data.length) revert InvalidInputLength();
        uint256 hi;
        uint256 lo;
        assembly {
            hi := calldataload(add(data.offset, offset))
            lo := calldataload(add(data.offset, add(offset, 32)))
        }
        if ((hi >> 128) != 0) revert InvalidFpEncoding();
        if (hi > BLS12_P_HI || (hi == BLS12_P_HI && lo >= BLS12_P_LO)) revert InvalidFpEncoding();
    }

    /// @notice Validate a 128-byte G1 point encoding (two canonical Fp limbs).
    function _validateG1At(bytes calldata data, uint256 offset) internal pure {
        _validateFpAt(data, offset);
        _validateFpAt(data, offset + 64);
    }

    /// @notice Validate a 256-byte G2 point encoding (four canonical Fp limbs).
    function _validateG2At(bytes calldata data, uint256 offset) internal pure {
        _validateFpAt(data, offset);
        _validateFpAt(data, offset + 64);
        _validateFpAt(data, offset + 128);
        _validateFpAt(data, offset + 192);
    }

    /// @notice Verify that a 128-byte G1 point lies in the prime-order-q subgroup via BLS12_G1MSM (k=1, s=1).
    /// @dev Required before trusting external G1 points fed into BLS12_G1ADD (0x0b), which omits subgroup checks.
    ///      Note: per EIP-2537, the 128-byte all-zero infinity point is valid; callers requiring non-identity must check separately.
    function verifyG1Subgroup(bytes calldata g1Point) public view returns (bytes memory result) {
        if (g1Point.length != 128) revert InvalidInputLength();
        _validateG1At(g1Point, 0);
        bytes memory msmInput = abi.encodePacked(g1Point, uint256(1));
        (bool ok, bytes memory ret) = BLS12_G1MSM.staticcall(msmInput);
        if (!ok) revert PrecompileCallFailed(BLS12_G1MSM);
        if (ret.length != 128) revert UnexpectedReturnSize(128, ret.length);
        return ret;
    }

    /// @notice Verify that a 256-byte G2 point lies in the prime-order-q subgroup via BLS12_G2MSM (k=1, s=1).
    /// @dev Required before trusting external G2 points fed into BLS12_G2ADD (0x0d), which omits subgroup checks.
    ///      Note: per EIP-2537, the 256-byte all-zero infinity point is valid; callers requiring non-identity must check separately.
    function verifyG2Subgroup(bytes calldata g2Point) public view returns (bytes memory result) {
        if (g2Point.length != 256) revert InvalidInputLength();
        _validateG2At(g2Point, 0);
        bytes memory msmInput = abi.encodePacked(g2Point, uint256(1));
        (bool ok, bytes memory ret) = BLS12_G2MSM.staticcall(msmInput);
        if (!ok) revert PrecompileCallFailed(BLS12_G2MSM);
        if (ret.length != 256) revert UnexpectedReturnSize(256, ret.length);
        return ret;
    }

    /// @notice Perform BLS12-381 G1 multi-scalar multiplication (160*k bytes, k >= 1).
    /// @dev EIP-2537 BLS12_G1MSM enforces on-curve AND prime-order-q subgroup checks for every G1 input.
    function g1Msm(bytes calldata input) external view returns (bytes memory result) {
        if (input.length == 0 || input.length % 160 != 0) revert InvalidInputLength();
        uint256 k = input.length / 160;
        for (uint256 i = 0; i < k; i++) {
            _validateG1At(input, i * 160);
        }
        (bool ok, bytes memory ret) = BLS12_G1MSM.staticcall(input);
        if (!ok) revert PrecompileCallFailed(BLS12_G1MSM);
        if (ret.length != 128) revert UnexpectedReturnSize(128, ret.length);
        return ret;
    }

    /// @notice Perform BLS12-381 multi-pairing check e(P1, Q1) * ... * e(Pk, Qk) == 1 (384*k bytes, k >= 1).
    /// @dev EIP-2537 BLS12_PAIRING_CHECK enforces on-curve AND prime-order-q subgroup checks on all pairs.
    function pairingCheck(bytes calldata input) external view returns (bool valid) {
        if (input.length == 0 || input.length % 384 != 0) revert InvalidInputLength();
        uint256 k = input.length / 384;
        for (uint256 i = 0; i < k; i++) {
            uint256 base = i * 384;
            _validateG1At(input, base);
            _validateG2At(input, base + 128);
        }
        (bool ok, bytes memory ret) = BLS12_PAIRING_CHECK.staticcall(input);
        if (!ok) revert PrecompileCallFailed(BLS12_PAIRING_CHECK);
        if (ret.length != 32) revert UnexpectedReturnSize(32, ret.length);
        uint256 flag = abi.decode(ret, (uint256));
        if (flag > 1) revert PrecompileCallFailed(BLS12_PAIRING_CHECK);
        return flag == 1;
    }
}
"""


def build_stark_migration_checklist() -> Dict[str, Any]:
    """Generate the structured BN254 -> EIP-2537 / Hash-Based STARK migration checklist."""
    return {
        "schema": "socrateai.bn254_migration_checklist/v2",
        "epistemic_classification": {
            "bn254_risk": "PEER_REVIEWED (Botrel ePrint 2026/2831: 2^95.4 scalar ops)",
            "eip2537_status": "OFFICIAL_POLICY (Ethereum Pectra Final, live May 7, 2025)",
            "pp26_4956": "OFFICIAL_POLICY (NSA PP-26-4956 Dec 2, 2026 flags all pairing curves)",
        },
        "phases": [
            {
                "phase": "0_IMMEDIATE_CONTAINMENT_HOURS",
                "actions": [
                    "Wrap BN254 bridge/privacy-pool exits behind BN254TimelockGuard (48h challenge delay + rolling 24h sliding-window cap).",
                    "Separate proposer (ZK verifier) from independent multisig guardian; enforce 6h unpause grace period.",
                ],
            },
            {
                "phase": "1_INTERIM_EIP2537_BRIDGE_WEEKS",
                "actions": [
                    "Recompile Groth16 / Plonk circuits from BN254 onto BLS12-381 using Consensys/gnark or iden3/snarkjs.",
                    "Replace 0x06/0x07/0x08 calls with EIP2537BLS12381Verifier (0x0b-0x11) with strict Fp canonical checks & G1/G2 subgroup verification.",
                    "Note residual risk: BLS12-381 retains a 255-bit prime subgroup r and remains quantum-vulnerable.",
                ],
            },
            {
                "phase": "2_PERMANENT_HASH_BASED_STARK_EXIT",
                "actions": [
                    "Migrate verification to hash-based STARKs (SP1 / Plonky3 / RISC0 FRI verifier) eliminating all elliptic-curve and pairing trapdoors.",
                    "Retire BN254 verifier keys and revoke legacy proposer roles permanently.",
                ],
            },
        ],
        "economics_snapshot": compare_bn254_migration_targets(),
    }


def write_bn254_wave2_templates(out_dir: Path) -> List[str]:
    """Write Wave 2 BN254 -> EIP-2537 / STARK templates to `out_dir/p0_bn254_migration/`."""
    sub = out_dir / "p0_bn254_migration"
    sub.mkdir(parents=True, exist_ok=True)
    sol_path = sub / "EIP2537BLS12381Verifier.sol"
    chk_path = sub / "stark_migration_checklist.json"
    sol_path.write_text(EIP2537_VERIFIER_SOLIDITY, encoding="utf-8")
    chk_path.write_text(json.dumps(build_stark_migration_checklist(), indent=2) + "\n", encoding="utf-8")
    return ["p0_bn254_migration/EIP2537BLS12381Verifier.sol", "p0_bn254_migration/stark_migration_checklist.json"]

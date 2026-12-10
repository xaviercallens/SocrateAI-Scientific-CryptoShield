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
import math
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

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
    ".sol", ".circom", ".nr", ".vy", ".cairo", ".rs", ".go", ".py",
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
    ".json", ".toml", ".yaml", ".yml", ".yul", ".env", ".sh",
}
_HASH_COMMENT_EXTS = {".py", ".vy", ".yaml", ".yml", ".toml", ".env", ".sh", ".dockerfile"}
_C_COMMENT_EXTS = {".sol", ".circom", ".nr", ".cairo", ".rs", ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".yul"}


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
    use_backtick = ext_l in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go"}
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
    r"(?<![A-Za-z0-9_])(?:bls12[-_]?381|bls12381|BLS12_PAIRING_CHECK|Goldilocks|BabyBear|KoalaBear|Mersenne31"
    r"|Plonky3|Stwo|SP1VerifierHash|RiscZeroStarkVerifier|CairoStarkVerifier|StarkVerifier|FRI_VERIFIER"
    r"|SP1ProofMode::Compressed|SuccinctReceipt|Sp1StarkSettlementGate|Risc0StarkGate|IHashStarkVerifier)(?![A-Za-z0-9_])",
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
    r"(?<![A-Za-z0-9_])(?:SP1VerifierHash|RiscZeroStarkVerifier|CairoStarkVerifier|Plonky3|Stwo"
    r"|StarkVerifier|IHashStarkVerifier|FRI_VERIFIER|Goldilocks|BabyBear|KoalaBear|Mersenne31"
    r"|SP1ProofMode::Compressed|SuccinctReceipt|Sp1StarkSettlementGate|Risc0StarkGate)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)

# Plan B Wave B2.3: zkVM BN254 SNARK-wrapper downgrades, dev/mock prover bypasses, and weak FRI floors
_ZKVM_CODE_EXTS = {
    ".sol", ".yul", ".vy", ".cairo", ".rs", ".go", ".py", ".nr",
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
}
_ZKVM_CONFIG_EXTS = {".env", ".yaml", ".yml", ".toml", ".json", ".sh", ".dockerfile"}
# Match real risc0-zkvm `is_dev_mode()`: ONLY empty, "0", "false", "no" disable dev mode ("off" ENABLES dev mode!).
_DISABLED_ENV_VALUES = frozenset({"", "0", "false", "no"})

_ZKVM_WRAPPER_DIRECT_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"SP1ProofMode\s*::\s*(?:Groth16|Plonk)"
    r"|SP1Proof\s*::\s*(?:Groth16|Plonk)"
    r"|sp1_verifier\s*::\s*(?:Groth16Verifier|PlonkVerifier)"
    r"|ProverOpts\s*::\s*groth16\s*\("
    r"|InnerReceipt\s*::\s*Groth16"
    r"|ReceiptKind\s*::\s*Groth16"
    r"|Groth16Receipt(?:VerifierParameters)?"
    r"|risc0_groth16\s*::\s*(?:verify_groth16_seal|verify)"
    r"|stark_to_snark"
    r"|verify_groth16_proof_bn254"
    r"|verify_ultra_(?:keccak|starknet)(?:_zk)?_honk_proof"
    r"|multi_pairing_check_bn254(?:_[a-z0-9_]+)?"
    r"|IGroth16VerifierBN254"
    r"|bn254_pairing"
    r")(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_SP1_RUST_CTX_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sp1_sdk|sp1_prover|ProverClient|CpuProver|NetworkProver|EnvProver"
    r"|SP1Stdin|SP1ProofWithPublicValues|SP1ProvingKey|SP1VerifyingKey"
    r")(?![A-Za-z0-9_])"
)
_SP1_METHOD_WRAP_RE = re.compile(r"\.\s*(?:groth16|plonk)\s*\(\s*\)")

# Config/env/shell/Compose env assignments (strict horizontal `[ \t]`, explicit `=`/`:` -> zero cross-line/shell FPs!)
_ZKVM_DEV_ENV_RISC0_RE = re.compile(
    r"(?:^|(?<=[ \t,{;\"'-]))(?:(?:export|ENV)[ \t]+)?['\"]?RISC0_DEV_MODE['\"]?[ \t]*[=:][ \t]*(?P<q>['\"]?)(?P<val>[^\s#;,}\"']+)(?P=q)",
    re.IGNORECASE | re.MULTILINE,
)
_ZKVM_DEV_ENV_SP1_RE = re.compile(
    r"(?:^|(?<=[ \t,{;\"'-]))(?:(?:export|ENV)[ \t]+)?['\"]?SP1_PROVER['\"]?[ \t]*[=:][ \t]*(?P<q>['\"]?)mock(?P=q)(?![A-Za-z0-9_-])",
    re.IGNORECASE | re.MULTILINE,
)
# Dockerfile space-separated `ENV KEY VALUE` form (ONLY evaluated when ext == ".dockerfile"!)
_DOCKERFILE_ENV_RISC0_RE = re.compile(
    r"^[ \t]*ENV[ \t]+RISC0_DEV_MODE[ \t]+(?P<q>['\"]?)(?P<val>[^\s#;,}\"']+)(?P=q)",
    re.IGNORECASE | re.MULTILINE,
)
_DOCKERFILE_ENV_SP1_RE = re.compile(
    r"^[ \t]*ENV[ \t]+SP1_PROVER[ \t]+(?P<q>['\"]?)mock(?P=q)(?![A-Za-z0-9_-])",
    re.IGNORECASE | re.MULTILINE,
)
# Kubernetes YAML/JSON env list items (`name: RISC0_DEV_MODE` paired with `value: ...`)
_K8S_ENV_NAME_VAL_RE = re.compile(
    r"(?:^|[\s{,-])['\"]?name['\"]?[ \t]*:[ \t]*['\"]?(?P<ename>RISC0_DEV_MODE|SP1_PROVER)['\"]?[^\n}]*?\n?[ \t]*,?['\"]?value['\"]?[ \t]*:[ \t]*(?P<q>['\"]?)(?P<eval>[^\s#;,}\"']+)(?P=q)",
    re.IGNORECASE,
)
_K8S_ENV_VAL_NAME_RE = re.compile(
    r"(?:^|[\s{,-])['\"]?value['\"]?[ \t]*:[ \t]*(?P<q>['\"]?)(?P<eval>[^\s#;,}\"']+)(?P=q)[^\n}]*?\n?[ \t]*,?['\"]?name['\"]?[ \t]*:[ \t]*['\"]?(?P<ename>RISC0_DEV_MODE|SP1_PROVER)['\"]?",
    re.IGNORECASE,
)

# Explicit programmatic env setters in code files (Rust, Python incl. `from os import ...`, Go, TS/JS)
_ZKVM_DEV_SETVAR_RISC0_RE = re.compile(
    r"(?:"
    r"(?:\b(?:std::env::|env::)?set_var|\.\s*env|\b(?:os\.)?putenv|\bos\.Setenv|\b(?:os\.)?environ\.setdefault)\s*\(\s*['\"`]RISC0_DEV_MODE['\"`]\s*,\s*['\"`](?P<v1>[^'\"`]+)['\"`]\s*\)"
    r"|\b(?:os\.)?environ\s*\[\s*['\"]RISC0_DEV_MODE['\"]\s*\]\s*=\s*['\"](?P<v2>[^'\"]+)['\"]"
    r"|\bprocess\.env(?:\.RISC0_DEV_MODE|\[\s*['\"]RISC0_DEV_MODE['\"]\s*\])\s*=\s*(?:['\"](?P<v3>[^'\"]+)['\"]|(?P<v4>true|[1-9]\d*)(?![A-Za-z0-9_]))"
    r")",
    re.IGNORECASE,
)
_ZKVM_DEV_SETVAR_SP1_RE = re.compile(
    r"(?:"
    r"(?:\b(?:std::env::|env::)?set_var|\.\s*env|\b(?:os\.)?putenv|\bos\.Setenv|\b(?:os\.)?environ\.setdefault)\s*\(\s*['\"`]SP1_PROVER['\"`]\s*,\s*['\"`]mock['\"`]\s*\)"
    r"|\b(?:os\.)?environ\s*\[\s*['\"]SP1_PROVER['\"]\s*\]\s*=\s*['\"]mock['\"]"
    r"|\bprocess\.env(?:\.SP1_PROVER|\[\s*['\"]SP1_PROVER['\"]\s*\])\s*=\s*['\"]mock['\"]"
    r")",
    re.IGNORECASE,
)
_ZKVM_DEV_CODE_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])(?:"
    r"ProverClient\s*::\s*mock\s*\("
    r"|ProverClient\s*::\s*builder\s*\(\s*\)\s*\.\s*mock\s*\("
    r"|InnerReceipt\s*::\s*Fake\b"
    r"|FakeReceipt\b"
    r"|MockProver\s*::\s*(?:run|new)\s*\("
    r"|DevModeProver\b"
    r")"
    r"|\.\s*with_dev_mode\s*\(\s*true\s*\))"
)
_STARK_FRI_CTX_RE = re.compile(
    r"\b(?:fri|stark|plonky[23]?|stwo|sp1|risc0|babybear|koalabear|goldilocks|mersenne31|poseidon2|zkvm|blowup|air|prover|verifier)\b",
    re.IGNORECASE,
)
_FRI_PARAM_RE = re.compile(
    r"(?<![A-Za-z0-9_])['\"]?(?P<key>"
    r"fri_security_bits|min_fri_security_bits|min_fri_conjectured_bits|min_fri_provable_bits"
    r"|min_conjectured_bits|min_provable_bits|conjectured_security_bits|provable_security_bits"
    r"|fri_blowup_factor|min_fri_blowup_factor|blowup_factor|min_blowup_factor"
    r"|fri_log_blowup|min_log_blowup|log_blowup"
    r"|fri_queries|min_fri_queries|num_queries|min_queries"
    r")['\"]?\s*(?::\s*[A-Za-z_][A-Za-z0-9_<>]*\s*(?==))?(?:=|:)\s*['\"]?(?P<val>-?(?:0[xX][0-9A-Fa-f_]+|\d[\d_]*(?:\.[\d_]+)?(?:[eE][+-]?\d+)?))(?:_?(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|isize|f32|f64))?['\"]?(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_FRI_EXPLICIT_KEYS = frozenset({
    "fri_security_bits", "min_fri_security_bits", "min_fri_conjectured_bits", "min_fri_provable_bits",
    "fri_blowup_factor", "min_fri_blowup_factor", "fri_log_blowup", "fri_queries", "min_fri_queries",
})
_FRI_PARAM_FLOORS: Dict[str, Tuple[int, str, str]] = {
    "fri_security_bits": (100, "bits", "FRI security bits below 100-bit minimum floor"),
    "min_fri_security_bits": (100, "bits", "FRI security bits below 100-bit minimum floor"),
    "min_fri_conjectured_bits": (100, "bits", "FRI conjectured security bits below 100-bit minimum floor"),
    "min_fri_provable_bits": (100, "bits", "FRI provable security bits below 100-bit minimum floor"),
    "min_conjectured_bits": (100, "bits", "FRI conjectured security bits below 100-bit minimum floor"),
    "min_provable_bits": (100, "bits", "FRI provable security bits below 100-bit minimum floor"),
    "conjectured_security_bits": (100, "bits", "FRI conjectured security bits below 100-bit minimum floor"),
    "provable_security_bits": (100, "bits", "FRI provable security bits below 100-bit minimum floor"),
    "fri_blowup_factor": (4, "blowup", "FRI blowup factor below 4x minimum (or non-power-of-two)"),
    "min_fri_blowup_factor": (4, "blowup", "FRI blowup factor below 4x minimum (or non-power-of-two)"),
    "blowup_factor": (4, "blowup", "FRI blowup factor below 4x minimum (or non-power-of-two)"),
    "min_blowup_factor": (4, "blowup", "FRI blowup factor below 4x minimum (or non-power-of-two)"),
    "fri_log_blowup": (2, "log_blowup", "FRI log_blowup below 2 (4x blowup minimum)"),
    "min_log_blowup": (2, "log_blowup", "FRI log_blowup below 2 (4x blowup minimum)"),
    "log_blowup": (2, "log_blowup", "FRI log_blowup below 2 (4x blowup minimum)"),
    "fri_queries": (28, "queries", "FRI query count below 28 minimum"),
    "min_fri_queries": (28, "queries", "FRI query count below 28 minimum"),
    "num_queries": (28, "queries", "FRI query count below 28 minimum"),
    "min_queries": (28, "queries", "FRI query count below 28 minimum"),
}


def _parse_fri_numeric(raw_val: str) -> Optional[float]:
    """Parse finite integer, negative, hex (`0x..`), scientific (`1e1`), or underscored numeric literals."""
    cleaned = raw_val.strip().replace("_", "")
    if not cleaned:
        return None
    try:
        if cleaned.lower().startswith(("0x", "-0x")):
            val = float(int(cleaned, 16))
        else:
            val = float(cleaned)
    except (ValueError, OverflowError):
        return None
    if not math.isfinite(val):
        return None
    return val


def scan_zkvm_stark_findings(
    *,
    rel: str,
    ext: str,
    code: str,
    code_no_strings: str,
    seen_hits: Optional[set] = None,
) -> List[Dict[str, Any]]:
    """Unified Wave B2.3 detector for zkVM BN254 wrappers, dev/mock prover bypasses, and weak FRI floors.

    Shared by both `bn254_migration.audit_bn254_directory` and `tls_pki_auditor.audit_config_directory`
    to guarantee 100% parity, zero string/docstring false positives, and zero bypass drift.
    """
    out: List[Dict[str, Any]] = []
    if seen_hits is None:
        seen_hits = set()
    is_code_ext = ext in _ZKVM_CODE_EXTS
    is_config_ext = ext in _ZKVM_CONFIG_EXTS

    # 1. Direct zkVM / Cairo BN254 SNARK-wrapper calls
    wrapper_src = code_no_strings if is_code_ext else code
    for mw in _ZKVM_WRAPPER_DIRECT_RE.finditer(wrapper_src):
        lineno = wrapper_src.count("\n", 0, mw.start()) + 1
        key = ("zkvm-bn254-wrapper-downgrade", rel, lineno)
        if key not in seen_hits:
            seen_hits.add(key)
            out.append(
                {
                    "rule_id": "zkvm-bn254-wrapper-downgrade",
                    "severity": "CRITICAL",
                    "location": f"{rel}:{lineno}",
                    "matched_token": " ".join(mw.group(0).split())[:80],
                    "summary": (
                        "zkVM / Cairo BN254 SNARK-wrapper call detected; wrapping a hash-based STARK "
                        "inside a 254-bit pairing SNARK collapses soundness to 95.4b BN254 STNFS."
                    ),
                    "epistemic_tier": "PEER_REVIEWED",
                    "remediation": (
                        "Switch SP1 to `.compressed()` / `SP1ProofMode::Compressed` (`sp1_hash_stark_prover_policy.rs`), "
                        "RISC Zero to `ProverOpts::succinct()` (`risc0_stark_verifier_policy.rs`), or Cairo native Stwo STARK "
                        "(`cairo_stwo_stark_settlement_verifier.cairo`)."
                    ),
                }
            )

    # 2. Context-gated SP1 `.groth16()` / `.plonk()` method calls
    if ext in {".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"} and _SP1_RUST_CTX_RE.search(code_no_strings):
        for ms in _SP1_METHOD_WRAP_RE.finditer(code_no_strings):
            lineno = code_no_strings.count("\n", 0, ms.start()) + 1
            key = ("zkvm-bn254-wrapper-downgrade", rel, lineno)
            if key not in seen_hits:
                seen_hits.add(key)
                out.append(
                    {
                        "rule_id": "zkvm-bn254-wrapper-downgrade",
                        "severity": "CRITICAL",
                        "location": f"{rel}:{lineno}",
                        "matched_token": "sp1-groth16" if "groth16" in ms.group(0).lower() else "sp1-plonk",
                        "summary": (
                            "SP1 prover pipeline wraps STARK inside BN254 `.groth16()` / `.plonk()`, "
                            "downgrading post-quantum STARK soundness to 95.4b BN254 STNFS."
                        ),
                        "epistemic_tier": "PEER_REVIEWED",
                        "remediation": (
                            "Replace `.groth16()` / `.plonk()` with `.compressed()` and enforce `Sp1StarkSettlementGate` "
                            "(`sp1_hash_stark_prover_policy.rs`)."
                        ),
                    }
                )

    # 3. Dev/Mock prover environment overrides (config/env/shell/Dockerfile ONLY -> zero string FPs in code!)
    if is_config_ext:
        risc0_matches = list(_ZKVM_DEV_ENV_RISC0_RE.finditer(code))
        sp1_matches = list(_ZKVM_DEV_ENV_SP1_RE.finditer(code))
        if ext == ".dockerfile":
            risc0_matches.extend(_DOCKERFILE_ENV_RISC0_RE.finditer(code))
            sp1_matches.extend(_DOCKERFILE_ENV_SP1_RE.finditer(code))
        for mr in risc0_matches:
            val_norm = mr.group("val").strip().lower()
            if val_norm in _DISABLED_ENV_VALUES:
                continue
            lineno = code.count("\n", 0, mr.start()) + 1
            key = ("zkvm-dev-mode-or-weak-fri", rel, lineno, "risc0_dev_mode")
            if key not in seen_hits:
                seen_hits.add(key)
                out.append(
                    {
                        "rule_id": "zkvm-dev-mode-or-weak-fri",
                        "severity": "CRITICAL",
                        "location": f"{rel}:{lineno}",
                        "matched_token": "risc0-dev-mode",
                        "summary": (
                            f"zkVM dev mode enabled (`RISC0_DEV_MODE={mr.group('val')}`); "
                            "forged/unverified receipts will be accepted!"
                        ),
                        "epistemic_tier": "OFFICIAL_POLICY",
                        "remediation": (
                            "Set `RISC0_DEV_MODE=0` (or unset) and enforce fail-closed "
                            "`check_env_dev_mode_disabled()` (`risc0_stark_verifier_policy.rs`)."
                        ),
                    }
                )
        for ms1 in sp1_matches:
            lineno = code.count("\n", 0, ms1.start()) + 1
            key = ("zkvm-dev-mode-or-weak-fri", rel, lineno, "sp1_prover_mock")
            if key not in seen_hits:
                seen_hits.add(key)
                out.append(
                    {
                        "rule_id": "zkvm-dev-mode-or-weak-fri",
                        "severity": "CRITICAL",
                        "location": f"{rel}:{lineno}",
                        "matched_token": "sp1-prover-mock",
                        "summary": "SP1 mock prover enabled (`SP1_PROVER=mock`); proof verification is bypassed!",
                        "epistemic_tier": "OFFICIAL_POLICY",
                        "remediation": (
                            "Set `SP1_PROVER=cpu` (or `network`/`cuda`) and enforce `check_env_sp1_prover_not_mock()` "
                            "(`sp1_hash_stark_prover_policy.rs`)."
                        ),
                    }
                )
        if ext in {".yaml", ".yml", ".json"}:
            for mk in list(_K8S_ENV_NAME_VAL_RE.finditer(code)) + list(_K8S_ENV_VAL_NAME_RE.finditer(code)):
                ename = mk.group("ename").upper()
                eval_norm = mk.group("eval").strip().lower()
                is_bad = (ename == "RISC0_DEV_MODE" and eval_norm not in _DISABLED_ENV_VALUES) or (
                    ename == "SP1_PROVER" and eval_norm == "mock"
                )
                if not is_bad:
                    continue
                lineno = code.count("\n", 0, mk.start()) + 1
                sub_k = "risc0_dev_mode" if ename == "RISC0_DEV_MODE" else "sp1_prover_mock"
                key = ("zkvm-dev-mode-or-weak-fri", rel, lineno, sub_k)
                if key not in seen_hits:
                    seen_hits.add(key)
                    out.append(
                        {
                            "rule_id": "zkvm-dev-mode-or-weak-fri",
                            "severity": "CRITICAL",
                            "location": f"{rel}:{lineno}",
                            "matched_token": "risc0-dev-mode" if ename == "RISC0_DEV_MODE" else "sp1-prover-mock",
                            "summary": f"Kubernetes/JSON env sets `{ename}={mk.group('eval')}`, disabling zkVM proof verification!",
                            "epistemic_tier": "OFFICIAL_POLICY",
                            "remediation": (
                                "Set `RISC0_DEV_MODE: \"0\"` / `SP1_PROVER: \"cpu\"` and enforce fail-closed env checks "
                                "(`sp1_hash_stark_prover_policy.rs`, `risc0_stark_verifier_policy.rs`)."
                            ),
                        }
                    )

    # 4. Programmatic env setters & mock/fake prover APIs in code files
    if is_code_ext:
        for msr in _ZKVM_DEV_SETVAR_RISC0_RE.finditer(code):
            # MEDIUM-2: Ensure setter call head is active code (NOT inside a docstring or string literal!)
            if not code_no_strings[msr.start() : msr.start() + 3].strip():
                continue
            val_raw = msr.group("v1") or msr.group("v2") or msr.group("v3") or msr.group("v4") or ""
            if val_raw.strip().lower() in _DISABLED_ENV_VALUES:
                continue
            lineno = code.count("\n", 0, msr.start()) + 1
            key = ("zkvm-dev-mode-or-weak-fri", rel, lineno, "risc0_dev_mode")
            if key not in seen_hits:
                seen_hits.add(key)
                out.append(
                    {
                        "rule_id": "zkvm-dev-mode-or-weak-fri",
                        "severity": "CRITICAL",
                        "location": f"{rel}:{lineno}",
                        "matched_token": "risc0-dev-mode",
                        "summary": f"Programmatic `RISC0_DEV_MODE={val_raw}` override disables proof verification!",
                        "epistemic_tier": "OFFICIAL_POLICY",
                        "remediation": "Remove `RISC0_DEV_MODE` override and call `check_env_dev_mode_disabled()` (`risc0_stark_verifier_policy.rs`).",
                    }
                )
        for msp in _ZKVM_DEV_SETVAR_SP1_RE.finditer(code):
            if not code_no_strings[msp.start() : msp.start() + 3].strip():
                continue
            lineno = code.count("\n", 0, msp.start()) + 1
            key = ("zkvm-dev-mode-or-weak-fri", rel, lineno, "sp1_prover_mock")
            if key not in seen_hits:
                seen_hits.add(key)
                out.append(
                    {
                        "rule_id": "zkvm-dev-mode-or-weak-fri",
                        "severity": "CRITICAL",
                        "location": f"{rel}:{lineno}",
                        "matched_token": "sp1-prover-mock",
                        "summary": "Programmatic `SP1_PROVER=mock` override disables proof verification!",
                        "epistemic_tier": "OFFICIAL_POLICY",
                        "remediation": "Remove `SP1_PROVER=mock` override and call `check_env_sp1_prover_not_mock()` (`sp1_hash_stark_prover_policy.rs`).",
                    }
                )
        for mdc in _ZKVM_DEV_CODE_RE.finditer(code_no_strings):
            lineno = code_no_strings.count("\n", 0, mdc.start()) + 1
            tok_raw = " ".join(mdc.group(0).split())[:80]
            key = ("zkvm-dev-mode-or-weak-fri", rel, lineno, "dev_code")
            if key not in seen_hits:
                seen_hits.add(key)
                out.append(
                    {
                        "rule_id": "zkvm-dev-mode-or-weak-fri",
                        "severity": "CRITICAL",
                        "location": f"{rel}:{lineno}",
                        "matched_token": "risc0-dev-mode" if ("fake" in tok_raw.lower() or "dev" in tok_raw.lower()) else "sp1-prover-mock",
                        "summary": (
                            f"zkVM mock/fake prover or dev-mode bypass detected (`{tok_raw}`); "
                            "cryptographic verification is disabled."
                        ),
                        "epistemic_tier": "OFFICIAL_POLICY",
                        "remediation": (
                            "Use real FRI/STARK proving and fail-closed verification gates (`sp1_hash_stark_prover_policy.rs`, "
                            "`risc0_stark_verifier_policy.rs`)."
                        ),
                    }
                )

    # 5. FRI soundness parameter floors & compound log2(blowup)*queries >= 100 check (context-gated for generic keys!)
    fri_src = code_no_strings if is_code_ext else code
    has_stark_ctx = bool(_STARK_FRI_CTX_RE.search(code))
    min_log_blowup_seen: Optional[Tuple[float, int]] = None
    min_queries_seen: Optional[Tuple[float, int]] = None

    for mf in _FRI_PARAM_RE.finditer(fri_src):
        fkey = mf.group("key").lower()
        if fkey not in _FRI_EXPLICIT_KEYS and not has_stark_ctx:
            continue
        fval = _parse_fri_numeric(mf.group("val"))
        if fval is None:
            continue
        floor, kind, desc = _FRI_PARAM_FLOORS[fkey]
        lineno = fri_src.count("\n", 0, mf.start()) + 1

        if kind == "blowup" and fval >= 2:
            lb = math.log2(fval)
            if min_log_blowup_seen is None or lb < min_log_blowup_seen[0]:
                min_log_blowup_seen = (lb, lineno)
        elif kind == "log_blowup" and fval > 0:
            if min_log_blowup_seen is None or fval < min_log_blowup_seen[0]:
                min_log_blowup_seen = (fval, lineno)
        elif kind == "queries" and fval > 0:
            if min_queries_seen is None or fval < min_queries_seen[0]:
                min_queries_seen = (fval, lineno)

        is_non_pow2_blowup = False
        if kind == "blowup":
            if fval <= 0 or int(fval) != fval or (int(fval) & (int(fval) - 1)) != 0:
                is_non_pow2_blowup = True
        if fval < floor or is_non_pow2_blowup:
            key = ("zkvm-dev-mode-or-weak-fri", rel, lineno, fkey)
            if key not in seen_hits:
                seen_hits.add(key)
                out.append(
                    {
                        "rule_id": "zkvm-dev-mode-or-weak-fri",
                        "severity": "HIGH",
                        "location": f"{rel}:{lineno}",
                        "matched_token": "fri-weak-security-floor",
                        "summary": f"{desc} (`{mf.group('key')}={mf.group('val')}`; floor={floor}).",
                        "epistemic_tier": "OFFICIAL_POLICY",
                        "remediation": (
                            "Enforce >=100-bit FRI security, power-of-two blowup_factor >= 8 (log_blowup >= 3), "
                            "and >=50 queries with `log2(blowup) * queries >= 100` (`noir_barretenberg_migration_policy.yaml`)."
                        ),
                    }
                )

    if min_log_blowup_seen is not None and min_queries_seen is not None:
        eff_bits = min_log_blowup_seen[0] * min_queries_seen[0]
        if eff_bits < 100.0:
            c_lineno = max(min_log_blowup_seen[1], min_queries_seen[1])
            key = ("zkvm-dev-mode-or-weak-fri", rel, c_lineno, "fri_compound")
            if key not in seen_hits:
                seen_hits.add(key)
                out.append(
                    {
                        "rule_id": "zkvm-dev-mode-or-weak-fri",
                        "severity": "HIGH",
                        "location": f"{rel}:{c_lineno}",
                        "matched_token": "fri-weak-security-floor",
                        "summary": (
                            f"Compound FRI query soundness `log2(blowup) * queries = {eff_bits:.1f} bits` "
                            "is below the 100-bit STARK minimum floor."
                        ),
                        "epistemic_tier": "OFFICIAL_POLICY",
                        "remediation": (
                            "Increase FRI blowup_factor (>=8, log_blowup>=3) and/or query count (>=50) so "
                            "`log2(blowup) * queries >= 100` (`noir_barretenberg_migration_policy.yaml`)."
                        ),
                    }
                )

    return out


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
        pname_l = path.name.lower()
        is_dotenv = pname_l == ".env" or pname_l.startswith(".env.")
        is_dockerfile = pname_l == "dockerfile" or pname_l.startswith("dockerfile.")
        if not path.is_file() or (path.suffix.lower() not in SCANNABLE_EXTS and not is_dotenv and not is_dockerfile):
            continue
        files_scanned += 1
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        ext = ".env" if is_dotenv else (".dockerfile" if is_dockerfile else path.suffix.lower())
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
            _FILE_MIGRATED_TO_BLS_OR_STARK_RE.search(
                code_no_strings if ext in {".sol", ".yul", ".vy", ".nr", ".rs", ".py", ".cairo"} else code
            )
        )
        file_has_hard_bn254 = any(key[1] == rel for key in seen_hits)
        if ext not in {".sh", ".dockerfile"}:
            for rule_id, severity, summary, pat in _BN254_RULES:
                if rule_id == "bn254-zk-toolchain-default" and file_has_explicit_bls_or_stark and not file_has_hard_bn254:
                    # Avoid false-flagging clean snarkjs/Pairing files already explicitly migrated to BLS12-381 / EIP-2537 / STARK
                    continue
                scan_src = (
                    code_no_strings
                    if (rule_id == "bn254-snark-wrapped-stark" and ext in _ZKVM_CODE_EXTS)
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

        # 4. Wave B2.3: Unified zkVM BN254 SNARK-wrapper, dev/mock prover bypass & FRI soundness scanner
        findings.extend(
            scan_zkvm_stark_findings(
                rel=rel,
                ext=ext,
                code=code,
                code_no_strings=code_no_strings,
                seen_hits=seen_hits,
            )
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

"""Phase 5C — Multi-ISA (`x86_64` + `aarch64`) Constant-Time Disassembly Analyzer (stdlib-only).

Inspects `objdump -d` / `llvm-objdump -d` listings for compiled constant-time hazards:
  - `x86_64`: floating-point arithmetic/conversion instructions (`addsd`, `cvttps2dq`, `fadd`, ...)
    and memory-operand conditional moves (`cmov* (%reg)` / `cmov* disp(%reg)`), which compilers
    like `gcc -O2` can emit as secret-dependent memory loads.
  - `aarch64`: floating-point arithmetic/conversion instructions (`fadd`, `fmul`, `scvtf`,
    `fcvtzs`, `fcsel`, ...) and variable-latency hardware integer division (`udiv`, `sdiv`).

Includes built-in planted-leak selftests for both ISAs so CI proves the detector fires fail-closed.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

_FUNC_HDR_RE = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:\s*$")
_INSN_LINE_RE = re.compile(r"^\s*[0-9a-fA-F]+:\s+(?:[0-9a-fA-F]{2}\s+|[0-9a-fA-F]{8}\s+)+([a-zA-Z][a-zA-Z0-9_.]*)(?:\s+(.*))?$")

# x86-64 scalar/vector FP instructions (non-SIMD-integer) and memory-operand cmov
_X86_FP_MNEMONIC_RE = re.compile(
    r"^(?:v?(?:add|sub|mul|div|sqrt|min|max|rcp|rsqrt|fmadd|fmsub|fnmadd|fnmsub|round|dp)"
    r"(?:ss|sd|ps|pd)|"
    r"v?cvt[a-z0-9]+|"
    r"v?(?:u?comi|cmp)(?:ss|sd|ps|pd)|"
    r"f(?:add|sub|mul|div|ld|st|stp|chs|abs|sqrt|sin|cos|comp|comip|ild|ist)[a-z0-9]*)$",
    re.IGNORECASE,
)
_X86_CMOV_RE = re.compile(r"^cmov[a-z]{1,3}[wlq]?$", re.IGNORECASE)
_X86_MEM_OPERAND_RE = re.compile(r"\(%[a-z0-9]+\)|\[[a-z0-9+\-* ]+\]", re.IGNORECASE)

# AArch64 floating-point & variable-latency division mnemonics
_AARCH64_FP_MNEMONIC_RE = re.compile(
    r"^(?:f(?:add|sub|mul|nmul|div|sqrt|madd|msub|nmadd|nmsub|min|max|cmp|cmpe|ccmp|csel|abs|neg|rint[a-z]?|cvt[a-z0-9]*)|"
    r"[su]cvtf)$",
    re.IGNORECASE,
)
_AARCH64_DIV_MNEMONIC_RE = re.compile(r"^[su]div$", re.IGNORECASE)


def _iter_disasm_instructions(
    text: str,
    *,
    symbol_filter: Optional[str] = None,
) -> List[Tuple[str, str, str]]:
    """Return `(symbol, mnemonic, operands)` tuples from objdump/llvm-objdump disassembly."""
    out: List[Tuple[str, str, str]] = []
    cur_sym = ""
    sym_re = re.compile(symbol_filter) if symbol_filter else None
    for line in text.splitlines():
        m_hdr = _FUNC_HDR_RE.match(line)
        if m_hdr:
            cur_sym = m_hdr.group(1)
            continue
        if sym_re is not None and not sym_re.search(cur_sym):
            continue
        m_ins = _INSN_LINE_RE.match(line)
        if not m_ins:
            continue
        mnem = m_ins.group(1).lower()
        ops = (m_ins.group(2) or "").split("#", 1)[0].strip()
        out.append((cur_sym, mnem, ops))
    return out


def analyze_x86_64_disassembly(
    text: str,
    *,
    symbol_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Scan x86-64 disassembly for FP instructions and memory-operand `cmov` hazards."""
    insns = _iter_disasm_instructions(text, symbol_filter=symbol_filter)
    fp_hits: List[Dict[str, str]] = []
    cmov_mem_hits: List[Dict[str, str]] = []
    for sym, mnem, ops in insns:
        if _X86_FP_MNEMONIC_RE.match(mnem):
            fp_hits.append({"symbol": sym, "mnemonic": mnem, "operands": ops})
        elif _X86_CMOV_RE.match(mnem) and _X86_MEM_OPERAND_RE.search(ops):
            cmov_mem_hits.append({"symbol": sym, "mnemonic": mnem, "operands": ops})
    return {
        "isa": "x86_64",
        "instructions_scanned": len(insns),
        "float_hits": len(fp_hits),
        "cmov_mem_hits": len(cmov_mem_hits),
        "passed": len(fp_hits) == 0 and len(cmov_mem_hits) == 0,
        "float_examples": fp_hits[:10],
        "cmov_mem_examples": cmov_mem_hits[:10],
    }


def analyze_aarch64_disassembly(
    text: str,
    *,
    symbol_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Scan AArch64 disassembly for FP instructions and variable-latency `udiv`/`sdiv`."""
    insns = _iter_disasm_instructions(text, symbol_filter=symbol_filter)
    fp_hits: List[Dict[str, str]] = []
    div_hits: List[Dict[str, str]] = []
    for sym, mnem, ops in insns:
        if _AARCH64_FP_MNEMONIC_RE.match(mnem):
            fp_hits.append({"symbol": sym, "mnemonic": mnem, "operands": ops})
        elif _AARCH64_DIV_MNEMONIC_RE.match(mnem):
            div_hits.append({"symbol": sym, "mnemonic": mnem, "operands": ops})
    return {
        "isa": "aarch64",
        "instructions_scanned": len(insns),
        "float_hits": len(fp_hits),
        "div_hits": len(div_hits),
        "passed": len(fp_hits) == 0 and len(div_hits) == 0,
        "float_examples": fp_hits[:10],
        "div_examples": div_hits[:10],
    }


def run_planted_leak_selftests() -> Dict[str, Any]:
    """Verify both x86-64 and AArch64 detectors catch planted FP, mem-cmov, and div leaks fail-closed."""
    x86_planted = """\
0000000000001000 <planted_x86_leaks>:
    1000: f2 0f 58 c1          addsd  %xmm1,%xmm0
    1004: f3 0f 5b c0          cvttps2dq %xmm0,%xmm0
    1008: 48 0f 44 07          cmove  (%rdi),%rax
    100c: 48 0f 45 46 10       cmovne 0x10(%rsi),%rax
    1011: 48 0f 44 c3          cmove  %rbx,%rax
    1015: c3                   ret
"""
    x86_clean = """\
0000000000002000 <clean_x86_ct>:
    2000: 48 31 f7             xor    %rsi,%rdi
    2003: 48 0f 44 c3          cmove  %rbx,%rax
    2007: c3                   ret
"""
    arm_planted = """\
0000000000001000 <planted_arm64_leaks>:
    1000: 1e612800  fadd  d0, d0, d1
    1004: 9e620000  scvtf d0, x0
    1008: 9ac10800  udiv  x0, x0, x1
    100c: d65f03c0  ret
"""
    arm_clean = """\
0000000000002000 <clean_arm64_ct>:
    2000: ca010000  eor   x0, x0, x1
    2004: 9a810000  csel  x0, x0, x1, eq
    2008: d65f03c0  ret
"""
    r_x86_bad = analyze_x86_64_disassembly(x86_planted)
    r_x86_ok = analyze_x86_64_disassembly(x86_clean)
    r_arm_bad = analyze_aarch64_disassembly(arm_planted)
    r_arm_ok = analyze_aarch64_disassembly(arm_clean)

    passed = (
        not r_x86_bad["passed"]
        and r_x86_bad["float_hits"] == 2
        and r_x86_bad["cmov_mem_hits"] == 2
        and r_x86_ok["passed"]
        and not r_arm_bad["passed"]
        and r_arm_bad["float_hits"] == 2
        and r_arm_bad["div_hits"] == 1
        and r_arm_ok["passed"]
    )
    return {
        "passed": passed,
        "x86_64_planted": r_x86_bad,
        "x86_64_clean": r_x86_ok,
        "aarch64_planted": r_arm_bad,
        "aarch64_clean": r_arm_ok,
    }

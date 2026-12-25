"""The changes that mutate.py makes. sites(path, text) yields (start, end, new text, kind, item,
whether the item is data), where the item is the enclosing function, macro or table.

Kinds: operator, number, type, condition, delete, drop, opcode, register, swap, and two that are never left
out of a draw: check (a refusal that no longer happens) and guard (a wipe, a barrier or a fence removed).
"""
import ast, re, sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from record import blank


def pairs(text):
    """a>b changes a to b, and a~b does so both ways."""
    table = defaultdict(list)
    for a, sign, b in (re.fullmatch(r"(.+?)(~|→)(.*)", word).groups() for word in text.split()):
        table[a].append(b)
        if sign == "~":
            table[b].append(a)
    return table


OPERATORS = pairs("""<~<= >~>= <→> >→< ==~!= ==→<= ==→>= !=→< !=→> +~- *→+ /→* %→/ &~| ^→| <<~>> &&~||
    +=~-= |=→&= ^=→|= &=→|= <<=~>>= ++~-- //→* **→* +=→= ^=→= |=→=""")
CALLS = pairs("""wrapping_add~wrapping_sub wrapping_mul→wrapping_add min~max rotate_left~rotate_right is_ok~is_err
    is_some~is_none all~any to_le_bytes~to_be_bytes from_le_bytes~from_be_bytes""")
TYPES = pairs("uint64_t→uint32_t uint32_t→uint16_t size_t→uint16_t int64_t→uint64_t int32_t→uint32_t int16_t→uint16_t")
INTRINSICS = pairs("""add~sub slli~srli srli~srai sllv~srlv and~or xor→or andnot→and mullo~mulhi mulhrs→mulhi min~max
    unpacklo~unpackhi cmpeq~cmpgt madd52lo~madd52hi rol~ror aesenc~aesenclast subs→sub adds→add vadd~vsub vand~vorr
    veor→vorr vbic→vand vshl~vshr vmla~vmls vmin~vmax vzip1~vzip2 vuzp1~vuzp2 vtrn1~vtrn2 vceq~vcgt vaese~vaesd vqrdmulh~vqdmulh vmlal~vmlsl""")
GUARD = r"memset\([^;]*?, 0,|wipe|zeroi[sz]e|bzero|memset_s|cleanse|scrub|burn|_clear|clear_|barrier|fence|black_box|volatile|\bdit\b|_dit\b|mxcsr"
WRAP = r"(?:\b\w+::)*\b(?:black_box|\w*barrier\w*|opaque|launder)\s*(?=\((?!\s*\)))"
REFUSES = r"\s*(\{[^{}]*?)?\b(return\b|goto\b|abort\b|exit\b|panic!|Err\(|bail!|[\w:]*fail)"
HASHED = r"((hash|sponge|shake|sha3|prf|kdf|agree|derive)\w*\([^;{}]*(?<!: )(?<!: &\[)&|(\[&\[u8\]; _\]|terms) =\s*)$"
NUMBER = r"(?<![\w.])(0[xX][0-9a-fA-F_]+|0b[01_]+|0o[0-7_]+|\d[\d_]*)(?=([uUlL]*|_?[ui](\d+|size))\b)(?!\.\d)"
TOKEN = r"<<=|>>=|[-+*/%&|^<>=!]=|<<|>>|&&|\|\||\+\+|--|->|=>|[-+*/%&|^<>]"


def nudged(word, steps=(1, -1), octal=False):
    if octal and re.fullmatch(r"0[0-7]+", word):
        return [f"0{int(word, 8) ^ 1:o}"]
    if word[:2] in ("0b", "0o"):
        return [str(int(word, 0) ^ 1)]
    value = int(word.replace("_", ""), 16 if word[:2].lower() == "0x" else 10)
    others = [value + step for step in steps if value + step >= 0]
    if word[:2].lower() == "0x" and value > 255:
        others = [value ^ 1, value ^ 1 << value.bit_length() - 1]
    return [hex(v) if word[:2].lower() == "0x" else str(v) for v in others]


def close(code, at):
    """The index after the bracket that closes the one at the given index."""
    depth = 0
    for i in range(at, len(code)):
        depth += (code[i] in "([{") - (code[i] in ")]}")
        if depth == 0:
            return i + 1
    return len(code)


def statement(code, at):
    """The index after the semicolon that ends a simple statement, or None for anything else."""
    while at < len(code) and code[at] not in ";})]":
        at = close(code, at) if code[at] in "([{" else at + 1
        if code[at - 1] == "}" and not re.match(r"\s*([;.?,)]|else\b)", code[at:]):
            return None
    return at + 1 if code[at:at + 1] == ";" else None


def items(code, head):
    """(start, end, name) for what the pattern finds, the innermost last."""
    for m in re.finditer(head, code, re.M):
        name = next(g for g in m.groups() if g)
        end = close(code, m.end() - 1) if code[m.end() - 1] in "{[(" else code.find(";", m.end()) + 1
        yield m.end(), end, name


def braces(code, rust):
    """Changes common to C and Rust."""
    for m in re.finditer(r"\b_mm(?:256|512)?_(?:maskz?_)?([a-z\d]+)(?=_\w+(?:::<[^>]*>)?\()|\b(v[a-z]+?\d?)(?=q?(?:_n|_high)?_[usp]\d+\b)", code):
        yield from ((m.start(m.lastindex), m.end(), new, "operator") for new in INTRINSICS[m[m.lastindex]])
    for m in re.finditer(NUMBER, code):
        before, after = code[:m.start()], code[m.end():]
        if rust and re.search(r"; $|<$|\$\w+\.$", before[-8:]) and not re.search(r"\b_mm\w+::<$", before[-40:]) and re.match(r"\w*[\]>]", after):
            continue  # the length in a type
        size = not rust and before[-1:] == "[" and re.search(r"(^|[;{}\n])\s*(\w+\s+)+\**\w+\[([^;(=]*,\s*\w+\[)?$", before[-200:])
        if not rust and re.search(r"[(,]\s*(\w+[\s*]+)+\w+(\[\w*\])*\[(restrict |static )?$", before[-80:]):
            continue  # the size of a parameter
        for new in nudged(m[1], (-1,) if size else (1, -1), not rust):
            yield m.start(1), m.end(1), new, "number"
    for m in re.finditer(r"\b(true|false)\b", code):
        yield m.start(), m.end(), {"true": "false", "false": "true"}[m[0]], "number"
    for m in re.finditer(WRAP, code):
        if not re.search(r"(\w|\*)\s+\*?$", code[:m.start()][-12:]) or re.search(r"\breturn $", code[:m.start()][-8:]):
            yield m.start(), m.end(), "", "guard"
    for m in re.finditer(r"\bif (?!let\b)" if rust else r"\bif\s*(?=\()", code):
        start = end = m.end()
        while rust and code[end:end + 1] not in "{" and code[end:end + 2] != "=>" or code[start:end].endswith("unsafe "):
            end = close(code, end) if code[end] in "([{" else end + 1
        end = end if rust else close(code, start)
        if not re.search(r"\blet\b", code[start:end]) and code[end:end + 2] != "=>":  # cargo-mutants changes match guards
            yes, no = ("true ", "false ") if rust else ("(1)", "(0)")
            yield start, end, no, "check" if re.match(REFUSES, code[end:]) else "condition"
            yield start, end, yes, "condition"
    kept = (r"let (?!_ )|(use|pub|const|static|type|mod|fn|struct|enum|impl|trait|extern|return|unsafe (fn|impl)|e?println)\b" if rust else
            r"(return|goto|case|default|typedef|else|do|if|for|while|switch|(struct|union|enum|const|static|unsigned|register)\b.*|\w+[\s*]+\w+\s*[=;,\[])")
    loops = [] if rust else [(m.end(), close(code, m.end())) for m in re.finditer(r"\bfor\s*(?=\()", code)]
    for m in re.finditer(r"(?:[;{}]|\belse\b|(?P<head>\b(if|for|while)\s*)(?=\())\s*", code):
        at = m.end()
        if m["head"]:
            if rust:
                continue
            at = close(code, at)
            at += len(re.match(r"\s*", code[at:])[0])
        end = statement(code, at)
        if end and re.match(r"[\w(*&\[+-]", code[at]) and not re.match(kept, code[at:end], re.S) and not any(a < at < b for a, b in loops):
            text = code[at:end]
            kind = "guard" if re.search(GUARD + r"|^(__)?asm", text, re.I) else "check" if re.search(r"\?;$|^(assert|ensure)", text) else "delete"
            yield at, end, "" if rust else ";", kind


def operators(code, spaced=False):
    for m in re.finditer(TOKEN, code):
        left, right = code[m.start() - 1:m.start()], code[m.end():m.end() + 1]
        binary = re.search(r"[\w)\]]\s*$", code[:m.start()][-40:]) and left.isspace() == right.isspace() >= spaced
        if binary and not re.search(r"\breturn\s*$", code[:m.start()][-9:]) or m[0] in ("++", "--"):
            for new in OPERATORS[m[0]]:
                yield m.start(), m.end(), new, "operator"
    for m in re.finditer(r"(?<![\w)\]])[!~](?=[\w(*])", code):
        yield m.start(), m.end(), "", "operator"


def definitions(code):
    """The functions, tables, constants and enumerations of C and C++."""
    start = at = 0
    flat = list(code)  # with the contents of parentheses and template heads blanked
    while m := re.compile(r"[({;}]|\btemplate\s*<[^{;]*?>\s").search(code, at):
        at = m.end()
        if m[0][0] in "(t":
            at = close(code, m.start()) if m[0] == "(" else at
            flat[m.start() + 1:at - 1] = " " * (at - m.start() - 2)
            continue
        head = "".join(flat[start:m.start()])
        data = re.search(r"(\w+)\s*(\[[^=]*\])?\s*=", head)
        function = re.search(r"(\w+)\s*(\(\s*\))?\s*\(\s*\)[\w\s]*$", head)
        if m[0] == "{" and (data or function or re.search(r"\benum\b", head)):
            at = close(code, m.start())
        if data:
            yield start + data.end(), at, data[1], m[0] != "{" or ";" in code[m.start():at]
        elif at > m.end():
            name = function and code[start + function.start(1):start + max(function.end(1), function.end(2))]
            yield m.start(), at, name or "enum", True
        start = at


def c(text):
    code, macros = blank(text, ".c", True), []
    wipe = lambda m: re.sub(r"[^\n]", " ", m[0])
    for m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+(\w+)(\([^)]*\))?((?:\\\n|[^\n])*)", code, re.M):
        macros.append((m.start(3), m.end(3), m[1], True))
    code = re.sub(r"^[ \t]*#[ \t]*define[ \t]+\w+(\([^)]*\))?", lambda m: wipe(m)[:-1] + ";", code, flags=re.M)
    code = re.sub(r"^[ \t]*#(?:\\\n|[^\n])*|\\(?=\n)|\b(_Static_assert|static_assert|assert|__attribute__)\s*\([^\n]*?\)(?=\s*[;\w{\n])",
                  wipe, code, flags=re.M)
    outside = list(code)
    for a, b, _, _ in macros:
        outside[a:b] = " " * (b - a)
    found = [*definitions("".join(outside)), *macros]
    changes = [*braces(code, False), *operators(code)]
    changes += [(m.start(), m.end(), new, "type") for m in re.finditer(r"\b\w+_t\b", code) for new in TYPES[m[0]]]
    for m in re.finditer(r"(?<=[;{})])\s+([A-Z][A-Z\d_]+)(?=\()", code):  # a macro that is a statement without a semicolon
        end = close(code, m.end())
        if re.match(r"\s+[\w}]|[ \t]*\n\s*(;|$)", code[end:end + 400]):
            changes.append((m.start(1), end, ";", "guard" if re.search(GUARD, m[1], re.I) else "delete"))
    changes += [(m.start(), m.end(), "", "guard") for m in re.finditer(r"(?<!asm )(?<!asm__ )\bvolatile\b", code)]
    return [c for c in changes if not any(c[0] < b < c[1] for _, b, _, _ in macros)], found


def executable(text, leave):
    """Rust with spaces for attributes, for test code, and for the items and macros that the pattern names."""
    code, at = list(blank(text, ".rs", True)), 0
    plain = "".join(code)
    while m := re.compile(rf"#!?\[|\b(debug_assert\w*|{leave})!\s*[(\[{{]").search(plain, at):
        at = close(plain, m.end() - 1)
        if re.compile(rf"#!?\[(test\b|cfg\((all\((?:(?!not\()[^)])*)?\b(test|kani|miri)\b|{leave})").match(text, m.start()):
            ends = "{;}" if re.compile(r"[^;{(,]*\b(fn|impl|struct|enum|trait|type)\b").match(plain, at) else "{;},"
            while at < len(plain) and (plain[at] not in ends or m[0] == "#!["):
                at = close(plain, at) if plain[at] in "([" else at + 1
            at = close(plain, at) if plain[at:at + 1] == "{" else at + (plain[at:at + 1] != "}")
        code[m.start():at] = re.sub(r"[^\n]", " ", plain[m.start():at])
    return "".join(code)


def drops(code):
    """A part left out of a hashed or joined list, of a chain of hash inputs, or of a sum of field elements,
    on which the operators of cargo-mutants do not build."""
    for m in re.finditer(r"(?<![\w)\]!#])\[", code):
        end = close(code, m.start())
        cuts, at = [m.start()], m.end()
        while at < end - 1:
            cuts += [at] * (code[at] == ",")
            at = close(code, at) if code[at] in "([{" else at + 1
        if re.search(HASHED, code[:m.start()][-80:]) or len(cuts) > 1 and re.match(r"\s*\.concat\(\)", code[end:]):
            for left, right in zip(cuts, [*cuts[1:], end - 1]):
                if code[left + 1:right].strip():  # the first part often gives the list its type
                    yield left + 1, min(right + 1, end - 1), "&[][..]," * code[:right].endswith("..]"), "drop"
    for m in re.finditer(r"(?<=\))\s*\.(absorb|chain_update)\(", code):
        yield m.start(), close(code, m.end() - 1), "", "drop"
    for m in re.finditer(r"(?<=[\w)\]])(?<![0-9A-Z]) \* (?![0-9A-Z]|\w+\.(len|rows|lanes|stride)\b)| \^= ", code):
        yield m.start(), m.end(), " ^ " if "*" in m[0] else " = ", "operator"
    for m in re.finditer(r"\s\^ ", code):
        end, first, depth = m.end(), m.start(), 0
        while code[end] not in ",;)]}{^=":
            end = close(code, end) if code[end] in "([" else end + 1
        end -= code[end] in "^={"
        yield m.start(), end, "", "drop"
        while depth or code[first - 1] not in ",;([{|^=>":
            first, depth = first - 1, depth + (code[first - 1] in ")]}") - (code[first - 1] in "([{")
        if code[first - 1] != "^" or code[first] == "=":
            yield first, end, f" ({code[m.end():end].strip()}).clone()", "drop"


def rust(text, leave):
    """What cargo-mutants leaves out: constants, statements, conditions, and operators in macros and unsafe functions."""
    code = executable(text, leave)
    changes = [(m.start(), m.end(), "", "guard") for m in re.finditer(r"(?<=[(,]) ?\bZeroizeOnDrop\b,?(?=[^;{]*\)\])", blank(text, ".rs", True))]
    found = [*items(code, r"\bfn (\w+)(?:[^;{]|;(?=[^;{}\[]*\])|\{(?=[^{}]*\}:))*\{|\bmacro_rules! (\w+) \{|(?<![<,] )(?<!<)\b(?:const|static) (\w+): [^=\n]*= ?(?:LazyLock::new)?[\[({]?")]
    changes += [*braces(code, True), *drops(code)]
    changes += [(m.start(), m.end(), new, "operator") for m in re.finditer(r"(?<=[.:])\w+(?=\()", code) for new in CALLS[m[0]]]
    for m in re.finditer(r"(?:\b\w+::)*\bguard\w*(?=\(\|\|)", code):  # a call without the function that clears after it
        changes.append((m.start(), close(code, m.end()), text[m.end():close(code, m.end())] + "()", "guard"))
    changes += [(m.start(), m.end(), "write", "guard") for m in re.finditer(r"\bwrite_volatile\b", code)]
    for m in re.finditer(r"\bunsafe (extern \S+ )?fn (?:[^;{]|;(?=[^;{}\[]*\]))*\{|\b(?!e?print|format|write|panic|unreachable)\w+!( \w+)? ?[({\[]", code):
        changes += [(m.end() + a, m.end() + b, new, kind) for a, b, new, kind in operators(code[m.end():close(code, m.end() - 1)], True)]
    for m in re.finditer(r"[;{}]\s*([\w.:]*(zeroize|wipe)\w*\([^;{}]*\))(?=\s*\})", code):  # as the last expression of a block
        changes.append((m.start(1), m.end(1), "", "guard"))
    for m in re.finditer(r"\basm!\(", code):
        lines = re.compile(r'"_+",').finditer(code, m.end(), close(code, m.end() - 1))
        changes += [(line.start(), line.end(), '"",', "delete") for line in lines]
    return changes, [(a, b, name, not name.isupper()) for a, b, name in found]


OPCODES = pairs("""add~sub adc→add sbb→sub and~or xor→or shr~sar shr~shl rol~ror inc~dec cmp→test andn→and adcx~adox
    jne~je jae~ja jb~jbe jnc~jc jnz~jz jl~jle jg~jge cmovae~cmova cmovb~cmovbe cmovc~cmovnc cmove~cmovne cmovz~cmovnz setc~setnc sete~setne
    jb~jae jbe~ja setb~setbe seta~setae setb~setae cmovb~cmovae movzx~movsx imul→add neg~not
    vpaddb~vpsubb vpaddw~vpsubw vpaddd~vpsubd vpaddq~vpsubq vpaddb→vpaddw vpaddw→vpaddd vpaddd→vpaddq vpsubusb→vpsubb
    vpmulhw~vpmulhuw vpmulhw~vpmullw vpmulhrsw→vpmulhw vpmuldq~vpmuludq vpmaddwd→vpmullw vpmadd52luq~vpmadd52huq
    vpdpwssd→vpdpwssds vpsrlw~vpsraw vpsrld~vpsrad vpsllw~vpsrlw vpslld~vpsrld vpsllq~vpsrlq vpsllvd~vpsrlvd vpsllvq~vpsrlvq
    vpand~vpor vpxor→vpor vpandn→vpand vpandd~vpord vpandq~vporq vpxord→vpord vpxorq→vporq vprolq~vprorq vprolvq~vprorvq vprold~vprord
    vpminud~vpmaxud vpminud→vpminsd vpminuw→vpminsw vpmaxuw→vpmaxsw vpminub~vpmaxub vpunpcklqdq~vpunpckhqdq vpunpckldq~vpunpckhdq
    vpunpcklwd~vpunpckhwd vpunpcklbw~vpunpckhbw vpackuswb~vpacksswb vpackusdw~vpackssdw vpmovsxbd~vpmovzxbd vpmovzxwd~vpmovsxwd
    vpmovzxbw~vpmovsxbw vpcmpd~vpcmpud vpcmpw~vpcmpuw vpcmpgtd→vpcmpeqd vpcmpgtw→vpcmpeqw vpcmpgtb→vpcmpeqb vmovshdup~vmovsldup
    vptestmd~vptestnmd vptestmb~vptestnmb korw~kandw vpbroadcastd~vpbroadcastq vpbroadcastd~vpbroadcastw vpermi2w~vpermt2w
    vmovq~vmovd vaesenc~vaesenclast aesenc~aesenclast pxor→por
    eor→orr and~orr bic→and eon→eor orn→orr subs~adds adcs~sbcs adc~sbc mul~umulh madd~msub mla~mls lsr~lsl lsr~asr ror→lsr
    sqrdmulh~sqdmulh smlal~smlsl smlal2~smlsl2 umlsl~umlal umlsl2~umlal2 smull~umull smull2~umull2 sdot~udot pmull~pmull2
    uzp1~uzp2 zip1~zip2 trn1~trn2 ushr~sshr ushr~shl usra~ssra ssra~srsra urshr→ushr sri~sli umin~umax umin→smin umax→smax
    rshrn~shrn rshrn2~shrn2 cmhi~cmhs cmhi→cmgt cmge~cmgt cmeq→cmtst sxtl~uxtl sxtl2~uxtl2 ssubw~saddw usubw→ssubw uaddw→saddw
    uaddl→saddl ssubl~saddl bit~bif uqsub→sub eor3~bcax abs→neg ushl~sshl ushll~sshll aese~aesd aesmc~aesimc csel→csinv
    b.ne~b.eq b.hs~b.hi b.lo~b.ls b.lt~b.le b.gt~b.ge b.cs~b.cc b.lo~b.hs b.ls~b.hi cbz~cbnz tbz~tbnz
    ldrb~ldrh ldrh→ldr ldrb→ldrsb ldrh→ldrsh strb~strh strh→str udiv→mul""")
CONDITIONS = pairs("eq~ne cs~cc hs~lo hi~ls lo~ls hi~hs lt~ge gt~le mi~pl")
THUMB = pairs("umaal→umlal umlal→umull smlal→smull umull~smull smulwb~smulwt smlawb~smlawt smlabb~smlatb uxtb~uxth ubfx~sbfx uadd8~usub8 uxtab~uxtah mul→add pkhbt~pkhtb")
COMMUTES = (r"vp(add|mul|and[dq]?$|or|xor|min|max|madd(wd|52)|dpw|cmpeq|testn?m|avg)|k(and[bwdq]|x?n?or)|(add|adds|adcs?|and|orr|"
            r"eor3?|eon|mul|umulh|ml[as]|sqr?dmulh|[su]m[ul][als]l?2?|[su]m(in|ax)|cmeq|cmtst|[su]addl2?|[su]dot|pmull2?|xar|[su]add(8|16)|smuad|smlad)$")
CLEARS = r"vzero|[lms]fence|csdb|isb|dsb|msr|ldmxcsr|v?p?xor\w* (\S+), \1\b|eor (\S+), \2, \2$|movi? \S+, #0$|(mov|st[rp]) .*[xw]zr"
RING = dict(zip("ax cx dx bx si di bp al cl dl bl sil dil bpl".split(), "cx dx bx si di bp ax cl dl bl sil dil bpl al".split()))
REGISTERS = r"(?<=%[re])([a-d]x|[sd]i|bp)\b|(?:(?<=%[xyz]mm)|(?<=%[rk])|(?<=\b[xwvqdz]))\d+"
INTEL = r"(?<=\b[re])([a-d]x|[sd]i|bp)\b|\b([a-d]l|[sd]il|bpl)\b|(?:(?<=\b[xyz]mm)|(?<=\b[rk]))\d+"
WIDTHS = ("%z|zmmword", 64), ("%y|ymmword", 32), ("%x|xmmword|[qv]\\d", 16), ("^(ld|st)u?rs?b|byte", 1), ("^(ld|st)u?rs?h|word", 2), ("w|dword", 4)
DATA = r"byte|short|hword|word|long|quad|xword|[248]byte"


def assembly(text):
    code, changes = blank(text, ".S"), []
    intel = ".intel_syntax" in code
    if thumb := re.search(r"\.syntax\s+unified", code):
        code = re.sub(r"@[^\n]*", lambda m: " " * len(m[0]), code)
    labels = [(m.end(), m[1] or m[2]) for m in re.finditer(
        rf"^(?:(?!L\w*[\d_])|(?=\w+:\s*\.(?:{DATA})\b))([A-Za-z_]\w*):|^\s*(?:\.macro|[A-Z_]+(?![^\n]*,)) (\w+)", code, re.M)]
    for m in re.finditer(r"^[ \t]*(?:[\w.$]+:[ \t]*)?(?=\S)(?P<at>)(?:\{\w+\} )?(?P<op>\.?\d?[a-z][\w.]*+(?!:|\S*:[ \t]*$|\()|(?<=[ \t])[A-Z_]+(?= \w+,))[ \t]*(?P<rest>[^\n;]*?)[ \t]*$", code, re.M):
        op, rest, at, end = m["op"], m["rest"], m.start("rest"), m.end("rest")
        if op[0] == ".":
            if re.fullmatch(DATA + "|inst", op[1:]):
                changes += [(at + n.start(), at + n.end(), new, "number") for n in re.finditer(NUMBER, rest) for new in nudged(n[0])]
            changes += [(m.start("at"), end, "", "guard")] * (op == ".inst")
            continue
        if re.match(r"nop|endbr64|bti|hint #3[2468]|prefetch|prfm", f"{op} {rest}"):
            continue
        att = not intel and ("%" in rest or op[0] == "j")
        if thumb:
            op = re.sub(r"\.[wn]$", "", op)
            op = op[:-1] if op[-1] == "s" and not OPCODES[op] and not CONDITIONS[op[1:]] else op
        changes.append((m.start("at"), end, "", "guard" if re.match(CLEARS, f"{op} {rest}") else "delete"))
        changes += [(at + z.start(), at + z.end(), "", "delete") for z in re.finditer(r"\{z\}", rest)]
        stem = op[:-1] if att and not OPCODES[op] + OPCODES["v" + op] and op[-1] in "qlwb" else op
        others = thumb and (THUMB[stem] or ["b" + new for new in CONDITIONS[stem[1:]] if stem[0] == "b"]) or OPCODES[stem] or [new[1:] for new in OPCODES["v" + stem] if stem[0] == "p"]
        changes += [(m.start("op"), m.start("op") + len(stem), new, "opcode") for new in others]
        parts = [p.strip() for p in re.findall(r"(?:\([^)]*\)|\[[^\]]*\]|\{[^}]*\}|[^,])+", rest)]
        changes += [(end - 2, end, new, "opcode") for new in CONDITIONS[parts[-1] if parts else ""]]
        plain = [i for i, p in enumerate(parts) if re.fullmatch(r"%?[a-z]+\d*[dwb]?(\.\w+)?", p)]
        plain = plain[-3:-1] if att and len(parts) > 2 else plain[1:3] if len(parts) > 2 else plain
        if len(plain) == 2 and parts[plain[0]] != parts[plain[1]] and not (len(parts) > 2 and re.match(COMMUTES, op)):
            i, j = plain
            parts[i], parts[j] = parts[j], parts[i]
            changes.append((at, end, ", ".join(parts), "swap"))
        for r in re.finditer(INTEL if intel else r"(?<=\b[rsd])\d+" if thumb else REGISTERS, rest):
            changes.append((at + r.start(), at + r.end(), RING.get(r[0]) or str(int(r[0]) ^ 1), "register"))
        width = next((w for p, w in WIDTHS if re.search(rf"(^|[ {{])({p})", f"{op} {rest}")), 4 if thumb else 8)
        for n in re.finditer(r"(?<![\w.%])([$#\[]?)(-?(?:0x[0-9a-fA-F]+|\d+))\b([(*]?)", rest):
            address = n[3] == "(" or re.match("v?(ld|st)", op) and n[1] == "#" or intel and "ptr [" in rest[:n.start(2)] and "]" in rest[n.end():]
            value, step = int(n[2], 0), width if address else 1
            others = (value * 2, value // 2) if n[3] == "*" else (value + step, value - step)
            changes += [(at + n.start(2), at + n.end(2), str(v), "number") for v in others]
    ends = [a for a, _ in labels[1:]] + [len(code)]
    return changes, [(a, b, name, not re.match(rf"\s*\.({DATA})", code[a:])) for (a, name), b in zip(labels, ends)]


def python(text):
    tree, changes, found = ast.parse(text), [], []
    lines = re.findall(r"[^\n]*\n?", text)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))
    place = lambda line, column: starts[line - 1] + len(lines[line - 1].encode()[:column].decode())
    span = lambda n: (place(n.lineno, n.col_offset), place(n.end_lineno, n.end_col_offset))
    words = pairs("and~or") | {"in": ["not in"], "not in": ["in"], "is": ["is not"], "is not": ["is"]}

    def between(left, right):
        a, b = span(left)[1], span(right)[0]
        if m := re.search(r"[-+*/%&|^<>=!]+|\b(and|or|not in|in|is not|is)\b", text[a:b]):
            changes.extend((a + m.start(), a + m.end(), new, "operator") for new in words.get(m[0]) or OPERATORS[m[0]])

    skipped = {id(n) for top in ast.walk(tree) if isinstance(top, ast.JoinedStr) or
               isinstance(top, ast.If) and "__name__" in ast.unparse(top.test) for n in ast.walk(top)}
    for n in ast.walk(tree):
        if id(n) in skipped:
            continue
        match n:
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                found.append((span(n.body[0])[0], span(n)[1], n.name, True))
            case ast.Constant(value=bool()):
                changes.append((*span(n), str(not n.value), "number"))
            case ast.Constant(value=int()):
                word = text[slice(*span(n))]
                changes += [(*span(n), new, "number") for new in nudged(word if word[:2] == "0x" else str(n.value))]
            case ast.Constant(value=float() as x):
                changes += [(*span(n), repr(new), "number") for new in ((x * 2, x / 2) if x else (1.0,))]
            case ast.Constant(value=str() as s) if re.fullmatch(r"\d*\.\d+(e-?\d+)?|\d+/\d+", s):
                changes.append((*span(n), repr("1" + s), "number"))
            case ast.BinOp():
                between(n.left, n.right)
            case ast.AugAssign():
                between(n.target, n.value)
            case ast.Compare():
                [between(a, b) for a, b in zip([n.left, *n.comparators], n.comparators)]
            case ast.BoolOp():
                [between(a, b) for a, b in zip(n.values, n.values[1:])]
            case ast.UnaryOp():
                changes.append((span(n)[0], span(n.operand)[0], "(" * text.count("(", span(n)[0], span(n.operand)[0]), "operator"))
            case ast.While():
                changes.append((*span(n.test), "False", "condition"))
            case ast.If() | ast.IfExp():
                refuses = isinstance(n, ast.If) and isinstance(n.body[-1], (ast.Raise, ast.Return))
                changes += [(*span(n.test), "False", "check" if refuses else "condition"), (*span(n.test), "True", "condition")]
        if isinstance(n, (ast.Assert, ast.AugAssign, ast.Break, ast.Continue)) or isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) \
                or isinstance(n, ast.Assign) and isinstance(n.targets[0], (ast.Subscript, ast.Attribute)):
            source = text[slice(*span(n))]
            if not source.startswith("print("):
                changes.append((*span(n), "pass", "check" if isinstance(n, ast.Assert) else "guard" if re.search(GUARD, source) else "delete"))
    found += [(*span(n), n.targets[0].id, False) for n in tree.body if isinstance(n, ast.Assign)
              and isinstance(n.targets[0], ast.Name) and isinstance(n.value, (ast.List, ast.Tuple, ast.Dict, ast.Set))]
    return changes, sorted(found)


LANGUAGES = {".c": c, ".h": c, ".cc": c, ".cpp": c, ".inc": c, ".rs": rust, ".s": assembly, ".S": assembly, ".py": python}


def sites(path, text, leave="^$"):
    language = LANGUAGES[Path(path).suffix]
    changes, found = rust(text, leave) if language is rust else language(text)
    for start, end, new, kind in sorted(set(changes)):
        inside = [(name, function) for a, b, name, function in found if a <= start < b]
        name, function = inside[-1] if inside else ("", True)
        if kind == "delete" and re.search(GUARD + "|^drop$", name):
            kind = "guard"
        if inside or kind not in ("delete", "type"):
            yield start, end, new, kind, name, not function

#!/usr/bin/env python3
"""float.py FILE... [--data REGEX] [--accept FILE]: the functions that compute in floating point, read from machine code (x86-64, AArch64; ELF).
Exit status 1 on a function that FILE does not accept."""
import argparse, collections, os, re, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from listing import Code, cc, linked, out, tool

X86 = (r"v?(add|sub|mul|div|sqrt|min|max|minmax|rcp\w*|rsqrt\w*|round|rndscale|reduce|scalef|getexp|getmant|range|fixupimm|fpclass|exp2|frcz"
       r"|fc?mulc|fc?maddc|dp\w*|h(add|sub)|addsub|cmp\w*|u?comx?i?|4?fn?m(add|sub)\w*)([ps][dsh]|bf16)[xyz]?|v?cvt\w+|vbcstne\w+|pf\w+|pi2f\w|tt?(dp|cmm|cvt|mmul|conj)\w*(ps|ph\w?|bf16\w?|fp16)"
       r"|f(?!ldz$|free|n?init$|n?clex$|incstp|decstp|nop|wait|xsave|xrstor|n?save|rstor|n?st(cw|sw|env)|ld(cw|env)|emms|xch)\w+")
ARM = r"f(?!mov$|csel$|dup$|cpy$|abs$|neg$)\w+|[su]cvtf\w*|bf(?![icm]$|xil$)\w+|(ld|st)b?f(add|max|min)\w*"
SOFT = (r"__((add|sub|mul|div|neg|cmp|eq|ne|ge|gt|le|lt|unord|powi)[hsdtxb][fc][23]|(extend|trunc)[hsdtxb]f[hsdtxb]f2|fix(uns)?[hsdtxb]f[sdt]i"
        r"|float(un)?[sdt]i[hsdtxb]f|(bid|dpd)\w+)|(__)?(strto|wcsto)(l?d|f\d*x?)(_l)?|atof|difftime|[de]rand48(_r)?")

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("files", nargs="+", help="programs and shared libraries; objects, archives and assembly are linked together first")
ap.add_argument("--data", default="^$", help="regular expression on the names of tables in executable sections")
ap.add_argument("--accept", help="one regular expression a line, searched in 'function: instructions'")
a = ap.parse_args()
accepted = [r for l in open(a.accept or os.devnull) if (r := l.split("#")[0].strip())]
libraries = [out(*cc, "-print-file-name=" + x).strip() for x in ("libm.so.6", "libmvec.so.1", "libquadmath.so.0")]
MATH = {x for l in libraries if os.path.exists(l) for x in re.findall(r"FUNC .* \d+ (\w+)", out(tool("readelf"), "--dyn-syms", "-W", l))}
assert "exp" in MATH, "no libm"


def read(path):
    """The number of instructions, and {(function, address): what it uses}."""
    code, found = Code(path, a.data), collections.defaultdict(set)
    called = {x for x in re.findall(r" UND (\w+)", code.table) if x in MATH or re.fullmatch(SOFT, x)}
    for at, text in code.text.items():
        op, named, start = text.split()[0], re.search(r"<(\w+)(@\S*)?>", text), code.start(at)
        key = code.symbols[start], start
        if re.fullmatch(ARM if code.arm else X86, op) and not re.fullmatch(r"fstp +st\(\d\)", text.strip()):
            found[key].add(op)
        elif re.search(r"^\.inst|[({]bad[)}]", text):
            found[key].add("unknown")
        elif named and named[1] in called and not key[0].startswith(".plt"):
            found[key].add(named[1] + "()")
        elif at == start and re.fullmatch(SOFT, key[0]):
            found[key].add("software")
    for kind, name in re.findall(r"R_\w+?_(GLOB_DAT|ABS64|64) +\w+ (\w+)", code.table):  # addresses whose users the listing does not name
        if name in called and (code.arm or kind != "GLOB_DAT"):
            found["imported", 0].add(name + "()")
    return len(code.text), found


with tempfile.TemporaryDirectory() as tmp:
    total = bad = good = 0
    for f in linked(a.files, tmp):
        n, found = read(f)
        total += n
        for (name, _), used in sorted(found.items()):
            line = f"{name}: {' '.join(sorted(used))}"
            ok = any(re.search(r, line) for r in accepted)
            good, bad = good + ok, bad + (not ok)
            print("accepted" if ok else "FAIL    ", line)
print(f"{total} instructions, {bad} functions with floating point, {good} more accepted")
sys.exit(bad > 0 or not total)

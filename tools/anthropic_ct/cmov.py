#!/usr/bin/env python3
"""cmov.py FILE... [--data REGEX] [--accept FILE]: the conditional moves from memory in machine code (x86-64; ELF).
Exit status 1 on a function that FILE does not accept."""
import argparse, collections, os, re, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from listing import Code, linked

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("files", nargs="+", help="programs and shared libraries; objects, archives and assembly are linked together first")
ap.add_argument("--data", default="^$", help="regular expression on the names of tables in executable sections")
ap.add_argument("--accept", help="one regular expression a line, searched in the name of the function")
a = ap.parse_args()
accepted = [r for l in open(a.accept or os.devnull) if (r := l.split("#")[0].strip())]

total = bad = good = 0
with tempfile.TemporaryDirectory() as tmp:
    for f in linked(a.files, tmp):
        code, found = Code(f, a.data), collections.defaultdict(list)
        assert not code.arm, f + ": not x86-64"
        total += len(code.text)
        for at, text in sorted(code.text.items()):
            if re.match(r"(cf)?cmov\w+ .*PTR|\(bad\)", text):
                found[code.symbols[code.start(at)], code.start(at)].append(f"{at:#x} {' '.join(text.split('#')[0].split())}")
        for (name, _), moves in sorted(found.items()):
            ok = any(re.search(r, name) for r in accepted)
            good, bad = good + ok * len(moves), bad + (not ok) * len(moves)
            print("accepted" if ok else "FAIL    ", name + ":", "; ".join(moves))
print(f"{total} instructions, {bad} conditional moves from memory, {good} more accepted")
sys.exit(bad > 0 or not total)

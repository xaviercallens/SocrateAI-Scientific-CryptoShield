"""The instructions of a linked ELF file (x86-64, AArch64), by the binutils of $CC."""
import bisect, os, re, subprocess, sys, tempfile

PREFIX = r"((notrack|bnd|lock|rep\w*|data16|addr32|[cdefgs]s|rex\S*|\{[^}]*\}) +)*"
cc = os.environ.get("CC", "cc").split()
out = lambda *c: subprocess.run(c, check=True, capture_output=True, text=True).stdout
tool = lambda name: out(*cc, "-print-prog-name=" + name).strip()


def listing(path, *options):
    """{address: [text, address of the next instruction]}"""
    code, last = {}, None
    for l in out(tool("objdump"), "-d", "-z", "--no-show-raw-insn", *options, path).split("\n"):
        if m := re.match(r" *([0-9a-f]+):\s+(.*)", l):
            at = int(m[1], 16)
            code[at] = [re.sub("^" + PREFIX, "", m[2]) or "nop", None]
            if last is not None:
                code[last][1] = at
            last = at
    return code


def linked(files, tmp):
    """The files, with objects, archives and assembly linked into one library in tmp."""
    whole = [f for f in files if not re.search(r"\.(o|a|rlib|s|S)$", f)]
    if parts := [f for f in files if f not in whole]:
        assert not any(b".gnu.lto_" in open(f, "rb").read() for f in parts), "link objects for LTO first"
        out(*cc, "-shared", "-nostdlib", "-o", tmp + "/all.so", "-Wl,--whole-archive,-Bsymbolic,--unresolved-symbols=ignore-all", *parts)
        whole.append(tmp + "/all.so")
    return whole


class Code:
    """text: {address: instruction}. All executable sections are read, but for data within functions (AArch64) and for the symbols
    that data names. Direct branches are followed from what is read; this reaches code among such data."""

    def __init__(self, path, data="^$"):
        self.table = out(tool("readelf"), "-hSsrW", "-C", path)
        self.arm = bool(re.search(r"Machine: +AArch64", self.table))
        if "'.symtab'" not in self.table:
            sys.exit(path + ": stripped")
        options, size = ["-Mintel"] * (not self.arm), {}
        self.symbols = {0: "?"} | {int(m[2], 16): m[1] for m in re.finditer(r"\] (\S+) +\S+ +(\w+) \w+ \w+ \w+ +\w*A", self.table)}
        for m in re.finditer(r"(?m)^ *\d+: (\w+) +(\w+) (FUNC|IFUNC|NOTYPE|OBJECT) +\S+ +\S+ +(\[\w+\] +)?\d+ ([^$\n].*)", self.table):
            at = int(m[1], 16)
            if "FUNC" in m[3]:
                size[at] = int(m[2], 0)
            if "FUNC" in m[3] or at not in size:
                self.symbols[at] = m[5]
        self.starts, starts, code = sorted(self.symbols), sorted(size), listing(path, *options)
        marked = {x for x in code if re.match(r"\.(word|short|byte)", code[x][0])}
        if self.arm:  # without the marks that set data apart
            with tempfile.NamedTemporaryFile() as bare:
                out(tool("objcopy"), "-w", "-N", "$d*", "-N", "$x*", path, bare.name)
                code = listing(bare.name)
        inside = lambda x: (i := bisect.bisect(starts, x)) and x < starts[i - 1] + size[starts[i - 1]]
        table = lambda x: re.search(data, self.symbols[self.start(x)])
        listed = {x for x in code if (x not in marked if inside(x) else not table(x))}
        todo, self.text, followed = [(x, False) for x in listed] + [(x, True) for x in starts], {}, set()
        while todo:
            at, follow = todo.pop()
            if at not in code:  # the listing was out of step
                code = listing(path, *options, f"--start-address={at}", f"--stop-address={at + 4096}") | code
                code.setdefault(at, ["(bad)", None])
            text, after = code[at]
            self.text[at] = text
            to = re.match(r"(call|j\w+|loop\w*|xbegin|bl?|bc?\.\w+|[ct]b\w+)\s+(?:\S+, +)*(?:0x)?([0-9a-f]+)( <|$)", text)
            ends = re.match(r"(i?ret\w*|jmp|ud2|int3|hlt|b|br\w*|udf|\.\w+|\(bad\))(\s|$)", text)
            ends = ends or not follow or inside(at) and after and not inside(after)
            for x in {to and int(to[2], 16), not ends and after} - followed - {None, False}:
                followed.add(x)
                todo.append((x, True))

    def start(self, at):
        return self.starts[bisect.bisect(self.starts, at) - 1]

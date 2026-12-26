#!/usr/bin/env python3
"""Stored runs, tied to the files they were made from.

    record.py hash PATH...                     the hash of these files and folders
    record.py write KIND OUT VERDICT PATH...   the record OUT, with its body from standard input
    record.py join OUT PART...                 records of check.sh on the same files, made on several machines
    record.py check [NAME...]                  every record under results/, and results/NAME.txt for each NAME

A record is a head of "key: value" lines, an empty line, the body, and the verdict. The check fails
if a record is missing, if its verdict is not PASS, or if its files no longer have its hash. Records
of check.sh itself fail only if they are named. Paths are relative to the note,
and !PATTERN leaves files out.
"""
import fnmatch, hashlib, io, os, platform, re, shutil, subprocess, sys, tempfile, tokenize
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent
BUILT = {".lake", "target", "venv", "__pycache__"}
TEXT = (".md", ".pdf", ".png", ".svg", ".tex", ".bib")
STRING = r'''"(?:\\.|[^"\\])*"|'(?:\\.[^'\n]{0,8}|[^'\\\n])\''''
COMMENT = {
    ".c .h .inc .cc .cpp": r"//[^\n]*|/\*.*?\*/",
    ".rs": r"//[^\n]*|/\*.*?\*/",
    ".s .S": r"//[^\n]*|/\*.*?\*/|(?:(?<=[^,\[\s])[ \t]+|(?<=\n)[ \t]*)# (?![-\d]|define|include|if|el|endif|undef)[^\n]*",
    ".lean": r"--[^\n]*|/-.*?-/",
}
RAW = r'''|\b[bc]?r(#*)".*?"\1'''
# Files whose comments a tool reads, or that the patterns above could misread, count as they are.
READ = {
    ".c .h .inc .cc .cpp": r'/[/*]@|R"\S*\(|//[^\n]*\\\s*\n|#\s*if 0',
    ".rs": r"//[/!] *(```|~~~)|//[/!] {5,}\S|/\*[*!]",
    ".s .S": r"//go:|#[ \t]{2,}[a-z]|# (error|pragma)|(lsl|lsr|asr|ror) +# ",
    ".lean": r"""#guard_msgs|\br#*"|!"[^"\n]*\{[^}"\n]*"|' '"'""",
}


def blank(text, suffix, strings=False, mark=False):
    """The text with spaces for its comments, and for the contents of strings if asked. Offsets stay.
    With mark, a comment becomes the byte 0 instead (2 if it seems nested), and a line end in a string the byte 1."""
    space = lambda s, c=" ": re.sub(r"[^\n]", c, s)
    if suffix == ".py":
        starts = [0, *(m.end() for m in re.finditer("\n", text))]
        out = list(text)
        for t in tokenize.generate_tokens(io.StringIO(text).readline):
            if t.type == tokenize.COMMENT:
                at = starts[t.start[0] - 1] + t.start[1]
                out[at:at + len(t.string)] = " " * len(t.string)
        return "".join(out)
    comment = next((p for names, p in COMMENT.items() if suffix in names.split()), None)
    if comment is None:
        return text
    if suffix in (".s", ".S") and ".intel_syntax" in text:
        comment = comment.replace(r"[-\d]|", "")  # no number begins with # here
    def change(m):
        if mark:
            nested = m[0][:2] in ("/*", "/-") and m[0][:2] in m[0][2:]
            return m[0].replace("\n", "\1") if m["comment"] is None else "\2" if nested else "\0"
        if m["comment"] is not None:
            return space(m[0])
        return m[0][0] + space(m[0][1:-1], "_") + m[0][-1] if strings else m[0]
    return re.sub(f"{STRING}{RAW * (suffix == '.rs')}|(?P<comment>{comment})", change, text, flags=re.S)


def code(path):
    """What of a file can change a run: its bytes, less comments and empty lines where the language is known."""
    data = path.read_bytes()
    try:
        if path.suffix == ".py":
            lines = data.decode().split("\n")
            for t in tokenize.generate_tokens(io.StringIO(data.decode()).readline):
                if t.type == tokenize.COMMENT and t.start[0] > 1 + bool(re.search("coding[:=]", t.string)):
                    lines[t.start[0] - 1] = lines[t.start[0] - 1][:t.start[1]].rstrip()
                elif t.type == tokenize.NL and not lines[t.start[0] - 1].strip():
                    lines[t.start[0] - 1] = None
            return "\n".join(line for line in lines if line is not None).rstrip("\n").encode()
        text = data.decode()
    except (UnicodeDecodeError, tokenize.TokenError, SyntaxError):
        return data
    if re.search(next((p for names, p in READ.items() if path.suffix in names.split()), ""), text):
        return data
    if "\2" in (text := blank(text, path.suffix, mark=True)):
        return data
    text = re.sub("[ \t]*\0[ \t]*", " ", text)
    return re.sub(r"(?<!\\)\n\s*\n", "\n", re.sub(r"[ \t]+\n", "\n", f"\n{text}\n")).encode()


def files(paths, root="."):
    """The files at or under the paths, less those that the note's .gitignore files exclude, in a clone or a copy alike."""
    found = set()
    for name in (p for p in paths if p[0] != "!"):
        path = Path(root, name)
        if not path.exists():
            sys.exit(f"record.py: {name} does not exist")
        if path.is_file():
            found.add(name)
            continue
        top = next((p for p in [path.resolve(), *path.resolve().parents] if p.parent.name == "notes"), path.resolve())
        with tempfile.TemporaryDirectory() as empty:
            subprocess.run(["git", "init", "-q", "--bare", "--template=", empty], check=True)
            inside = subprocess.check_output(["git", f"--git-dir={empty}", f"--work-tree={top}", "ls-files", "-zo",
                                              "--exclude-per-directory=.gitignore"], cwd=path, text=True).split("\0")
        inside = [os.path.normpath(os.path.join(name, f)) for f in inside if f and not BUILT & set(Path(f).parts)]
        if odd := [f for f in inside if not Path(root, f).is_file()] or [name] * (not inside):
            sys.exit(f"record.py: {odd[0]} is empty, ignored, a link to a folder or a repository of its own")
        found.update(inside)
    return sorted(f for f in found if not any(p[0] == "!" and fnmatch.fnmatchcase(f, p[1:]) for p in paths))


def copy(paths, root):
    """Copies the files to root/notes/NOTE and beside it, and gives that folder."""
    folder = root / "notes" / Path.cwd().name
    for name in files(paths):
        target = Path(os.path.normpath(folder / name))
        assert target.is_relative_to(root), name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(name, target)
    if not (root / "tools").exists():
        (root / "tools").symlink_to(TOOLS)
    return folder


KNOWN = {}  # the hashes of files, since records share files


def hashed(path):
    return hashlib.sha256(code(path)).hexdigest()


def digest(paths, root=".", leave=lambda name: False):
    """A hash of the files. Text, figures and results/ count only where the paths name them."""
    named = lambda n: n in paths or any(p.startswith("results") and n.startswith(p) for p in paths)
    names = [n for n in files(paths, root) if (named(n) or not (n.endswith(TEXT) or Path(n).parts[0] == "results")) and not leave(n)]
    if not names:
        sys.exit(f"record.py: no files in {' '.join(paths)}")
    keys = [(path := Path(root, n), (stat := path.stat()).st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns) for n in names]
    if new := [key for key in keys if key not in KNOWN]:
        with ProcessPoolExecutor() as pool:
            KNOWN.update(zip(new, pool.map(hashed, [path for path, *_ in new], chunksize=16)))
    lines = [f"{n}\0{KNOWN[key]}\n" for n, key in zip(names, keys)]
    return hashlib.sha256("".join(lines).encode()).hexdigest()[:16]


def machine():
    info = Path("/proc/cpuinfo").read_text() if Path("/proc/cpuinfo").exists() else ""
    model = re.search(r"^model name\s*: (.*)", info, re.M) or re.search(r"^(CPU part\s*: .*)", info, re.M)
    return f"{platform.machine()}, {' '.join(model[1].split()) if model else platform.processor()}, {os.cpu_count()} cores"


def version(*command):
    try:
        out = subprocess.run([*command, "--version"], capture_output=True, text=True)
    except FileNotFoundError:
        return "absent"
    return re.sub(r" \(.*?\)", "", (out.stdout + out.stderr).strip().split("\n")[0]) if out.returncode == 0 else "absent"


def setting():
    return {"tools": digest(["."], TOOLS), "machine": machine(), "versions": "; ".join(version(t) for t in ("cc", "python3", "rustc"))}


def write(out, kind, verdict, paths, body, before=None, **head):
    if before not in (None, now := digest(paths)):
        sys.exit("record.py: the files changed during the run")
    head = {"record": kind, "files": f"{now} {' '.join(paths)}", **setting(), **head}
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text("".join(f"{k}: {v}\n" for k, v in head.items() if v) + f"\n{body.rstrip()}\n\n{verdict}\n")


def read(path):
    """The head, the lines of the body and the verdict; None for a file that is not a record."""
    text = Path(path).read_text(errors="replace")
    if not text.startswith("record: "):
        return None
    head, _, rest = text.partition("\n\n")
    lines = rest.rstrip("\n").split("\n")
    return dict(line.split(": ", 1) for line in head.split("\n")), lines[:-1], lines[-1]


def join(out, parts):
    """For each stage, a failure counts before a pass, and a pass before a skip."""
    records, best = [read(part) for part in parts], {}
    if len({head["files"] for head, _, _ in records}) != 1:
        sys.exit("record.py: the parts were made from other files")
    for number, (_, lines, _) in enumerate(records, 1):
        for first, verdict, name, rest in re.findall(r"^((\w+) (\S+) .*)\n((?: .*\n)*)", "\n".join(lines) + "\n", re.M):
            if name not in best or "FPS".index(verdict[0]) < "FPS".index(best[name][0]):
                best[name] = f"{first}{f' (machine {number})' * (verdict != 'SKIP')}\n{rest}"
    found = {block[0] for block in best.values()}
    verdict = "FAIL" if "F" in found else "PASS" if found == {"P"} else "INCOMPLETE"
    stored, *paths = records[0][0]["files"].split()
    write(out, "check", verdict, paths, "".join(best.values()), stored,
          **{key: " | ".join(head[key] for head, _, _ in records) for key in ("tools", "machine", "versions")})
    print(verdict)


def check(names):
    faults = [f"results/{n}.txt is missing" for n in names
              if not Path(f"results/{n}.txt").exists() or not read(f"results/{n}.txt")]
    records = [(p, read(p)) for p in sorted(Path("results").rglob("*.txt"))]
    for path, (head, _, verdict) in [r for r in records if r[1]]:
        stored, *paths = head["files"].split()
        fault = None if verdict == "PASS" else f"has the verdict {verdict}"
        gone = [p for p in paths if p[0] != "!" and not Path(p).exists()]
        if gone or not paths or digest(paths) != stored:
            fault = f"was made from other files ({' '.join(gone or paths)})"
        if fault and (head["record"] != "check" or path.stem in names):
            faults.append(f"{path} {fault}")
        else:
            print(f"{path} {fault or 'holds'}")
    print(*faults, f"COUNT {sum(r is not None for _, r in records)} records", sep="\n")
    return not faults


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["hash", *paths]:
            print(digest(paths))
        case ["write", kind, out, verdict, *paths] if paths:
            write(out, kind, verdict, paths, sys.stdin.read(), os.environ.get("BEFORE"))
        case ["here", path, stored]:  # for lib.sh
            head = Path(path).exists() and read(path)[0]
            sys.exit(not (head and head["files"] == stored and all(head[k] == v for k, v in setting().items())))
        case ["join", out, *parts] if parts:
            join(out, parts)
        case ["check", *names]:
            sys.exit(not check(names))
        case _:
            sys.exit(__doc__)

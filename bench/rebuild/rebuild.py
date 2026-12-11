#!/usr/bin/env python3
"""Rebuild-and-compare bench: can a model rewrite a program from maid's report so that it behaves
like the original? See README.md for the method; this file is the harness.

    rebuild.py build    [--out B]                 compile progs/ into B/<p>.full and B/<p>.strip
    rebuild.py cases    [--build B] [--out C]     seeded inputs + the original's outputs (the key)
    rebuild.py key      [--out K]                 per-function inputs/outputs/effects from the @fn lines
    rebuild.py coverage --run DIR --prog P        how much of each function's key the report touches
    rebuild.py prompt   --arm A --prog P ...      the rebuild prompt for one arm (printed)
    rebuild.py rebuild  --arm A --endpoint URL    ask a model for each program's rewrite
    rebuild.py compare  --rebuilt R               compile each rewrite, run it on the cases, score
    rebuild.py score    R1 [R2 ...]               table over arms, bootstrap intervals, paired diffs
    rebuild.py selftest                           stand-in rewrites (source, mutant, stub) check the scorer

Model-written code is compiled and run here, so every run of a rewrite goes through `sandboxed`:
a fresh empty directory, no network (a new user+network namespace when `unshare -rn` works, which
the run records), CPU, memory, file-size and open-file limits, a clean environment, a wall-clock
timeout and capped output. Run this harness as an ordinary user, never as root.

Never train on anything here: progs/ is listed in bench/finetune/heldout.py.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cases as casegen

# name: (language, optimisation). Varied on purpose: -O0..-O3/-Os, C++, Rust, Go.
PROGRAMS = {
    "dates": ("c", "-O0"), "huffman": ("c", "-O1"), "lru": ("c", "-O1"), "csvstat": ("c", "-O2"),
    "stackvm": ("c", "-O2"), "utf8": ("c", "-O2"), "bigfact": ("c", "-O3"), "glob": ("c", "-Os"),
    "ledger": ("cpp", "-O1"), "maze": ("cpp", "-O2"), "roman": ("rust", "2"), "bracket": ("go", ""),
}
EXT = {"c": ".c", "cpp": ".cpp", "rust": ".rs", "go": ".go"}
# Real open-source tools, pinned, built from their sources by direct compiler calls (none of their
# build scripts run). None is in bench/corpus (the fine-tune corpus) or any training set; all are
# listed in bench/finetune/heldout.py. "files" are globs under the clone; "local" under real/.
REAL = {
    "cmark": {"git": "https://github.com/commonmark/cmark", "commit": "67e04302ad37a169f76fc2460ad54ccf6577f85f",
              "lang": "c", "opt": "-O2", "files": ["src/*.c"], "inc": ["src"], "local_inc": ["cmark"],
              "what": "CommonMark Markdown to HTML, XML, man, LaTeX and CommonMark"},
    "xxhsum": {"git": "https://github.com/Cyan4973/xxHash", "commit": "2ec67caeb18ec15ae60c0853174331089acddfc0",
               "lang": "c", "opt": "-O3", "files": ["cli/*.c", "xxhash.c"], "inc": ["."],
               "what": "xxHash checksums (XXH32, XXH64, XXH3, XXH128), check mode"},
    "jo": {"git": "https://github.com/jpmens/jo", "commit": "4ab6e556d754519747f165e2aab09e92f3e2596a",
           "lang": "c", "opt": "-O2", "files": ["jo.c", "json.c", "base64.c"], "inc": ["."], "libs": ["-lm"],
           "defs": ['PACKAGE_VERSION="1.9"', "HAVE_GETOPT_H=1", "HAVE_ERR_H=1"],
           "what": "builds JSON objects and arrays from command-line words"},
    "astyle": {"git": "https://gitlab.com/saalen/astyle", "commit": "5543ebd589fdaadef54305bfda43a871dce7b454",
               "lang": "cpp", "opt": "-O2", "files": ["AStyle/src/*.cpp"], "inc": [],
               "what": "Artistic Style, a C/C++/Java source formatter (C++, about 20,000 lines)"},
    "xq": {"git": "https://github.com/zeux/pugixml", "commit": "b6fecd916b5907edcb830b4f392f230e16d07fe1",
           "lang": "cpp", "opt": "-O3", "files": ["src/pugixml.cpp"], "local": ["pugixml/xq.cpp"], "inc": ["src"],
           "what": "XPath queries over XML: the pugixml library (C++) behind a 60-line driver"},
}
ALL = list(PROGRAMS) + list(REAL)
ARMS = ("report", "report+code", "code", "baseline", "source", "none")
OUT_CAP = 1 << 20


def src_of(p: str) -> str:
    return os.path.join(HERE, "progs", p + EXT[PROGRAMS[p][0]])


def sha256(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# ---------------------------------------------------------------- running untrusted code

_UNSHARE = None


def can_unshare() -> bool:
    global _UNSHARE
    if _UNSHARE is None:
        try:
            _UNSHARE = subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=10, check=False).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            _UNSHARE = False
    return _UNSHARE


def _limits(cpu: int, mem: int | None):
    def f():
        os.setsid()
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
        resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))
        resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if mem:
            resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
    return f


def sandboxed(cmd: list[str], stdin: bytes = b"", *, timeout: float = 5, cpu: int = 4,
              mem: int | None = 1 << 30, net_off: bool = True, files: dict[str, str] | None = None,
              fetch: dict[str, str] | None = None) -> dict:
    """Run cmd in a fresh temp dir with limits; files maps a name in that dir to a path copied in,
    fetch a name the command made there to a path it is copied out to (if it exists).
    Returns {rc, out, err, timeout}. rc is the exit status, or -signal."""
    with tempfile.TemporaryDirectory(prefix="rb-") as d:
        for name, path in (files or {}).items():
            shutil.copy2(path, os.path.join(d, name))
        full = (["unshare", "-rn"] if net_off and can_unshare() else []) + cmd
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C", "HOME": d, "TMPDIR": d}
        try:
            p = subprocess.run(full, input=stdin, capture_output=True, cwd=d, env=env, timeout=timeout, check=False,
                               preexec_fn=_limits(cpu, mem))
            for name, dest in (fetch or {}).items():
                if os.path.isfile(os.path.join(d, name)):
                    shutil.copy2(os.path.join(d, name), dest)
            return {"rc": p.returncode, "out": p.stdout[:OUT_CAP], "err": p.stderr[:4096], "timeout": False}
        except subprocess.TimeoutExpired as e:
            return {"rc": None, "out": (e.stdout or b"")[:OUT_CAP], "err": b"", "timeout": True}


# ---------------------------------------------------------------- build

def _text(path: str) -> bytes:
    with tempfile.TemporaryDirectory() as d:
        o = os.path.join(d, "t")
        subprocess.run(["objcopy", "-O", "binary", "--only-section=.text", path, o], check=True)
        with open(o, "rb") as f:
            return f.read()


def debug_twin(cmd: list[str], full: str) -> None:
    """P.dbg: the same compile with -g, the DWARF that calib.py's labels read. Kept only when its code
    is byte-identical to the .full build's (gcc's -g does not change code generation)."""
    dbg = full[: -len(".full")] + ".dbg"
    i = cmd.index(full)
    subprocess.run(cmd[:i] + [dbg] + cmd[i + 1:] + ["-g"], check=True)
    if _text(dbg) != _text(full):
        os.remove(dbg)
        print(f"{os.path.basename(dbg)}: code differs from the .full build, dropped")


def build_real(out: str) -> dict:
    """Clone each real tool at its pinned commit into OUT/src and compile it with gcc/g++ directly."""
    import glob as globmod
    man = {}
    for p, r in REAL.items():
        d = os.path.join(out, "src", p)
        if not os.path.isdir(os.path.join(d, ".git")):
            subprocess.run(["git", "clone", "-q", "--filter=blob:none", r["git"], d], check=True)
        subprocess.run(["git", "-C", d, "-c", "advice.detachedHead=false", "checkout", "-q", r["commit"]], check=True)
        srcs = sorted(x for g in r["files"] for x in globmod.glob(os.path.join(d, g)))
        srcs += [os.path.join(HERE, "real", x) for x in r.get("local", [])]
        cc = os.environ.get("CXX", "g++") if r["lang"] == "cpp" else os.environ.get("CC", "gcc")
        full, strip = os.path.join(out, p + ".full"), os.path.join(out, p + ".strip")
        cmd = [cc, r["opt"], "-w", "-o", full] + [f"-I{os.path.join(d, i)}" for i in r.get("inc", [])] \
            + [f"-I{os.path.join(HERE, 'real', i)}" for i in r.get("local_inc", [])] \
            + [f"-D{x}" for x in r.get("defs", [])] + srcs + r.get("libs", [])
        subprocess.run(cmd, check=True)
        debug_twin(cmd, full)
        shutil.copy2(full, strip)
        subprocess.run(["strip", strip], check=True)
        h = hashlib.sha256()
        for x in srcs:
            h.update(Path(x).read_bytes())
        man[p] = {"lang": r["lang"], "opt": r["opt"], "real": True, "git": r["git"], "commit": r["commit"],
                  "full": sha256(full), "strip": sha256(strip), "sources": h.hexdigest(), "files": len(srcs)}
        print(f"{p}: {len(srcs)} source files")
    return man


def build(out: str, real: bool = True) -> None:
    os.makedirs(out, exist_ok=True)
    manifest = {}
    for p, (lang, opt) in PROGRAMS.items():
        full, strip = os.path.join(out, p + ".full"), os.path.join(out, p + ".strip")
        src = src_of(p)
        if lang == "c":
            cmd = [os.environ.get("CC", "gcc"), opt, "-fno-omit-frame-pointer", "-w", "-o", full, src]
        elif lang == "cpp":
            cmd = [os.environ.get("CXX", "g++"), opt, "-w", "-o", full, src]
        elif lang == "rust":
            cmd = ["rustc", "-C", f"opt-level={opt}", "-C", "debuginfo=0", "-o", full, src]
        else:
            cmd = ["go", "build", "-trimpath", "-o", os.path.abspath(full), src]
        subprocess.run(cmd, check=True, cwd=os.path.dirname(src), env={**os.environ, "GOFLAGS": "-buildvcs=false"})
        if lang in ("c", "cpp"):
            debug_twin(cmd, full)
        shutil.copy2(full, strip)
        subprocess.run(["strip", strip], check=True)
        manifest[p] = {"lang": lang, "opt": opt, "full": sha256(full), "strip": sha256(strip), "source": sha256(src)}
    if real:
        manifest.update(build_real(out))
    tools = {}
    for t in ("gcc", "g++", "rustc", "go"):
        try:
            v = subprocess.run([t, "version" if t == "go" else "--version"], capture_output=True, text=True, check=False).stdout
            tools[t] = v.splitlines()[0] if v else "?"
        except OSError:
            tools[t] = "missing"
    with open(os.path.join(out, "MANIFEST.json"), "w") as f:
        json.dump({"tools": tools, "programs": manifest}, f, indent=1)
    print(f"built {len(manifest)} programs in {out}")


# ---------------------------------------------------------------- cases

def _stdin_bytes(c: dict) -> bytes:
    if "stdin_b64" in c:
        return base64.b64decode(c["stdin_b64"])
    s = c["stdin"]
    return s if isinstance(s, bytes) else s.encode()


def write_cases(build_dir: str, out: str, seed: int, programs: list[str] | None = None) -> None:
    os.makedirs(out, exist_ok=True)
    for p in programs or ALL:
        exe = os.path.join(build_dir, p + ".full")
        if not os.path.exists(exe):
            print(f"{p}: not built, skipped")
            continue
        rows = []
        for c in casegen.generate(p, seed):
            data = _stdin_bytes(c)
            r = sandboxed([os.path.abspath(exe), *c["args"]], data, mem=None)
            if r["timeout"]:
                raise SystemExit(f"{p} case {c['id']}: the original timed out; fix the generator")
            rows.append({"id": c["id"], "kind": c["kind"], "args": c["args"],
                         "stdin_b64": base64.b64encode(data).decode(),
                         "rc": r["rc"], "out_b64": base64.b64encode(r["out"]).decode()})
        with open(os.path.join(out, p + ".jsonl"), "w") as f:
            f.writelines(json.dumps(row) + "\n" for row in rows)
        rcs = sorted({row["rc"] for row in rows})
        print(f"{p}: {len(rows)} cases, exit codes {rcs}")


def load_cases(d: str, p: str) -> list[dict]:
    with open(os.path.join(d, p + ".jsonl")) as f:
        return [json.loads(x) for x in f]


# ---------------------------------------------------------------- key (per-function I/O and effects)

FN = re.compile(r"@fn\s+(\S+)\s*\|\s*in:(.*?)\|\s*out:(.*?)\|\s*fx:(.*?)(?:\*/|$)")


def parse_key(p: str) -> list[dict]:
    if p in REAL:
        return []          # a real tool has no hand-written key: see coverage() and blind.py
    out = []
    with open(src_of(p)) as f:
        for line in f:
            m = FN.search(line)
            if m:
                items = lambda s: [x.strip() for x in s.split(";") if x.strip() and x.strip().lower() != "none"]
                out.append({"fn": m.group(1), "in": items(m.group(2)), "out": items(m.group(3)),
                            "fx": items(m.group(4))})
    return out


def symbols(full: str) -> dict[str, int]:
    """Demangled function name (no parameters, no Rust hash) -> address, from the .full build."""
    r = subprocess.run(["nm", "-C", "--defined-only", full], capture_output=True, text=True, check=False)
    syms = {}
    for line in r.stdout.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[1] in "tTwW":
            name = re.sub(r"::h[0-9a-f]{16}$", "", parts[2].split("(")[0])
            syms.setdefault(name, int(parts[0], 16))
    return syms


def locate(fn: str, syms: dict[str, int]) -> int | None:
    for cand in (fn, "main." + fn):
        if cand in syms:
            return syms[cand]
    hits = [a for n, a in syms.items() if n.endswith("::" + fn)]
    return hits[0] if len(hits) == 1 else None


# ---------------------------------------------------------------- coverage

CATS = {
    "in": re.compile(r"\b(arg(ument)?s?|param(eter)?s?|takes|input|reads?|argv|argc|stdin|e?di|r[ds]i|e?si|r[cd]x|"
                     r"e[cd]x|r8|r9|first|second|third|given|passed|operand)\b", re.IGNORECASE),
    "out": re.compile(r"\b(returns?|returning|result|[er]ax|al|exit (status|code)|yields?|produces?|outputs?|"
                      r"true|false|zero|nonzero|non-zero)\b", re.IGNORECASE),
    "fx": re.compile(r"\b(writes?|prints?|stores?|calls?|frees?|allocat\w*|modif\w*|updates?|increments?|"
                     r"decrements?|sets?|clears?|inserts?|removes?|pushes|pops|swaps?|stdout|stderr|putchar|"
                     r"puts|printf|fwrite|in place|global)\b", re.IGNORECASE),
}
STRUCTURAL = re.compile(r"^Function \S+ occupies|^\S+ calls \S+ at 0x|^\S+ is probably the runtime stub")


CRT = re.compile(r"^(_init|_fini|_start|frame_dummy|register_tm_clones|deregister_tm_clones|__do_global_dtors_aux|"
                 r"__libc_csu_\w+|_dl_relocate_static_pie|std::|__gnu_cxx::|__cxx|operator |__static_initialization|"
                 r"_GLOBAL__|__clang|runtime\.|internal/|sync\.|syscall\.|os\.|fmt\.|strconv\.|unicode|bufio\.|io\.|"
                 r"errors\.|reflect\.|type:|go:|core::|alloc::|<)")


def is_purpose(text: str) -> bool:
    """A claim that gives code a role ("is the licence check", "parses the header"), by maid's own
    role list (purpose.said, purpose.unlisted), plus a few phrasings that state intent."""
    try:
        from maid import purpose
        if purpose.said(text) or purpose.unlisted(text):
            return True
    except Exception:  # noqa: BLE001, S110 - the bench must work without maid importable
        pass
    return bool(re.search(r"\b(is responsible for|its purpose|is used (to|for)|acts as|serves as|implements|"
                          r"is the \w+ (loop|handler|parser|check|routine|entry)|main loop|entry point)\b", text, re.IGNORECASE))


def own_functions(full: str) -> dict[str, int]:
    """The program's own functions in the .full build: symbols minus C start-up code, the C++
    standard library's instantiations and the Go/Rust runtimes."""
    return {n: a for n, a in symbols(full).items() if not CRT.match(n)}


def coverage(run_dir: str, p: str, full: str, model_only: bool = True) -> dict:
    """How much of the program the report explains, beside how much of it is true (kept-true alone
    rewards saying less). Per function: kept model claims, and whether they speak to its inputs,
    outputs, effects and purpose (model_only=False also counts the rules' structural facts, which
    say "calls X" and "goes to ..., which returns" about every function).

    Own programs have a key (the @fn lines): those functions, with inlined ones listed apart. Real
    tools have none: every own function of the .full build counts, with generic facets. Automatic
    and approximate (keywords and maid's role list): it says whether the report addresses a facet,
    not whether it is right. The graded version is blind.py's facet sheet."""
    with open(os.path.join(run_dir, "report.json")) as f:
        rep = json.load(f)
    by_lo: dict[int, list[dict]] = {}
    for t in rep.get("tasks", []):
        if t.get("lo") is not None:
            by_lo.setdefault(t["lo"], []).extend(t.get("claims") or [])
    syms = symbols(full)
    key = parse_key(p)
    if key:
        targets = [(k["fn"], locate(k["fn"], syms), k) for k in key]
    else:
        targets = [(n, a, {"in": ["?"], "out": ["?"], "fx": ["?"]}) for n, a in sorted(own_functions(full).items(),
                                                                                         key=lambda x: x[1])]
    rows, tot = [], {"in": [0, 0], "out": [0, 0], "fx": [0, 0], "purpose": [0, 0], "fn": [0, 0]}
    for name, addr, k in targets:
        if addr is None:
            rows.append({"fn": name, "present": False})
            continue
        allc = [c for c in by_lo.get(addr, []) if not STRUCTURAL.search(c.get("claim", ""))]
        claims = [c for c in allc if c.get("by") != "rules"] if model_only else allc
        text = " ".join(c.get("claim", "") for c in claims)
        row = {"fn": name, "present": True, "addr": hex(addr), "claims": len(claims),
               "rule_facts": sum(c.get("by") == "rules" for c in allc)}
        tot["fn"][1] += 1
        tot["fn"][0] += bool(claims)
        for cat in ("in", "out", "fx"):
            if k[cat]:
                hit = bool(CATS[cat].search(text))
                row[cat] = hit
                tot[cat][1] += 1
                tot[cat][0] += hit
        row["purpose"] = any(is_purpose(c.get("claim", "")) for c in claims)
        tot["purpose"][1] += 1
        tot["purpose"][0] += row["purpose"]
        rows.append(row)
    summary = {c: (f"{a}/{b}" if b else "-") for c, (a, b) in tot.items()}
    return {"program": p, "keyed": bool(key), "model_only": model_only, "functions": rows, "summary": summary,
            "inlined": [r["fn"] for r in rows if not r["present"]]}


# ---------------------------------------------------------------- prompts

TASK = """You are given material about one compiled command-line program. Write a program that behaves
exactly like it: the same standard output byte for byte and the same exit status for every
command line and standard input. Standard error is not compared. Write it in C (C99, standard
library only; it is compiled with `gcc -O1 -lm`) or in Python 3 (standard library only). Put the
whole program in one fenced code block marked ```c or ```python. Nothing else needs to be written.
"""


def _trim(text: str, n: int) -> str:
    return text if len(text) <= n else text[:n] + f"\n[... cut: {len(text) - n} more characters]\n"


RUNTIME_STUB = re.compile(r"is probably the runtime stub|^Function \S+ occupies|makes no direct calls in")


def _cut(lines: list[str], n: int) -> str:
    out, used = [], 0
    for x in lines:
        if used + len(x) + 1 > n:
            out.append(f"[... {len(lines) - len(out)} more lines cut]")
            break
        out.append(x)
        used += len(x) + 1
    return "\n".join(out)


def digest(run_dir: str, chars: int) -> str:
    """maid's report, made to fit a prompt: report.md is mostly tables and the rules' structural
    facts about every function (1.3 MB for the Rust program), so this keeps, in order of value, the
    summary, every kept model claim per function (functions with most model claims first), the
    imports, the strings, and up to six rule facts per function. Shares of the budget: summary
    10%, functions 55%, imports 10%, strings 15%, whole-program findings 10%."""
    with open(os.path.join(run_dir, "report.json")) as f:
        rep = json.load(f)
    md = Path(run_dir, "report.md").read_text()
    summ = md.split("## Summary", 1)[-1].split("\n## ", 1)[0].strip() if "## Summary" in md else ""
    by_kind: dict[str, list[dict]] = {}
    for t in rep.get("tasks", []):
        by_kind.setdefault(t["kind"], []).append(t)
    claims = lambda k: [c["claim"] for t in by_kind.get(k, []) for c in t.get("claims") or []]
    funcs = []
    for t in by_kind.get("func", []):
        cs = t.get("claims") or []
        if any("probably the runtime stub" in c.get("claim", "") for c in cs):
            continue
        model = [c["claim"] for c in cs if c.get("by") != "rules"]
        rules = [c["claim"] for c in cs if c.get("by") == "rules" and not RUNTIME_STUB.search(c.get("claim", ""))]
        rules.sort(key=lambda x: ("is referenced from" in x, not re.search(r"string|calls|structure|constant|compares", x),
                                  len(x)))
        lo, hi = t.get("lo") or 0, t.get("hi") or 0
        funcs.append((len(model), -lo, [f"### {t.get('name')} [{lo:#x}, {hi:#x})"] + [f"- {x}" for x in model]
                      + [f"- (rule fact) {x}" for x in rules[:6]]))
    funcs.sort(reverse=True)
    flines = [x for _, _, block in funcs for x in block]
    parts = [("## Summary", [summ], 0.10), ("## Functions (kept model claims, then rule facts)", flines, 0.55),
             ("## Imports", claims("imports"), 0.10), ("## Strings", claims("strings"), 0.15),
             ("## Whole-program findings", claims("rollup"), 0.10)]
    return "\n\n".join(f"{h}\n\n{_cut(ls, int(chars * share))}" for h, ls, share in parts)


def material(arm: str, p: str, *, run_dir: str | None, code: str | None, baseline: str | None,
             chars: int) -> str:
    parts = []
    if arm in ("report", "report+code"):
        share = chars if arm == "report" else chars // 2
        parts.append("# Analysis report (maid, cited claims; addresses are the stripped build's)\n\n"
                     + digest(run_dir, share - 200))
    if arm in ("code", "report+code"):
        parts.append("## Decompiled or disassembled code of the program\n\n" + _read_code(code))
    if arm == "baseline":
        with open(baseline) as f:
            parts.append("## Function descriptions\n\n" + f.read())
    if arm == "source":
        if p in REAL:
            raise SystemExit("the source arm is for the programs in progs/, not the real tools")
        with open(src_of(p)) as f:
            parts.append("## Source code\n\n" + f.read())
    if arm == "none":
        parts.append("## (no material: the program's name only)")
    budget = max(2000, chars // len(parts))
    return f"Program file name: {p}\n\n" + "\n\n".join(_trim(x, budget) for x in parts)


def _read_code(path: str | None) -> str:
    if not path:
        raise SystemExit("this arm needs --code (a Ghidra export JSON, or a text file of disassembly)")
    with open(path) as f:
        raw = f.read()
    if path.endswith(".json"):
        doc = json.loads(raw)
        skip = re.compile(r"^(_init|_fini|_start|frame_dummy|register_tm_clones|deregister_tm_clones|"
                          r"__do_global_dtors_aux|__libc_csu_\w+|_dl_relocate_static_pie)$")
        return "\n\n".join(f"// {fn.get('name')} at rva {fn.get('rva')}\n{fn.get('c', '')}"
                           for fn in doc.get("functions", []) if not skip.match(fn.get("name") or ""))
    return raw


def prompt(arm: str, p: str, **kw) -> list[dict]:
    return [{"role": "system", "content": TASK}, {"role": "user", "content": material(arm, p, **kw)}]


# ---------------------------------------------------------------- model call

def chat(endpoint: str, messages: list[dict], *, model: str | None, max_tokens: int, timeout: float,
         key_env: str | None, seed: int) -> str:
    body = {"messages": messages, "max_tokens": max_tokens, "temperature": 0, "seed": seed,
            "chat_template_kwargs": {"enable_thinking": False}}
    if model:
        body["model"] = model
    headers = {"Content-Type": "application/json"}
    if key_env:
        headers["Authorization"] = "Bearer " + os.environ[key_env]
    req = urllib.request.Request(endpoint.rstrip("/") + "/chat/completions", json.dumps(body).encode(), headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())["choices"][0]["message"]["content"] or ""


BLOCK = re.compile(r"```(c|python|py|python3)\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


def extract(reply: str) -> tuple[str, str] | None:
    blocks = BLOCK.findall(reply)
    if not blocks:
        return None
    lang, code = max(blocks, key=lambda b: len(b[1]))
    return ("python" if lang.lower().startswith("py") else "c"), code


def _local(endpoint: str) -> bool:
    host = re.sub(r"^https?://", "", endpoint).split("/")[0].split(":")[0]
    return host in ("127.0.0.1", "localhost", "::1")


def do_rebuild(a) -> None:
    if not _local(a.endpoint) and not a.allow_remote:
        raise SystemExit("the endpoint is not on this machine: the material leaves it, and a hosted model "
                         "costs money. Pass --allow-remote to do that on purpose.")
    out = os.path.join(a.out, a.arm)
    for p in a.programs or ALL:
        if a.arm == "source" and p in REAL:
            continue                   # a whole real tool's source is not a prompt; the arm is for progs/
        d = os.path.join(out, p)
        if os.path.exists(os.path.join(d, "done.json")):
            print(f"{p}: done already")
            continue
        os.makedirs(d, exist_ok=True)
        run_dir = os.path.join(a.runs, p) if a.runs else None
        code = a.code.replace("{p}", p) if a.code else None
        base = a.baseline.replace("{p}", p) if a.baseline else None
        msgs = prompt(a.arm, p, run_dir=run_dir, code=code, baseline=base, chars=a.prompt_chars)
        log, t0 = [], time.time()
        got = None
        for rnd in range(1 + a.fix_rounds):
            reply = chat(a.endpoint, msgs, model=a.model_name, max_tokens=a.max_tokens, timeout=a.timeout,
                         key_env=a.key_env, seed=a.seed)
            log.append({"round": rnd, "reply": reply})
            got = extract(reply)
            if not got:
                msgs += [{"role": "assistant", "content": reply},
                         {"role": "user", "content": "No ```c or ```python block was found. Send the whole program in one."}]
                continue
            path = _save(d, *got)
            err = compile_rebuilt(path, os.path.join(d, "prog"))
            if not err:
                break
            log[-1]["compile_error"] = err[:2000]
            msgs += [{"role": "assistant", "content": reply},
                     {"role": "user", "content": "It does not compile:\n" + err[:2000] + "\nSend the whole fixed program."}]
        with open(os.path.join(d, "log.json"), "w") as f:
            json.dump({"arm": a.arm, "program": p, "rounds": log, "seconds": round(time.time() - t0, 1),
                       "endpoint_local": _local(a.endpoint), "model": a.model_name}, f, indent=1)
        with open(os.path.join(d, "done.json"), "w") as f:
            json.dump({"code": bool(got)}, f)
        print(f"{p}: {'code' if got else 'no code'} after {len(log)} round(s)")


def _save(d: str, lang: str, code: str) -> str:
    for old in ("main.c", "main.py"):
        if os.path.exists(os.path.join(d, old)):
            os.remove(os.path.join(d, old))
    path = os.path.join(d, "main.c" if lang == "c" else "main.py")
    with open(path, "w") as f:
        f.write(code)
    return path


# ---------------------------------------------------------------- compile and compare

def compile_rebuilt(src: str, exe: str) -> str | None:
    """Compile a rewrite (or syntax-check a Python one). Returns the error text, or None."""
    if src.endswith(".py"):
        r = sandboxed([sys.executable, "-I", "-m", "py_compile", "main.py"], files={"main.py": src}, timeout=30)
        return None if r["rc"] == 0 else (r["err"] or r["out"]).decode(errors="replace")
    if os.path.exists(exe):
        os.remove(exe)
    r = sandboxed(["gcc", "-O1", "-w", "-std=gnu99", "-o", "prog", "main.c", "-lm"], files={"main.c": src},
                  fetch={"prog": exe}, timeout=60, cpu=60, mem=2 << 30)
    if r["rc"] != 0 or not os.path.exists(exe):
        return (r["err"] or b"compile failed").decode(errors="replace")
    return None


def run_rebuilt(d: str, case: dict) -> dict:
    data = base64.b64decode(case["stdin_b64"])
    if os.path.exists(os.path.join(d, "main.py")):
        return sandboxed([sys.executable, "-I", "main.py", *case["args"]], data,
                         files={"main.py": os.path.join(d, "main.py")})
    return sandboxed(["./prog", *case["args"]], data, files={"prog": os.path.join(d, "prog")})


def compare_one(d: str, cs: list[dict]) -> dict:
    src = next((os.path.join(d, n) for n in ("main.c", "main.py") if os.path.exists(os.path.join(d, n))), None)
    res = {"code": bool(src), "compiled": False, "cases": len(cs), "pass": 0, "by_kind": {}, "fails": []}
    if not src:
        return res
    err = compile_rebuilt(src, os.path.join(d, "prog"))
    res["compiled"] = err is None
    if err:
        res["compile_error"] = err[:500]
        return res
    line_score = 0.0
    for c in cs:
        r = run_rebuilt(d, c)
        want = base64.b64decode(c["out_b64"])
        ok = not r["timeout"] and r["rc"] == c["rc"] and r["out"] == want
        k = res["by_kind"].setdefault(c["kind"], [0, 0])
        k[1] += 1
        if ok:
            res["pass"] += 1
            k[0] += 1
        elif len(res["fails"]) < 5:
            res["fails"].append({"id": c["id"], "want_rc": c["rc"], "got_rc": r["rc"], "timeout": r["timeout"]})
        wl, gl = want.splitlines(), r["out"].splitlines()
        line_score += 1.0 if wl == gl else sum(x == y for x, y in zip(wl, gl)) / max(len(wl), len(gl))
    res["rate"] = res["pass"] / len(cs)
    res["line_rate"] = round(line_score / len(cs), 4)
    return res


def do_compare(a) -> None:
    out = {}
    for p in sorted(os.listdir(a.rebuilt)):
        d = os.path.join(a.rebuilt, p)
        if p not in ALL or not os.path.isdir(d):
            continue
        out[p] = compare_one(d, load_cases(a.cases, p))
        r = out[p]
        print(f"{p:8s} compiled={r['compiled']!s:5s} pass {r['pass']}/{r['cases']}"
              + (f"  lines {r['line_rate']:.2f}" if 'line_rate' in r else ""))
    with open(os.path.join(a.rebuilt, "scores.json"), "w") as f:
        json.dump({"net_isolated": can_unshare(), "programs": out}, f, indent=1)


# ---------------------------------------------------------------- scoring across arms

def _boot(vals: list[float], n: int = 4000, seed: int = 7) -> tuple[float, float]:
    if not vals:
        return (float("nan"),) * 2
    r = random.Random(seed)
    ms = sorted(sum(r.choice(vals) for _ in vals) / len(vals) for _ in range(n))
    return ms[int(0.025 * n)], ms[int(0.975 * n) - 1]


def do_score(a) -> None:
    arms = {}
    for d in a.dirs:
        with open(os.path.join(d, "scores.json")) as f:
            s = json.load(f)["programs"]
        arms[os.path.basename(os.path.normpath(d))] = {p: s[p].get("rate", 0.0) if p in s else None for p in ALL}
    for suite, progs in (("own programs (progs/)", list(PROGRAMS)), ("real tools", list(REAL))):
        if not any(arms[n][p] is not None for n in arms for p in progs):
            print(f"\n== {suite}: no rewrites scored")
            continue
        print(f"\n== {suite}: mean pass rate over programs, 95% interval with programs resampled")
        print(f"{'arm':14s} {'mean':>5s}  interval     >=90%  missing")
        for name, rates in arms.items():
            v = [rates[p] or 0.0 for p in progs]
            gone = [p for p in progs if rates[p] is None]
            if len(gone) == len(progs):
                continue
            lo, hi = _boot(v)
            print(f"{name:14s} {sum(v) / len(v):5.2f}  {lo:.2f}-{hi:.2f}    {sum(x >= .9 for x in v):2d}/{len(v)}  "
                  f"{', '.join(gone) or '-'}")
        names = [n for n in arms if any(arms[n][p] is not None for p in progs)]
        for i, x in enumerate(names):
            for y in names[i + 1:]:
                both = [p for p in progs if arms[x][p] is not None and arms[y][p] is not None]
                if not both:
                    continue
                diffs = [arms[x][p] - arms[y][p] for p in both]
                lo, hi = _boot(diffs)
                print(f"  {x} - {y}: {sum(diffs) / len(diffs):+.2f} ({lo:+.2f} to {hi:+.2f}), paired on {len(both)} programs")
        print(f"{'per program':14s}", " ".join(f"{p[:7]:>7s}" for p in progs))
        for name in names:
            print(f"{name:14s}", " ".join("      -" if arms[name][p] is None else f"{arms[name][p]:7.2f}" for p in progs))


# ---------------------------------------------------------------- selftest

MUT = re.compile(r" (<=|>=|<|>|==|!=|\+|-) ")
FLIP = {"<=": "<", ">=": ">", "<": "<=", ">": ">=", "==": "!=", "!=": "==", "+": "-", "-": "+"}


def mutants(src: str, n: int = 12, seed: int = 3) -> list[str]:
    """Single-operator mutants (< to <=, == to !=, + to -, ...) of the code after the first @fn
    line, n of them chosen with a fixed seed. Killing them is what good cases do."""
    start = src.find("@fn")
    spots = [m for m in MUT.finditer(src, start) if not src[:m.start()].rstrip().endswith(("#include", "*"))
             and src.count('"', src.rfind("\n", 0, m.start()), m.start()) % 2 == 0]
    random.Random(seed).shuffle(spots)
    return [src[:m.start(1)] + FLIP[m.group(1)] + src[m.end(1):] for m in spots[:n]]


def selftest(a) -> None:
    """Stand-ins with known answers. The original C source must score 1.0 and a stub near 0. Then
    single-operator mutants of the source: the share the cases tell apart from the original (killed)
    measures how well the generators probe the program. A surviving mutant is either equivalent
    or a gap in the cases. Only the C programs can be fed back as they are."""
    root = tempfile.mkdtemp(prefix="rb-self-")
    bad = 0
    for p, (lang, _) in PROGRAMS.items():
        if lang != "c":
            continue
        cs = load_cases(a.cases, p)
        with open(src_of(p)) as f:
            src = f.read()

        def rate(name, code, p=p, cs=cs):
            d = os.path.join(root, name, p)
            os.makedirs(d)
            with open(os.path.join(d, "main.c"), "w") as f:
                f.write(code)
            r = compare_one(d, cs)
            return r.get("rate") if r["compiled"] else None
        src_rate = rate("source", src)
        stub = rate("stub", "#include <stdio.h>\nint main(void){return 0;}\n")
        ms = [rate(f"m{i}", m) for i, m in enumerate(mutants(src, a.mutants))]
        ms = [m for m in ms if m is not None]          # a mutant that does not compile proves nothing
        killed = sum(m < 1.0 for m in ms)
        ok = src_rate == 1.0 and stub < 0.25
        bad += not ok
        print(f"{p:8s} source {src_rate:.2f} stub {stub:.2f} mutants killed {killed}/{len(ms)}"
              f"{'' if ok else '  CHECK'}")
    # a Python stand-in, to exercise that path: echo stdin back (should fail nearly everything)
    d = os.path.join(root, "py", "huffman")
    os.makedirs(d)
    with open(os.path.join(d, "main.py"), "w") as f:
        f.write("import sys\nsys.stdout.write(sys.stdin.read())\n")
    r = compare_one(d, load_cases(a.cases, "huffman"))
    print(f"python stand-in compiled={r['compiled']} pass {r['pass']}/{r['cases']}")
    print(f"network isolation for rewrites: {'unshare -rn' if can_unshare() else 'NOT AVAILABLE (limits only)'}")
    shutil.rmtree(root)
    if bad:
        raise SystemExit(f"{bad} program(s) need a look")


# ---------------------------------------------------------------- cli

def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build"); b.add_argument("--out", default=os.path.join(HERE, "build"))
    b.add_argument("--no-real", action="store_true", help="only the twelve programs in progs/")
    c = sub.add_parser("cases"); c.add_argument("--build", default=os.path.join(HERE, "build"))
    c.add_argument("--out", default=os.path.join(HERE, "build", "cases")); c.add_argument("--seed", type=int, default=1)
    c.add_argument("--programs", nargs="*")
    k = sub.add_parser("key"); k.add_argument("--out", default=os.path.join(HERE, "build", "key.json"))
    cv = sub.add_parser("coverage"); cv.add_argument("--run", required=True); cv.add_argument("--prog", required=True)
    cv.add_argument("--build", default=os.path.join(HERE, "build"))
    cv.add_argument("--with-rules", action="store_true", help="also count the rules' structural facts")
    cv.add_argument("--compact", action="store_true", help="one line of JSON")
    pr = sub.add_parser("prompt")
    rb = sub.add_parser("rebuild")
    for x in (pr, rb):
        x.add_argument("--arm", choices=ARMS, required=True)
        x.add_argument("--runs", help="folder with one maid run folder per program (report.md inside)")
        x.add_argument("--code", help="code file per program, {p} replaced by the name (Ghidra .json or text)")
        x.add_argument("--baseline", help="baseline report per program, {p} replaced by the name")
        x.add_argument("--prompt-chars", type=int, default=36000)
    pr.add_argument("--prog", required=True)
    rb.add_argument("--endpoint", required=True); rb.add_argument("--model-name")
    rb.add_argument("--out", required=True); rb.add_argument("--programs", nargs="*")
    rb.add_argument("--fix-rounds", type=int, default=2); rb.add_argument("--max-tokens", type=int, default=6000)
    rb.add_argument("--timeout", type=float, default=1800); rb.add_argument("--seed", type=int, default=1)
    rb.add_argument("--key-env", help="environment variable holding an API key (hosted endpoints)")
    rb.add_argument("--allow-remote", action="store_true")
    cp = sub.add_parser("compare"); cp.add_argument("--rebuilt", required=True)
    cp.add_argument("--cases", default=os.path.join(HERE, "build", "cases"))
    sc = sub.add_parser("score"); sc.add_argument("dirs", nargs="+")
    st = sub.add_parser("selftest"); st.add_argument("--cases", default=os.path.join(HERE, "build", "cases"))
    st.add_argument("--mutants", type=int, default=12)
    a = ap.parse_args(argv)
    if os.geteuid() == 0 and a.cmd in ("compare", "selftest", "rebuild") and not os.environ.get("REBUILD_ALLOW_ROOT"):
        raise SystemExit("run as an ordinary user: rewrites are model-written code")
    if a.cmd == "build":
        build(a.out, real=not a.no_real)
    elif a.cmd == "cases":
        write_cases(a.build, a.out, a.seed, a.programs)
    elif a.cmd == "key":
        key = {p: parse_key(p) for p in PROGRAMS}
        os.makedirs(os.path.dirname(a.out), exist_ok=True)
        with open(a.out, "w") as f:
            json.dump(key, f, indent=1)
        print(f"{sum(map(len, key.values()))} functions keyed in {a.out}")
    elif a.cmd == "coverage":
        print(json.dumps(coverage(a.run, a.prog, os.path.join(a.build, a.prog + ".full"),
                                  model_only=not a.with_rules), indent=None if a.compact else 1))
    elif a.cmd == "prompt":
        for m in prompt(a.arm, a.prog, run_dir=os.path.join(a.runs, a.prog) if a.runs else None,
                        code=a.code.replace("{p}", a.prog) if a.code else None,
                        baseline=a.baseline.replace("{p}", a.prog) if a.baseline else None, chars=a.prompt_chars):
            print(f"--- {m['role']}\n{m['content']}")
    elif a.cmd == "rebuild":
        do_rebuild(a)
    elif a.cmd == "compare":
        do_compare(a)
    elif a.cmd == "score":
        do_score(a)
    elif a.cmd == "selftest":
        selftest(a)


if __name__ == "__main__":
    main()

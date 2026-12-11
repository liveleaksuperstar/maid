#!/usr/bin/env python3
"""Fine-tune corpus from real programs: open-source projects and leaked-source malware, built many ways.

    python bench/corpus/corpus.py list
    python bench/corpus/corpus.py fetch --src ~/corpus-src [--pool opensource|malware|all] [--only a,b]
    python bench/corpus/corpus.py build --src ~/corpus-src --out ~/corpus [--pool ...] [--builds 2] [--cc gcc,clang]
    python bench/corpus/corpus.py spec  ~/corpus           # (re)derive every program's answer key

Self-play (bench/selfplay) writes its own small programs. This adds real code: every program in
sources.json is fetched at a pinned commit, then compiled several ways (compiler, -O level, PIE,
stack protector, frame pointer) with debug info. The unstripped build is the answer key; a stripped
copy (or one with symbols, a quarter of the time) is what maid reads. The corpus has the same
layout as a self-play corpus, so `selfplay.py run --record`, `selfplay.py grade` and
`bench/finetune/data.py` work on it unchanged.

The answer key is derived from the program, not written by hand (spec.json, `derive_spec`): every
function and call from the debug build, a purpose for each function wherever a library call shows
it (output, files, processes, network, environment, time), and an algorithm only where a function's
own name says so. The grader then rules out only what such a key can rule out: a purpose that needs
a library call, and never past a call through a pointer it cannot follow (docs/CORPUS.md).

Malware (pool "malware", leaked source code of real families) is static data only:
  - `fetch` and `build` refuse it without --malware-ok, and `build` refuses to write it inside a git
    work tree or the project's shared files;
  - every file it writes has no execute bit (0444), and each program folder says so in DO-NOT-RUN;
  - nothing here ever runs a built program. maid reads the files; it never executes them.

fetch needs the network (git, and `go mod vendor` / `cargo vendor` for Go and Rust); build does
not, so it can run in a queue with no network.
"""

from __future__ import annotations

import argparse
import fnmatch
import glob
import hashlib
import json
import os
import random
import re
import shutil
import stat
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "bench", "finetune"))
import heldout  # noqa: E402

SOURCES = os.path.join(HERE, "sources.json")
# Recipes that stay on this machine (gitignored): ours for the malware pool, or a user's own projects.
LOCAL_SOURCES = os.path.join(HERE, "sources.local.json")
OPTS = ["-O0", "-O1", "-O2", "-O3", "-Os"]
EXTRA = [[], ["-fno-pie", "-no-pie"], ["-fstack-protector-strong"], ["-fno-stack-protector"],
         ["-fomit-frame-pointer"], ["-fno-omit-frame-pointer"]]
CXX = {"gcc": "g++", "clang": "clang++", "cc": "c++"}
NO_EXEC = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH  # 0444
# Purposes a library call shows (selfplay.IMPORT_ROLES): only these can be ruled out for real code.
DECIDABLE = ["output", "exec", "env", "network", "file", "timing", "antidebug"]
# The C runtime's own functions: not the program's code, so not in its key.
RUNTIME = {"_start", "_init", "_fini", "frame_dummy", "register_tm_clones", "deregister_tm_clones",
           "__do_global_dtors_aux", "__libc_csu_init", "__libc_csu_fini", "_dl_relocate_static_pie",
           "__x86.get_pc_thunk.bx", "__x86.get_pc_thunk.ax"}
# A function's own name is the only algorithm evidence a derived key has, so it only confirms.
NAME_ALGOS = [("aes", r"aes"), ("chacha", r"chacha|salsa"), ("des", r"(?<![a-z])3?des(?![a-z])"),
              ("rc4", r"(?<![a-z])a?rc4"), ("xtea", r"xtea"), ("tea", r"(?<![a-z])tea(?![a-z])"),
              ("sha", r"sha(?:1|2|224|256|384|512)"), ("md5", r"md5"), ("crc32", r"crc"),
              ("adler32", r"adler"), ("base64", r"base64|b64"), ("djb2", r"djb2"), ("fnv1a", r"fnv"),
              ("murmur", r"murmur")]
NAME_ROLES = [("crypt", r"encrypt|decrypt|cipher|aes|chacha|salsa|(?<![a-z])rc4|xtea|(?<![a-z])tea(?![a-z])|"
                        r"obfusc|xor_?(?:enc|dec|str)"),
              ("hash", r"hash|sha(?:1|2|224|256|384|512)|md5|crc|adler|digest|checksum|fnv|murmur"),
              ("password", r"passw|(?<![a-z])auth|login|credential"),
              ("interp", r"interp|bytecode|opcode|(?<![a-z])vm_|eval(?![a-z])")]


# ----------------------------------------------------------------------------------- recipes

def load_sources(pool: str = "all", only: str | None = None, files: list[str] | None = None) -> list[dict]:
    """Recipes from sources.json, then sources.local.json if it exists, then each of `files`
    (corpus.py --sources). A later recipe with the same name replaces an earlier one."""
    by_name: dict[str, dict] = {}
    local = [LOCAL_SOURCES] if os.path.exists(LOCAL_SOURCES) else []
    for path in [SOURCES, *local, *(files or [])]:
        with open(path) as f:
            for x in json.load(f)["sources"]:
                by_name[x["name"]] = dict(x, _from=path)
    xs = list(by_name.values())
    if pool != "all":
        xs = [x for x in xs if x["pool"] == pool]
    if only:
        want = set(only.split(","))
        xs = [x for x in xs if x["name"] in want or x["group"] in want]
    for x in xs:
        hit = heldout.recipe_hit(x)
        if hit:
            raise SystemExit(f"{x['_from']}: recipe {x['name']!r} builds {hit}, a held-out measure "
                             "(bench/finetune/heldout.py): it must never enter the training corpus")
    return [{k: v for k, v in x.items() if k != "_from"} for x in xs]


def checkout_dir(src: str, recipe: dict) -> str:
    """One checkout per repository and commit: several recipes may read one repository."""
    repo = re.sub(r"[^\w.-]", "_", recipe["git"].rstrip("/").split("/")[-1])
    return os.path.join(src, f"{repo}-{recipe['rev'][:12]}")


def _run(cmd: list[str], cwd: str | None = None, env: dict | None = None, check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:6])}{' ...' if len(cmd) > 6 else ''}: exit {r.returncode}: "
                           f"{(r.stderr or r.stdout).strip()[-600:]}")
    return r


def refuse_malware(a, recipes: list[dict]) -> bool:
    if any(r["pool"] == "malware" for r in recipes) and not a.malware_ok:
        print("the malware pool is leaked source of real families: pass --malware-ok to fetch or build it, "
              "on the analysis machine only (docs/CORPUS.md)", file=sys.stderr)
        return True
    return False


def unsafe_place(path: str) -> str | None:
    """Why malware must not be written here, or None."""
    p = os.path.realpath(path)
    if "project-files" in p.split(os.sep) or p.startswith("/mnt/"):
        return "a shared or mounted folder"
    d = p
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            return f"inside the git work tree {d}"
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


# ----------------------------------------------------------------------------------- fetch

def cmd_fetch(a) -> int:
    recipes = load_sources(a.pool, a.only, getattr(a, "sources", None))
    if refuse_malware(a, recipes):
        return 2
    if any(r["pool"] == "malware" for r in recipes) and (why := unsafe_place(a.src)):
        print(f"refusing to put malware source {why}: {a.src}", file=sys.stderr)
        return 2
    os.makedirs(a.src, exist_ok=True)
    failed = 0
    for r in recipes:
        d = checkout_dir(a.src, r)
        try:
            if not os.path.isdir(os.path.join(d, ".git")) or \
                    _run(["git", "rev-parse", "HEAD"], cwd=d, check=False).stdout.strip() != r["rev"]:
                os.makedirs(d, exist_ok=True)
                _run(["git", "init", "-q"], cwd=d)
                _run(["git", "fetch", "-q", "--depth", "1", r["git"], r["rev"]], cwd=d)
                _run(["git", "-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"], cwd=d)
            if _run(["git", "rev-parse", "HEAD"], cwd=d).stdout.strip() != r["rev"]:
                raise RuntimeError("checkout is not the pinned commit")
            vendor(r, d)
            if r["pool"] == "malware":
                moved = defang_checkout(d, os.path.join(a.src, "quarantine"))
                if moved:
                    print(f"{r['name']}: {len(moved)} prebuilt binaries moved to quarantine (never built or "
                          "trained on)", file=sys.stderr)
            print(f"{r['name']}: {d} at {r['rev'][:12]}", file=sys.stderr)
        except (RuntimeError, OSError) as e:
            failed += 1
            print(f"{r['name']}: fetch failed: {e}", file=sys.stderr)
    return 1 if failed else 0


BINARY_MAGIC = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")


def is_binary_program(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError:
        return False
    return any(head.startswith(m) for m in BINARY_MAGIC)


def defang_checkout(d: str, quarantine: str) -> list[str]:
    """A malware checkout: no execute bit on any file, and every prebuilt program (leaked repositories
    ship compiled bots) moved out of the tree to `quarantine`, read-only, so only code compiled here
    from source can enter the corpus. Returns the moved paths."""
    moved = []
    for dirpath, dirnames, files in os.walk(d):
        if ".git" in dirnames:
            dirnames.remove(".git")
        for n in files:
            p = os.path.join(dirpath, n)
            if os.path.islink(p):
                continue
            if is_binary_program(p):
                dest = os.path.join(quarantine, os.path.basename(d), os.path.relpath(p, d))
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                os.replace(p, dest)
                os.chmod(dest, NO_EXEC)
                moved.append(dest)
            else:
                os.chmod(p, os.stat(p).st_mode & ~(stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
    return moved


def vendor(r: dict, d: str) -> None:
    """Go and Rust dependencies into the checkout, so build needs no network."""
    if r["lang"] == "go":
        mods = {r.get("go_module", "")} if r.get("go_module") else set(r["programs"].values())
        for m in mods:
            md = os.path.join(d, m)
            env = dict(os.environ, GOFLAGS="-mod=mod", GOTOOLCHAIN="local")
            if not os.path.exists(os.path.join(md, "go.mod")):  # GOPATH-era code (mirai's cnc)
                _run(["go", "mod", "init", re.sub(r"\W", "-", r["name"])], cwd=md, env=env)
                _run(["go", "mod", "tidy"], cwd=md, env=env)
            if not os.path.isdir(os.path.join(md, "vendor")):
                _run(["go", "mod", "vendor"], cwd=md, env=env)
    elif r["lang"] == "rust" and not os.path.isdir(os.path.join(d, "vendor")):
        out = _run(["cargo", "vendor", "--locked", "vendor"], cwd=d).stdout
        os.makedirs(os.path.join(d, ".cargo"), exist_ok=True)
        with open(os.path.join(d, ".cargo", "config.toml"), "w") as f:
            f.write(out)


# ----------------------------------------------------------------------------------- build

def expand(root: str, pats: list[str], exclude: list[str] | None = None) -> list[str]:
    out = []
    for p in pats:
        hits = sorted(glob.glob(os.path.join(root, p)))
        out += [h for h in hits if h not in out]
    ex = exclude or []
    return [h for h in out if not any(fnmatch.fnmatch(os.path.relpath(h, root), e) for e in ex)]


def programs(r: dict, root: str) -> dict[str, list[str] | str]:
    """name -> source files (C, C++) or package directory (Go, Rust)."""
    if r["lang"] in ("go", "rust"):
        return dict(r["programs"])
    progs: dict[str, list[str]] = {}
    for name, srcs in (r.get("programs") or {}).items():
        progs[name] = expand(root, srcs)
    lib = set(expand(root, r.get("lib", []), r.get("lib_exclude")))
    if r.get("each"):  # one program per file: sbase's tools
        for p in expand(root, [r["each"]]):
            if p not in lib:
                progs[f"{r['name']}-{os.path.splitext(os.path.basename(p))[0]}"] = [p]
    for p in expand(root, r.get("each_in", [])):
        progs[f"{r['name']}-{os.path.splitext(os.path.basename(p))[0]}"] = [p]
    if r.get("max_programs") and len(progs) > r["max_programs"]:
        keep = sorted(progs, key=lambda n: hashlib.sha256(n.encode()).hexdigest())[:r["max_programs"]]
        progs = {k: progs[k] for k in sorted(keep)}
    return progs


def configs(key: str, lang: str, compilers: list[str], count: int, sym_share: float) -> list[dict]:
    """count build configurations, drawn with the program's own seed (stable across machines)."""
    r = random.Random(int(hashlib.sha256(key.encode()).hexdigest()[:12], 16))
    out, tries = [], 0
    while len(out) < count and tries < 200:
        tries += 1
        target = "sym" if r.random() < sym_share else "strip"
        if lang == "go":
            cc, opt, extra = "go", r.choice(["-O2", "-O0"]), []
        elif lang == "rust":
            cc, opt, extra = "rustc", r.choice(["-O0", "-O1", "-O2", "-O3", "-Os"]), []
        else:
            cc, opt, extra = r.choice(compilers), r.choice(OPTS), r.choice(EXTRA)
        k = (cc, opt, tuple(extra), target)
        if k in {(b["cc"], b["opt"], tuple(b["extra"]), b["target"]) for b in out}:
            continue
        bid = f"{cc}{opt}{''.join(e.replace('-f', '').replace('-', '') for e in extra)[:24]}-{target}"
        out.append({"id": bid, "cc": cc, "opt": opt, "extra": extra, "target": target})
    return out


LEGACY_CFLAGS = ["-std=gnu89", "-fpermissive", "-Wno-error=implicit-function-declaration", "-Wno-error=implicit-int",
                 "-Wno-error=int-conversion", "-Wno-error=incompatible-pointer-types",
                 "-Wno-error=return-mismatch", "-Wno-error=return-type"]


class Builder:
    def __init__(self, out: str, malware: bool):
        self.out = out
        self.obj = os.path.join(out, ".obj")
        self.malware = malware
        self._legacy: dict[str, list[str]] = {}

    def _cfgdir(self, r: dict, b: dict) -> str:
        tag = hashlib.sha256(json.dumps([b["cc"], b["opt"], b["extra"]]).encode()).hexdigest()[:10]
        d = os.path.join(self.obj, r["name"], tag)
        os.makedirs(d, exist_ok=True)
        return d

    def legacy(self, r: dict, b: dict) -> list[str]:
        """Old C (the leaked malware) predates GCC 14 and clang 16 turning implicit declarations,
        `return;` in int functions and pointer/int mix-ups into errors: build it as gnu89 with
        those back to warnings (-w hides them). Each flag is kept only if this compiler knows it."""
        if r["lang"] != "c" or not (r.get("legacy", self.malware)):
            return []
        cc = self.compiler(r, b)
        if cc not in self._legacy:
            ok = []
            for f in LEGACY_CFLAGS:
                t = subprocess.run([cc, f, "-x", "c", "-c", "-o", os.devnull, "-"], input="int x;\n",
                                   capture_output=True, text=True, check=False)
                if t.returncode == 0:
                    ok.append(f)
            self._legacy[cc] = ok
        return self._legacy[cc]

    def compiler(self, r: dict, b: dict) -> str:
        return CXX.get(b["cc"], b["cc"]) if r["lang"] == "cxx" else b["cc"]

    def objects(self, r: dict, b: dict, root: str, srcs: list[str]) -> list[str]:
        d = self._cfgdir(r, b)
        cc = self.compiler(r, b)
        objs = []
        for s in srcs:
            o = os.path.join(d, hashlib.sha256(os.path.relpath(s, root).encode()).hexdigest()[:16] + ".o")
            if not os.path.exists(o):
                flags = [b["opt"], "-g", "-w", *b["extra"], *self.legacy(r, b), *r.get("cflags", [])]
                if "-fno-pie" in b["extra"]:
                    flags = [f for f in flags if f != "-no-pie"]
                try:
                    _run([cc, *flags, "-c", "-o", o + ".tmp", s], cwd=root)
                except RuntimeError as e:
                    # clang rejects main(int, unsigned char **) outright; a freestanding compile does
                    # not check main's type. Only for that error: it also turns off builtins.
                    if not self.legacy(r, b) or "parameter of 'main'" not in str(e):
                        raise
                    _run([cc, *flags, "-ffreestanding", "-c", "-o", o + ".tmp", s], cwd=root)
                os.replace(o + ".tmp", o)
            objs.append(o)
        return objs

    def archive(self, r: dict, b: dict, root: str) -> list[str]:
        lib = expand(root, r.get("lib", []), r.get("lib_exclude"))
        if not lib:
            return []
        a = os.path.join(self._cfgdir(r, b), "lib.a")
        if not os.path.exists(a):
            objs = self.objects(r, b, root, lib)
            _run(["ar", "rcs", a + ".tmp", *objs])
            os.replace(a + ".tmp", a)
        return [a]

    def link_c(self, r: dict, b: dict, root: str, name: str, srcs: list[str], full: str) -> str:
        lib = set(expand(root, r.get("lib", []), r.get("lib_exclude")))
        objs = self.objects(r, b, root, [s for s in srcs if s not in lib])
        libs = r.get("libs", []) + (r.get("libs_by_program") or {}).get(name, [])
        ld = ["-no-pie"] if "-no-pie" in b["extra"] else []
        cmd = [self.compiler(r, b), b["opt"], "-g", *ld, "-o", full, *objs, *self.archive(r, b, root), *libs]
        _run(cmd, cwd=root)
        return " ".join([self.compiler(r, b), b["opt"], "-g", "-w", *b["extra"], *self.legacy(r, b), *r.get("cflags", []),
                         *[os.path.relpath(s, root) for s in srcs], *libs])

    def go(self, r: dict, b: dict, root: str, pkg: str, full: str) -> str:
        mod = os.path.join(root, r.get("go_module") or pkg)
        env = dict(os.environ, GOFLAGS="-mod=vendor", GOTOOLCHAIN="local", GOPROXY="off", CGO_ENABLED="0",
                   GOCACHE=os.path.join(self.obj, "gocache"))
        gc = ["-gcflags=all=-N -l"] if b["opt"] == "-O0" else []
        target = "."
        _run(["go", "build", "-trimpath", *gc, "-o", full, target], cwd=mod, env=env)
        return f"go build -trimpath {' '.join(gc)} ({os.path.relpath(mod, root)})"

    def rust(self, r: dict, b: dict, root: str, binname: str, full: str) -> str:
        tdir = os.path.join(self._cfgdir(r, b), "target")
        lvl = b["opt"][2:] or "0"
        env = dict(os.environ, CARGO_TARGET_DIR=tdir, CARGO_PROFILE_RELEASE_OPT_LEVEL=lvl,
                   CARGO_PROFILE_RELEASE_DEBUG="2", CARGO_PROFILE_RELEASE_STRIP="none", CARGO_NET_OFFLINE="true")
        _run(["cargo", "build", "--release", "--offline", "--locked", "--bin", binname], cwd=root, env=env)
        shutil.copy(os.path.join(tdir, "release", binname), full)
        return f"cargo build --release --bin {binname} (opt-level {lvl}, debug 2)"

    def lock(self, paths: list[str]) -> None:
        """Malware: no execute bit on anything built, and a note in the folder."""
        if not self.malware:
            return
        for p in paths:
            if os.path.exists(p):
                os.chmod(p, NO_EXEC)


def cmd_build(a) -> int:
    recipes = load_sources(a.pool, a.only, getattr(a, "sources", None))
    if refuse_malware(a, recipes):
        return 2
    malware = any(r["pool"] == "malware" for r in recipes)
    if malware and (why := unsafe_place(a.out)):
        print(f"refusing to write malware builds {why}: {a.out}", file=sys.stderr)
        return 2
    ccs = [c for c in a.cc.split(",") if shutil.which(c)]
    os.makedirs(a.out, exist_ok=True)
    made = failed = 0
    for r in recipes:
        root = checkout_dir(a.src, r)
        if not os.path.isdir(root):
            print(f"{r['name']}: not fetched ({root}); run fetch first", file=sys.stderr)
            failed += 1
            continue
        need = {"go": "go", "rust": "cargo"}.get(r["lang"])
        if need and not shutil.which(need):
            print(f"{r['name']}: {need} is not installed; skipped", file=sys.stderr)
            continue
        if r["lang"] in ("c", "cxx") and not ccs:
            print(f"no C compiler among {a.cc}", file=sys.stderr)
            return 2
        bld = Builder(a.out, r["pool"] == "malware")
        if r["pool"] == "malware":  # also for checkouts fetched before fetch did this itself
            defang_checkout(root, os.path.join(a.src, "quarantine"))
        for name, srcs in programs(r, root).items():
            if not isinstance(srcs, str) and any(is_binary_program(x) for x in srcs):
                print(f"{name}: a listed source is a compiled program; skipped", file=sys.stderr)
                failed += 1
                continue
            d = os.path.join(a.out, name)
            os.makedirs(d, exist_ok=True)
            done = []
            if os.path.exists(os.path.join(d, "builds.json")):
                with open(os.path.join(d, "builds.json")) as f:
                    done = json.load(f)
            have = {b["id"] for b in done}
            for b in configs(f"{r['group']}/{name}", r["lang"], ccs, a.builds, a.sym_share):
                if b["id"] in have:
                    continue
                full = os.path.join(d, b["id"] + ".full")
                target = os.path.join(d, f"{b['id']}.{b['target']}")
                try:
                    for p in (full, target):
                        if os.path.exists(p):
                            os.chmod(p, 0o644)
                    if r["lang"] == "go":
                        cmd = bld.go(r, b, root, srcs, full)
                    elif r["lang"] == "rust":
                        cmd = bld.rust(r, b, root, srcs, full)
                    else:
                        cmd = bld.link_c(r, b, root, name, srcs, full)
                    shutil.copy(full, target)
                    _run(["strip", "--strip-all" if b["target"] == "strip" else "--strip-debug", target])
                except (RuntimeError, OSError) as e:
                    failed += 1
                    print(f"{name} {b['id']}: build failed: {e}", file=sys.stderr)
                    continue
                finally:
                    bld.lock([full, target])
                done.append({**b, "full": os.path.basename(full), "path": os.path.basename(target),
                             "names_visible": b["target"] == "sym", "cmd": cmd})
                made += 1
            if not done:
                shutil.rmtree(d, ignore_errors=True)
                continue
            with open(os.path.join(d, "builds.json"), "w") as f:
                json.dump(done, f, indent=1)
            with open(os.path.join(d, "source.json"), "w") as f:
                json.dump({k: r[k] for k in ("name", "pool", "lang", "group", "license", "git", "rev")
                           if k in r} | {"program": name, "holdout": bool(r.get("holdout")),
                                         "sources": srcs if isinstance(srcs, str) else
                                         [os.path.relpath(s, root) for s in srcs]}, f, indent=1)
            if bld.malware:
                with open(os.path.join(d, "DO-NOT-RUN.txt"), "w") as f:
                    f.write("Built from leaked malware source for static analysis only. These files have no "
                            "execute bit on purpose. Never run them, never chmod +x them, never copy them to "
                            "a shared folder or a git repository.\n")
            spec = derive_spec(os.path.join(d, done[0]["full"]), r, name)
            with open(os.path.join(d, "spec.json"), "w") as f:
                json.dump(spec, f, indent=1)
    if malware:  # the object cache holds malware code too
        for p in glob.glob(os.path.join(a.out, ".obj", "**", "*"), recursive=True):
            if os.path.isfile(p):
                os.chmod(p, NO_EXEC)
    print(f"{made} builds in {a.out}" + (f" ({failed} failed)" if failed else ""), file=sys.stderr)
    return 0


# ----------------------------------------------------------------------------------- the key

def name_facts(name: str) -> tuple[list[str], list[str]]:
    low = name.lower()
    algos = [k for k, rx in NAME_ALGOS if re.search(rx, low)]
    roles = [k for k, rx in NAME_ROLES if re.search(rx, low)]
    return algos, roles


def derive_spec(full: str, r: dict, program: str) -> dict:
    """The answer key of a real program, from its debug build (module doc)."""
    from maid import selfplay
    t = selfplay.Truth(full, {})
    funcs = {}
    for f in t.funcs:
        if f.name in RUNTIME or f.name in funcs:
            continue
        algos, roles = name_facts(f.name)
        funcs[f.name] = {"roles": roles, "algos": algos}
    return {"program": program, "group": r["group"], "pool": r["pool"], "lang": r["lang"],
            "holdout": bool(r.get("holdout")), "capabilities": list(r.get("caps", [])),
            "decidable_roles": DECIDABLE, "algos_complete": False, "opaque_guard": True,
            "derived": True, "functions": funcs}


def cmd_spec(a) -> int:
    by_name = {r["name"]: r for r in load_sources(files=getattr(a, "sources", None))}
    n = 0
    for sj in sorted(glob.glob(os.path.join(a.corpus, "*", "source.json"))):
        d = os.path.dirname(sj)
        with open(sj) as f:
            src = json.load(f)
        with open(os.path.join(d, "builds.json")) as f:
            builds = json.load(f)
        r = by_name.get(src["name"], src)
        spec = derive_spec(os.path.join(d, builds[0]["full"]), r, src["program"])
        with open(os.path.join(d, "spec.json"), "w") as f:
            json.dump(spec, f, indent=1)
        n += 1
    print(f"{n} keys derived", file=sys.stderr)
    return 0


def cmd_list(a) -> int:
    for r in load_sources(a.pool, files=getattr(a, "sources", None)):
        flags = ("holdout " if r.get("holdout") else "") + (f"caps={','.join(r['caps'])}" if r.get("caps") else "")
        print(f"{r['pool']:10} {r['group']:12} {r['name']:14} {r['lang']:5} {r['rev'][:12]} {flags}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list")
    ls.add_argument("--pool", default="all", choices=["all", "opensource", "malware"])
    ls.set_defaults(fn=cmd_list)
    for nm, fn in (("fetch", cmd_fetch), ("build", cmd_build)):
        p = sub.add_parser(nm)
        p.add_argument("--src", required=True, help="where checkouts live")
        p.add_argument("--pool", default="opensource", choices=["all", "opensource", "malware"])
        p.add_argument("--only", help="comma-separated source names or groups")
        p.add_argument("--malware-ok", action="store_true", help="allow the malware pool (analysis machine only)")
        p.set_defaults(fn=fn)
        if nm == "build":
            p.add_argument("--out", required=True)
            p.add_argument("--builds", type=int, default=2, help="build configurations per program")
            p.add_argument("--cc", default="gcc,clang")
            p.add_argument("--sym-share", type=float, default=0.25, help="share of builds maid reads with symbols")
    sp = sub.add_parser("spec")
    sp.add_argument("corpus")
    sp.set_defaults(fn=cmd_spec)
    for p in (ls, sp, *sub.choices.values()):
        if not any(x.dest == "sources" for x in p._actions):
            p.add_argument("--sources", action="append", metavar="FILE",
                           help="more recipes, same format as sources.json (repeatable): your own projects")
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())

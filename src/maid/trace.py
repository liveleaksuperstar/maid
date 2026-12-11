"""Run-and-trace: run a TRUSTED program, confined, under gdb, and record what its functions did.

Static checks (claimcheck.py) read the code; a run shows what it does. For each run in the plan the
program is started under gdb inside procs.run_trace's confinement (no network, own PID namespace,
temporary directory, memory/CPU/file limits, wall-clock timeout) and data/gdbtrace.py records every
call of the program's functions (arguments, return value in rax), every import call through the PLT
(with string arguments), and system calls on files, sockets and processes, each with the program
functions on the stack at that moment. tracecheck.py then checks claims against the result.

Who decides that a program may run is risk.py, never this module: run() refuses unless it is given a
risk.Decision that allows it. Only x86-64 ELF programs on a Linux host with gdb can be traced.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import tempfile
from collections import Counter
from dataclasses import dataclass, field

from . import procs
from .binary import Binary
from .inventory import function_at, inventory

VERSION = "trace-1"
TIMEOUT = 20.0  # seconds per run
MEMORY = 2 << 30  # address-space limit of gdb and the program together
CAP = 200  # calls of one function (or import) recorded per run
MAX_EVENTS = 50_000
MAX_RUNS = 16
MAX_INPUT = 1 << 20  # bytes of stdin or of one input file

# x86-64 Linux system call numbers the tracer stops on
SYSCALLS = {2: "open", 257: "openat", 85: "creat", 87: "unlink", 263: "unlinkat", 82: "rename", 316: "renameat2",
            41: "socket", 42: "connect", 49: "bind", 50: "listen", 44: "sendto", 59: "execve", 322: "execveat",
            57: "fork", 58: "vfork", 62: "kill", 101: "ptrace"}
# import name -> indexes of arguments that are C strings worth recording
STRING_ARGS = {"fopen": [0, 1], "open": [0], "open64": [0], "fopen64": [0, 1], "creat": [0], "unlink": [0],
               "remove": [0], "rename": [0, 1], "system": [0], "popen": [0], "execve": [0], "execv": [0],
               "execvp": [0], "puts": [0], "printf": [0], "fputs": [0], "perror": [0], "getenv": [0],
               "strcmp": [0, 1], "strncmp": [0, 1], "strcasecmp": [0, 1], "strstr": [0, 1], "inet_pton": [1],
               "inet_addr": [0], "gethostbyname": [0], "getaddrinfo": [0, 1], "dlopen": [0], "fprintf": [1],
               "sprintf": [1], "snprintf": [2], "atoi": [0], "strtol": [0], "sscanf": [0, 1]}
SYSTEM_PATHS = ("/etc/", "/usr/", "/lib", "/proc/", "/sys/", "/dev/", "/run/", "/var/run/", "/var/lib/")


class NotAllowed(Exception):
    """The program may not be run: risky, not trusted, a malware signal, or no confinement here."""


@dataclass
class Run:
    """One run of the program: its arguments, stdin, and files created in its working directory."""
    args: list[str] = field(default_factory=list)
    stdin: str = ""
    files: dict[str, str] = field(default_factory=dict)

    @classmethod
    def parse(cls, d: dict) -> "Run":
        args = d.get("args") or []
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise ValueError("a run's args must be a list of strings")
        stdin = d.get("stdin") or ""
        files = d.get("files") or {}
        if not isinstance(stdin, str) or len(stdin) > MAX_INPUT:
            raise ValueError("a run's stdin must be a string of at most 1 MB")
        for name, text in files.items():
            if not isinstance(text, str) or len(text) > MAX_INPUT or "/" in name or name in ("", ".", ".."):
                raise ValueError(f"bad input file {name!r}: a plain name and at most 1 MB of text")
        return cls(list(args), stdin, dict(files))


def load_runs(path: str | None) -> list[Run]:
    """The runs of a --trace-runs file: a JSON list of {"args": [...], "stdin": "...", "files": {...}}.
    No file: one run with no arguments and empty stdin."""
    if not path:
        return [Run()]
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, dict):
        data = data.get("runs") or []
    runs = [Run.parse(d) for d in data]
    if not runs or len(runs) > MAX_RUNS:
        raise ValueError(f"a trace plan has 1 to {MAX_RUNS} runs")
    return runs


def unavailable(binary: Binary) -> str | None:
    """Why this program cannot be traced on this machine, or None."""
    if platform.system() != "Linux":
        return "tracing needs Linux namespaces (this host is not Linux)"
    if platform.machine() not in ("x86_64", "AMD64"):
        return "tracing runs x86-64 programs on an x86-64 host"
    if not shutil.which("unshare"):
        return "tracing needs util-linux `unshare` on PATH (for the namespaces that confine the run)"
    if not shutil.which("gdb"):
        return "tracing needs gdb on PATH"
    if not (binary.format or "").startswith("ELF") or binary.arch != "x86-64":
        return f"only x86-64 ELF programs are traced ({binary.format} {binary.arch})"
    if getattr(binary, "file_type", "") not in ("ET_EXEC", "ET_DYN"):
        return "not an executable"
    return None


def plan(binary: Binary) -> dict:
    """What the tracer stops on: each function's entry and its ret instructions, each PLT stub."""
    funcs = []
    for f in inventory(binary):
        if f.kind != "func" or f.section.startswith(".plt") or f.source == "plt":
            continue
        rets = [i.addr for i in binary.decode(f.lo, f.hi) if i.flow == "ret"]
        funcs.append([f.lo, rets])
    imports = [[a, n.split("@")[0], STRING_ARGS.get(n.split("@")[0], [])] for a, n in (binary.plt_names() or {}).items()]
    return {"funcs": funcs, "imports": imports, "pie": binary.file_type == "ET_DYN",
            "syscalls": {str(k): v for k, v in SYSCALLS.items()}, "cap": CAP, "max_events": MAX_EVENTS,
            "env": {"PATH": "/usr/bin:/bin", "LANG": "C"}}


@dataclass
class FuncTrace:
    calls: int = 0
    returns: Counter = field(default_factory=Counter)  # rax at return (64-bit, unsigned) -> times
    args: list = field(default_factory=list)  # [(rdi..r9), rax or None] per recorded call, first CAP
    callers: set = field(default_factory=set)  # (caller function lo, return address)
    calls_out: set = field(default_factory=set)  # (callee name or "sub_x", return address) direct, as seen
    effects: set = field(default_factory=set)  # effect tags while this function was on the stack
    capped: bool = False

    def as_dict(self) -> dict:
        return {"calls": self.calls, "returns": {str(k): v for k, v in self.returns.items()},
                "args": self.args[:CAP], "callers": sorted(map(list, self.callers)),
                "calls_out": sorted(map(list, self.calls_out)), "effects": sorted(self.effects), "capped": self.capped}

    @classmethod
    def of(cls, d: dict) -> "FuncTrace":
        return cls(d["calls"], Counter({int(k): v for k, v in d["returns"].items()}), [tuple(x) for x in d["args"]],
                   {tuple(x) for x in d["callers"]}, {tuple(x) for x in d["calls_out"]}, set(d["effects"]),
                   d.get("capped", False))


@dataclass
class Trace:
    """What the runs showed, by function (keyed by the function's start address in the file)."""
    funcs: dict[int, FuncTrace] = field(default_factory=dict)
    effects: list = field(default_factory=list)  # [{tag, detail, stack}] program-wide, first 500
    runs: list = field(default_factory=list)  # [{args, exit, signal, complete, output}]
    imports: Counter = field(default_factory=Counter)

    def as_dict(self) -> dict:
        return {"version": VERSION, "funcs": {f"{k:#x}": v.as_dict() for k, v in self.funcs.items()},
                "effects": self.effects[:500], "runs": self.runs, "imports": dict(self.imports)}

    @classmethod
    def of(cls, d: dict) -> "Trace":
        return cls({int(k, 16): FuncTrace.of(v) for k, v in d["funcs"].items()}, d.get("effects", []),
                   d.get("runs", []), Counter(d.get("imports", {})))

    def summary(self) -> str:
        ran = sum(1 for f in self.funcs.values() if f.calls)
        lines = [f"{len(self.runs)} run(s); {ran} functions called"]
        for r in self.runs:
            end = f"signal {r['signal']}" if r.get("signal") else f"exit {r.get('exit')}"
            lines.append(f"  run {r['args']!r}: {end}{'' if r.get('complete') else ' (partial: ' + r.get('why', '') + ')'}")
        tags = Counter(e["tag"] for e in self.effects)
        if tags:
            lines.append("  effects: " + ", ".join(f"{t} x{n}" for t, n in sorted(tags.items())))
        return "\n".join(lines)


def _effect(ev: dict) -> tuple[str, str] | None:
    """An effect tag and detail for a system call or import event, or None."""
    n, r = ev.get("n"), ev.get("r")
    if ev["e"] == "sys":
        a = ev.get("a") or [0] * 6
        if n in ("open", "openat", "creat"):
            path = ev.get("path") or ""
            flags = a[1] if n == "open" else a[2] if n == "openat" else 0o101
            if path.startswith(SYSTEM_PATHS):
                return "file-system", path
            return ("file-write" if n == "creat" or flags & 3 else "file-open"), path
        if n == "socket":
            fam = {1: "unix", 2: "inet", 10: "inet6"}.get(a[0], str(a[0]))
            return ("net-socket" if fam in ("inet", "inet6") else "ipc-socket"), fam
        if n in ("connect", "sendto", "bind"):
            sa = ev.get("sockaddr") or {}
            if sa.get("family") in ("inet", "inet6"):
                return f"net-{n}", f"{sa.get('ip')}:{sa.get('port')}"
            return "ipc-" + n, json.dumps(sa)[:120]
        if n == "listen":
            return "net-listen", ""
        if n in ("execve", "execveat", "fork", "vfork"):
            return "exec", ev.get("path") or n
        if n in ("unlink", "unlinkat", "rename", "renameat2"):
            return "file-delete" if "unlink" in n else "file-rename", ev.get("path") or ""
        if n == "kill":
            return "signal-process", str(a[0])
        if n == "ptrace":
            return "ptrace", str(a[0])
        return None
    if ev["e"] == "import":
        if n in ("system", "popen", "execve", "execv", "execvp", "execl", "execlp", "fork"):
            return "exec", (ev.get("s") or {}).get("0") or n
        if n in ("puts", "printf", "putchar", "putc", "fputs", "fwrite", "fputc", "fprintf", "vprintf", "write"):
            return "output", n
        if n in ("fgets", "getchar", "scanf", "getline", "fread", "read", "getc", "fgetc", "fscanf"):
            return "input", n
        if n in ("getenv", "secure_getenv"):
            return "env-read", (ev.get("s") or {}).get("0") or ""
        if n in ("sleep", "usleep", "nanosleep"):
            return "sleep", str((ev.get("a") or [0])[0])
    return None


def read_events(path: str, binary: Binary, trace: Trace, run: dict) -> None:
    open_calls: dict[int, list] = {}  # function lo -> stack of its open call records (for return values)
    try:
        f = open(path)
    except OSError:
        run.update(complete=False, why="no trace written")
        return
    seen_exit = False
    with f:
        for line in f:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            e = ev.get("e")
            if e == "enter":
                ft = trace.funcs.setdefault(ev["f"], FuncTrace())
                ft.calls += 1
                rec = [tuple(ev["a"]), None]
                if len(ft.args) < CAP:
                    ft.args.append(rec)
                open_calls.setdefault(ev["f"], []).append(rec)
                st = ev.get("stack") or []
                if st and ev.get("from") is not None:
                    ft.callers.add((st[-1], ev["from"]))
                    trace.funcs.setdefault(st[-1], FuncTrace()).calls_out.add((f"sub_{ev['f']:x}", ev["from"]))
            elif e == "ret":
                ft = trace.funcs.setdefault(ev["f"], FuncTrace())
                ft.returns[ev["v"]] += 1
                pend = open_calls.get(ev["f"])
                if pend:
                    pend.pop()[1] = ev["v"]
            elif e == "capped":
                if "f" in ev:
                    trace.funcs.setdefault(ev["f"], FuncTrace()).capped = True
                run["capped"] = True
            elif e in ("import", "sys"):
                st = ev.get("stack") or []
                if e == "import":
                    trace.imports[ev["n"]] += 1
                    if st and ev.get("from") is not None:
                        trace.funcs.setdefault(st[-1], FuncTrace()).calls_out.add((ev["n"], ev["from"]))
                eff = _effect(ev)
                if eff and st:  # nothing on the stack: the dynamic loader's own work, before the program
                    tag, detail = eff
                    for lo in set(st):
                        trace.funcs.setdefault(lo, FuncTrace()).effects.add(tag)
                    if len(trace.effects) < 500:
                        trace.effects.append({"tag": tag, "detail": detail, "stack": st[-8:],
                                              "result": ev.get("r"), "by": ev.get("n")})
            elif e == "exit":
                seen_exit = True
                run["exit"], run["signal"] = ev.get("code"), ev.get("signal")
            elif e in ("error", "cut"):
                run["why"] = ev.get("what") or ev.get("why")
    run["complete"] = seen_exit and not run.get("why")
    if not seen_exit and not run.get("why"):
        run["why"] = "the run did not finish"


def run(binary: Binary, runs: list[Run], decision, timeout: float = TIMEOUT, memory: int = MEMORY,
        log=lambda s: None) -> Trace:
    """Run the program once per Run, confined, and return what the runs showed. decision must be a
    risk.Decision that allows running this binary; anything else raises NotAllowed."""
    from .risk import Decision
    if not isinstance(decision, Decision) or not decision.run or decision.sha256 != binary.sha256:
        raise NotAllowed(getattr(decision, "why", "no decision allows running this program"))
    why = unavailable(binary)
    if why:
        raise NotAllowed(why)
    if not binary.path or not os.path.isfile(binary.path):
        raise NotAllowed("the program is not a file on disk")
    with open(binary.path, "rb") as f:
        data = f.read()
    import hashlib
    if hashlib.sha256(data).hexdigest() != binary.sha256:
        raise NotAllowed("the file changed since it was opened")
    spec = plan(binary)
    gdb, unshare = shutil.which("gdb"), shutil.which("unshare")
    from importlib.resources import files
    script = str(files("maid") / "data" / "gdbtrace.py")
    trace = Trace()
    for i, r in enumerate(runs[:MAX_RUNS]):
        wd = tempfile.mkdtemp(prefix="maid-trace-")
        try:
            prog = os.path.join(wd, "prog")
            with open(prog, "wb") as f:
                f.write(data)
            os.chmod(prog, 0o500)
            for name, text in r.files.items():
                with open(os.path.join(wd, name), "w") as f:
                    f.write(text)
            stdin = None
            if r.stdin:
                stdin = os.path.join(wd, ".stdin")
                with open(stdin, "w") as f:
                    f.write(r.stdin)
            out = os.path.join(wd, ".events.jsonl")
            sp = os.path.join(wd, ".spec.json")
            with open(sp, "w") as f:
                json.dump(dict(spec, out=out, binary=prog), f)
            code, output = procs.run_trace(unshare, gdb, script, prog, r.args, sp, wd, stdin, timeout, memory)
            meta = {"args": r.args, "gdb_exit": code, "output": output[-1500:]}
            read_events(out, binary, trace, meta)
            if code == procs.TRACE_EXIT_NO_CONFINEMENT or meta.get("why") == "no confinement" or (
                    not os.path.exists(out) and "unshare:" in output):
                raise NotAllowed("this host cannot make the namespaces a confined run needs (user, network, "
                                 "PID, mount): " + output.strip()[-200:])
            if code is None:
                meta.update(complete=False, why=f"timed out after {timeout:.0f}s")
            trace.runs.append(meta)
            log(f"[trace] run {i + 1}/{len(runs)} {r.args!r}: "
                + ("complete" if meta.get("complete") else f"partial ({meta.get('why')})"))
        finally:
            shutil.rmtree(wd, ignore_errors=True)
    return trace


def site_function(binary: Binary, ret_addr: int):
    """The function holding the call that returns to ret_addr."""
    return function_at(binary, ret_addr - 1) if ret_addr else None


def store(con, binary: Binary, status: dict, t: "Trace | None", evidence: str = "off") -> None:
    """Record the switch's decision and the trace in the run's database: the report reads "risk", the
    workers' checkers read "trace", the function tasks' gatherers read "trace_evidence"."""
    from .db import set_meta, tx
    from .evidence import EvidenceStore
    with tx(con):
        set_meta(con, "risk", json.dumps(status))
        set_meta(con, "trace", json.dumps(t.as_dict()) if t is not None else "")
        set_meta(con, "trace_evidence", evidence if t is not None else "off")
    if t is not None:
        EvidenceStore(con, binary.sha256).put("trace.run", VERSION, {"runs": len(t.runs)}, t.summary(), t.as_dict())


def decide_and_trace(binary: Binary, risky: bool = True, runs: list[Run] | None = None,
                     timeout: float = TIMEOUT, log=lambda s: None, warn=lambda s: None) -> tuple[dict, "Trace | None"]:
    """The risky switch (risk.py) and, when it allows a run, the trace. Returns (what the report says
    about it, the Trace or None). Never fails the analysis: a refused or failed run leaves it static."""
    from . import risk
    d = risk.decide(binary, risky=risky)
    status = d.as_dict()
    if not d.run:
        if not risky:
            warn(d.why)
        return status, None
    try:
        t = run(binary, runs or [Run()], d, timeout=timeout, log=log)
    except (NotAllowed, OSError, ValueError) as e:
        warn(f"not traced: {e}")
        status.update(run=False, why=f"not traced: {e}")
        return status, None
    log("[trace] " + t.summary().replace("\n", "\n[trace] "))
    status["traced"] = {"runs": len(t.runs), "complete": sum(1 for r in t.runs if r.get("complete")),
                        "functions_called": sum(1 for f in t.funcs.values() if f.calls)}
    return status, t

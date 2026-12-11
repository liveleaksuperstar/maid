"""The coordinator: the only agent that creates tasks. It seeds the board, spawns worker
instances per role, reacts to finished tasks by opening follow-up tasks, reaps expired
leases, and stops the loop when the coverage rule says every part of the binary has passed review
(or when nothing runnable is left).

Task graph:
    triage ──► sweep ──► one func task per function (leaves first), one region task per
           │             non-function region, flow and vm tasks, data tasks; generated junk and
           │             Go runtime/std runs get one junk or library task each, not one per function
           │             └─► module tasks over the functions (each waits for its members),
           │                 then modules of modules, until a handful remain
           ├─► strings
           └─► imports
    (all of the above Done) ──► rollup
"""

from __future__ import annotations

import bisect
import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from . import bottomup, callgraph, chunks, flow, pin, procs, specialists, vm
from .binary import Binary
from .board import Board
from .coverage import Coverage, compute
from .db import connect, get_meta, set_meta, to_db, tx
from .inventory import exec_bytes
from .inventory import data_objects, function_at
from .roles import DEFAULT_WORKERS, ROLES
from .tools import MAX_LIB
from .worker import Outage, Worker
from .llm import usage_of
from .junk import clusters as _clusters
from .inventory import inventory as _inventory


MAX_RESTARTS = 2  # times a dead worker thread is started again (R2)


@dataclass
class RunResult:
    status: str  # complete, stalled, timeout
    coverage: Coverage
    elapsed: float
    workers: dict = field(default_factory=dict)


class Coordinator:
    def __init__(self, db_path: str, binary: Binary, model: Any, workers: dict[str, int] | None = None,
                 lease: float = 120.0, poll: float = 0.05, timeout: float | None = None, strict: bool | str = False,
                 log=print, judge_model: Any = None, model_wait: float = 600.0,
                 critic: str = "headline", synth_model: Any = None, procs: list[list[str]] | None = None,
                 symbolic: bool = True):
        """procs: command lines of extra worker processes (`maid worker ...`), started after the sweep
        and stopped with the run; the rules are CPU-bound Python, so threads share one core (R5)."""
        self.db_path = db_path
        self.proc_argv = procs or []
        self.procs: dict = {}  # name -> Popen
        self.outage = Outage(wait=model_wait)
        self.judge_model = judge_model
        self.critic = critic
        self.symbolic = symbolic
        self.synth_model = synth_model  # the optional big-model pass: the rollup only, user-approved
        self.binary = binary
        self.model = model
        self.counts = dict(DEFAULT_WORKERS, **(workers or {}))
        self.lease = lease
        self.poll = poll
        self.timeout = timeout
        self.strict = strict
        self.log = log
        self.con = connect(db_path)
        self.board = Board(self.con)
        self.stop = threading.Event()
        self.workers: list[Worker] = []
        self.restarts: dict[str, int] = {}  # worker name -> times restarted (R2)
        self.gone: dict[str, str] = {}  # worker name -> why it died for good
        self.stall_reason: str | None = None

    def seed(self) -> None:
        self.binary.sweep()  # outside the transaction: a large sweep must not hold the write lock
        with tx(self.con):
            set_meta(self.con, "sha256", self.binary.sha256)
            set_meta(self.con, "path", self.binary.path)
            if self.binary.image_base is not None:  # so tools that rebase (Ghidra) can map addresses back
                set_meta(self.con, "image_base", f"{self.binary.image_base:#x}")
            set_meta(self.con, "exec_bytes", str(exec_bytes(self.binary)))
            set_meta(self.con, "sweep_cut", str(sum(e - c for c, e in self.binary.sweep_cut.values())))
            set_meta(self.con, "model", getattr(self.model, "name", "?"))
            pins = {"author": pin.describe(self.model)}
            if self.judge_model is not None:
                pins["judge"] = pin.describe(self.judge_model)
            if self.synth_model is not None:
                pins["synthesis"] = pin.describe(self.synth_model)
            set_meta(self.con, "model_pin", json.dumps(pins))
            if self.judge_model is not None:
                set_meta(self.con, "judge_model", getattr(self.judge_model, "name", "?"))
        self.board.add("triage", "binary", priority=100)

    def _worker(self, name: str, role: str) -> Worker:
        w = Worker(name, role, self.db_path, self.binary, self.model, self.stop,
                   self.lease, self.poll, self.strict, judge_model=self.judge_model, outage=self.outage,
                   critic=self.critic, synth_model=self.synth_model, symbolic=self.symbolic)
        w.start()
        return w

    def spawn(self) -> None:
        for role, n in self.counts.items():
            for i in range(n):
                self.workers.append(self._worker(f"{role}-{i + 1}", role))
        for argv in self.proc_argv:
            name = argv[argv.index("--name") + 1]
            self.procs[name] = procs.start(argv)
            self.log(f"[coordinator] started worker process {name} (pid {self.procs[name].pid})")

    def tend(self) -> str | None:
        """Restart worker threads that died (review R2), each at most MAX_RESTARTS times. Returns why
        the run cannot go on when a role has open work and no live worker left, else None."""
        if self.stop.is_set():
            return None
        for k, w in enumerate(self.workers):
            if w.is_alive() or w.name in self.gone:
                continue
            why = w.died or (w.errors[-1] if w.errors else "the thread ended")
            n = self.restarts.get(w.name, 0)
            if n >= MAX_RESTARTS:
                self.gone[w.name] = why
                self.log(f"[coordinator] worker {w.name} died {n + 1} times, not restarted: {why}")
                continue
            self.restarts[w.name] = n + 1
            self.log(f"[coordinator] worker {w.name} died ({why}); restarted ({n + 1}/{MAX_RESTARTS})")
            fresh = self._worker(w.name, w.role)
            fresh.done, fresh.errors = w.done, w.errors
            self.workers[k] = fresh
        if self.procs:  # worker processes may hold any role: their deaths are procs.py's to report
            return None
        live = {w.role for w in self.workers if w.is_alive()}
        for role in {w.role for w in self.workers} - live:
            if role == "verify":
                waiting = self.con.execute("SELECT COUNT(*) FROM tasks WHERE state='review'").fetchone()[0]
            else:
                kinds = ROLES[role]
                if any(kinds and set(kinds) <= set(ROLES[r]) for r in live):
                    continue  # another live role does this work
                marks = ",".join("?" * len(kinds))
                waiting = self.con.execute(f"SELECT COUNT(*) FROM tasks WHERE state IN ('backlog', 'in_progress')"
                                           f" AND kind IN ({marks})", kinds).fetchone()[0] if kinds else 0
            if waiting:
                why = "; ".join(sorted({v for n, v in self.gone.items() if n.startswith(role + "-")}))
                return f"no {role} worker is alive and {waiting} task(s) wait for one ({why})"
        return None

    def _alive(self) -> set[str]:
        return ({w.name for w in self.workers if w.is_alive()}
                | {n for n, p in self.procs.items() if p.poll() is None})

    def _stop_procs(self) -> None:
        procs.stop(list(self.procs.values()))

    def on_done(self, task: dict) -> None:
        kind = task["kind"]
        if kind == "triage":
            self.board.add("sweep", "exec", priority=90, deps=[task["id"]])
            self.board.add("strings", "all", priority=80, deps=[task["id"]])
            self.board.add("imports", "all", priority=80, deps=[task["id"]])
        elif kind == "sweep":
            inv = (task["result"] or {}).get("inventory") or {}
            items = inv.get("items", [])
            sweep_ins = self.binary.sweep()
            calls_to: dict[int, int] = {}
            for insns in sweep_ins.values():
                for ins in insns:
                    if ins.flow == "call" and ins.target is not None:
                        calls_to[ins.target] = calls_to.get(ins.target, 0) + 1
            with tx(self.con):
                for it in items:
                    self.con.execute("INSERT OR IGNORE INTO inventory(kind, key, lo, hi, name, section)"
                                     " VALUES(?,?,?,?,?,?)",
                                     (it["kind"], it["key"], to_db(it["lo"]), to_db(it["hi"]), it["name"], it["section"]))
            members: set[int] = set()

            def junk():
                for group in clusters_of(self.binary, items):  # generated junk: one task, not thousands
                    lo, hi = group[0].lo, group[-1].hi
                    members.update(f.lo for f in group)
                    self.board.add("junk", f"{lo:#x}", lo, hi, 0, {"count": len(group), "name": f"junk_{lo:x}"})
                    self.log(f"[coordinator] {len(group)} generated-looking functions at {lo:#x}-{hi:#x}: one junk task")
            self._enrich(task, "junk clusters", junk)

            def library():
                native: dict[int, str] = {}
                if not getattr(self.binary, "go_library", None):  # Rust std, libstdc++, glibc (libcode.py)
                    native = native_library(self.binary, items)
                    self.binary.library = native
                    if native:
                        set_meta(self.con, "library", json.dumps({f"{a:#x}": w for a, w in sorted(native.items())}))
                runs = library_runs(self.binary, items, members, native or None)
                what = "Go runtime and standard-library" if not native else "library"
                for group in runs:  # toolchain library code: one task per run, so model time goes to own code
                    lo, hi = group[0]["lo"], group[-1]["hi"]
                    members.update(it["lo"] for it in group)
                    payload = {"count": len(group), "name": f"{'golib' if not native else 'lib'}_{lo:x}"}
                    if native:
                        payload["what"] = library_label([native[it["lo"]] for it in group])
                    self.board.add("library", f"{lo:#x}", lo, hi, 1, payload)
                if runs:
                    n = sum(len(g) for g in runs)
                    self.log(f"[coordinator] {n} {what} functions: {len(runs)} library task(s), no function task each")
            self._enrich(task, "library functions", library)
            funcs = [(it["lo"], it["hi"]) for it in items if it["kind"] == "func" and it["lo"] not in members]
            edges: dict = {}
            height: dict = {}

            def graph():
                edges.update(bottomup.call_edges(sweep_ins, funcs))
                height.update(bottomup.heights(edges))
            self._enrich(task, "call-graph heights", graph)

            def limits():  # the call and jump sites whose target static analysis cannot name
                summary, kept = callgraph.summarize(
                    callgraph.classify(self.binary),
                    skip=lambda a: self._in_library(a) or getattr(function_at(self.binary, a), "lo", None) in members)
                callgraph.store(self.con, summary, kept)
                if summary.unresolved:
                    self.log(f"[coordinator] call graph: {summary.unresolved} call site(s) with a target decided "
                             f"at run time, in {summary.funcs_with_unresolved} function(s); "
                             f"{summary.candidates} with candidate targets only")
            self._enrich(task, "call-graph limits", limits)
            func_ids: dict[int, int] = {}
            chunked = getattr(self.model, "name", "heuristic") != "heuristic"
            from .limits import load as load_limits
            part_insns = load_limits(self.con).part_insns  # the run's part size (limits.py)
            for it in items:
                if it["kind"] == "func" and it["lo"] in members:
                    continue
                # Bottom-up: leaves first, so a caller is explained with its callees' verified notes
                # in hand; among equals, the most-called first.
                pri = 0
                if it["kind"] == "func":
                    pri = 10 + 2 * max(0, 15 - height.get(it["lo"], 0)) + (1 if calls_to.get(it["lo"], 0) > 1 else 0)
                payload = {"name": it["name"], "section": it["section"], "source": it["source"]}
                deps: list[int] = []
                if it["kind"] == "func" and chunked:  # too long for one prompt: read in parts (chunks.py)
                    parts = chunks.plan(self.binary, it["lo"], it["hi"], part=part_insns)
                    for k, (plo, phi) in enumerate(parts, 1):
                        deps.append(self.board.add("chunk", f"{it['lo']:#x}/{k}", plo, phi, pri + 1,
                                                   {"name": f"sub_{it['lo']:x} part {k} of {len(parts)}",
                                                    "func": f"{it['lo']:#x}", "func_hi": f"{it['hi']:#x}",
                                                    "part": k, "parts": len(parts)}))
                    if deps:
                        payload["chunks"] = deps
                tid = self.board.add(it["kind"], it["key"], it["lo"], it["hi"], pri, payload, deps=deps)
                if it["kind"] == "func":
                    func_ids[it["lo"]] = tid
            self._enrich(task, "modules", lambda: self._modules(funcs, edges, func_ids))

            def flows():
                srcs = flow.sites(self.binary) if flow.arg_regs(self.binary) else []
                srcs = [(site, src) for site, src in srcs if not self._in_library(site)]
                for site, src in srcs:  # one task per input read: where does it go?
                    self.board.add("flow", f"{site:#x}", None, None, 5,
                                   {"site": f"{site:#x}", "source": src, "name": f"flow_{site:x}"})
                if srcs:
                    self.log(f"[coordinator] {len(srcs)} input sources: one flow task each")
            self._enrich(task, "flow sites", flows)

            def vms():
                for it in vm.interpreters(self.binary):
                    if self._in_library(it.dispatch):  # the Go runtime's own switch tables
                        continue
                    self.board.add("vm", f"{it.dispatch:#x}", None, None, 4,
                                   {"dispatch": f"{it.dispatch:#x}", "func": it.func, "name": f"vm_{it.dispatch:x}",
                                    "cases": len(it.targets)})
                    self.log(f"[coordinator] {it.func} looks like a bytecode interpreter: one vm task")
            self._enrich(task, "interpreters", vms)
            data: list = []

            def objects():
                data.extend(data_objects(self.binary))
                with tx(self.con):
                    for d in data:
                        self.con.execute("INSERT OR IGNORE INTO inventory(kind, key, lo, hi, name, section)"
                                         " VALUES(?,?,?,?,?,?)",
                                         ("data", f"{d.lo:#x}", to_db(d.lo), to_db(d.hi), d.name, d.section))
                for d in data:
                    self.board.add("data", f"{d.lo:#x}", d.lo, d.hi, 0,
                                   {"name": d.name, "section": d.section, "source": d.source})
            self._enrich(task, "data objects", objects)
            self.log(f"[coordinator] inventory: {sum(1 for i in items if i['kind'] == 'func')} functions, "
                     f"{sum(1 for i in items if i['kind'] == 'region')} regions, {len(data)} data objects")
        self.board.mark_processed(task["id"])

    def _in_library(self, addr: int) -> bool:
        """addr is inside toolchain library code (the Go runtime and standard library, or what
        libcode.py found: Rust std, libstdc++, glibc): its flows and interpreters are the
        toolchain's, not the program's, and a library task already covers the function."""
        lib = getattr(self.binary, "go_library", None) or getattr(self.binary, "library", None)
        f = function_at(self.binary, addr) if lib else None
        return bool(f and f.lo in lib)

    def _enrich(self, task: dict, what: str, step) -> bool:
        """One optional step after the sweep. A bug in it costs that enrichment, not the run: before
        R3, an exception here left the sweep Done but unprocessed, and --resume hit it again."""
        try:
            step()
            return True
        except Exception as e:  # noqa: BLE001 - logged on the board, the run goes on without it
            msg = f"{what} skipped after an error: {type(e).__name__}: {e}"
            self.log(f"[coordinator] {msg}")
            self.board.post(task["id"], "coordinator", "comment", {"attempt": task["attempts"], "text": msg})
            return False

    def _modules(self, funcs: list[tuple[int, int]], edges: dict, func_ids: dict[int, int]) -> None:
        """Module tasks over the functions, then modules of modules, so the rollup reads a few
        cited summaries. Each waits for its members (deps); small binaries need none."""
        if len(funcs) < bottomup.MIN_FUNCS:
            return
        hi_of = dict(funcs)
        level = []  # (task id, lo, hi)
        for group in bottomup.modules([lo for lo, _ in funcs], edges):
            lo, hi = group[0], hi_of[group[-1]]
            tid = self.board.add("module", f"L1:{lo:#x}", lo, hi, 3,
                                 {"level": 1, "name": f"mod_{lo:x}", "members": [func_ids[f] for f in group],
                                  "funcs": len(group)}, deps=[func_ids[f] for f in group])
            level.append((tid, lo, hi))
        first, depth = len(level), 1
        while len(level) > bottomup.FAN:
            depth += 1
            nxt = []
            for chunk in bottomup.chunks(level):
                lo, hi = chunk[0][1], chunk[-1][2]
                ids = [c[0] for c in chunk]
                tid = self.board.add("module", f"L{depth}:{lo:#x}", lo, hi, 2,
                                     {"level": depth, "name": f"mod{depth}_{lo:x}", "members": ids}, deps=ids)
                nxt.append((tid, lo, hi))
            level = nxt
        self.log(f"[coordinator] {first} modules over {len(funcs)} functions, {depth} level(s)")

    def _specialists(self) -> None:
        """Once every function is explained: one task per domain over the functions it touches."""
        picked = specialists.select(self.con, self.binary.sha256)
        for domain, ids in picked.items():
            for i in range(0, len(ids), specialists.MAX_MEMBERS):
                part = ids[i:i + specialists.MAX_MEMBERS]
                key = f"{domain}:{i // specialists.MAX_MEMBERS}"
                self.board.add("special", key, None, None, 6,
                               {"domain": domain, "members": part, "name": f"{domain}_{i // specialists.MAX_MEMBERS}"},
                               deps=part)
        with tx(self.con):
            set_meta(self.con, "specialists", ",".join(f"{d}={len(v)}" for d, v in picked.items()) or "none")
        if picked:
            self.log("[coordinator] specialists: " + ", ".join(f"{d} over {len(v)} functions" for d, v in picked.items()))

    def run(self) -> RunResult:
        start = time.time()
        self.seed()
        self.spawn()
        status = "stalled"
        last = None
        last_counts = None
        cov = None
        pause = self.poll
        turn = time.monotonic()
        try:
            while True:
                gap = time.monotonic() - turn - pause
                if gap > max(30.0, 20 * pause):  # the machine slept (or was stopped): nobody was slow (R2)
                    n = self.board.extend_leases(gap)
                    self.log(f"[coordinator] {gap:.0f} s passed between turns (sleep?): {n} lease(s) extended")
                turn = time.monotonic()
                dead = self.tend()
                if dead:
                    self.stall_reason = dead
                    self.log(f"[coordinator] stalled: {dead}")
                    status = "stalled"
                    break
                self.board.reap(alive=self._alive())
                for tid, gone in self.board.release_blocked_deps():
                    self.log(f"[coordinator] task {tid} goes on without blocked task(s) {', '.join(map(str, gone))}")
                for t in self.board.unprocessed_done():
                    self.on_done(t)
                counts = self.board.counts()
                if cov is None or counts != last_counts:  # coverage changes only when a task moves (R4)
                    cov = compute(self.con)
                    pause = self.poll
                else:  # idle: back off to at most 1 s, so the loop does not compete with the workers
                    pause = min(1.0, pause * 2)
                last_counts = counts
                if (cov.functions_total and cov.functions_done == cov.functions_total
                        and get_meta(self.con, "specialists") is None):
                    self._specialists()
                    cov = compute(self.con)
                if cov.ready_for_rollup and self.board.find("rollup", "all") is None:
                    self.board.add("rollup", "all", priority=100)
                    cov = compute(self.con)
                snap = (self.board.counts(), cov.functions_done, cov.bytes_done)
                snap = (*snap, self.outage.down, self.outage.degraded())
                if snap != last and self.outage.down:
                    self.log("[coordinator] model unavailable: tasks wait for it" if not self.outage.degraded()
                             else "[coordinator] model still unavailable: going on with the rules alone, "
                                  "probing for the model")
                if snap != last:
                    c = snap[0]
                    self.log(f"[coordinator] backlog={c['backlog']} in_progress={c['in_progress']} "
                             f"review={c['review']} done={c['done']} blocked={c['blocked']} | functions "
                             f"{cov.functions_done}/{cov.functions_total} bytes {cov.bytes_done}/{cov.exec_bytes}")
                    last = snap
                if cov.complete:
                    status = "complete"
                    break
                if cov.open_tasks == 0 and not self.board.unprocessed_done():
                    # only Blocked work remains, or nothing left to open; a file in which no executable
                    # byte was found says so instead of looking like a failed analysis (C1)
                    status = "unreadable" if cov.catalog_done.get("sweep") and not cov.exec_bytes else "stalled"
                    if status == "unreadable":
                        self.log("[coordinator] unreadable: no executable bytes found")
                    break
                if self.timeout and time.time() - start > self.timeout:
                    status = "timeout"
                    break
                time.sleep(pause)
        except KeyboardInterrupt:  # Ctrl-C: stop the workers and still return, so the report is written
            status = "interrupted"
        finally:
            self.stop.set()
            self._stop_procs()
            for w in self.workers:
                w.join(timeout=10)
            with tx(self.con):
                set_meta(self.con, "elapsed", f"{time.time() - start:.1f}")
                set_meta(self.con, "status", status)
                set_meta(self.con, "model_answers", str(self.outage.answers))
                set_meta(self.con, "rules_only_tasks", str(self.outage.rules_only))
                if status == "stalled":
                    set_meta(self.con, "stall_reason", self.stall_reason or "only blocked work remains")
                record_usage(self.con, {"author": usage_of(self.model), "judge": usage_of(self.judge_model),
                                               "synthesis": usage_of(self.synth_model)})
        return RunResult(status, compute(self.con), time.time() - start,
                         {w.name: {"done": w.done, "errors": w.errors} for w in self.workers}
                         | {n: {"process": p.pid, "exit": p.returncode} for n, p in self.procs.items()})


def record_usage(con, by_model: dict) -> None:
    """Add this process's model usage to the run's totals (meta usage), so a resumed run and extra
    worker processes add up. Call inside a transaction. A process killed outright loses its share."""
    from .llm import merge_usage
    total = json.loads(get_meta(con, "usage") or "{}")
    for role, u in by_model.items():
        if u:
            total[role] = merge_usage(total.get(role, {}), u)
    set_meta(con, "usage", json.dumps(total))


def native_library(binary: Binary, items: list[dict]) -> dict[int, str]:
    """The toolchain library functions of a non-Go binary (libcode.py), with why each one is;
    empty unless there are at least libcode.MIN_GROUP of them."""
    from . import kb, libcode
    funcs = [(it["lo"], it["hi"], it["name"]) for it in items if it["kind"] == "func"]
    con = kb.connect()
    try:
        found = libcode.find(binary, funcs, con)
    finally:
        if con is not None:
            con.close()
    return found if len(found) >= libcode.MIN_GROUP else {}


def library_label(whys: list[str]) -> str:
    """What a run of native library functions is, from why each was found: the library most of
    them were matched to by name or knowledge base, else plain "library"."""
    named: dict[str, int] = {}
    for w in whys:
        src, _, what = w.partition(": ")
        if src in ("name", "kb"):
            lib = what.split(" rustc ")[0].split(" g++ ")[0].split(" gcc ")[0].split(" (")[0].strip()
            named[lib] = named.get(lib, 0) + 1
    return max(named, key=lambda k: named[k]) if named else "library"


def library_runs(binary: Binary, items: list[dict], taken: set[int], native: dict | None = None) -> list[list[dict]]:
    """Runs of adjacent toolchain library functions (Binary.go_library, or `native` from
    libcode.py), each at most MAX_LIB long. A run never spans a function of the program's own,
    so a library task's range covers library functions only."""
    lib = native if native is not None else getattr(binary, "go_library", None)
    if not lib:
        return []
    starts = sorted(lib)

    def inside(a: int) -> bool:  # a start, or an entry point inside one (runtime.duffzero is called mid-way)
        if a in lib:
            return True
        if native is not None:
            return False
        k = bisect.bisect_right(starts, a) - 1
        return k >= 0 and a < starts[k] + binary.symbols.get(starts[k], ("", 0))[1]
    out: list[list[dict]] = []
    run: list[dict] = []
    for it in sorted((i for i in items if i["kind"] == "func"), key=lambda i: i["lo"]):
        if inside(it["lo"]) and it["lo"] not in taken and (not run or run[-1]["section"] == it["section"]):
            run.append(it)
            if len(run) == MAX_LIB:
                out.append(run)
                run = []
            continue
        if run:
            out.append(run)
        run = [it] if inside(it["lo"]) and it["lo"] not in taken else []
    if run:
        out.append(run)
    return out


def clusters_of(binary: Binary, items: list[dict]):
    """Junk clusters among the sweep's functions (the inventory the sweep reported)."""
    los = {it["lo"] for it in items if it["kind"] == "func"}
    return _clusters(binary, [i for i in _inventory(binary) if i.kind == "func" and i.lo in los])

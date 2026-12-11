"""A worker instance: claims tasks for its role off the board, does them, hands them to Review.

Workers run as threads inside `maid run`, or as separate processes via `maid worker`;
both share the board through the same SQLite file, so the locking story is identical.
"""

from __future__ import annotations

import json
import re
import threading
import time
import traceback
from typing import Any

from . import bottomup, critic, ledger
from .agent import AgentResult, run_agent
from .binary import Binary
from .board import Board, Conflict
from .db import connect, tx
from .evidence import EvidenceStore
from .heuristic import HeuristicModel
from .llm import ModelUnavailable
from .roles import ROLES, make_context
from .tools import VERSION as TOOLS_VERSION, Tools
from .validator import INTERPRETIVE, Validator
from .verify import latest, marks, review, write_notes


class Heartbeat(threading.Thread):
    """Keeps a claim's lease alive while a slow model thinks, on its own connection."""

    def __init__(self, db_path: str, task_id: int, actor: str, lease: float):
        super().__init__(daemon=True)
        self.db_path, self.task_id, self.actor, self.lease = db_path, task_id, actor, lease
        self.halt = threading.Event()
        self.lost = False

    def run(self) -> None:
        con = connect(self.db_path)
        board = Board(con)
        try:
            while not self.halt.wait(self.lease / 3):
                try:
                    board.heartbeat(self.task_id, self.actor, self.lease)
                except Conflict:
                    self.lost = True
                    return
        finally:
            con.close()

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.halt.set()
        self.join(timeout=5)


def trivial_region(binary: Binary, task: dict) -> bool:
    """Padding and import-stub regions are classified by rule, not by the model."""
    if task["kind"] != "region":
        return False
    if binary.is_stub_section(binary.section_for(task["lo"])):
        return True
    insns = binary.decode(task["lo"], task["hi"], limit=4096)
    return bool(insns) and all(i.pad or i.text == "add byte ptr [rax], al"
                               for i in insns)


class Outage:
    """Shared by a run's workers: since when the model has been unreachable.

    For the first `wait` seconds tasks that need the model are given back and wait (a crashed
    server is often restarted). After that the run goes on degraded: the rules still write every
    fact, tasks are marked as done without the model, and the model is probed every `probe`
    seconds so the run picks it up again when it returns."""

    def __init__(self, wait: float = 600.0, probe: float = 30.0):
        self.wait, self.probe = wait, probe
        self.since: float | None = None
        self.last_probe = 0.0
        self.lock = threading.Lock()
        self.answers = 0  # model calls that came back: 0 at the end of a run means the rules wrote it all
        self.rules_only = 0  # tasks marked done without the model while degraded

    def failed(self) -> None:
        with self.lock:
            if self.since is None:
                self.since = time.time()

    def ok(self) -> None:
        with self.lock:
            self.since = None

    def answered(self) -> None:
        """The author model replied for a task (a review that never asked the judge does not count)."""
        with self.lock:
            self.since = None
            self.answers += 1

    @property
    def down(self) -> bool:
        return self.since is not None

    def degraded(self) -> bool:
        return self.since is not None and time.time() - self.since >= self.wait

    def skip_model(self) -> bool:
        """Degraded and not yet time to probe: do not even try the model for this task."""
        if not self.degraded():
            return False
        with self.lock:
            if time.time() - self.last_probe >= self.probe:
                self.last_probe = time.time()
                return False
        return True


CLAIM_FAILURES = 5  # board errors in a row before a worker stops and leaves it to the coordinator (R2)
REVIEW_FAILURES = 2  # reviews of one attempt that raise before the task is Blocked (R1)

RULES = HeuristicModel()
# Enumerations: the rules list everything and a model only restates it (seen in real runs as facts
# relabelled "hypothesis"). Interpretation happens in triage, function, region and rollup tasks.
RULES_ONLY = frozenset({"sweep", "strings", "imports", "data", "junk", "library"})


class Worker(threading.Thread):
    def __init__(self, name: str, role: str, db_path: str, binary: Binary, model: Any,
                 stop: threading.Event, lease: float = 120.0, poll: float = 0.05, strict: bool | str = False,
                 judge_model: Any = None, outage: Outage | None = None, critic: str = "headline",
                 synth_model: Any = None, symbolic: bool = True):
        super().__init__(name=name, daemon=True)
        if role not in ROLES:
            raise ValueError(f"unknown role {role!r}")
        self.role = role
        self.db_path = db_path
        self.binary = binary
        self.model = model
        self.stop = stop
        self.lease = lease
        self.poll = poll
        self.judge_mode = {True: "all", False: "off", None: "off"}.get(strict, strict)  # type: ignore[arg-type]
        self.judge_model = judge_model  # a second model, so the author does not grade its own claims
        self.critic = critic
        self.synth_model = synth_model
        self.symbolic = symbolic  # check claims about values and branches by symbolic execution
        self._checker = None
        self.done = 0
        self.errors: list[str] = []
        self.died: str | None = None  # why the loop ended early, for the coordinator
        self.outage = outage or Outage()

    def run(self) -> None:
        con = connect(self.db_path)
        board = Board(con)
        store = EvidenceStore(con, self.binary.sha256)
        tools = Tools(self.binary, store)
        validator = Validator(store, self.binary.known_names())
        failures = 0
        while not self.stop.is_set():
            try:  # a database error here used to end the thread unnoticed (review R2)
                if self.role == "verify":
                    task = board.claim_review(self.name, self.lease)
                else:
                    task = board.claim(ROLES[self.role], self.name, self.lease)
            except Exception as e:  # noqa: BLE001 - back off, and after a few in a row let the coordinator know
                failures += 1
                self.errors.append(f"claim failed: {e!r}")
                if failures >= CLAIM_FAILURES:
                    self.died = f"could not claim work {failures} times in a row: {e!r}"
                    break
                self.stop.wait(min(5.0, 0.1 * 2 ** failures))
                continue
            failures = 0
            if task is None:
                self.stop.wait(self.poll)
                continue
            try:
                with Heartbeat(self.db_path, task["id"], self.name, self.lease):
                    if self.role == "verify":
                        self._verify(board, store, validator, task)
                    else:
                        self._work(board, tools, validator, task)
                self.done += 1
            except Conflict as e:  # lost the lease; someone else has it now
                self.errors.append(f"task {task['id']}: {e}")
            except ModelUnavailable as e:  # not the task's fault: give it back unharmed and wait
                self.outage.failed()
                self.errors.append(f"task {task['id']}: {e}")
                board.post(task["id"], self.name, "comment", {"text": f"model unavailable, task given back: {e}"})
                try:
                    if self.role == "verify":
                        board.unreview(task["id"], self.name)
                    else:
                        board.giveback(task["id"], self.name, "model unavailable")
                except Conflict:
                    pass
                self.stop.wait(min(10.0, self.outage.wait / 10 or 0.01))
            except Exception as e:  # noqa: BLE001 - report and give the task back
                self.errors.append(f"task {task['id']}: {e!r}")
                trace = traceback.format_exc()[-2000:]
                try:
                    board.post(task["id"], self.name, "error", {"error": repr(e), "trace": trace,
                                                                "attempt": task["attempts"],
                                                                "review": self.role == "verify"})
                    if self.role != "verify":
                        board.release(task["id"], self.name, repr(e))
                    else:
                        self._review_failed(board, task, e, trace)
                except Conflict:
                    pass
                except Exception as e2:  # noqa: BLE001 - the database itself failed: the loop's backoff handles it
                    self.errors.append(f"task {task['id']}: could not give it back: {e2!r}")
        con.close()

    def _post_shown(self, board: Board, task: dict, shown: set) -> None:
        """How much of the function the model saw: instructions whose line was in its prompt (C1)."""
        total = {i.addr for i in self.binary.decode(task["lo"], task["hi"])}
        if not total:
            return
        seen = len(shown & total)
        board.post(task["id"], self.name, "comment", {"attempt": task["attempts"], "shown": round(seen / len(total), 3),
                                                      "shown_insns": seen, "total_insns": len(total)})

    def _review_failed(self, board: Board, task: dict, e: Exception, trace: str) -> None:
        """A review that raised: give the task back to the review queue at once, and after
        REVIEW_FAILURES failures on the same attempt, Block it with the error as the reason. It used
        to wait for its lease and be retried for ever (review R1)."""
        n = sum(1 for m in board.thread(task["id"]) if m["kind"] == "error" and m["body"].get("review")
                and m["body"].get("attempt") == task["attempts"])
        if n >= REVIEW_FAILURES:
            why = f"review failed {n} times: {e!r}"
            board.post(task["id"], self.name, "comment", {"attempt": task["attempts"], "blocked": why[:500],
                                                          "trace": trace})
            board.fail_review(task["id"], self.name, why)
        else:
            board.unreview(task["id"], self.name)

    def _work(self, board: Board, tools: Tools, validator: Validator, task: dict) -> None:
        attempt = task["attempts"]
        feedback = "\n".join(
            "; ".join(m["body"].get("reasons", [])) for m in board.thread(task["id"]) if m["kind"] == "review"
            and not m["body"].get("approved")
        )
        ctx = make_context(tools, task, feedback)
        if task["kind"] in ("func", "chunk"):  # the callees' verified notes, so the model builds on proven facts
            ctx.evidence = self._callee_notes(board, tools, task) + ctx.evidence
        ctx.refuted, ctx.hypotheses = ledger.for_task(board.con, task, _names(task, tools, ctx),
                                                      everything=task["kind"] == "rollup")
        ctx.refuted_cites = ledger.refuted_cites(board.con, ctx.refuted)
        model = RULES if task["kind"] in RULES_ONLY or trivial_region(self.binary, task) else self.model
        if task["kind"] == "rollup" and self.synth_model is not None:  # the big-model pass, if the user allowed it
            model = self.synth_model
        board.post(task["id"], self.name, "comment", {"attempt": attempt, "text": f"claimed by {self.name}",
                                                      "model": getattr(model, "name", "?")})
        beat = lambda: board.heartbeat(task["id"], self.name, self.lease)  # noqa: E731
        # Tools think: the rules write every mechanical claim (calls, references, strings, layout) first.
        # The model then sees those as proven notes and adds what needs judgement: behaviour, purpose,
        # names. The call graph never depends on the model remembering to mention a call.
        res = run_agent(ctx, RULES, validator, heartbeat=beat)
        by_rules = {c["claim"] for c in res.accepted}
        rules_rejected = len(res.rejected)  # the first rejections, if any, are the rules' own (eval splits them)
        stub = any(" is probably the runtime stub " in c["claim"] for c in res.accepted)
        if type(model) is not HeuristicModel and not stub:  # a real model (or a test double) adds claims
            ctx.heuristic_done = False
            if res.accepted:  # facts are covered: the model may only interpret, briefly
                ctx.kinds, ctx.max_claims = INTERPRETIVE, getattr(getattr(tools, "limits", None), "claims", 4)
                # the proven claims as one citable record, so an interpretation can quote what it builds on
                cites = list(dict.fromkeys(ci["ev"] for c in res.accepted for ci in c["cites"]))
                ctx.evidence.append(tools.store.put(
                    "rules.proven", TOOLS_VERSION, {"task": task["id"], "attempt": attempt},
                    "; claims proven by the rules for this task\n" + "\n".join(c["claim"] for c in res.accepted),
                    [c["claim"] for c in res.accepted], task["lo"], task["hi"], derived_from=cites))
                ctx.notes_cited = True
            more = self._interpret(board, task, ctx, model, validator, beat)
            if task["kind"] in ("func", "chunk") and more.steps and not task["payload"].get("chunks"):
                self._post_shown(board, task, more.shown)
            seen = {c["claim"] for c in res.accepted}
            res.accepted += [c for c in more.accepted if c["claim"] not in seen]
            res.rejected += more.rejected
            res.dropped += more.dropped
            res.tool_errors += more.tool_errors
            res.steps += more.steps
            res.repeats += more.repeats
        # The attempt's posts and its hand-over to review are one transaction, and only for the worker
        # that still owns the task. Posted one by one, a kill between two posts left half an attempt in
        # the thread, and a worker that had lost its lease posted next to the new owner's claims: review
        # reads every post that carries the attempt's number.
        with tx(board.con):
            board.must_hold(task["id"], self.name)
            board.post(task["id"], self.name, "evidence", {"attempt": attempt, "ev": ctx.evidence})
            for c in res.accepted:
                board.post(task["id"], self.name, "claim", {"attempt": attempt, "claim": c,
                                                            "by": "rules" if c["claim"] in by_rules else "model"})
            for k, r in enumerate(res.rejected):
                board.post(task["id"], self.name, "rejected", {"attempt": attempt, **r,
                                                               "by": "rules" if k < rules_rejected else "model"})
                if ledger.refutable(r["errors"]):
                    ledger.refute(board.con, task, r["claim"], "; ".join(r["errors"]), "validator")
            for r in res.dropped:
                board.post(task["id"], self.name, "dropped", {"attempt": attempt, **r})
            for e in res.tool_errors:
                board.post(task["id"], self.name, "error", {"attempt": attempt, "error": e})
            board.submit(task["id"], self.name, {
                "attempt": attempt, "accepted": len(res.accepted), "rejected": len(res.rejected), "steps": res.steps,
                "repeats": res.repeats,
                "inventory": _inventory(tools, ctx) if task["kind"] == "sweep" else None,
            })

    def _callee_notes(self, board: Board, tools: Tools, task: dict, cap: int = 12) -> list[str]:
        targets = []
        for ins in self.binary.decode(task["lo"], task["hi"]):
            if ins.flow == "call" and ins.target is not None and ins.target not in targets:
                targets.append(ins.target)
        per: list[list[str]] = []
        for t in targets:
            callee = board.find("func", f"{t:#x}")
            if callee and callee["state"] == "done":
                per.append(tools.store.notes_for_task(callee["id"]))
        return bottomup.ranked(tools.store, per, cap)  # what callees do first; callees take turns

    def _interpret(self, board: Board, task: dict, ctx, model: Any, validator: Validator, beat):
        """The model's step. Raises ModelUnavailable while an outage is young; once the run is
        degraded, returns an empty result and marks the task as done without the model."""
        if not self.outage.skip_model():
            try:
                res = run_agent(ctx, model, validator, heartbeat=beat)
                self.outage.answered()
                return res
            except ModelUnavailable:
                self.outage.failed()
                if not self.outage.degraded():
                    raise
        with self.outage.lock:
            self.outage.rules_only += 1
        board.post(task["id"], self.name, "comment", {"attempt": task["attempts"], "degraded": "model unavailable",
                                                      "text": "done by the rules alone; the model was unavailable"})
        return AgentResult()

    def _verify(self, board: Board, store: EvidenceStore, validator: Validator, task: dict) -> None:
        judge = (self.judge_model or self.model) if self.judge_mode != "off" else None
        if judge is not None and self.outage.skip_model():
            judge = None
        try:
            ok, reasons, claims, disputed = review(task, board.thread(task["id"]), store, validator, judge,
                                                   self.judge_mode, self.checker(), *self.keep_gate(board.con))
            if judge is not None:
                self.outage.ok()
        except ModelUnavailable:
            self.outage.failed()
            if not self.outage.degraded():
                raise
            judge = None
            ok, reasons, claims, disputed = review(task, board.thread(task["id"]), store, validator, None, "off",
                                                   self.checker(), *self.keep_gate(board.con))
        # What review decided goes to the thread and the ledger only while this reviewer still holds the
        # task, each step as one transaction: a reviewer whose lease ran out used to post its disputes,
        # refute claims in the ledger and post an approval before `approve` found the task taken.
        with tx(board.con):
            board.must_hold(task["id"], self.name, review=True)
            if judge is None and self.judge_mode != "off":
                board.post(task["id"], self.name, "comment", {"attempt": task["attempts"],
                                                              "degraded": "judge unavailable",
                                                              "text": "reviewed without the entailment check"})
            for c in disputed:
                by = c.pop("struck_by", None)  # blind, calibration; the judge and a symbolic check post without one
                board.post(task["id"], self.name, "disputed", {"attempt": task["attempts"], "claim": c,
                                                               **({"by": by} if by else {})})
                why = c.get("judge_reason") or ""
                if by == "calibration":
                    continue  # a low score is not a refutation: the claim may be restated on better evidence
                if (c.get("check") or {}).get("result") == "refuted" or by == "blind":
                    ledger.refute(board.con, task, c, why, self.name)
                elif not self.ledger_disputes(board.con):
                    continue  # --ledger-disputes off: the judge's opinion stays in this thread
                else:
                    ledger.refute(board.con, task, c, "disputed by the entailment check" + (f": {why}" if why else ""),
                                  self.name)
        if ok and judge is not None and self.critic != "off":
            ok, reasons, claims = self._critique(board, store, task, claims, judge)
        with tx(board.con):
            board.must_hold(task["id"], self.name, review=True)
            if ok:
                for c in claims:
                    if c.get("kind") == "hypothesis":
                        ledger.hypothesis(board.con, task, c, self.name)
                    if ledger.reopen(board.con, task, c):
                        board.post(task["id"], self.name, "comment", {"attempt": task["attempts"],
                                                                      "ledger": "reopened a refuted claim on new evidence"})
                    done = ledger.resolve(board.con, task, c)
                    if done:
                        board.post(task["id"], self.name, "comment", {"attempt": task["attempts"], "ledger": done})
                notes = write_notes(task, claims, store)
                board.post(task["id"], self.name, "review", {"attempt": task["attempts"], "approved": True,
                                                             "notes": notes, "judge": self.judge_mode
                                                             if judge is not None else "off",
                                                             "marks": marks(claims)})
                board.approve(task["id"], self.name)
            else:
                board.post(task["id"], self.name, "review", {"attempt": task["attempts"], "approved": False,
                                                             "reasons": reasons})
                board.reject(task["id"], self.name, reasons)

    def keep_gate(self, con) -> tuple:
        """(blind checker, calibrated keep gate) for review, from the run's "keep_gate" meta that `maid run`
        writes, so worker processes (--procs) use the same settings. Built once per worker."""
        if getattr(self, "_keep", None) is None:
            from .db import get_meta
            blind = gate = None
            try:
                conf = json.loads(get_meta(con, "keep_gate") or "{}")
            except ValueError:
                conf = {}
            if conf.get("blind", True):  # on unless the run turned it off
                from .blindcheck import BlindChecker
                blind = BlindChecker(self.binary)
            if conf.get("calibration"):
                from .calibrate import KeepGate
                gate = KeepGate(conf["calibration"], conf.get("target"), conf.get("confidence"), conf.get("mode"))
            self._keep = (blind, gate)
        return self._keep

    def ledger_disputes(self, con) -> bool:
        """Whether a judge dispute goes to the refuted ledger (the run's "keep_gate" meta; on unless
        `--ledger-disputes off`)."""
        if getattr(self, "_ledger_disputes", None) is None:
            from .db import get_meta
            try:
                conf = json.loads(get_meta(con, "keep_gate") or "{}")
            except ValueError:
                conf = {}
            self._ledger_disputes = bool(conf.get("ledger_disputes", True))
        return self._ledger_disputes

    def checker(self):
        """The symbolic claim checker for this worker's binary, built once (it caches paths)."""
        if not self.symbolic:  # the trace checks still run when the program was traced
            if getattr(self, "_trace_only", None) is None:
                from .tracecheck import Combined
                t = self._traced()
                self._trace_only = Combined(None, t) if t is not None else False
            return self._trace_only or None
        if self._checker is None:
            from .claimcheck import Checker
            try:
                self._checker = Checker(self.binary)
            except Exception:  # an unreadable binary is the rest of the run's problem, not review's
                self.symbolic = False
                return None
            traced = self._traced()
            if traced is not None:  # the user's trusted program was run (`--no-risky`): its trace checks too
                from .tracecheck import Combined
                self._checker = Combined(self._checker, traced)
        return self._checker

    def _traced(self):
        """The trace checker for this run, when the program was traced (risk.py, trace.py); else None."""
        from .db import connect, get_meta
        try:
            con = connect(self.db_path)
            try:
                raw = get_meta(con, "trace") or ""
            finally:
                con.close()
            if not raw:
                return None
            from .trace import Trace
            from .tracecheck import TraceChecker
            return TraceChecker(self.binary, Trace.of(json.loads(raw)))
        except Exception:  # noqa: BLE001  a damaged trace costs the trace checks, not the run
            return None

    def _critique(self, board: Board, store: EvidenceStore, task: dict, claims: list[dict], judge: Any):
        """The adversarial critic on the task's headline model claims (critic.py)."""
        by_rules = {b["claim"]["claim"] for b in latest(board.thread(task["id"]), "claim", task["attempts"])
                    if b.get("by") == "rules"}
        tools = Tools(self.binary, store)
        kept, refuted, downgraded, log = critic.run(task, claims, by_rules, store, tools, self.model,
                                                    self.judge_model or judge, self.critic)
        with tx(board.con):
            board.must_hold(task["id"], self.name, review=True)
            for entry in log:
                board.post(task["id"], self.name, "comment", {"attempt": task["attempts"], "critic": entry})
            for c in downgraded:  # the report reads the thread, so a downgrade must be written there
                board.post(task["id"], self.name, "comment", {"attempt": task["attempts"],
                                                              "downgraded": {"claim": c["claim"], "kind": c["kind"],
                                                                             "confidence": c["confidence"]}})
            for c, why in refuted:
                board.post(task["id"], self.name, "disputed", {"attempt": task["attempts"], "claim": c,
                                                               "by": "critic", "alternative": why})
                ledger.refute(board.con, task, c, f"refuted by the critic: {why}", self.name)
        if not kept:
            return False, ["the critic refuted every claim"], kept
        return True, [], kept


def _names(task: dict, tools: Tools, ctx) -> set[str]:
    """The function names a task reads about: its own, and those its evidence mentions."""
    names = {task["payload"].get("name") or ""}
    if task.get("lo") is not None:
        names.add(f"sub_{task['lo']:x}")
    for ev in ctx.evidence:
        rec = tools.store.get(ev)
        if rec and rec["tool"] in ("disasm.range", "cfg.view", "rules.proven", "notes"):
            names.update(re.findall(r"<([\w.$?@]+?)>", rec["text"]))
            names.update(re.findall(r"\bsub_[0-9a-f]+\b", rec["text"]))
    names.discard("")
    return names


def _inventory(tools: Tools, ctx) -> dict | None:
    for ev in ctx.evidence:
        rec = tools.store.get(ev)
        if rec and rec["tool"] == "func.list":
            return rec["result"]
    return None

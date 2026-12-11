"""How many of the claims maid keeps are true: a graded claim bank, a replay, and a results log.

"Citation validity" says the quotes were found, not that the claims are right (docs/REVIEW.md
B1.2). The truth rate needs a person, or a stronger model with the source, to mark claims true
or false. That is slow, so each graded sample is kept as a bank and reused:

  sheet   draws a random sample of a run's accepted model claims, kept and struck alike, as JSON
          lines with "true": null to fill in. Claims whose text a bank already graded get that
          verdict, so a rerun only needs its new claims graded; a claim the analyst marked right
          or wrong on this run (`maid feedback`) carries that verdict.
  score   the truth rate of all sampled claims, of the claims the report keeps, and of the claims
          the judge or critic struck; how many false claims the gate caught and how many true
          ones it lost. --log appends a row to docs/ACCURACY.md.
  replay  re-checks a graded bank's claims with today's validator and, given a model, today's
          judge, against the run's stored evidence. A change to the gate is measured in minutes
          on the claims already graded, without a new run or new grading. It cannot measure a
          change to what the author model writes (a prompt or a disassembly note): that needs a
          run and a newly graded sample.

A bank line: {"n", "task", "func", "claim": {...claim object...}, "kept", "struck_by", "true", "why"}.
"""

from __future__ import annotations

import datetime as _dt
import json
import random
import sqlite3
from typing import Any

from .db import get_meta
from .evidence import EvidenceStore
from .validator import INTERPRETIVE, Validator, norm


def bank(con: sqlite3.Connection, rules: bool = False) -> list[dict]:
    """Every accepted model claim of the latest attempt of each Done task, with whether the report
    keeps it (struck: disputed by the judge or refuted by the critic). rules: the rules' own
    claims too, marked "by": "rules" (self-play uses them to test its grader: they are true)."""
    rows = con.execute(
        "SELECT th.task_id, th.kind, th.body, t.kind AS tkind, t.payload FROM thread th JOIN tasks t "
        "ON t.id = th.task_id WHERE th.kind IN ('claim', 'disputed') AND t.state = 'done' "
        "AND json_extract(th.body, '$.attempt') = t.attempts ORDER BY th.rowid").fetchall()
    struck: dict[tuple[int, str], str] = {}
    for r in rows:
        if r["kind"] == "disputed":
            b = json.loads(r["body"])
            struck[(r["task_id"], b["claim"].get("claim"))] = b.get("by") or "judge"
    out = []
    for r in rows:
        b = json.loads(r["body"])
        if r["kind"] != "claim" or (b.get("by") == "rules" and not rules):
            continue
        c = b["claim"]
        by = struck.get((r["task_id"], c.get("claim")))
        from .calibrate import agreement_of
        agree = agreement_of(c)
        out.append({**({"by": "rules"} if b.get("by") == "rules" else {}),
                    **({"agreement": agree} if agree is not None else {}), "task": r["task_id"], "task_kind": r["tkind"],
                    "func": (json.loads(r["payload"] or "{}") or {}).get("name"),
                    "claim": {k: v for k, v in c.items() if k != "validator_notes"},
                    "kept": by is None, "struck_by": by})
    return out


def _key(text: str) -> str:
    return norm(text).lower()


def load(path: str) -> list[dict]:
    with open(path) as f:
        return [json.loads(ln) for ln in f if ln.strip()]


def save(path: str, rows: list[dict]) -> None:
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def sheet(con: sqlite3.Connection, n: int = 100, seed: int = 1, known: list[dict] | None = None) -> list[dict]:
    """A random sample to grade. A claim a bank already graded carries its verdict and reason."""
    claims = bank(con)
    random.Random(seed).shuffle(claims)
    graded = {_key(r["claim"]["claim"]): r for r in known or [] if r.get("true") is not None}
    from .feedback import grades
    analyst = grades(con)  # the analyst's verdicts on this run come first (feedback.py)
    out = []
    for k, c in enumerate(claims[:n], 1):
        a = analyst.get((c["task"], c["claim"]["claim"]))
        if a is not None:
            out.append({"n": k, **c, "true": a[0], "why": a[1], "graded_from": "analyst"})
            continue
        g = graded.get(_key(c["claim"]["claim"]))
        out.append({"n": k, **c, "true": g["true"] if g else None, "why": g.get("why", "") if g else "",
                    **({"graded_from": "bank"} if g else {})})
    return out


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    """The 95% Wilson score interval for k successes in n: honest at the small n of a graded bank,
    where 37/52 is anything from 58% to 82% (review A1)."""
    if not n:
        return None
    p = k / n
    d = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / d
    return round(max(0.0, mid - half), 3), round(min(1.0, mid + half), 3)


def score(rows: list[dict], kept_field: str = "kept") -> dict:
    """Truth rates. Ungraded rows ("true": null) are counted apart and left out of every rate."""
    g = [r for r in rows if r.get("true") is not None]
    kept = [r for r in g if r[kept_field]]
    struck = [r for r in g if not r[kept_field]]

    def rate(xs: list[dict]) -> float | None:
        return round(sum(r["true"] for r in xs) / len(xs), 3) if xs else None

    false_all = sum(not r["true"] for r in g)
    true_all = sum(r["true"] for r in g)
    by_task: dict = {}
    for r in kept:  # per function (task): did every kept claim about it hold?
        by_task.setdefault(r.get("task"), []).append(r["true"])
    clean = sum(all(v) for v in by_task.values())
    return {"graded": len(g), "ungraded": len(rows) - len(g),
            "true_ci": wilson(true_all, len(g)), "kept_true_ci": wilson(sum(r["true"] for r in kept), len(kept)),
            "tasks_kept": len(by_task), "tasks_clean": clean, "tasks_clean_ci": wilson(clean, len(by_task)),
            "true": true_all, "true_rate": rate(g),
            "kept": len(kept), "kept_true": sum(r["true"] for r in kept), "kept_true_rate": rate(kept),
            "kept_false": sum(not r["true"] for r in kept),
            "struck": len(struck), "struck_true": sum(r["true"] for r in struck),
            "false_caught": sum(not r["true"] for r in struck), "false_total": false_all,
            "true_lost": sum(r["true"] for r in struck), "true_total": true_all,
            "by_kind": {k: {"graded": len(xs), "true_rate": rate(xs)}
                        for k in sorted({r["claim"]["kind"] for r in g})
                        for xs in [[r for r in g if r["claim"]["kind"] == k]]}}


def replay(rows: list[dict], con: sqlite3.Connection, judge: Any = None, known_names: set[str] | None = None,
           judge_mode: str = "interpretive", checker: Any = None, blind: Any = None,
           gate: Any = None) -> list[dict]:
    """Each row with "replay_kept" and "replay_why": would today's gate keep this claim?

    The validator always runs again. With a judge, the judge runs again on the claims it would
    see in review (the model's interpretive claims), grouped by task as review groups them, and
    its verdict replaces the recorded one. Without a judge, the recorded judge and critic verdicts
    stand. The critic is not replayed: it needs the author model and live tools.
    With a checker (claimcheck.Checker on the run's binary), the symbolic checks run after the
    validator, as in review: a refuted claim is struck ("replay_check" holds the check either way),
    and a proved one is kept without asking the judge.
    With blind (blindcheck.BlindChecker), each role claim's blind questions are answered next, as in
    review: a contradicted claim is struck ("replay_blind" holds the answers).
    Every row that reaches the judge step gets "signals" (calibrate.signals: what the gate learned) and,
    with gate (calibrate.KeepGate), "score" and the calibrated keep decision in "replay_kept"."""
    from .verify import judge_claims

    store = EvidenceStore(con, get_meta(con, "sha256") or "")
    validator = Validator(store, known_names)
    out = [dict(r) for r in rows]
    tasks = {}
    if checker is not None:
        for t in con.execute("SELECT * FROM tasks"):
            d = dict(t)
            d["payload"] = json.loads(d.get("payload") or "{}")
            tasks[d["id"]] = d
    ask: dict[int, list[tuple[dict, dict]]] = {}
    for r in out:
        v = validator.check(r["claim"])
        if not v.ok:
            r["replay_kept"], r["replay_why"] = False, "validator: " + "; ".join(v.errors)
            continue
        r["replay_claim_kind"] = v.claim["kind"]
        if checker is not None and r.get("by", "model") != "rules":
            t = tasks.get(r["task"]) or {"id": r["task"], "kind": r.get("task_kind")}
            res = checker.check(v.claim, t)
            r["replay_check"] = {"result": res.result, "facts": [f.line() for f in res.facts]} if res.facts else None
            if res.result == "refuted":
                r["replay_kept"] = False
                r["replay_why"] = ("trace: " if getattr(res, "by", "symbolic") == "trace" else "symbolic: ") + "; ".join(f"{f.says}: {f.found}" for f in res.facts
                                                           if f.result == "refuted")
                continue
            r["_sig"] = {"check": res.result if res.facts else ""}
        if blind is not None and r.get("by", "model") != "rules":
            from .blindcheck import check as blind_check
            t = tasks.get(r["task"]) or _task(con, r["task"])
            b = blind_check(blind, v.claim, t)
            r["replay_blind"] = b.text() or None
            r.setdefault("_sig", {})["blind"] = b.result
            if b.result == "contradicted":
                r["replay_kept"], r["replay_why"] = False, "blind: " + "; ".join(
                    a.line() for a in b.answers if a.answer == "no")
                continue
        if r.get("_sig", {}).get("check") == "proved":
            r["replay_kept"], r["replay_why"] = True, ""  # every checkable part held: the judge is not asked
            continue
        if judge is None or judge_mode == "off" or (judge_mode == "interpretive" and v.claim["kind"] not in INTERPRETIVE):
            if judge is None:
                r["replay_kept"], r["replay_why"] = r["kept"], "" if r["kept"] else f"recorded: {r['struck_by']}"
                if v.claim["kind"] in INTERPRETIVE and r.get("by", "model") != "rules":
                    r.setdefault("_sig", {})["judge"] = r["kept"]  # the recorded verdict (the critic counts as one)
            else:
                r["replay_kept"], r["replay_why"] = True, ""
            continue
        ask.setdefault(r["task"], []).append((r, v.claim))
    for task, group in sorted(ask.items()):
        tally: list = []
        verdicts, reasons = judge_claims(store, judge, [c for _, c in group], proven_ids(con, store.sha, task), tally)
        for (r, _), v, (why, line), t in zip(group, verdicts, reasons, tally or [None] * len(group)):
            if t is not None and t[1]:  # the share of the judge's answers that support it: a graded score
                r["replay_judge_support"] = round(t[0] / t[1], 4)
            r["replay_kept"] = v is not False  # no verdict: review keeps it, marked unjudged (A2)
            if v is None:
                r["replay_unjudged"] = True
            r["replay_why"] = f"judge: {why}" if v is False else ""
            r["replay_judge_line"] = line
            r.setdefault("_sig", {})["judge"] = v
    for r in out:
        sig = r.pop("_sig", None)
        if sig is None and "replay_claim_kind" not in r:
            continue  # struck by the validator: no score
        from .calibrate import signals
        sig = sig or {}
        r["signals"] = signals(r["claim"], store, sig.get("judge", ""), sig.get("check", ""), sig.get("blind", ""),
                               r.get("agreement"))
        if gate is not None and r.get("by", "model") != "rules" and not (r.get("replay_why") or "").startswith(
                ("symbolic:", "trace:", "blind:")):
            keep, s = gate.keeps(r["claim"], r["signals"])
            r["score"] = round(s, 4)
            if r.get("replay_kept") != keep:
                r["replay_why"] = "" if keep else f"calibration: score {s:.2f} < {gate.threshold}"
            r["replay_kept"] = keep
    return out


def _task(con: sqlite3.Connection, tid: int) -> dict:
    row = con.execute("SELECT * FROM tasks WHERE id = ?", (tid,)).fetchone()
    if row is None:
        return {"id": tid}
    d = dict(row)
    d["payload"] = json.loads(d.get("payload") or "{}")
    return d


def proven_ids(con: sqlite3.Connection, sha: str, task: int) -> list[str]:
    """The task's rules.proven records of its latest attempt: the context review shows the judge."""
    return [r["ev_id"] for r in con.execute(
        "SELECT e.ev_id FROM evidence e JOIN tasks t ON t.id = json_extract(e.args, '$.task') "
        "WHERE e.tool = 'rules.proven' AND e.sha = ? AND t.id = ? "
        "AND json_extract(e.args, '$.attempt') = t.attempts", (sha, task))]


def markdown(s: dict, title: str = "") -> str:
    def pct(x):
        return "-" if x is None else f"{100 * x:.0f}%"
    def ci(x):
        return f"; 95% interval {100 * x[0]:.0f} to {100 * x[1]:.0f}%" if x else ""
    lines = [f"## {title}" if title else "", "",
             f"- graded: {s['graded']} ({s['ungraded']} not graded)",
             f"- true, all sampled claims: {s['true']}/{s['graded']} ({pct(s['true_rate'])}{ci(s.get('true_ci'))})",
             f"- true, claims the report keeps: {s['kept_true']}/{s['kept']} ({pct(s['kept_true_rate'])}"
             f"{ci(s.get('kept_true_ci'))})",
             f"- tasks whose kept claims are all true: {s.get('tasks_clean', 0)}/{s.get('tasks_kept', 0)}"
             f"{' (' + ci(s.get('tasks_clean_ci'))[2:] + ')' if s.get('tasks_clean_ci') else ''}",
             f"- false claims struck: {s['false_caught']}/{s['false_total']}; "
             f"true claims struck: {s['true_lost']}/{s['true_total']}", ""]
    return "\n".join(ln for ln in lines if ln is not None)


def log_row(s: dict, label: str, model: str, binary: str, date: str | None = None) -> str:
    """One row of the table in docs/ACCURACY.md."""
    def pct(x):
        return "-" if x is None else f"{100 * x:.0f}%"
    date = date or _dt.date.today().isoformat()
    ci = s.get("kept_true_ci")
    band = f", {100 * ci[0]:.0f}-{100 * ci[1]:.0f}%" if ci else ""
    return (f"| {date} | {label} | {model} | {binary} | {s['kept_true']}/{s['kept']} ({pct(s['kept_true_rate'])}{band}) "
            f"| {s['kept_false']} | {s['true']}/{s['graded']} ({pct(s['true_rate'])}) "
            f"| {s['false_caught']}/{s['false_total']} | {s['true_lost']}/{s['true_total']} |")


def append_log(path: str, row: str) -> None:
    """Add a row at the end of the file's last table. The log table in docs/ACCURACY.md is followed
    by a footnote, so a row appended to the file landed under the footnote, outside the table."""
    with open(path) as f:
        lines = f.read().split("\n")
    last = max((k for k, ln in enumerate(lines) if ln.startswith("|")), default=None)
    if last is None:
        lines = lines + ([""] if lines and lines[-1] else []) + [row]
    else:
        lines.insert(last + 1, row)
    with open(path, "w") as f:
        f.write("\n".join(lines) + ("" if lines[-1] == "" else "\n"))

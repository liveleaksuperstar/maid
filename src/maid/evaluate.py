"""Evaluation against an answer key (the design doc's Phase 3).

Build a program, strip one copy, run maid on the stripped copy, and score it against the
unstripped build's symbols:

  boundary precision / recall   function starts found vs. symbol starts
  exact ranges                  share of true functions whose [start, end) maid got exactly
  call-graph recall             verified "X calls Y" claims vs. direct calls in the answer key
  citation validity             accepted claims / all claims the model emitted
  cost                          wall time, model steps, tasks reworked
"""

from __future__ import annotations

import bisect
import json
import re
import sqlite3
from dataclasses import asdict, dataclass

from .binary import Binary
from .db import from_db

CALL_QUOTE_RE = re.compile(r"^(0x[0-9a-f]+): call (0x[0-9a-f]+)\b")
CALLED_BY_RE = re.compile(r"^`?(\S+?)`? is called (?:\w+ )?by `?(\S+?)`? at")
CALL_RE = re.compile(r"^`?(\S+?)`? calls `?(\S+?)`? at (0x[0-9a-f]+)")


@dataclass
class Scores:
    functions_true: int
    functions_found: int
    boundary_precision: float
    boundary_recall: float
    exact_ranges: float | None
    call_edges_true: int
    call_edges_found: int
    call_graph_recall: float
    claims_accepted: int
    claims_rejected: int
    claims_dropped: int
    citation_validity: float
    model_steps: int
    reworked_tasks: int
    elapsed_s: float | None = None

    def as_dict(self) -> dict:
        return {k: (round(v, 4) if isinstance(v, float) else v) for k, v in asdict(self).items()}


def _ratio(a: int, b: int) -> float:
    return a / b if b else 0.0


def score(con: sqlite3.Connection, truth_path: str, elapsed: float | None = None) -> Scores:
    truth = Binary(truth_path)
    code = truth.code_sections
    true_funcs = {a: (a + n if n else None) for a, (_, n) in truth.symbols.items()
                  if any(s.contains(a) for s in code)}
    found = {from_db(r["lo"]): from_db(r["hi"])
             for r in con.execute("SELECT lo, hi FROM inventory WHERE kind='func'")}
    hit = set(found) & set(true_funcs)
    sized = [a for a, e in true_funcs.items() if e is not None]
    exact = sum(1 for a in sized if found.get(a) == true_funcs[a])

    # Answer-key call graph: direct calls from each true function to another true function.
    true_edges = set()
    starts = sorted(true_funcs)
    for s in code:
        for ins in truth.sweep().get(s.name, []):
            if ins.flow == "call" and ins.target in true_funcs:
                i = bisect.bisect_right(starts, ins.addr) - 1
                caller = starts[i] if i >= 0 else None
                if caller is not None and (true_funcs[caller] is None or ins.addr < true_funcs[caller]):
                    true_edges.add((caller, ins.target))
    # maid's verified call claims, mapped back to addresses through the inventory.
    names = {r["name"]: from_db(r["lo"]) for r in con.execute("SELECT name, lo FROM inventory WHERE kind='func'")}
    found_edges = set()
    task_rng = {r["id"]: (from_db(r["lo"]), from_db(r["hi"]))
                for r in con.execute("SELECT id, lo, hi FROM tasks WHERE kind='func'")}
    for r in con.execute("SELECT text, args, result FROM evidence WHERE tool='note.write'"):
        rng = task_rng.get(json.loads(r["args"]).get("task"))
        m = CALL_RE.match(r["text"])
        if m and m[1] in names and m[2] in names:
            found_edges.add((names[m[1]], names[m[2]]))
        m = CALLED_BY_RE.match(r["text"])
        if m and m[1] in names and m[2] in names:
            found_edges.add((names[m[2]], names[m[1]]))
        if rng is None:
            continue
        # however the claim is worded, a verified citation of a direct call is a call edge
        for ci in json.loads(r["result"]).get("cites", []):
            q = CALL_QUOTE_RE.match(ci.get("quote", "").strip())
            if q and rng[0] <= int(q[1], 16) < rng[1]:
                found_edges.add((rng[0], int(q[2], 16)))
    acc = rej = steps = 0
    dropped = con.execute("SELECT COUNT(*) n FROM thread WHERE kind = 'dropped'").fetchone()["n"]
    for r in con.execute("SELECT kind, body FROM thread WHERE kind IN ('claim', 'rejected')"):
        if r["kind"] == "claim":
            acc += 1
        else:
            rej += 1
    for r in con.execute("SELECT result FROM tasks WHERE result IS NOT NULL"):
        steps += (json.loads(r["result"]) or {}).get("steps", 0) or 0
    rework = con.execute("SELECT COUNT(*) n FROM tasks WHERE rework > 0").fetchone()["n"]
    return Scores(
        functions_true=len(true_funcs), functions_found=len(found),
        boundary_precision=_ratio(len(hit), len(found)), boundary_recall=_ratio(len(hit), len(true_funcs)),
        exact_ranges=_ratio(exact, len(sized)) if sized else None,  # None: the answer key has no sizes
        call_edges_true=len(true_edges), call_edges_found=len(found_edges & true_edges),
        call_graph_recall=_ratio(len(found_edges & true_edges), len(true_edges)),
        claims_accepted=acc, claims_rejected=rej, claims_dropped=dropped,
        citation_validity=_ratio(acc, acc + rej),
        model_steps=steps, reworked_tasks=rework, elapsed_s=elapsed,
    )

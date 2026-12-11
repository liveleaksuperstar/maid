"""Evaluation against an answer key (the design doc's Phase 3).

Build a program, strip one copy, run maid on the stripped copy, and score it against the
unstripped build's symbols:

  boundary precision / recall   function starts found vs. symbol starts
  exact ranges                  share of true functions whose [start, end) maid got exactly
  call-graph recall             verified "X calls Y" claims vs. direct calls in the answer key
  citation validity             accepted / (accepted + rejected) claims: the quotes were found and
                                the entities grounded, NOT that the claims are true (B1.2)
  model quote validity          the same over the model's claims only: the rules build claims from
                                the lines they cite, so theirs cannot fail (B1.1)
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
    model_claims_accepted: int
    model_claims_rejected: int
    model_quote_validity: float | None
    claims_disputed: int  # passed the validator, then disputed by the judge or the critic (struck from the report)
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
    acc = rej = steps = macc = mrej = 0
    mdisp = con.execute("SELECT COUNT(*) n FROM thread WHERE kind = 'disputed'").fetchone()["n"]
    dropped = con.execute("SELECT COUNT(*) n FROM thread WHERE kind = 'dropped'").fetchone()["n"]
    for r in con.execute("SELECT kind, body FROM thread WHERE kind IN ('claim', 'rejected')"):
        by_model = (json.loads(r["body"]) or {}).get("by") != "rules"
        if r["kind"] == "claim":
            acc += 1
            macc += by_model
        else:
            rej += 1
            mrej += by_model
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
        model_claims_accepted=macc, model_claims_rejected=mrej,
        model_quote_validity=_ratio(macc, macc + mrej) if macc + mrej else None, claims_disputed=mdisp,
        model_steps=steps, reworked_tasks=rework, elapsed_s=elapsed,
    )


def claim_sample(con: sqlite3.Connection, n: int = 100, seed: int = 1) -> str:
    """A random sample of accepted model claims with their cited lines, as a checklist to mark true
    or false by hand (or with a larger model and the source): the number "citation validity" is
    not, namely how many accepted claims are true (docs/REVIEW.md B1.2)."""
    import random

    from .evidence import EvidenceStore
    from .verify import cited_lines

    from .db import get_meta
    store = EvidenceStore(con, get_meta(con, "sha256") or "")
    rows = [(r["task_id"], r["kind"], json.loads(r["body"])) for r in con.execute(
        "SELECT th.task_id, th.kind, th.body FROM thread th JOIN tasks t ON t.id = th.task_id "
        "WHERE th.kind IN ('claim', 'disputed') AND t.state = 'done' "
        "AND json_extract(th.body, '$.attempt') = t.attempts ORDER BY th.rowid")]
    # a claim the judge or the critic disputed after it passed the validator is struck from the
    # report: the sample measures what the report presents as accepted
    gone = {(tid, b["claim"].get("claim")) for tid, kind, b in rows if kind == "disputed"}
    model = [b["claim"] for tid, kind, b in rows
             if kind == "claim" and b.get("by") != "rules" and (tid, b["claim"].get("claim")) not in gone]
    struck = sum(1 for tid, kind, b in rows if kind == "claim" and b.get("by") != "rules"
                 and (tid, b["claim"].get("claim")) in gone)
    random.Random(seed).shuffle(model)
    out = [f"# Accepted model claims to check ({min(n, len(model))} of {len(model)})", "",
           f"Claims the judge or the critic disputed ({struck}) are struck from the report and left out here.",
           "Mark each [x] true or [ ] false from the cited lines and, where you have it, the source.", ""]
    for k, c in enumerate(model[:n], 1):
        out += [f"## {k}. {c['claim']}", f"_{c['kind']}, {c.get('confidence', '?')}_", "", "- [ ] true", "", "```"]
        out += [ln for t in cited_lines(store, [c], around=1, limit=1500) for ln in t.splitlines()]
        out += ["```", ""]
    return "\n".join(out)

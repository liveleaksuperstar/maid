"""What maid knows about each function and region, in four honest grades.

Coverage says every byte was looked at. It does not say every behaviour is understood, so each
function, region and data object gets exactly one status:

  unresolved      no task over it passed review (open, blocked, or timed out), so maid has no
                  checked statement about it;
  accounted for   it passed review on structural facts alone: where it is, what it calls, what
                  it references. The rules derived them from tool output; nobody interpreted it;
  interpreted     a model claim about what it does (behaviour, identity, hypothesis) passed
                  review: the validator, the scope and coverage checks, and the judge when on.
                  Review checks that the cited lines exist and fit the claim, not that the
                  reading is right;
  partly interpreted  as interpreted, but the model's prompt held less than PARTLY of the
                  function's instructions (a long function is cut to fit): the claims cover
                  the part it saw (review C1);
  verified        it is interpreted, and every kept interpretive claim was also checked
                  deterministically against the code (claim["check"]["result"] == "proved",
                  written by the symbolic checker, or by the trace checker when the user's
                  trusted program was run) and held.

Call and jump sites whose target is decided at run time are counted next to the status
(callgraph.py), not folded into it: a function can be interpreted and still call something
nobody can name statically.
"""

from __future__ import annotations

import sqlite3

from .db import from_db
from .validator import INTERPRETIVE

ORDER = ("verified", "interpreted", "partly interpreted", "accounted for", "unresolved")
PARTLY = 0.8  # below this share of a function's instructions in the model's prompt, it read only part (C1)
COVERING = ("junk", "library")  # tasks that cover many inventory functions at once


def proved(claim: dict) -> bool:
    """The claim passed a deterministic check (the symbolic or trace checker's mark), not only review."""
    chk = claim.get("check")
    return isinstance(chk, dict) and chk.get("result") == "proved"


def interpretive(claims: list[dict]) -> list[dict]:
    """The model's readings of the code: claims that need judgement, written by the model. A claim
    the judge was asked about and gave no verdict on (judge == "unjudged") does not count: it passed
    the validator only, which is what the rules' claims pass too (review A2)."""
    return [c for c in claims if c.get("kind") in INTERPRETIVE and c.get("by", "model") not in ("rules",)
            and c.get("judge") != "unjudged"]


def of_task(task: dict) -> str:
    """Status of one task as report.collect() returns it (claims already exclude struck ones)."""
    if task["state"] != "done" or not task["claims"]:
        return "unresolved"
    mine = interpretive(task["claims"])
    if not mine:
        return "accounted for"
    shown = task.get("shown")
    if isinstance(shown, (int, float)) and shown < PARTLY:  # the model was shown only part of it
        return "partly interpreted"
    return "verified" if all(proved(c) for c in mine) else "interpreted"


def summarize(con: sqlite3.Connection, tasks: list[dict]) -> dict:
    """Per-status counts of functions (and their bytes), regions and data objects, plus each
    inventory item's status keyed by (kind, key). A function inside a junk cluster or Go library
    run has the status of the task that covers it."""
    by_key = {(t["kind"], t["key"]): t for t in tasks}
    covers = [t for t in tasks if t["kind"] in COVERING and t["lo"] is not None]
    rows: dict[tuple[str, str], str] = {}
    counts = {k: {s: 0 for s in ORDER} for k in ("func", "region", "data")}
    nbytes = {s: 0 for s in ORDER}
    for r in con.execute("SELECT kind, key, lo, hi FROM inventory WHERE kind IN ('func', 'region', 'data')"):
        lo, hi = from_db(r["lo"]), from_db(r["hi"])
        t = by_key.get((r["kind"], r["key"]))
        if t is None and r["kind"] == "func":
            t = next((c for c in covers if c["lo"] <= lo and hi <= c["hi"]), None)
        st = of_task(t) if t is not None else "unresolved"
        rows[(r["kind"], r["key"])] = st
        counts[r["kind"]][st] += 1
        if r["kind"] in ("func", "region"):
            nbytes[st] += hi - lo
    return {"functions": counts["func"], "regions": counts["region"], "data": counts["data"], "bytes": nbytes,
            "items": {f"{k}:{key}": v for (k, key), v in rows.items()}}

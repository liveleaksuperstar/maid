"""Single agent against multi-agent: is the decomposition worth what it costs?

`maid compare-agents STRIPPED TRUTH --out DIR` dissects the same binary twice with the same model:

  single  one agent does every task (`--agents single`): no parallel roles, no judge, no critic;
          review is code alone (validator, scope and coverage checks);
  multi   the default: role workers in parallel, review by an independent judge, the critic on
          headline claims.

Both keep maid's per-function tasks and the summaries over them: a 4B model's 16K context cannot
hold a binary, so a single agent reading everything in one conversation is not an option to test.
What the comparison isolates is the second opinion (judge, critic) and the parallel roles.

For each configuration it records: run status and wall time; model calls, tokens and seconds per
purpose (author, summary, judge, critic) from the server's `usage` replies; the structural scores
of `maid eval`; how many model claims were accepted, kept and struck; the four statuses; and a
claim sheet to grade (docs/ACCURACY.md). Once the sheets are graded, run the command again with
`--table`: it reads the grades and fills in the truth rates and the cost per kept true claim.
"""

from __future__ import annotations

import json
import os
import sqlite3

from . import accuracy
from .db import get_meta
from .evaluate import score as structural
from .report import collect

CONFIGS = ("single", "multi")


def measure(con: sqlite3.Connection, truth: str | None, sheet_path: str | None) -> dict:
    """Everything the table needs from one finished run (and its sheet, if graded)."""
    usage = json.loads(get_meta(con, "usage") or "{}")
    by_purpose: dict[str, dict] = {}
    for role in usage.values():  # author model, separate judge model, synthesis model
        for purpose, u in role.items():
            o = by_purpose.setdefault(purpose, {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "seconds": 0.0})
            for k in o:
                o[k] += u.get(k, 0)
    total = {k: sum(u[k] for u in by_purpose.values()) for k in ("calls", "prompt_tokens", "completion_tokens")}
    total["seconds"] = round(sum(u["seconds"] for u in by_purpose.values()), 1)
    claims = accuracy.bank(con)
    data = collect(con)
    out = {"agents": get_meta(con, "agents") or "multi", "status": get_meta(con, "status"),
           "elapsed_s": float(get_meta(con, "elapsed", "0") or 0), "usage": by_purpose, "usage_total": total,
           "model_claims": len(claims), "kept": sum(c["kept"] for c in claims),
           "struck": sum(not c["kept"] for c in claims),
           "functions": data["knowledge"]["functions"], "callgraph": data["callgraph"]}
    if truth:
        s = structural(con, truth).as_dict()
        out["structure"] = {k: s[k] for k in ("boundary_precision", "boundary_recall", "call_graph_recall",
                                              "citation_validity", "model_quote_validity")}
    if sheet_path and os.path.exists(sheet_path):
        sc = accuracy.score(accuracy.load(sheet_path))
        out["accuracy"] = sc
        if sc["graded"] and sc["kept_true_rate"] is not None:
            # the graded kept claims stand for all kept ones: the sheet is drawn from every accepted claim
            est_kept_true = out["kept"] * sc["kept_true_rate"]
            out["kept_true_estimate"] = round(est_kept_true, 1)
            toks = total["prompt_tokens"] + total["completion_tokens"]
            out["tokens_per_kept_true"] = round(toks / est_kept_true) if est_kept_true and toks else None
    return out


def _f(v, pct=False):
    if v is None:
        return "-"
    return f"{v:.0%}" if pct else (f"{v:,}" if isinstance(v, int) else f"{v:,.1f}")


def table(results: dict[str, dict]) -> str:
    cols = [c for c in CONFIGS if c in results]
    rows: list[tuple[str, list[str]]] = []

    def row(label, fn):
        rows.append((label, [fn(results[c]) for c in cols]))

    row("status", lambda r: str(r["status"]))
    row("wall time (s)", lambda r: _f(r["elapsed_s"]))
    row("model calls", lambda r: _f(r["usage_total"]["calls"]))
    row("prompt tokens", lambda r: _f(r["usage_total"]["prompt_tokens"]))
    row("completion tokens", lambda r: _f(r["usage_total"]["completion_tokens"]))
    row("seconds waiting on the model", lambda r: _f(r["usage_total"]["seconds"]))
    for purpose in ("author", "summary", "judge", "critic"):
        row(f"  {purpose}: calls / tokens", lambda r, p=purpose: (
            f"{r['usage'][p]['calls']:,} / {r['usage'][p]['prompt_tokens'] + r['usage'][p]['completion_tokens']:,}"
            if p in r["usage"] else "-"))
    row("model claims accepted", lambda r: _f(r["model_claims"]))
    row("kept in report", lambda r: _f(r["kept"]))
    row("struck (judge or critic)", lambda r: _f(r["struck"]))
    row("functions interpreted or verified", lambda r: _f(r["functions"]["interpreted"] + r["functions"]["verified"]))
    row("functions partly interpreted", lambda r: _f(r["functions"].get("partly interpreted", 0)))
    row("functions accounted for only", lambda r: _f(r["functions"]["accounted for"]))
    row("functions unresolved", lambda r: _f(r["functions"]["unresolved"]))
    row("graded claims (sheet)", lambda r: f"{r['accuracy']['graded']} of {r['accuracy']['graded'] + r['accuracy']['ungraded']}"
        if "accuracy" in r else "not graded")
    row("kept claims true", lambda r: f"{r['accuracy']['kept_true']}/{r['accuracy']['kept']} "
        f"({_f(r['accuracy']['kept_true_rate'], True)})" if "accuracy" in r and r["accuracy"]["kept"] else "-")
    row("false claims struck", lambda r: f"{r['accuracy']['false_caught']}/{r['accuracy']['false_total']}"
        if "accuracy" in r else "-")
    row("true claims struck", lambda r: f"{r['accuracy']['true_lost']}/{r['accuracy']['true_total']}"
        if "accuracy" in r else "-")
    row("kept true claims (estimate)", lambda r: _f(r.get("kept_true_estimate")))
    row("tokens per kept true claim", lambda r: _f(r.get("tokens_per_kept_true")))
    row("boundary recall", lambda r: _f(r["structure"]["boundary_recall"], True) if "structure" in r else "-")
    row("direct-call graph recall", lambda r: _f(r["structure"]["call_graph_recall"], True) if "structure" in r else "-")
    head = "| measure | " + " | ".join(cols) + " |\n|---|" + "---|" * len(cols) + "\n"
    return head + "\n".join(f"| {label} | " + " | ".join(v) + " |" for label, v in rows) + "\n"

#!/usr/bin/env python3
"""Grade a run's claim sheet automatically against a key derived from the unstripped build.

For held-out and real programs, where nobody wrote a self-play spec: the key is the one
bench/corpus derives (every function and call from the symbols, purposes only where a library call
shows them; docs/CORPUS.md says what it can and cannot rule out). Hand verdicts already on the
sheet are kept; a claim the grader cannot decide stays ungraded. --compare measures the grader
against the hand verdicts instead, which is how a hand-checked slice keeps it honest.

    python bench/accuracy/autograde.py SHEET --full NAME.full [--out GRADED] [--compare] [--group G]

Needs bench/corpus (branch feat/finetune-9b or later) for the derived key; without it the grader
runs with a self-play key's assumptions, which rule out more than a real program allows."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys

from maid import accuracy, selfplay

HERE = os.path.dirname(os.path.abspath(__file__))


def derive(full: str, group: str, lang: str) -> dict:
    path = os.path.join(HERE, "..", "corpus", "corpus.py")
    recipe = {"group": group, "pool": "heldout", "lang": lang, "holdout": True}
    if not os.path.exists(path):
        print("autograde: bench/corpus not found: grading with self-play assumptions", file=sys.stderr)
        return {"functions": {}}
    spec = importlib.util.spec_from_file_location("maid_corpus", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.derive_spec(full, recipe, os.path.basename(full).split(".")[0])


def summary(rows: list[dict]) -> dict:
    """Kept truth over the rows with a verdict, split by who gave it."""
    out = {}
    for who in ("hand", "auto", "all"):
        pick = [r for r in rows if r.get("true") is not None and r.get("kept")
                and (who == "all" or (r.get("graded_by") == "auto") == (who == "auto"))]
        out[who] = {"kept": len(pick), "true": sum(bool(r["true"]) for r in pick)}
    kept = [r for r in rows if r.get("kept")]
    out["kept_undecided"] = sum(r.get("true") is None for r in kept)
    out["rows"] = len(rows)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("sheet")
    ap.add_argument("--full", required=True, help="the unstripped build the run's stripped file came from")
    ap.add_argument("--out", help="write the sheet with auto verdicts filled in here")
    ap.add_argument("--compare", action="store_true", help="measure against the sheet's hand verdicts")
    ap.add_argument("--group", default="heldout", help="the program's group, for the key")
    ap.add_argument("--lang", default="c")
    ap.add_argument("--max-unchecked", type=int, default=4)
    a = ap.parse_args(argv)
    rows = accuracy.load(a.sheet)
    truth = selfplay.Truth(a.full, derive(a.full, a.group, a.lang))
    if a.compare:
        res = selfplay.agreement(rows, truth, a.max_unchecked)
        print(json.dumps({k: v for k, v in res.items() if k != "disagreements"}, indent=1))
        for d in res["disagreements"]:
            print(f"- hand {d['hand']}, auto {not d['hand']}: {d['claim'][:120]} | auto: {d['auto_why'][:100]}")
        return 0
    graded = selfplay.grade_rows(rows, truth, a.max_unchecked)
    if a.out:
        accuracy.save(a.out, graded)
    print(json.dumps(summary(graded), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

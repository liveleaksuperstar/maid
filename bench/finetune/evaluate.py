#!/usr/bin/env python3
"""Measure a fine-tuned model against the same pipeline's untuned control.

    # the judge: replay the hand-graded combo banks and the held-out self-play runs
    python bench/finetune/evaluate.py judge --endpoint http://127.0.0.1:8081/v1 --data ft-data \\
        --label tuned --json tuned-judge.json
    # the author: a corpus of the held-out programs only, for selfplay.py run/grade with each model
    python bench/finetune/evaluate.py test-corpus --data ft-data --out ft-test-corpus
    # side by side
    python bench/finetune/evaluate.py compare control-judge.json tuned-judge.json

The hand-graded banks in bench/accuracy are never in the training data (data.py refuses them), so
they measure transfer from generated programs to a real one. Report "true claims struck" next to
the kept truth rate, as docs/ACCURACY.md asks: a judge that strikes everything keeps no false claims.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
sys.path.insert(0, os.path.join(ROOT, "src"))

from maid import accuracy  # noqa: E402
from maid.llm import OpenAICompatModel  # noqa: E402

KEYS = ("graded", "kept", "kept_true", "kept_true_rate", "kept_false", "false_caught", "false_total",
        "true_lost", "true_total")


def _ro(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return con


def combo_banks() -> list[tuple[str, str]]:
    out = []
    for bank in sorted(glob.glob(os.path.join(ROOT, "bench", "accuracy", "combo-*.jsonl"))):
        db = bank[:-len(".jsonl")] + ".db"
        if os.path.exists(db):
            out.append((bank, db))
    return out


def test_runs(data: str):
    with open(os.path.join(data, "manifest.json")) as f:
        man = json.load(f)
    test = set(man["programs"]["test"])
    for corpus in man["corpora"]:
        for name in sorted(os.listdir(corpus)):
            if f"{os.path.basename(corpus)}/{name}" not in test:
                continue
            for claims in sorted(glob.glob(os.path.join(corpus, name, "runs", "*", "claims.jsonl"))):
                yield f"{os.path.basename(corpus)}/{name}", claims, os.path.join(os.path.dirname(claims), "maid.db")


def cmd_judge(a) -> int:
    judge = OpenAICompatModel(a.endpoint, a.model_name)
    out = {"label": a.label, "endpoint": a.endpoint, "banks": {}}
    names = None
    try:
        from maid.binary import Binary
        names = Binary(os.path.join(ROOT, "bench", "accuracy", "combo.strip")).known_names()
    except Exception:  # noqa: BLE001 - the validator runs without names too
        pass
    for bank, db in combo_banks():
        rows = accuracy.replay(accuracy.load(bank), _ro(db), judge, names, "interpretive")
        s = accuracy.score(rows, "replay_kept")
        out["banks"][os.path.basename(bank)] = {k: s[k] for k in KEYS}
        print(f"{os.path.basename(bank)}: kept true {s['kept_true']}/{s['kept']}, "
              f"false struck {s['false_caught']}/{s['false_total']}, true struck {s['true_lost']}/{s['true_total']}",
              flush=True)
    if a.data and not a.combo_only:
        rows = []
        for _, claims, db in test_runs(a.data):
            graded = [r for r in accuracy.load(claims) if r.get("true") is not None]
            if graded:
                rows += accuracy.replay(graded, _ro(db), judge, None, "interpretive")
        s = accuracy.score(rows, "replay_kept")
        out["banks"]["selfplay-test"] = {k: s[k] for k in KEYS}
        print(f"self-play test split: kept true {s['kept_true']}/{s['kept']}, false struck "
              f"{s['false_caught']}/{s['false_total']}, true struck {s['true_lost']}/{s['true_total']}", flush=True)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(out, f, indent=1)
    return 0


def cmd_test_corpus(a) -> int:
    """The held-out programs, sources and builds only (no runs), for a fresh run with another model."""
    seen = set()
    os.makedirs(a.out, exist_ok=True)
    for name, claims, _ in test_runs(a.data):
        src = os.path.dirname(os.path.dirname(os.path.dirname(claims)))
        if src in seen:
            continue
        seen.add(src)
        dst = os.path.join(a.out, name.replace("/", "-"))  # corpus-qualified: two corpora both have sp1
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("runs"), dirs_exist_ok=True)
    print(f"{len(seen)} held-out programs in {a.out}", file=sys.stderr)
    return 0


def cmd_compare(a) -> int:
    res = []
    for p in a.files:
        with open(p) as f:
            res.append(json.load(f))
    banks = sorted({b for r in res for b in r["banks"]})
    print("| bank | " + " | ".join(r["label"] for r in res) + " |")
    print("|---|" + "---|" * len(res))
    for b in banks:
        cells = []
        for r in res:
            s = r["banks"].get(b)
            cells.append("-" if not s else f"kept true {s['kept_true']}/{s['kept']}; false struck "
                                           f"{s['false_caught']}/{s['false_total']}; true struck "
                                           f"{s['true_lost']}/{s['true_total']}")
        print(f"| {b} | " + " | ".join(cells) + " |")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    j = sub.add_parser("judge")
    j.add_argument("--endpoint", required=True)
    j.add_argument("--model-name", default="qwen3.5-4b")
    j.add_argument("--data", help="the data folder: its manifest names the held-out programs")
    j.add_argument("--combo-only", action="store_true")
    j.add_argument("--label", default="model")
    j.add_argument("--json")
    j.set_defaults(fn=cmd_judge)
    t = sub.add_parser("test-corpus")
    t.add_argument("--data", required=True)
    t.add_argument("--out", required=True)
    t.set_defaults(fn=cmd_test_corpus)
    c = sub.add_parser("compare")
    c.add_argument("files", nargs="+")
    c.set_defaults(fn=cmd_compare)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())

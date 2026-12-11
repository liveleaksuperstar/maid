"""Compare judges on the same graded claims: the 9B judging itself vs judges from other model families.

    python bench/judgefamily/compare.py OUT_DIR [--arms qwen9b,gemma4,granite4] [--json FILE]

OUT_DIR holds one folder per arm, each with `maid accuracy replay --out` files named after the bank
(hb9-rle.jsonl, combo-9b-20261209-size.jsonl, ...), as job-judgefamily.sh writes them. Claims are
paired: only those that every listed arm's judge was asked about are scored, so the arms see the same
claims. Per arm and per bank set (held-out, combo, all): the judge's keep/strike AUROC (binary), the
AUROC of its vote share (replay_judge_support, with --judge-votes > 1), true claims it struck, false
claims it kept. Intervals resample whole functions (accstats.bootstrap). Two-judge rules are scored too:
"both" keeps a claim only when both judges keep it, "either" when one does, "mean" ranks by the mean
vote share. The bar for a new signal (docs/DECISIONS.md) is AUROC above 0.70 on a grouped split.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from maid import accstats


def load(path: str, bank: str) -> list[dict]:
    rows = []
    with open(path) as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                r.setdefault("program", bank)  # combo banks carry no program: the bank stands in for it
                r["_bank"] = bank
                rows.append(r)
    return rows


def judged(r: dict) -> bool:
    return (r.get("signals") or {}).get("judge") in ("supported", "disputed") and r.get("true") is not None


def support(r: dict) -> float:
    s = r.get("replay_judge_support")
    return float(s) if s is not None else (1.0 if r["replay_kept"] else 0.0)


def score(rows: list[dict], get, draws: int, seed: int) -> dict:
    """AUROC of get (higher: keep), its interval, and the keep counts at get >= 0.5."""
    def auc(xs):
        return accstats.auroc([get(r) for r in xs], [bool(r["true"]) for r in xs])
    t = [r for r in rows if r["true"]]
    f = [r for r in rows if not r["true"]]
    iv = accstats.bootstrap(rows, auc, 0.95, draws, seed)
    a = auc(rows)
    return {"claims": len(rows), "true": len(t), "false": len(f),
            "auroc": None if a is None else round(a, 3), "interval": None if iv is None else [round(x, 3) for x in iv],
            "true_struck": sum(get(r) < 0.5 for r in t), "false_kept": sum(get(r) >= 0.5 for r in f)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("out_dir")
    ap.add_argument("--arms", default="qwen9b,gemma4,granite4")
    ap.add_argument("--draws", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    arms = [x for x in a.arms.split(",") if os.path.isdir(os.path.join(a.out_dir, x))]
    if not arms:
        print("no arm folders found", file=sys.stderr)
        return 2
    banks = sorted({fn[:-6] for x in arms for fn in os.listdir(os.path.join(a.out_dir, x)) if fn.endswith(".jsonl")})
    by: dict[str, dict[tuple, dict]] = {x: {} for x in arms}
    for x in arms:
        for b in banks:
            p = os.path.join(a.out_dir, x, b + ".jsonl")
            if os.path.exists(p):
                for r in load(p, b):
                    by[x][(b, r.get("n"), r["claim"]["claim"])] = r
    shared = [k for k in by[arms[0]] if all(k in by[x] and judged(by[x][k]) for x in arms)]
    sets = {"held-out": lambda b: b.startswith("hb"), "combo": lambda b: b.startswith("combo"), "all": lambda b: True}
    res: dict = {"arms": arms, "banks": banks, "sets": {}}
    for name, pick in sets.items():
        keys = [k for k in shared if pick(k[0])]
        if not keys:
            continue
        # one row per claim text and program (4B combo banks repeat claims across runs)
        base, _ = accstats.dedupe([dict(by[arms[0]][k], _key=k) for k in keys])
        keys = [r["_key"] for r in base]
        out = {}
        for x in arms:
            rows = [by[x][k] for k in keys]
            out[x] = {"binary": score(rows, lambda r: 1.0 if r["replay_kept"] else 0.0, a.draws, a.seed),
                      "votes": score(rows, support, a.draws, a.seed)}
        for i, x in enumerate(arms):
            for y in arms[i + 1:]:
                rows = [dict(by[x][k], _y=by[y][k]) for k in keys]
                out[f"{x}+{y}"] = {
                    "both": score(rows, lambda r: float(r["replay_kept"] and r["_y"]["replay_kept"]), a.draws, a.seed),
                    "either": score(rows, lambda r: float(r["replay_kept"] or r["_y"]["replay_kept"]), a.draws, a.seed),
                    "mean": score(rows, lambda r: (support(r) + support(r["_y"])) / 2, a.draws, a.seed)}
        res["sets"][name] = out
    if a.json:
        with open(a.json, "w") as f:
            json.dump(res, f, indent=2)
    print(markdown(res))
    return 0


def markdown(res: dict) -> str:
    lines = []
    for name, out in res["sets"].items():
        first = next(iter(out.values()))
        s0 = next(iter(first.values()))
        lines += [f"## {name}: {s0['claims']} graded claims every judge ruled on ({s0['true']} true, {s0['false']} false)", "",
                  "| judge | score | AUROC | 95% interval | true struck | false kept |", "|---|---|---|---|---|---|"]
        for arm, kinds in out.items():
            for kind, s in kinds.items():
                iv = "-" if not s["interval"] else f"{s['interval'][0]:.2f} to {s['interval'][1]:.2f}"
                lines.append(f"| {arm} | {kind} | {s['auroc'] if s['auroc'] is not None else '-'} | {iv} | "
                             f"{s['true_struck']}/{s['true']} | {s['false_kept']}/{s['false']} |")
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())

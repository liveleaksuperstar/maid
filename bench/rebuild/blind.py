#!/usr/bin/env python3
"""Blind grading across arms (maid against the Ghidra-plus-raw-model baseline, or any two runs).

    blind.py make  --arm maid=RUNS/{p}/claims.jsonl --arm baseline=BASE/{p}/claims.jsonl --out DIR
    blind.py score --dir DIR

`make` pools every arm's claims for every program, shuffles them with a fixed seed and writes
DIR/claims-to-grade.jsonl (no arm named) and DIR/key.json (which arm each id came from). It also
writes DIR/facets-to-grade.jsonl: for each keyed function present in the binary and each arm, the
function's inputs, outputs and effects from the key (see README) beside that arm's claims about
it, again with the arm hidden. A grader fills in, without looking at key.json:

    grades.jsonl        {"id": 7, "true": true|false, "why": "..."}       one line per claim
    facet-grades.jsonl  {"id": 3, "covered": [true, false, ...]}          one flag per listed facet,
                        true only when the arm's claims state that facet correctly

`score` joins them to the key: per arm, claims graded, true share with a Wilson interval, true
claims per keyed function, and the share of key facets covered correctly.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from rebuild import PROGRAMS, locate, parse_key, symbols  # noqa: E402


def _addr(row: dict) -> int | None:
    if row.get("rva"):
        return int(str(row["rva"]), 16)
    m = re.match(r"(?:sub_|FUN_)([0-9a-fA-F]+)$", row.get("func") or "")
    if not m:
        return None
    v = int(m.group(1), 16)
    return v - 0x100000 if (row.get("func") or "").startswith("FUN_") and v >= 0x100000 else v


NAME = re.compile(r"\b(sub_|FUN_)([0-9a-fA-F]+)\b")


def neutral(text: str | None) -> str | None:
    """Both arms' function names as f_<offset>: maid writes sub_1289, Ghidra FUN_00101289 (PIE
    images rebased to 0x100000) for the same function, which would name the arm."""
    def sub(m):
        v = int(m.group(2), 16)
        if m.group(1) == "FUN_" and v >= 0x100000:
            v -= 0x100000
        return f"f_{v:x}"
    return NAME.sub(sub, text) if text else text


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if not n:
        return (float("nan"),) * 2
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def make(a) -> None:
    arms = dict(x.split("=", 1) for x in a.arm)
    build = a.build
    claims, facets = [], []
    for p in a.programs or list(PROGRAMS):
        syms = symbols(os.path.join(build, p + ".full"))
        keyed = {}
        for k in parse_key(p):
            addr = locate(k["fn"], syms)
            if addr is not None:
                keyed[addr] = k
        per_arm_fn: dict[tuple[str, int], list[str]] = {}
        for arm, pattern in arms.items():
            path = pattern.replace("{p}", p)
            if not os.path.exists(path):
                print(f"{arm}/{p}: no claims file ({path})")
                continue
            with open(path) as f:
                for line in f:
                    r = json.loads(line)
                    c = r["claim"] if isinstance(r["claim"], dict) else {"claim": r["claim"]}
                    # citations are left out: only maid's arm has them, so they would name it. Grade
                    # against the source and the .full build's disassembly (README).
                    claims.append({"program": p, "func": neutral(r.get("func")), "claim": neutral(c.get("claim")),
                                   "_arm": arm, "_src": r.get("n")})
                    addr = _addr(r)
                    if addr in keyed:
                        per_arm_fn.setdefault((arm, addr), []).append(neutral(c.get("claim")))
        for addr, k in keyed.items():
            for arm in arms:
                facets.append({"program": p, "function_at": hex(addr),
                               "facets": [f"in: {x}" for x in k["in"]] + [f"out: {x}" for x in k["out"]]
                               + [f"fx: {x}" for x in k["fx"]],
                               "claims": per_arm_fn.get((arm, addr), []), "_arm": arm, "_fn": k["fn"]})
    rng = random.Random(a.seed)
    rng.shuffle(claims)
    rng.shuffle(facets)
    os.makedirs(a.out, exist_ok=True)
    key = {"claims": {}, "facets": {}}
    with open(os.path.join(a.out, "claims-to-grade.jsonl"), "w") as f:
        for i, c in enumerate(claims, 1):
            key["claims"][i] = {"arm": c.pop("_arm"), "src": c.pop("_src"), "program": c["program"]}
            f.write(json.dumps({"id": i, **c}) + "\n")
    with open(os.path.join(a.out, "facets-to-grade.jsonl"), "w") as f:
        for i, c in enumerate(facets, 1):
            key["facets"][i] = {"arm": c.pop("_arm"), "fn": c.pop("_fn"), "program": c["program"],
                                "n": len(c["facets"])}
            f.write(json.dumps({"id": i, **c}) + "\n")
    with open(os.path.join(a.out, "key.json"), "w") as f:
        json.dump(key, f, indent=1)
    print(f"{len(claims)} claims and {len(facets)} function-facet rows to grade, arms hidden; key in key.json")


def _read(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        rows = [json.loads(x) for x in f if x.strip()]
    return {int(r["id"]): r for r in rows}


def score(a) -> None:
    with open(os.path.join(a.dir, "key.json")) as f:
        key = json.load(f)
    g, fg = _read(os.path.join(a.dir, "grades.jsonl")), _read(os.path.join(a.dir, "facet-grades.jsonl"))
    arms = sorted({v["arm"] for v in key["claims"].values()} | {v["arm"] for v in key["facets"].values()})
    nfn = {arm: sum(1 for v in key["facets"].values() if v["arm"] == arm) for arm in arms}
    print(f"{'arm':10s} {'graded':>7s} {'true':>5s} {'rate':>6s}  95%         true/keyed fn   facets covered")
    for arm in arms:
        ids = [int(i) for i, v in key["claims"].items() if v["arm"] == arm and int(i) in g]
        t = sum(bool(g[i].get("true")) for i in ids)
        lo, hi = wilson(t, len(ids))
        fids = [int(i) for i, v in key["facets"].items() if v["arm"] == arm and int(i) in fg]
        cov = sum(sum(map(bool, fg[i].get("covered", []))) for i in fids)
        tot = sum(key["facets"][str(i)]["n"] for i in fids)
        rate = f"{t / len(ids):6.2f}" if ids else "     -"
        print(f"{arm:10s} {len(ids):7d} {t:5d} {rate}  {lo:.2f}-{hi:.2f}   {t / max(nfn[arm], 1):6.2f}"
              f"          {cov}/{tot}" + (f" ({cov / tot:.0%})" if tot else ""))
    missing = len(key["claims"]) - len(g)
    if missing:
        print(f"({missing} claims not graded yet)")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make")
    m.add_argument("--arm", action="append", required=True, help="NAME=PATH with {p} for the program")
    m.add_argument("--out", required=True); m.add_argument("--programs", nargs="*")
    m.add_argument("--build", default=os.path.join(HERE, "build")); m.add_argument("--seed", type=int, default=11)
    s = sub.add_parser("score"); s.add_argument("--dir", required=True)
    a = ap.parse_args(argv)
    make(a) if a.cmd == "make" else score(a)


if __name__ == "__main__":
    main()

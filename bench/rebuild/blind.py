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
from rebuild import ALL, REAL, is_purpose, locate, own_functions, parse_key, symbols  # noqa: E402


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
    for p in a.programs or ALL:
        full = os.path.join(build, p + ".full")
        if not os.path.exists(full):
            continue
        syms = symbols(full)
        keyed = {}
        for k in parse_key(p):
            addr = locate(k["fn"], syms)
            if addr is not None:
                keyed[addr] = {**k, "purpose": ["what it is for (judge from the source)"]}
        if p in REAL:      # no hand key: a seeded sample of the tool's own functions, generic facets
            own = sorted(own_functions(full).items(), key=lambda x: x[1])
            for name, addr in random.Random(f"{p}:{a.seed}").sample(own, min(a.facet_functions, len(own))):
                keyed[addr] = {"fn": name, "in": ["what it takes"], "out": ["what it returns"],
                               "fx": ["what it changes or outputs"], "purpose": ["what it is for"]}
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
                               "source_function": k["fn"],
                               "facets": [f"in: {x}" for x in k["in"]] + [f"out: {x}" for x in k["out"]]
                               + [f"fx: {x}" for x in k["fx"]] + [f"purpose: {x}" for x in k["purpose"]],
                               "claims": per_arm_fn.get((arm, addr), []), "_arm": arm, "_fn": k["fn"]})
    rng = random.Random(a.seed)
    rng.shuffle(claims)
    rng.shuffle(facets)
    os.makedirs(a.out, exist_ok=True)
    key = {"claims": {}, "facets": {}}
    with open(os.path.join(a.out, "claims-to-grade.jsonl"), "w") as f:
        for i, c in enumerate(claims, 1):
            key["claims"][i] = {"arm": c.pop("_arm"), "src": c.pop("_src"), "program": c["program"],
                                "purpose": is_purpose(c["claim"] or "")}
            f.write(json.dumps({"id": i, **c}) + "\n")
    with open(os.path.join(a.out, "facets-to-grade.jsonl"), "w") as f:
        for i, c in enumerate(facets, 1):
            key["facets"][i] = {"arm": c.pop("_arm"), "fn": c.pop("_fn"), "program": c["program"],
                                "n": len(c["facets"]), "purpose_at": len(c["facets"]) - 1}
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
    """Per arm and suite (own programs, real tools): truth of all claims, of purpose claims ("this is
    the licence check") and of the rest, apart; and how much the claims explain: the share of key
    facets (inputs, outputs, effects, purpose) a graded function's claims state correctly. Saying
    less raises the true share and lowers the explained share, so read the two together."""
    with open(os.path.join(a.dir, "key.json")) as f:
        key = json.load(f)
    g, fg = _read(os.path.join(a.dir, "grades.jsonl")), _read(os.path.join(a.dir, "facet-grades.jsonl"))
    arms = sorted({v["arm"] for v in key["claims"].values()} | {v["arm"] for v in key["facets"].values()})
    suite = lambda prog: "real" if prog in REAL else "own"

    def rate(ids):
        t = sum(bool(g[i].get("true")) for i in ids)
        if not ids:
            return "     -          "
        lo, hi = wilson(t, len(ids))
        return f"{t:3d}/{len(ids):<3d} {t / len(ids):4.0%} ({lo:.0%}-{hi:.0%})"
    print(f"{'arm':9s} {'suite':5s} | {'all claims true':22s} | {'purpose claims true':22s} | {'other claims true':22s}"
          f" | facets explained | purpose facet")
    for arm in arms:
        for su in ("own", "real"):
            ids = [int(i) for i, v in key["claims"].items() if v["arm"] == arm and suite(v["program"]) == su and int(i) in g]
            pur = [i for i in ids if key["claims"][str(i)].get("purpose")]
            oth = [i for i in ids if not key["claims"][str(i)].get("purpose")]
            fids = [int(i) for i, v in key["facets"].items() if v["arm"] == arm and suite(v["program"]) == su and int(i) in fg]
            cov = sum(sum(map(bool, fg[i].get("covered", []))) for i in fids)
            tot = sum(key["facets"][str(i)]["n"] for i in fids)
            pc = sum(bool((fg[i].get("covered") or [])[key["facets"][str(i)]["purpose_at"]:][:1] == [True]) for i in fids)
            if not ids and not fids:
                continue
            exp = f"{cov}/{tot} ({cov / tot:.0%})" if tot else "-"
            print(f"{arm:9s} {su:5s} | {rate(ids):22s} | {rate(pur):22s} | {rate(oth):22s} | {exp:16s} | "
                  f"{pc}/{len(fids)}")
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
    m.add_argument("--facet-functions", type=int, default=25, help="functions sampled per real tool")
    s = sub.add_parser("score"); s.add_argument("--dir", required=True)
    a = ap.parse_args(argv)
    make(a) if a.cmd == "make" else score(a)


if __name__ == "__main__":
    main()

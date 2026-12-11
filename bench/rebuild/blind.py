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
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from rebuild import (
    ALL,
    REAL,
    is_purpose,
    locate,
    own_functions,
    parse_key,
    symbols,
)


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


def _behaviour_key() -> dict:
    with open(os.path.join(HERE, "behaviour.json")) as f:
        return {k: v for k, v in json.load(f).items() if not k.startswith("_")}


def summary_statements(src: str) -> list[str] | None:
    """What an arm says the whole program does. A maid run folder: the report's summary section and
    its kept whole-program (rollup) claims. A file: its bullet lines (baseline.py's summary.md)."""
    if os.path.isdir(src) and os.path.exists(os.path.join(src, "report.json")):
        with open(os.path.join(src, "report.json")) as f:
            rep = json.load(f)
        out = [c["claim"] for t in rep.get("tasks", []) if t.get("kind") == "rollup" for c in t.get("claims") or []]
        md = Path(src, "report.md").read_text() if os.path.exists(os.path.join(src, "report.md")) else ""
        if "## Summary" in md:
            sec = md.split("## Summary", 1)[1].split("\n## ", 1)[0]
            out = [x[2:].strip() for x in sec.splitlines() if x.startswith("- ")] + out
        return out
    if os.path.isfile(src):
        with open(src) as f:
            return [x[2:].strip() for x in f if x.startswith("- ")]
    return None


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
                    chk = (c.get("check") or {}).get("result") if isinstance(c.get("check"), dict) else None
                    claims.append({"program": p, "func": neutral(r.get("func")), "claim": neutral(c.get("claim")),
                                   "_arm": arm, "_src": r.get("n"), "_kept": r.get("kept", True),
                                   # PROTOCOL.md M6: a claim a script can check against the binary without
                                   # trusting the model: maid's citations re-open by construction; a baseline
                                   # claim counts when its quote occurs in Ghidra's C. "checked": settled by
                                   # computation (maid's symbolic checks).
                                   "_verifiable": bool(c.get("cites")) or bool(r.get("quote_found")),
                                   "_checked": chk in ("proved", "refuted")})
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
    beh = []
    bkey = _behaviour_key()
    for arm, pattern in dict(x.split("=", 1) for x in (a.summary or [])).items():
        for p in a.programs or ALL:
            src = pattern.replace("{p}", p)
            stmts = summary_statements(src)
            if stmts is None or p not in bkey:
                continue
            beh.append({"program": p, "statements": [neutral(x) for x in stmts], "items": bkey[p]["behaviour"],
                        "_arm": arm})
    rng = random.Random(a.seed)
    rng.shuffle(claims)
    rng.shuffle(beh)
    rng.shuffle(facets)
    os.makedirs(a.out, exist_ok=True)
    key = {"claims": {}, "facets": {}}
    with open(os.path.join(a.out, "claims-to-grade.jsonl"), "w") as f:
        for i, c in enumerate(claims, 1):
            key["claims"][i] = {"arm": c.pop("_arm"), "src": c.pop("_src"), "program": c["program"],
                                "purpose": is_purpose(c["claim"] or ""), "kept": c.pop("_kept"),
                                "verifiable": c.pop("_verifiable"), "checked": c.pop("_checked")}
            f.write(json.dumps({"id": i, **c}) + "\n")
    with open(os.path.join(a.out, "facets-to-grade.jsonl"), "w") as f:
        for i, c in enumerate(facets, 1):
            key["facets"][i] = {"arm": c.pop("_arm"), "fn": c.pop("_fn"), "program": c["program"],
                                "n": len(c["facets"]), "purpose_at": len(c["facets"]) - 1}
            f.write(json.dumps({"id": i, **c}) + "\n")
    key["behaviour"] = {}
    with open(os.path.join(a.out, "behaviour-to-grade.jsonl"), "w") as f:
        for i, b in enumerate(beh, 1):
            key["behaviour"][i] = {"arm": b.pop("_arm"), "program": b["program"], "n": len(b["items"])}
            f.write(json.dumps({"id": i, **b}) + "\n")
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
    """The head-to-head table (PROTOCOL.md), per arm and suite (own programs, real tools):

    shown     claims the arm shows its reader (maid: kept; a baseline: all)
    FP        false share of shown claims (M3), with a Wilson interval
    purpose   true share of shown purpose claims ("this is the licence check"), apart (M1)
    other     true share of the other shown claims
    explained key facets (inputs, outputs, effects, purpose) stated correctly; 1 - this is the
              miss rate (M1, M4). Saying less raises the true share and lowers this one.
    behaviour program behaviour items identified (M2); "false" counts wrong statements about the program
    verif.    shown claims a script can check against the binary (M6); "checked": settled by computation"""
    with open(os.path.join(a.dir, "key.json")) as f:
        key = json.load(f)
    g, fg = _read(os.path.join(a.dir, "grades.jsonl")), _read(os.path.join(a.dir, "facet-grades.jsonl"))
    bg = _read(os.path.join(a.dir, "behaviour-grades.jsonl"))
    kb = key.get("behaviour", {})
    arms = sorted({v["arm"] for part in ("claims", "facets", "behaviour") for v in key.get(part, {}).values()})
    suite = lambda prog: "real" if prog in REAL else "own"

    def share(ids, pred):
        if not ids:
            return "-"
        k = sum(pred(i) for i in ids)
        lo, hi = wilson(k, len(ids))
        return f"{k}/{len(ids)} {k / len(ids):.0%} ({lo:.0%}-{hi:.0%})"
    true = lambda i: bool(g[i].get("true"))
    print("arm/suite      | shown | FP (false among shown)  | purpose true     | other true       | explained        "
          "| behaviour        | false beh. | verif. | checked")
    for arm in arms:
        for su in ("own", "real"):
            shown = [int(i) for i, v in key["claims"].items() if v["arm"] == arm and suite(v["program"]) == su
                     and v.get("kept", True)]
            graded = [i for i in shown if i in g]
            pur = [i for i in graded if key["claims"][str(i)].get("purpose")]
            oth = [i for i in graded if not key["claims"][str(i)].get("purpose")]
            fids = [int(i) for i, v in key["facets"].items() if v["arm"] == arm and suite(v["program"]) == su and int(i) in fg]
            cov = sum(sum(map(bool, fg[i].get("covered", []))) for i in fids)
            tot = sum(key["facets"][str(i)]["n"] for i in fids)
            bids = [int(i) for i, v in kb.items() if v["arm"] == arm and suite(v["program"]) == su and int(i) in bg]
            bc = sum(sum(map(bool, bg[i].get("covered", []))) for i in bids)
            bt = sum(kb[str(i)]["n"] for i in bids)
            bf = sum(int(bg[i].get("false_statements") or 0) for i in bids)
            if not shown and not fids and not bids:
                continue
            ver = sum(key["claims"][str(i)].get("verifiable", False) for i in shown)
            chk = sum(key["claims"][str(i)].get("checked", False) for i in shown)
            pct = lambda k, n: f"{k}/{n} {k / n:.0%}" if n else "-"
            print(f"{arm[:9]:9s} {su:4s} | {len(shown):5d} | {share(graded, lambda i: not true(i)):23s} | "
                  f"{share(pur, true):16s} | {share(oth, true):16s} | {pct(cov, tot):16s} | {pct(bc, bt):16s} | "
                  f"{bf:10d} | {ver / len(shown) if shown else 0:6.0%} | {chk / len(shown) if shown else 0:5.0%}")
    left = len(key["claims"]) - len(g)
    if left:
        print(f"({left} claims not graded yet)")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make")
    m.add_argument("--arm", action="append", required=True, help="NAME=PATH with {p} for the program")
    m.add_argument("--out", required=True); m.add_argument("--programs", nargs="*")
    m.add_argument("--build", default=os.path.join(HERE, "build")); m.add_argument("--seed", type=int, default=11)
    m.add_argument("--facet-functions", type=int, default=25, help="functions sampled per real tool")
    m.add_argument("--summary", action="append", help="NAME=PATH with {p}: a maid run folder or a summary.md")
    s = sub.add_parser("score"); s.add_argument("--dir", required=True)
    a = ap.parse_args(argv)
    make(a) if a.cmd == "make" else score(a)


if __name__ == "__main__":
    main()

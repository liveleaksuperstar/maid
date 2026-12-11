#!/usr/bin/env python3
"""Head-to-head bookkeeping (PROTOCOL.md): the budget maid used, and compute cost per binary.

    h2h.py budget --runs RUNS --program P     tokens maid's run used (arm C), for arm B's --token-budget
    h2h.py cost --arm C=RUNS/{p} --arm B=BASE/{p} [--arm A=...]   per arm: tokens, seconds, dollars per binary

A maid run folder's usage is report.json "usage" (per purpose: calls, prompt and completion tokens,
seconds); a baseline folder's is meta.json.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from rebuild import ALL


def usage(path: str) -> dict | None:
    rj, mj = os.path.join(path, "report.json"), os.path.join(path, "meta.json")
    if os.path.exists(rj):
        with open(rj) as f:
            rep = json.load(f)
        u = rep.get("usage") or {}
        tin = sum(int(v.get("prompt_tokens") or 0) for v in u.values())
        tout = sum(int(v.get("completion_tokens") or 0) for v in u.values())
        secs = sum(float(v.get("seconds") or 0) for v in u.values())
        dollars = None          # arm C runs the local model
        return {"prompt": tin, "completion": tout, "model_seconds": round(secs, 1),
                "wall_seconds": (rep.get("elapsed_s") or None), "dollars": dollars}
    if os.path.exists(mj):
        with open(mj) as f:
            m = json.load(f)
        return {"prompt": m.get("prompt_tokens", 0), "completion": m.get("completion_tokens", 0),
                "model_seconds": m.get("seconds"), "wall_seconds": m.get("seconds"), "dollars": m.get("dollars")}
    return None


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("budget"); b.add_argument("--runs", required=True); b.add_argument("--program", required=True)
    c = sub.add_parser("cost"); c.add_argument("--arm", action="append", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "budget":
        u = usage(os.path.join(a.runs, a.program))
        print((u["prompt"] + u["completion"]) if u else 0)
        return
    print(f"{'arm':6s} {'binaries':>8s} {'tokens/binary':>14s} {'model s/binary':>15s} {'$/binary':>9s}")
    for arm, pat in (x.split("=", 1) for x in a.arm):
        us = [u for p in ALL if (u := usage(pat.replace("{p}", p)))]
        if not us:
            print(f"{arm:6s} {0:8d}")
            continue
        tok = sum(u["prompt"] + u["completion"] for u in us) / len(us)
        sec = sum(float(u["model_seconds"] or 0) for u in us) / len(us)
        dol = [u["dollars"] for u in us if u["dollars"] is not None]
        print(f"{arm:6s} {len(us):8d} {tok:14.0f} {sec:15.1f} {(sum(dol) / len(dol)) if dol else 0:9.3f}")


if __name__ == "__main__":
    main()

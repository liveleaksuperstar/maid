#!/usr/bin/env python3
"""Self-play claim bank: generate programs, build them, run maid on them, grade the claims.

    python bench/selfplay/selfplay.py gen   --out corpus --n 50 [--start 1] [--builds 2] [--cc gcc,clang]
    python bench/selfplay/selfplay.py run   corpus [--limit N] [--record] -- --model openai --endpoint http://127.0.0.1:8081/v1
    python bench/selfplay/selfplay.py grade corpus [--max-unchecked 4]
    python bench/selfplay/selfplay.py status corpus

gen writes corpus/sp<seed>/prog.c and spec.json (src/maid/selfplay_gen.py) and builds each program
a few ways (compiler, -O level, PIE, stack protector, inlining): <id>.full is the answer key (-g,
symbols); <id>.strip (or <id>.sym, debug info removed but names kept) is what maid reads.
run calls `maid eval` on every build that has no run yet (resumable; everything after `--` goes to
maid eval). grade marks every accepted model claim of every run true, false or open against its
answer key and writes corpus/bank.jsonl and corpus/summary.json. See docs/SELFPLAY.md.

This script starts processes (compilers, strip, maid), which maid itself never does outside
serve.py and procs.py; the programs it builds are read, never run.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DECOMPILE = os.path.join(HERE, "..", "..", "integrations", "ghidra", "maid_decompile.py")
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))

from maid import accuracy, purpose, selfplay  # noqa: E402
from maid.selfplay_gen import builds, program  # noqa: E402


def cmd_gen(a) -> int:
    ccs = [c for c in a.cc.split(",") if shutil.which(c)]
    if not ccs:
        print(f"no compiler found among {a.cc}", file=sys.stderr)
        return 2
    os.makedirs(a.out, exist_ok=True)
    made = failed = 0
    for seed in range(a.start, a.start + a.n):
        d = os.path.join(a.out, f"sp{seed}")
        os.makedirs(d, exist_ok=True)
        src, spec = program(seed)
        with open(os.path.join(d, "prog.c"), "w") as f:
            f.write(src)
        with open(os.path.join(d, "spec.json"), "w") as f:
            json.dump(spec, f, indent=1)
        done = []
        for b in builds(seed, ccs, a.builds, a.sym_share):
            full = os.path.join(d, b["id"] + ".full")
            target = os.path.join(d, f"{b['id']}.{b['target']}")
            cmd = [b["cc"], b["opt"], "-g", "-w", *b["extra"], "-o", full, os.path.join(d, "prog.c")]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode:
                failed += 1
                print(f"sp{seed} {b['id']}: build failed: {r.stderr.strip()[:300]}", file=sys.stderr)
                continue
            shutil.copy(full, target)
            subprocess.run(["strip", "--strip-all" if b["target"] == "strip" else "--strip-debug", target], check=True)
            done.append({**b, "full": os.path.basename(full), "path": os.path.basename(target),
                         "names_visible": b["target"] == "sym", "cmd": " ".join(cmd[:-1] + ["prog.c"])})
            made += 1
        with open(os.path.join(d, "builds.json"), "w") as f:
            json.dump(done, f, indent=1)
    print(f"{a.n} programs, {made} builds in {a.out}" + (f" ({failed} failed)" if failed else ""), file=sys.stderr)
    return 0


def _builds(corpus: str):
    for name in sorted(os.listdir(corpus), key=lambda n: (len(n), n)):
        d = os.path.join(corpus, name)
        bj = os.path.join(d, "builds.json")
        if not os.path.isfile(bj):
            continue
        with open(bj) as f:
            for b in json.load(f):
                yield name, d, b


def cmd_run(a) -> int:
    todo = [(p, d, b) for p, d, b in _builds(a.corpus)
            if not os.path.exists(os.path.join(d, a.runs, b["id"], "done.json"))]
    if a.limit:
        todo = todo[:a.limit]
    print(f"{len(todo)} builds to run", file=sys.stderr)
    for k, (p, d, b) in enumerate(todo, 1):
        out = os.path.join(d, a.runs, b["id"])
        os.makedirs(out, exist_ok=True)
        extra = []
        if a.decompile:  # Ghidra's pseudo-C for the stripped build (integrations/ghidra/maid_decompile.py)
            exp = os.path.join(out, "decomp.json")
            if not os.path.exists(exp):
                rc = subprocess.run([sys.executable, DECOMPILE, os.path.join(d, b["path"]), "--out", exp]).returncode
                if rc != 0:
                    print(f"  no decompiler export (exit {rc}): run without --decompile, or set GHIDRA_INSTALL_DIR",
                          file=sys.stderr)
                    return 2
            extra = ["--decompiled", exp]
        cmd = [sys.executable, "-m", "maid", "eval", os.path.join(d, b["path"]), os.path.join(d, b["full"]),
               "--out", out, *(["--resume"] if os.path.exists(os.path.join(out, "maid.db")) else []), *a.maid,
               *extra]
        t0 = time.time()
        print(f"[{k}/{len(todo)}] {p} {b['id']}", file=sys.stderr, flush=True)
        env = dict(os.environ)
        if a.record:  # every model request and reply, for bench/finetune/data.py (docs/FINETUNE.md)
            env["MAID_RECORD_DIR"] = os.path.abspath(os.path.join(out, "record"))
        with open(os.path.join(out, "eval.json"), "w") as f:
            r = subprocess.run(cmd, stdout=f, env=env)
        if r.returncode == 0 or (a.accept_partial and r.returncode == 1):
            # 1: maid stopped early (its --timeout, or stalled); the claims it verified are still graded
            with open(os.path.join(out, "done.json"), "w") as f:
                json.dump({"seconds": round(time.time() - t0, 1), "args": a.maid,
                           "partial": r.returncode == 1}, f)
        else:
            print(f"  maid eval exited {r.returncode}; run it again to resume", file=sys.stderr)
    return 0


def cmd_grade(a) -> int:
    bank, per = [], []
    for p, d, b in _builds(a.corpus):
        db = os.path.join(d, a.runs, b["id"], "maid.db")
        if not os.path.exists(os.path.join(d, a.runs, b["id"], "done.json")):
            continue
        with open(os.path.join(d, "spec.json")) as f:
            spec = json.load(f)
        spec["names_visible"] = b.get("names_visible", False)
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        truth = selfplay.Truth(os.path.join(d, b["full"]), spec, con)
        rows = [{"program": p, "build": b["id"], "cc": b["cc"], "opt": b["opt"], "target": b["target"],
                 **r, "true": None, "why": ""} for r in accuracy.bank(con, rules=a.rules)]
        rows = selfplay.grade_rows(rows, truth, a.max_unchecked)
        accuracy.save(os.path.join(d, a.runs, b["id"], "claims.jsonl"), rows)
        bank += rows
        s = accuracy.score(rows)
        per.append({"program": p, "build": b["id"], "claims": len(rows), **{k: s[k] for k in (
            "graded", "ungraded", "true", "kept", "kept_true", "kept_false", "false_caught", "true_lost")}})
    tag = "" if a.runs == "runs" else f"-{a.runs}"
    accuracy.save(os.path.join(a.corpus, f"bank{tag}.jsonl"), bank)
    s = accuracy.score(bank)
    roles = [r for r in bank if r.get("by") != "rules" and purpose.said(r["claim"]["claim"])]
    sr = accuracy.score(roles) if roles else None
    by: dict[str, dict] = {}
    for axis in ("cc", "opt", "target"):
        for v in sorted({r[axis] for r in bank}):
            xs = accuracy.score([r for r in bank if r[axis] == v])
            by[f"{axis}={v}"] = {"claims": xs["graded"] + xs["ungraded"], "graded": xs["graded"],
                                 "kept_true_rate": xs["kept_true_rate"], "true_rate": xs["true_rate"]}
    checks: dict[str, list[int]] = {}
    for r in bank:
        for c in r["auto"]["checks"]:
            checks.setdefault(c["name"], [0, 0])[0 if c["ok"] else 1] += 1
    summary = {"runs": len(per), "claims": len(bank), "score": s, "by": by, "role_claims": sr,
               "checks_passed_failed": checks, "runs_detail": per}
    with open(os.path.join(a.corpus, f"summary{tag}.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print(accuracy.markdown(s, f"self-play bank: {len(per)} runs, {len(bank)} claims"))
    print("Rates are over the claims the rules could decide; see docs/SELFPLAY.md for how far to trust them.")
    for k, v in by.items():
        print(f"- {k}: {v['graded']}/{v['claims']} decided, kept true {v['kept_true_rate']}, all true {v['true_rate']}")
    if sr:  # the claims that give code a role (purpose.py): the target of the role list, voting and pseudo-C
        print(f"- role claims: {sr['graded']}/{len(roles)} decided, kept true {sr['kept_true']}/{sr['kept']} "
              f"({sr['kept_true_rate']}), false kept {sr['kept_false']}, true struck {sr['true_lost']}")
    print(f"bank: {os.path.join(a.corpus, f'bank{tag}.jsonl')}; summary: {os.path.join(a.corpus, f'summary{tag}.json')}",
          file=sys.stderr)
    return 0


def cmd_status(a) -> int:
    total = done = 0
    secs = 0.0
    for _, d, b in _builds(a.corpus):
        total += 1
        p = os.path.join(d, a.runs, b["id"], "done.json")
        if os.path.exists(p):
            done += 1
            with open(p) as f:
                secs += json.load(f).get("seconds", 0)
    avg = f", {secs / done / 60:.1f} min per run" if done else ""
    print(f"{done}/{total} builds run{avg}")
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    maid_args = []
    if "--" in argv:
        i = argv.index("--")
        argv, maid_args = argv[:i], argv[i + 1:]
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen")
    g.add_argument("--out", required=True)
    g.add_argument("--n", type=int, default=20)
    g.add_argument("--start", type=int, default=1)
    g.add_argument("--builds", type=int, default=2, help="build configurations per program")
    g.add_argument("--cc", default="gcc,clang")
    g.add_argument("--sym-share", type=float, default=0.25, help="share of builds maid reads with symbols")
    g.set_defaults(fn=cmd_gen)
    r = sub.add_parser("run")
    r.add_argument("--runs", default="runs", help="folder name per build for this arm of an A/B run (default runs)")
    r.add_argument("corpus")
    r.add_argument("--limit", type=int)
    r.add_argument("--decompile", action="store_true",
                   help="make a Ghidra export per build first and pass it with --decompiled (needs GHIDRA_INSTALL_DIR)")
    r.add_argument("--record", action="store_true",
                   help="keep every model request and reply in runs/<build>/record/ (fine-tuning data)")
    r.add_argument("--accept-partial", action="store_true",
                   help="count a run maid ended early (exit 1, e.g. its --timeout on a large program) as done")
    r.set_defaults(fn=cmd_run)
    gr = sub.add_parser("grade")
    gr.add_argument("--runs", default="runs", help="folder name per build for this arm of an A/B run (default runs)")
    gr.add_argument("corpus")
    gr.add_argument("--max-unchecked", type=int, default=4)
    gr.add_argument("--rules", action="store_true",
                    help="grade the rules' own claims too: they are true, so any marked false is a grader bug")
    gr.set_defaults(fn=cmd_grade)
    st = sub.add_parser("status")
    st.add_argument("--runs", default="runs", help="folder name per build for this arm of an A/B run (default runs)")
    st.add_argument("corpus")
    st.set_defaults(fn=cmd_status)
    a = ap.parse_args(argv)
    a.maid = maid_args
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())

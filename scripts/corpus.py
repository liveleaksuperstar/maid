"""Score maid on a C program built several ways: compilers x optimisation levels x 32/64-bit.

    python scripts/corpus.py prog.c [more.c ...] [--include DIR] [--out DIR]

Each build keeps its symbol table as the answer key and is stripped for the run. Prints one row
per build: functions, boundary precision / recall, exact ranges, call-graph recall, seconds.
Not part of the test suite: it needs real-world sources (for example stb_image.h with a small
main), which are not vendored here.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import time

from maid.cli import main as cli
from maid.db import connect
from maid.evaluate import score

BUILDS = [(cc, opt, bits) for cc in ("gcc", "clang") for opt in ("-O0", "-O2", "-O3", "-Os") for bits in ("64", "32")]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("sources", nargs="+")
    ap.add_argument("--include", action="append", default=[])
    ap.add_argument("--out", default="corpus-out")
    ap.add_argument("--extra", default="", help="extra compiler flags, space separated")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    print(f"{'build':<22} {'funcs':>6} {'prec':>6} {'recall':>6} {'exact':>6} {'calls':>6} {'secs':>6}")
    for cc, opt, bits in BUILDS:
        if not shutil.which(cc):
            continue
        tag = f"{cc}{opt}-m{bits}"
        full = os.path.join(a.out, tag)
        cmd = [cc, opt, f"-m{bits}", "-fno-omit-frame-pointer" if opt == "-O0" else "-g0", "-o", full,
               *a.sources, *[f"-I{d}" for d in a.include], *a.extra.split(), "-lm"]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            print(f"{tag:<22} build failed: {r.stderr.strip().splitlines()[-1][:60] if r.stderr else ''}")
            continue
        stripped = full + ".stripped"
        shutil.copy(full, stripped)
        subprocess.run(["strip", stripped], check=True)
        t = time.time()
        out = os.path.join(a.out, tag + ".run")
        cli(["run", stripped, "--out", out, "--quiet"])
        s = score(connect(os.path.join(out, "maid.db")), full)
        ex = f"{s.exact_ranges:.3f}" if s.exact_ranges is not None else "-"
        print(f"{tag:<22} {s.functions_true:>6} {s.boundary_precision:>6.3f} {s.boundary_recall:>6.3f} {ex:>6} "
              f"{s.call_graph_recall:>6.3f} {time.time() - t:>6.1f}")


if __name__ == "__main__":
    main()

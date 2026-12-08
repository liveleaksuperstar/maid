"""Score maid's structure-field claims against DWARF, over gcc/clang x O0-O2 x 32/64-bit builds.

    python scripts/fields.py prog.c INCLUDE_DIR OUT_DIR

Each build is compiled with -g; maid runs on it and every "treats rdi as a pointer to a structure
or array" claim is checked against the parameter's structure layout (src/maid/fieldcheck.py).
"""

import sys, subprocess, os, shutil
from maid.cli import main as cli
from maid.db import connect
from maid.report import collect
from maid.fieldcheck import score_fields
src, inc, out = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(out, exist_ok=True)
tot = [0,0,0]
for cc in ("gcc","clang"):
  for opt in ("-O0","-O1","-O2"):
    for bits in (64, 32):
        exe = f"{out}/{cc}{opt}-m{bits}"
        r = subprocess.run([cc, opt, f"-m{bits}", "-g", "-I", inc, "-o", exe, src, "-lm"], capture_output=True)
        if r.returncode: print(exe, "build failed"); continue
        db = exe + ".db"
        if os.path.exists(db): os.remove(db)
        cli(["run", exe, "--db", db, "--out", exe + ".run", "--quiet"])
        sc = score_fields(exe, collect(connect(db))["tasks"], bits)
        print(f"{cc}{opt}-m{bits}: claims {sc.claims} scored {sc.scored} not-struct {sc.not_a_struct} offsets {sc.offsets} correct {sc.correct} prec {sc.precision}")
        for w in sc.wrong[:3]: print("   ", w[:200])

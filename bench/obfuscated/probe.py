"""Model-free measure of the symbolic executor on obfuscated builds (no model, no GPU).

For every function of each <prog>-plain.full in DIR, and the same function in <prog>-<variant>.full:
does symex see the same calls with the same constant arguments (string arguments compared by
text, since their addresses move between builds), does at least one path finish, and how many
paths hit a cap. Usage: python3 bench/obfuscated/probe.py DIR sub bcf fla all"""

import glob
import subprocess
import sys

from maid import symex as sx
from maid.binary import open_binary


def funcs(path):
    out = subprocess.run(["nm", "-S", "--defined-only", path], capture_output=True, text=True, check=True).stdout
    fs = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4 and p[2] in "tT" and not p[3].startswith(("_", "frame_dummy", "register_tm",
                                                                  "deregister_tm")):
            fs[p[3]] = (int(p[0], 16), int(p[1], 16))
    return fs


def facts(path):
    b = open_binary(path)
    out = {}

    def arg(v):
        raw = b.read(v, 64) if b.section_for(v) is not None else None
        if raw and b"\0" in raw and raw.index(b"\0") >= 2:
            return raw[:raw.index(b"\0")].decode("latin1")
        return v
    for n, (a, sz) in funcs(path).items():
        ps = sx.Executor(b).run(a, a, a + sz)
        calls = {(c.name, tuple(arg(x.a[0]) for x in c.args[:3] if x.op == "c"))
                 for p in ps for c in p.calls if c.name}
        out[n] = (calls, any(p.end in ("ret", "exit", "tail") for p in ps), sum(p.end == "cap" for p in ps), len(ps))
    return out


def main(d, variants):
    tot = {}
    for f in sorted(glob.glob(f"{d}/*-plain.full")):
        base = facts(f)
        for v in ["plain", *variants]:
            o = base if v == "plain" else facts(f.replace("-plain.", f"-{v}."))
            t = tot.setdefault(v, [0, 0, 0, 0, 0, 0])
            for n, (bc, _, _, _) in base.items():
                oc, ok, cap, np = o.get(n, (set(), False, 0, 0))
                t[0] += len(bc); t[1] += len(bc & oc); t[2] += 1; t[3] += ok; t[4] += cap; t[5] += np
    for v, t in tot.items():
        print(f"{v:5s} calls with constant args seen {t[1]}/{t[0]}  functions finishing a path {t[3]}/{t[2]}"
              f"  capped paths {t[4]}/{t[5]}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])

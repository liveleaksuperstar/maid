#!/usr/bin/env python3
"""The plain baseline maid is compared against: Ghidra's decompiled C, one function at a time, given
to the same raw model with one question and no maid around it (no evidence store, no citations, no
validator, judge or rules). It writes what an analyst would get from "Ghidra plus a chatbot":

    baseline.py describe --ghidra G.json --endpoint URL --out DIR [--functions-from RUN/report.json]

DIR/report.md   one section per function (the rebuild bench's "baseline" arm reads this)
DIR/claims.jsonl one line per claim, in the shape of `maid accuracy sheet`, for blind grading

G.json is integrations/ghidra/maid_export_decompiled.py's export of the stripped build. Which
functions: by default Ghidra's FUN_* and main.* functions in address order, at most --max-functions;
with --functions-from, the functions maid's run read as the program's own (not runtime stubs or
library code), so both arms describe the same set. The model runs at temperature 0, thinking off.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from rebuild import _local, chat  # noqa: E402

ASK = """Below is Ghidra's decompiled C for one function of a stripped x86-64 program. Describe the
function in 1 to 6 short factual claims: what it takes as input, what it returns, what it changes or
outputs (memory, globals, calls, printing), and what it is for. Reply with JSON only:
{"claims": [{"claim": "...", "kind": "input|output|effect|purpose"}]}"""

RUNTIME = re.compile(r"^(_init|_fini|_start|frame_dummy|register_tm_clones|deregister_tm_clones|__do_global_dtors_aux|"
                     r"__libc_csu_\w+|_dl_relocate_static_pie|runtime\.|internal/|sync\.|syscall\.|os\.|fmt\.|"
                     r"strconv\.|unicode|bufio\.|io\.|errors\.|reflect\.|type\.|go:|std::|core::|alloc::)")


def pick(doc: dict, functions_from: str | None, cap: int) -> list[dict]:
    fns = sorted(doc.get("functions", []), key=lambda f: int(str(f.get("rva", "0")), 16))
    if functions_from:
        with open(functions_from) as f:
            rep = json.load(f)
        own = {t["lo"] for t in rep.get("tasks", []) if t.get("kind") == "func" and t.get("lo") is not None
               and not any("probably the runtime stub" in (c.get("claim") or "") for c in t.get("claims") or [])}
        base = rep.get("binary", {}).get("image_base") or 0
        base = int(base, 16) if isinstance(base, str) else int(base)
        fns = [f for f in fns if int(str(f["rva"]), 16) + base in own or int(str(f["rva"]), 16) in own]
    else:
        fns = [f for f in fns if (f.get("name") or "").startswith(("FUN_", "main.", "main")) and
               not RUNTIME.match(f.get("name") or "")]
    return fns[:cap]


def parse_claims(text: str) -> list[dict]:
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return []
    try:
        doc = json.loads(m.group(0))
    except ValueError:
        return []
    out = []
    for c in doc.get("claims", []) if isinstance(doc, dict) else []:
        if isinstance(c, dict) and isinstance(c.get("claim"), str) and c["claim"].strip():
            out.append({"claim": c["claim"].strip()[:600], "kind": str(c.get("kind", ""))[:20]})
    return out[:6]


def describe(a) -> None:
    if not _local(a.endpoint) and not a.allow_remote:
        raise SystemExit("the endpoint is not on this machine; pass --allow-remote to send code to it on purpose")
    with open(a.ghidra) as f:
        doc = json.load(f)
    fns = pick(doc, a.functions_from, a.max_functions)
    os.makedirs(a.out, exist_ok=True)
    md = [f"# Function descriptions: {a.program or os.path.basename(a.ghidra)}", "",
          f"Ghidra ({doc.get('tool', '?')}) decompiled C, described one function at a time by a model with no other tool.", ""]
    rows, t0 = [], time.time()
    for fn in fns:
        c = (fn.get("c") or "")[: a.chars]
        reply = chat(a.endpoint, [{"role": "system", "content": ASK}, {"role": "user", "content": c}],
                     model=a.model_name, max_tokens=800, timeout=a.timeout, key_env=a.key_env, seed=a.seed)
        claims = parse_claims(reply)
        md += [f"## {fn.get('name')} (rva {fn.get('rva')})", ""] + [f"- {x['claim']}" for x in claims] + \
              (["- (no description)"] if not claims else []) + [""]
        for x in claims:
            rows.append({"n": len(rows) + 1, "program": a.program, "func": fn.get("name"), "rva": fn.get("rva"),
                         "claim": {"claim": x["claim"], "kind": x["kind"], "cites": []}, "arm": "baseline"})
    with open(os.path.join(a.out, "report.md"), "w") as f:
        f.write("\n".join(md))
    with open(os.path.join(a.out, "claims.jsonl"), "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    with open(os.path.join(a.out, "meta.json"), "w") as f:
        json.dump({"functions": len(fns), "claims": len(rows), "seconds": round(time.time() - t0, 1),
                   "model": a.model_name, "ghidra": doc.get("tool")}, f, indent=1)
    print(f"{a.program}: {len(fns)} functions, {len(rows)} claims")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("describe")
    d.add_argument("--ghidra", required=True); d.add_argument("--endpoint", required=True)
    d.add_argument("--out", required=True); d.add_argument("--program")
    d.add_argument("--model-name"); d.add_argument("--functions-from")
    d.add_argument("--max-functions", type=int, default=80); d.add_argument("--chars", type=int, default=12000)
    d.add_argument("--timeout", type=float, default=600); d.add_argument("--seed", type=int, default=1)
    d.add_argument("--key-env"); d.add_argument("--allow-remote", action="store_true")
    a = ap.parse_args(argv)
    describe(a)


if __name__ == "__main__":
    main()

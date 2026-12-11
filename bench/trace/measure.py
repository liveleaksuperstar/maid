"""Check graded claim banks against traces of their programs: how many true claims the trace checks
refute (must be 0) and how many false ones they catch. Usage:
  python bench/trace/measure.py RUNS.json BIN_DIR BANK.jsonl [BANK.jsonl ...]
BIN_DIR holds <program>.strip (the bytes the bank's claims are about); each bank line has "program"
(or the bank's file name names it), "claim", "task", "task_kind", "func" and "true".
Tracing runs the programs: use it only on programs you trust (it bypasses the risky switch on purpose,
for maid's own bench programs, and still runs them confined)."""
import collections
import json
import os
import sys

from maid.binary import open_binary
from maid.risk import Decision
from maid import trace
from maid.tracecheck import TraceChecker

runs_file, bindir, banks = sys.argv[1], sys.argv[2], sys.argv[3:]
plans = {k: v for k, v in json.load(open(runs_file)).items() if not k.startswith("_")}
cache = {}
tally = collections.Counter()
rows_out = []
for bank in banks:
    for line in open(bank):
        r = json.loads(line)
        if r.get("true") is None:
            continue
        prog = r.get("program") or next((p for p in plans if p in os.path.basename(bank)), None) or os.environ.get("TRACE_PROGRAM")
        if prog not in plans:
            continue
        if prog not in cache:
            b = open_binary(os.path.join(bindir, prog + ".strip"))
            t = trace.run(b, [trace.Run.parse(x) for x in plans[prog]], Decision(True, "bench", b.sha256, False),
                          timeout=float(os.environ.get("TRACE_TIMEOUT", "8")), log=lambda s: print(s, file=sys.stderr))
            cache[prog] = TraceChecker(b, t)
        func = r.get("func")
        task = {"id": r.get("task"), "kind": r.get("task_kind"),
                "lo": int(func[4:], 16) if func and func.startswith("sub_") else None}
        res = cache[prog].check(r["claim"], task)
        truth = "true" if r["true"] else "false"
        tally[(res.result, truth)] += 1
        if res.facts:
            tally[("any-fact", truth)] += 1
        if res.result != "unknown" or res.facts:
            rows_out.append({"bank": os.path.basename(bank), "program": prog, "true": r["true"], "result": res.result,
                             "claim": r["claim"]["claim"], "facts": [f.line() for f in res.facts]})
print(json.dumps({f"{a}/{b}": n for (a, b), n in sorted(tally.items())}, indent=1))
if len(sys.argv) and os.environ.get("TRACE_DETAIL"):
    with open(os.environ["TRACE_DETAIL"], "w") as f:
        for x in rows_out:
            f.write(json.dumps(x) + "\n")

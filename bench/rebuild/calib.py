#!/usr/bin/env python3
"""Is maid's keep score calibrated on programs it has never seen? A claim kept at score 0.8 should be
true about 80% of the time. The calibration that ships (bench/accuracy/calibration-4b-combo.json)
was fitted on Claude-graded claims about the combo fixture, so this checks it with labels that come
from neither a model nor that program:

    calib.py label  --sheet REPLAYED.jsonl --full P.full --program P --out LABELLED.jsonl
    calib.py report LABELLED.jsonl ... [--blind DIR]
    calib.py fit    --train LABELLED.jsonl ... --out CAL.json   (training-side programs only)

REPLAYED.jsonl is `maid accuracy replay CLAIMS --db maid.db --calibration CAL --out ...` on a run's
claim sheet: every model claim with its keep score ("score") and the gate's signals.

**Labels.** `label` grades each claim against the program's debug build, the way bench/corpus does
for real programs (corpus.derive_spec): the unstripped build gives every function's name and
extent, calls, strings and constants, and maid's self-play grader (selfplay.Grader) checks what a
claim says against them. It decides only what it can check: a claim is true when every checked part
holds and little is left unchecked, false when a checked part fails, and open otherwise. Open claims
are left out, and the report says how many: the decided claims lean towards short, checkable
ones, and on a 9B bank this grader found few of the false ones (accuracy-measurement notes), so the
blind grades (`--blind`, from blind.py) are reported beside it as the second label source.

**Report.** Per label source: claims decided, reliability table (10 score bins: mean score against
observed true share), expected calibration error (ECE, weighted by bin size), Brier score, AUROC, and
the check that matters to a reader of the report: among claims the shipped threshold keeps, the true
share, against the target the calibration file promises.

**Fit.** Never on bench/rebuild: these programs are held out, and fitting here would spend them.
`fit` takes labelled claims of training-side programs (the corpus's debug builds) and writes a
calibration file in the format `maid run --calibration` reads; `report` then measures it here.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "corpus"))


def derived_spec(full: str, program: str) -> dict:
    """The answer key from the debug build alone, as corpus.derive_spec builds it."""
    from maid import selfplay
    try:
        import corpus
        runtime, decidable, name_facts = corpus.RUNTIME, corpus.DECIDABLE, corpus.name_facts
    except Exception:  # noqa: BLE001 - corpus.py's own imports may be missing; the key needs only names
        runtime, decidable, name_facts = set(), [], (lambda n: ([], []))
    t = selfplay.Truth(full, {})
    funcs = {}
    for f in t.funcs:
        if f.name in runtime or f.name in funcs:
            continue
        algos, roles = name_facts(f.name)
        funcs[f.name] = {"roles": roles, "algos": algos}
    return {"program": program, "derived": True, "decidable_roles": decidable, "algos_complete": False,
            "opaque_guard": True, "capabilities": [], "functions": funcs}


DIE = re.compile(r"^\s*<(\d+)><([0-9a-f]+)>: Abbrev Number: \d+ \((DW_TAG_\w+)\)")
ATTR = re.compile(r"^\s*<[0-9a-f]+>\s+(DW_AT_\w+)\s*:\s*(.*)$")


def dwarf_functions(dbg: str) -> dict[int, dict]:
    """Address -> {name, params, returns} for every defined function in a -g build, from readelf's
    DWARF dump: parameter count (a C++ method's implicit this included) and whether it returns a
    value. Concrete instances of inlined or cloned functions take these from their abstract origin."""
    out = subprocess.run(["readelf", "--debug-dump=info", "--wide", dbg], capture_output=True, text=True,
                         check=False).stdout
    dies, stack = {}, []
    for line in out.splitlines():
        m = DIE.match(line)
        if m:
            depth, off, tag = int(m.group(1)), int(m.group(2), 16), m.group(3)
            d = {"tag": tag, "depth": depth, "attrs": {}, "params": 0}
            dies[off] = d
            stack = stack[:depth] + [d]
            if tag == "DW_TAG_formal_parameter" and depth >= 1 and len(stack) > depth \
                    and stack[depth - 1]["tag"] == "DW_TAG_subprogram":
                stack[depth - 1]["params"] += 1
            continue
        m = ATTR.match(line)
        if m and stack:
            stack[-1]["attrs"][m.group(1)] = re.sub(r"^\([^)]*\)\s*", "", m.group(2).strip())
    def ref(v):
        m2 = re.search(r"<0x([0-9a-f]+)>", v or "")
        return dies.get(int(m2.group(1), 16)) if m2 else None
    res = {}
    for d in dies.values():
        if d["tag"] != "DW_TAG_subprogram" or "DW_AT_low_pc" not in d["attrs"]:
            continue
        origin = ref(d["attrs"].get("DW_AT_abstract_origin")) or ref(d["attrs"].get("DW_AT_specification")) or d
        name = d["attrs"].get("DW_AT_name") or origin["attrs"].get("DW_AT_name") or ""
        name = name.split(": ")[-1]
        try:
            lo = int(d["attrs"]["DW_AT_low_pc"], 16)
        except ValueError:
            continue
        params = d["params"] or origin["params"]
        returns = "DW_AT_type" in d["attrs"] or "DW_AT_type" in origin["attrs"]
        res[lo] = {"name": name, "params": params, "returns": returns}
    return res


NUM = {"no": 0, "zero": 0, "one": 1, "a single": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6}
ORD = {"first": 1, "1st": 1, "second": 2, "2nd": 2, "third": 3, "3rd": 3, "fourth": 4, "4th": 4, "fifth": 5,
       "5th": 5, "sixth": 6, "6th": 6}


def dwarf_check(text: str, fn: dict) -> str | None:
    """A reason the claim contradicts the function's DWARF signature, or None. Only plain statements
    of argument count, an Nth argument, or returning a value / nothing are checked."""
    t = text.lower()
    m = re.search(r"\btakes (no|zero|one|a single|two|three|four|five|six|\d) (arguments?|parameters?|args?|inputs?)\b", t)
    if m:
        n = NUM.get(m.group(1), None)
        n = int(m.group(1)) if n is None else n
        if n != fn["params"]:
            return f"takes {n} arguments, but the debug build declares {fn['params']}"
    for m in re.finditer(r"\b(first|1st|second|2nd|third|3rd|fourth|4th|fifth|5th|sixth|6th) (argument|parameter|arg)\b", t):
        if ORD[m.group(1)] > fn["params"]:
            return f"names a {m.group(1)} argument, but the debug build declares {fn['params']}"
    if not fn["returns"] and re.search(r"\breturns? (a |an |the )?(value|result|pointer|count|number|length|status|"
                                       r"code|int|integer|boolean|bool|flag|-?\d|0x[0-9a-f]+|true|false|zero|non-?zero|null)\b", t):
        return "says it returns a value, but the debug build declares it void"
    if fn["returns"] and re.search(r"\b(returns nothing|returns void|is a void function|has no return value|"
                                   r"does not return a value)\b", t):
        return "says it returns nothing, but the debug build declares a return type"
    return None


def label(a) -> None:
    import sqlite3

    from maid import selfplay
    con = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True) if a.db else None
    truth = selfplay.Truth(a.full, derived_spec(a.full, a.program), con)
    grader = selfplay.Grader(truth)
    dw = dwarf_functions(a.dbg) if a.dbg else {}
    from rebuild import symbols
    for name, addr in symbols(a.full).items():     # gcc clones change their arguments: not checked
        if re.search(r"\.(isra|constprop|part|cold)", name):
            dw.pop(addr, None)
    n = {True: 0, False: 0, None: 0}
    by_dwarf = 0
    with open(a.sheet) as f, open(a.out, "w") as out:
        for line in f:
            r = json.loads(line)
            g = grader.grade(r)
            r["auto"] = g.verdict
            r["auto_why"] = g.why
            text = (r.get("claim") or {}).get("claim", "")
            subj = re.findall(r"\bsub_([0-9a-f]+)\b", text) or re.findall(r"sub_([0-9a-f]+)", r.get("func") or "")
            fn = dw.get(int(subj[0], 16)) if len(set(subj)) == 1 else None
            why = dwarf_check(text, fn) if fn else None
            if why:
                r["auto"], r["auto_why"] = False, "debug build: " + why
                by_dwarf += 1
            r["program"] = r.get("program") or a.program
            n[r["auto"]] += 1
            out.write(json.dumps(r) + "\n")
    print(f"{a.program}: {n[True]} true, {n[False]} false ({by_dwarf} by the DWARF signature), {n[None]} open "
          "(left out of the report)")


def _auroc(pairs):
    pos = [s for s, y in pairs if y]
    neg = [s for s, y in pairs if not y]
    if not pos or not neg:
        return None
    wins = sum((p > q) + 0.5 * (p == q) for p in pos for q in neg)
    return wins / (len(pos) * len(neg))


def reliability(pairs, bins: int = 10) -> dict:
    """pairs: (score, label). Equal-width bins over [0, 1]."""
    table = []
    ece = 0.0
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        xs = [(s, y) for s, y in pairs if lo <= s < hi or (b == bins - 1 and s == 1.0)]
        if not xs:
            continue
        ms = sum(s for s, _ in xs) / len(xs)
        tr = sum(y for _, y in xs) / len(xs)
        ece += len(xs) / len(pairs) * abs(ms - tr)
        table.append({"bin": f"{lo:.1f}-{hi:.1f}", "n": len(xs), "mean_score": round(ms, 3), "true_share": round(tr, 3)})
    brier = sum((s - y) ** 2 for s, y in pairs) / len(pairs)
    return {"n": len(pairs), "ece": round(ece, 4), "brier": round(brier, 4), "auroc": _auroc(pairs), "table": table}


def _blind_labels(d: str) -> dict:
    """(program, sheet row n) -> true/false, for the maid arm's claims graded in blind.py."""
    with open(os.path.join(d, "key.json")) as f:
        key = json.load(f)
    out = {}
    path = os.path.join(d, "grades.jsonl")
    if not os.path.exists(path):
        return out
    with open(path) as f:
        for line in f:
            g = json.loads(line)
            k = key["claims"].get(str(g["id"]))
            if k and k["arm"] == "maid" and "true" in g:
                out[(k["program"], k["src"])] = bool(g["true"])
    return out


def report(a) -> None:
    from maid.calibrate import KeepGate, load
    rows = []
    for path in a.files:
        with open(path) as f:
            rows += [json.loads(x) for x in f if x.strip()]
    rows = [r for r in rows if isinstance(r.get("score"), (int, float))]
    blind = _blind_labels(a.blind) if a.blind else {}
    gate = KeepGate(load(a.calibration)) if a.calibration else None
    sources = {"debug-build key (auto)": [(r["score"], r["auto"]) for r in rows if r.get("auto") is not None]}
    if any(isinstance(r.get("true"), bool) for r in rows):
        sources["grades on the sheet"] = [(r["score"], r["true"]) for r in rows if isinstance(r.get("true"), bool)]
    if blind:
        sources["blind grades"] = [(r["score"], blind[(r.get("program"), r.get("n"))]) for r in rows
                                   if (r.get("program"), r.get("n")) in blind]
    print(f"{len(rows)} scored claims from {len(a.files)} file(s)"
          + (f"; shipped threshold {gate.threshold} for target {gate.target:.0%} ({gate.mode} mode)" if gate else ""))
    out = {}
    for name, pairs in sources.items():
        if not pairs:
            print(f"\n{name}: no labelled claims")
            continue
        rel = reliability(pairs, a.bins)
        out[name] = rel
        au = f"{rel['auroc']:.2f}" if rel["auroc"] is not None else "-"
        print(f"\n{name}: {rel['n']} claims, ECE {rel['ece']:.3f}, Brier {rel['brier']:.3f}, AUROC {au}")
        print("  score bin   claims  mean score  true share")
        for t in rel["table"]:
            print(f"  {t['bin']:9s} {t['n']:7d}  {t['mean_score']:10.2f}  {t['true_share']:10.2f}")
        if gate and gate.threshold is not None:
            kept = [y for s, y in pairs if s >= gate.threshold]
            if kept:
                k = sum(kept)
                lo, hi = _wilson(k, len(kept))
                rel["kept_at_threshold"] = {"kept": len(kept), "true": k}
                print(f"  kept at the shipped threshold: {k}/{len(kept)} true ({k / len(kept):.0%}, {lo:.0%}-{hi:.0%})"
                      f" against the promised {gate.target:.0%}")
    if a.json:
        with open(a.json, "w") as f:
            json.dump(out, f, indent=1)


def _wilson(k, n, z=1.96):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def fit(a) -> None:
    import heldout_guard

    from maid import calibrate
    rows = []
    for path in a.train:
        heldout_guard.refuse(path)
        with open(path) as f:
            rows += [json.loads(x) for x in f if x.strip()]
    rows = [dict(r, true=r["auto"]) for r in rows if r.get("auto") is not None and r.get("signals")]
    cal = calibrate.build(rows, target=a.target, confidence=a.confidence, mode=a.mode,
                          sources=[os.path.basename(p) for p in a.train])
    cal["labels"] = "debug-build key (bench/rebuild/calib.py label)"
    with open(a.out, "w") as f:
        json.dump(cal, f, indent=1)
    print(f"fitted on {cal['sizes']['claims']} claims; threshold {cal['threshold']}; test {cal['test']}")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    lb = sub.add_parser("label")
    lb.add_argument("--sheet", required=True); lb.add_argument("--full", required=True)
    lb.add_argument("--program", required=True); lb.add_argument("--out", required=True); lb.add_argument("--db")
    lb.add_argument("--dbg", help="the -g build (rebuild.py build writes P.dbg): argument and return checks")
    rp = sub.add_parser("report")
    rp.add_argument("files", nargs="+"); rp.add_argument("--blind"); rp.add_argument("--calibration")
    rp.add_argument("--bins", type=int, default=10); rp.add_argument("--json")
    ft = sub.add_parser("fit")
    ft.add_argument("--train", nargs="+", required=True); ft.add_argument("--out", required=True)
    ft.add_argument("--target", type=float, default=0.8); ft.add_argument("--confidence", type=float, default=0.9)
    ft.add_argument("--mode", choices=["claims", "functions"], default="functions")
    a = ap.parse_args(argv)
    {"label": label, "report": report, "fit": fit}[a.cmd](a)


if __name__ == "__main__":
    main()

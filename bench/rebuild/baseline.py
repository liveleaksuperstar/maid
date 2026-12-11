#!/usr/bin/env python3
"""The arms maid is compared against (PROTOCOL.md): Ghidra's decompiled C and a model, with no maid
around it (no evidence store, validator, symbolic checks, judge or rules).

    baseline.py describe --ghidra G.json --endpoint URL --out DIR [--workflow good|simple]
                         [--token-budget N] [--functions-from RUN/report.json] [--api openai|anthropic]

Arm B is `--workflow good` with the local 9B; arm A is the same workflow with a hosted frontier
model (`--api anthropic` or an OpenAI endpoint, `--allow-remote`, a key in --key-env; paid, so it
is built and tested here but not run). `--workflow simple` is the first, one-question baseline,
kept as an ablation.

The good workflow is what a careful analyst would set up in an afternoon:
1. functions in bottom-up call order (callees before callers, reachable from the entry first), so
   each prompt carries one-line summaries of what the function calls;
2. one prompt per function: its decompiled C, its callees' summaries, and instructions to state
   inputs, outputs, effects and purpose, to quote one line of the C as evidence for every claim, and
   to say "unknown" rather than guess; JSON out;
3. one prompt for the whole program: every function's summary and the entry function's C, asking
   for what the program does, each statement naming the functions that show it.
It stops describing functions when 85% of --token-budget is spent (the rest is for step 3), so arm
B can be held to the budget maid used (PROTOCOL.md, "Equal budgets").

Writes DIR/report.md (the rebuild bench's baseline arm), DIR/summary.md (program behaviour),
DIR/claims.jsonl (one line per claim, shaped like `maid accuracy sheet`, with "quote" and
"quote_found": whether the quote occurs in Ghidra's C, the arm's verifiable-claim measure),
DIR/meta.json (tokens, seconds, functions described, dollars for a hosted model).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from rebuild import _local

SIMPLE = """Below is Ghidra's decompiled C for one function of a stripped x86-64 program. Describe the
function in 1 to 6 short factual claims: what it takes as input, what it returns, what it changes or
outputs (memory, globals, calls, printing), and what it is for. Reply with JSON only:
{"claims": [{"claim": "...", "kind": "input|output|effect|purpose"}]}"""

GOOD = """You are an experienced reverse engineer. You are given Ghidra's decompiled C for one function of
a stripped x86-64 program, and one-line summaries of the functions it calls (written earlier).
Describe the function for another analyst who will rely on what you write:
- its inputs (parameters, globals or streams it reads), its output (return value), its effects
  (memory or globals it writes, output it prints, functions it calls for their effect), and its
  purpose (what it is for in the program);
- every claim must be backed by one line of the decompiled C, copied exactly into "quote";
- state only what the code shows. If you cannot tell, leave the claim out rather than guess.
Reply with JSON only:
{"summary": "<one line>", "claims": [{"claim": "...", "kind": "input|output|effect|purpose",
"quote": "<one line of the C, exact>"}]}"""

PROGRAM = """You are an experienced reverse engineer. Below are one-line summaries of the functions of a
stripped x86-64 program (written from Ghidra's decompiled C) and the decompiled C of its entry
function. Say what the program does: its inputs (arguments, files, standard input), what it computes
or changes, what it outputs, its error cases and exit statuses. State only what the summaries and
code show. Reply with JSON only:
{"behaviour": [{"claim": "...", "functions": ["FUN_..."]}]}"""

RUNTIME = re.compile(r"^(_init|_fini|_start|frame_dummy|register_tm_clones|deregister_tm_clones|__do_global_dtors_aux|"
                     r"__libc_csu_\w+|_dl_relocate_static_pie|runtime\.|internal/|sync\.|syscall\.|os\.|fmt\.|"
                     r"strconv\.|unicode|bufio\.|io\.|errors\.|reflect\.|type\.|go:|std::|core::|alloc::)")


def call(a, system: str, user: str, max_tokens: int) -> tuple[str, int, int]:
    """One chat call; returns (text, prompt tokens, completion tokens) as the server reports them."""
    if a.api == "anthropic":
        body = {"model": a.model_name, "max_tokens": max_tokens, "temperature": 0, "system": system,
                "messages": [{"role": "user", "content": user}]}
        headers = {"content-type": "application/json", "anthropic-version": "2023-06-01",
                   "x-api-key": os.environ[a.key_env]}
        url = a.endpoint.rstrip("/") + "/messages"
    else:
        body = {"messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                "max_tokens": max_tokens, "temperature": 0}
        if a.model_name:
            body["model"] = a.model_name
        if _local(a.endpoint):
            body.update(seed=a.seed, chat_template_kwargs={"enable_thinking": False})
        headers = {"Content-Type": "application/json"}
        if a.key_env:
            headers["Authorization"] = "Bearer " + os.environ[a.key_env]
        url = a.endpoint.rstrip("/") + "/chat/completions"
    req = urllib.request.Request(url, json.dumps(body).encode(), headers)
    with urllib.request.urlopen(req, timeout=a.timeout) as r:
        doc = json.loads(r.read())
    u = doc.get("usage") or {}
    if a.api == "anthropic":
        text = "".join(b.get("text", "") for b in doc.get("content", []) if b.get("type") == "text")
        return text, int(u.get("input_tokens") or 0), int(u.get("output_tokens") or 0)
    return (doc["choices"][0]["message"]["content"] or "", int(u.get("prompt_tokens") or 0),
            int(u.get("completion_tokens") or 0))


def _json(text: str) -> dict:
    m = re.search(r"\{.*\}", text, re.DOTALL)
    try:
        v = json.loads(m.group(0)) if m else {}
    except ValueError:
        v = {}
    return v if isinstance(v, dict) else {}


def parse_claims(text: str) -> tuple[str, list[dict]]:
    doc = _json(text)
    out = []
    for c in doc.get("claims", []) if isinstance(doc.get("claims"), list) else []:
        if isinstance(c, dict) and isinstance(c.get("claim"), str) and c["claim"].strip():
            out.append({"claim": c["claim"].strip()[:600], "kind": str(c.get("kind", ""))[:20],
                        "quote": str(c.get("quote", ""))[:300]})
    return str(doc.get("summary", ""))[:300], out[:8]


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def quote_found(quote: str, c: str) -> bool:
    q = _norm(quote)
    return len(q) >= 4 and q in _norm(c)


def pick(doc: dict, functions_from: str | None, cap: int) -> list[dict]:
    fns = sorted(doc.get("functions", []), key=lambda f: int(str(f.get("rva", "0")), 16))
    if functions_from:
        with open(functions_from) as f:
            rep = json.load(f)
        base = rep.get("binary", {}).get("image_base") or 0
        base = int(base, 16) if isinstance(base, str) else int(base)
        own = {t["lo"] for t in rep.get("tasks", []) if t.get("kind") == "func" and t.get("lo") is not None
               and not any("probably the runtime stub" in (c.get("claim") or "") for c in t.get("claims") or [])}
        fns = [f for f in fns if int(str(f["rva"]), 16) + base in own or int(str(f["rva"]), 16) in own]
    else:
        fns = [f for f in fns if not RUNTIME.match(f.get("name") or "") and len((f.get("c") or "").splitlines()) > 2]
    return fns[:cap]


def order(fns: list[dict]) -> list[dict]:
    """Callees before callers; functions reachable from the entry (main, or the function calling
    __libc_start_main's argument) first."""
    by = {f["name"]: f for f in fns}
    calls = {f["name"]: [n for n in re.findall(r"\b([A-Za-z_][\w.]*)\s*\(", f.get("c") or "")
                         if n in by and n != f["name"]] for f in fns}
    roots = [n for n in by if n in ("main", "main.main")] or \
            [n for n in by if "__libc_start_main" in (by[n].get("c") or "")]
    seen, out = set(), []

    def visit(n):
        if n in seen:
            return
        seen.add(n)
        for m in calls[n]:
            visit(m)
        out.append(by[n])
    sys.setrecursionlimit(10000)
    for r in roots:
        visit(r)
    for n in by:
        visit(n)
    return out


def describe(a) -> None:
    if not _local(a.endpoint) and not a.allow_remote:
        raise SystemExit("the endpoint is not on this machine; pass --allow-remote to send code to it on purpose")
    with open(a.ghidra) as f:
        doc = json.load(f)
    fns = pick(doc, a.functions_from, a.max_functions)
    if a.workflow == "good":
        fns = order(fns)
    os.makedirs(a.out, exist_ok=True)
    md = [f"# Function descriptions: {a.program or os.path.basename(a.ghidra)}", "",
          f"Ghidra ({doc.get('tool', '?')}) decompiled C, described one function at a time by a model with no other tool.", ""]
    rows, summaries, t0 = [], {}, time.time()
    tok_in = tok_out = 0
    budget = a.token_budget or 0
    described = 0
    for fn in fns:
        if budget and tok_in + tok_out >= 0.85 * budget:
            break
        c = (fn.get("c") or "")[: a.chars]
        if a.workflow == "good":
            callees = [n for n in re.findall(r"\b([A-Za-z_][\w.]*)\s*\(", c) if n in summaries]
            ctx = "\n".join(f"- {n}: {summaries[n]}" for n in dict.fromkeys(callees)) or "(none described)"
            text, i, o = call(a, GOOD, f"Functions it calls:\n{ctx}\n\nDecompiled C:\n{c}", 1200)
        else:
            text, i, o = call(a, SIMPLE, c, 800)
        tok_in, tok_out, described = tok_in + i, tok_out + o, described + 1
        summary, claims = parse_claims(text)
        if summary:
            summaries[fn.get("name")] = summary
        md += [f"## {fn.get('name')} (rva {fn.get('rva')})", ""] + ([f"_{summary}_", ""] if summary else []) + \
              [f"- {x['claim']}" + (f" (`{x['quote']}`)" if x.get("quote") else "") for x in claims] + \
              (["- (no description)"] if not claims else []) + [""]
        for x in claims:
            rows.append({"n": len(rows) + 1, "program": a.program, "func": fn.get("name"), "rva": fn.get("rva"),
                         "claim": {"claim": x["claim"], "kind": x["kind"], "cites": []}, "quote": x.get("quote", ""),
                         "quote_found": quote_found(x.get("quote", ""), c), "arm": a.arm})
    behaviour = []
    if a.workflow == "good" and summaries:
        entry = next((f for f in fns if f.get("name") in ("main", "main.main")), None) or \
            next((f for f in fns if "__libc_start_main" in (f.get("c") or "")), None)
        listing = "\n".join(f"- {n}: {s}" for n, s in summaries.items())
        user = f"Function summaries:\n{listing}\n\nEntry function C:\n{(entry or {}).get('c', '(not found)')[: a.chars]}"
        text, i, o = call(a, PROGRAM, user[: a.chars * 2], 1500)
        tok_in, tok_out = tok_in + i, tok_out + o
        d = _json(text)
        behaviour = [b for b in d.get("behaviour", []) if isinstance(b, dict) and isinstance(b.get("claim"), str)]
    with open(os.path.join(a.out, "report.md"), "w") as f:
        f.write("\n".join(md))
    with open(os.path.join(a.out, "summary.md"), "w") as f:
        f.write(f"# What the program does: {a.program}\n\n" + "\n".join(
            f"- {b['claim']}" + (f" ({', '.join(map(str, b.get('functions') or []))})" if b.get("functions") else "")
            for b in behaviour) + "\n")
    with open(os.path.join(a.out, "claims.jsonl"), "w") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)
    dollars = None
    if a.api == "anthropic" or not _local(a.endpoint):
        try:
            from maid.hosted import price_of
            p = price_of(a.model_name or "")
            dollars = round((tok_in * p[0] + tok_out * p[1]) / 1e6, 4) if p else None
        except Exception:  # noqa: BLE001 - the price is a convenience
            dollars = None
    meta = {"arm": a.arm, "workflow": a.workflow, "functions": len(fns), "described": described, "claims": len(rows),
            "behaviour": len(behaviour), "prompt_tokens": tok_in, "completion_tokens": tok_out,
            "token_budget": budget or None, "seconds": round(time.time() - t0, 1), "model": a.model_name,
            "endpoint_local": _local(a.endpoint), "dollars": dollars, "ghidra": doc.get("tool")}
    with open(os.path.join(a.out, "meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    print(f"{a.program}: {described}/{len(fns)} functions, {len(rows)} claims, {len(behaviour)} behaviour lines, "
          f"{tok_in + tok_out} tokens")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("describe")
    d.add_argument("--ghidra", required=True); d.add_argument("--endpoint", required=True)
    d.add_argument("--out", required=True); d.add_argument("--program")
    d.add_argument("--workflow", choices=["good", "simple"], default="good")
    d.add_argument("--arm", default="baseline", help="name written on each claim row (B, A, ...)")
    d.add_argument("--api", choices=["openai", "anthropic"], default="openai")
    d.add_argument("--model-name"); d.add_argument("--functions-from")
    d.add_argument("--token-budget", type=int, help="prompt+completion tokens, e.g. what maid used (PROTOCOL.md)")
    d.add_argument("--max-functions", type=int, default=400); d.add_argument("--chars", type=int, default=12000)
    d.add_argument("--timeout", type=float, default=600); d.add_argument("--seed", type=int, default=1)
    d.add_argument("--key-env"); d.add_argument("--allow-remote", action="store_true")
    a = ap.parse_args(argv)
    if a.api == "anthropic" and not (a.key_env and a.model_name):
        raise SystemExit("--api anthropic needs --key-env and --model-name")
    describe(a)


if __name__ == "__main__":
    main()

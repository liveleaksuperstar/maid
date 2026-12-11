"""`maid frontier`: the frontier baseline and the big-model pass, on maid's own test programs.

Five arms, each on the same programs and maid's defaults otherwise:

- local:         the local model (the 9B on $MAID_ENDPOINT) writes and judges every claim. Free.
- claude, gpt:   a frontier model writes and judges every claim (the frontier baseline).
- local+claude, local+gpt: the local model writes the per-function claims and a frontier model
                 writes the whole-program summary (the rollup) as the big-model pass, still bound
                 by maid's validator and citations.
- hybrid-claude, hybrid-gpt: as local+claude / local+gpt, and the frontier model is also the judge of
                 the local model's claims.

Only maid's own test programs are ever sent: the four held-out programs (bench/heldout, built once with its build.sh) and the combo fixture (bench/accuracy). The command takes no file argument, so
a sample, malware or anything else cannot reach a hosted API through it.

Before anything is sent it prints an estimate of tokens and dollars per arm and asks; nothing is
spent without a typed "yes" (or --yes-spend-up-to for scripts, which also refuses when the high
estimate is above it). Spending stops between runs once the hosted cost so far passes the cap. The
estimate is scaled from a measured local run (combo, 42 functions, multi-agent: 321,294 prompt and
44,885 completion tokens over 130 calls) plus thinking tokens by --effort; it is a guess within
about 2x either way, and the reports give the real figures.

Results: OUT/<arm>/<program>/ (maid.db, eval.log, claims.jsonl to grade by hand) and OUT/summary.md.
combo is graded at once by the self-play rules against its answer key (combo.spec.json); the
held-out programs need hand grading (bench/heldout/README.md), with the arm names hidden.

The usual confirmations still apply, once per command: the hosted endpoint (remote-endpoint) and
the big-model pass. Unattended, grant them first: `maid grant remote-endpoint --for URL` per
provider URL and `maid grant big-model-pass`. Without a terminal the command checks up front that those
grants are waiting and sends nothing when one is missing (it prints the commands to run).
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys

ARMS = {  # name: (author provider, synthesis provider or None)
    "local": ("local", None),
    "claude": ("anthropic", None),
    "gpt": ("openai", None),
    "local+claude": ("local", "anthropic"),
    "local+gpt": ("local", "openai"),
    "hybrid-claude": ("local", "anthropic"),  # and a frontier judge: see JUDGE
    "hybrid-gpt": ("local", "openai"),
}
# arms whose judge is a hosted model: the local model writes the claims, the frontier model checks them
# and writes the summary (the cheap hybrid; 2026-12-11: Claude wrote 98% true claims but its judge mostly
# struck true ones, so the question is whether it does better checking a weaker writer)
JUDGE = {"hybrid-claude": "anthropic", "hybrid-gpt": "openai"}
HELDOUT = ("kvstore", "rle", "beacon", "tok")
PROGRAMS = HELDOUT + ("combo",)

# measured: combo, 42 functions, the 9B, multi-agent (paper-compare-agents, 2026-12-09)
PER_FUNC_PROMPT, PER_FUNC_COMPLETION, PER_FUNC_CALLS = 321294 / 42, 44885 / 42, 130 / 42
THINK_PER_CALL = {"low": 1000, "medium": 3000, "high": 8000, "xhigh": 16000, "max": 24000}  # a guess
SYNTH_CALLS_PER_FUNC, SYNTH_PROMPT, SYNTH_COMPLETION = 1 / 8, 12000, 1500  # rollups: a guess
JUDGE_CALLS_PER_FUNC, JUDGE_PROMPT, JUDGE_COMPLETION = 0.8, 5000, 600  # smoke run 2026-12-11: 10 judge calls, 13 functions
SPREAD = 2.0  # the estimate's low and high: divided and multiplied by this


def bench_dir() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(here, "..", "..", "bench"), os.path.join(os.getcwd(), "bench")):
        if os.path.isfile(os.path.join(cand, "heldout", "build.sh")):
            return os.path.normpath(cand)
    raise FileNotFoundError("bench/ (maid frontier runs from a maid checkout: it needs bench/heldout and bench/accuracy)")


def targets(out: str, programs: list[str]) -> dict[str, dict]:
    """program -> stripped build, unstripped answer key and (combo) spec. Builds the held-out set."""
    bench = bench_dir()
    build = os.path.join(bench, "heldout", "build")
    need = [p for p in programs if p in HELDOUT and not os.path.exists(os.path.join(build, f"{p}.strip"))]
    if need:  # maid starts no compiler itself (tests/test_memory_safety.py): the user builds them once
        raise FileNotFoundError(f"{os.path.join(build, need[0] + '.strip')} (build the held-out programs first: "
                                f"sh {os.path.join(bench, 'heldout', 'build.sh')})")
    t = {}
    for p in programs:
        if p == "combo":
            a = os.path.join(bench, "accuracy")
            t[p] = {"strip": os.path.join(a, "combo.strip"), "full": os.path.join(a, "combo.full"),
                    "spec": os.path.join(a, "combo.spec.json")}
        else:
            t[p] = {"strip": os.path.join(build, f"{p}.strip"), "full": os.path.join(build, f"{p}.full")}
    return t


def functions_in(path: str) -> int:
    from .binary import open_binary
    from .inventory import inventory
    return max(1, sum(i.kind == "func" for i in inventory(open_binary(path))))


def credential(provider: str) -> str | None:
    """What a hosted provider would use, or None: an API key, or a ChatGPT sign-in for openai."""
    from . import credentials
    if provider == "local":
        return "local"
    if credentials.api_key(provider)[0]:
        return "key"
    if provider == "openai":
        from .chatgpt_login import signed_in
        if signed_in():
            return "chatgpt"
    return None


def estimate(arm: str, funcs: int, model: str, effort: str, how: str | None) -> dict:
    from .hosted import price_of
    author, synth = ARMS[arm]
    think = THINK_PER_CALL.get(effort, 3000)
    tin = tout = 0.0
    hosted_model = None
    if author != "local":
        hosted_model = model
        tin = funcs * PER_FUNC_PROMPT
        tout = funcs * (PER_FUNC_COMPLETION + PER_FUNC_CALLS * think)
    elif synth:
        hosted_model = model
        calls = max(1.0, funcs * SYNTH_CALLS_PER_FUNC)
        tin, tout = calls * SYNTH_PROMPT, calls * (SYNTH_COMPLETION + think)
        if arm in JUDGE:
            jc = funcs * JUDGE_CALLS_PER_FUNC
            tin, tout = tin + jc * JUDGE_PROMPT, tout + jc * (JUDGE_COMPLETION + think)
    p = price_of(hosted_model) if hosted_model else None
    usd = (tin * p[0] + tout * p[1]) / 1e6 if p else None
    if how == "chatgpt":
        usd = 0.0  # the ChatGPT plan pays; its own limits apply
    return {"tokens": int(tin + tout), "usd": usd, "model": hosted_model, "plan": how == "chatgpt"}


def _money(v: float | None) -> str:
    return "unpriced" if v is None else f"${v:,.2f}"


def run_cost(db: str) -> float:
    from .db import connect, get_meta
    usage = json.loads(get_meta(connect(db), "usage") or "{}")
    return sum(u.get("cost_usd", 0.0) for role in usage.values() for u in (role or {}).values()
               if isinstance(u, dict))


def _quiet_main(argv: list[str], log: str) -> int:
    from .cli import main
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = main(argv)
    with open(log, "w") as f:
        f.write(buf.getvalue())
    return rc


def model_args(arm: str, local_endpoint: str, effort: str, names: dict) -> list[str]:
    author, synth = ARMS[arm]
    a = ["--effort", effort]
    if author == "local":
        a += ["--model", "openai", "--endpoint", local_endpoint]
    else:
        a += ["--provider", author, "--model-name", names[author]]
    if synth:
        a += ["--synth-provider", synth, "--synth-model-name", names[synth]]
    if arm in JUDGE:
        a += ["--judge-provider", JUDGE[arm], "--judge-model-name", names[JUDGE[arm]]]
    return a


def grants_needed(arms: list[str], programs: list[str], out: str, force: bool) -> dict:
    """(action, target) -> uses, for the hosted runs that will start (a finished run is skipped). Runs share
    this process, and cli asks once per process for each endpoint and synth model, so one use each."""
    from .hosted import default_endpoint
    need: dict = {}
    for a in arms:
        author, synth = ARMS[a]
        runs = sum(force or not os.path.exists(os.path.join(out, a, p, "eval.log")) for p in programs)
        if not runs:
            continue
        for prov in {author, synth, JUDGE.get(a)} - {"local", None}:
            k = ("remote-endpoint", default_endpoint(prov))
            need[k] = 1
        if synth:
            need[("big-model-pass", None)] = 1
    return need


def run(args) -> int:
    from .hosted import PROVIDER
    out = args.out
    arms = args.arms.split(",") if args.arms else None
    names = {"anthropic": args.claude_model or PROVIDER["anthropic"]["model"],
             "openai": args.gpt_model or PROVIDER["openai"]["model"]}
    how = {p: credential(p) for p in ("local", "anthropic", "openai")}
    if arms is None:  # every arm that can run now
        arms = [a for a, (au, sy) in ARMS.items() if how[au] and (sy is None or how[sy])]
    bad = [a for a in arms if a not in ARMS]
    if bad:
        print(f"maid frontier: unknown arm {', '.join(bad)}; arms are {', '.join(ARMS)}", file=sys.stderr)
        return 2
    missing = sorted({p for a in arms for p in ARMS[a] if p and not how[p]})
    if missing:
        print(f"maid frontier: no credential for {', '.join(missing)}: `maid login {missing[0]}` first "
              "(or set its API key; an Anthropic Console sign-in counts but is not seen here, so name the arm "
              "with --arms and maid will try it)", file=sys.stderr)
        if not args.arms:
            return 2
    programs = args.programs.split(",") if args.programs else list(PROGRAMS)
    if any(p not in PROGRAMS for p in programs):
        print(f"maid frontier: programs are {', '.join(PROGRAMS)} (maid's own test programs only)", file=sys.stderr)
        return 2
    os.makedirs(out, exist_ok=True)
    tg = targets(out, programs)
    funcs = {p: functions_in(t["strip"]) for p, t in tg.items()}

    # --- the estimate
    rows, lo_total, hi_total = [], 0.0, 0.0
    for a in arms:
        author, synth = ARMS[a]
        hosted = synth or (author if author != "local" else None)
        toks, usd, unpriced = 0, 0.0, False
        for p in programs:
            e = estimate(a, funcs[p], names.get(hosted, ""), args.effort, how.get(hosted) if hosted else None)
            toks += e["tokens"]
            if e["usd"] is None:
                unpriced = hosted is not None
            else:
                usd += e["usd"]
        plan = hosted is not None and how.get(hosted) == "chatgpt"
        lo_total += usd / SPREAD
        hi_total += usd * SPREAD
        cost = ("free (local)" if hosted is None else "ChatGPT plan (no API charge)" if plan
                else "unpriced model" if unpriced else f"{_money(usd / SPREAD)} to {_money(usd * SPREAD)}")
        rows.append(f"| {a} | {names.get(hosted, 'local') if hosted else 'local'} | {toks:,} | {cost} |")
    print(f"maid frontier: {len(arms)} arms x {len(programs)} test programs "
          f"({', '.join(f'{p} {funcs[p]} functions' for p in programs)}), effort {args.effort}\n")
    print("| arm | hosted model | tokens (est.) | cost (est., list prices) |\n|---|---|---|---|")
    print("\n".join(rows))
    print(f"\nestimated hosted cost: {_money(lo_total)} to {_money(hi_total)}. Only maid's own test programs are sent; "
          "they leave this machine for the providers above.")
    if args.estimate_only:
        return 0
    cap = args.max_usd if args.max_usd is not None else hi_total
    if hi_total > 0 or any(how.get(p) == "chatgpt" for a in arms for p in ARMS[a] if p):
        if args.yes_spend_up_to is not None:
            if hi_total > args.yes_spend_up_to:
                print(f"maid frontier: the high estimate {_money(hi_total)} is above --yes-spend-up-to "
                      f"{_money(args.yes_spend_up_to)}; nothing sent", file=sys.stderr)
                return 3
            cap = min(cap, args.yes_spend_up_to)
        else:
            if not sys.stdin.isatty():
                print("maid frontier: not a terminal; pass --yes-spend-up-to USD to run unattended", file=sys.stderr)
                return 3
            ans = input(f"Spend up to {_money(cap)} (runs stop once the cost passes it)? Type yes: ")
            if ans.strip().lower() != "yes":
                print("nothing sent")
                return 0

    # --- the confirmations the runs will need (once per command for each endpoint and the big-model pass):
    # unattended, check up front that the grants are waiting, rather than failing at the first hosted run
    need = grants_needed(arms, programs, out, args.force)
    if need:
        from .authority import grants_left
        short = {k: n - grants_left(*k) for k, n in need.items()}
        cmds = [f"maid grant {act}" + (f" --for {url}" if url else "") for (act, url) in need]
        if any(v > 0 for v in short.values()) and not sys.stdin.isatty():
            print("maid frontier: the hosted runs need your confirmation; in a terminal, run\n  "
                  + "\n  ".join(cmds) + "\nand start this again within 15 minutes; nothing sent", file=sys.stderr)
            return 3

    # --- the runs: free arms first, each (arm, program) once (rerun with --force)
    spent, stopped = 0.0, False
    results: dict[str, dict] = {}
    for a in sorted(arms, key=lambda x: ARMS[x] != ("local", None)):
        for p in programs:
            d = os.path.join(out, a, p)
            os.makedirs(d, exist_ok=True)
            db, ev, sheet = os.path.join(d, "maid.db"), os.path.join(d, "eval.log"), os.path.join(d, "claims.jsonl")
            hosted = ARMS[a] != ("local", None)
            if not os.path.exists(ev) or args.force:
                if hosted and spent > cap:
                    stopped = True
                    print(f"{a}/{p}: skipped, the cost so far ({_money(spent)}) passed the cap", file=sys.stderr)
                    continue
                print(f"{a}/{p}: dissecting ({funcs[p]} functions)", file=sys.stderr)
                rc = _quiet_main(["eval", tg[p]["strip"], tg[p]["full"], "--out", d, "--force",
                                  *(["--timeout", str(args.timeout)] if args.timeout else []),
                                  *model_args(a, args.local_endpoint, args.effort, names)], ev)
                if rc not in (0, 1) or not os.path.exists(db):
                    print(f"{a}/{p}: the run failed (exit {rc}); see {ev}", file=sys.stderr)
                    with contextlib.suppress(OSError):
                        os.unlink(ev)
                    continue
            if os.path.exists(db):
                spent += run_cost(db) if hosted else 0.0
                if "spec" in tg[p]:
                    _quiet_main(["selfplay", "grade", "--db", db, "--truth", tg[p]["full"], "--spec", tg[p]["spec"],
                                 "--out", sheet, "--json"], os.path.join(d, "grade.json"))
                elif not os.path.exists(sheet) or args.force:
                    _quiet_main(["accuracy", "sheet", "--db", db, "--out", sheet, "--size", "400"],
                                os.path.join(d, "sheet.log"))
                results.setdefault(a, {})[p] = measure(db, tg[p]["full"], sheet)
    md = summary(results, programs, names, how)
    with open(os.path.join(out, "summary.md"), "w") as f:
        f.write(md)
    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump(results, f, indent=1)
    print(md)
    print(f"hosted cost of these runs: {_money(spent)}" + ("; some runs were skipped at the cap" if stopped else ""),
          file=sys.stderr)
    return 1 if stopped else 0


def measure(db: str, truth: str, sheet: str) -> dict:
    from .agentsbench import measure as m
    from .db import connect
    r = m(connect(db), truth, sheet)
    r["cost_usd"] = round(run_cost(db), 4)
    return r


def summary(results: dict, programs: list[str], names: dict, how: dict) -> str:
    lines = ["# maid frontier", "",
             "Kept truth on combo is graded by the self-play rules against its answer key; the held-out programs "
             "show '-' until their claims.jsonl are graded by hand (bench/heldout/README.md), with arm names hidden.",
             "", "| arm | program | functions found | model claims | kept | kept true (graded) | tokens | cost |",
             "|---|---|---|---|---|---|---|---|"]
    for a, by in results.items():
        for p in programs:
            r = by.get(p)
            if not r:
                continue
            acc = r.get("accuracy") or {}
            rate = acc.get("kept_true_rate")
            graded = f"{rate:.0%} of {acc.get('kept_graded', acc.get('graded', 0))}" if rate is not None else "-"
            toks = r["usage_total"]["prompt_tokens"] + r["usage_total"]["completion_tokens"]
            s = r.get("structure") or {}
            lines.append(f"| {a} | {p} | {s.get('boundary_recall', 0):.0%} | {r['model_claims']} | {r['kept']} | "
                         f"{graded} | {toks:,} | {_money(r['cost_usd'])} |")
    return "\n".join(lines) + "\n"


def add_parser(sub) -> None:
    import os as _os
    fr = sub.add_parser("frontier", help="frontier baseline and big-model pass on maid's own test programs "
                                         "(estimates the cost and asks first)")
    fr.add_argument("--arms", help=f"comma-separated, from {', '.join(ARMS)} (default: every arm with a credential)")
    fr.add_argument("--programs", help=f"comma-separated, from {', '.join(PROGRAMS)} (default: all)")
    fr.add_argument("--out", default="maid-frontier")
    fr.add_argument("--local-endpoint", default=_os.environ.get("MAID_ENDPOINT", "http://127.0.0.1:8080/v1"),
                    help="the local model server (the 9B) for the local arms")
    fr.add_argument("--claude-model", help="default claude-opus-5-5")
    fr.add_argument("--gpt-model", help="default gpt-6.2-astra")
    fr.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"], default="medium")
    fr.add_argument("--estimate-only", action="store_true", help="print the estimate and stop")
    fr.add_argument("--yes-spend-up-to", type=float, metavar="USD",
                    help="run without asking if the high estimate is at most USD (scripts); also the cap")
    fr.add_argument("--max-usd", type=float, help="stop starting hosted runs once their cost passes this "
                                                  "(default: the high estimate)")
    fr.add_argument("--timeout", type=float, help="per run, seconds")
    fr.add_argument("--force", action="store_true", help="run again over earlier results in OUT")
    fr.set_defaults(fn=run)

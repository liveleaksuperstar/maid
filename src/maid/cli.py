"""Command line: run a full dissection, inspect the board and threads, run extra workers."""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading

from .binary import Binary, UnsupportedBinary, open_binary
from .board import STATES, Board
from .coordinator import Coordinator
from .coverage import compute
from .db import connect
from .heuristic import HeuristicModel
from .llm import DEFAULT_MODEL, FallbackModel, OpenAICompatModel
from .report import _model_lines, collect, write
from .roles import ROLES
from .worker import Worker


_ALLOWED: set[str] = set()  # remote endpoints the user already allowed in this process: ask once each


_SYNTH_ALLOWED: set[str] = set()


def _allow_remote(flag: str, url: str | None) -> None:
    from .authority import is_local, require_user
    if url and url not in _ALLOWED and not is_local(url):
        require_user("remote-endpoint", f"--{flag} {url}", for_=url)
        _ALLOWED.add(url)


def _check_endpoints(args) -> None:
    """Evidence leaves this machine only with the user's confirmation."""
    from .hosted import HOSTED, egress_warning
    if args.model != "heuristic" and getattr(args, "provider", "local") in HOSTED:
        print(egress_warning(args.provider, "the model that writes claims"), file=sys.stderr)
    for k in ("endpoint", "fallback_endpoint", "judge_endpoint", "synth_endpoint"):
        if k != "endpoint" or args.model != "heuristic":
            _allow_remote(k.replace("_", "-"), getattr(args, k, None))


def resolve_providers(args) -> None:
    """Fill in what --provider implies, once, after parsing: the model kind, its name and endpoint.

    --provider local (the default) keeps maid as it was: --model heuristic unless asked, the
    OpenAI-compatible server at --endpoint ($MAID_ENDPOINT). A hosted provider implies a language
    model (--model openai, meaning "a model", not the company), the provider's endpoint and its default
    model unless --model-name names another. The judge's provider is --judge-provider; without it a
    judge named by --judge-endpoint is a local server, and one named only by --judge-model-name runs
    on the author's provider."""
    from .hosted import HOSTED, default_endpoint
    if not hasattr(args, "judge_provider"):  # a command without model options (login has its own provider)
        return
    hosted = args.provider in HOSTED
    if args.model is None:
        args.model = "openai" if hosted else "heuristic"
    if hosted:
        args.endpoint = args.endpoint or default_endpoint(args.provider)  # model_name None: the provider's default
    else:
        args.endpoint = args.endpoint or os.environ.get("MAID_ENDPOINT", "http://127.0.0.1:8080/v1")
        args.model_name = args.model_name or os.environ.get("MAID_MODEL", DEFAULT_MODEL)
    if args.judge_provider is None and (args.judge_model_name or args.judge_endpoint):
        args.judge_provider = "local" if args.judge_endpoint else args.provider
    if args.judge_provider in HOSTED and not args.judge_endpoint:
        args.judge_endpoint = default_endpoint(args.judge_provider)


LIMIT_OPTS = {"prompt_chars": "prompt_chars", "claims": "max_claims", "part_insns": "part_insns",
              "judge_chars": "judge_chars"}  # limits.Limits field -> option


def _limits(args, stored=None):
    """The run's size limits (limits.py), resolved once and kept on args: the options, over --limits,
    over what a resumed board stores, over the defaults. ValueError when they do not fit together."""
    from .limits import resolve
    given = {f: getattr(args, opt, None) for f, opt in LIMIT_OPTS.items()}
    lim = getattr(args, "_limits", None)
    if lim is None or stored is not None:
        lim = args._limits = resolve(getattr(args, "limits", None), stored, **given)
    return lim


def _same_judge(args) -> bool:
    """Does the model that writes the claims also judge them? True when a model writes, the judge is
    on, and no second model is named or the one named is the writer's own."""
    if args.model == "heuristic" or getattr(args, "replay_dir", None) or _judge(args) == "off":
        return False
    jp = getattr(args, "judge_provider", None) or getattr(args, "provider", "local")
    if jp != getattr(args, "provider", "local"):
        return False
    end, name = getattr(args, "endpoint", None) or "", getattr(args, "model_name", None)
    same_place = (getattr(args, "judge_endpoint", None) or end).rstrip("/") == end.rstrip("/")
    return same_place and (getattr(args, "judge_model_name", None) or name) == name


def _votes(model, args):
    """The judge's vote count travels with the model that judges (verify.judge_claims reads it), and the
    writer's self-consistency sample count with the model that writes (vote.py, agent.run_agent)."""
    if model is not None:
        model.judge_votes = max(1, getattr(args, "judge_votes", 1) or 1)
        model.author_votes = max(1, min(9, getattr(args, "author_votes", 1) or 1))
        abstain = getattr(args, "judge_abstain", None)
        if abstain in ("on", "off"):  # the judging model answers, so the setting sits on it and on each
            for m in (model, *getattr(model, "models", ())):  # model a fallback wrapper holds
                m.judge_abstain = abstain == "on"
        lim = _limits(args)
        if not lim.default:  # the size limits that live on the model: the judge's evidence, the reply's room
            for m in (model, *getattr(model, "models", ())):
                m.judge_evidence_chars = lim.judge_chars
                if isinstance(getattr(m, "max_tokens", None), int):
                    m.max_tokens = max(m.max_tokens, lim.reply_tokens)
    return model


def _model(args):
    return _votes(_author_model(args), args)


def _author_model(args):
    _check_endpoints(args)
    if getattr(args, "replay_dir", None):  # answers from a recording (replaymodel.py): no server, no egress
        from .replaymodel import ReplayModel
        m = ReplayModel(args.replay_dir)
        m.reason_first = bool(getattr(args, "reason_first", False))
        return m
    if args.model == "heuristic":
        return HeuristicModel()
    from .hosted import make_model
    reason = bool(getattr(args, "reason_first", False))
    provider = getattr(args, "provider", "local")
    seed = getattr(args, "model_seed", None) or 1
    primary = make_model(provider, args.model_name, args.endpoint, api_key=os.environ.get("MAID_API_KEY"),
                         reason_first=reason, effort=getattr(args, "effort", None) or "medium")
    if isinstance(getattr(primary, "seed", None), int):  # a hosted provider without seeds has none to set
        primary.seed = seed
    if not getattr(args, "fallback_endpoint", None):
        return primary
    # the fallback is a local server (e.g. the 9B while a hosted provider is out or rate-limited)
    fallback = OpenAICompatModel(args.fallback_endpoint, args.fallback_model_name or
                                 (args.model_name if provider == "local" else DEFAULT_MODEL),
                                 os.environ.get("MAID_FALLBACK_API_KEY") or os.environ.get("MAID_API_KEY"),
                                 reason_first=reason, seed=seed)
    return FallbackModel([primary, fallback])


def _unreachable(model) -> str | None:
    """Why the model (or the vote wrapper's inner model) cannot be reached, or None."""
    return model.reachable() if hasattr(model, "reachable") else None


def _judge_model(args):
    """A second model for verification, when one is named; otherwise the author judges."""
    if not getattr(args, "judge_endpoint", None) and not getattr(args, "judge_model_name", None) \
            and not getattr(args, "judge_provider", None):
        return None
    from .hosted import HOSTED, egress_warning, make_model
    jp = getattr(args, "judge_provider", None) or getattr(args, "provider", "local")
    if jp in HOSTED and (jp != getattr(args, "provider", "local") or args.model == "heuristic"):
        print(egress_warning(jp, "the judge"), file=sys.stderr)
    # the judge reads the claims and their evidence: its endpoint needs the same consent as any other,
    # including the primary endpoint when only --judge-model-name is given (judgebench, heuristic author)
    _allow_remote("judge-endpoint" if args.judge_endpoint else "endpoint", args.judge_endpoint or args.endpoint)
    same = jp == getattr(args, "provider", "local")
    name = args.judge_model_name or (args.model_name if same else None)
    return _votes(make_model(jp, name, args.judge_endpoint or args.endpoint,
                             api_key=os.environ.get("MAID_JUDGE_API_KEY") or os.environ.get("MAID_API_KEY"),
                             effort=getattr(args, "effort", None) or "medium"), args)


def _synth_model(args):
    """The optional big-model pass for the rollup: off unless named, and the user must allow it."""
    from .hosted import default_endpoint
    if getattr(args, "synth_provider", None) and args.synth_provider != "local" and not args.synth_endpoint:
        args.synth_endpoint = default_endpoint(args.synth_provider)
    if not getattr(args, "synth_endpoint", None):
        return None
    from .authority import require_user
    what = f"--synth-endpoint {args.synth_endpoint} --synth-model-name {args.synth_model_name or args.model_name}"
    if what not in _SYNTH_ALLOWED:  # once per process, like _ALLOWED (maid frontier runs several)
        require_user("big-model-pass", what)
        _SYNTH_ALLOWED.add(what)
    from .hosted import make_model
    sp = getattr(args, "synth_provider", None) or "local"
    return make_model(sp, args.synth_model_name or (args.model_name if sp == getattr(args, "provider", "local")
                                                    else None),
                      args.synth_endpoint, api_key=os.environ.get("MAID_SYNTH_API_KEY") or os.environ.get("MAID_API_KEY"),
                      max_tokens=4096, effort=getattr(args, "effort", None) or "medium")


def _judge(args) -> str:
    if args.strict:
        return "all"
    if args.judge:
        return args.judge
    from .hosted import HOSTED
    if getattr(args, "provider", "local") in HOSTED:
        # A frontier writer: on the held-out programs (2026-12-11, docs/DECISIONS.md) Claude's own claims
        # were 132/135 true before review, and the judge struck 41 of them, 38 true. Off unless asked for.
        return "off"
    return "interpretive" if args.model == "openai" else "off"


def _workers(spec: str | None) -> dict[str, int]:
    out = {}
    for part in filter(None, (spec or "").split(",")):
        role, _, n = part.partition("=")
        if role not in ROLES:
            raise SystemExit(f"unknown role {role!r}; roles: {', '.join(ROLES)}")
        out[role] = int(n)
    return out


# model options a worker process takes over from `maid run --procs`; the big-model pass is not one
# of them (it is the rollup's, run in this process, and needs the user's confirmation once)
_PROC_OPTS = ("model", "provider", "endpoint", "model_name", "model_seed", "judge", "critic", "symbolic", "judge_votes",
              "judge_abstain", "ledger_disputes",
              "author_votes", "judge_endpoint",
              "judge_model_name",
              "fallback_endpoint", "fallback_model_name", "model_wait", "lease")


def _procs(args, db: str) -> list[list[str]]:
    """Command lines for `--procs N` extra function workers, as separate processes (R5)."""
    n = getattr(args, "procs", 0) or 0
    if n <= 0:
        return []
    from .authority import is_local

    from .hosted import HOSTED
    if getattr(args, "provider", "local") in HOSTED or getattr(args, "judge_provider", None) in HOSTED:
        raise ValueError("--procs works with local model servers only (a hosted provider needs no extra "
                         "processes: raise --workers instead)")
    urls = (args.judge_endpoint, args.fallback_endpoint) + ((args.endpoint,) if args.model != "heuristic" else ())
    for url in urls:  # a judge or fallback is used even when the author is the rules
        if url and not is_local(url):  # a child cannot ask the terminal for the grant
            raise ValueError("--procs works with local model servers only")
    argv = [sys.executable, "-m", "maid", "--max-memory", str(args.max_memory), "worker",
            "--db", os.path.abspath(db), "--binary", os.path.abspath(args.binary), "--role", "function"]
    for k in _PROC_OPTS:
        v = getattr(args, k, None)
        if v is not None:
            argv += ["--" + k.replace("_", "-"), str(v)]
    if args.strict:
        argv.append("--strict")
    if getattr(args, "reason_first", False):
        argv.append("--reason-first")
    return [argv + ["--name", f"function-p{i + 1}"] for i in range(n)]


def existing_run(path: str):
    """A run database that must already exist: commands that read a run never create an empty one
    in its place (review U3); a mistyped --db is an error, not a report of zeros."""
    if not os.path.isfile(path):
        raise FileNotFoundError(2, "no such run database (run maid run first, or check --db)", path)
    return connect(path)


def _depth_line(report_json: str) -> str:
    """Coverage is not understanding: how deep the functions were read, and what the call graph misses."""
    with open(report_json) as f:
        rep = json.load(f)
    k = (rep.get("knowledge") or {}).get("functions") or {}
    g = rep.get("callgraph") or {}
    out = "functions: " + ", ".join(f"{k.get(s, 0)} {s}" for s in ("verified", "interpreted", "partly interpreted", "accounted for", "unresolved")
                                 if s != "partly interpreted" or k.get(s))
    if g:
        out += f" | call sites with a run-time target: {g.get('unresolved', 0)}, candidates only: {g.get('candidates', 0)}"
    return out


def _dynamic(args, binary, log) -> tuple[dict, object]:
    """The risky switch and, when it allows a run, the trace (trace.decide_and_trace)."""
    from . import trace
    try:
        runs = trace.load_runs(getattr(args, "trace_runs", None))
    except (OSError, ValueError) as e:
        print(f"maid: --trace-runs: {e}", file=sys.stderr)
        runs = None
        if not getattr(args, "risky", True):
            from . import risk
            st = risk.decide(binary, risky=True).as_dict()
            st.update(risky=False, why=f"not traced: --trace-runs: {e}")
            return st, None
    return trace.decide_and_trace(binary, risky=getattr(args, "risky", True), runs=runs,
                                  timeout=getattr(args, "trace_timeout", trace.TIMEOUT), log=log,
                                  warn=lambda m: print(f"maid: {m}", file=sys.stderr))


def cmd_trust(args) -> int:
    import time
    from .authority import Refused
    from . import risk
    if args.action == "list":
        for r in risk.trusted_list():
            print(f"{r['sha256']}  {r.get('name', '?')}  added {time.strftime('%Y-%m-%d', time.localtime(r['added']))}"
                  + (f"  ({r['note']})" if r.get("note") else ""))
        return 0
    if not args.target:
        print("maid trust: name the program file", file=sys.stderr)
        return 2
    if args.action == "remove":
        what = open_binary(args.target).sha256 if os.path.isfile(args.target) else args.target
        n = risk.untrust(what)
        print(f"removed {n} trusted file(s)")
        return 0 if n else 1
    b = open_binary(args.target)
    if args.action == "check":
        print(json.dumps(risk.decide(b, risky=False).as_dict(), indent=1))
        return 0
    try:
        rec = risk.trust(b, note=args.note or "")
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    print(f"trusted {rec['name']} (sha256 {rec['sha256']}): `maid run {args.target} --no-risky` may now run it, "
          "confined, to check claims")
    return 0


def cmd_trace(args) -> int:
    """Run a trusted program, confined, and print what the runs showed (no model, no board)."""
    from . import risk, trace
    b = open_binary(args.binary)
    d = risk.decide(b, risky=args.risky)
    if not d.run:
        print(f"maid: {d.why}", file=sys.stderr)
        return 2
    try:
        t = trace.run(b, trace.load_runs(args.trace_runs), d, timeout=args.trace_timeout, log=print)
    except (trace.NotAllowed, OSError, ValueError) as e:
        print(f"maid: not traced: {e}", file=sys.stderr)
        return 2
    print(t.summary())
    if args.out:
        with open(args.out, "w") as f:
            json.dump(t.as_dict(), f, indent=1)
        print(f"wrote {args.out}")
    return 0


def cmd_run(args) -> int:
    try:
        binary = open_binary(args.binary)
    except UnsupportedBinary as e:
        print(f"maid: {e}", file=sys.stderr)
        return 2
    db = args.db or os.path.join(args.out, "maid.db")
    os.makedirs(os.path.dirname(os.path.abspath(db)), exist_ok=True)
    if not args.resume and os.path.exists(db):
        if not getattr(args, "force", False):  # a finished run is never deleted by a forgotten flag
            print(f"maid: {db} holds an earlier run: --resume continues it, --force replaces it, or choose "
                  "another --out", file=sys.stderr)
            return 2
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(db + suffix):
                os.remove(db + suffix)
    try:  # a resumed run keeps the limits it started with unless this command names others
        stored = None
        if args.resume and os.path.exists(db):
            from .limits import load as load_limits
            con = connect(db)
            stored = load_limits(con)
            con.close()
        lim = _limits(args, stored)
    except ValueError as e:
        print(f"maid: {e}", file=sys.stderr)
        return 2
    if stored is not None and lim.part_insns != stored.part_insns:
        print(f"maid: this run was planned with parts of {stored.part_insns} instructions; --part-insns "
              "cannot change on --resume (start a new run with --force or another --out)", file=sys.stderr)
        return 2
    same_judge = _same_judge(args) and getattr(args, "agents", "multi") != "single"
    if same_judge and getattr(args, "judge_self", "allow") == "refuse":
        print("maid: --judge-self refuse: the model that writes the claims would also judge them. Name a "
              "second model (--judge-endpoint, --judge-model-name or --judge-provider) or pass --judge off.",
              file=sys.stderr)
        return 2
    model = _model(args)
    gone = None if getattr(args, "skip_model_check", False) else _unreachable(model)
    if gone:
        print(f"maid: the model server {gone}. Start it (maid serve MODEL), check --endpoint, or pass "
              "--skip-model-check to start anyway and wait for it (--model-wait).", file=sys.stderr)
        return 2
    if not lim.default and hasattr(model, "context_tokens") and not getattr(args, "skip_model_check", False):
        n_ctx = model.context_tokens()  # a prompt past the context is an HTTP 400 on every task
        if n_ctx and lim.prompt_tokens() > n_ctx:
            print(f"maid: these limits need about {lim.prompt_tokens()} tokens of context a request "
                  f"({lim.prompt_chars} characters of evidence, {lim.reply_tokens} tokens of reply); the model "
                  f"server offers {n_ctx}. Lower --prompt-chars or serve the model with more context.",
                  file=sys.stderr)
            return 2
    workers = _workers(args.workers)
    single = getattr(args, "agents", "multi") == "single"
    if single:  # the baseline: one agent does every task, review is code alone (docs/AGENTS.md)
        if args.workers or getattr(args, "procs", 0) or args.strict or args.judge not in (None, "off"):
            print("maid: --agents single takes no --workers, --procs or judge: it is one agent", file=sys.stderr)
            return 2
        from .roles import SINGLE_AGENT
        workers, args.judge, args.critic = dict(SINGLE_AGENT), "off", "off"
        args.judge_endpoint = args.judge_model_name = args.judge_provider = None
    slots = model.slots() if not args.workers and not single and hasattr(model, "slots") else None
    if slots:  # more model workers than server slots only queue requests and risk timeouts
        workers = {"function": slots, "verify": max(1, slots // 2)}
        if not args.quiet:
            print(f"model server has {slots} slot(s): function workers {slots}, verify workers {workers['verify']}")
    log = (lambda *_: None) if args.quiet else print
    if args.resume and os.path.exists(db):
        from .db import get_meta

        con = connect(db)
        sha = get_meta(con, "sha256")
        if sha and sha != binary.sha256:
            print(f"maid: {db} belongs to another binary (sha256 {sha[:12]}...), not resuming", file=sys.stderr)
            return 2
        back = Board(con).recover(retry_blocked=args.retry_blocked)
        con.close()
        log(f"resumed: {back['in_progress']} claimed tasks and {back['review']} reviews given back"
            + (f", {back['blocked']} blocked tasks retried" if back["blocked"] else ""))
    try:
        procs = _procs(args, db)
    except ValueError as e:
        print(f"maid: {e}", file=sys.stderr)
        return 2
    keep = {"blind": getattr(args, "blind", "on") != "off",
            "ledger_disputes": getattr(args, "ledger_disputes", "on") != "off"}
    if getattr(args, "calibration", None):
        try:
            gate = _keep_gate(args)
        except (OSError, ValueError) as e:
            print(f"maid: --calibration: {e}", file=sys.stderr)
            return 2
        keep.update(calibration=gate.cal, target=gate.target, confidence=gate.confidence, mode=gate.mode)
        if not args.quiet:
            print(f"keep gate: {gate.statement()}")
    emulate = "off"
    if getattr(args, "emulate", False):
        from .authority import Refused, require_user
        try:
            require_user("emulate-code", f"emulate decode loops of {binary.path} (sha256 {binary.sha256[:12]})")
        except Refused as e:
            print(f"maid: {e}", file=sys.stderr)
            return 2
        emulate = "on"
    risk_status, traced = _dynamic(args, binary, log)
    coord = Coordinator(db, binary, model, workers, lease=args.lease, procs=procs,
                        timeout=args.timeout, strict=_judge(args), log=log,
                        judge_model=_judge_model(args), model_wait=args.model_wait,
                        critic=getattr(args, "critic", "headline"), synth_model=_synth_model(args),
                        symbolic=getattr(args, "symbolic", "on") != "off")
    from .db import set_meta, tx
    with tx(coord.con):
        set_meta(coord.con, "agents", "single" if single else "multi")
        set_meta(coord.con, "emulate", emulate)  # this invocation only: a resumed run asks again
        set_meta(coord.con, "keep_gate", json.dumps(keep))  # review reads it (worker.keep_gate), --procs too
        set_meta(coord.con, "values", getattr(args, "values", "off") or "off")  # tools read it (Tools.values)
        from .limits import META as LIMITS_META, dumps as dump_limits
        set_meta(coord.con, LIMITS_META, dump_limits(lim))  # every worker reads them (Tools.limits)
        set_meta(coord.con, "judge_self", "yes" if same_judge else "no")  # the report says so
    from .trace import store as store_trace
    store_trace(coord.con, binary, risk_status, traced, getattr(args, "trace_evidence", "off"))
    if not args.quiet:
        if not lim.default:
            print(f"limits: {lim.prompt_chars} characters of evidence a prompt, {lim.claims} claims a task, "
                  f"parts of {lim.part_insns} instructions, {lim.judge_chars} characters a judge call")
        if same_judge:
            print("judge: the model that writes the claims also judges them (name a second model with "
                  "--judge-endpoint or --judge-provider; --judge-self refuse makes this an error)")
    if getattr(args, "decompiled", None):
        from .decompiled import DecompiledError, import_file
        from .evidence import EvidenceStore

        try:
            n = import_file(EvidenceStore(coord.con, binary.sha256), binary, args.decompiled)
        except (OSError, DecompiledError) as e:
            print(f"maid: {e}", file=sys.stderr)
            return 2
        if not args.quiet:
            print(f"decompiled functions imported: {n}")
    res = coord.run()
    md, js = write(coord.con, args.out)
    story = _story(coord.con, args.out)
    cov = res.coverage
    print(f"status: {res.status} in {res.elapsed:.1f}s | functions {cov.functions_done}/{cov.functions_total} "
          f"| bytes {cov.bytes_done}/{cov.exec_bytes} | blocked {len(cov.blocked)}")
    if res.status == "stalled" and coord.stall_reason:
        print(f"stalled: {coord.stall_reason}")
    for line in _model_lines(collect(coord.con)):
        print(line.lstrip("- ").replace("**", ""))
    print(_depth_line(js))
    print(f"report: {md}\njson:   {js}" + (f"\nstory:  {story}" if story else ""))
    if res.status == "interrupted":
        print("interrupted: the report covers the work verified so far; --resume continues the run")
        return 130
    if coord.outage.rules_only and not coord.outage.answers:
        # the run went on degraded and the model never once answered: the report holds the rules' facts
        # only. Say so loudly and exit 3, so a script measuring the model does not take it for a result.
        print(f"model never answered: {coord.outage.rules_only} task(s) were done by the rules alone; "
              "check the server and run again with --resume", file=sys.stderr)
        return 3
    return 0 if res.status == "complete" else 1


def cmd_bench(args) -> int:
    """Every sample ZIP in a folder: dissect it statically and score it against its family's write-ups."""
    from . import bench
    from .db import get_meta

    families = bench.load_families(args.families)
    zips = sorted(os.path.join(args.samples, f) for f in os.listdir(args.samples) if f.lower().endswith(".zip"))
    if not zips:
        print(f"maid: no .zip samples in {args.samples}", file=sys.stderr)
        return 2
    clean = []
    for c in args.control or []:  # clean programs that use the same APIs: false positives of the scoring
        clean += sorted(p for p in (os.path.join(c, f) for f in os.listdir(c)) if os.path.isfile(p)) \
            if os.path.isdir(c) else [c]  # files only: a subfolder is not a program
    rows = []
    used: set[str] = set()
    for z, control in [(z, False) for z in zips] + [(c, True) for c in clean]:
        stem = os.path.splitext(os.path.basename(z))[0] if not control else "control-" + os.path.basename(z)
        base, n = stem, 2
        while stem in used:  # two controls named alike in different folders keep separate output folders
            stem, n = f"{base}-{n}", n + 1
        used.add(stem)
        fam = None if control else args.family or bench.family_of(stem, families)
        out = os.path.join(args.out, stem)
        row = {"sample": stem, "zip": z, "family": "clean" if control else fam, "control": control}
        print(f"== {stem} ({fam or 'family unknown'})", flush=True)
        ns = argparse.Namespace(**{**vars(args), "binary": z, "out": out, "db": None, "resume": False, "quiet": True})
        rc = cmd_run(ns)
        db = os.path.join(out, "maid.db")
        if rc == 2 or not os.path.exists(db):
            row["status"] = "unreadable"
            rows.append(row)
            continue
        con = connect(db)
        sha = get_meta(con, "sha256")
        rep = json.load(open(os.path.join(out, "report.json")))
        row.update(status="complete" if rep["coverage"]["complete"] else "incomplete", sha256=sha,
                   functions=rep["coverage"]["functions_total"], rejected=bench.rejected(db),
                   elapsed=float(get_meta(con, "elapsed", "0") or 0))
        con.close()
        if bench.SHA_RE.match(stem) and sha != stem:
            row["warning"] = "sha256 differs from the archive name"
        if control:
            row["false_traits"] = bench.controls(rep, families)
        elif fam in families:
            row["score"] = bench.score(rep, families[fam])
        rows.append(row)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "bench.json"), "w") as f:
        json.dump(rows, f, indent=2)
    with open(os.path.join(args.out, "bench.md"), "w") as f:
        f.write(bench.markdown(rows))
    print(f"bench: {os.path.join(args.out, 'bench.md')}")
    return 0


def cmd_kb(args) -> int:
    """The knowledge base: only the user adds to it (this command), never a model or MCP."""
    from . import kb

    con = kb.connect(args.kb, create=args.action != "stats")
    if con is None:
        print(f"no knowledge base at {args.kb or kb.path()}")
        return 0
    if args.action == "stats":
        for r in con.execute("SELECT source, library, version, COUNT(*) n FROM entries GROUP BY 1, 2, 3"):
            print(f"{r['n']:6}  {r['source']:<9} {r['library'] or '-'} {r['version'] or ''}")
        return 0
    if args.action == "pack":
        from . import kbpack
        which = args.binary or "all"
        if which not in (*kbpack.PACKS, "all"):
            print(f"maid: kb pack takes one of {', '.join(kbpack.PACKS)} or all", file=sys.stderr)
            return 2
        n = sum(kbpack.build(con, w) for w in (kbpack.PACKS if which == "all" else [which]))
        print(f"library packs: {n} functions added to {args.kb or kb.path()}")
        return 0
    if not args.binary:
        print("maid: kb add and kb learn need a binary", file=sys.stderr)
        return 2
    try:
        b = open_binary(args.binary)
    except UnsupportedBinary as e:
        print(f"maid: {e}", file=sys.stderr)
        return 2
    if args.action == "add":
        if not args.library:
            print("maid: kb add needs --library", file=sys.stderr)
            return 2
        added, skipped = kb.add_binary(con, b, args.library, args.lib_version)
        print(f"added {added} functions of {args.library}; {skipped} too small, unnamed in profile, or known")
        return 0
    if not args.run:
        print("maid: kb learn needs --run (the maid.db of a finished run of this binary)", file=sys.stderr)
        return 2
    try:
        n = kb.learn(con, connect(args.run), b)
    except ValueError as e:
        print(f"maid: {e}", file=sys.stderr)
        return 2
    print(f"learned {n} verified identities")
    return 0


def cmd_feedback(args) -> int:
    """An analyst's verdicts on a run's claims (feedback.py). Applying them needs the user-only
    action analyst-verdict: a code typed on this terminal, or a grant made with `maid grant`."""
    from . import feedback
    from .db import get_meta

    con = existing_run(args.db)
    feedback.ensure(con)
    if args.action == "list":
        done = feedback.applied(con)
        for c in feedback.claims(con, args.task):
            v = done.get(c["id"])
            mark = f" [analyst: {v['verdict']}]" if v else ("" if c["kept"] else f" [struck by {c['struck_by']}]")
            print(f"{c['id']}  task {c['task']} {c['task_kind']} {feedback.plain(c['func'] or c['key'], 60)}"
                  f"{mark}: {feedback.plain(c['claim']['claim'])}")
        return 0
    if args.action == "pending":
        todo = feedback.rows(con, "pending")
        print(f"{len(todo)} pending verdict(s)" + (": apply with `maid feedback accept`" if todo else ""))
        for r in todo:
            print(feedback.describe(r))
        return 0
    if args.action == "export":
        if not args.out:
            print("maid: feedback export needs --out", file=sys.stderr)
            return 2
        from .accuracy import save
        rows = feedback.export(con)
        save(args.out, rows)
        print(f"{len(rows)} analyst-graded claims to {args.out} (score with `maid accuracy score`)")
        return 0
    ids = [int(x) for x in (args.ids or "").split(",") if x.strip()] or None
    if args.action == "drop":
        n = feedback.drop(con, ids or [r["id"] for r in feedback.rows(con, "pending")])
        print(f"dropped {n} pending verdict(s)")
        return 0
    try:
        if args.action == "mark":
            if not args.target or not args.verdict:
                print("maid: feedback mark needs a claim ID and right or wrong", file=sys.stderr)
                return 2
            ids = feedback.propose(con, [{"claim": args.target, "verdict": args.verdict, "why": args.why,
                                          "correction": args.correct, "name": args.name}], "cli")
        elif args.action == "import":
            if not args.target:
                print("maid: feedback import needs the verdict file Ghidra wrote", file=sys.stderr)
                return 2
            items, bad = feedback.read_file(con, args.target, get_meta(con, "sha256") or "")
            for msg in bad:
                print(f"maid: skipped {feedback.plain(msg)}", file=sys.stderr)
            if bad and not items:
                return 2
            ids = feedback.propose(con, items, "ghidra")
        elif ids is None:  # accept: every pending verdict
            ids = [r["id"] for r in feedback.rows(con, "pending")]
    except (feedback.BadVerdict, OSError) as e:
        print(f"maid: {e}", file=sys.stderr)
        return 2
    todo = feedback.rows(con, "pending", ids or [])
    if not todo:
        print("nothing to apply (no new verdicts)")
        return 0
    print("Verdicts to apply:")
    for r in todo:
        print(feedback.describe(r))
    b, kb_con = _feedback_kb(args, con)
    try:
        res = feedback.apply(con, [r["id"] for r in todo], b, kb_con)
    except feedback.Refused:
        if args.action != "accept":  # a refused mark or import leaves nothing queued behind it
            feedback.drop(con, [r["id"] for r in todo])
        raise
    except feedback.BadVerdict as e:
        print(f"maid: {e}", file=sys.stderr)
        return 2
    print(f"applied {res['applied']} verdict(s); knowledge base: {res['kb']} learned"
          + (f", {res['kb_skipped']} not learned (pass --binary with the analysed file)" if res["kb_skipped"] else ""))
    print(f"regenerate the report with: maid report --db {args.db}")
    return 0


def _feedback_kb(args, con):
    """(the analysed binary, the KB) when the binary is at hand: --binary, or the run's own path if
    the file there still has the run's sha256."""
    from . import kb
    from .db import get_meta

    path = args.binary or get_meta(con, "path")
    if not path or not os.path.exists(path):
        return None, None
    try:
        b = open_binary(path)
    except (UnsupportedBinary, OSError):
        return None, None
    if b.sha256 != get_meta(con, "sha256"):
        if args.binary:
            print("maid: --binary is not the file this run analysed; the knowledge base is not updated",
                  file=sys.stderr)
        return None, None
    return b, kb.connect(args.kb, create=True)


def cmd_board(args) -> int:
    con = existing_run(args.db)
    board = Board(con)
    cols = {s: board.tasks(state=s) for s in STATES}
    for s in STATES:
        print(f"== {s.upper()} ({len(cols[s])})")
        for t in cols[s][: args.limit]:
            who = t["reviewer"] or t["owner"] or ""
            name = t["payload"].get("name") or t["key"]
            print(f"  #{t['id']:<4} {t['kind']:<8} {name:<32} {who}")
        if len(cols[s]) > args.limit:
            print(f"  ... {len(cols[s]) - args.limit} more")
    print(json.dumps(compute(con).as_dict(), indent=2))
    return 0


def cmd_thread(args) -> int:
    con = existing_run(args.db)
    board = Board(con)
    t = board.get(args.task)
    if t is None:
        print("no such task", file=sys.stderr)
        return 1
    print(f"#{t['id']} {t['kind']} {t['key']} state={t['state']} attempts={t['attempts']} rework={t['rework']}")
    for m in board.thread(args.task):
        print(f"--- {m['author']} [{m['kind']}]")
        print(json.dumps(m["body"], indent=2)[:4000])
    return 0


def cmd_gatebench(args) -> int:
    """Mutate the rules' accepted claims of a run and count what the gate still passes (gatebench.py)."""
    from . import gatebench
    try:
        con = existing_run(args.db)
    except FileNotFoundError as e:
        print(f"maid: {e.strerror}: {e.filename}", file=sys.stderr)
        return 2
    names, checker = None, None
    if args.binary:
        from .claimcheck import Checker
        b = open_binary(args.binary)
        names, checker = b.known_names(), Checker(b)
    res = gatebench.run(con, names, seed=args.seed, checker=checker)
    if args.json:
        print(json.dumps(res, indent=1))
        return 0
    print(gatebench.table(res))
    for k in gatebench.KINDS:
        for t in res[k]["survivors"][:args.show]:
            print(f"survivor ({k}): {t}")
    return 0


def cmd_worker(args) -> int:
    binary = open_binary(args.binary)
    from .db import get_meta

    con = connect(args.db)
    sha = get_meta(con, "sha256")
    con.close()
    if sha != binary.sha256:  # a worker on the wrong file would cite evidence the board's file lacks
        print(f"maid: {args.db} is not a board for {args.binary}", file=sys.stderr)
        return 2
    if getattr(args, "limits", None) or any(getattr(args, o, None) is not None for o in LIMIT_OPTS.values()):
        print("maid worker: a worker takes its size limits from the board (set them on maid run)", file=sys.stderr)
        return 2
    from .limits import load as load_limits
    con = connect(args.db)
    args._limits = load_limits(con)  # what the run was started with: the tools read the same row
    con.close()
    stop = threading.Event()
    from .worker import Outage

    model, judge_model = _model(args), _judge_model(args)
    w = Worker(args.name or f"{args.role}-ext-{os.getpid()}", args.role, args.db, binary, model, stop,
               lease=args.lease, poll=0.5, strict=_judge(args), judge_model=judge_model,
               critic=args.critic, outage=Outage(wait=args.model_wait), symbolic=args.symbolic != "off")
    try:
        w.run()  # foreground; Ctrl-C to stop
    except KeyboardInterrupt:
        stop.set()
    finally:  # this process's inference cost joins the run's totals (the run stops it with SIGINT: procs.py)
        from .coordinator import record_usage
        from .db import tx
        from .llm import usage_of
        con = connect(args.db)
        with tx(con):
            record_usage(con, {"author": usage_of(model), "judge": usage_of(judge_model)})
        con.close()
    return 0


def cmd_eval(args) -> int:
    from .db import get_meta
    from .evaluate import score

    rc = 0
    if not args.db:
        rc = cmd_run(argparse.Namespace(**{**vars(args), "binary": args.stripped, "db": None}))
    db = args.db or os.path.join(args.out, "maid.db")
    con = connect(db)
    s = score(con, args.truth, elapsed=float(get_meta(con, "elapsed", "0") or 0) or None)
    print(json.dumps(s.as_dict(), indent=2))
    if args.sample_claims:
        from .evaluate import claim_sample
        with open(args.sample_claims, "w") as f:
            f.write(claim_sample(con, args.sample_size))
        print(f"claim sample to check by hand: {args.sample_claims}", file=sys.stderr)
    return rc


def cmd_compare_agents(args) -> int:
    """The same binary, model and tools, once as one agent and once as the multi-agent default."""
    from . import accuracy, agentsbench

    known = [r for path in args.known or [] for r in accuracy.load(path)]
    results = {}
    for cfg in agentsbench.CONFIGS:
        out = os.path.join(args.out, cfg)
        db = os.path.join(out, "maid.db")
        sheet = os.path.join(out, "claims.jsonl")
        if not args.table:
            if os.path.exists(db) and not args.force:
                print(f"{cfg}: reusing the run in {db} (--force runs it again)", file=sys.stderr)
            else:
                print(f"{cfg}: dissecting {args.stripped}", file=sys.stderr)
                ns = argparse.Namespace(**{**vars(args), "binary": args.stripped, "db": None, "out": out,
                                           "agents": cfg, "workers": None, "procs": 0, "resume": False,
                                           "force": True, "quiet": True})
                if cmd_run(ns) == 2:
                    return 2
            if not os.path.exists(sheet) or args.force:
                rows = accuracy.sheet(connect(db), args.sample_size, args.seed, known)
                accuracy.save(sheet, rows)
                todo = sum(r["true"] is None for r in rows)
                print(f"{cfg}: {len(rows)} claims to {sheet}; {len(rows) - todo} graded from the banks, {todo} to "
                      "grade", file=sys.stderr)
        if not os.path.exists(db):
            print(f"maid: {db} not found: run without --table first", file=sys.stderr)
            return 2
        results[cfg] = agentsbench.measure(connect(db), args.truth, sheet)
    md = agentsbench.table(results)
    with open(os.path.join(args.out, "agents.md"), "w") as f:
        f.write(md)
    with open(os.path.join(args.out, "agents.json"), "w") as f:
        json.dump(results, f, indent=2)
    print(md)
    return 0


def cmd_judgebench(args) -> int:
    """Plant validator-passing false claims next to a run's true ones; count what the judge catches."""
    from . import judgebench
    from .db import get_meta
    from .evidence import EvidenceStore

    if args.model == "heuristic" and not args.judge_provider:
        print("maid judgebench: name a model to judge (--model openai --endpoint ..., or --provider anthropic)",
              file=sys.stderr)
        return 2
    con = existing_run(args.db)
    sha = get_meta(con, "sha256")
    cases = judgebench.build(con, sha, seed=args.seed, limit=args.limit)
    judge = _judge_model(args) or _model(args)
    store = EvidenceStore(con, sha)
    res = judgebench.score(cases, judge, store).as_dict()
    print(judgebench.markdown(res, getattr(judge, "name", args.model_name or "?")))
    if args.critic_bench:
        tools = None
        if args.binary:
            from .tools import Tools
            b = open_binary(args.binary)
            if b.sha256 != sha:
                print("maid judgebench: --binary is not the file this run analysed", file=sys.stderr)
                return 2
            tools = Tools(b, store)
        res["critic"] = judgebench.score_critic(cases, _model(args), judge, store, tools).as_dict()
        print(judgebench.critic_markdown(res["critic"]))
    if args.json:
        with open(args.json, "w") as f:
            json.dump(res, f, indent=2)
    return 0


def cmd_accuracy(args) -> int:
    """The truth rate of kept claims: draw a sample to grade, score a graded one, replay the gate."""
    from . import accuracy

    if args.action == "sheet":
        known = [r for path in args.known or [] for r in accuracy.load(path)]
        rows = accuracy.sheet(connect(args.db), args.size, args.seed, known)
        accuracy.save(args.out, rows)
        todo = sum(r["true"] is None for r in rows)
        print(f"{len(rows)} claims to {args.out}; {len(rows) - todo} graded from the bank, {todo} to grade "
              f"(set \"true\" to true or false, and \"why\" for a false one)", file=sys.stderr)
        return 0
    if args.action == "plan":
        from . import accstats

        p = accstats.plan(args.from_rate, args.to_rate, args.conf, args.power, args.design_effect)
        print(json.dumps(p, indent=2) if args.json else accstats.plan_markdown(p))
        return 0
    if args.action == "calibrate":
        return _calibrate(args)
    if not args.file:
        print(f"maid accuracy {args.action}: a graded FILE is required", file=sys.stderr)
        return 2
    rows = accuracy.load(args.file[0])
    if args.action in ("compare", "graders", "signals", "split"):
        return _accuracy_stats(args, rows)
    field = "kept"
    if args.action == "replay":
        if not args.db:
            print("maid accuracy replay: --db (the graded run's database) is required", file=sys.stderr)
            return 2
        judge = None if args.model == "heuristic" else (_judge_model(args) or _model(args))
        names = Binary(args.binary).known_names() if args.binary else None
        checker = None
        if args.binary and args.symbolic != "off":
            from .claimcheck import Checker

            checker = Checker(open_binary(args.binary))
        blind = None
        if args.binary and args.blind != "off":
            from .blindcheck import BlindChecker

            blind = BlindChecker(open_binary(args.binary))
        rows = accuracy.replay(rows, connect(args.db), judge, names, args.judge or "interpretive", checker, blind,
                               _keep_gate(args))
        field = "replay_kept"
        if args.out:
            accuracy.save(args.out, rows)
        for r in rows:
            if r["kept"] != r["replay_kept"] and r.get("true") is not None:
                print(f"{'now struck' if r['kept'] else 'now kept'} ({'true' if r['true'] else 'false'}) "
                      f"#{r.get('n')}: {r['claim']['claim'][:90]}  [{(r.get('replay_why') or '')[:100]}]",
                      file=sys.stderr)
    s = accuracy.score(rows, field)
    from . import accstats

    stats = accstats.summary(rows, field, args.conf, seed=args.seed)
    if args.json:
        print(json.dumps({**s, "intervals": stats}, indent=2))
    else:
        print(accuracy.markdown(s, args.label or "") + accstats.markdown(stats))
    if args.action == "replay" and not args.json:
        c = accstats.compare_paired(rows, "kept", "replay_kept", args.conf, seed=args.seed)
        print(_paired_text(c, "the recorded gate", "today's gate"))
    if args.log:
        accuracy.append_log(args.log, accuracy.log_row(s, args.label or args.action, args.log_model or "?",
                                                       args.log_binary or "?"))
        print(f"row added to {args.log}", file=sys.stderr)
    return 0


def _paired_text(c: dict, a: str, b: str) -> str:
    def iv(x):
        return "-" if x is None else f"{100 * x[0]:+.0f} to {100 * x[1]:+.0f} points"

    def pts(x):
        return "-" if x is None else f"{100 * x:+.1f} points"
    return (f"{b} against {a}, on the same {c['claims']} graded claims:\n"
            f"- changes for the better: {c['good']} ({c['false_now_struck']} false now struck, {c['true_now_kept']} true "
            f"now kept); for the worse: {c['bad']} ({c['true_now_struck']} true now struck, {c['false_now_kept']} false "
            f"now kept); sign test p = {c['sign_p']}\n"
            f"- kept truth rate {pts(c['kept_true_rate_diff'])} (interval {iv(c['kept_true_rate_diff_interval'])}); "
            f"share of true claims kept {pts(c['true_kept_diff'])} (interval {iv(c['true_kept_diff_interval'])})\n")


def _accuracy_stats(args, rows: list[dict]) -> int:
    """compare, graders, signals and split: the uncertainty side of `maid accuracy` (accstats.py)."""
    from . import accstats, accuracy

    if args.action == "split":
        if not args.out:
            print("maid accuracy split: --out PREFIX is required (writes PREFIX.cal.jsonl and PREFIX.test.jsonl)",
                  file=sys.stderr)
            return 2
        rows, clash = accstats.dedupe(rows)
        cal, test = accstats.split(rows, args.test_share, args.seed, args.by)
        accuracy.save(args.out + ".cal.jsonl", cal)
        accuracy.save(args.out + ".test.jsonl", test)
        print(f"{len(cal)} claims to {args.out}.cal.jsonl, {len(test)} to {args.out}.test.jsonl "
              f"(split by {args.by}; {len(clash)} repeated claims with conflicting grades)", file=sys.stderr)
        return 0
    if args.action == "signals":
        names = args.signal or ["gate", "shortness", "confidence"] + \
            (["replay_gate"] if any("replay_kept" in r for r in rows) else []) + \
            (["score"] if any("score" in r for r in rows) else [])
        res = {n: accstats.signal(rows, accstats.signal_getter(n), args.conf, seed=args.seed) for n in names}
        print(json.dumps(res, indent=2) if args.json else accstats.signals_markdown(res))
        return 0
    if args.action == "graders":
        if not args.other:
            print("maid accuracy graders: --other FILE (the second grading of the same claims) is required", file=sys.stderr)
            return 2
        g = accstats.graders(rows, accuracy.load(args.other))
        if args.json:
            print(json.dumps(g, indent=2))
        elif not g["both_graded"]:
            print("no claim is graded in both files")
        else:
            print(f"graded by both: {g['both_graded']}; agree on {g['agree']} ({100 * g['agreement']:.0f}%, "
                  f"interval {100 * g['agreement_wilson'][0]:.0f} to {100 * g['agreement_wilson'][1]:.0f}%); "
                  f"Cohen's kappa {g['kappa']}\n"
                  f"both true {g['both_true']}, both false {g['both_false']}, only FILE true {g['a_true_b_false']}, "
                  f"only --other true {g['a_false_b_true']}")
            for d in g["disagree"]:
                print(f"- {d['claim'][:110]}\n    FILE: {d['a']} {(d['a_why'] or '')[:90]}\n    other: {d['b']} {(d['b_why'] or '')[:90]}")
        return 0
    # compare
    if args.other:
        other = accuracy.load(args.other)
        fa, fb = args.field or "kept", args.other_field or args.field or "kept"
        c = accstats.compare_runs(rows, other, fa, fb, args.conf, seed=args.seed)
        if args.json:
            print(json.dumps(c, indent=2))
        else:
            iv = c["interval"]
            print(f"kept truth rate: FILE {c['kept_true_rate_a']}, --other {c['kept_true_rate_b']}, difference "
                  f"{c['diff']}" + ("" if iv is None else f" (interval {iv[0]:+.3f} to {iv[1]:+.3f}; --other is ahead in "
                                    f"{100 * c['share_of_draws_b_better']:.0f}% of resamples)") +
                  "\nThe two files hold different claims, so this is the unpaired comparison: it needs a few hundred "
                  "graded claims per run to see a 5-point gap (`maid accuracy plan`).")
        return 0
    fa, fb = args.field or "kept", args.other_field or "replay_kept"
    if not any(fb in r for r in rows):
        print(f"maid accuracy compare: no row has \"{fb}\"; give a replay's --out file, or --other FILE for two runs",
              file=sys.stderr)
        return 2
    c = accstats.compare_paired(rows, fa, fb, args.conf, seed=args.seed)
    print(json.dumps(c, indent=2) if args.json else _paired_text(c, f'"{fa}"', f'"{fb}"'))
    return 0


def _keep_gate(args):
    """The calibrated keep gate (calibrate.KeepGate) from --calibration, or None."""
    if not getattr(args, "calibration", None):
        return None
    from .calibrate import KeepGate, load

    return KeepGate(load(args.calibration), getattr(args, "keep_target", None),
                    getattr(args, "keep_confidence", None), getattr(args, "keep_mode", None))


def _calibrate(args) -> int:
    """Fit the combined claim score and its keep threshold on replayed banks (calibrate.py)."""
    from . import accuracy, calibrate

    if not args.file or not args.out:
        print("maid accuracy calibrate: replayed banks (FILE ...) and --out are required", file=sys.stderr)
        return 2
    rows = [r for path in args.file for r in accuracy.load(path)]
    if not any("signals" in r for r in rows):
        print("maid accuracy calibrate: no row has signals; replay the banks first "
              "(maid accuracy replay BANK --db DB --binary BIN --out replayed.jsonl)", file=sys.stderr)
        return 2
    target, conf = args.keep_target or 0.9, args.keep_confidence or 0.9
    try:
        parts = tuple(float(x) for x in (args.split or "40,30,30").split(","))
        assert len(parts) == 3 and parts[0] > 0 and parts[1] > 0 and min(parts) >= 0
    except (ValueError, AssertionError):
        print("maid accuracy calibrate: --split takes three shares, fit,calibration,test (e.g. 40,30,30)",
              file=sys.stderr)
        return 2
    cal = calibrate.build(rows, target, conf, sources=[os.path.basename(p) for p in args.file], parts=parts,
                          mode=args.keep_mode or "claims")
    with open(args.out, "w") as f:
        json.dump(cal, f, indent=1)
    t = cal["test"]
    pairs = [(s, ok) for s, ok in cal["calibration"]]
    print(json.dumps({k: cal[k] for k in ("sizes", "threshold", "test")}, indent=2) if args.json else "\n".join([
        f"{cal['sizes']['claims']} distinct graded claims about {cal['sizes']['functions']} functions: fit "
        f"{cal['sizes']['fit']}, calibration {cal['sizes']['calibration']}, test {cal['sizes']['test']} (split by function)",
        calibrate.KeepGate(cal).statement()
        + ("" if cal["threshold"] is not None or cal["mode"] != "claims" else
           f" About {calibrate.needed(target, conf)} kept calibration claims would certify it, if they are "
           f"{1 - (1 - target) / 2:.0%} true."),
        "no test split (--split gave it no share): measure on a split first" if not cal["sizes"]["test"] else
        (f"test: score AUROC {t['auroc']}; at the threshold kept {t['kept_true']}/{t['kept']} true, "
         f"functions with no false claim kept {t['functions_clean']}; "
         if cal["threshold"] is not None else f"test: score AUROC {t['auroc']}; ")
        + f"review alone kept {t['gate_kept_true']}/{t['gate_kept']}, functions clean {t['gate_functions_clean']}",
        *(["grid (test): " + ", ".join(f"{r['t']}: {r['kept_true']}/{r['kept']}" for r in cal["test_table"])]
          if cal["sizes"]["test"] else []),
        "grid (calibration): " + ", ".join(f"{r['t']}: {r['kept'] - r['false']}/{r['kept']}"
                                           + ("*" if r["certified"] else "")
                                           for r in calibrate.table(pairs, target, conf)),
        f"written to {args.out} (* = certified)"]))
    return 0


def cmd_selfplay(args) -> int:
    """Self-play: write a test program with its answer key, grade a run's claims against a key, or
    measure the grader against a hand-graded bank (docs/SELFPLAY.md)."""
    import sqlite3

    from . import accuracy, selfplay

    if args.action == "gen":
        from .selfplay_gen import program
        if not args.out:
            print("maid selfplay gen: --out DIR is required", file=sys.stderr)
            return 2
        os.makedirs(args.out, exist_ok=True)
        src, spec = program(args.seed)
        with open(os.path.join(args.out, "prog.c"), "w") as f:
            f.write(src)
        with open(os.path.join(args.out, "spec.json"), "w") as f:
            json.dump(spec, f, indent=1)
        print(f"{args.out}/prog.c and spec.json: {len(spec['functions'])} functions", file=sys.stderr)
        return 0
    if not (args.db and args.truth):
        print(f"maid selfplay {args.action}: --db (the run) and --truth (the unstripped build) are required",
              file=sys.stderr)
        return 2
    con = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)  # never migrates or writes the run
    con.row_factory = sqlite3.Row
    spec = selfplay.load_spec(args.spec)
    if args.names_visible:
        spec["names_visible"] = True
    truth = selfplay.Truth(args.truth, spec, con)
    if args.action == "agree":
        if not args.file:
            print("maid selfplay agree: FILE (a hand-graded bank) is required", file=sys.stderr)
            return 2
        a = selfplay.agreement(accuracy.load(args.file), truth, args.max_unchecked)
        if args.json:
            print(json.dumps(a, indent=2))
            return 0
        cm = a["confusion"]
        print(f"decided {a['decided']}/{a['graded']} ({a['coverage']}); agree {a['agree']}\n"
              f"auto true:  {cm['tt']} hand true, {cm['ft']} hand false (precision {a['auto_true_precision']})\n"
              f"auto false: {cm['ff']} hand false, {cm['tf']} hand true (precision {a['auto_false_precision']})\n"
              f"left open:  {cm['t?']} hand true, {cm['f?']} hand false")
        for d in a["disagreements"]:
            print(f"- hand {'true' if d['hand'] else 'false'}, auto {'false' if d['hand'] else 'true'}: "
                  f"{d['claim'][:110]}  [{d['auto_why'][:90] or ', '.join(d['unchecked'])}]")
        return 0
    rows = accuracy.bank(con)
    known = [r for path in args.known or [] for r in accuracy.load(path)]
    graded = {accuracy._key(r["claim"]["claim"]): r for r in known if r.get("true") is not None}
    for r in rows:
        g = graded.get(accuracy._key(r["claim"]["claim"]))
        r["true"], r["why"] = (g["true"], g.get("why", "")) if g else (None, "")
        if g:
            r["graded_by"] = g.get("graded_by", "hand")
    rows = selfplay.grade_rows(rows, truth, args.max_unchecked)
    if args.out:
        accuracy.save(args.out, rows)
    s = accuracy.score(rows)
    print(json.dumps(s, indent=2) if args.json else accuracy.markdown(s, args.label or "self-play grade"))
    print(f"{len(rows)} claims; {s['graded']} graded ({sum(r.get('graded_by') == 'auto' for r in rows)} by the "
          f"rules), {s['ungraded']} left open" + (f"; written to {args.out}" if args.out else ""), file=sys.stderr)
    return 0


def cmd_payload(args) -> int:
    """Write the payloads a run decoded (payload.scan records) to files, made again from the binary
    and each record's method and key. The files are data for a separate `maid run`; nothing is run."""
    from . import payload
    from .db import get_meta
    from .evidence import EvidenceStore

    con = existing_run(args.db)
    sha = get_meta(con, "sha256") or ""
    path = args.binary or get_meta(con, "path")
    try:
        binary = open_binary(path)
    except (OSError, UnsupportedBinary, TypeError) as e:
        print(f"maid: cannot open the analysed file {path!r}: {e} (give it with --binary)", file=sys.stderr)
        return 2
    if binary.sha256 != sha:
        print(f"maid: {path} is not the file this run analysed (sha256 {sha[:12]}...)", file=sys.stderr)
        return 2
    os.makedirs(args.out, exist_ok=True)
    n = 0
    for rec in EvidenceStore(con, sha).by_tool("payload.scan"):
        for row in rec["result"] or []:
            blob = binary.data[row["offset"]:row["offset"] + row["size"]]
            plain = payload.redo(row["method"], bytes.fromhex(row["key"]), blob)
            if payload.sha256(plain) != row["sha256"]:
                print(f"maid: {row['label']}: decoding again gave other bytes, skipped", file=sys.stderr)
                continue
            dest = os.path.join(args.out, row["sha256"] + ".bin")
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # not executable
            with os.fdopen(fd, "wb") as f:
                f.write(plain)
            print(f"{dest}  {row['magic']} {len(plain)} bytes from {row['label']} ({row['method']})")
            n += 1
    emulated = [(rec, row, p) for rec in EvidenceStore(con, sha).by_tool("decode.emulate")
                for row in rec["result"] or [] for p in row.get("payloads") or []]
    if emulated and not args.emulate:
        print(f"maid: {len(emulated)} file(s) found by emulation are not written: add --emulate to run "
              "the interpreter again", file=sys.stderr)
    elif emulated:
        from . import emulate
        from .authority import Refused, require_user
        try:
            require_user("emulate-code", f"emulate decode loops of {binary.path} (sha256 {binary.sha256[:12]})")
        except Refused as e:
            print(f"maid: {e}", file=sys.stderr)
            return 2
        for rec, row, p in emulated:
            r = emulate.run_from(binary, row["start"], row["stop"], emulate.LONG if p.get("long") else None)
            plain = next((d for _, d in r.writes + r.stack + r.heap if payload.sha256(d) == p["sha256"]), None)
            if plain is None:
                print(f"maid: {p['sha256'][:12]}: emulating again gave other bytes, skipped", file=sys.stderr)
                continue
            dest = os.path.join(args.out, p["sha256"] + ".bin")
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # not executable
            with os.fdopen(fd, "wb") as f:
                f.write(plain)
            print(f"{dest}  {p['magic']} {len(plain)} bytes emulated from {row['start']:#x} ({rec['ev_id']})")
            n += 1
    if not n:
        print("no decoded payloads in this run")
    return 0


def cmd_evidence(args) -> int:
    con = existing_run(args.db)
    sha = con.execute("SELECT v FROM meta WHERE k='sha256'").fetchone()
    from .evidence import EvidenceStore

    rec = EvidenceStore(con, sha["v"] if sha else "").get(args.ev)
    if rec is None:
        print("no such evidence", file=sys.stderr)
        return 1
    print(f"{rec['ev_id']}  {rec['tool']} {json.dumps(rec['args'])}")
    print(rec["text"])
    return 0


def _story(con, out: str) -> str | None:
    """story.md beside the report. The report is the record of the run, so a story that cannot be
    told is a warning, never a failed run."""
    from .story import write as write_story

    try:
        return write_story(con, out)[0]
    except Exception as e:  # noqa: BLE001 - the report is already written; say what went wrong and go on
        print(f"maid: story.md not written: {type(e).__name__}: {e}", file=sys.stderr)
        return None


def cmd_report(args) -> int:
    con = existing_run(args.db)
    md, js = write(con, args.out)
    story = _story(con, args.out)
    print(md, js, *([story] if story else []))
    return 0


def cmd_story(args) -> int:
    from .story import write as write_story

    md, js = write_story(existing_run(args.db), args.out)
    print(md, js)
    return 0


def _is_db(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def _run_for_diff(path: str, out: str, args) -> str | None:
    """A diff side given as a binary is dissected first, into OUT/old or OUT/new. A complete run of
    the same file there is reused; an unfinished one (timed out, stalled, interrupted) is resumed."""
    db = os.path.join(out, "maid.db")
    resume = False
    if os.path.exists(db):
        from .db import get_meta

        con = connect(db)
        try:
            same = get_meta(con, "sha256") == open_binary(path).sha256
        except UnsupportedBinary:
            same = False
        status = get_meta(con, "status")
        con.close()
        if same and status == "complete":
            print(f"{path}: reusing the complete run in {db}")
            return db
        resume = same
    print(f"{path}: {'resuming the unfinished run' if resume else 'dissecting'} in {out}")
    ns = argparse.Namespace(**{**vars(args), "binary": path, "out": out, "db": db if resume else None,
                               "resume": resume, "force": not resume, "quiet": True, "procs": 0,
                               "decompiled": None})
    rc = cmd_run(ns)
    return db if rc in (0, 1) and os.path.exists(db) else None


def cmd_login(args) -> int:
    """Save an API key for a hosted provider, sign in with the provider's own tool, or show status."""
    import getpass
    import shutil

    from . import credentials
    from .credentials import ENV
    if args.status or not args.provider:
        for prov, env in ENV.items():
            key, where = credentials.api_key(prov)
            line = f"{prov}: " + (f"API key {credentials.mask(key)} from {where}" if key else "no API key")
            if prov == "anthropic" and not key:
                line += "; Console sign-in: " + ("run `ant auth status`" if shutil.which("ant") else "ant CLI not installed")
            if prov == "openai":
                from .chatgpt_login import status as chatgpt_status
                st = chatgpt_status()
                line += "; " + (st + (" (unused while an API key is set)" if key else "") if st else "not signed in with ChatGPT")
            print(line)
        print(f"saved keys: {credentials.path()} (0600; the environment always wins)")
        return 0
    prov, env = args.provider, ENV[args.provider]
    if args.console:
        if prov != "anthropic":
            print("maid login: --console is for anthropic (a Claude Console sign-in)", file=sys.stderr)
            return 2
        if not shutil.which("ant"):
            print("maid login: install Anthropic's CLI first (https://platform.claude.com/docs/en/manage-claude/"
                  "authentication), then run `maid login anthropic --console` again. maid never sees the token: "
                  "the Anthropic SDK finds it by itself.", file=sys.stderr)
            return 2
        # maid starts no other program (tests/test_memory_safety.py), so the user runs Anthropic's own CLI
        print("run `ant auth login` in this terminal; the Anthropic SDK then finds the Console sign-in by "
              "itself and maid never sees the token. Check it with `ant auth status`.")
        return 0
    if args.chatgpt:
        if prov != "openai":
            print("maid login: --chatgpt is for openai (Sign in with ChatGPT)", file=sys.stderr)
            return 2
        from . import chatgpt_login
        try:
            rec = chatgpt_login.sign_in()
        except chatgpt_login.SignInError as e:
            print(f"maid login: {e}", file=sys.stderr)
            return 1
        print(f"signed in with ChatGPT as {(rec.get('account') or {}).get('email') or 'your account'}; tokens saved "
              f"to {credentials.path()} (0600). maid uses it for --provider openai when no API key is set.")
        if credentials.api_key("openai")[0]:
            print("note: an OpenAI API key is also set, and an API key wins; `maid logout openai --key` removes "
                  "the saved one")
        return 0
    if os.environ.get(env) and not args.key_stdin:
        ans = input(f"${env} is set in this shell. Save it for maid in {credentials.path()}? [y/N] ")
        if ans.strip().lower() not in ("y", "yes"):
            print("not saved; maid uses $" + env + " while it is set")
            return 0
        key = os.environ[env]
    elif args.key_stdin:
        key = sys.stdin.readline().strip()
    else:
        key = getpass.getpass(f"{prov} API key (input hidden): ").strip()
    if not key:
        print("maid login: no key given; nothing saved", file=sys.stderr)
        return 2
    credentials.set_entry(prov, "api_key", key)
    print(f"saved {prov} key {credentials.mask(key)} to {credentials.path()}")
    if not args.no_check:
        from .hosted import make_model
        why = make_model(prov).reachable()
        print(f"check: {why}" if why else f"check: {prov} accepts the key")
        return 1 if why else 0
    return 0


def cmd_logout(args) -> int:
    """Remove what maid login saved. openai: the API key and the ChatGPT sign-in (revoked at OpenAI)
    unless --key or --chatgpt names one; the host id stays, so a later sign-in is the same machine."""
    from . import credentials
    if args.provider == "openai":
        if not args.key:
            from .chatgpt_login import sign_out
            print(sign_out())
        if not args.chatgpt:
            had = credentials.get_entry("openai", "api_key") is not None
            if had:
                credentials.set_entry("openai", "api_key", None)
            print(f"{'removed the saved' if had else 'no saved'} openai API key in {credentials.path()}")
        return 0
    had = credentials.forget(args.provider)
    print(f"{'removed' if had else 'nothing saved for'} {args.provider} in {credentials.path()}")
    print("a Console sign-in made with `ant auth login` stays until `ant auth logout`")
    return 0


def cmd_diff(args) -> int:
    from .diff import write as write_diff

    dbs = []
    for side, path in (("old", args.old), ("new", args.new)):
        if not os.path.exists(path):
            print(f"maid: {path}: no such file", file=sys.stderr)
            return 2
        db = path if _is_db(path) else _run_for_diff(path, os.path.join(args.out, side), args)
        if db is None:
            print(f"maid: {path}: could not be dissected", file=sys.stderr)
            return 2
        dbs.append(db)
    md, js, d = write_diff(connect(dbs[0]), connect(dbs[1]), args.out)
    s = d["summary"]
    print(" | ".join(f"{k} {s.get(k, 0)}" for k in ("changed", "same code, new data", "added", "removed", "identical")))
    print(f"diff: {md}\njson: {js}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="maid", description=__doc__)
    p.add_argument("--max-memory", type=float, default=float(os.environ.get("MAID_MAX_MEMORY", DEFAULT_MAX_MEMORY)),
                   help=f"GiB of memory maid's own process may use before it stops with an error (default "
                        f"{DEFAULT_MAX_MEMORY:g}, or $MAID_MAX_MEMORY; 0 for no limit). Not applied to maid serve")
    sub = p.add_subparsers(dest="cmd", required=True)

    def agents_opt(sp):
        sp.add_argument("--agents", choices=["multi", "single"], default="multi",
                        help="multi: roles in parallel, an independent judge and critic (default). single: one "
                             "agent does every task with no judge or critic, the baseline for maid compare-agents")

    def model_opts(sp):
        sp.add_argument("--model", choices=["heuristic", "openai"], default=None,
                        help="heuristic: offline, no LLM. openai: a language model, from --provider (a local "
                             "OpenAI-compatible server such as llama-server or maid serve --engine mlx by "
                             "default). Default: heuristic with --provider local, a model with a hosted provider")
        sp.add_argument("--provider", choices=["local", "anthropic", "openai"],
                        default=os.environ.get("MAID_PROVIDER", "local"),
                        help="where the model runs: local (default; this machine), anthropic (Claude) or openai "
                             "(hosted: the binary's disassembly and strings leave this machine, after your "
                             "confirmation). Keys come from ANTHROPIC_API_KEY / OPENAI_API_KEY only. "
                             "$MAID_PROVIDER sets the default")
        sp.add_argument("--endpoint", default=None,
                        help="the model server's URL (default $MAID_ENDPOINT or http://127.0.0.1:8080/v1; a "
                             "hosted provider's own API)")
        sp.add_argument("--model-name", default=None,
                        help=f"default {DEFAULT_MODEL} (or $MAID_MODEL) locally, claude-opus-5-5 on anthropic, "
                             "gpt-6.2-astra on openai")
        sp.add_argument("--judge-provider", choices=["local", "anthropic", "openai"],
                        default=os.environ.get("MAID_JUDGE_PROVIDER"),
                        help="run the judge on another provider than the author, e.g. a local author judged by "
                             "Claude (default: the author's model judges; $MAID_JUDGE_PROVIDER)")
        sp.add_argument("--synth-provider", choices=["local", "anthropic", "openai"],
                        help="provider of the big-model pass (--synth-endpoint); needs maid grant big-model-pass")
        sp.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"],
                        default=os.environ.get("MAID_EFFORT", "medium"),
                        help="hosted providers only: how much the model thinks before it answers (default "
                             "medium, or $MAID_EFFORT; openai takes low, medium or high)")
        sp.add_argument("--strict", action="store_true", help="judge every claim (same as --judge all)")
        sp.add_argument("--judge", choices=["off", "interpretive", "all"],
                        help="entailment check in review; default: interpretive with a local model, off with a hosted "
                             "writer (--provider anthropic/openai: the judge struck mostly true claims there) "
                             "and with the heuristic model")
        sp.add_argument("--critic", choices=["off", "headline", "all"], default="headline",
                        help="challenge the model's headline claims with an alternative reading and a check "
                             "(needs the judge; default headline)")
        sp.add_argument("--symbolic", choices=["on", "off"], default="on",
                        help="check the model's claims about constants, arithmetic, branches and pointers by "
                             "symbolic execution of the cited code, and strike the ones it refutes (default on)")
        sp.add_argument("--risky", action=argparse.BooleanOptionalAction, default=True,
                        help="the risky-or-unknown-software switch, ON by default: maid never runs the program "
                             "and analyses it statically. --no-risky asks to run it, confined (no network, own "
                             "namespaces, temp folder, limits), to check claims against what it does; that only "
                             "happens for a file you marked with `maid trust add FILE` and that shows no sign of "
                             "malware (docs/TRACE.md)")
        sp.add_argument("--trace-runs", metavar="FILE",
                        help="with --no-risky: a JSON list of runs, each {\"args\": [...], \"stdin\": \"...\", "
                             "\"files\": {name: text}} (default: one run, no arguments, empty stdin)")
        sp.add_argument("--trace-timeout", type=float, default=20.0, help="seconds a traced run may take (default 20)")
        sp.add_argument("--trace-evidence", choices=["on", "off"], default="off",
                        help="with a trace: each function task also gets a trace.view record (the calls, arguments "
                             "and return values a run saw) and the writer is asked for claims a run can test "
                             "(\"sub_X(5) returns 120\"). Off until a graded run measures it")
        sp.add_argument("--synth-endpoint", help="a larger model for the final summary only (the big-model pass); "
                                                 "needs your confirmation every run (maid grant big-model-pass)")
        sp.add_argument("--synth-model-name")
        sp.add_argument("--judge-votes", type=int, default=int(os.environ.get("MAID_JUDGE_VOTES", "1")),
                        help="ask the judge this many times (claims in another order) and strike a claim only "
                             "when every answer disputes it (default 1, or $MAID_JUDGE_VOTES)")
        sp.add_argument("--author-votes", type=int, default=int(os.environ.get("MAID_AUTHOR_VOTES", "1")),
                        help="self-consistency: ask the writer this many times for each claim batch and keep a "
                             "behaviour, identity or hypothesis claim only when at least half the answers make "
                             "it (1 to 9; default 1, or $MAID_AUTHOR_VOTES; 3 costs about 3x the writer's time)")
        sp.add_argument("--judge-endpoint", default=os.environ.get("MAID_JUDGE_ENDPOINT"),
                        help="OpenAI-compatible endpoint of a second model that judges claims")
        sp.add_argument("--judge-model-name", default=os.environ.get("MAID_JUDGE_MODEL"))
        sp.add_argument("--fallback-endpoint", default=os.environ.get("MAID_FALLBACK_ENDPOINT"),
                        help="a second server used while the first is unavailable (e.g. a 4B on the CPU)")
        sp.add_argument("--fallback-model-name", default=os.environ.get("MAID_FALLBACK_MODEL"))
        sp.add_argument("--replay-dir", help="answer every model request from the recording in DIR (made with "
                                             "--record-dir) instead of a server: replays a recorded run through "
                                             "today's code; a request the recording lacks counts as a bad reply")
        sp.add_argument("--record-dir", help="append every model request and reply to DIR/<pid>.jsonl, for "
                                             "fine-tuning data (docs/FINETUNE.md); the files hold the sample's text")
        sp.add_argument("--model-wait", type=float, default=600.0,
                        help="seconds tasks wait for an unavailable model before the run goes on with the rules alone")
        sp.add_argument("--skip-model-check", action="store_true",
                        help="start even when the model server does not answer yet (tasks wait --model-wait)")
        sp.add_argument("--retry-blocked", action="store_true", help="with --resume: give blocked tasks another try")
        sp.add_argument("--lease", type=float, default=120.0, help="seconds before an idle claim is reaped")
        sp.add_argument("--limits", choices=["small", "large"], default=os.environ.get("MAID_LIMITS") or None,
                        help="the sizes that fit the model (limits.py). small (default): a 9B with 16K tokens of "
                             "context: 16000 characters of evidence a prompt, 4 claims a task, 128 instructions "
                             "a part. large: a model with 64K tokens or more: 96000 characters, 8 claims, 768 "
                             "instructions (sized by arithmetic, not yet by a graded run). The four options "
                             "below set one each; a resumed run keeps what it started with. $MAID_LIMITS")
        sp.add_argument("--prompt-chars", type=int, help="characters of evidence in the writer's prompt (16000)")
        sp.add_argument("--max-claims", type=int,
                        help="claims the model may add to a task after the rules' own (4)")
        sp.add_argument("--part-insns", type=int,
                        help="instructions in one part of a long function (128); a function up to a quarter "
                             "longer is read whole")
        sp.add_argument("--judge-chars", type=int,
                        help="characters of evidence in one judge call, at most (16000; less when the judge's "
                             "server states a smaller context)")
        sp.add_argument("--judge-self", choices=["allow", "refuse"],
                        default=os.environ.get("MAID_JUDGE_SELF") or "allow",
                        help="allow (default): when no second model is named, the model that writes the claims "
                             "also judges them, and the run and its report say so. refuse: do not start such a "
                             "run; name a judge with --judge-endpoint, --judge-model-name or --judge-provider, "
                             "or turn the judge off. A model shares its blind spots with itself whatever its "
                             "size. $MAID_JUDGE_SELF")
        sp.add_argument("--judge-abstain", choices=["on", "off"],
                        default={"1": "on", "true": "on", "yes": "on", "on": "on"}.get(
                            os.environ.get("MAID_JUDGE_ABSTAIN", "").strip().lower(), "off"),
                        help="on: the judge answers supported, contradicted or not shown, and only a shown "
                             "contradiction strikes a claim; a claim it calls not shown stays, marked unjudged. "
                             "off (default): supported or not, and 'not' strikes (docs/ACCURACY.md, iteration 7)")
        sp.add_argument("--values", choices=["on", "off"], default="off",
                        help="on: each function task also gets a values.view record computed by symbolic "
                             "execution (what each call receives and from where, the stack buffers written, the "
                             "return values), for the writer to read and cite. Off until a graded run measures it")
        sp.add_argument("--ledger-disputes", choices=["on", "off"], default="on",
                        help="off: a claim the judge disputed stays out of the refuted ledger, so later tasks are "
                             "not told it was refuted (only computed refutations and the critic's are). A judge "
                             "strike is true about half the time (docs/REVIEW-3.md, P1)")
        sp.add_argument("--blind", choices=["on", "off"], default="on",
                        help="answer blind questions for each role claim (does this code print, use the network, "
                             "run a command...?) from the binary alone, and strike a claim the answer contradicts")
        sp.add_argument("--calibration", help="a calibration file (maid accuracy calibrate): keep only model claims "
                                              "whose combined score certifies --keep-target (docs/CALIBRATION.md)")
        sp.add_argument("--keep-target", type=float, help="truth floor for kept claims, e.g. 0.9 (default: the file's)")
        sp.add_argument("--keep-mode", choices=["claims", "functions"],
                        help="claims: kept claims meet --keep-target with --keep-confidence; functions: that share of "
                             "functions has no false claim kept (conformal). Default: the file's")
        sp.add_argument("--keep-confidence", type=float, help="confidence for that floor, e.g. 0.9 (default: the file's)")
        sp.add_argument("--model-seed", type=int, help="the author's sampling seed (default 1); another seed repeats "
                                                       "a measurement against run-to-run writer variance")
        sp.add_argument("--reason-first", action="store_true",
                        help="the author reasons in plain text, then a second call turns that into the JSON step "
                             "(docs/CALIBRATION.md; one more call per step)")
        sp.add_argument("--decompiled", help="decompiler export (JSON from integrations/ghidra/"
                                             "maid_export_decompiled.py) to use as evidence")

    r = sub.add_parser("run", help="dissect a binary until the coverage rule is met")
    r.add_argument("binary")
    r.add_argument("--out", default="maid-out")
    r.add_argument("--db")
    r.add_argument("--workers", help="per-role counts, e.g. function=4,verify=2")
    r.add_argument("--timeout", type=float)
    r.add_argument("--quiet", action="store_true")
    r.add_argument("--resume", action="store_true", help="continue an existing board instead of starting fresh")
    r.add_argument("--force", action="store_true", help="replace an earlier run in the same database")
    r.add_argument("--emulate", action="store_true",
                   help="also interpret decode loops in maid's confined Python model of x86 to see what they "
                        "write (asks for a code on this terminal, or a `maid grant emulate-code`)")
    r.add_argument("--procs", type=int, default=0,
                   help="extra function workers as separate processes, to use more than one CPU core")
    model_opts(r)
    agents_opt(r)
    r.set_defaults(fn=cmd_run)

    be = sub.add_parser("bench", help="static malware benchmark: score sample ZIPs against family write-ups")
    be.add_argument("samples", help="folder of password-protected sample ZIPs (password: infected)")
    be.add_argument("--family", help="the family of every sample (default: from the file name)")
    be.add_argument("--families", help="family traits (default: the families.json shipped with maid)")
    be.add_argument("--control", action="append", metavar="PATH",
                    help="a clean program, or a folder of them, that uses the same APIs (curl, a browser helper): "
                         "its trait matches are reported as false positives")
    be.add_argument("--out", default="maid-bench")
    be.add_argument("--workers")
    be.add_argument("--timeout", type=float, default=1800.0)
    model_opts(be)
    be.set_defaults(fn=cmd_bench)

    k = sub.add_parser("kb", help="the local knowledge base of known functions (add, learn, pack, stats)")
    k.add_argument("action", choices=["add", "learn", "pack", "stats"])
    k.add_argument("binary", nargs="?", help="a build with symbols (add), the binary a run analysed (learn), or "
                                             "which library pack to build with the local toolchain: rust, cxx, c "
                                             "or all (pack, default all)")
    k.add_argument("--library", help="add: the library's name, e.g. zlib")
    k.add_argument("--lib-version", help="add: the library's version")
    k.add_argument("--run", help="learn: the maid.db of a finished run")
    k.add_argument("--kb", help="the knowledge base file (default ~/.local/share/maid/kb.sqlite or $MAID_KB)")
    k.set_defaults(fn=cmd_kb)

    fb = sub.add_parser("feedback", help="your verdicts on claims: mark right or wrong, correct, import from Ghidra")
    fb.add_argument("action", choices=["list", "mark", "import", "pending", "accept", "drop", "export"],
                    help="list: claims with their IDs; mark: one verdict; import: a verdict file from Ghidra; "
                         "pending: verdicts proposed over MCP; accept/drop: apply or discard them; "
                         "export: the graded claims as an accuracy bank")
    fb.add_argument("target", nargs="?", help="mark: the claim ID (c:...); import: the verdict file")
    fb.add_argument("verdict", nargs="?", choices=["right", "wrong"], help="mark: right or wrong")
    fb.add_argument("--db", required=True, help="the run's maid.db")
    fb.add_argument("--why", help="mark: what is wrong (or why it is right)")
    fb.add_argument("--correct", help="mark: with wrong, what is true instead (becomes a claim citing your verdict)")
    fb.add_argument("--name", help="mark: the function's real name, kept in the knowledge base for later runs")
    fb.add_argument("--task", type=int, help="list: only this task's claims")
    fb.add_argument("--ids", help="accept, drop: only these pending verdicts (comma-separated numbers)")
    fb.add_argument("--binary", help="the analysed file, so verdicts reach the knowledge base (default: the run's path)")
    fb.add_argument("--kb", help="the knowledge base file (default ~/.local/share/maid/kb.sqlite or $MAID_KB)")
    fb.add_argument("--out", help="export: where to write the bank")
    fb.set_defaults(fn=cmd_feedback)

    b = sub.add_parser("board", help="show the kanban board and coverage")
    b.add_argument("--db", required=True)
    b.add_argument("--limit", type=int, default=15)
    b.set_defaults(fn=cmd_board)

    t = sub.add_parser("thread", help="show one task's thread")
    t.add_argument("--db", required=True)
    t.add_argument("task", type=int)
    t.set_defaults(fn=cmd_thread)

    w = sub.add_parser("worker", help="run one extra worker process against an existing board")
    w.add_argument("--db", required=True)
    w.add_argument("--binary", required=True)
    w.add_argument("--role", required=True, choices=list(ROLES))
    w.add_argument("--name")
    model_opts(w)
    w.set_defaults(fn=cmd_worker)

    ev = sub.add_parser("eval", help="dissect a stripped build and score it against the unstripped build")
    ev.add_argument("stripped")
    ev.add_argument("truth", help="the same program built with symbols")
    ev.add_argument("--out", default="maid-eval")
    ev.add_argument("--db", help="score an existing run instead of running again")
    ev.add_argument("--sample-claims", metavar="FILE",
                    help="write a random sample of accepted model claims, with their cited lines, to check by hand")
    ev.add_argument("--sample-size", type=int, default=100)
    ev.add_argument("--workers")
    ev.add_argument("--timeout", type=float)
    ev.add_argument("--quiet", action="store_true", default=True)
    ev.add_argument("--resume", action="store_true")
    ev.add_argument("--force", action="store_true", help="replace an earlier run in the same database")
    model_opts(ev)
    agents_opt(ev)
    ev.set_defaults(fn=cmd_eval)

    ca = sub.add_parser("compare-agents", help="one agent against the multi-agent default: accuracy and inference cost")
    ca.add_argument("stripped")
    ca.add_argument("truth", help="the same program built with symbols")
    ca.add_argument("--out", default="maid-agents")
    ca.add_argument("--known", action="append", metavar="BANK",
                    help="graded claim banks (docs/ACCURACY.md): claims they graded need no new grade")
    ca.add_argument("--sample-size", type=int, default=100)
    ca.add_argument("--seed", type=int, default=1)
    ca.add_argument("--table", action="store_true",
                    help="no new runs: rebuild the table from the runs in OUT and their graded sheets")
    ca.add_argument("--timeout", type=float)
    ca.add_argument("--force", action="store_true", help="run both again and draw new sheets")
    model_opts(ca)
    ca.set_defaults(fn=cmd_compare_agents)

    jb = sub.add_parser("judgebench", help="measure the judge: plant false claims with valid citations in a run")
    jb.add_argument("db", help="a finished run's maid.db (its accepted claims are the true set)")
    jb.add_argument("--limit", type=int, default=200, help="cases (true and planted together)")
    jb.add_argument("--seed", type=int, default=1)
    jb.add_argument("--json", help="also write the scores here")
    jb.add_argument("--critic-bench", action="store_true",
                    help="also score the adversarial critic on the same cases (the author challenges, the judge decides)")
    jb.add_argument("--binary", help="with --critic-bench: the analysed file, so the critic's read-only check can run")
    model_opts(jb)
    jb.set_defaults(fn=cmd_judgebench)

    gb = sub.add_parser("gatebench", help="measure the code-side gate: mutate a run's true rule claims and "
                                          "count the mutants the validator and the symbolic checks still pass")
    gb.add_argument("--db", required=True, help="a finished run's maid.db")
    gb.add_argument("--binary", help="the analysed file: adds its names to the validator and runs the symbolic checks")
    gb.add_argument("--seed", type=int, default=1)
    gb.add_argument("--show", type=int, default=3, help="surviving mutants printed per kind")
    gb.add_argument("--json", action="store_true")
    gb.set_defaults(fn=cmd_gatebench)

    ac = sub.add_parser("accuracy", help="truth rate of kept claims: sample to grade, score, replay the gate")
    ac.add_argument("action", choices=["sheet", "score", "replay", "compare", "signals", "split", "graders", "plan",
                                       "calibrate"],
                    help="sheet: draw claims to grade from --db; score: rates of a graded FILE, with intervals; replay: "
                         "re-run today's validator (and, with --model openai, today's judge) on a graded FILE; compare: "
                         "two gates on one FILE (a replay's --out), or two runs (FILE and --other); signals: how well "
                         "each per-claim score separates true from false; split: calibration and test halves that "
                         "share no function; graders: agreement of two gradings; plan: graded claims a target needs; "
                         "calibrate: fit the claim score and keep threshold on replayed FILEs (docs/CALIBRATION.md)")
    ac.add_argument("file", nargs="*", help="graded claims, JSON lines (score, replay: one; calibrate: several)")
    ac.add_argument("--db", help="the run's maid.db (sheet, replay)")
    ac.add_argument("--out", help="sheet: where to write the claims to grade; replay: the rows with the new verdicts")
    ac.add_argument("--size", type=int, default=100)
    ac.add_argument("--seed", type=int, default=1)
    ac.add_argument("--known", action="append", help="a graded bank whose verdicts carry over to identical claims")
    ac.add_argument("--binary", help="replay: the analysed file, for the validator's known names")
    ac.add_argument("--label", help="what changed, for the log row")
    ac.add_argument("--log", help="append a row to this results log (docs/ACCURACY.md)")
    ac.add_argument("--log-model", help="model for the log row, e.g. qwen3.5-4b Q4_K_M")
    ac.add_argument("--log-binary", help="binary for the log row, e.g. combo (42 functions)")
    ac.add_argument("--json", action="store_true", help="print the scores as JSON")
    ac.add_argument("--conf", type=float, default=0.95, help="confidence level of every interval (default 0.95)")
    ac.add_argument("--other", help="compare, graders: the second graded file")
    ac.add_argument("--field", help="compare: the kept field of FILE (default kept)")
    ac.add_argument("--other-field", help="compare: the second kept field (default replay_kept, or --field with --other)")
    ac.add_argument("--signal", action="append",
                    help="signals: a score to measure, higher meaning more likely true: gate, replay_gate, shortness, "
                         "confidence, or a number stored on each row such as score or signals.probe (repeatable)")
    ac.add_argument("--by", choices=["function", "program"], default="function", help="split: what stays together")
    ac.add_argument("--test-share", type=float, default=0.5, help="split: share of functions (or programs) held out")
    ac.add_argument("--from-rate", type=float, default=0.85, help="plan: the rate to tell apart from --to-rate")
    ac.add_argument("--to-rate", type=float, default=0.90)
    ac.add_argument("--power", type=float, default=0.8, help="plan: chance of seeing the gap when it is real")
    ac.add_argument("--design-effect", type=float, default=1.4,
                    help="plan: how much claims about one function move together (measured 1.2 to 1.6 on the banks)")
    ac.add_argument("--split", help="calibrate: shares of functions for fit,calibration,test (default 40,30,30; "
                                    "40,60,0 for a file to ship, once the test numbers are known)")
    model_opts(ac)
    ac.set_defaults(fn=cmd_accuracy)

    sp = sub.add_parser("selfplay", help="grade claims automatically against a program's answer key")
    sp.add_argument("action", choices=["gen", "grade", "agree"],
                    help="gen: write a generated program and its spec to --out; grade: mark a run's claims "
                         "true/false against --truth and --spec; agree: compare the grader with a hand-graded FILE")
    sp.add_argument("file", nargs="?", help="agree: a hand-graded bank (JSON lines)")
    sp.add_argument("--db", help="the run's maid.db (read only)")
    sp.add_argument("--truth", help="the unstripped build (symbols, ideally -g)")
    sp.add_argument("--spec", help="the program's spec.json (roles, algorithms, arguments, opcodes)")
    sp.add_argument("--out", help="gen: a folder; grade: where to write the graded claims")
    sp.add_argument("--seed", type=int, default=1, help="gen: the program's seed")
    sp.add_argument("--known", action="append", help="grade: a graded bank whose verdicts carry over")
    sp.add_argument("--max-unchecked", type=int, default=4,
                    help="content words a claim may leave unchecked and still be graded true (default 4)")
    sp.add_argument("--names-visible", action="store_true",
                    help="maid read a build with symbols: function names in claims refer to functions")
    sp.add_argument("--label", help="a title for the printed scores")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_selfplay)

    pl = sub.add_parser("payload", help="write the payloads a run decoded to files (for a separate maid run)")
    pl.add_argument("--db", required=True)
    pl.add_argument("--out", default="maid-payloads")
    pl.add_argument("--binary", help="the analysed file, if it moved since the run")
    pl.add_argument("--emulate", action="store_true",
                    help="also make again the files decode.emulate found, by running its confined interpreter "
                         "(asks for your code, as maid run --emulate does)")
    pl.set_defaults(fn=cmd_payload)

    e = sub.add_parser("evidence", help="print one evidence record (reopen a citation)")
    e.add_argument("--db", required=True)
    e.add_argument("ev")
    e.set_defaults(fn=cmd_evidence)

    rp = sub.add_parser("report", help="regenerate report.md and report.json")
    rp.add_argument("--db", required=True)
    rp.add_argument("--out", default="maid-out")
    rp.set_defaults(fn=cmd_report)

    st = sub.add_parser("story", help="tell the run as a timeline from the entry point, each step cited")
    st.add_argument("--db", required=True)
    st.add_argument("--out", default="maid-out")
    st.set_defaults(fn=cmd_story)

    df = sub.add_parser("diff", help="match the functions of two builds or samples and report what changed")
    df.add_argument("old", help="the older build: a maid.db, or a binary to dissect first")
    df.add_argument("new", help="the newer build: a maid.db, or a binary to dissect first")
    df.add_argument("--out", default="maid-diff")
    df.add_argument("--workers")
    df.add_argument("--timeout", type=float)
    model_opts(df)
    df.set_defaults(fn=cmd_diff)

    sv = sub.add_parser("serve", help="start a local model server if it fits in memory, under a memory cap")
    sv.add_argument("model", help="GGUF file (llama-server), or MLX model folder (--engine mlx)")
    sv.add_argument("--engine", choices=["llama", "mlx"], default="llama",
                    help="llama: llama.cpp's llama-server (default). mlx: maid's MLX server on Apple Silicon, "
                         "with the same JSON-schema enforcement (pip install 'maid[mlx]')")
    sv.add_argument("--port", type=int, default=8080)
    where = sv.add_mutually_exclusive_group()
    where.add_argument("--gpu", dest="gpu", action="store_true", default=True, help="all layers on the GPU (default)")
    where.add_argument("--cpu", dest="gpu", action="store_false", help="weights in system RAM")
    sv.add_argument("--ctx", type=int, default=16384)
    sv.add_argument("--cache-ram", type=int, default=512, help="llama-server prompt cache in MiB (its default is 8192)")
    sv.add_argument("--server", help="llama-server binary (or MAID_LLAMA_SERVER)")
    sv.add_argument("--allow-second", action="store_true",
                    help="allow a CPU model while another llama-server holds one in RAM (the budget still applies)")
    sv.add_argument("--dry-run", action="store_true", help="print the plan and command, start nothing")
    sv.add_argument("extra", nargs="*", help="more llama-server arguments, after --")
    sv.set_defaults(fn=lambda a: __import__("maid.serve").serve.serve(
        a.model, a.port, a.gpu, a.ctx, a.cache_ram, a.server, a.allow_second, a.dry_run, a.extra, a.engine))

    tr = sub.add_parser("trust", help="mark a program you know as trusted, so --no-risky may run it confined")
    tr.add_argument("action", choices=["add", "list", "remove", "check"])
    tr.add_argument("target", nargs="?", default="", help="the program file (remove: the file or its sha256)")
    tr.add_argument("--note", help="add: why you trust it, kept with the record")
    tr.set_defaults(fn=cmd_trust)
    tc = sub.add_parser("trace", help="run a trusted program, confined, and show what its functions did")
    tc.add_argument("binary")
    tc.add_argument("--risky", action=argparse.BooleanOptionalAction, default=True,
                    help="on by default: nothing runs; --no-risky runs a file `maid trust add` marked")
    tc.add_argument("--trace-runs", metavar="FILE", help="JSON list of runs (args, stdin, files)")
    tc.add_argument("--trace-timeout", type=float, default=20.0)
    tc.add_argument("--out", help="write the trace as JSON")
    tc.set_defaults(fn=cmd_trace)

    from .authority import USER_ONLY, NOT_GRANTABLE
    gr = sub.add_parser("grant", help="allow one use of a user-only action (asks on this terminal)")
    gr.add_argument("action", choices=sorted(set(USER_ONLY) - NOT_GRANTABLE))
    gr.add_argument("--for", dest="for_", help="the exact target the grant allows (remote-endpoint: the URL)")
    gr.add_argument("--uses", type=int, default=1,
                    help="remote-endpoint only: allow this many runs (a teacher batch, maid frontier), up to 1000")
    gr.add_argument("--minutes", type=int, help="remote-endpoint only: how long it stays valid (default 15, up to 1440)")
    gr.set_defaults(fn=lambda a: __import__("maid.authority").authority.main_grant(a.action, a.for_, a.uses, a.minutes))
    au = sub.add_parser("audit", help="check the audit log of user-only actions")
    au.set_defaults(fn=lambda a: __import__("maid.authority").authority.main_audit())
    dr = sub.add_parser("doctor", help="check Python, dependencies, tools, the state folder and the audit log")
    dr.set_defaults(fn=lambda a: __import__("maid.doctor").doctor.main())

    from .sandbox.cli import add_parser as add_sandbox
    add_sandbox(sub)

    lg = sub.add_parser("login", help="save an API key for a hosted provider, or sign in (keys stay in a 0600 file)")
    lg.add_argument("provider", nargs="?", choices=["anthropic", "openai"])
    lg.add_argument("--status", action="store_true", help="show which keys and sign-ins maid would use")
    lg.add_argument("--console", action="store_true", help="anthropic: sign in to a Claude Console account with "
                                                           "Anthropic's own CLI (`ant auth login`, which you run) instead of a key")
    lg.add_argument("--chatgpt", action="store_true", help="openai: Sign in with ChatGPT in the browser (OpenAI's "
                                                           "flow for local open-source apps; uses your ChatGPT plan)")
    lg.add_argument("--key-stdin", action="store_true", help="read the key from standard input (scripts)")
    lg.add_argument("--no-check", action="store_true", help="save without asking the provider whether it accepts the key")
    lg.set_defaults(fn=cmd_login)
    lo = sub.add_parser("logout", help="remove what maid login saved for a provider")
    lo.add_argument("provider", choices=["anthropic", "openai"])
    lo.add_argument("--key", action="store_true", help="openai: remove only the saved API key")
    lo.add_argument("--chatgpt", action="store_true", help="openai: remove only the ChatGPT sign-in (revoked at OpenAI)")
    lo.set_defaults(fn=cmd_logout)
    from .frontier import add_parser as add_frontier
    add_frontier(sub)
    m = sub.add_parser("mcp", help="serve maid's tools over MCP (stdio)")
    m.set_defaults(fn=lambda a: (__import__("maid.mcp_server").mcp_server.serve(), 0)[1])

    args = p.parse_args(argv)
    resolve_providers(args)
    # a command with model options: the size limits must fit together (a resumed run checks them
    # against what the board stores, in cmd_run)
    if hasattr(args, "limits") and not getattr(args, "resume", False):
        try:
            _limits(args)
        except ValueError as e:
            print(f"maid: {e}", file=sys.stderr)
            return 2
    if getattr(args, "record_dir", None):  # read by llm.record; --procs workers inherit it
        from .llm import RECORD_ENV
        os.environ[RECORD_ENV] = os.path.abspath(args.record_dir)
    from .authority import Refused
    if args.cmd != "serve":  # the model server, started by serve, would inherit the limit
        limit_memory(args.max_memory)
    try:
        return args.fn(args)
    except Refused as e:
        print(f"maid: {e}", file=sys.stderr)
        return 3
    except (FileNotFoundError, IsADirectoryError, NotADirectoryError, PermissionError) as e:  # one line, not a trace
        print(f"maid: {e.filename or ''}: {e.strerror or e}", file=sys.stderr)
        return 2
    except MemoryError:
        print(f"maid: stopped at the memory limit ({args.max_memory:g} GiB); the input is too large for it. "
              "Raise it with --max-memory if this machine has the room.", file=sys.stderr)
        return 2


DEFAULT_MAX_MEMORY = 4.0


def limit_memory(gib: float) -> bool:
    """Cap this process's data memory, so a crafted file makes maid fail with MemoryError instead of
    the kernel killing something else on the desktop (docs/REVIEW.md P2). Linux counts heap and
    private mappings under RLIMIT_DATA; elsewhere RLIMIT_AS is the nearest limit the kernel enforces."""
    if gib <= 0:
        return False
    try:
        import resource
    except ImportError:  # Windows
        return False
    which = resource.RLIMIT_DATA if sys.platform.startswith("linux") else getattr(resource, "RLIMIT_AS", None)
    if which is None:
        return False
    want = int(gib * (1 << 30))
    soft, hard = resource.getrlimit(which)
    if hard != resource.RLIM_INFINITY:
        want = min(want, hard)
    if soft != resource.RLIM_INFINITY and soft <= want:
        return False  # already tighter
    try:
        resource.setrlimit(which, (want, hard))
    except (ValueError, OSError):
        return False
    return True


if __name__ == "__main__":
    sys.exit(main())

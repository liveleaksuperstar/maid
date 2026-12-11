"""Final report: only verified claims, each with its citations, plus the coverage table."""

from __future__ import annotations

import json
import os
import re
import sqlite3

from . import callgraph, feedback, ledger
from . import status as grades
from .board import Board
from .coverage import compute
from .demangle import demangle
from .anti import EXIT, _base
from .db import get_meta
from .evidence import EvidenceStore

ORDER = ["triage", "sweep", "imports", "strings", "chunk", "func", "flow", "vm", "module", "special", "junk", "library", "region", "data", "rollup"]


def collect(con: sqlite3.Connection) -> dict:
    board = Board(con)
    tasks = sorted(board.tasks(), key=lambda t: (ORDER.index(t["kind"]) if t["kind"] in ORDER else 99,
                                                 t["lo"] or 0, t["id"]))
    out = []
    verdicts, sha = feedback.applied(con), get_meta(con, "sha256") or ""
    for t in tasks:
        th = board.thread(t["id"])
        claims = [dict(m["body"]["claim"], by=m["body"].get("by", "model")) for m in th
                  if m["kind"] == "claim" and m["body"].get("attempt") == t["attempts"]] if t["state"] == "done" else []
        degraded = sorted({m["body"]["degraded"] for m in th if m["kind"] == "comment"
                           and m["body"].get("attempt") == t["attempts"] and m["body"].get("degraded")})
        reviews = [m["body"] for m in th if m["kind"] == "review"]
        rule_bugs = [m["body"] for m in th if m["kind"] == "rejected" and m["body"].get("by") == "rules"
                     and m["body"].get("attempt") == t["attempts"]]
        shown = [m["body"] for m in th if m["kind"] == "comment" and "shown" in m["body"]
                 and m["body"].get("attempt") == t["attempts"]]
        why_blocked = [m["body"]["blocked"] for m in th if m["kind"] == "comment" and m["body"].get("blocked")]
        disputed = [m["body"]["claim"] for m in th
                    if m["kind"] == "disputed" and m["body"].get("attempt") == t["attempts"]]
        if t["state"] == "done":
            approved = [r for r in reviews if r.get("approved") and r.get("attempt") == t["attempts"]]
            mk = (approved[-1].get("marks") or {}) if approved else {}
            claims = [dict(c, **mk[c["claim"]]) if c["claim"] in mk else c for c in claims]
            gone = {d["claim"] for d in disputed}
            claims = [c for c in claims if c["claim"] not in gone]
            lowered = {m["body"]["downgraded"]["claim"]: m["body"]["downgraded"] for m in th
                       if m["kind"] == "comment" and m["body"].get("attempt") == t["attempts"]
                       and isinstance(m["body"].get("downgraded"), dict)}
            claims = [dict(c, kind=lowered[c["claim"]]["kind"], confidence=lowered[c["claim"]]["confidence"])
                      if c["claim"] in lowered else c for c in claims]
            claims, disputed = feedback.annotate(con, {**t, "name": t["payload"].get("name")}, claims, disputed,
                                                  verdicts, sha)
        out.append({"id": t["id"], "kind": t["kind"], "key": t["key"], "state": t["state"],
                    "name": t["payload"].get("name"), "lo": t["lo"], "hi": t["hi"], "attempts": t["attempts"],
                    "rework": t["rework"], "claims": claims, "disputed": disputed,
                    "missing": t["payload"].get("missing") or [], "degraded": degraded,
                    "chunks": t["payload"].get("chunks") or [],
                    "shown": shown[-1]["shown"] if shown else None,
                    "shown_insns": [shown[-1]["shown_insns"], shown[-1]["total_insns"]] if shown else None,
                    "rule_rejected": [{"claim": (b.get("claim") or {}).get("claim", "") if isinstance(b.get("claim"), dict)
                                       else str(b.get("claim", "")), "errors": b.get("errors", [])} for b in rule_bugs],
                    "blocked_reason": why_blocked[-1] if why_blocked and t["state"] == "blocked" else None,
                    "last_review": reviews[-1] if reviews else None})
    by_id = {t["id"]: t for t in out}
    for t in out:  # a function read in parts (chunks.py): what the model saw is what its parts saw
        read = [by_id[c] for c in t["chunks"] if c in by_id and c not in t["missing"]]
        if not read or not all(c["shown_insns"] for c in read) or not t["hi"] or t["hi"] <= t["lo"]:
            continue
        seen = sum(c["shown_insns"][0] for c in read)
        total = sum(c["shown_insns"][1] for c in read)
        span = sum(c["hi"] - c["lo"] for c in read)
        if span < t["hi"] - t["lo"]:  # a part was never read: count its share of the bytes as unseen
            total = round(total * (t["hi"] - t["lo"]) / span)
        t["shown_insns"], t["shown"] = [seen, total], round(seen / total, 3) if total else None
    summary, sites = callgraph.load(con)
    for t in out:
        t["grade"] = grades.of_task(t)
        t["callsites"] = sites.get(t["lo"], []) if t["kind"] == "func" else (
            [x for x in sites.get(None, []) if t["lo"] <= x["addr"] < t["hi"]] if t["kind"] == "region" else [])
    return {"binary": {"path": get_meta(con, "path"), "sha256": get_meta(con, "sha256"),
                       "image_base": get_meta(con, "image_base")},
            "model": get_meta(con, "model"), "model_pin": json.loads(get_meta(con, "model_pin") or "null"),
            "usage": json.loads(get_meta(con, "usage") or "{}"),
            "coverage": compute(con).as_dict(), "tasks": out, "status": get_meta(con, "status"),
            "stall_reason": get_meta(con, "stall_reason"),
            "ledger": ledger.rows(con), "knowledge": grades.summarize(con, out), "callgraph": summary,
            "judged": any(r["last_review"] and r["last_review"].get("judge", "off") != "off" for r in out),
            "keep_gate": _keep_gate(con), "judge_self": get_meta(con, "judge_self") == "yes",
            "limits": _limits(con), "dynamic": _dynamic(con)}


def _dynamic(con) -> str:
    """What the risky-or-unknown switch did in this run (risk.py, trace.py), in one sentence."""
    try:
        r = json.loads(get_meta(con, "risk") or "{}")
    except ValueError:
        r = {}
    if not r:
        return ""
    if r.get("risky", True):
        return ("Dynamic checks: off. The program was treated as risky or unknown software (the default), "
                "so it was never run; every check here is static.")
    t = r.get("traced")
    if not t:
        return f"Dynamic checks: off. {r.get('why', 'The program was not run.')}"
    return (f"Dynamic checks: on. You marked this exact file as trusted, so it ran {t['runs']} time(s) confined "
            f"(no network, own namespaces, temporary folder, limits; {t['complete']} run(s) finished, "
            f"{t['functions_called']} functions called), and claims were also checked against what it did.")


def _keep_gate(con) -> dict | None:
    """The calibrated keep gate's promise for this run (calibrate.KeepGate.describe), when it had one."""
    try:
        conf = json.loads(get_meta(con, "keep_gate") or "{}")
    except ValueError:
        return None
    if not conf.get("calibration"):
        return None
    from .calibrate import KeepGate
    try:
        return KeepGate(conf["calibration"], conf.get("target"), conf.get("confidence"), conf.get("mode")).describe()
    except (KeyError, TypeError, ValueError):
        return None


def _status(data: dict, cov: dict) -> str:
    if cov["complete"]:  # coverage is not understanding: say how much was read, not "fully dissected"
        k = data.get("knowledge")
        if not k:
            return "coverage complete: every function and executable byte passed review"
        f = k["functions"]
        partly = f.get("partly interpreted", 0)
        return (f"coverage complete: every function and executable byte accounted for; of "
                f"{sum(f.values())} functions, {f['interpreted'] + f['verified']} interpreted and {f['verified']} "
                "verified" + (f", {partly} partly interpreted" if partly else "") + " (see What maid knows)")
    if cov.get("sweep_cut"):
        return f"incomplete: the sweep was capped, {cov['sweep_cut']} executable bytes not reached"
    if data.get("status") == "unreadable":
        return "unreadable: no executable bytes found"
    st = data.get("status")
    why = f": {data['stall_reason']}" if st == "stalled" and data.get("stall_reason") else ""
    return "incomplete" + (f" ({st}{why})" if st in ("stalled", "timeout", "interrupted") else "")


RULES_ONLY_KINDS = ("sweep", "strings", "imports", "data", "junk", "library")  # worker.RULES_ONLY


SUMMARY_CLAIMS = 12  # model claims on the summary page


def _summary(data: dict) -> list[str]:
    """One page at the top (review U2): what the program does by its imports, the model's main
    readings, anti-analysis findings, and what was not read. Every line is a claim below, cited."""
    def first_cite(c):
        ci = (c.get("cites") or [{}])[0]
        return f" ([`{ci['ev']}`]({_ev_file(ci['ev'])}))" if ci.get("ev") else ""
    caps = [c for t in data["tasks"] if t["kind"] == "imports" for c in t["claims"] if ", which suggests " in c["claim"]]
    anti = [(t, c) for t in data["tasks"] for c in t["claims"] if "; this looks like " in c["claim"]]
    model = [(t, c) for t in data["tasks"] if t["kind"] in ("func", "chunk", "module", "special", "rollup", "triage")
             for c in t["claims"] if c.get("by", "model") == "model" and c.get("kind") in grades.INTERPRETIVE
             and c.get("judge") != "unjudged"]
    model.sort(key=lambda tc: (tc[0]["kind"] != "rollup", tc[1].get("confidence") != "high", tc[0]["lo"] or 0))
    k = (data.get("knowledge") or {}).get("functions") or {}
    out = ["## Summary", ""]
    out += ["What it can do, by the functions it imports:", ""] + (
        [f"- {_md(c['claim'])}{first_cite(c)}" for c in caps] or ["- no capability-revealing imports"]) + [""]
    if anti:
        out += ["Anti-analysis checks the rules found:", ""]
        out += [f"- {_md(c['claim'])}{first_cite(c)}" for _, c in anti[:8]]
        out += ([f"- and {len(anti) - 8} more"] if len(anti) > 8 else []) + [""]
    if model:
        out += ["The model's readings (interpretations that passed review; see each function below):", ""]
        out += [f"- {_md(c['claim'])} _({c['kind']}, {c.get('confidence', 'medium')})_{first_cite(c)}"
                for _, c in model[:SUMMARY_CLAIMS]]
        out += ([f"- and {len(model) - SUMMARY_CLAIMS} more in report-model.md"] if len(model) > SUMMARY_CLAIMS
                else []) + [""]
    else:
        out += ["No model reading passed review in this run: every function below is described by the rules' "
                "structural facts only.", ""]
    if k:
        gaps = [f"{k.get('unresolved', 0)} functions unresolved", f"{k.get('accounted for', 0)} with structural "
                "facts only"] + ([f"{k['partly interpreted']} read only in part"] if k.get("partly interpreted") else [])
        blocked = sum(1 for t in data["tasks"] if t["state"] == "blocked")
        out += ["Not read: " + ", ".join(gaps) + (f", {blocked} tasks blocked" if blocked else "") + ".", ""]
    return out


def model_only(data: dict) -> str:
    """The model's claims alone, by task: the view that the rules' many facts otherwise bury (U2)."""
    lines = [f"# maid report, model claims only: {os.path.basename(data['binary']['path'] or '?')}", ""]
    n = 0
    for t in data["tasks"]:
        mine = [c for c in t["claims"] if c.get("by", "model") == "model"]
        gone = [c for c in t.get("disputed", []) if c.get("by", "model") == "model"]
        if not mine and not gone:
            continue
        rng = f" [{t['lo']:#x}, {t['hi']:#x})" if t["lo"] is not None else ""
        lines += ["", f"## {t['kind']} {_md(t['name'] or t['key'])}{rng} · {t.get('grade', t['state'])}"]
        for c in mine:
            n += 1
            mark = ", unjudged" if c.get("judge") == "unjudged" else ""
            lines.append(f"- **{_md(c['claim'])}** _({c['kind']}, {c.get('confidence', 'medium')}{mark})_")
            lines += [f"  - {_cite(ci)}" for ci in c["cites"]]
        for c in gone:
            lines.append(f"- ~~{_md(c['claim'])}~~ _({_md(c.get('judge_reason') or 'struck')})_")
    if not n:
        lines += ["", "The model wrote no claim that passed review in this run."]
    return "\n".join(lines) + "\n"


MOVED = ("imports", "strings", "region", "data")  # enumerations: their own files, linked from report.md (U2)


def _limits(con) -> str | None:
    """The run's size limits in words when they are not the defaults (limits.py), else None."""
    from .limits import load
    lim = load(con)
    if lim.default:
        return None
    return (f"{lim.prompt_chars} characters of evidence a prompt, {lim.claims} claims a task, parts of "
            f"{lim.part_insns} instructions, {lim.judge_chars} characters a judge call")


def unjudged(data: dict) -> int:
    """Kept claims the judge was asked about and gave no verdict on (review A2)."""
    return sum(1 for t in data["tasks"] for c in t["claims"] if c.get("judge") == "unjudged")


def _model_lines(data: dict) -> list[str]:
    """What the model did and did not do in this run, next to the model's name (review A2, R3)."""
    out = []
    uses = [t for t in data["tasks"] if t["state"] == "done" and t["kind"] not in RULES_ONLY_KINDS]
    without = [t for t in uses if any("model unavailable" in d for d in t.get("degraded", []))]
    nojudge = [t for t in uses if any("judge unavailable" in d for d in t.get("degraded", []))]
    if without:
        out.append(f"- **{len(without)} of {len(uses)} tasks done without the model**: it did not answer, so the "
                   "rules alone wrote their claims" + (" (the model never answered in this run)"
                                                       if len(without) == len(uses) else ""))
    if nojudge:
        out.append(f"- **{len(nojudge)} task{'s' if len(nojudge) != 1 else ''} reviewed without the entailment "
                   "check** (the judge did not answer)")
    bugs = [(t, r) for t in data["tasks"] for r in t.get("rule_rejected", [])]
    if bugs:
        t, r = bugs[0]
        out.append(f"- **{len(bugs)} claim{'s' if len(bugs) != 1 else ''} by the rules rejected by the validator** "
                   f"(a bug in maid's rules, not in the binary; dropped). First: {_md(r['claim'][:120])!s} "
                   f"({_md('; '.join(r['errors'])[:160])})")
    from .hosted import cost_line
    line = cost_line(data.get("usage") or {})
    if line:
        out.append(line)
    n = unjudged(data)
    if n:
        out.append(f"- **{n} claim{'s' if n != 1 else ''} unjudged**: the entailment check gave no verdict; "
                   "they passed the validator only and do not count toward interpreted")
    return out


def _knowledge(data: dict) -> list[str]:
    """The four grades (status.py): coverage is not correctness, so say how deep each part was read."""
    k = data.get("knowledge")
    if not k:
        return []
    f, r, d, b = k["functions"], k["regions"], k["data"], k["bytes"]
    total = sum(b.values()) or 1
    lines = ["## What maid knows", "",
             "Coverage above counts what passed review. This counts how deep each part was read:", "",
             "- **verified**: the model's reading was also checked deterministically against the code and held;",
             "- **interpreted**: a model claim about what it does passed review (the cited lines exist and fit",
             "  the claim), but nothing proved the reading right;",
             "- **partly interpreted**: as interpreted, but the model was shown less than "
             f"{grades.PARTLY:.0%} of the function's",
             "  instructions (it did not fit the prompt); its claims cover the part it saw;",
             "- **accounted for**: only structural facts the rules derived (location, calls, references);",
             "  nobody interpreted it;",
             "- **unresolved**: nothing about it passed review.", "",
             "| status | functions | regions | data objects | executable bytes |", "|---|---|---|---|---|"]
    for s in grades.ORDER:
        lines.append(f"| {s} | {f[s]} | {r[s]} | {d[s]} | {b[s]} ({b[s] / total:.0%}) |")
    part = sorted((t for t in data["tasks"] if t.get("grade") == "partly interpreted"), key=lambda t: t["shown"])
    if part:
        lines += ["", "Functions the model read in part (share of instructions in its prompt):", ""]
        lines += [f"- {_code(t['name'] or t['key'])} [{t['lo']:#x}, {t['hi']:#x}): {t['shown_insns'][0]} of "
                  f"{t['shown_insns'][1]} instructions ({t['shown']:.0%})" for t in part]
    return lines + [""]


def _callgraph(data: dict) -> list[str]:
    """What the call graph cannot see (callgraph.py); never presented as complete."""
    g = data.get("callgraph")
    if not g:
        return []
    lines = ["## Call graph limits", "",
             "The call graph is built statically. Direct calls, imports and switch tables are resolved; vtable",
             "slots and function-pointer tables give candidate targets that are not proven complete; a target",
             "chosen at run time (a register, a structure field, an API looked up with GetProcAddress or dlsym,",
             "code generated at run time) is unknown. Each such site is listed under its function.", "",
             "| call and branch sites | count |", "|---|---|",
             f"| resolved | {g['resolved']} |",
             f"| candidate targets only | {g['candidates']} |",
             f"| unresolved (target decided at run time) | {g['unresolved']} |",
             f"| functions with an unresolved site | {g['funcs_with_unresolved']} |"]
    if g.get("regions_with_unresolved"):
        lines.append(f"| unresolved sites outside any function | {g['regions_with_unresolved']} |")
    if g.get("in_library"):
        lines.append(f"| unresolved or candidate sites in Go runtime or junk code (not listed) | {g['in_library']} |")
    kinds = ", ".join(f"{k} {n}" for k, n in sorted((g.get("by_kind") or {}).items()))
    if kinds:
        lines += ["", f"By kind: {kinds}."]
    lines += ["", "Code that is decrypted, unpacked or generated at run time, overlapping instructions and opaque",
              "predicates are outside what a static sweep sees; a byte counted as covered may still hide them.", ""]
    return lines


def _blocked_lines(data: dict) -> list[str]:
    """Which tasks were blocked, and which summaries went on without them (docs/REVIEW.md R1)."""
    by_id = {t["id"]: t for t in data["tasks"]}
    blocked = [t for t in data["tasks"] if t["state"] == "blocked"]
    if not blocked:
        return []
    out = ["Blocked tasks (no verified claims after every attempt):", ""]
    for t in blocked:
        rng = f" [{t['lo']:#x}, {t['hi']:#x})" if t["lo"] is not None else ""
        why = t.get("blocked_reason") or "; ".join((t.get("last_review") or {}).get("reasons", []))
        out.append(f"- {t['kind']} {_code(t['name'] or t['key'])}{rng}" + (f": {_md(why[:300])}" if why else ""))
    went_on = [t for t in data["tasks"] if t["missing"] and t["state"] != "blocked"]
    if went_on:
        out += ["", "Summaries written without some members:", ""]
        for t in went_on:
            gone = ", ".join(_code(by_id[i]["name"] or by_id[i]["key"]) if i in by_id else str(i) for i in t["missing"])
            out.append(f"- {t['kind']} {_code(t['name'] or t['key'])} without {gone}")
    return out + [""]


def _code(s) -> str:
    """Sample text as a code span: viewers show it as text, never as a link, image or HTML (S4).
    The fence is one backtick longer than any run inside, as CommonMark specifies."""
    s = str(s).replace("\n", " ")
    run = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (run + 1)
    pad = " " if s.startswith("`") or s.endswith("`") or (s.startswith(" ") and s.endswith(" ") and s.strip()) else ""
    return f"{fence}{pad}{s}{pad}{fence}"


# `_` between two word characters cannot open or close emphasis (CommonMark), so names like
# sub_1277 stay readable and searchable; every other `_` and the rest of the punctuation is escaped.
_MD_PUNCT = re.compile(r"([\\`*\[\]()!#|~{}+]|(?<![A-Za-z0-9])_|_(?![A-Za-z0-9]))")


def _md(text) -> str:
    """Claim text with sample-derived parts made inert (S4). Backtick pairs the claim writes stay code
    spans (names); everything else has Markdown punctuation backslash-escaped and <, >, & as
    entities, so a string like ![x](https://attacker/beacon.png) or <img onerror=...> renders as text."""
    text = str(text).replace("\n", " ")
    parts = text.split("`")
    if len(parts) % 2 == 0:  # an odd number of backticks: no code spans at all
        parts = [text.replace("`", "\\`")]
    out = []
    for k, part in enumerate(parts):
        if k % 2:
            out.append(_code(part))
        else:
            part = part.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            out.append(_MD_PUNCT.sub(r"\\\1", part))
    return "".join(out)


def _ev_file(ev: str) -> str:
    return "evidence/" + ev.replace(":", "_") + ".txt"


def _cite(c: dict) -> str:
    a = f" @ {c['addr']}" if c.get("addr") else ""
    return f"[`{c['ev']}`]({_ev_file(c['ev'])}){a}: {_code(c['quote'])}"


def _pin_lines(pins: dict | None) -> list[str]:
    """One line per model a run used: the weights and server build that produced the claims."""
    out = []
    for role, p in (pins or {}).items():
        for m in p.get("models", [p]):
            srv = m.get("server", {})
            bits = [x for x in (m.get("quant"), m.get("gguf_sha256", "")[:16] and f"sha256 {m['gguf_sha256'][:16]}...",
                                srv.get("build") and f"llama.cpp {srv['build']}") if x]
            if bits:
                out.append(f"- {role} model: {os.path.basename(srv.get('model_path') or m.get('name', '?'))} "
                           f"({', '.join(bits)})")
    return out


def markdown(data: dict) -> str:
    cov = data["coverage"]
    lines = [
        f"# maid report: {os.path.basename(data['binary']['path'] or '?')}",
        "",
        f"- sha256: `{data['binary']['sha256']}`",
        f"- model: {data['model']}",
        *_pin_lines(data.get("model_pin")),
        f"- status: **{_status(data, cov)}**",
        *_model_lines(data),
        "",
        *_summary(data),
        "## Coverage",
        "",
        "| measure | value |",
        "|---|---|",
        f"| functions that passed review | {cov['functions_done']} / {cov['functions_total']} ({cov['function_ratio']:.0%}) |",
        f"| executable bytes that passed review | {cov['bytes_done']} / {cov['exec_bytes']} ({cov['byte_ratio']:.0%}) |",
        f"| inventory partitions exec bytes | {cov['inventory_bytes'] == cov['exec_bytes']} |",
        f"| catalogue tasks done | {', '.join(k for k, v in cov['catalog_done'].items() if v) or 'none'} |",
        f"| rollup done | {cov['rollup_done']} |",
        f"| blocked tasks | {len(cov['blocked'])} |",
        "",
        *_blocked_lines(data),
        *_knowledge(data),
        *_callgraph(data),
        "Every claim below passed the validator twice: when it was made, and again at review, where each",
        "cited record is also checked to still hash to its ID. Review then checks the task's scope and",
        "disassembly coverage" + (", and a model judged whether the cited lines support the claims it was asked about"
                                  if data.get("judged") else "; no model judged the claims in this run") + "."
        + (" The judge was the model that wrote the claims, not a second one."
           if data.get("judged") and data.get("judge_self") else ""),
        *([f"Size limits of this run: {data['limits']}."] if data.get("limits") else []),
        *([data["dynamic"]] if data.get("dynamic") else []),
        "Each citation names the evidence record, the address, and the exact text quoted from the tool output.",
        *([f"Keep threshold: {(data['keep_gate'] or {}).get('statement')} Claims under it are listed as held back."]
          if data.get("keep_gate") else []),
    ]
    current = None
    for t in data["tasks"]:
        if t["kind"] != current:
            current = t["kind"]
            lines += ["", f"## {current}"]
        rng = f" [{t['lo']:#x}, {t['hi']:#x})" if t["lo"] is not None else ""
        title = t["name"] or t["key"]
        grade = f" · {t['grade']}" if t["kind"] in ("func", "region", "junk", "library", "data") else ""
        if t.get("shown") is not None and t["shown"] < 1:
            grade += f" ({t['shown']:.0%} shown to the model)"
        open_ = [x for x in t.get("callsites", []) if x["status"] == "unresolved"]
        edges = f" · {len(open_)} unresolved call site{'s' if len(open_) != 1 else ''}" if open_ else ""
        lines += ["", f"### {_md(title)}{rng} — {t['state']}{grade}{edges}"]
        if t.get("degraded"):  # done without the model or without the entailment check (D1.3)
            lines.append(f"_Done in degraded mode: {'; '.join(t['degraded'])}._")
        if t["state"] != "done" and t["last_review"] and not t["last_review"].get("approved"):
            lines.append(f"_Last review: {_md('; '.join(t['last_review'].get('reasons', [])))}_")
        for c in t["claims"]:
            chk = c.get("check") or {}
            proved = ((", verified by running the program" if chk.get("by") == "trace" else
                       ", verified by symbolic execution") if chk.get("result") == "proved" else "")
            proved += f", keep score {c['keep_score']:.2f}" if isinstance(c.get("keep_score"), (int, float)) else ""
            ok = ", confirmed by the analyst" if c.get("analyst") == "right" else ""
            nj = (f", **unjudged**: the entailment check gave no verdict ({_md(c.get('judge_reason') or '')})"
                  if c.get("judge") == "unjudged" else "")
            lines.append(f"- **{_md(c['claim'])}** _({c['kind']}, {c.get('confidence', 'medium')}, "
                         f"by {c.get('by', 'model')}{proved}{ok}{nj})_" + (f" `{c['id']}`" if c.get("id") else ""))
            for ci in c["cites"]:
                lines.append(f"  - {_cite(ci)}")
        for x in t.get("callsites", [])[:12]:
            what = "target unknown" if x["status"] == "unresolved" else "candidate targets only"
            lines.append(f"- _call site {x['addr']:#x} {_code(x['text'])}: {what} ({x['kind']}; {_md(x['detail'])})_")
        if len(t.get("callsites", [])) > 12:
            lines.append(f"- _and {len(t['callsites']) - 12} more call sites with unknown or candidate targets_")
        for c in t.get("disputed", []):
            if c.get("analyst") == "wrong":
                why = f": {_md(c['analyst_reason'])}" if c.get("analyst_reason") else ""
                lines.append(f"- ~~{_md(c['claim'])}~~ _(marked wrong by the analyst{why})_ `{c['id']}`")
                continue
            if (c.get("check") or {}).get("result") == "refuted":  # the code contradicts it: say how, cite the check
                lines.append(f"- ~~{_md(c['claim'])}~~ _({_md(c.get('judge_reason') or 'refuted by a symbolic check')}"
                             f"; see {_code(c['check'].get('ev') or '')})_")
                continue
            if (c.get("blind") or {}).get("result") == "contradicted":  # the code has no such call at all
                lines.append(f"- ~~{_md(c['claim'])}~~ _({_md(c.get('judge_reason') or 'contradicted by a blind question')}"
                             f"; see {_code(c['blind'].get('ev') or '')})_")
                continue
            if "keep_score" in c and str(c.get("judge_reason", "")).startswith("score "):
                lines.append(f"- _held back: {_md(c['claim'])} ({_md(c['judge_reason'])}; not verified, not refuted)_")
                continue
            why = f": {_md(c['judge_reason'])}" if c.get("judge_reason") else ""
            on = f" (relied on {_code(c['judge_line'])})" if c.get("judge_line") else ""
            lines.append(f"- ~~{_md(c['claim'])}~~ _(disputed by the entailment check{why}{on}; not verified)_")
    groups = structures(data)
    if groups:
        lines += ["", "## Shared structures", "",
                  "Pointer arguments handed on unchanged from caller to callee point to the same structure, so",
                  "their field accesses are pooled. Each row rests on the verified claims above.", "",
                  "| structure | used by | offsets read | offsets written |", "|---|---|---|---|"]
        for k, g in enumerate(groups, 1):
            lines.append(f"| S{k} | {', '.join(f'{f} ({r})' for f, r in g['members'])} | "
                         f"{', '.join(g['reads']) or '-'} | {', '.join(g['writes']) or '-'} |")
    lines += _behaviour(data)
    lines += _ledger(data)
    names = _cpp_names("\n".join(lines))
    if names:
        lines += ["", "## C++ names", "", "Mangled names as they appear above, with their demangled form.", "",
                  "| mangled | demangled |", "|---|---|"]
        lines += [f"| `{m}` | `{d}` |" for m, d in names]
    return "\n".join(lines) + "\n"


FIELDS_RE = re.compile(r"^(\S+) treats (rdi|rsi|rdx|rcx|r8|r9) as a pointer to a structure or array: it (.*)\.$")
PASS_RE = re.compile(r"^(\S+) calls (\S+) at 0x[0-9a-f]+ with its (rdi|rsi|rdx|rcx|r8|r9) in (rdi|rsi|rdx|rcx|r8|r9)\.$")


def structures(data: dict) -> list[dict]:
    """Pool field claims across functions joined by "passes its R unchanged to g as R'" claims."""
    parent: dict[tuple, tuple] = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    fields: dict[tuple, tuple[set, set]] = {}
    passes = []
    for t in data["tasks"]:
        for c in t["claims"]:
            if m := FIELDS_RE.match(c["claim"]):
                rd, wr = fields.setdefault((m[1], m[2]), (set(), set()))
                for part in m[3].split(" and "):
                    offs = re.findall(r"\b(0x[0-9a-f]+|\d+)\b", part)
                    (wr if part.startswith("writes") else rd).update(int(o, 0) for o in offs)
                find((m[1], m[2]))
            elif m := PASS_RE.match(c["claim"]):
                passes.append(((m[1], m[3]), (m[2], m[4])))
    # A register still holding a value at a call is an argument only if the callee uses it: it
    # reads fields through it or hands it on in turn. Leftover copies in higher registers join nothing.
    used = set(fields) | {src for src, _ in passes}
    for src, dst in passes:
        if dst in used:
            parent[find(src)] = find(dst)
    groups: dict[tuple, list] = {}
    for node in list(parent):
        groups.setdefault(find(node), []).append(node)
    out = []
    for members in groups.values():
        used = [n for n in members if n in fields]
        if len(members) < 2 or not used:
            continue
        rd = set().union(*(fields[n][0] for n in used))
        wr = set().union(*(fields[n][1] for n in used))
        out.append({"members": sorted(members), "reads": [f"{o:#x}" for o in sorted(rd)],
                    "writes": [f"{o:#x}" for o in sorted(wr)]})
    out.sort(key=lambda g: -len(g["members"]))
    return out


CALL_RE = re.compile(r"^(\S+) calls (\S+) at (0x[0-9a-f]+)\.$")
ANTI_RE = re.compile(r"^(\S+) (.*); this looks like (.*)\.$")
LOOP_RE = re.compile(r"^(\S+) has a loop from (0x[0-9a-f]+) to (0x[0-9a-f]+) .* A breakpoint at (0x[0-9a-f]+),")
EXIT_RE = re.compile(r"^In (\S+), when (.*?) it goes to (0x[0-9a-f]+), which calls (\S+) \(does not return\)")
ENTRY_RE = re.compile(r"^Execution starts at the entry point (0x[0-9a-f]+)\.$")
MAIN_RE = re.compile(r"^(\S+) is probably main:")
OCCUPIES_RE = re.compile(r"^Function (\S+) occupies \[(0x[0-9a-f]+),")
SINK_RE = re.compile(r"^In (\S+), input from (\S+) reaches (\S+) at (0x[0-9a-f]+) as (\w+): it (.*)\.$")
ROOT_NAMES = {"main", "wmain", "WinMain", "wWinMain", "DllMain", "_start", "start", "mainCRTStartup",
              "WinMainCRTStartup", "DllMainCRTStartup"}


def behaviour(data: dict) -> dict:
    """Call ranks, environment checks, decode loops, and checks that end the program, from verified claims.

    Nothing here is new evidence: each row restates claims the validator and the reviewer accepted.
    """
    edges: dict[str, set] = {}
    callers: dict[str, set] = {}
    sites: dict[str, int] = {}
    checks, loops, exits, sinks = [], [], [], []
    entry, roots, starts = None, set(), {}
    for t in data["tasks"]:
        for c in t["claims"]:
            text = c["claim"]
            if m := CALL_RE.match(text):
                f, g = m[1].strip("`"), m[2].strip("`")
                edges.setdefault(f, set()).add(g)
                callers.setdefault(g, set()).add(f)
                sites[g] = sites.get(g, 0) + 1
            elif m := ANTI_RE.match(text):
                checks.append({"function": m[1].strip("`"), "what": m[3], "detail": m[2],
                               "at": (c["cites"][0].get("addr") if c["cites"] else None)})
            elif m := SINK_RE.match(text):
                sinks.append({"function": m[1].strip("`"), "source": m[2], "sink": m[3], "at": m[4], "reg": m[5],
                              "meaning": m[6], "task": t["key"]})
            elif m := LOOP_RE.match(text):
                loops.append({"function": m[1].strip("`"), "from": m[2], "to": m[3], "breakpoint": m[4]})
            elif (m := EXIT_RE.match(text)) and _base(m[4].strip("`").split("@")[0]) in EXIT:
                exits.append({"function": m[1].strip("`"), "when": m[2], "at": m[3], "exit": m[4]})
            elif m := ENTRY_RE.match(text):
                entry = int(m[1], 16)
            elif m := MAIN_RE.match(text):
                roots.add(m[1].strip("`"))
            elif m := OCCUPIES_RE.match(text):
                starts[int(m[2], 16)] = m[1].strip("`")
    if entry in starts:
        roots.add(starts[entry])
    roots |= {f for f in edges if f in ROOT_NAMES}
    depth = {r: 0 for r in roots}
    frontier = list(roots)
    while frontier:  # breadth-first over verified call edges: how far each function sits from the entry
        nxt = []
        for f in frontier:
            for g in edges.get(f, ()):
                if g not in depth:
                    depth[g] = depth[f] + 1
                    nxt.append(g)
        frontier = nxt
    internal = {f for f in edges} | {g for g in sites if "@" not in g}
    ranked = sorted(((g, n, len(callers[g])) for g, n in sites.items() if g in internal and "@" not in g),
                    key=lambda x: (-x[1], -x[2], x[0]))
    checked = {c["function"] for c in checks}
    gated = []
    for e in exits:  # a function that ends the program on a branch, and runs a check itself or calls one
        found = sorted({e["function"]} & checked | (edges.get(e["function"], set()) & checked))
        if found:
            gated.append({**e, "checks": found, "depth": depth.get(e["function"])})
    gated.sort(key=lambda g: (g["depth"] is None, g["depth"] or 0, g["function"]))
    for c in checks:
        c["depth"] = depth.get(c["function"])
    checks.sort(key=lambda c: (c["depth"] is None, c["depth"] or 0, c["function"]))
    return {"most_called": ranked[:15], "checks": checks, "loops": loops, "gated_exits": gated,
            "roots": sorted(roots), "sinks": sinks}


def _behaviour(data: dict) -> list[str]:
    b = behaviour(data)
    lines = []
    if b["checks"] or b["gated_exits"]:
        lines += ["", "## Anti-analysis checks", "",
                  "Environment checks found by rules (timing, language, VM, debugger), nearest the entry first.",
                  "\"Depth\" counts calls from the entry point or main along verified call claims.", "",
                  "| function | depth | check | evidence |", "|---|---|---|---|"]
        for c in b["checks"]:
            lines.append(f"| {_md(c['function'])} | {'-' if c['depth'] is None else c['depth']} | {_md(c['what'])} | "
                         f"{_md(c['detail'])} |")
    if b["gated_exits"]:
        lines += ["", "### Checks that end the program", "",
                  "A function that runs or calls a check and, on a branch, ends the program (exit, ExitProcess,",
                  "TerminateProcess, abort ...).",
                  "In a debugger, the branch condition is where to steer past the check.", "",
                  "| function | depth | checks | exits when | exit call |", "|---|---|---|---|---|"]
        seen = set()
        for g in b["gated_exits"]:
            key = (g["function"], g["at"])
            if key in seen:
                continue
            seen.add(key)
            lines.append(f"| {_md(g['function'])} | {'-' if g['depth'] is None else g['depth']} | "
                         f"{_md(', '.join(g['checks']))} | {_md(g['when'])} (to {g['at']}) | {_md(g['exit'])} |")
    if b["sinks"]:
        lines += ["", "## Input reaching sensitive calls", "",
                  "From flow tasks: input read by a source call, followed by register and stack slot through calls.",
                  "Straight-line tracking: each row is a hypothesis backed by the cited hops above.", "",
                  "| source | reaches | in function | at | meaning |", "|---|---|---|---|---|"]
        lines += [f"| {_md(x['source'])} | {_md(x['sink'])} | {_md(x['function'])} | {x['at']} | it {_md(x['meaning'])} |"
                  for x in b["sinks"]]
    if b["loops"]:
        lines += ["", "## Possible decode loops", "",
                  "Loops that XOR a buffer in place. Break right after the loop to read the decoded bytes.", "",
                  "| function | loop | breakpoint |", "|---|---|---|"]
        lines += [f"| {_md(x['function'])} | {x['from']}–{x['to']} | {x['breakpoint']} |" for x in b["loops"]]
    if b["most_called"]:
        lines += ["", "## Most-called functions", "",
                  "Functions in this binary by number of verified call sites. Helpers called from many places",
                  "(string decoders, API resolvers, allocators) are worth naming first.", "",
                  "| function | call sites | distinct callers |", "|---|---|---|"]
        lines += [f"| {_md(g)} | {n} | {k} |" for g, n, k in b["most_called"]]
    return lines


def _ledger(data: dict) -> list[str]:
    rows = data.get("ledger") or []
    hyps = [r for r in rows if r["kind"] == "hypothesis"]
    refuted = [r for r in rows if r["kind"] == "refuted"]
    lines = []
    confirmed = [r for r in hyps if r["status"] == "confirmed"]
    if confirmed:
        lines += ["", "## Confirmed findings", "",
                  "Hypotheses that a different task confirmed with evidence of its own.", "",
                  "| id | finding | proposed by task | confirmed by task |", "|---|---|---|---|"]
        lines += [f"| H{r['id']} | {_md(r['text'])} | {r['task_id']} | {r['resolved_by']} |" for r in confirmed]
    open_ = [r for r in hyps if r["status"] == "open"]
    if open_:
        lines += ["", "## Open hypotheses", "",
                  "Verified as consistent with their citations, but not confirmed by an independent task.", ""]
        lines += [f"- H{r['id']} (task {r['task_id']}): {_md(r['text'])}" for r in open_[:200]]
    gone = [r for r in hyps if r["status"] == "refuted"] + refuted
    if gone:
        lines += ["", "## Refuted claims", "",
                  "Claims that review showed wrong. Later tasks were shown these and could not restate them.", "",
                  "| claim | task | by | reason |", "|---|---|---|---|"]
        lines += [f"| {_md(r['text'])} | {r['task_id']} | {r['by'] if r['kind'] == 'refuted' else 'task ' + str(r['resolved_by'])} "
                  f"| {_md(r.get('reason') or 'refuted by a later task')} |" for r in gone[:200]]
    return lines


def _cpp_names(text: str) -> list[tuple[str, str]]:
    out = {}
    for m in re.findall(r"(?<![\w$?])(_{1,2}Z[\w.$]+(?:@[\w.]+)?|\?[\w?@$]+)", text):
        m = m.rstrip(".")
        if m not in out:
            d = demangle(m)
            if d is None and m.startswith("?") and m.rsplit("@", 1)[-1] in ("iat", "stub", "got", "plt", "reloc"):
                base, suffix = m.rsplit("@", 1)
                d = demangle(base) and f"{demangle(base)}@{suffix}"
            if d and d != m:
                out[m] = d.replace("|", "\\|")
    return sorted(out.items())


def write(con: sqlite3.Connection, out_dir: str) -> tuple[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    data = collect(con)
    jp, mp = os.path.join(out_dir, "report.json"), os.path.join(out_dir, "report.md")
    with open(jp, "w") as f:
        json.dump({**data, "behaviour": behaviour(data)}, f, indent=2)
    from .paging import sections
    parts = []
    for title, text in sections(markdown(data)):
        if title in MOVED:
            side = f"report-{title}.md"
            with open(os.path.join(out_dir, side), "w") as f:
                f.write(text + "\n")
            n = sum(1 for ln in text.splitlines() if ln.startswith("- **"))
            text = f"## {title}\n\n{n} claims, in [{side}]({side}) (citations link to the same evidence files)."
        parts.append(text)
    with open(mp, "w") as f:
        f.write("\n".join(parts) + "\n")
    with open(os.path.join(out_dir, "report-model.md"), "w") as f:
        f.write(model_only(data))
    # One file per cited record, so every citation in the report opens the exact tool output.
    sha = data["binary"]["sha256"]
    store = EvidenceStore(con, sha or "")
    os.makedirs(os.path.join(out_dir, "evidence"), exist_ok=True)
    cited = {ci["ev"] for t in data["tasks"] for c in t["claims"] for ci in c["cites"]}
    for ev in sorted(cited):
        rec = store.get(ev)
        if rec is None:
            continue
        with open(os.path.join(out_dir, _ev_file(ev)), "w") as f:
            f.write(f"{ev}\ntool: {rec['tool']} {rec['version']}\nargs: {json.dumps(rec['args'])}\n")
            if rec["lo"] is not None:
                f.write(f"range: [{rec['lo']:#x}, {rec['hi']:#x})\n")
            if rec["derived_from"]:
                f.write(f"derived from: {', '.join(rec['derived_from'])}\n")
            f.write("\n" + rec["text"] + "\n")
    return mp, jp

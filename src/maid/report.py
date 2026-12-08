"""Final report: only verified claims, each with its citations, plus the coverage table."""

from __future__ import annotations

import json
import os
import re
import sqlite3

from .board import Board
from .coverage import compute
from .demangle import demangle
from .db import get_meta
from .evidence import EvidenceStore

ORDER = ["triage", "sweep", "imports", "strings", "func", "junk", "region", "data", "rollup"]


def collect(con: sqlite3.Connection) -> dict:
    board = Board(con)
    tasks = sorted(board.tasks(), key=lambda t: (ORDER.index(t["kind"]) if t["kind"] in ORDER else 99,
                                                 t["lo"] or 0, t["id"]))
    out = []
    for t in tasks:
        th = board.thread(t["id"])
        claims = [m["body"]["claim"] for m in th
                  if m["kind"] == "claim" and m["body"].get("attempt") == t["attempts"]] if t["state"] == "done" else []
        reviews = [m["body"] for m in th if m["kind"] == "review"]
        disputed = [m["body"]["claim"] for m in th
                    if m["kind"] == "disputed" and m["body"].get("attempt") == t["attempts"]]
        if t["state"] == "done":
            gone = {d["claim"] for d in disputed}
            claims = [c for c in claims if c["claim"] not in gone]
        out.append({"id": t["id"], "kind": t["kind"], "key": t["key"], "state": t["state"],
                    "name": t["payload"].get("name"), "lo": t["lo"], "hi": t["hi"], "attempts": t["attempts"],
                    "rework": t["rework"], "claims": claims, "disputed": disputed,
                    "last_review": reviews[-1] if reviews else None})
    return {"binary": {"path": get_meta(con, "path"), "sha256": get_meta(con, "sha256")},
            "model": get_meta(con, "model"), "coverage": compute(con).as_dict(), "tasks": out}


def _ev_file(ev: str) -> str:
    return "evidence/" + ev.replace(":", "_") + ".txt"


def _cite(c: dict) -> str:
    a = f" @ {c['addr']}" if c.get("addr") else ""
    return f"[`{c['ev']}`]({_ev_file(c['ev'])}){a}: “{c['quote']}”"


def markdown(data: dict) -> str:
    cov = data["coverage"]
    lines = [
        f"# maid report: {os.path.basename(data['binary']['path'] or '?')}",
        "",
        f"- sha256: `{data['binary']['sha256']}`",
        f"- model: {data['model']}",
        f"- status: **{'fully dissected' if cov['complete'] else 'incomplete'}**",
        "",
        "## Coverage",
        "",
        "| measure | value |",
        "|---|---|",
        f"| functions verified | {cov['functions_done']} / {cov['functions_total']} ({cov['function_ratio']:.0%}) |",
        f"| executable bytes verified | {cov['bytes_done']} / {cov['exec_bytes']} ({cov['byte_ratio']:.0%}) |",
        f"| inventory partitions exec bytes | {cov['inventory_bytes'] == cov['exec_bytes']} |",
        f"| catalogue tasks done | {', '.join(k for k, v in cov['catalog_done'].items() if v) or 'none'} |",
        f"| rollup done | {cov['rollup_done']} |",
        f"| blocked tasks | {len(cov['blocked'])} |",
        "",
        "Every claim below passed the validator and an independent review. Each citation names the",
        "evidence record, the address, and the exact text quoted from the tool output.",
    ]
    current = None
    for t in data["tasks"]:
        if t["kind"] != current:
            current = t["kind"]
            lines += ["", f"## {current}"]
        rng = f" [{t['lo']:#x}, {t['hi']:#x})" if t["lo"] is not None else ""
        title = t["name"] or t["key"]
        lines += ["", f"### {title}{rng} — {t['state']}"]
        if t["state"] != "done" and t["last_review"] and not t["last_review"].get("approved"):
            lines.append(f"_Last review: {'; '.join(t['last_review'].get('reasons', []))}_")
        for c in t["claims"]:
            lines.append(f"- **{c['claim']}** _({c['kind']}, {c.get('confidence', 'medium')})_")
            for ci in c["cites"]:
                lines.append(f"  - {_cite(ci)}")
        for c in t.get("disputed", []):
            lines.append(f"- ~~{c['claim']}~~ _(disputed by the entailment check; not verified)_")
    groups = structures(data)
    if groups:
        lines += ["", "## Shared structures", "",
                  "Pointer arguments handed on unchanged from caller to callee point to the same structure, so",
                  "their field accesses are pooled. Each row rests on the verified claims above.", "",
                  "| structure | used by | offsets read | offsets written |", "|---|---|---|---|"]
        for k, g in enumerate(groups, 1):
            lines.append(f"| S{k} | {', '.join(f'{f} ({r})' for f, r in g['members'])} | "
                         f"{', '.join(g['reads']) or '-'} | {', '.join(g['writes']) or '-'} |")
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
        json.dump(data, f, indent=2)
    with open(mp, "w") as f:
        f.write(markdown(data))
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

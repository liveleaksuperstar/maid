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

ORDER = ["triage", "sweep", "imports", "strings", "func", "region", "data", "rollup"]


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
    names = _cpp_names("\n".join(lines))
    if names:
        lines += ["", "## C++ names", "", "Mangled names as they appear above, with their demangled form.", "",
                  "| mangled | demangled |", "|---|---|"]
        lines += [f"| `{m}` | `{d}` |" for m, d in names]
    return "\n".join(lines) + "\n"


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

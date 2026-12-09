"""Story report: the program told as a timeline, from the entry point down through its calls.

Every step restates one verified claim (or two that belong together, such as a string loaded just
before the call that uses it) and links to the evidence it cites. Nothing here is new evidence and
no model writes it: the order comes from the verified call graph and, inside a function, from the
addresses of the claims. Address order is the order of the code, which is the order it runs
only on straight-line paths; the branch steps say where it can go another way.

Steps are tagged with what they do (anti-analysis, decoding, network, running programs ...), and
"At a glance" lists the tags in the order the story first reaches them: for malware this is the
attack chain, for any other program the outline of what it does.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3

from .anti import EXIT, _base
from .capabilities import capability_of
from .diff import split_calls, write_evidence
from .evidence import EvidenceStore
from .report import ANTI_RE, CALL_RE, ENTRY_RE, LOOP_RE, MAIN_RE, OCCUPIES_RE, ROOT_NAMES, SINK_RE, _code, _ev_file, _md, collect

STRING_RE = re.compile(r'^(\S+) references the string "(.*)" at (0x[0-9a-f]+)\.$')
BRANCH_RE = re.compile(r"^In (\S+), ")
IDENT_RE = re.compile(r"^(\S+) is probably (?:the runtime stub )?(.+?)(?::|\.$)")
ADDR_RE = re.compile(r"\bat (0x[0-9a-f]+)\b")
SKIP_KINDS = ("rollup", "region", "data")  # these restate function claims, or describe bytes, not flow
MAX_STEPS = 400
MAX_DEPTH = 10
OUTLINE_DEPTH = 2  # below this depth, a callee is told only if something under it is tagged
MERGE_GAP = 0x20  # a string loaded this close before a call is told with that call


def _addr(c: dict) -> int | None:
    for ci in c["cites"]:
        if ci.get("addr"):
            try:
                return int(ci["addr"], 16)
            except ValueError:
                pass
    m = ADDR_RE.search(c["claim"])
    return int(m[1], 16) if m else None


class Event:
    def __init__(self, func: str, at: int, claims: list, callee: str | None = None, tags=()):
        self.func, self.at, self.claims, self.callee, self.tags = func, at, claims, callee, list(tags)


def _tags_for_call(g: str) -> list[str]:
    name = g.strip("`").split("@")[0]
    tags = []
    if cap := capability_of(name):
        tags.append(cap)
    if _base(name) in EXIT:
        tags.append("ends the program")
    return tags


class Story:
    def __init__(self, data: dict):
        self.data = data
        self.funcs: dict[str, dict] = {t["name"] or t["key"]: t for t in data["tasks"]
                                       if t["kind"] == "func" and t["lo"] is not None}
        self.labels: dict[str, str] = {}
        self.stubs: set[str] = set()  # C runtime start-up and tear-down code, told only when it does something
        self.events: dict[str, list[Event]] = {f: [] for f in self.funcs}
        self.entry_claim = None
        self.callers: dict[str, set] = {}
        self._gather()

    def _func_at(self, addr: int | None) -> str | None:
        if addr is None:
            return None
        for name, t in self.funcs.items():
            if t["lo"] <= addr < t["hi"]:
                return name
        return None

    def _gather(self) -> None:
        seen = set()
        for t in self.data["tasks"]:
            if t["kind"] in SKIP_KINDS:
                continue
            home = (t["name"] or t["key"]) if t["kind"] == "func" else None
            for c in (x for c in t["claims"] for x in split_calls(c)):  # one call per step
                if c["claim"] in seen:
                    continue
                seen.add(c["claim"])
                self._one(c, home)
        for evs in self.events.values():
            evs.sort(key=lambda e: (e.at, 0 if e.callee is None else 1))
            self._merge(evs)

    def _add(self, func: str | None, c: dict, at: int | None = None, callee: str | None = None, tags=()) -> None:
        func = func.strip("`") if func else None
        if func not in self.events:
            return
        at = at if at is not None else (_addr(c) or self.funcs[func]["lo"])
        self.events[func].append(Event(func, at, [c], callee, tags))

    def _one(self, c: dict, home: str | None) -> None:
        text, rules = c["claim"], c.get("by") == "rules"
        if m := ENTRY_RE.match(text):
            self.entry_claim = (int(m[1], 16), c)
        elif m := OCCUPIES_RE.match(text):
            return
        elif m := MAIN_RE.match(text):
            main = m[1].strip("`")
            self.labels.setdefault(main, "main")
            at = _addr(c)
            self._add(self._func_at(at) or home, c, at, callee=main if main in self.funcs else None)
            if main in self.funcs:
                self.callers.setdefault(main, set()).add(self._func_at(at) or home or "")
        elif m := IDENT_RE.match(text):
            if m[1].strip("`") in self.funcs:
                self.labels.setdefault(m[1].strip("`"), m[2])
                if "the runtime stub" in text:
                    self.stubs.add(m[1].strip("`"))
            if not rules:
                self._add(m[1], c)
        elif m := CALL_RE.match(text):
            f, g = m[1].strip("`"), m[2].strip("`")
            internal = g if g in self.funcs else None
            if internal:
                self.callers.setdefault(g, set()).add(f)
            self._add(f, c, int(m[3], 16), callee=internal, tags=[] if internal else _tags_for_call(g))
        elif m := STRING_RE.match(text):
            self._add(m[1], c, int(m[3], 16))
        elif m := ANTI_RE.match(text):
            self._add(m[1], c, tags=["anti-analysis"])
        elif m := LOOP_RE.match(text):
            self._add(m[1], c, tags=["decoding"])
        elif m := SINK_RE.match(text):
            self._add(m[1], c, int(m[4], 16), tags=["input reaches a sensitive call"])
        elif m := BRANCH_RE.match(text):
            tags = ["ends the program"] if any(_base(x.split("@")[0]) in EXIT
                                               for x in re.findall(r"calls (\S+?)[;,. ]", text)) else []
            self._add(m[1], c, tags=tags)
        elif not rules and home:  # the model's own reading of the function
            self._add(home, c)

    @staticmethod
    def _merge(evs: list[Event]) -> None:
        """Claims about one instruction make one step (a call, and the check it is part of), and a
        string loaded just before a call is told with that call."""
        i = 0
        while i < len(evs) - 1:
            a, b = evs[i], evs[i + 1]
            if a.at == b.at and not (a.callee and b.callee and a.callee != b.callee):
                a.claims += b.claims
                a.tags += [x for x in b.tags if x not in a.tags]
                a.callee = a.callee or b.callee
                del evs[i + 1]
            elif (len(a.claims) == 1 and STRING_RE.match(a.claims[0]["claim"]) and CALL_RE.match(b.claims[0]["claim"])
                    and 0 < b.at - a.at <= MERGE_GAP):
                b.claims = a.claims + b.claims
                b.at = a.at
                del evs[i]
            else:
                i += 1

    def _hot(self) -> set[str]:
        """Functions that do something tagged, themselves or through any verified call below them."""
        # ending the program is on most error paths of most programs, so on its own it is not a lead
        hot = {f for f, evs in self.events.items() if any(set(e.tags) - {"ends the program"} for e in evs)}
        grew = True
        while grew:
            grew = False
            for f, evs in self.events.items():
                if f not in hot and any(e.callee in hot for e in evs if e.callee):
                    hot.add(f)
                    grew = True
        return hot

    def roots(self) -> list[str]:
        out = []
        if self.entry_claim and (f := self._func_at(self.entry_claim[0])):
            out.append(f)
        out += [f for f, lab in sorted(self.labels.items()) if lab in ROOT_NAMES and f not in out]
        out += [f for f in self.funcs if f in ROOT_NAMES and f not in out]
        return out

    def tell(self) -> dict:
        steps: list[dict] = []
        told: dict[str, str] = {}
        state = {"cut": False}

        def step(sid, depth, func, text_claims, tags, note=None):
            if len(steps) >= MAX_STEPS:
                state["cut"] = True
                return False
            steps.append({"id": sid, "depth": depth, "function": func, "tags": tags, "note": note,
                          "claims": [{"claim": c["claim"], "kind": c["kind"], "by": c.get("by", "model"),
                                      "cites": c["cites"]} for c in text_claims]})
            return True

        hot = self._hot()

        def walk(func, prefix, depth):
            told[func] = prefix or "1"
            k = 0
            for e in self.events.get(func, []):
                k += 1
                sid = f"{prefix}.{k}" if prefix else str(k)
                note = None
                if e.callee and e.callee in told:
                    note = f"{e.callee} is told at step {told[e.callee]}"
                if not step(sid, depth, func, e.claims, e.tags, note):
                    return
                if e.callee and e.callee not in told:
                    if depth > OUTLINE_DEPTH and e.callee not in hot:
                        continue  # nothing tagged below: the call is the step, its body is not told
                    if depth + 1 > MAX_DEPTH:
                        steps[-1]["note"] = f"{e.callee} is deeper than {MAX_DEPTH} calls; not told here"
                        continue
                    told[e.callee] = sid
                    if self.labels.get(e.callee):
                        steps[-1]["enters"] = {"function": e.callee, "label": self.labels[e.callee]}
                    walk(e.callee, sid, depth + 1)

        chapters = []
        n = 0
        for r in self.roots():
            if r in told:
                continue
            n += 1
            sid = str(n)
            intro = [self.entry_claim[1]] if self.entry_claim and n == 1 and self._func_at(self.entry_claim[0]) == r else []
            steps.append({"id": sid, "depth": 0, "function": r, "tags": [], "claims": [
                {"claim": c["claim"], "kind": c["kind"], "by": c.get("by", "model"), "cites": c["cites"]} for c in intro],
                "start": {"function": r, "label": self.labels.get(r)}, "note": None})
            chapters.append({"function": r, "step": sid, "why": "entry point" if intro else "program start"})
            walk(r, sid, 1)
        # functions the story did not reach that nothing verified calls: callbacks, pointer targets, exports
        others = [f for f in self.funcs if f not in told and not self.callers.get(f) and self.events.get(f)
                  and (f not in self.stubs or any(e.tags for e in self.events[f]))]
        others.sort(key=lambda f: (-sum(bool(e.tags) for e in self.events[f]), self.funcs[f]["lo"]))
        for f in others[:20]:
            if state["cut"]:
                break
            n += 1
            sid = str(n)
            steps.append({"id": sid, "depth": 0, "function": f, "tags": [], "claims": [],
                          "start": {"function": f, "label": self.labels.get(f)}, "note": None})
            chapters.append({"function": f, "step": sid, "why": "not reached from the entry by a verified call"})
            walk(f, sid, 1)
        untold = [f for f in self.funcs if f not in told and self.events.get(f) and f not in self.stubs]
        glance: dict[str, list[str]] = {}
        for s in steps:
            for tag in s["tags"]:
                glance.setdefault(tag, []).append(s["id"])
        return {"steps": steps, "chapters": chapters, "glance": glance, "untold": untold, "cut": state["cut"],
                "labels": self.labels}


def build(con: sqlite3.Connection) -> dict:
    data = collect(con)
    st = Story(data).tell()
    st["binary"] = data["binary"]
    st["model"] = data["model"]
    st["status"] = data["status"]
    return st


def _anchor(sid: str) -> str:
    return "step-" + sid.replace(".", "-")


def _cites(c: dict) -> str:
    """One link per cited record, with the addresses it is cited at."""
    by_ev: dict[str, list] = {}
    for ci in c["cites"]:
        addrs = by_ev.setdefault(ci["ev"], [])
        if ci.get("addr") and ci["addr"] not in addrs:
            addrs.append(ci["addr"])
    return ", ".join(f"[`{ev}`]({_ev_file(ev)})" + (f" @ {', '.join(a)}" if a else "") for ev, a in by_ev.items())


def _fn(f: str, labels: dict) -> str:
    lab = labels.get(f)
    return _code(f) + (f" (probably {_md(lab)})" if lab and lab != f else "")


def markdown(st: dict) -> str:
    labels = st["labels"]
    lines = [f"# maid story: {_md(os.path.basename(st['binary']['path'] or '?'))}", "",
             f"- sha256: `{st['binary']['sha256']}`", f"- model: {st['model']}", "",
             "The program told from its entry point down through the calls it makes. Each step restates a",
             "verified claim from the report and links to the evidence that claim cites. Inside a function,",
             "steps follow the code's addresses: that is the order it runs on straight-line paths, and the",
             "branch steps say where it can go another way."]
    if st["glance"]:
        first = {tag: ids[0] for tag, ids in st["glance"].items()}
        order = sorted(first, key=lambda t: [int(x) for x in first[t].split(".")])
        lines += ["", "## At a glance", "", "What the program does, in the order the story first reaches it.", ""]
        for i, tag in enumerate(order, 1):
            ids = st["glance"][tag]
            links = ", ".join(f"[{x}](#{_anchor(x)})" for x in ids[:6]) + (f" and {len(ids) - 6} more" if len(ids) > 6 else "")
            lines.append(f"{i}. {_md(tag)}: step{'s' if len(ids) > 1 else ''} {links}")
    lines += ["", "## Timeline", ""]
    for s in st["steps"]:
        pad = "  " * s["depth"]
        anchor = f'<a id="{_anchor(s["id"])}"></a>'
        if s.get("start"):
            why = next((c["why"] for c in st["chapters"] if c["step"] == s["id"]), "")
            lines.append(f"{pad}- {anchor}**{s['id']}** Start: {_fn(s['start']['function'], labels)} ({why}).")
            for c in s["claims"]:
                lines.append(f"{pad}  {_md(c['claim'])} {_cites(c)}")
            continue
        tags = f" _[{', '.join(_md(t) for t in s['tags'])}]_" if s["tags"] else ""
        body = " ".join(f"{_md(c['claim'])} {_cites(c)}" for c in s["claims"])
        by = {c["by"] for c in s["claims"]}
        who = "" if by <= {"rules"} else " _(model claim)_"
        lines.append(f"{pad}- {anchor}**{s['id']}** {body}{tags}{who}")
        if s.get("enters"):
            lines.append(f"{pad}  Into {_fn(s['enters']['function'], labels)}:")
        if s.get("note"):
            lines.append(f"{pad}  _({_md(s['note'])})_")
    if not st["steps"]:
        lines.append("No entry point, main or call was verified, so there is no story to tell yet.")
    if st["cut"]:
        lines += ["", f"_The story stops at {MAX_STEPS} steps; report.md has every claim._"]
    if st["untold"]:
        lines += ["", "## Not in the story", "",
                  "Functions with claims that no step reached (only called from functions outside the story,",
                  "or past the step limit):", "",
                  ", ".join(_code(f) for f in st["untold"][:200]) + (" ..." if len(st["untold"]) > 200 else "")]
    return "\n".join(lines) + "\n"


def write(con: sqlite3.Connection, out_dir: str) -> tuple[str, str]:
    st = build(con)
    os.makedirs(out_dir, exist_ok=True)
    jp, mp = os.path.join(out_dir, "story.json"), os.path.join(out_dir, "story.md")
    with open(jp, "w") as f:
        json.dump(st, f, indent=2)
    with open(mp, "w") as f:
        f.write(markdown(st))
    cited = {ci["ev"] for s in st["steps"] for c in s["claims"] for ci in c["cites"]}
    write_evidence(EvidenceStore(con, st["binary"]["sha256"] or ""), cited, os.path.join(out_dir, "evidence"))
    return mp, jp

"""Diff mode: match the functions of two analysed binaries and report only what changed.

Both sides are finished maid runs (their maid.db). Nothing here is a new fact about either binary:
every line of the diff restates a verified claim of one side, or quotes a disassembly line one side
stored as evidence, and cites it on that side. What the diff adds is the pairing (which function of
the old build is which function of the new one) and the comparison, both done by rules:

1. identical code: functions whose instructions, with addresses masked, are the same on both sides;
2. names: real symbol names and the rules' identity claims ("probably main") that are unique on
   both sides;
3. neighbours: callers and callees of matched pairs, compared by code shape, imports and strings;
4. the rest: any remaining pair similar enough, best first.

Each pair is then compared claim by claim, with addresses masked and the new side's function names
mapped onto the old side's, so a claim that only moved does not count as a change. The code itself
is compared instruction by instruction, and the lines that differ are quoted from both sides.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass, field

from .db import get_meta
from .evidence import EvidenceStore
from .report import CALL_RE, _code, _md, collect

STRING_RE = re.compile(r'^(\S+) references the string "(.*)" at (0x[0-9a-f]+)\.$')
NAMED_RE = re.compile(r"^(\S+) is probably (?:the runtime stub )?([A-Za-z_.$?@][\w.$?@:]*)[:.]")
HEADER_RE = re.compile(r"^; function (\S+) \[(0x[0-9a-f]+), (0x[0-9a-f]+)\)")
LINE_RE = re.compile(r"^(0x[0-9a-f]+): (.*)$")
HEX_RE = re.compile(r"\b0x[0-9a-f]+\b")
ANGLE_RE = re.compile(r"<([^<>]+)>")
AUTO_NAME = re.compile(r"^(sub|fun|FUN|func|loc)_[0-9a-fA-F]+$")
# Task kinds whose claims describe the whole binary; func tasks are compared pair by pair, and
# region, data and rollup claims restate what the function claims already say.
BINARY_KINDS = ("triage", "sweep", "imports", "strings", "flow", "vm", "special", "junk")  # modules restate functions
GROUP_CALL_RE = re.compile(r"^(\S+) calls (.+ at 0x[0-9a-f]+)\.$")
CALL_ITEM_RE = re.compile(r"^(\S+) at (0x[0-9a-f]+)$")
MAX_HUNK_LINES = 8
MAX_HUNKS = 6


def split_calls(c: dict) -> list[dict]:
    """"f calls a at X, b at Y and c at Z." becomes three claims "f calls a at X.", each with the two
    citations of its call (the call line and the callee's name), so one call added to a big function
    does not make every grouped claim after it differ. A claim that does not split cleanly stays whole."""
    m = GROUP_CALL_RE.match(c["claim"])
    if not m or CALL_RE.match(c["claim"]):
        return [c]
    items = re.split(r", | and ", m[2])
    parts = [CALL_ITEM_RE.match(x) for x in items]
    cites = c["cites"]
    if not all(parts) or len(cites) != 2 * len(parts):
        return [c]
    out = []
    for k, p in enumerate(parts):
        a, b = cites[2 * k], cites[2 * k + 1]
        if a.get("addr") != p[2]:
            return [c]
        out.append({**c, "claim": f"{m[1]} calls {p[1]} at {p[2]}.", "cites": [a, b], "part_of": c["claim"]})
    return out


SECTION_RE = re.compile(r"^section \S+ addr=(0x[0-9a-f]+) size=(0x[0-9a-f]+)", re.M)
RANGE_RE = re.compile(r"\[0x[0-9a-f]+, 0x[0-9a-f]+\)")
# words after which a number in a claim is a place in the binary, not a value
ADDR_WORDS = re.compile(r"(?:\bat|\bto|\bfrom|\bgoto|\bobject|\[)\s*$")
VALUE_OPS = re.compile(r"^(?:cmp|test|add|sub|adc|sbb|and|or|xor|imul|shl|shr|sar|sal|rol|ror|bt\w*)$")
BRANCHES = re.compile(r"^(?:j\w+|call|loop\w*|jmp)$")
FAR = 0x10000  # a value this large inside a section is taken for an address even without context


class Masker:
    """Tells addresses from constants, so a moved function compares equal while a changed limit,
    flag or offset still shows. A hex value is an address when its context says so (a branch or
    call target, an absolute memory operand, "at", "to", "from" or "object" in a claim, a [lo, hi)
    range), or when it is a large value inside one of the side's sections (a pointer in non-PIE
    code). Position-independent code reaches its own addresses relative to rip, which the
    disassembly shows as [0x...], so a small immediate is never taken for an address: 0x1000 in
    `mov eax, 0x1000` stays a value even when a function starts at 0x1000. The immediate of a
    compare or of arithmetic is always a value."""

    def __init__(self, sections: list[tuple[int, int]]):
        self.sections = sections

    def is_addr(self, v: int) -> bool:
        return v >= FAR and any(lo <= v < hi for lo, hi in self.sections)

    def _sub(self, text: str, ctx) -> str:
        def one(m):
            v = int(m[0], 16)
            return "0x#" if ctx(text, m.start(), v) or self.is_addr(v) else m[0]
        return HEX_RE.sub(one, text)

    def code(self, code: str) -> str:
        op = code.split(" ", 1)[0]
        if VALUE_OPS.match(op):  # compared, added, masked: a value, whatever it happens to equal
            return HEX_RE.sub(lambda m: m[0] if "[" not in code else self._bracket(code, m), code)
        branch = bool(BRANCHES.match(op))

        def ctx(text, i, v):
            if branch:
                return True
            before = text[:i]
            return before.endswith("[") and text[i:].split("]", 1)[0].startswith(f"{v:#x}")  # [0x4010]
        return self._sub(code, ctx)

    def _bracket(self, code: str, m) -> str:
        """In an arithmetic instruction only an absolute memory operand ([0x4010]) is an address."""
        return "0x#" if code[:m.start()].endswith("[") and code[m.end():].startswith("]") else m[0]

    def claim(self, text: str) -> str:
        text = RANGE_RE.sub("[0x#, 0x#)", text)
        return self._sub(text, lambda t, i, v: bool(ADDR_WORDS.search(t[max(0, i - 8):i])))


@dataclass
class Func:
    name: str
    lo: int
    hi: int
    claims: list = field(default_factory=list)
    lines: list = field(default_factory=list)  # (addr, raw line, ev_id), in address order
    norm: list = field(default_factory=list)
    digest: str = ""
    grams: frozenset = frozenset()
    feats: frozenset = frozenset()  # imports called and strings referenced
    callees: set = field(default_factory=set)
    callers: set = field(default_factory=set)
    label: str | None = None  # a real name, or the rules' identity ("main", "_start")

    @property
    def size(self) -> int:
        return self.hi - self.lo


def _norm_line(body: str, masker: Masker) -> tuple[str, list[str]]:
    """An instruction without its addresses; the import names and strings its comment names."""
    code, _, comment = body.partition("  ;")
    feats = [n for n in ANGLE_RE.findall(comment) if "@" in n]
    feats += re.findall(r'"((?:[^"\\]|\\.)*)"', comment)
    return masker.code(code.strip()), feats


class Side:
    """One analysed binary: its claims, and per function its code and features."""

    def __init__(self, con: sqlite3.Connection, label: str):
        self.label = label
        self.con = con
        self.sha = get_meta(con, "sha256") or ""
        self.path = get_meta(con, "path") or "?"
        self.store = EvidenceStore(con, self.sha)
        self.data = collect(con)
        self.funcs: dict[str, Func] = {}
        for t in self.data["tasks"]:
            if t["kind"] == "func" and t["lo"] is not None:
                name = t["name"] or t["key"]
                self.funcs[name] = Func(name, t["lo"], t["hi"], claims=[x for c in t["claims"] for x in split_calls(c)])
        self.masker = self._masker()
        self._code()
        self._features()

    def _masker(self) -> Masker:
        sections = []
        for rec in self.store.by_tool("bin.info"):
            sections += [(int(a, 16), int(a, 16) + int(n, 16)) for a, n in SECTION_RE.findall(rec["text"])]
        return Masker(sections)

    def _code(self) -> None:
        by_name: dict[str, dict[int, tuple[str, str]]] = {}
        for rec in self.store.by_tool("disasm.range"):
            lines = rec["text"].split("\n")
            m = HEADER_RE.match(lines[0]) if lines else None
            if not m or m[1] not in self.funcs:
                continue
            got = by_name.setdefault(m[1], {})
            for ln in lines[1:]:
                if lm := LINE_RE.match(ln):
                    got.setdefault(int(lm[1], 16), (ln, rec["ev_id"]))
        for name, f in self.funcs.items():
            got = by_name.get(name, {})
            f.lines = [(a, ln, ev) for a, (ln, ev) in sorted(got.items()) if f.lo <= a < f.hi]
            feats = set()
            for _, ln, _ in f.lines:
                n, fs = _norm_line(LINE_RE.match(ln)[2], self.masker)
                f.norm.append(n)
                feats.update(fs)
            f.digest = hashlib.sha256("\n".join(f.norm).encode()).hexdigest() if f.norm else ""
            mn = [n.split(" ")[0] for n in f.norm]
            f.grams = frozenset(zip(f.norm, f.norm[1:])) | frozenset(zip(mn, mn[1:], mn[2:]))
            f.feats = frozenset(feats)

    def _features(self) -> None:
        named: dict[str, str] = {}  # "sub_1211 is probably main" can sit in another function's task
        for t in self.data["tasks"]:
            for c in t["claims"]:
                if (m := NAMED_RE.match(c["claim"])) and m[1].strip("`") in self.funcs:
                    named.setdefault(m[1].strip("`"), m[2])
        for f in self.funcs.values():
            f.label = f.name if not AUTO_NAME.match(f.name) else named.get(f.name)
            feats = set(f.feats)
            for c in f.claims:
                text = c["claim"]
                if m := CALL_RE.match(text):
                    g = m[2].strip("`")
                    if g in self.funcs:
                        f.callees.add(g)
                        self.funcs[g].callers.add(f.name)
                    else:
                        feats.add(g)
                elif m := STRING_RE.match(text):
                    feats.add(m[2])
            f.feats = frozenset(feats)


def _jaccard(a, b) -> float | None:
    if not a and not b:
        return None
    return len(a & b) / len(a | b)


def similarity(a: Func, b: Func) -> float:
    if a.digest and a.digest == b.digest:
        return 1.0
    shape = _jaccard(a.grams, b.grams)
    if shape is None:  # one or two instructions each: compare them directly
        shape = 1.0 if a.norm == b.norm else 0.0
    na, nb = max(len(a.norm), 1), max(len(b.norm), 1)
    size = min(na, nb) / max(na, nb)
    feats = _jaccard(a.feats, b.feats)
    if feats is None:
        return 0.75 * shape + 0.25 * size
    return 0.55 * shape + 0.25 * feats + 0.2 * size


class Matcher:
    NEIGHBOUR_MIN = 0.4  # a pair reached through matched callers or callees needs less evidence
    GLOBAL_MIN = 0.55

    def __init__(self, old: Side, new: Side):
        self.old, self.new = old, new
        self.pairs: dict[str, str] = {}  # old name -> new name
        self.back: dict[str, str] = {}
        self.how: dict[str, str] = {}

    def _pair(self, a: str, b: str, how: str) -> None:
        self.pairs[a], self.back[b], self.how[a] = b, a, how

    def _free(self, side: Side, back: dict) -> list[Func]:
        return [f for f in side.funcs.values() if f.name not in back]

    def run(self) -> dict[str, str]:
        self._exact()
        self._names()
        self._neighbours()
        self._global()
        self._neighbours()
        return self.pairs

    def _exact(self) -> None:
        groups_o: dict[str, list[Func]] = {}
        groups_n: dict[str, list[Func]] = {}
        for f in self.old.funcs.values():
            if f.digest:
                groups_o.setdefault(f.digest, []).append(f)
        for f in self.new.funcs.values():
            if f.digest:
                groups_n.setdefault(f.digest, []).append(f)
        for d, fo in groups_o.items():
            fn = groups_n.get(d, [])
            if len(fo) == len(fn) and len(fo) <= 8:  # copies of one body pair up in address order
                for a, b in zip(sorted(fo, key=lambda f: f.lo), sorted(fn, key=lambda f: f.lo)):
                    self._pair(a.name, b.name, "identical code")

    def _names(self) -> None:
        def unique(side: Side, back: dict) -> dict[str, str]:
            seen = Counter(f.label for f in side.funcs.values() if f.label)
            return {f.label: f.name for f in side.funcs.values()
                    if f.label and seen[f.label] == 1 and f.name not in back}
        uo, un = unique(self.old, self.pairs), unique(self.new, self.back)
        for label, a in uo.items():
            if label in un and a not in self.pairs and un[label] not in self.back:
                self._pair(a, un[label], f"same name ({label})")

    def _best(self, cands_o: list[Func], cands_n: list[Func], floor: float) -> list[tuple[float, str, str]]:
        scored = sorted(((similarity(a, b), a.name, b.name) for a in cands_o for b in cands_n),
                        key=lambda x: (-x[0], x[1], x[2]))
        out = []
        for s, a, b in scored:
            if s < floor:
                break
            if a not in self.pairs and b not in self.back:
                out.append((s, a, b))
                self._pair(a, b, "")
        return out

    def _neighbours(self) -> None:
        changed = True
        while changed:
            changed = False
            for a, b in list(self.pairs.items()):
                fa, fb = self.old.funcs[a], self.new.funcs[b]
                for rel, how in (("callees", "callee of"), ("callers", "caller of")):
                    co = [self.old.funcs[x] for x in getattr(fa, rel) if x not in self.pairs]
                    cn = [self.new.funcs[x] for x in getattr(fb, rel) if x not in self.back]
                    if not co or not cn or len(co) * len(cn) > 400:
                        continue
                    for _, x, y in self._best(co, cn, self.NEIGHBOUR_MIN):
                        self.how[x] = f"{how} the matched pair {a} / {b}"
                        changed = True

    def _global(self) -> None:
        free_o, free_n = self._free(self.old, self.pairs), self._free(self.new, self.back)
        if not free_o or not free_n:
            return
        # candidates share something specific: an import or string, or a code pair that is rare
        index: dict = {}
        for f in free_n:
            for k in f.feats | f.grams:
                index.setdefault(k, []).append(f)
        scored = []
        for a in free_o:
            hits: Counter = Counter()
            for k in a.feats | a.grams:
                posting = index.get(k, ())
                if len(posting) <= 16:
                    for b in posting:
                        hits[b.name] += 1
            if not hits and len(free_n) <= 64:
                hits = Counter({b.name: 1 for b in free_n})
            for bn, _ in hits.most_common(40):
                scored.append((similarity(a, self.new.funcs[bn]), a.name, bn))
        scored.sort(key=lambda x: (-x[0], x[1], x[2]))
        for s, a, b in scored:
            if s < self.GLOBAL_MIN:
                break
            if a not in self.pairs and b not in self.back:
                self._pair(a, b, "similar code")


# ---------------------------------------------------------------------------------------- claims
def _cite(side: str, c: dict) -> dict:
    return {"side": side, "ev": c["ev"], "addr": c.get("addr"), "quote": c["quote"]}


def _claim(side: str, c: dict) -> dict:
    out = {"claim": c["claim"], "kind": c["kind"], "by": c.get("by", "model"), "side": side,
           "cites": [_cite(side, ci) for ci in c["cites"]]}
    if c.get("part_of"):
        out["part_of"] = c["part_of"]
    return out


class Namer:
    """Rewrites claim text so equal facts compare equal across the two sides: addresses masked,
    and every function name of the new side replaced by the name of its old match."""

    def __init__(self, old: Side, new: Side, pairs: dict[str, str]):
        self.maskers = {"old": old.masker, "new": new.masker}
        back = {b: a for a, b in pairs.items()}
        self.maps = {"old": {n: f"<{n}>" for n in old.funcs},
                     "new": {n: f"<{back[n]}>" if n in back else f"<+{n}>" for n in new.funcs}}
        self.res = {}
        for side, m in self.maps.items():
            names = sorted(m, key=len, reverse=True)
            self.res[side] = re.compile(r"(?<![\w@.$?])(" + "|".join(map(re.escape, names)) + r")(?![\w@$?])") \
                if names else None

    def key(self, side: str, text: str) -> str:
        r = self.res[side]
        if r is not None:
            text = r.sub(lambda m: self.maps[side][m[1]], text)
        return self.maskers[side].claim(text)


def claim_delta(namer: Namer, old_claims: list, new_claims: list) -> tuple[list, list]:
    """Claims only one side makes, counted as multisets: a fact stated twice on one side and once on
    the other is one change."""
    ko = [(namer.key("old", c["claim"]), c) for c in old_claims]
    kn = [(namer.key("new", c["claim"]), c) for c in new_claims]
    co, cn = Counter(k for k, _ in ko), Counter(k for k, _ in kn)

    def surplus(pairs, mine, theirs, side):
        left = {k: mine[k] - theirs.get(k, 0) for k in mine}
        out = []
        for k, c in pairs:
            if left[k] > 0:
                left[k] -= 1
                out.append(_claim(side, c))
        return out
    return surplus(ko, co, cn, "old"), surplus(kn, cn, co, "new")


def code_hunks(a: Func, b: Func) -> list[dict]:
    """The instructions that differ, each quoted from its side's disassembly evidence."""
    out = []
    sm = difflib.SequenceMatcher(a=a.norm, b=b.norm, autojunk=False)
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            continue
        if len(out) == MAX_HUNKS:
            out.append({"more": True})
            break

        def cites(side, lines):
            return [{"side": side, "ev": ev, "addr": f"{ad:#x}", "quote": ln} for ad, ln, ev in lines[:MAX_HUNK_LINES]]

        out.append({"op": op, "old": cites("old", a.lines[i1:i2]), "new": cites("new", b.lines[j1:j2]),
                    "old_more": max(0, (i2 - i1) - MAX_HUNK_LINES), "new_more": max(0, (j2 - j1) - MAX_HUNK_LINES)})
    return out


def _size_claim(f: Func) -> dict | None:
    for c in f.claims:
        if c["claim"].startswith(f"Function {f.name} occupies "):
            return c
    return None


def compare(old_con: sqlite3.Connection, new_con: sqlite3.Connection) -> dict:
    old, new = Side(old_con, "old"), Side(new_con, "new")
    m = Matcher(old, new)
    pairs = m.run()
    namer = Namer(old, new, pairs)
    funcs = []
    for a, b in pairs.items():
        fa, fb = old.funcs[a], new.funcs[b]
        gone, added = claim_delta(namer, fa.claims, fb.claims)
        same = bool(fa.digest) and fa.digest == fb.digest
        if same and not gone and not added:
            status = "identical"
        elif same:
            status = "same code, new data"
        else:
            status = "changed"
        row = {"status": status, "old": a, "new": b, "label": fa.label or fb.label,
               "similarity": round(similarity(fa, fb), 3), "matched_by": m.how.get(a, ""),
               "old_range": [f"{fa.lo:#x}", f"{fa.hi:#x}"], "new_range": [f"{fb.lo:#x}", f"{fb.hi:#x}"],
               "size": [fa.size, fb.size], "gone": gone, "added": added, "hunks": []}
        if status == "changed":
            row["hunks"] = code_hunks(fa, fb)
            if fa.size != fb.size:
                row["size_cites"] = [_cite(s, c["cites"][0]) for s, c in (("old", _size_claim(fa)), ("new", _size_claim(fb)))
                                     if c and c["cites"]]
        funcs.append(row)
    for f in old.funcs.values():
        if f.name not in pairs:
            funcs.append({"status": "removed", "old": f.name, "new": None, "label": f.label,
                          "old_range": [f"{f.lo:#x}", f"{f.hi:#x}"], "size": [f.size, None],
                          "gone": [_claim("old", c) for c in f.claims], "added": [], "hunks": []})
    back = set(pairs.values())
    for f in new.funcs.values():
        if f.name not in back:
            funcs.append({"status": "added", "old": None, "new": f.name, "label": f.label,
                          "new_range": [f"{f.lo:#x}", f"{f.hi:#x}"], "size": [None, f.size],
                          "gone": [], "added": [_claim("new", c) for c in f.claims], "hunks": []})
    rank = {"changed": 0, "same code, new data": 1, "added": 2, "removed": 3, "identical": 4}
    funcs.sort(key=lambda r: (rank[r["status"]], -(len(r["gone"]) + len(r["added"])),
                              r.get("similarity", 0), r["old"] or r["new"]))
    bo = [x for t in old.data["tasks"] if t["kind"] in BINARY_KINDS for c in t["claims"] for x in split_calls(c)]
    bn = [x for t in new.data["tasks"] if t["kind"] in BINARY_KINDS for c in t["claims"] for x in split_calls(c)]
    gone, added = claim_delta(namer, bo, bn)
    out = {"old": {"path": old.path, "sha256": old.sha, "functions": len(old.funcs), "model": old.data["model"],
                   "status": old.data["status"]},
           "new": {"path": new.path, "sha256": new.sha, "functions": len(new.funcs), "model": new.data["model"],
                   "status": new.data["status"]},
           "summary": dict(Counter(r["status"] for r in funcs)),
           "binary": {"gone": gone, "added": added}, "functions": funcs}
    out["dropped"] = _check(out, {"old": old.store, "new": new.store})
    return out


def _check(out: dict, stores: dict) -> int:
    """Every citation must name an intact record on its side and quote it exactly; anything that does
    not is removed, never shown. Returns how many citations were removed (0 unless a database changed)."""
    cache: dict = {}
    dropped = 0

    def ok(ci) -> bool:
        key = (ci["side"], ci["ev"])
        if key not in cache:
            rec = stores[ci["side"]].get(ci["ev"])
            cache[key] = rec if rec is not None and stores[ci["side"]].intact(rec) else None
        rec = cache[key]
        return rec is not None and ci["quote"] in rec["text"]

    def claims(lst):
        nonlocal dropped
        keep = []
        for c in lst:
            good = [ci for ci in c["cites"] if ok(ci)]
            dropped += len(c["cites"]) - len(good)
            if good and len(good) == len(c["cites"]):
                keep.append(c)
        return keep

    out["binary"]["gone"] = claims(out["binary"]["gone"])
    out["binary"]["added"] = claims(out["binary"]["added"])
    for r in out["functions"]:
        r["gone"], r["added"] = claims(r["gone"]), claims(r["added"])
        for h in r["hunks"]:
            for s in ("old", "new"):
                if s in h:
                    good = [ci for ci in h[s] if ok(ci)]
                    dropped += len(h[s]) - len(good)
                    h[s] = good
        if "size_cites" in r:
            good = [ci for ci in r["size_cites"] if ok(ci)]
            dropped += len(r["size_cites"]) - len(good)
            r["size_cites"] = good
    return dropped


# ---------------------------------------------------------------------------------------- output
def ev_file(side: str, ev: str) -> str:
    return f"evidence/{side}/" + ev.replace(":", "_") + ".txt"


def cite_md(ci: dict) -> str:
    a = f" @ {ci['addr']}" if ci.get("addr") else ""
    return f"[{ci['side']} `{ci['ev']}`]({ev_file(ci['side'], ci['ev'])}){a}: {_code(ci['quote'])}"


def _fname(name: str | None, label: str | None) -> str:
    if name is None:
        return "-"
    return _code(name) + (f" ({_md(label)})" if label and label != name else "")


def _pair_title(r: dict) -> str:
    if r["old"] and r["new"] and r["old"] != r["new"]:
        return f"{_code(r['old'])} → {_code(r['new'])}" + (f" ({_md(r['label'])})" if r["label"] else "")
    return _fname(r["old"] or r["new"], r["label"])


def _claim_lines(claims: list, sign: str, limit: int = 40) -> list[str]:
    out = []
    for c in claims[:limit]:
        out.append(f"- {sign} **{_md(c['claim'])}** _({c['kind']}, by {c['by']})_")
        out += [f"  - {cite_md(ci)}" for ci in c["cites"]]
    if len(claims) > limit:
        out.append(f"- ... and {len(claims) - limit} more (diff.json has them all)")
    return out


def _gist(r: dict, added: set) -> str:
    def name(x):
        return _code(x) + (" (added)" if x in added else "")
    bits = []
    calls_new = [m[2].strip("`") for c in r["added"] if (m := CALL_RE.match(c["claim"]))]
    calls_gone = [m[2].strip("`") for c in r["gone"] if (m := CALL_RE.match(c["claim"]))]
    strs_new = [m[2] for c in r["added"] if (m := STRING_RE.match(c["claim"]))]
    strs_gone = [m[2] for c in r["gone"] if (m := STRING_RE.match(c["claim"]))]
    if calls_new:
        bits.append("now calls " + ", ".join(name(x) for x in calls_new[:5]))
    if calls_gone:
        bits.append("no longer calls " + ", ".join(_code(x) for x in calls_gone[:5]))
    if strs_new:
        bits.append("now uses " + ", ".join(_code(x) for x in strs_new[:3]))
    if strs_gone:
        bits.append("no longer uses " + ", ".join(_code(x) for x in strs_gone[:3]))
    o, n = r["size"]
    if o is not None and n is not None and o != n:
        bits.append(f"{o} → {n} bytes")
    rest = len(r["added"]) - len(calls_new) - len(strs_new) + len(r["gone"]) - len(calls_gone) - len(strs_gone)
    if rest > 0:
        bits.append(f"{rest} other claim{'s' if rest != 1 else ''} differ")
    if not bits and r["hunks"]:
        bits.append(f"{sum(1 for h in r['hunks'] if 'op' in h)} code change(s), no claim differs")
    return "; ".join(bits)


def markdown(d: dict) -> str:
    o, n = d["old"], d["new"]
    s = d["summary"]
    lines = [f"# maid diff: {_md(os.path.basename(o['path']))} → {_md(os.path.basename(n['path']))}", "",
             f"- old: sha256 `{o['sha256']}`, {o['functions']} functions, model {o['model']}, run {o['status']}",
             f"- new: sha256 `{n['sha256']}`, {n['functions']} functions, model {n['model']}, run {n['status']}", "",
             "| functions | count |", "|---|---|"]
    for k in ("changed", "same code, new data", "added", "removed", "identical"):
        lines.append(f"| {k} | {s.get(k, 0)} |")
    lines += ["",
              "Functions were matched by rules: identical code first, then unique names, then callers and callees",
              "of matched pairs, then any remaining similar pair. Claims were compared with addresses masked and",
              "function names mapped across, so a claim that only moved is not a change. Every line below restates",
              "a verified claim of one side, or quotes one side's disassembly, and cites it on that side",
              "(`old` or `new`)."]
    if d.get("dropped"):
        lines.append(f"\n**{d['dropped']} citations no longer matched their records and were left out.**")
    if any(o.get("status") != "complete" for o in (o, n)):
        lines.append("\n_One side's run is not complete: functions it never verified can show up as removed or added._")
    lines += ["", "## In short", ""]
    added = {r["new"] for r in d["functions"] if r["status"] == "added"}
    short = [r for r in d["functions"] if r["status"] in ("changed", "same code, new data", "added", "removed")]
    for r in short[:60]:
        what = {"added": "added", "removed": "removed"}.get(r["status"]) or _gist(r, added)
        lines.append(f"- {_pair_title(r)}: {what}")
    if not short:
        lines.append("- No function changed.")
    if len(short) > 60:
        lines.append(f"- ... and {len(short) - 60} more")
    b = d["binary"]
    if b["added"] or b["gone"]:
        lines += ["", "## Whole-binary changes", "",
                  "Claims of the triage, import, string and other binary-wide tasks that only one side makes.", ""]
        lines += _claim_lines(b["added"], "new:", 80) + _claim_lines(b["gone"], "gone:", 80)
    for status, title in (("changed", "Changed functions"), ("same code, new data", "Same code, different data")):
        rows = [r for r in d["functions"] if r["status"] == status]
        if not rows:
            continue
        lines += ["", f"## {title}"]
        for r in rows:
            lines += ["", f"### {_pair_title(r)}", "",
                      f"old [{r['old_range'][0]}, {r['old_range'][1]}) → new [{r['new_range'][0]}, {r['new_range'][1]}), "
                      f"similarity {r['similarity']:.2f}" + (f", matched by {_md(r['matched_by'])}" if r["matched_by"] else "")]
            if r.get("size_cites"):
                lines += ["", f"Size {r['size'][0]} → {r['size'][1]} bytes:"] + [f"- {cite_md(ci)}" for ci in r["size_cites"]]
            if r["added"]:
                lines += ["", "Claims only the new build supports:", ""] + _claim_lines(r["added"], "+")
            if r["gone"]:
                lines += ["", "Claims only the old build supports:", ""] + _claim_lines(r["gone"], "−")
            if r["hunks"]:
                lines += ["", "Code that differs (addresses masked when compared):", ""]
                for h in r["hunks"]:
                    if h.get("more"):
                        lines.append("- ... more changes (see the disassembly on both sides)")
                        continue
                    lines.append(f"- {h['op']}:")
                    lines += [f"  - {cite_md(ci)}" for ci in h["old"]]
                    if h["old_more"]:
                        lines.append(f"  - ... {h['old_more']} more old lines")
                    lines += [f"  - {cite_md(ci)}" for ci in h["new"]]
                    if h["new_more"]:
                        lines.append(f"  - ... {h['new_more']} more new lines")
    for status, title, sign in (("added", "Added functions", "+"), ("removed", "Removed functions", "−")):
        rows = [r for r in d["functions"] if r["status"] == status]
        if not rows:
            continue
        lines += ["", f"## {title}"]
        for r in rows:
            rng = r["new_range"] if status == "added" else r["old_range"]
            claims = r["added"] if status == "added" else r["gone"]
            lines += ["", f"### {_pair_title(r)} [{rng[0]}, {rng[1]})", ""] + _claim_lines(claims, sign, 12)
    same = [r for r in d["functions"] if r["status"] == "identical"]
    if same:
        lines += ["", "## Unchanged", "", f"{len(same)} functions have the same code and the same claims on both sides:", "",
                  ", ".join(_code(r["old"]) if r["old"] == r["new"] else f"{_code(r['old'])}→{_code(r['new'])}"
                            for r in same[:300]) + (" ..." if len(same) > 300 else "")]
    return "\n".join(lines) + "\n"


def write(old_con: sqlite3.Connection, new_con: sqlite3.Connection, out_dir: str) -> tuple[str, str, dict]:
    d = compare(old_con, new_con)
    os.makedirs(out_dir, exist_ok=True)
    jp, mp = os.path.join(out_dir, "diff.json"), os.path.join(out_dir, "diff.md")
    with open(jp, "w") as f:
        json.dump(d, f, indent=2)
    with open(mp, "w") as f:
        f.write(markdown(d))
    cited: dict[str, set] = {"old": set(), "new": set()}

    def walk(x):
        if isinstance(x, dict):
            if "side" in x and "ev" in x:
                cited[x["side"]].add(x["ev"])
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    walk(d)
    for side, con in (("old", old_con), ("new", new_con)):
        write_evidence(EvidenceStore(con, d[side]["sha256"]), cited[side], os.path.join(out_dir, "evidence", side))
    return mp, jp, d


def write_evidence(store: EvidenceStore, evs, folder: str) -> None:
    """One file per cited record, so every citation opens the exact tool output behind it."""
    os.makedirs(folder, exist_ok=True)
    for ev in sorted(evs):
        rec = store.get(ev)
        if rec is None:
            continue
        with open(os.path.join(folder, ev.replace(":", "_") + ".txt"), "w") as f:
            f.write(f"{ev}\ntool: {rec['tool']} {rec['version']}\nargs: {json.dumps(rec['args'])}\n")
            if rec["lo"] is not None:
                f.write(f"range: [{rec['lo']:#x}, {rec['hi']:#x})\n")
            if rec["derived_from"]:
                f.write(f"derived from: {', '.join(rec['derived_from'])}\n")
            f.write("\n" + rec["text"] + "\n")

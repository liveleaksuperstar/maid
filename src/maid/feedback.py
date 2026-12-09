"""Analyst verdicts: a person marks a claim right or wrong, or corrects it, and maid learns from it.

Where a verdict comes from, and why a sample cannot forge one:

  maid feedback mark --db RUN c:ID right|wrong ...   typed by the user on the command line
  maid feedback import --db RUN FILE                 a file Ghidra's Tools > maid > Mark claim
                                                     wrote from the analyst's own dialog answers
  maid_propose_verdict (MCP)                         only queued as "pending"; nothing changes
                                                     until `maid feedback accept` on the terminal

Every path ends in apply(), and apply() first asks for the user-only action `analyst-verdict`:
a six-digit code on the controlling terminal, or a grant minted that way (authority.py). A model,
the MCP server, or text in the sample cannot produce that. Verdicts name a claim by its ID, a
hash of the binary, the task and the claim's text, and the claim's text is always read from the
run, never from the verdict file, so a file cannot slip in a claim the run never made. Nothing
here parses comments, labels or any other text that sample-derived strings reach: a claim that
quotes "[analyst: right]" from the sample is just a claim.

What an applied verdict changes:

  the run      an `analyst.verdict` evidence record holds the verdict, reason and correction, so a
               correction is itself a cited claim (it cites what the analyst wrote, labelled as
               such). "wrong" adds the claim to the ledger as refuted (by analyst), so a resumed
               run will not restate it, and the report moves it to the struck claims. "right"
               confirms an open hypothesis with that text, and reopens a claim the judge struck.
  the KB       for a func task, when the binary is at hand: the verdict is kept against the
               function's two MinHash views (kb.add_verdict), so a later run on a matching
               function sees it in its kb.match record; a name the analyst gives becomes a KB
               entry (source "analyst"); a "wrong" on a claim naming `x` stops the KB offering
               `x` for that function.
  accuracy     verdicts are grades: `maid accuracy sheet` takes them as known, and
               `maid feedback export` writes the graded claims as a bank (accuracy.py).
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
import unicodedata

from . import ledger
from .authority import Refused, Terminal, require_user
from .db import from_db, get_meta, tx
from .evidence import EvidenceStore, canon

VERDICTS = ("right", "wrong")
MAX_TEXT = 500
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_:.$@?<>~]{0,127}")
ID_RE = re.compile(r"c:[0-9a-f]{6,16}")
TOOL = "analyst.verdict"
VERSION = "1"
SCHEMA = """
CREATE TABLE IF NOT EXISTS verdicts(
  id INTEGER PRIMARY KEY,
  claim_id TEXT NOT NULL,
  task_id INTEGER NOT NULL,
  claim TEXT NOT NULL,
  verdict TEXT NOT NULL CHECK(verdict IN ('right', 'wrong')),
  why TEXT NOT NULL DEFAULT '',
  correction TEXT,
  name TEXT,
  source TEXT NOT NULL,
  origin TEXT,
  status TEXT NOT NULL CHECK(status IN ('pending', 'applied', 'dropped')),
  ev_id TEXT,
  kb TEXT,
  created REAL NOT NULL,
  decided REAL
);
CREATE INDEX IF NOT EXISTS verdicts_claim ON verdicts(claim_id, status);
"""


class BadVerdict(ValueError):
    """A verdict that names no claim of this run, or carries a malformed field."""


def ensure(con: sqlite3.Connection) -> None:
    for stmt in SCHEMA.split(";"):
        if stmt.strip():
            con.execute(stmt)


def _has_table(con: sqlite3.Connection) -> bool:
    return con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='verdicts'").fetchone() is not None


def claim_id(sha: str, kind: str, key: str, text: str) -> str:
    """A claim's stable name: the binary, the task and the exact claim text."""
    import hashlib
    return "c:" + hashlib.sha256(canon([sha, kind, key, text]).encode()).hexdigest()[:12]


def plain(s, limit: int = 300) -> str:
    """Text safe to print on a terminal: control and format characters (escape sequences, bidi
    overrides) shown as U+FFFD, since claim text can quote the sample."""
    s = "".join("�" if unicodedata.category(ch).startswith("C") else ch for ch in str(s))
    return s if len(s) <= limit else s[:limit - 3] + "..."


def claims(con: sqlite3.Connection, task_id: int | None = None) -> list[dict]:
    """Every claim of the latest attempt of each Done task, kept and struck, with its ID."""
    sha = get_meta(con, "sha256") or ""
    q = ("SELECT th.task_id, th.kind, th.body, t.kind AS tkind, t.key, t.payload, t.lo, t.hi, t.attempts "
         "FROM thread th JOIN tasks t ON t.id = th.task_id WHERE th.kind IN ('claim', 'disputed') "
         "AND t.state = 'done' AND json_extract(th.body, '$.attempt') = t.attempts")
    p: list = []
    if task_id is not None:
        q, p = q + " AND t.id = ?", [task_id]
    rows = con.execute(q + " ORDER BY th.id", p).fetchall()
    struck = {(r["task_id"], json.loads(r["body"])["claim"].get("claim")): json.loads(r["body"]).get("by") or "judge"
              for r in rows if r["kind"] == "disputed"}
    out, seen = [], set()
    for r in rows:
        b = json.loads(r["body"])
        c = b.get("claim") or {}
        text = c.get("claim")
        if r["kind"] != "claim" or not isinstance(text, str) or (r["task_id"], text) in seen:
            continue
        seen.add((r["task_id"], text))
        out.append({"id": claim_id(sha, r["tkind"], r["key"], text), "task": r["task_id"], "task_kind": r["tkind"],
                    "key": r["key"], "func": (json.loads(r["payload"] or "{}") or {}).get("name"),
                    "lo": from_db(r["lo"]), "hi": from_db(r["hi"]), "attempts": r["attempts"],
                    "claim": {k: v for k, v in c.items() if k != "validator_notes"}, "by": b.get("by", "model"),
                    "kept": (r["task_id"], text) not in struck, "struck_by": struck.get((r["task_id"], text))})
    return out


def find(con: sqlite3.Connection, cid: str, cache: list[dict] | None = None) -> dict:
    """The claim with this ID (or a unique prefix of at least 6 hex digits)."""
    cid = str(cid).strip()
    if not ID_RE.fullmatch(cid):
        raise BadVerdict(f"{plain(cid, 40)!r} is not a claim ID (c: and 6 to 12 hex digits; see `maid feedback list`)")
    hits = [c for c in (cache if cache is not None else claims(con)) if c["id"].startswith(cid)]
    if len(hits) != 1:
        raise BadVerdict(f"{cid}: {'no claim' if not hits else 'more than one claim'} of this run has that ID")
    return hits[0]


def _field(item: dict, k: str) -> str | None:
    v = item.get(k)
    if v is None or v == "":
        return None
    if not isinstance(v, str):
        raise BadVerdict(f"{k} must be text")
    v = " ".join(v.split())  # one line: the evidence record quotes it line by line
    if len(v) > MAX_TEXT:
        raise BadVerdict(f"{k} is longer than {MAX_TEXT} characters")
    return v


def check(con: sqlite3.Connection, item: dict, cache: list[dict] | None = None) -> tuple[dict, dict]:
    """(the claim, the cleaned verdict) for one verdict item, or BadVerdict."""
    if not isinstance(item, dict):
        raise BadVerdict("a verdict is an object")
    c = find(con, item.get("claim", ""), cache)
    verdict = item.get("verdict")
    if verdict not in VERDICTS:
        raise BadVerdict(f"verdict must be one of {', '.join(VERDICTS)}")
    why, correction, name = _field(item, "why"), _field(item, "correction"), _field(item, "name")
    if correction and verdict != "wrong":
        raise BadVerdict("a correction goes with a wrong verdict")
    if name and not NAME_RE.fullmatch(name):
        raise BadVerdict("name must be one identifier (letters, digits, _ and C++/ObjC punctuation)")
    return c, {"verdict": verdict, "why": why or "", "correction": correction, "name": name}


def propose(con: sqlite3.Connection, items: list[dict], source: str) -> list[int]:
    """Queue verdicts as pending. Nothing changes until apply(); a bad item refuses the whole batch."""
    ensure(con)
    cache = claims(con)
    checked = [(*check(con, it, cache), it.get("_line")) for it in items]
    ids = []
    with tx(con):
        for c, v, line in checked:
            if line and con.execute("SELECT 1 FROM verdicts WHERE origin = ? AND status IN ('pending', 'applied')",
                                    (line,)).fetchone():
                continue  # this line of a verdict file was imported before
            last = con.execute("SELECT verdict, why, correction, name FROM verdicts WHERE claim_id = ? AND status IN "
                               "('pending', 'applied') ORDER BY id DESC LIMIT 1", (c["id"],)).fetchone()
            if not line and last is not None and tuple(last) == (v["verdict"], v["why"], v["correction"], v["name"]):
                continue  # the current verdict again (a file imported twice): nothing new
            cur = con.execute("INSERT INTO verdicts(claim_id, task_id, claim, verdict, why, correction, name, source, "
                              "origin, status, created) VALUES(?,?,?,?,?,?,?,?,?, 'pending', ?)",
                              (c["id"], c["task"], c["claim"]["claim"], v["verdict"], v["why"], v["correction"],
                               v["name"], source, line, time.time()))
            ids.append(cur.lastrowid)
    return ids


def rows(con: sqlite3.Connection, status: str | None = None, ids: list[int] | None = None) -> list[dict]:
    if not _has_table(con):
        return []
    q, p = "SELECT * FROM verdicts WHERE 1=1", []
    if status:
        q, p = q + " AND status = ?", p + [status]
    if ids is not None:
        q, p = q + f" AND id IN ({','.join('?' * len(ids))})", p + list(ids)
    return [dict(r) for r in con.execute(q + " ORDER BY id", p)]


def describe(r: dict) -> str:
    """One verdict, for the terminal."""
    extra = "".join(f"\n      {k}: {plain(r[k])}" for k in ("why", "correction", "name") if r.get(k))
    return f"  #{r['id']} {r['claim_id']} {r['verdict'].upper()} ({r['source']}): {plain(r['claim'])}{extra}"


def drop(con: sqlite3.Connection, ids: list[int]) -> int:
    if not ids or not _has_table(con):
        return 0
    with tx(con):
        return con.execute(f"UPDATE verdicts SET status = 'dropped', decided = ? WHERE status = 'pending' AND id IN "
                           f"({','.join('?' * len(ids))})", [time.time(), *ids]).rowcount


def _record_text(r: dict, c: dict) -> str:
    who = c["func"] or c["key"]
    lines = [f"; analyst verdict #{r['id']} on claim {r['claim_id']} (task {c['task']}, {c['task_kind']} {who})",
             f"claim: {r['claim']}", f"verdict: {r['verdict']}"]
    lines += [f"{k}: {r[k]}" for k in ("why", "correction", "name") if r.get(k)]
    return "\n".join(lines)


def _kb_text(text: str, own: str | None) -> str:
    """The claim as a note for another binary: its own function's name means nothing there."""
    if own:
        text = re.sub(rf"`?(?<![\w$@.?]){re.escape(own)}(?![\w$@?])`?", "this function", text)
    return text


def apply(con: sqlite3.Connection, ids: list[int], binary=None, kb_con: sqlite3.Connection | None = None,
          terminal: Terminal | None = None) -> dict:
    """Apply pending verdicts, after the user confirms the batch (user-only action `analyst-verdict`).
    `binary` (the analysed file) and `kb_con` let func verdicts reach the knowledge base."""
    todo = rows(con, "pending", ids)
    if not todo:
        return {"applied": 0, "kb": 0, "kb_skipped": 0}
    sha = get_meta(con, "sha256") or ""
    if binary is not None and binary.sha256 != sha:
        raise BadVerdict("the binary is not the one this run analysed")
    wrong = sum(r["verdict"] == "wrong" for r in todo)
    require_user("analyst-verdict", f"apply {len(todo)} analyst verdict(s) to the run of {sha[:12]}: "
                                    f"{wrong} wrong, {len(todo) - wrong} right; claims "
                                    + ", ".join(r["claim_id"] for r in todo[:12]), terminal)
    from . import kb
    store = EvidenceStore(con, sha)
    cache = {c["id"]: c for c in claims(con)}
    out = {"applied": 0, "kb": 0, "kb_skipped": 0}
    with tx(con):
        for r in todo:
            c = cache.get(r["claim_id"])
            if c is None:  # the run changed under the verdict (a resume redid the task)
                con.execute("UPDATE verdicts SET status = 'dropped', decided = ? WHERE id = ?", (time.time(), r["id"]))
                continue
            ev = store.put(TOOL, VERSION, {"claim": r["claim_id"], "verdict": r["id"]}, _record_text(r, c),
                           {k: r[k] for k in ("claim_id", "verdict", "why", "correction", "name", "source")},
                           c["lo"], c["hi"])
            task = {"id": c["task"], "attempts": c["attempts"]}
            if r["verdict"] == "wrong":
                ledger.refute(con, task, c["claim"], f"analyst: {r['why'] or 'marked wrong'}", "analyst")
                con.execute("UPDATE ledger SET reason = ?, by = 'analyst', status = 'refuted' WHERE kind = 'refuted' AND task_id = ? "
                            "AND text = ?", (f"analyst: {r['why'] or 'marked wrong'}", c["task"], r["claim"]))
            else:  # an open hypothesis is confirmed; a claim the judge or validator refuted stops blocking
                con.execute("UPDATE ledger SET status = CASE kind WHEN 'hypothesis' THEN 'confirmed' ELSE 'reopened' "
                            "END, resolved_cites = ? WHERE task_id = ? AND text = ? AND status IN ('open', 'refuted')",
                            (json.dumps([ev]), c["task"], r["claim"]))
            learned = None
            if kb_con is not None and binary is not None and c["task_kind"] == "func" and c["lo"] is not None:
                desc = kb.describe(binary, c["lo"], c["hi"])
                if desc is not None:
                    prov = {"sha256": sha, "addr": hex(c["lo"]), "claim": r["claim_id"], "verdict": ev}
                    names = set(re.findall(r"`([^`]+)`", r["claim"]))
                    if r["name"]:  # the name the analyst gave is never refused; with "right" it lifts a refusal
                        names = names | {r["name"]} if r["verdict"] == "right" else names - {r["name"]}
                    kb.add_verdict(kb_con, desc, r["verdict"], _kb_text(r["claim"], c["func"]), r["why"],
                                   sorted(names), prov)
                    if r["name"] and r["verdict"] == "wrong":  # lift an earlier refusal of the given name
                        kb.add_verdict(kb_con, desc, "right", f"this function is `{r['name']}`", "", [r["name"]], prov)
                    if r["correction"]:
                        kb.add_verdict(kb_con, desc, "note", _kb_text(r["correction"], c["func"]), "", [], prov)
                    if r["name"]:
                        kb.add(kb_con, r["name"], desc, None, None, "analyst", prov)
                    learned = "learned"
                    out["kb"] += 1
            if learned is None and c["task_kind"] == "func":
                out["kb_skipped"] += 1
            con.execute("UPDATE verdicts SET status = 'applied', ev_id = ?, kb = ?, decided = ? WHERE id = ?",
                        (ev, learned, time.time(), r["id"]))
            out["applied"] += 1
    if kb_con is not None:
        kb_con.commit()
    return out


def applied(con: sqlite3.Connection) -> dict[str, dict]:
    """The latest applied verdict for each claim ID."""
    return {r["claim_id"]: r for r in rows(con, "applied")}


def annotate(con: sqlite3.Connection, task: dict, claims_: list[dict], disputed: list[dict],
             verdicts: dict[str, dict] | None = None, sha: str | None = None) -> tuple[list, list]:
    """The report's view of one Done task with the analyst's verdicts: each claim gets its ID; a
    wrong one moves to the struck claims; a right one struck by the judge comes back; a correction
    or a name is a claim of its own, citing the analyst's record."""
    sha = sha if sha is not None else get_meta(con, "sha256") or ""
    verdicts = verdicts if verdicts is not None else applied(con)
    keep, struck = [], []
    for c in claims_:
        c = dict(c, id=claim_id(sha, task["kind"], task["key"], c["claim"]))
        v = verdicts.get(c["id"])
        if v and v["verdict"] == "wrong":
            struck.append(dict(c, by="analyst", analyst="wrong", analyst_reason=v["why"]))
        else:
            keep.append(dict(c, analyst="right") if v else c)
    for c in disputed:
        cid = claim_id(sha, task["kind"], task["key"], c["claim"])
        v = verdicts.get(cid)
        if v and v["verdict"] == "right":
            keep.append(dict(c, id=cid, analyst="right", struck_by=c.get("by") or "judge"))
        else:
            struck.append(dict(c, id=cid))
    for v in verdicts.values():
        if v["task_id"] != task["id"] or not v["ev_id"]:
            continue
        title = task.get("name") or task["key"]
        if v["correction"]:
            keep.append({"claim": v["correction"], "kind": "identity" if v["name"] else "behavior",
                         "confidence": "high", "by": "analyst", "id": f"{v['claim_id']}/correction",
                         "cites": [{"ev": v["ev_id"], "quote": f"correction: {v['correction']}"}]})
        elif v["name"]:
            keep.append({"claim": f"{title} is `{v['name']}`.", "kind": "identity", "confidence": "high",
                         "by": "analyst", "id": f"{v['claim_id']}/name",
                         "cites": [{"ev": v["ev_id"], "quote": f"name: {v['name']}"}]})
    return keep, struck


def grades(con: sqlite3.Connection) -> dict[tuple[int, str], tuple[bool, str]]:
    """(task, claim text) -> (true, why): the analyst's verdicts as accuracy grades."""
    return {(r["task_id"], r["claim"]): (r["verdict"] == "right", r["why"]) for r in rows(con, "applied")}


def export(con: sqlite3.Connection) -> list[dict]:
    """The analyst-graded model claims as accuracy bank lines (accuracy.py's format)."""
    from .accuracy import bank
    g = grades(con)
    out = []
    for c in bank(con):
        hit = g.get((c["task"], c["claim"]["claim"]))
        if hit is not None:
            out.append({"n": len(out) + 1, **c, "true": hit[0], "why": hit[1], "graded_from": "analyst"})
    return out


def read_file(con: sqlite3.Connection, path: str, sha: str) -> tuple[list[dict], list[str]]:
    """(good verdict items, one message per bad line) from a Ghidra verdict file (JSON lines). A bad
    line (not JSON, another binary, a claim this run never made, a malformed field) is skipped and
    reported, so one typo does not hold back every other verdict in the file."""
    items, bad = [], []
    cache = claims(con)
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                it = json.loads(line)
            except ValueError as e:
                bad.append(f"line {n}: not JSON ({e})")
                continue
            if not isinstance(it, dict):
                bad.append(f"line {n}: not a verdict object")
                continue
            if str(it.get("sha256", "")).lower() != sha.lower():
                bad.append(f"line {n}: the verdict is for another binary (sha256 differs from the run's)")
                continue
            try:
                check(con, it, cache)
            except BadVerdict as e:
                bad.append(f"line {n}: {e}")
                continue
            import hashlib
            items.append(dict(it, _line="file:" + hashlib.sha256(line.strip().encode()).hexdigest()[:24]))
    return items, bad


__all__ = ["BadVerdict", "Refused", "VERDICTS", "annotate", "applied", "apply", "check", "claim_id", "claims",
           "drop", "ensure", "export", "find", "grades", "plain", "propose", "read_file", "rows"]

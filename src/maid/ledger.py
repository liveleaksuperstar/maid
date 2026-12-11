"""The binary-wide ledger: claims that were refuted, and hypotheses with a lifecycle.

Refuted rows stay dead: a claim the judge disputed, or one the validator rejected because the
evidence says otherwise, is shown to every later task that touches the same addresses or names
under "ALREADY REFUTED", and a new claim that restates it is dropped (S1's Rejected table).

Hypotheses get an ID and a status: open, confirmed or refuted. A later task sees the open
hypotheses about the code it reads and may confirm or refute one with a claim that names it.
That counts only when the task is not the hypothesis's author and cites evidence the hypothesis
did not; only then, and only after that task passes review, does the status change (REV's
hypothesis lifecycle; BAR's "over-trust" failure is a guess read back as a fact).
"""

from __future__ import annotations

import json
import re
import sqlite3
import time

from .db import from_db, to_db

ADDR_RE = re.compile(r"\b0x[0-9a-f]+\b")
NAME_RE = re.compile(r"`([^`]+)`|\b(sub_[0-9a-f]+)\b")
# validator errors that mean the claim says something the evidence contradicts, not a citing slip
FALSE_ERRORS = ("is not on the cited line for", "no cited call or jump names", "does not call")
MAX_SHOWN = 12


def _entities(text: str) -> tuple[list[int], list[str]]:
    names = sorted({a or b for a, b in NAME_RE.findall(text)})
    addrs = sorted({int(a, 16) for a in ADDR_RE.findall(text)} | {int(n[4:], 16) for n in names
                                                                  if re.fullmatch(r"sub_[0-9a-f]+", n)})
    return addrs, names


def _index(con: sqlite3.Connection, cur: sqlite3.Cursor, addrs: list[int], names: list[str]) -> None:
    if not cur.rowcount or cur.lastrowid is None:  # already recorded
        return
    rid = cur.lastrowid
    con.executemany("INSERT INTO ledger_addr(id, addr) VALUES(?, ?)", [(rid, to_db(a)) for a in addrs])
    con.executemany("INSERT INTO ledger_name(id, name) VALUES(?, ?)", [(rid, n) for n in names])


def refute(con: sqlite3.Connection, task: dict, claim: dict, reason: str, by: str) -> None:
    text = claim.get("claim") if isinstance(claim, dict) else None
    if not isinstance(text, str):
        return
    addrs, names = _entities(text)
    cur = con.execute("INSERT OR IGNORE INTO ledger(kind, task_id, attempt, text, addrs, cites, reason, by, status, created)"
                " VALUES('refuted', ?, ?, ?, ?, ?, ?, ?, 'refuted', ?)",
                (task["id"], task["attempts"], text, json.dumps([to_db(a) for a in addrs] + names),
                 json.dumps(_evs(claim)), reason[:300], by, time.time()))
    _index(con, cur, addrs, names)


def refuted_cites(con: sqlite3.Connection, texts: list[str]) -> dict[str, set[str]]:
    """What each refuted claim cited, so a later claim citing something new may reopen it (V2)."""
    out: dict[str, set[str]] = {}
    for k in range(0, len(texts), 500):
        chunk = texts[k:k + 500]
        for r in con.execute(f"SELECT text, cites FROM ledger WHERE kind = 'refuted' AND status = 'refuted' "
                             f"AND text IN ({','.join('?' * len(chunk))})", chunk):
            out.setdefault(r["text"], set()).update(e for e in json.loads(r["cites"]) if e)
    return out


def reopen(con: sqlite3.Connection, task: dict, claim: dict) -> bool:
    """A reviewed claim, citing new evidence, that a refuted row had blocked: the row stops blocking.
    The row is the one the claim restates, word for word or in other words (the agent's gate uses
    the same match), and only evidence that row did not cite reopens it."""
    from .agent import _restated  # the paraphrase rule lives with the gate that applies it

    text = claim.get("claim")
    if not isinstance(text, str):
        return False
    addrs, names = _entities(text)
    lo, hi = (min(addrs), max(addrs) + 1) if addrs else (task.get("lo"), task.get("hi"))
    refuted, _ = for_task(con, {"id": task["id"], "lo": lo, "hi": hi}, set(names))
    hit = text if text in refuted else _restated(text, refuted)
    if hit is None:
        return False
    evs = set(_evs(claim))
    done = False
    for row in con.execute("SELECT id, cites FROM ledger WHERE kind = 'refuted' AND status = 'refuted' AND text = ?",
                           (hit,)).fetchall():
        new = evs - set(json.loads(row["cites"]))
        if new:
            con.execute("UPDATE ledger SET status = 'reopened', resolved_by = ?, resolved_cites = ? WHERE id = ?",
                        (task["id"], json.dumps(sorted(e for e in new if e)), row["id"]))
            done = True
    return done


def refutable(errors: list[str]) -> bool:
    """A validator rejection is a refutation only when the claim contradicts its evidence."""
    return any(any(k in e for k in FALSE_ERRORS) for e in errors)


def _evs(claim: dict) -> list[str]:
    return [c.get("ev") for c in claim.get("cites", []) if isinstance(c, dict)]


def hypothesis(con: sqlite3.Connection, task: dict, claim: dict, by: str) -> None:
    addrs, names = _entities(claim["claim"])
    cur = con.execute("INSERT OR IGNORE INTO ledger(kind, task_id, attempt, text, addrs, cites, by, status, created)"
                " VALUES('hypothesis', ?, ?, ?, ?, ?, ?, 'open', ?)",
                (task["id"], task["attempts"], claim["claim"], json.dumps([to_db(a) for a in addrs] + names),
                 json.dumps(_evs(claim)), by, time.time()))
    _index(con, cur, addrs, names)


def for_task(con: sqlite3.Connection, task: dict, names: set[str], everything: bool = False):
    """(refuted texts, open hypotheses [(id, text)]) that concern the task's range or names."""
    lo, hi = task.get("lo"), task.get("hi")
    refuted, hyps = [], []
    if everything:
        q, p = "SELECT * FROM ledger WHERE status IN ('refuted', 'open') ORDER BY id", []
    else:  # indexed lookups: a large binary has thousands of tasks and rows
        ids = set()
        if lo is not None and hi is not None:
            ids |= {r[0] for r in con.execute("SELECT id FROM ledger_addr WHERE addr >= ? AND addr < ?",
                                              (to_db(lo), to_db(hi)))}
        names = sorted(names)
        for k in range(0, len(names), 500):
            chunk = names[k:k + 500]
            ids |= {r[0] for r in con.execute(
                f"SELECT id FROM ledger_name WHERE name IN ({','.join('?' * len(chunk))})", chunk)}
        if not ids:
            return [], []
        ids = sorted(ids)[:2000]
        q = (f"SELECT * FROM ledger WHERE status IN ('refuted', 'open') AND id IN ({','.join('?' * len(ids))}) "
             "ORDER BY id")
        p = ids
    for row in con.execute(q, p):
        if row["kind"] == "refuted" and len(refuted) < MAX_SHOWN:
            refuted.append(row["text"])
        elif row["kind"] == "hypothesis" and row["task_id"] != task["id"] and len(hyps) < MAX_SHOWN:
            hyps.append((row["id"], row["text"]))
    return refuted, hyps


def resolve(con: sqlite3.Connection, task: dict, claim: dict) -> str | None:
    """Apply a reviewed claim's "confirms"/"refutes" field. Returns what happened, or None."""
    for field, status in (("confirms", "confirmed"), ("refutes", "refuted")):
        hid = claim.get(field)
        if not isinstance(hid, int):
            continue
        row = con.execute("SELECT * FROM ledger WHERE id = ? AND kind = 'hypothesis'", (hid,)).fetchone()
        if row is None or row["status"] != "open":
            return None
        if row["task_id"] == task["id"]:
            return f"H{hid}: a task cannot {field[:-1]} its own hypothesis"
        new = set(_evs(claim)) - set(json.loads(row["cites"]))
        if not new:
            return f"H{hid}: needs evidence beyond the hypothesis's own cites"
        con.execute("UPDATE ledger SET status = ?, resolved_by = ?, resolved_cites = ? WHERE id = ? AND status = 'open'",
                    (status, task["id"], json.dumps(sorted(new)), hid))
        return f"H{hid} {status} by task {task['id']}"
    return None


def rows(con: sqlite3.Connection) -> list[dict]:
    return [dict(r) | {"cites": json.loads(r["cites"]), "addrs": json.loads(r["addrs"])}
            for r in con.execute("SELECT * FROM ledger ORDER BY id")]

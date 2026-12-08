"""Append-only evidence store. Every tool result becomes a record with a content-derived ID."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from typing import Any

from .db import from_db, to_db
from .names import safe_text


def canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class EvidenceStore:
    def __init__(self, con: sqlite3.Connection, sha: str):
        self.con = con
        self.sha = sha

    def put(
        self,
        tool: str,
        version: str,
        args: dict,
        text: str,
        result: Any,
        lo: int | None = None,
        hi: int | None = None,
        derived_from: list[str] | None = None,
    ) -> str:
        """Store a record and return its ID. The same call on the same binary yields the same ID.
        The text's only line break is \n: any other character str.splitlines() breaks on is escaped,
        so the lines a claim can quote are exactly the lines the tool wrote (docs/REVIEW.md S1)."""
        text = safe_text(text)
        digest = hashlib.sha256(canon([self.sha, tool, version, args, text]).encode()).hexdigest()
        ev_id = "ev:" + digest[:12]
        self.con.execute(
            "INSERT OR IGNORE INTO evidence(ev_id, sha, tool, version, args, lo, hi, text, result, derived_from, created)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (
                ev_id,
                self.sha,
                tool,
                version,
                canon(args),
                to_db(lo),
                to_db(hi),
                text,
                canon(result),
                canon(derived_from) if derived_from else None,
                time.time(),
            ),
        )
        return ev_id

    def get(self, ev_id: str) -> dict | None:
        row = self.con.execute("SELECT * FROM evidence WHERE ev_id=? AND sha=?", (ev_id, self.sha)).fetchone()
        if row is None:
            return None
        rec = dict(row)
        rec["lo"], rec["hi"] = from_db(rec["lo"]), from_db(rec["hi"])
        rec["args"] = json.loads(rec["args"])
        rec["result"] = json.loads(rec["result"])
        rec["derived_from"] = json.loads(rec["derived_from"]) if rec["derived_from"] else []
        return rec

    def by_tool(self, tool: str) -> list[dict]:
        rows = self.con.execute(
            "SELECT ev_id FROM evidence WHERE sha=? AND tool=? ORDER BY created, ev_id", (self.sha, tool)
        ).fetchall()
        return [self.get(r["ev_id"]) for r in rows]  # type: ignore[misc]

    def notes_for_task(self, task_id: int) -> list[str]:
        rows = self.con.execute(
            "SELECT ev_id FROM evidence WHERE sha=? AND json_extract(args, '$.task')=? AND tool = 'note.write'"
            " ORDER BY created, ev_id", (self.sha, task_id)).fetchall()
        return [r["ev_id"] for r in rows]

    def preview(self, ev_id: str, limit: int = 1500) -> str:
        rec = self.get(ev_id)
        if rec is None:
            return f"[{ev_id}] (missing)"
        rng = ""
        if rec["lo"] is not None and rec["hi"] is not None:
            rng = f" range=[{rec['lo']:#x}, {rec['hi']:#x})"
        body = rec["text"]
        if len(body) > limit:
            body = body[:limit] + "\n... (truncated; call the tool again with a narrower range or next page)"
        return f"[{ev_id}] {rec['tool']} {canon(rec['args'])}{rng}\n{body}"

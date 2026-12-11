"""The kanban board: tasks move Backlog -> In progress -> Review -> Done.

Guarantees, all enforced inside one SQLite write transaction per call:

* One owner per task. `claim` flips a single backlog row to in_progress with a
  compare-and-set (`... AND state='backlog'`), so two workers can never both win it.
* One task per piece of the binary. `UNIQUE(kind, key)` means a function or region
  (keyed by its start address) can only ever have one task, so workers never
  analyse the same code at the same time.
* Only legal transitions. Every move names its expected source state and actor;
  a stale worker (lease expired, task re-assigned) gets `Conflict`, not a silent overwrite.
* Leases. A crashed worker's task returns to Backlog when its lease expires.
* Four-eyes review. A reviewer can never be the worker that did the task.
"""

from __future__ import annotations

import json
import sqlite3
import time
from typing import Any, Iterable

from .db import from_db, to_db, tx

BACKLOG, IN_PROGRESS, REVIEW, DONE, BLOCKED = "backlog", "in_progress", "review", "done", "blocked"
STATES = (BACKLOG, IN_PROGRESS, REVIEW, DONE, BLOCKED)

ALLOWED = {
    (BACKLOG, IN_PROGRESS),  # claim
    (IN_PROGRESS, REVIEW),  # submit
    (IN_PROGRESS, BACKLOG),  # release / lease expired
    (IN_PROGRESS, BLOCKED),  # out of attempts
    (REVIEW, DONE),  # approve
    (REVIEW, BACKLOG),  # reject, rework
    (REVIEW, BLOCKED),  # out of rework rounds
    (BLOCKED, BACKLOG),  # --retry-blocked on resume
    (BACKLOG, BLOCKED),  # every dependency is blocked: nothing to work from
}


class Conflict(Exception):
    """The task was not in the state, or not held by the actor, that the caller expected."""


def _row(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    d = dict(row)
    d["lo"], d["hi"] = from_db(d["lo"]), from_db(d["hi"])
    d["payload"] = json.loads(d["payload"]) if d.get("payload") else {}
    d["result"] = json.loads(d["result"]) if d.get("result") else None
    return d


class Board:
    def __init__(self, con: sqlite3.Connection, max_attempts: int = 3, max_rework: int = 2):
        self.con = con
        self.max_attempts = max_attempts
        self.max_rework = max_rework

    # ---------------------------------------------------------------- creation
    def add(
        self,
        kind: str,
        key: str,
        lo: int | None = None,
        hi: int | None = None,
        priority: int = 0,
        payload: dict | None = None,
        deps: Iterable[int] = (),
    ) -> int:
        """Create a task, or return the existing one with the same (kind, key)."""
        now = time.time()
        with tx(self.con):
            self.con.execute(
                "INSERT OR IGNORE INTO tasks(kind, key, lo, hi, priority, payload, created, updated)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (kind, key, to_db(lo), to_db(hi), priority, json.dumps(payload or {}), now, now),
            )
            tid = self.con.execute("SELECT id FROM tasks WHERE kind=? AND key=?", (kind, key)).fetchone()["id"]
            for d in deps:
                self.con.execute("INSERT OR IGNORE INTO task_deps(task_id, dep_id) VALUES(?,?)", (tid, d))
        return tid

    # ---------------------------------------------------------------- workers
    def claim(self, kinds: Iterable[str], worker: str, lease: float) -> dict | None:
        """Atomically take the highest-priority runnable backlog task of the given kinds."""
        kinds = list(kinds)
        if not kinds:
            return None
        marks = ",".join("?" * len(kinds))
        now = time.time()
        with tx(self.con):
            row = self.con.execute(
                f"""
                UPDATE tasks SET state='in_progress', owner=?, reviewer=NULL, lease_until=?,
                       attempts=attempts+1, updated=?
                WHERE id = (
                    SELECT t.id FROM tasks t
                    WHERE t.state='backlog' AND t.kind IN ({marks})
                      AND NOT EXISTS (
                        SELECT 1 FROM task_deps d JOIN tasks p ON p.id=d.dep_id
                        WHERE d.task_id=t.id AND p.state!='done')
                    ORDER BY t.priority DESC, t.id LIMIT 1)
                  AND state='backlog'
                RETURNING *
                """,
                (worker, now + lease, now, *kinds),
            ).fetchone()
            if row is not None:
                self._log(row["id"], BACKLOG, IN_PROGRESS, worker, None)
        return _row(row)

    def heartbeat(self, task_id: int, actor: str, lease: float) -> None:
        now = time.time()
        cur = self.con.execute(
            "UPDATE tasks SET lease_until=?, updated=? WHERE id=? AND"
            " ((state='in_progress' AND owner=?) OR (state='review' AND reviewer=?))",
            (now + lease, now, task_id, actor, actor),
        )
        if cur.rowcount != 1:
            raise Conflict(f"task {task_id} is no longer held by {actor}")

    def must_hold(self, task_id: int, actor: str, review: bool = False) -> None:
        """Conflict unless actor still owns the task (or, for review, is its reviewer). Called inside
        the transaction that posts a finished attempt: a worker whose lease ran out while it worked
        must leave nothing in the thread, because the task is someone else's now, and when the attempt
        was handed back uncounted (giveback, recover, a reaped lease under a live worker) the new
        owner posts under the same attempt number."""
        row = self.con.execute("SELECT state, owner, reviewer FROM tasks WHERE id=?", (task_id,)).fetchone()
        held = row is not None and ((row["state"] == REVIEW and row["reviewer"] == actor) if review
                                    else (row["state"] == IN_PROGRESS and row["owner"] == actor))
        if not held:
            raise Conflict(f"task {task_id} is no longer held by {actor}")

    def submit(self, task_id: int, worker: str, result: Any) -> None:
        self._move(task_id, IN_PROGRESS, REVIEW, worker, "owner=?", (worker,), {"result": json.dumps(result)})

    def release(self, task_id: int, worker: str, note: str) -> str:
        """Give a task back after an error. Returns the new state (backlog, or blocked if out of attempts)."""
        with tx(self.con):
            row = self.con.execute(
                "SELECT attempts FROM tasks WHERE id=? AND state='in_progress' AND owner=?", (task_id, worker)
            ).fetchone()
            if row is None:
                raise Conflict(f"task {task_id} is not held by {worker}")
            dst = BLOCKED if row["attempts"] >= self.max_attempts else BACKLOG
            self._move_locked(task_id, IN_PROGRESS, dst, worker, "owner=?", (worker,), {"owner": None}, note)
        return dst

    def giveback(self, task_id: int, worker: str, note: str) -> None:
        """Return a task that failed for an outside reason (model server down): no attempt is used up."""
        with tx(self.con):
            self._move_locked(task_id, IN_PROGRESS, BACKLOG, worker, "owner=?", (worker,),
                              {"owner": None, "lease_until": None, "attempts": self._attempts(task_id) - 1}, note)

    def _attempts(self, task_id: int) -> int:
        row = self.con.execute("SELECT attempts FROM tasks WHERE id=?", (task_id,)).fetchone()
        return max(0, row["attempts"]) if row else 0

    def unreview(self, task_id: int, reviewer: str) -> None:
        """Put a task back in the review queue for another reviewer (or later), without a verdict."""
        self.con.execute("UPDATE tasks SET reviewer=NULL, lease_until=NULL WHERE id=? AND state='review'"
                         " AND reviewer=?", (task_id, reviewer))

    def recover(self, retry_blocked: bool = False) -> dict[str, int]:
        """After a crash or restart: every claim held by the dead process goes back at once, without
        waiting for its lease, and without costing the task an attempt. Done work stays done."""
        out = {"in_progress": 0, "review": 0, "blocked": 0}
        with tx(self.con):
            for row in self.con.execute("SELECT id, owner, attempts FROM tasks WHERE state='in_progress'").fetchall():
                self._move_locked(row["id"], IN_PROGRESS, BACKLOG, "coordinator", "owner IS ?", (row["owner"],),
                                  {"owner": None, "lease_until": None, "attempts": max(0, row["attempts"] - 1)},
                                  "recovered after restart")
                out["in_progress"] += 1
            out["review"] = self.con.execute(
                "UPDATE tasks SET reviewer=NULL, lease_until=NULL WHERE state='review' AND reviewer IS NOT NULL"
            ).rowcount
            if retry_blocked:
                for row in self.con.execute("SELECT id FROM tasks WHERE state='blocked'").fetchall():
                    self._move_locked(row["id"], BLOCKED, BACKLOG, "coordinator", "1=1", (),
                                      {"owner": None, "reviewer": None, "lease_until": None, "attempts": 0,
                                       "rework": 0}, "retried after restart")
                    out["blocked"] += 1
                self._restore_released_deps()
        return out

    def _restore_released_deps(self) -> None:
        """A dependency dropped because it was Blocked is waited on again once it is retried, so
        the dependent does not run on members that are about to be done (inside the caller's tx)."""
        for row in self.con.execute("SELECT id, payload FROM tasks WHERE state='backlog' "
                                    "AND json_extract(payload, '$.missing') IS NOT NULL").fetchall():
            payload = json.loads(row["payload"] or "{}")
            missing = [int(m) for m in payload.get("missing") or []]
            if not missing:
                continue
            marks = ",".join("?" * len(missing))
            back = {r[0] for r in self.con.execute(
                f"SELECT id FROM tasks WHERE state='backlog' AND id IN ({marks})", missing)}
            if not back:
                continue
            self.con.executemany("INSERT OR IGNORE INTO task_deps(task_id, dep_id) VALUES(?, ?)",
                                 [(row["id"], d) for d in sorted(back)])
            payload["missing"] = [m for m in missing if m not in back]
            if not payload["missing"]:
                del payload["missing"]
            self.con.execute("UPDATE tasks SET payload=?, updated=? WHERE id=?",
                             (json.dumps(payload), time.time(), row["id"]))
            self._log(row["id"], BACKLOG, BACKLOG, "coordinator",
                      f"waits again on retried dependencies {', '.join(map(str, sorted(back)))}")

    def release_blocked_deps(self) -> list[tuple[int, list[int]]]:
        """A Backlog task waiting on a Blocked dependency would wait forever (docs/REVIEW.md R1).
        Drop those dependencies and record them in the payload as `missing`, so a module or a
        specialist runs on the members that are Done and says which are not. A task whose every
        dependency is Blocked has nothing to work from and becomes Blocked itself; the loop repeats
        so the release carries up through modules of modules. Returns (task, missing deps)."""
        out = []
        with tx(self.con):
            while True:
                rows = self.con.execute(
                    "SELECT t.id, t.payload, group_concat(d.dep_id) AS gone FROM tasks t"
                    " JOIN task_deps d ON d.task_id=t.id JOIN tasks p ON p.id=d.dep_id"
                    " WHERE t.state='backlog' AND p.state='blocked' GROUP BY t.id").fetchall()
                if not rows:
                    return out
                for row in rows:
                    gone = sorted(int(x) for x in row["gone"].split(","))
                    payload = json.loads(row["payload"] or "{}")
                    payload["missing"] = sorted(set(payload.get("missing") or []) | set(gone))
                    marks = ",".join("?" * len(gone))
                    self.con.execute(f"DELETE FROM task_deps WHERE task_id=? AND dep_id IN ({marks})",
                                     (row["id"], *gone))
                    left = self.con.execute("SELECT COUNT(*) FROM task_deps WHERE task_id=?", (row["id"],)).fetchone()[0]
                    members = payload.get("members")
                    # a function read in parts (chunks.py) still has its own code: it reads it whole
                    if not left and "chunks" not in payload and (members is None
                                                                 or set(members) <= set(payload["missing"])):
                        self._move_locked(row["id"], BACKLOG, BLOCKED, "coordinator", "1=1", (),
                                          {"payload": json.dumps(payload)},
                                          f"every dependency is blocked: {', '.join(map(str, gone))}")
                    else:
                        self.con.execute("UPDATE tasks SET payload=?, updated=? WHERE id=?",
                                         (json.dumps(payload), time.time(), row["id"]))
                        self._log(row["id"], BACKLOG, BACKLOG, "coordinator",
                                  f"runs without blocked dependencies {', '.join(map(str, gone))}")
                    out.append((row["id"], gone))

    # ---------------------------------------------------------------- review
    def claim_review(self, reviewer: str, lease: float) -> dict | None:
        now = time.time()
        with tx(self.con):
            row = self.con.execute(
                """
                UPDATE tasks SET reviewer=?, lease_until=?, updated=?
                WHERE id = (
                    SELECT id FROM tasks WHERE state='review' AND reviewer IS NULL AND owner != ?
                    ORDER BY priority DESC, id LIMIT 1)
                  AND state='review' AND reviewer IS NULL
                RETURNING *
                """,
                (reviewer, now + lease, now, reviewer),
            ).fetchone()
        return _row(row)

    def fail_review(self, task_id: int, reviewer: str, note: str) -> None:
        """Block a task whose review keeps raising: no reviewer can decide it (review R1)."""
        self._move(task_id, REVIEW, BLOCKED, reviewer, "reviewer=?", (reviewer,),
                   {"reviewer": None, "lease_until": None}, note[:2000])

    def approve(self, task_id: int, reviewer: str) -> None:
        self._move(task_id, REVIEW, DONE, reviewer, "reviewer=?", (reviewer,), {"lease_until": None})

    def reject(self, task_id: int, reviewer: str, reasons: list[str]) -> str:
        with tx(self.con):
            row = self.con.execute(
                "SELECT rework FROM tasks WHERE id=? AND state='review' AND reviewer=?", (task_id, reviewer)
            ).fetchone()
            if row is None:
                raise Conflict(f"task {task_id} is not under review by {reviewer}")
            dst = BLOCKED if row["rework"] + 1 > self.max_rework else BACKLOG
            self._move_locked(
                task_id,
                REVIEW,
                dst,
                reviewer,
                "reviewer=?",
                (reviewer,),
                {"owner": None, "reviewer": None, "lease_until": None, "rework": row["rework"] + 1},
                "; ".join(reasons)[:2000],
            )
        return dst

    # ---------------------------------------------------------------- coordinator
    def extend_leases(self, by: float) -> int:
        """Push every held lease back by `by` seconds: the machine slept, nobody was slow (R2)."""
        return self.con.execute("UPDATE tasks SET lease_until = lease_until + ? WHERE lease_until IS NOT NULL",
                                (by,)).rowcount

    def reap(self, now: float | None = None, alive: set[str] | None = None) -> int:
        """Return tasks with expired leases to the pool. Returns how many were reaped. A task whose
        worker is still alive (`alive`) gets its attempt back: the worker was slow, the task did not
        fail, and a slow model must not Block a task (R2)."""
        now = now or time.time()
        n = 0
        with tx(self.con):
            for row in self.con.execute(
                "SELECT id, owner, attempts FROM tasks WHERE state='in_progress' AND lease_until < ?", (now,)
            ).fetchall():
                live = alive is not None and row["owner"] in alive
                attempts = max(0, row["attempts"] - 1) if live else row["attempts"]
                dst = BLOCKED if attempts >= self.max_attempts else BACKLOG
                self._move_locked(row["id"], IN_PROGRESS, dst, "coordinator", "owner=?", (row["owner"],),
                                  {"owner": None, "attempts": attempts},
                                  "lease expired (worker alive; attempt not counted)" if live else "lease expired")
                n += 1
            cur = self.con.execute(
                "UPDATE tasks SET reviewer=NULL, lease_until=NULL WHERE state='review' AND reviewer IS NOT NULL"
                " AND lease_until < ?",
                (now,),
            )
            n += cur.rowcount
        return n

    def unprocessed_done(self) -> list[dict]:
        rows = self.con.execute("SELECT * FROM tasks WHERE state='done' AND processed=0 ORDER BY id").fetchall()
        return [_row(r) for r in rows]  # type: ignore[misc]

    def mark_processed(self, task_id: int) -> None:
        self.con.execute("UPDATE tasks SET processed=1 WHERE id=?", (task_id,))

    # ---------------------------------------------------------------- threads
    def post(self, task_id: int, author: str, kind: str, body: Any) -> None:
        self.con.execute(
            "INSERT INTO thread(task_id, author, kind, body, ts) VALUES(?,?,?,?,?)",
            (task_id, author, kind, json.dumps(body), time.time()),
        )

    def thread(self, task_id: int) -> list[dict]:
        rows = self.con.execute("SELECT * FROM thread WHERE task_id=? ORDER BY id", (task_id,)).fetchall()
        return [dict(r) | {"body": json.loads(r["body"])} for r in rows]

    # ---------------------------------------------------------------- queries
    def get(self, task_id: int) -> dict | None:
        return _row(self.con.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone())

    def find(self, kind: str, key: str) -> dict | None:
        return _row(self.con.execute("SELECT * FROM tasks WHERE kind=? AND key=?", (kind, key)).fetchone())

    def tasks(self, state: str | None = None, kind: str | None = None) -> list[dict]:
        q, p = "SELECT * FROM tasks WHERE 1=1", []
        if state:
            q, p = q + " AND state=?", p + [state]
        if kind:
            q, p = q + " AND kind=?", p + [kind]
        return [_row(r) for r in self.con.execute(q + " ORDER BY id", p).fetchall()]  # type: ignore[misc]

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in STATES}
        for r in self.con.execute("SELECT state, COUNT(*) n FROM tasks GROUP BY state"):
            out[r["state"]] = r["n"]
        return out

    # ---------------------------------------------------------------- internals
    def _move(self, task_id, frm, dst, actor, guard, guard_params, sets, note=None) -> None:
        with tx(self.con):
            self._move_locked(task_id, frm, dst, actor, guard, guard_params, sets, note)

    def _move_locked(self, task_id, frm, dst, actor, guard, guard_params, sets, note=None) -> None:
        if (frm, dst) not in ALLOWED:
            raise ValueError(f"illegal transition {frm} -> {dst}")
        cols = {"state": dst, "updated": time.time(), **sets}
        assign = ", ".join(f"{c}=?" for c in cols)
        cur = self.con.execute(
            f"UPDATE tasks SET {assign} WHERE id=? AND state=? AND {guard}",
            (*cols.values(), task_id, frm, *guard_params),
        )
        if cur.rowcount != 1:
            raise Conflict(f"task {task_id}: expected {frm} held by {actor}")
        self._log(task_id, frm, dst, actor, note)

    def _log(self, task_id, frm, dst, actor, note) -> None:
        self.con.execute(
            "INSERT INTO transitions(task_id, frm, dst, actor, note, ts) VALUES(?,?,?,?,?,?)",
            (task_id, frm, dst, actor, note, time.time()),
        )

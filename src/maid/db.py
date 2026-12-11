"""SQLite storage shared by every agent: evidence, the kanban board, task threads, inventory.

One database file per analysis run. Each thread or process opens its own connection;
SQLite's write lock (BEGIN IMMEDIATE) makes every state transition atomic across both.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator

SCHEMA_VERSION = 2
SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence(
  ev_id TEXT PRIMARY KEY,
  sha TEXT NOT NULL,
  tool TEXT NOT NULL,
  version TEXT NOT NULL,
  args TEXT NOT NULL,
  lo INTEGER,
  hi INTEGER,
  text TEXT NOT NULL,
  result TEXT NOT NULL,
  derived_from TEXT,
  created REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS evidence_tool ON evidence(sha, tool);
CREATE INDEX IF NOT EXISTS evidence_note_task ON evidence(sha, json_extract(args, '$.task')) WHERE tool = 'note.write';

CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL,
  key TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'backlog',
  owner TEXT,
  reviewer TEXT,
  lease_until REAL,
  attempts INTEGER NOT NULL DEFAULT 0,
  rework INTEGER NOT NULL DEFAULT 0,
  priority INTEGER NOT NULL DEFAULT 0,
  lo INTEGER,
  hi INTEGER,
  payload TEXT NOT NULL DEFAULT '{}',
  result TEXT,
  processed INTEGER NOT NULL DEFAULT 0,
  created REAL NOT NULL,
  updated REAL NOT NULL,
  UNIQUE(kind, key)
);
CREATE INDEX IF NOT EXISTS tasks_pick ON tasks(state, kind, priority);

CREATE TABLE IF NOT EXISTS task_deps(
  task_id INTEGER NOT NULL,
  dep_id INTEGER NOT NULL,
  PRIMARY KEY(task_id, dep_id)
);

CREATE TABLE IF NOT EXISTS thread(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL,
  author TEXT NOT NULL,
  kind TEXT NOT NULL,
  body TEXT NOT NULL,
  ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS thread_task ON thread(task_id, id);

CREATE TABLE IF NOT EXISTS transitions(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL,
  frm TEXT NOT NULL,
  dst TEXT NOT NULL,
  actor TEXT NOT NULL,
  note TEXT,
  ts REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS inventory(
  kind TEXT NOT NULL,
  key TEXT NOT NULL,
  lo INTEGER NOT NULL,
  hi INTEGER NOT NULL,
  name TEXT NOT NULL,
  section TEXT NOT NULL,
  PRIMARY KEY(kind, key)
);

CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ledger(
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('refuted', 'hypothesis')),
    task_id INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    text TEXT NOT NULL,
    addrs TEXT NOT NULL,
    cites TEXT NOT NULL,
    reason TEXT,
    by TEXT NOT NULL,
    status TEXT NOT NULL,
    resolved_by INTEGER,
    resolved_cites TEXT,
    created REAL NOT NULL,
    UNIQUE(kind, task_id, text)
);
CREATE TABLE IF NOT EXISTS ledger_addr(id INTEGER NOT NULL, addr INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ledger_addr_i ON ledger_addr(addr);
CREATE TABLE IF NOT EXISTS ledger_name(id INTEGER NOT NULL, name TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ledger_name_i ON ledger_name(name);
"""


def connect(path: str) -> sqlite3.Connection:
    """Open a connection in autocommit mode; use tx() for atomic multi-statement work."""
    con = sqlite3.connect(path, timeout=60, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout=60000")
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    if con.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION:
        with tx(con):
            for stmt in SCHEMA.split(";"):
                if stmt.strip():
                    con.execute(stmt)
            con.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    return con


@contextmanager
def tx(con: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """BEGIN IMMEDIATE takes the database write lock up front, so check-then-update is atomic.
    Inside a transaction already open on this connection it joins that one: the outer block commits
    or rolls back everything, so a worker can check its hold on a task, post and move it as one step."""
    if con.in_transaction:
        yield con
        return
    con.execute("BEGIN IMMEDIATE")
    try:
        yield con
    except BaseException:
        con.execute("ROLLBACK")
        raise
    else:
        con.execute("COMMIT")


def to_db(v: int | None) -> int | None:
    """Store an unsigned 64-bit address in SQLite's signed INTEGER (kernel addresses are >= 2**63)."""
    if v is None:
        return None
    v &= (1 << 64) - 1
    return v - (1 << 64) if v >= 1 << 63 else v


def from_db(v: int | None) -> int | None:
    return None if v is None else v & ((1 << 64) - 1)


def set_meta(con: sqlite3.Connection, k: str, v: str) -> None:
    con.execute("INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))


def get_meta(con: sqlite3.Connection, k: str, default: str | None = None) -> str | None:
    row = con.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return row["v"] if row else default

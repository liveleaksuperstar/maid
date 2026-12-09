"""The stopping rule. Every part of the binary has passed review when all of these hold:

  C1  triage, sweep, strings and imports tasks are Done;
  C2  the inventory partitions every executable byte (sum of item sizes == exec bytes);
  C3  every function in the inventory has a Done (verified) func task, or lies in a Done junk
      task (a cluster of generated functions verified as a whole) or a Done library task (a run
      of Go runtime and standard-library functions, named by the pclntab);
  C4  every executable byte lies in a Done func or region task (byte coverage == 100%);
  C5  the rollup task is Done;
  C6  no task is Blocked;
  C7  every data object code refers to (globals, tables; strings and import slots excluded)
      has a Done data task.

Done means "passed independent review", so every counted byte and function has at least one
validated, cited claim behind it. That is coverage, not understanding: status.py grades how deep
each part was read (unresolved, accounted for, interpreted, verified), and callgraph.py lists the
call sites whose target static analysis cannot know.
"""

from __future__ import annotations

import sqlite3
from dataclasses import asdict, dataclass, field

from .db import get_meta

CATALOG = ("triage", "sweep", "strings", "imports")


@dataclass
class Coverage:
    functions_total: int = 0
    functions_done: int = 0
    exec_bytes: int = 0
    inventory_bytes: int = 0
    bytes_done: int = 0
    catalog_done: dict = field(default_factory=dict)
    rollup_done: bool = False
    blocked: list = field(default_factory=list)
    open_tasks: int = 0
    sweep_cut: int = 0  # executable bytes the capped sweep did not reach (docs/REVIEW.md C2)
    flows_open: int = 0
    data_total: int = 0
    data_done: int = 0

    @property
    def function_ratio(self) -> float:
        return self.functions_done / self.functions_total if self.functions_total else 0.0

    @property
    def byte_ratio(self) -> float:
        return self.bytes_done / self.exec_bytes if self.exec_bytes else 0.0

    @property
    def ready_for_rollup(self) -> bool:
        return (all(self.catalog_done.get(k) for k in CATALOG)
                and self.exec_bytes > 0
                and self.inventory_bytes == self.exec_bytes
                and self.functions_done == self.functions_total
                and self.bytes_done == self.exec_bytes
                and self.data_done == self.data_total
                and not self.flows_open)

    @property
    def complete(self) -> bool:
        return self.ready_for_rollup and self.rollup_done and not self.blocked and not self.sweep_cut

    def as_dict(self) -> dict:
        return asdict(self) | {"function_ratio": round(self.function_ratio, 4),
                               "byte_ratio": round(self.byte_ratio, 4), "complete": self.complete}


def compute(con: sqlite3.Connection) -> Coverage:
    c = Coverage()
    c.exec_bytes = int(get_meta(con, "exec_bytes", "0") or 0)
    c.sweep_cut = int(get_meta(con, "sweep_cut", "0") or 0)
    for k in CATALOG + ("rollup",):
        row = con.execute("SELECT state FROM tasks WHERE kind=? ORDER BY id LIMIT 1", (k,)).fetchone()
        if k == "rollup":
            c.rollup_done = bool(row and row["state"] == "done")
        else:
            c.catalog_done[k] = bool(row and row["state"] == "done")
    # a function inside a verified junk cluster or Go library run counts as done: that task covers it
    r = con.execute(
        """SELECT
             SUM(CASE WHEN i.kind='func' THEN 1 ELSE 0 END) ft,
             SUM(CASE WHEN i.kind='func' AND (t.state='done' OR j.id IS NOT NULL) THEN 1 ELSE 0 END) fd,
             SUM(i.hi - i.lo) ib,
             SUM(CASE WHEN t.state='done' OR j.id IS NOT NULL THEN i.hi - i.lo ELSE 0 END) bd
           FROM inventory i LEFT JOIN tasks t ON t.kind=i.kind AND t.key=i.key
           LEFT JOIN tasks j ON i.kind='func' AND j.kind IN ('junk', 'library') AND j.state='done' AND i.lo >= j.lo AND i.hi <= j.hi
           WHERE i.kind IN ('func', 'region')"""
    ).fetchone()
    d = con.execute("""SELECT COUNT(*) n, SUM(CASE WHEN t.state='done' THEN 1 ELSE 0 END) done
                       FROM inventory i LEFT JOIN tasks t ON t.kind=i.kind AND t.key=i.key
                       WHERE i.kind='data'""").fetchone()
    c.data_total, c.data_done = d["n"] or 0, d["done"] or 0
    c.functions_total, c.functions_done = r["ft"] or 0, r["fd"] or 0
    c.inventory_bytes, c.bytes_done = r["ib"] or 0, r["bd"] or 0
    c.blocked = [dict(x) for x in con.execute("SELECT id, kind, key FROM tasks WHERE state='blocked'")]
    c.flows_open = con.execute(
        "SELECT COUNT(*) n FROM tasks WHERE kind IN ('flow', 'vm', 'module', 'special') AND state IN ('backlog','in_progress','review')").fetchone()["n"]
    c.open_tasks = con.execute(
        "SELECT COUNT(*) n FROM tasks WHERE state IN ('backlog','in_progress','review')").fetchone()["n"]
    return c

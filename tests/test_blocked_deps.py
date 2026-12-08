"""A Blocked function must not hold its module in the Backlog forever (docs/REVIEW.md R1)."""

import os
import shutil
import subprocess
import time

import pytest
from conftest import CC

from maid.binary import Binary
from maid.board import Board
from maid.coordinator import Coordinator
from maid.db import connect
from maid.heuristic import HeuristicModel
from maid.report import collect, markdown


def _reject(victim):
    """A reviewer that never approves one function: it goes Blocked after its rework rounds."""
    from maid import verify

    real = verify.review

    def review(task, *a, **kw):
        ok, reasons, claims, disputed = real(task, *a, **kw)
        if task["kind"] == "func" and task["payload"].get("name") == victim:
            return False, ["rejected by the test reviewer"], claims, disputed
        return ok, reasons, claims, disputed
    return review


def test_module_runs_without_a_blocked_member(tmp_path, monkeypatch):
    if shutil.which(CC) is None:
        pytest.skip("compiler not available")
    src = tmp_path / "many.c"
    body = "\n".join(f"__attribute__((noinline)) int f{i}(int x) {{ return x * {i + 3} + {i}; }}" for i in range(40))
    calls = " + ".join(f"f{i}(argc)" for i in range(40))
    src.write_text(f"{body}\nint main(int argc, char **argv) {{ (void)argv; return {calls}; }}\n")
    exe = str(tmp_path / "many")
    subprocess.run([CC, "-O1", "-o", exe, str(src)], check=True)
    monkeypatch.setattr("maid.worker.review", _reject("f7"))
    b = Binary(exe)
    c = Coordinator(str(tmp_path / "run.db"), b, HeuristicModel(), log=lambda *_: None, timeout=300)  # ends "stalled" long before this
    t0 = time.time()
    res = c.run()
    assert time.time() - t0 < 60
    assert res.status == "stalled", res.status
    blocked = [(x["kind"], x["key"]) for x in res.coverage.blocked]
    assert len(blocked) == 1 and blocked[0][0] == "func", blocked
    mods = [t for t in Board(c.con).tasks(kind="module") if t["payload"].get("missing")]
    assert mods and all(t["state"] == "done" for t in mods), [(t["key"], t["state"]) for t in mods]
    md = markdown(collect(c.con))
    assert "Blocked tasks" in md and "`f7`" in md and "without `f7`" in md, md[:3000]


def test_task_whose_every_dependency_is_blocked_is_blocked(tmp_path):
    con = connect(str(tmp_path / "b.db"))
    bd = Board(con, max_attempts=1)
    a = bd.add("func", "a")
    m = bd.add("module", "m", payload={"members": [a]}, deps=[a])
    top = bd.add("module", "top", payload={"members": [m]}, deps=[m])
    t = bd.claim(["func"], "w", 10)
    assert t["id"] == a
    bd.release(a, "w", "failed")  # out of attempts: Blocked
    assert bd.get(a)["state"] == "blocked"
    released = dict(bd.release_blocked_deps())
    assert released == {m: [a], top: [m]}
    assert bd.get(m)["state"] == "blocked" and bd.get(top)["state"] == "blocked"


def test_ctrl_c_still_returns_a_result(elf_pair, tmp_path, monkeypatch):
    """Ctrl-C in the coordinator loop stops the workers and returns, so `maid run` writes the report."""
    b = Binary(elf_pair[0])
    c = Coordinator(str(tmp_path / "run.db"), b, HeuristicModel(), log=lambda *_: None, timeout=60)
    calls = {"n": 0}
    real = c.board.reap

    def reap(**kw):
        calls["n"] += 1
        if calls["n"] == 3:
            raise KeyboardInterrupt
        return real(**kw)
    monkeypatch.setattr(c.board, "reap", reap)
    res = c.run()
    assert res.status == "interrupted"
    assert markdown(collect(c.con))

import multiprocessing as mp
import threading
import time

import pytest

from maid.board import Board, Conflict
from maid.db import connect


def make(tmp_path, n=0):
    db = str(tmp_path / "b.db")
    b = Board(connect(db))
    for i in range(n):
        b.add("func", f"{i:#x}", i, i + 1)
    return db, b


def test_unique_task_per_key(tmp_path):
    _, b = make(tmp_path)
    a = b.add("func", "0x10", 0x10, 0x20)
    assert b.add("func", "0x10", 0x10, 0x20) == a
    assert len(b.tasks()) == 1


def test_threads_never_double_claim(tmp_path):
    db, b = make(tmp_path, 300)
    claimed: list[tuple[str, int]] = []
    lock = threading.Lock()

    def worker(name):
        board = Board(connect(db))
        while (t := board.claim(["func"], name, 60)) is not None:
            board.submit(t["id"], name, {})
            with lock:
                claimed.append((name, t["id"]))

    ts = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    ids = [i for _, i in claimed]
    assert len(ids) == 300 and len(set(ids)) == 300
    assert b.counts()["review"] == 300
    per_task = b.con.execute("SELECT task_id, COUNT(*) n FROM transitions WHERE frm='backlog' GROUP BY task_id")
    assert all(r["n"] == 1 for r in per_task)


def _proc_worker(db, name, q):
    board = Board(connect(db))
    got = []
    while (t := board.claim(["func"], name, 60)) is not None:
        board.submit(t["id"], name, {})
        got.append(t["id"])
    q.put(got)


def test_processes_never_double_claim(tmp_path):
    db, _ = make(tmp_path, 200)
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    ps = [ctx.Process(target=_proc_worker, args=(db, f"p{i}", q)) for i in range(4)]
    [p.start() for p in ps]
    results = [q.get(timeout=120) for _ in ps]
    [p.join() for p in ps]
    ids = [i for r in results for i in r]
    assert sorted(ids) == sorted(set(ids)) and len(ids) == 200


def test_only_owner_can_submit_and_transitions_are_guarded(tmp_path):
    _, b = make(tmp_path, 1)
    t = b.claim(["func"], "alice", 60)
    with pytest.raises(Conflict):
        b.submit(t["id"], "bob", {})
    with pytest.raises(Conflict):
        b.approve(t["id"], "alice")  # not in review yet
    b.submit(t["id"], "alice", {})
    with pytest.raises(Conflict):
        b.submit(t["id"], "alice", {})  # already in review


def test_reviewer_is_never_the_owner(tmp_path):
    _, b = make(tmp_path, 1)
    t = b.claim(["func"], "alice", 60)
    b.submit(t["id"], "alice", {})
    assert b.claim_review("alice", 60) is None
    r = b.claim_review("bob", 60)
    assert r["id"] == t["id"]
    assert b.claim_review("carol", 60) is None  # already taken
    b.approve(t["id"], "bob")
    assert b.get(t["id"])["state"] == "done"


def test_lease_expiry_returns_task_and_stale_owner_loses(tmp_path):
    _, b = make(tmp_path, 1)
    t = b.claim(["func"], "alice", 0.01)
    time.sleep(0.05)
    assert b.reap() == 1
    assert b.get(t["id"])["state"] == "backlog"
    t2 = b.claim(["func"], "bob", 60)
    assert t2["id"] == t["id"]
    with pytest.raises(Conflict):
        b.submit(t["id"], "alice", {})  # alice's lease is gone
    with pytest.raises(Conflict):
        b.heartbeat(t["id"], "alice", 60)


def test_reject_reworks_then_blocks(tmp_path):
    _, b = make(tmp_path, 1)
    b.max_rework = 1
    for expected in ("backlog", "blocked"):
        t = b.claim(["func"], "w", 60)
        b.submit(t["id"], "w", {})
        b.claim_review("v", 60)
        assert b.reject(t["id"], "v", ["bad"]) == expected


def test_release_blocks_after_max_attempts(tmp_path):
    _, b = make(tmp_path, 1)
    states = []
    for _ in range(3):
        t = b.claim(["func"], "w", 60)
        states.append(b.release(t["id"], "w", "boom"))
    assert states == ["backlog", "backlog", "blocked"]


def test_dependencies_gate_claims(tmp_path):
    _, b = make(tmp_path)
    a = b.add("triage", "bin")
    b.add("sweep", "exec", deps=[a])
    assert b.claim(["sweep"], "w", 60) is None
    t = b.claim(["triage"], "w", 60)
    b.submit(t["id"], "w", {})
    b.claim_review("v", 60)
    b.approve(t["id"], "v")
    assert b.claim(["sweep"], "w", 60)["kind"] == "sweep"


def test_illegal_transition_rejected(tmp_path):
    _, b = make(tmp_path, 1)
    with pytest.raises(ValueError):
        b._move(1, "backlog", "done", "x", "1=1", (), {})

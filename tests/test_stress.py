"""The board under load: many workers at once, worker processes, and a run killed at arbitrary
moments and resumed. The races are otherwise tested one forced interleaving at a time."""

import os
import signal
import subprocess
import sys
import time

import pytest

from maid.binary import Binary
from maid.cli import main as cli
from maid.coordinator import Coordinator
from maid.db import connect, get_meta

TARGET = "/usr/bin/sort"  # big enough (over a hundred functions) that a kill lands mid-run


def consistent(db: str) -> None:
    """What must hold of any finished board, however its workers interleaved."""
    con = connect(db)
    dup = con.execute(
        "SELECT task_id, json_extract(body, '$.claim.claim') AS text, COUNT(*) AS n FROM thread th JOIN tasks t "
        "ON t.id = th.task_id WHERE th.kind = 'claim' AND json_extract(th.body, '$.attempt') = t.attempts "
        "GROUP BY 1, 2 HAVING n > 1").fetchall()
    assert not dup, [tuple(r) for r in dup[:3]]  # two workers' posts merged into one attempt
    for r in con.execute("SELECT id, attempts FROM tasks WHERE state = 'done'").fetchall():
        ok = con.execute("SELECT COUNT(*) FROM thread WHERE task_id = ? AND kind = 'review' AND "
                         "json_extract(body, '$.approved') = 1 AND json_extract(body, '$.attempt') = ?",
                         (r["id"], r["attempts"])).fetchone()[0]
        assert ok == 1, (r["id"], ok)  # one approval per finished attempt
        subs = con.execute("SELECT COUNT(*) FROM thread WHERE task_id = ? AND kind = 'evidence' AND "
                           "json_extract(body, '$.attempt') = ?", (r["id"], r["attempts"])).fetchone()[0]
        assert subs == 1, (r["id"], subs)  # one worker's evidence post
    held = con.execute("SELECT COUNT(*) FROM tasks WHERE state IN ('in_progress', 'review')").fetchone()[0]
    assert held == 0


def test_many_workers_on_one_board(elf_pair, tmp_path):
    db = str(tmp_path / "many.db")
    c = Coordinator(db, Binary(elf_pair[1]), __import__("maid.heuristic", fromlist=["x"]).HeuristicModel(),
                    {"triage": 2, "disasm": 3, "strings": 2, "function": 8, "verify": 6}, lease=30, log=lambda *_: None,
                    timeout=120)
    res = c.run()
    assert res.status == "complete", res
    assert not [e for w in res.workers.values() for e in w.get("errors", [])]
    consistent(db)


def test_worker_processes_and_threads_share_the_board(elf_pair, tmp_path):
    out = tmp_path / "o"
    assert cli(["run", elf_pair[1], "--out", str(out), "--quiet", "--procs", "3", "--workers", "function=3,verify=4",
                "--timeout", "180"]) == 0
    consistent(str(out / "maid.db"))


@pytest.mark.skipif(not os.path.exists(TARGET), reason=f"{TARGET} not installed")
@pytest.mark.parametrize("delays", [(0.6, 1.4), (1.0, 0.5, 0.9), (2.0,)])
def test_killed_at_arbitrary_moments_then_resumed(tmp_path, delays):
    """SIGKILL, not Ctrl-C: nothing gets to clean up. Each resume must take the board as it lies."""
    db, out = str(tmp_path / "k.db"), str(tmp_path / "o")
    base = [sys.executable, "-m", "maid", "run", TARGET, "--db", db, "--out", out, "--quiet", "--timeout", "240"]
    for k, delay in enumerate(delays):
        p = subprocess.Popen(base + (["--resume"] if k else []), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(delay)
        p.send_signal(signal.SIGKILL)
        p.wait(30)
    done = subprocess.run(base + ["--resume"], capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr[-800:]
    assert get_meta(connect(db), "status") == "complete"
    consistent(db)

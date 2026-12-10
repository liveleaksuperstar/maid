"""Graceful recovery: a model server that dies or restarts, a worker that crashes, a run that is
killed and resumed. Finished work is never lost and an outage never costs a task an attempt."""

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from maid.binary import Binary
from maid.board import Board
from maid.cli import main as cli
from maid.coordinator import Coordinator
from maid.db import connect, get_meta
from maid.llm import FallbackModel, ModelUnavailable, OpenAICompatModel

DONE = {"claims": [], "next": "done"}


class Switchable:
    """A model whose server can be taken down and brought back."""
    name = "switchable"

    def __init__(self, up=True):
        self.up = up
        self.calls = 0
        self.refused = 0

    def act(self, messages, schema, ctx):
        self.calls += 1
        if not self.up:
            self.refused += 1
            raise ModelUnavailable("connection refused")
        return DONE

    def judge(self, claim, evidence):
        if not self.up:
            raise ModelUnavailable("connection refused")
        return None


def states(con):
    return dict(con.execute("SELECT state, COUNT(*) FROM tasks GROUP BY state").fetchall())


def test_server_down_then_back_loses_nothing(elf_pair, tmp_path):
    m = Switchable(up=False)
    threading.Timer(1.5, lambda: setattr(m, "up", True)).start()  # the server is restarted
    c = Coordinator(str(tmp_path / "r.db"), Binary(elf_pair[1]), m, log=lambda *_: None, timeout=120,
                    model_wait=60)
    res = c.run()
    assert res.status == "complete", res
    assert m.refused > 0 and "blocked" not in states(c.con)
    degraded = c.con.execute("SELECT COUNT(*) FROM thread WHERE body LIKE '%\"degraded\"%'").fetchone()[0]
    assert degraded == 0  # it came back in time: every task got the model
    worst = c.con.execute("SELECT MAX(attempts) FROM tasks").fetchone()[0]
    assert worst == 1  # being given back during the outage cost no attempts


def test_server_gone_for_good_finishes_degraded(elf_pair, tmp_path):
    m = Switchable(up=False)
    c = Coordinator(str(tmp_path / "d.db"), Binary(elf_pair[1]), m, log=lambda *_: None, timeout=120,
                    model_wait=0.5)
    res = c.run()
    assert res.status == "complete", res  # the rules still write every fact
    degraded = c.con.execute("SELECT COUNT(*) FROM thread WHERE body LIKE '%\"degraded\"%'").fetchone()[0]
    assert degraded > 0
    assert m.calls < 40  # degraded: the model is probed now and then, not retried for every task
    # the run records that the model never answered, so `maid run` can exit 3 instead of 0 (a 9B
    # held-out job once "completed" three programs with no server and gave zero claims)
    assert c.outage.answers == 0 and c.outage.rules_only > 0
    assert get_meta(c.con, "model_answers") == "0" and int(get_meta(c.con, "rules_only_tasks")) > 0


def test_crashing_worker_gives_its_task_back(elf_pair, tmp_path):
    class Crashy(Switchable):
        def act(self, messages, schema, ctx):
            self.calls += 1
            if self.calls == 2:
                raise RuntimeError("worker bug")
            return DONE

    c = Coordinator(str(tmp_path / "c.db"), Binary(elf_pair[1]), Crashy(), log=lambda *_: None, timeout=120)
    res = c.run()
    assert res.status == "complete", res
    assert c.con.execute("SELECT COUNT(*) FROM thread WHERE kind = 'error'").fetchone()[0] >= 1


def test_resume_takes_back_a_dead_runs_claims_at_once(elf_pair, tmp_path):
    db = str(tmp_path / "k.db")
    assert cli(["run", elf_pair[1], "--db", db, "--out", str(tmp_path / "o1"), "--quiet"]) == 0
    con = connect(db)
    done_before = states(con)["done"]
    # the process was killed holding work: a claimed task with an hour-long lease, a review in progress
    con.execute("UPDATE tasks SET state='in_progress', owner='ghost', lease_until=?, attempts=1 WHERE id ="
                " (SELECT MAX(id) FROM tasks WHERE kind='func')", (time.time() + 3600,))
    con.commit()
    t0 = time.time()
    rc = cli(["run", elf_pair[1], "--db", db, "--out", str(tmp_path / "o2"), "--quiet", "--resume", "--timeout", "60"])
    assert rc == 0 and time.time() - t0 < 30  # no waiting for the hour-long lease
    assert states(con)["done"] == done_before and "in_progress" not in states(con)


def test_resume_refuses_another_binarys_board(elf_pair, tmp_path):
    db = str(tmp_path / "x.db")
    cli(["run", elf_pair[1], "--db", db, "--out", str(tmp_path / "o"), "--quiet"])
    assert cli(["run", elf_pair[0], "--db", db, "--out", str(tmp_path / "o"), "--quiet", "--resume"]) == 2


def test_blocked_tasks_can_be_retried(tmp_path):
    con = connect(str(tmp_path / "b.db"))
    b = Board(con)
    tid = b.add("func", "0x10", 0x10, 0x20)
    con.execute("UPDATE tasks SET state='blocked', attempts=3 WHERE id=?", (tid,))
    con.commit()
    assert b.recover()["blocked"] == 0
    assert b.recover(retry_blocked=True)["blocked"] == 1
    assert b.tasks(state="backlog")[0]["attempts"] == 0


def test_a_retried_dependency_is_waited_on_again(tmp_path):
    """Codex on PR 5: after --retry-blocked, a module ran at once on the deps it had released."""
    con = connect(str(tmp_path / "d.db"))
    b = Board(con)
    f1, f2 = b.add("func", "0x10", 0x10, 0x20), b.add("func", "0x20", 0x20, 0x30)
    mod = b.add("module", "m", payload={"members": [f1, f2]}, deps=[f1, f2])
    con.execute("UPDATE tasks SET state='blocked' WHERE id=?", (f1,))
    con.commit()
    assert b.release_blocked_deps() == [(mod, [f1])]
    b.recover(retry_blocked=True)
    deps = {r[0] for r in con.execute("SELECT dep_id FROM task_deps WHERE task_id=?", (mod,))}
    assert deps == {f1, f2} and "missing" not in b.get(mod)["payload"]


def _server(responses):
    """An HTTP server answering with the given (status, body) pairs in turn, then the last forever."""
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            status, body = responses.pop(0) if len(responses) > 1 else responses[0]
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


OK = (200, {"choices": [{"message": {"content": json.dumps(DONE)}, "finish_reason": "stop"}]})


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_loading_server_is_retried():
    srv = _server([(503, {"error": "loading model"}), (503, {"error": "loading model"}), OK])
    try:
        m = OpenAICompatModel(f"http://127.0.0.1:{srv.server_port}/v1", "x")
        m.retry_delays = (0.01, 0.01, 0.01)
        assert m.act([{"role": "user", "content": "hi"}], {"type": "object"}) == DONE
    finally:
        srv.shutdown()


def test_unreachable_server_is_unavailable_not_a_bad_reply():
    m = OpenAICompatModel(f"http://127.0.0.1:{_closed_port()}/v1", "x")
    m.retry_delays = (0.01,)
    try:
        m.act([], {"type": "object"})
        raise AssertionError("expected ModelUnavailable")
    except ModelUnavailable:
        pass
    try:
        m.judge({"claim": "c"}, ["e"])  # a judge that cannot be reached gives no verdict, not "no opinion"
        raise AssertionError("expected ModelUnavailable")
    except ModelUnavailable:
        pass


def test_fallback_answers_while_the_primary_is_down():
    srv = _server([OK])
    try:
        primary = OpenAICompatModel(f"http://127.0.0.1:{_closed_port()}/v1", "big")
        primary.retry_delays = ()
        fallback = OpenAICompatModel(f"http://127.0.0.1:{srv.server_port}/v1", "small")
        fm = FallbackModel([primary, fallback], cooldown=60)
        assert fm.act([], {"type": "object"}) == DONE and fm.last == fallback.name
        assert 0 in fm.down  # the primary is skipped for a while, then tried again
    finally:
        srv.shutdown()


def test_a_sleeping_laptop_does_not_cost_attempts(tmp_path):
    """R2: leases are pushed back by the gap, and a lease that expires under a live worker gives
    the attempt back."""
    b = Board(connect(str(tmp_path / "s.db")))
    tid = b.add("func", "f", 0x1000, 0x1010)
    t = b.claim(["func"], "w1", lease=60)
    assert t["id"] == tid and t["attempts"] == 1
    later = time.time() + 3600  # an hour asleep
    b.extend_leases(3600)
    assert b.reap(now=later - 10) == 0  # extended: nothing expired
    assert b.reap(now=later + 120, alive={"w1"}) == 1
    t = b.get(tid)
    assert t["state"] == "backlog" and t["attempts"] == 0


def test_a_failing_enrichment_does_not_end_the_run(elf_pair, tmp_path, monkeypatch):
    """R3: an exception in one post-sweep step is logged on the board; the run still completes."""
    from maid import coordinator
    from maid.heuristic import HeuristicModel

    def boom(binary):
        raise RuntimeError("data scan broke")
    monkeypatch.setattr(coordinator, "data_objects", boom)
    c = Coordinator(str(tmp_path / "r3.db"), Binary(elf_pair[0]), HeuristicModel(), log=lambda *_: None, timeout=120)
    res = c.run()
    assert res.status == "complete"
    notes = [json.loads(r[0])["text"] for r in c.con.execute("SELECT body FROM thread WHERE kind = 'comment' "
                                                              "AND author = 'coordinator'")]
    assert any("data objects skipped after an error: RuntimeError" in n for n in notes)


def test_procs_run_function_tasks_in_worker_processes(elf_pair, tmp_path):
    """R5: `maid run --procs 2 --workers function=0` leaves every function task to two processes."""
    out = tmp_path / "out"
    assert cli(["run", elf_pair[1], "--out", str(out), "--quiet", "--procs", "2", "--workers", "function=0",
                "--timeout", "240"]) == 0
    con = connect(str(out / "maid.db"))
    from maid.db import get_meta
    assert get_meta(con, "status") == "complete"
    authors = {r[0] for r in con.execute(
        "SELECT DISTINCT t.author FROM thread t JOIN tasks k ON k.id = t.task_id "
        "WHERE k.kind = 'func' AND t.kind = 'claim'")}
    assert authors and authors <= {"function-p1", "function-p2"}, authors


def test_procs_refuse_a_remote_model():
    """A worker process cannot ask the terminal for the remote-endpoint grant, so none is started."""
    import argparse

    import pytest

    from maid.cli import _procs
    a = argparse.Namespace(procs=1, model="openai", endpoint="http://192.0.2.1:8080/v1", judge_endpoint=None,
                           fallback_endpoint=None, binary="b", max_memory=4.0, strict=False)
    with pytest.raises(ValueError, match="local model servers"):
        _procs(a, "x.db")
    a.model, a.judge_endpoint = "heuristic", "http://192.0.2.2:8080/v1"  # a remote judge with rules as author
    with pytest.raises(ValueError, match="local model servers"):
        _procs(a, "x.db")
    a.model, a.judge_endpoint, a.endpoint = "openai", None, "http://127.0.0.1:8080/v1"
    argv = _procs(a, "x.db")[0]
    assert argv[argv.index("--endpoint") + 1] == a.endpoint and argv[-2:] == ["--name", "function-p1"]


def test_a_worker_refuses_a_board_for_another_file(elf_pair, tmp_path):
    out = tmp_path / "out"
    assert cli(["run", elf_pair[1], "--out", str(out), "--quiet", "--timeout", "120"]) == 0
    assert cli(["worker", "--db", str(out / "maid.db"), "--binary", elf_pair[0], "--role", "function"]) == 2


def test_run_whose_model_never_answered_exits_3(elf_pair, tmp_path, capsys):
    with socket.socket() as s:  # a port nothing listens on
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    rc = cli(["run", elf_pair[1], "--out", str(tmp_path / "o"), "--quiet", "--model", "openai",
              "--endpoint", f"http://127.0.0.1:{port}/v1", "--skip-model-check", "--model-wait", "0.5",
              "--timeout", "120"])
    assert rc == 3
    assert "model never answered" in capsys.readouterr().err

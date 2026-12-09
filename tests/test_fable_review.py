"""Fixes from the second independent review (docs/DECISIONS.md, "Second review fixes"). Each test is
the review's probe for one item, turned into an assertion."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest
import requests

from conftest import CC, HERE
from maid import llm
from maid.binary import Binary
from maid.claimcheck import Checker, sleep_matches
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.inventory import inventory
from maid.tools import Tools
from maid.validator import Validator
from maid.verify import combine, review


@pytest.fixture(scope="module")
def probe_bin(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    out = str(tmp_path_factory.mktemp("probe") / "probe")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", out, os.path.join(HERE, "fixtures", "review_probe.c")],
                   check=True)
    return out


@pytest.fixture(scope="module")
def probe(probe_bin):
    b = Binary(probe_bin)
    con = connect(":memory:")
    store = EvidenceStore(con, b.sha256)
    tools = Tools(b, store)
    funcs = {i.name: i for i in inventory(b) if i.kind == "func"}
    return b, store, tools, Validator(store, b.known_names()), funcs


def _disasm(tools, f):
    return tools.call("disasm.range", {"start": hex(f.lo), "end": hex(f.hi)})[0]


def _lines(store, ev):
    return [ln for ln in store.get(ev)["text"].splitlines() if ln.startswith("0x")]


# ---------------------------------------------------------------- A2: the judge fails closed

class _Resp:
    is_redirect = False

    def __init__(self, status=200, content=None, finish="stop"):
        self.status_code, self.content, self.finish = status, content, finish

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} Bad Request: the request exceeds the available context size")

    def json(self):
        return {"choices": [{"finish_reason": self.finish, "message": {"content": self.content}}]}


def _judge_with(reply):
    m = llm.OpenAICompatModel("http://127.0.0.1:9/v1")
    m._n_ctx = None  # no server to ask for its context
    sent = []

    def post(url, json=None, **k):
        sent.append(json)
        return reply
    m.session.post = post
    return m, sent


@pytest.mark.parametrize("reply", [_Resp(400), _Resp(200, "I think the claim is fine."),
                                   _Resp(200, '{"verdicts": [', finish="length"),
                                   _Resp(200, '{"verdicts": []}')], ids=["http-400", "prose", "cut-off", "schema"])
def test_judge_without_a_verdict_never_approves_an_unmarked_claim(probe, reply):
    b, store, tools, V, funcs = probe
    f = funcs["tally"]
    ev = _disasm(tools, f)
    line = _lines(store, ev)[1]
    claim = {"claim": "tally adds up the integers of an array.", "kind": "behavior", "confidence": "high",
             "cites": [{"ev": ev, "addr": line.split(":")[0], "quote": line.split(":", 1)[1].split(";")[0].strip()}]}
    task = {"id": 7, "kind": "func", "lo": f.lo, "hi": f.hi, "attempts": 1, "payload": {}}
    thread = [{"kind": "evidence", "body": {"attempt": 1, "ev": [ev]}},
              {"kind": "claim", "body": {"attempt": 1, "claim": claim, "by": "model"}}]
    m, sent = _judge_with(reply)
    ok, reasons, kept, disputed = review(task, thread, store, V, m, "interpretive", None)
    assert all(c.get("judge") == "unjudged" and c["judge_reason"].startswith("no verdict") for c in kept)
    assert len(sent) >= 2  # asked again (with less evidence) before giving up
    from maid.status import of_task
    assert of_task({"state": "done", "claims": kept}) == "accounted for"


def test_judge_evidence_is_sized_from_the_server_context():
    m = llm.OpenAICompatModel("http://127.0.0.1:9/v1")
    m._n_ctx = 8192
    assert m.judge_chars(48 + 150 * 4, 400) < 16000
    m._n_ctx = 65536
    assert m.judge_chars(48, 100) == llm.JUDGE_EVIDENCE_CHARS
    m._n_ctx = 512
    assert m.judge_chars(48, 100) == llm.MIN_JUDGE_CHARS


def test_votes_no_answer_never_turns_a_dispute_into_support():
    assert combine(False, None) is False and combine(None, False) is False
    assert combine(None, None) is None
    assert combine(True, False) is True and combine(None, True) is True


# ---------------------------------------------------------------- A5: sleep units

def test_sleep_units_are_converted_not_matched_bare(probe):
    b, *_, funcs = probe
    ck = Checker(b)

    def res(name, text):
        g = funcs[name]
        return ck.check({"claim": text}, {"id": 1, "kind": "func", "lo": g.lo, "hi": g.hi,
                                          "payload": {"name": name}}).result
    assert res("nap", "nap sleeps for 5 seconds.") == "refuted"
    assert res("nap", "nap sleeps for 5 ms.") == "refuted"
    assert res("nap", "nap sleeps for 5 microseconds.") == "proved"
    assert res("doze", "doze sleeps for 5 seconds.") == "proved"
    assert res("doze", "doze sleeps for 5 ms.") == "refuted"
    assert res("doze", "doze sleeps for 5000 milliseconds.") == "proved"


@pytest.mark.parametrize("n,unit,arg,per,want", [
    (5, "seconds", 5, 1_000_000, False), (5, "us", 5, 1_000_000, True), (5, "", 5, 1_000_000, True),
    (5, "seconds", 5, 1000, False), (5, "ms", 5, 1000, True), (5, "seconds", 5000, 1000, True),
    (2, "minutes", 120, 1, True), (2, "minutes", 2, 1, False), (1, "hour", 3600000, 1000, True),
    (5, "s", 5, 1, True), (500, "milliseconds", 500000, 1_000_000, True)])
def test_sleep_matches_each_callee_and_unit(n, unit, arg, per, want):
    # sleep counts seconds, usleep microseconds, Sleep/SleepEx milliseconds
    assert sleep_matches(n, unit, arg, per) is want


# ---------------------------------------------------------------- R1, R2: recovery

def test_a_review_that_keeps_raising_blocks_its_task(probe_bin, tmp_path, monkeypatch):
    import maid.worker as W
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    from maid.report import collect, markdown
    real = W.review

    def bad(task, *a, **k):
        if task["kind"] == "strings":
            raise ValueError("bug in review for this task")
        return real(task, *a, **k)
    monkeypatch.setattr(W, "review", bad)
    db = str(tmp_path / "m.db")
    res = Coordinator(db, Binary(probe_bin), HeuristicModel(), lease=2.0, timeout=60, log=lambda *a: None).run()
    assert res.status == "stalled"
    con = connect(db)
    row = con.execute("SELECT id, state FROM tasks WHERE kind='strings'").fetchone()
    assert row["state"] == "blocked"
    errors = con.execute("SELECT COUNT(*) FROM thread WHERE task_id=? AND kind='error'", (row["id"],)).fetchone()[0]
    assert errors == W.REVIEW_FAILURES
    md = markdown(collect(con))
    assert "review failed 2 times" in md and "bug in review for this task" in md


def test_dead_verifiers_are_restarted_then_the_run_stops_stalled(probe_bin, tmp_path, monkeypatch):
    import sqlite3
    import time
    from maid.board import Board
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel

    def bad(self, reviewer, lease):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(Board, "claim_review", bad)
    db = str(tmp_path / "m.db")
    logs = []
    c = Coordinator(db, Binary(probe_bin), HeuristicModel(), lease=2.0, timeout=120, log=logs.append)
    t = time.time()
    res = c.run()
    assert res.status == "stalled" and time.time() - t < 60
    assert "no verify worker is alive" in c.stall_reason and "database is locked" in c.stall_reason
    assert any("restarted (1/" in m for m in logs)
    from maid.db import get_meta
    assert "no verify worker" in get_meta(connect(db), "stall_reason")


# ---------------------------------------------------------------- R3: a model that never answers

def test_run_stops_at_once_when_the_model_server_does_not_answer(probe_bin, tmp_path, capsys):
    from maid.cli import main
    rc = main(["run", probe_bin, "--model", "openai", "--endpoint", "http://127.0.0.1:9/v1",
               "--out", str(tmp_path / "o")])
    assert rc == 2 and "did not answer" in capsys.readouterr().err
    assert not (tmp_path / "o" / "maid.db").exists()


def test_report_header_says_when_tasks_ran_without_the_model(probe_bin, tmp_path):
    from maid.report import _model_lines
    data = {"tasks": [
        {"state": "done", "kind": "func", "claims": [], "degraded": ["model unavailable"]},
        {"state": "done", "kind": "func", "claims": [{"claim": "x", "judge": "unjudged"}], "degraded": []},
        {"state": "done", "kind": "strings", "claims": [], "degraded": []}]}
    lines = "\n".join(_model_lines(data))
    assert "1 of 2 tasks done without the model" in lines and "1 claim unjudged" in lines


def test_marks_from_review_reach_the_report_and_the_grades(probe_bin, tmp_path):
    """The symbolic check's "proved" and the unjudged mark are set in review, after the claim was
    posted; the approved review carries them, or no real run could ever grade a function verified."""
    import json
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    from maid.report import collect, markdown
    from maid.verify import marks
    db = str(tmp_path / "m.db")
    Coordinator(db, Binary(probe_bin), HeuristicModel(), timeout=120, log=lambda *a: None).run()
    con = connect(db)
    row = con.execute("SELECT id, attempts FROM tasks WHERE kind='func' AND state='done' LIMIT 1").fetchone()
    claim = {"claim": "It sleeps for 5 seconds.", "kind": "behavior", "confidence": "medium", "cites": []}
    con.execute("INSERT INTO thread(task_id, author, kind, body, ts) VALUES(?, 'model', 'claim', ?, 0)",
                (row["id"], json.dumps({"attempt": row["attempts"], "by": "model", "claim": claim})))
    review_body = {"attempt": row["attempts"], "approved": True, "notes": [], "judge": "off",
                   "marks": marks([dict(claim, check={"by": "symbolic", "result": "proved", "ev": "x"})])}
    con.execute("INSERT INTO thread(task_id, author, kind, body, ts) VALUES(?, 'verify-9', 'review', ?, 1)",
                (row["id"], json.dumps(review_body)))
    data = collect(con)
    assert data["knowledge"]["functions"]["verified"] == 1
    assert "verified by symbolic execution" in markdown(data)
    review_body["marks"] = marks([dict(claim, judge="unjudged", judge_reason="no verdict: 400")])
    con.execute("UPDATE thread SET body=? WHERE author='verify-9'", (json.dumps(review_body),))
    data = collect(con)
    assert data["knowledge"]["functions"]["verified"] == 0 and data["knowledge"]["functions"]["interpreted"] == 0
    assert "1 claim unjudged" in markdown(data)

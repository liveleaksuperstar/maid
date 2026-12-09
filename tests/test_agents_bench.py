"""Single agent against multi-agent: inference cost is counted, and the two runs compare."""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

from maid.cli import main as cli
from maid.coordinator import record_usage
from maid.db import connect, get_meta, tx
from maid.llm import FallbackModel, OpenAICompatModel, merge_usage, usage_of
from maid.roles import ROLES, SINGLE_AGENT


def _server(reply):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            data = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_usage_is_counted_per_purpose():
    reply = {"choices": [{"message": {"content": json.dumps({"verdicts": [{"reason": "r", "line": "l",
                                                                           "supported": True}]})},
                          "finish_reason": "stop"}],
             "usage": {"prompt_tokens": 100, "completion_tokens": 7}}
    srv = _server(reply)
    try:
        m = OpenAICompatModel(f"http://127.0.0.1:{srv.server_port}/v1", "x")
        m.act([], {"type": "object"}, SimpleNamespace(task={"kind": "func"}))
        m.act([], {"type": "object"}, SimpleNamespace(task={"kind": "module"}))
        m.act([], {"type": "object"})
        m.critique([], {"type": "object"})
        m.judge_explained([{"claim": "c", "cites": []}], ["e"])
        u = usage_of(m)
        assert u["author"]["calls"] == 2 and u["author"]["prompt_tokens"] == 200 and u["author"]["completion_tokens"] == 14
        assert u["summary"]["calls"] == u["critic"]["calls"] == u["judge"]["calls"] == 1
        assert all(v["seconds"] >= 0 for v in u.values())
        both = usage_of(FallbackModel([m, m]))  # a fallback pair reports what each server answered
        assert both["author"]["calls"] == 4
    finally:
        srv.shutdown()
    assert usage_of(None) == {} and usage_of(object()) == {}


def test_a_server_without_usage_still_counts_calls():
    srv = _server({"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]})
    try:
        m = OpenAICompatModel(f"http://127.0.0.1:{srv.server_port}/v1", "x")
        m.act([], {"type": "object"})
        assert usage_of(m)["author"] == {"calls": 1, "prompt_tokens": 0, "completion_tokens": 0,
                                         "seconds": usage_of(m)["author"]["seconds"]}
    finally:
        srv.shutdown()


def test_usage_adds_up_across_processes_and_resumes(tmp_path):
    con = connect(str(tmp_path / "u.db"))
    part = {"author": {"calls": 2, "prompt_tokens": 10, "completion_tokens": 1, "seconds": 0.5}}
    with tx(con):
        record_usage(con, {"author": part, "judge": {}})
    with tx(con):
        record_usage(con, {"author": part})
    assert json.loads(get_meta(con, "usage")) == {"author": merge_usage(part, part)}
    assert merge_usage(part, part)["author"]["calls"] == 4


def test_single_agent_does_every_task_alone(elf_pair, tmp_path):
    assert set(ROLES["solo"]) == {k for r in ("triage", "disasm", "strings", "function") for k in ROLES[r]}
    out = tmp_path / "one"
    assert cli(["run", elf_pair[1], "--out", str(out), "--quiet", "--agents", "single", "--timeout", "120"]) == 0
    con = connect(str(out / "maid.db"))
    assert get_meta(con, "agents") == "single" and get_meta(con, "status") == "complete"
    authors = {r[0] for r in con.execute("SELECT DISTINCT author FROM thread WHERE kind = 'claim'")}
    assert authors == {"solo-1"}, authors
    assert cli(["run", elf_pair[1], "--out", str(tmp_path / "x"), "--agents", "single", "--workers", "function=2"]) == 2
    assert SINGLE_AGENT["solo"] == 1 and sum(SINGLE_AGENT.values()) == 2


def test_compare_agents_writes_both_runs_and_a_table(elf_pair, tmp_path, capsys):
    out = tmp_path / "cmp"
    assert cli(["compare-agents", elf_pair[1], elf_pair[0], "--out", str(out), "--timeout", "120"]) == 0
    for cfg in ("single", "multi"):
        assert (out / cfg / "maid.db").exists() and (out / cfg / "claims.jsonl").exists()
    res = json.load(open(out / "agents.json"))
    assert res["single"]["agents"] == "single" and res["multi"]["agents"] == "multi"
    assert res["multi"]["structure"]["boundary_recall"] > 0.9
    # grade a sheet by hand and rebuild the table without running again
    rows = [{"n": k, "task": 1, "claim": {"claim": f"c{k}", "kind": "behavior", "cites": []},
             "kept": k != 3, "struck_by": None if k != 3 else "judge", "true": k != 2, "why": ""} for k in range(1, 5)]
    with open(out / "multi" / "claims.jsonl", "w") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)
    capsys.readouterr()
    assert cli(["compare-agents", elf_pair[1], elf_pair[0], "--out", str(out), "--table"]) == 0
    md = capsys.readouterr().out
    assert "| kept claims true | - | 2/3 (67%) |" in md, md
    assert "| true claims struck | 0/0 | 1/3 |" in md
    assert os.path.exists(out / "agents.md")

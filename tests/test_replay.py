"""A recorded run replayed through the pipeline with no model server (replaymodel.py).

A scripted HTTP server stands in for the model while the run is recorded with --record-dir; the same
file is then run again with --replay-dir and nothing listening. The second run must make the same
requests and end with the same claims, kept and struck: prompts, the repair turn, review and the
judge's verdicts, end to end."""

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from maid.cli import main as cli
from maid.db import connect
from maid.replaymodel import ReplayModel

LINE = re.compile(r"^(0x[0-9a-f]+): (\w[^;\n]*?)\s*(?:;.*)?$", re.M)


def _scripted():
    """A stand-in model: for a function it writes two hypotheses quoting lines it was shown, and as
    judge it supports the first and disputes the one that says "certainly"."""
    seen = {"author": 0, "judge": 0}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            schema = body["response_format"]["json_schema"]["schema"]
            user = body["messages"][-1]["content"]
            if "verdicts" in schema.get("properties", {}):
                seen["judge"] += 1
                n = schema["properties"]["verdicts"]["minItems"]
                claims = re.findall(r"^\d+\. (.*)$", user, re.M)[:n]
                out = {"verdicts": [{"reason": "read", "line": "", "supported": "certainly" not in c} for c in claims]
                       + [{"reason": "", "line": "", "supported": True}] * (n - len(claims))}
            else:
                seen["author"] += 1
                out = {"claims": [], "next": "done"}
                m = re.search(r"\[(ev:[0-9a-f]+)\] disasm\.range[^\n]*\n((?:.*\n){1,40})", user)
                rows = LINE.findall(m.group(2)) if m else []
                if len(rows) >= 2 and "hypothesis" in json.dumps(schema):
                    (a1, t1), (a2, t2) = rows[0], rows[-1]
                    out["claims"] = [
                        {"claim": f"The code at {a1} starts a sequence that runs in order.", "kind": "hypothesis",
                         "confidence": "low", "cites": [{"ev": m.group(1), "addr": a1, "quote": f"{a1}: {t1}"},
                                                        {"ev": m.group(1), "addr": a2, "quote": f"{a2}: {t2}"}]},
                        {"claim": f"The sequence shown certainly ends at {a2}.", "kind": "hypothesis",
                         "confidence": "low", "cites": [{"ev": m.group(1), "addr": a2, "quote": f"{a2}: {t2}"},
                                                        {"ev": m.group(1), "addr": a1, "quote": f"{a1}: {t1}"}]}]
            data = json.dumps({"choices": [{"message": {"content": json.dumps(out)}, "finish_reason": "stop"}],
                               "usage": {"prompt_tokens": 1, "completion_tokens": 1}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, seen


def _model_claims(db):
    con = connect(db)
    rows = con.execute(
        "SELECT t.kind, t.key, th.kind AS what, json_extract(th.body, '$.claim.claim') AS text FROM thread th "
        "JOIN tasks t ON t.id = th.task_id WHERE th.kind IN ('claim', 'disputed') "
        "AND (th.kind = 'disputed' OR json_extract(th.body, '$.by') = 'model')").fetchall()
    return sorted((r["kind"], r["key"], r["what"], r["text"]) for r in rows)


# one worker per role: the order tasks finish in decides which notes a later prompt holds, and a
# replay answers only prompts it has seen
ORDER = ["--workers", "triage=1,disasm=1,strings=1,function=1,verify=1", "--critic", "off", "--judge", "interpretive",
         "--quiet", "--timeout", "300"]


def test_a_recorded_run_replays_to_the_same_claims(elf_pair, tmp_path, monkeypatch):
    srv, seen = _scripted()
    rec = tmp_path / "rec"
    try:
        assert cli(["run", elf_pair[1], "--db", str(tmp_path / "a.db"), "--out", str(tmp_path / "a"), "--model",
                    "openai", "--endpoint", f"http://127.0.0.1:{srv.server_port}/v1", "--record-dir", str(rec), *ORDER]) == 0
    finally:
        srv.shutdown()
    monkeypatch.delenv("MAID_RECORD_DIR", raising=False)
    live = _model_claims(str(tmp_path / "a.db"))
    assert seen["author"] > 5 and seen["judge"] > 0
    assert any(w == "claim" for _, _, w, _ in live) and any(w == "disputed" for _, _, w, _ in live)
    # the server is gone: every answer now comes from the recording
    assert cli(["run", elf_pair[1], "--db", str(tmp_path / "b.db"), "--out", str(tmp_path / "b"),
                "--replay-dir", str(rec), *ORDER]) == 0
    assert _model_claims(str(tmp_path / "b.db")) == live


def test_a_request_outside_the_recording_is_a_miss_not_an_answer(tmp_path):
    (tmp_path / "1.jsonl").write_text(json.dumps({"kind": "act", "messages": [{"role": "user", "content": "a"}],
                                                  "schema": {}, "reply": {"claims": [], "next": "done"}}) + "\n")
    m = ReplayModel(str(tmp_path))
    schema = {"type": "object"}
    assert m.act([{"role": "user", "content": "a"}], schema) == {"claims": [], "next": "done"}
    from maid.llm import ModelError
    with pytest.raises(ModelError):
        m.act([{"role": "user", "content": "b"}], schema)
    assert (m.exact, m.by_task, m.misses) == (1, 0, 1)
    with pytest.raises(ValueError):
        ReplayModel(str(tmp_path / "empty"))

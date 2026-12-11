"""The small-model sizes as settings (limits.py), the judge-self switch, and servers other than
llama-server (docs/DECISIONS.md, "Size limits as settings")."""

from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from maid import chunks, limits
from maid.binary import Binary
from maid.cli import _same_judge
from maid.cli import main as cli
from maid.db import connect, get_meta, set_meta, tx
from maid.limits import Limits
from maid.llm import JUDGE_EVIDENCE_CHARS, ModelError, OpenAICompatModel
from test_chunks_libcode import _handle, long_bin  # noqa: F401 - the fixture

DONE = {"claims": [], "next": "done"}


# ---------------------------------------------------------------- the settings themselves

def test_the_defaults_are_the_old_constants():
    from maid.agent import PROMPT_BUDGET_CHARS

    d = Limits()
    assert (d.prompt_chars, d.claims, d.part_insns, d.judge_chars) == (
        PROMPT_BUDGET_CHARS, 4, chunks.PART, JUDGE_EVIDENCE_CHARS)
    assert d.long_insns == chunks.LONG and d.reply_tokens == 2048 and d.default
    assert d.problem() is None and all(p.problem() is None for p in limits.PRESETS.values())
    assert not limits.PRESETS["large"].default


def test_a_part_the_prompt_cannot_show_whole_is_refused():
    # review C1: a part shown in part was graded as read; a bigger part needs the prompt that holds it
    with pytest.raises(ValueError, match="shown whole"):
        limits.resolve(None, part_insns=1024)
    assert limits.resolve(None, part_insns=1024, prompt_chars=128000).part_insns == 1024
    with pytest.raises(ValueError, match="claims"):
        limits.resolve(None, claims=0)
    with pytest.raises(ValueError):
        limits.resolve("huge")


def test_options_go_over_the_preset_over_the_stored_run():
    stored = limits.PRESETS["large"]
    assert limits.resolve(None, stored) == stored  # a resumed run keeps what it started with
    assert limits.resolve(None, stored, claims=6).claims == 6
    assert limits.resolve("small", stored) == Limits()
    assert limits.resolve(None) == Limits()


def test_a_board_without_the_row_or_with_a_bad_one_gets_the_defaults(tmp_path):
    con = connect(str(tmp_path / "m.db"))
    assert limits.load(con) == Limits()
    for bad in ("not json", "[1]", json.dumps({"part_insns": 4096}), json.dumps({"claims": "many"})):
        with tx(con):
            set_meta(con, limits.META, bad)
        assert limits.load(con) == Limits(), bad
    with tx(con):
        set_meta(con, limits.META, limits.dumps(limits.PRESETS["large"]))
    assert limits.load(con) == limits.PRESETS["large"]


# ---------------------------------------------------------------- what reads them

def test_the_part_size_is_a_setting(long_bin):  # noqa: F811
    b = Binary(long_bin)
    f = _handle(b)
    n = sum(1 for i in b.decode(f.lo, f.hi) if not i.pad)
    assert n > chunks.LONG
    assert chunks.plan(b, f.lo, f.hi, part=chunks.PART) == chunks.plan(b, f.lo, f.hi)
    half = chunks.plan(b, f.lo, f.hi, part=64)
    assert len(half) > len(chunks.plan(b, f.lo, f.hi))
    assert half[0][0] == f.lo and half[-1][1] == f.hi and all(a[1] == c[0] for a, c in zip(half, half[1:]))
    assert chunks.plan(b, f.lo, f.hi, part=n) == []  # it fits one part: read whole


def _reader():
    from maid.heuristic import HeuristicModel

    class Reader(HeuristicModel):
        name = "reader"  # any model but the rules: chunking is for prompts
        schemas: list = []

        def act(self, messages, schema, ctx):
            if not getattr(ctx, "heuristic_done", True):
                type(self).schemas.append((ctx.task["kind"], ctx.max_claims, ctx.budget))
            return super().act(messages, schema, ctx)

        def judge(self, claim, evidence):
            return True

    Reader.schemas = []
    return Reader()


def _run(db, binary, lim):
    from maid.coordinator import Coordinator

    con = connect(db)
    with tx(con):
        set_meta(con, limits.META, limits.dumps(lim))
    con.close()
    model = _reader()
    Coordinator(db, Binary(binary), model, timeout=300, critic="off", log=lambda *a: None).run()
    return model


def test_with_large_limits_the_long_function_is_read_whole_in_one_prompt(long_bin, tmp_path):  # noqa: F811
    from maid.report import collect, markdown

    db = str(tmp_path / "large.db")
    b = Binary(long_bin)
    f = _handle(b)
    n = sum(1 for i in b.decode(f.lo, f.hi) if not i.pad)  # 763 with gcc 13; whatever the compiler makes of it
    large = limits.PRESETS["large"]
    if n > large.long_insns:
        large = limits.resolve("large", part_insns=n, prompt_chars=126 * n)
    model = _run(db, long_bin, large)
    con = connect(db)
    assert con.execute("SELECT COUNT(*) FROM tasks WHERE kind='chunk'").fetchone()[0] == 0
    func = con.execute("SELECT id, state FROM tasks WHERE kind='func' AND lo=?", (f.lo,)).fetchone()
    assert func["state"] == "done"
    shown = [json.loads(body)["shown"] for (body,) in con.execute(
        "SELECT body FROM thread WHERE task_id=? AND kind='comment'", (func["id"],)) if '"shown"' in body]
    assert shown and shown[-1] == 1.0, shown  # every instruction of it was in the prompt
    assert model.schemas and all(budget == large.prompt_chars for _, _, budget in model.schemas)
    assert any(n == large.claims for _, n, _ in model.schemas)  # the interpretive step's cap
    data = collect(con)
    assert data["limits"] and str(large.part_insns) in data["limits"]
    assert "Size limits of this run" in markdown(data)


def test_with_the_defaults_nothing_changed(long_bin, tmp_path):  # noqa: F811
    from maid.report import collect, markdown

    db = str(tmp_path / "small.db")
    model = _run(db, long_bin, Limits())
    con = connect(db)
    assert con.execute("SELECT COUNT(*) FROM tasks WHERE kind='chunk'").fetchone()[0] >= 3
    assert all(budget == 16000 for _, _, budget in model.schemas)
    assert {n for _, n, _ in model.schemas} <= {4, 8}
    data = collect(con)
    assert data["limits"] is None and "Size limits" not in markdown(data)


# ---------------------------------------------------------------- the command line

def test_run_stores_the_limits_and_a_resumed_run_keeps_them(elf_pair, tmp_path, capsys):
    out = str(tmp_path / "o")
    assert cli(["run", elf_pair[1], "--out", out, "--limits", "large", "--max-claims", "6"]) == 0
    assert "limits: 96000 characters" in capsys.readouterr().out
    db = out + "/maid.db"
    want = Limits(prompt_chars=96000, claims=6, part_insns=768, judge_chars=96000)
    assert limits.load(connect(db)) == want
    assert cli(["run", elf_pair[1], "--out", out, "--resume", "--quiet"]) == 0
    assert limits.load(connect(db)) == want
    # the parts were planned once: another part size is another run
    assert cli(["run", elf_pair[1], "--out", out, "--resume", "--part-insns", "256", "--quiet"]) == 2
    assert "cannot change on --resume" in capsys.readouterr().err
    assert cli(["run", elf_pair[1], "--out", out, "--resume", "--max-claims", "5", "--quiet"]) == 0
    assert limits.load(connect(db)).claims == 5


def test_a_default_run_stores_the_defaults_and_says_nothing(elf_pair, tmp_path, capsys):
    out = str(tmp_path / "o")
    assert cli(["run", elf_pair[1], "--out", out]) == 0
    text = capsys.readouterr().out
    assert "limits:" not in text and "judge:" not in text
    con = connect(out + "/maid.db")
    assert limits.load(con) == Limits() and get_meta(con, "judge_self") == "no"


def test_limits_that_do_not_fit_stop_the_command(elf_pair, tmp_path, capsys):
    assert cli(["run", elf_pair[1], "--out", str(tmp_path / "o"), "--part-insns", "2048"]) == 2
    assert "shown whole" in capsys.readouterr().err
    assert cli(["run", elf_pair[1], "--out", str(tmp_path / "o"), "--prompt-chars", "10"]) == 2


def test_a_worker_takes_its_limits_from_the_board(elf_pair, tmp_path, capsys):
    out = str(tmp_path / "o")
    assert cli(["run", elf_pair[1], "--out", out, "--quiet"]) == 0
    assert cli(["worker", "--db", out + "/maid.db", "--binary", elf_pair[1], "--role", "function",
                "--max-claims", "9"]) == 2
    assert "from the board" in capsys.readouterr().err


def _args(**kw):
    base = dict(model="openai", provider="local", endpoint="http://127.0.0.1:8080/v1", model_name="m",
                judge=None, strict=False, judge_provider=None, judge_endpoint=None, judge_model_name=None)
    return argparse.Namespace(**{**base, **kw})


def test_which_runs_have_the_writer_as_their_judge():
    assert _same_judge(_args())
    assert _same_judge(_args(judge_model_name="m", judge_provider="local"))
    assert _same_judge(_args(judge_endpoint="http://127.0.0.1:8080/v1/"))
    assert not _same_judge(_args(judge_model_name="other"))
    assert not _same_judge(_args(judge_endpoint="http://127.0.0.1:8081/v1"))
    assert not _same_judge(_args(judge_provider="anthropic"))
    assert not _same_judge(_args(judge="off"))
    assert not _same_judge(_args(model="heuristic"))
    assert not _same_judge(_args(model="heuristic", judge="all", judge_endpoint="http://127.0.0.1:8081/v1"))


def test_judge_self_refuse_stops_before_any_request(elf_pair, tmp_path, capsys):
    port = _server({})  # a server that would count a request
    try:
        base = ["run", elf_pair[1], "--out", str(tmp_path / "o"), "--model", "openai",
                "--endpoint", f"http://127.0.0.1:{port.server_port}/v1", "--judge-self", "refuse"]
        assert cli(base) == 2
        assert "would also judge them" in capsys.readouterr().err
        assert port.seen == []
        assert not (tmp_path / "o" / "maid.db").exists()
    finally:
        port.shutdown()


# ---------------------------------------------------------------- servers other than llama-server

def _server(models: dict, refuse: tuple[str, ...] = (), status: int = 400, props: dict | None = None):
    """An OpenAI-compatible server that has no /props unless given, lists `models`, and answers
    `status` to a chat request that carries a field in `refuse`, naming it."""
    seen: list = []

    class H(BaseHTTPRequestHandler):
        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.endswith("/models"):
                return self._send(200, {"object": "list", "data": [{"id": k, **v} for k, v in models.items()]})
            if self.path.endswith("/props") and props is not None:
                return self._send(200, props)
            self._send(404, {"detail": "Not Found"})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(body)
            bad = [k for k in refuse if k in body]
            if bad:
                return self._send(status, {"error": {"message": f"Unrecognized request argument: {bad[0]}"}})
            self._send(200, {"choices": [{"message": {"content": json.dumps(DONE)}, "finish_reason": "stop"}]})

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    srv.seen = seen
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _model(srv, name="big"):
    m = OpenAICompatModel(f"http://127.0.0.1:{srv.server_port}/v1", name)
    m.retry_delays = ()
    return m


MSG = [{"role": "user", "content": "hi"}]
SCHEMA = {"type": "object"}


@pytest.mark.parametrize("status", [400, 422])
def test_a_field_the_server_refuses_is_left_out_from_then_on(status):
    srv = _server({}, refuse=("cache_prompt", "chat_template_kwargs"), status=status)
    try:
        m = _model(srv)
        assert m.act(MSG, SCHEMA) == DONE
        assert [sorted(k for k in ("cache_prompt", "chat_template_kwargs") if k in b) for b in srv.seen] == [
            ["cache_prompt", "chat_template_kwargs"], ["chat_template_kwargs"], []]
        assert m.act(MSG, SCHEMA) == DONE  # remembered: one request, without them
        assert len(srv.seen) == 4 and "cache_prompt" not in srv.seen[-1]
        assert srv.seen[-1]["response_format"]["type"] == "json_schema" and srv.seen[-1]["seed"] == 1
    finally:
        srv.shutdown()


def test_a_refusal_that_names_no_optional_field_is_still_an_error():
    srv = _server({}, refuse=("messages",))  # e.g. a prompt past the context: dropping fields would not help
    try:
        with pytest.raises(ModelError):
            _model(srv).act(MSG, SCHEMA)
        assert len(srv.seen) == 1
    finally:
        srv.shutdown()


def test_llama_server_still_gets_its_fields():
    srv = _server({})
    try:
        assert _model(srv).act(MSG, SCHEMA) == DONE
        assert srv.seen[0]["cache_prompt"] is True and srv.seen[0]["chat_template_kwargs"] == {"enable_thinking": False}
    finally:
        srv.shutdown()


def test_the_context_is_read_from_the_model_list_when_there_is_no_props():
    srv = _server({"big": {"max_model_len": 262144}, "other": {"max_model_len": 4096}})
    try:
        assert _model(srv).context_tokens() == 262144
        assert _model(srv, "unlisted").context_tokens() is None  # two models, neither is ours: not guessed
    finally:
        srv.shutdown()
    srv = _server({"x": {"max_model_len": 4096}}, props={"default_generation_settings": {"n_ctx": 16384}})
    try:
        assert _model(srv, "x").context_tokens() == 16384  # llama-server's own answer comes first
    finally:
        srv.shutdown()
    srv = _server({"big": {}})
    try:
        assert _model(srv).context_tokens() is None
    finally:
        srv.shutdown()


def test_the_judge_reads_as_much_as_the_run_allows_and_the_context_holds():
    srv = _server({"big": {"max_model_len": 262144}})
    try:
        m = _model(srv)
        assert m.judge_chars(200, 500) == JUDGE_EVIDENCE_CHARS  # the default cap, whatever the context
        m.judge_evidence_chars = 96000
        assert m.judge_chars(200, 500) == 96000
    finally:
        srv.shutdown()
    srv = _server({"big": {"max_model_len": 8192}})
    try:
        m = _model(srv)
        m.judge_evidence_chars = 96000
        assert 2000 <= m.judge_chars(200, 500) < 16000  # a small context still decides
    finally:
        srv.shutdown()


def test_limits_past_the_servers_context_stop_the_run(elf_pair, tmp_path, capsys):
    srv = _server({"big": {"max_model_len": 16384}})
    try:
        rc = cli(["run", elf_pair[1], "--out", str(tmp_path / "o"), "--model", "openai", "--model-name", "big",
                  "--endpoint", f"http://127.0.0.1:{srv.server_port}/v1", "--limits", "large"])
        assert rc == 2
        err = capsys.readouterr().err
        assert "tokens of context" in err and "16384" in err
        assert srv.seen == []
    finally:
        srv.shutdown()


def test_the_reply_has_room_for_the_claims_asked_for(elf_pair, tmp_path):
    from maid.cli import _votes

    lim = Limits(prompt_chars=96000, claims=12, part_insns=128, judge_chars=40000)
    args = argparse.Namespace(_limits=lim)
    m = _votes(OpenAICompatModel("http://127.0.0.1:9/v1", "x"), args)
    assert m.max_tokens == lim.reply_tokens == 6144 and m.judge_evidence_chars == 40000
    m = _votes(OpenAICompatModel("http://127.0.0.1:9/v1", "x"), argparse.Namespace(_limits=Limits()))
    assert m.max_tokens == 2048 and not hasattr(m, "judge_evidence_chars")

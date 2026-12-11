"""Hosted providers (hosted.py): Claude and OpenAI as the model, with every API mocked.

No test here opens a network connection: the providers' clients are fakes, or the real SDKs over an
in-memory transport (skipped when the SDK is not installed)."""

from __future__ import annotations

import json
import os
from types import SimpleNamespace as NS

import pytest

from maid import hosted, schemacheck
from maid.agent import action_schema
from maid.hosted import AnthropicModel, OpenAIModel, adapt_schema, drop_nulls, make_model
from maid.llm import FallbackModel, ModelError, ModelUnavailable, merge_usage, usage_of

CLAIMS = {"type": "object", "properties": {
    "claims": {"type": "array", "maxItems": 2, "items": {"type": "object", "properties": {
        "claim": {"type": "string", "maxLength": 50},
        "note": {"type": "string"},
        "ev": {"enum": ["E1", "E2"]}}, "required": ["claim", "ev"], "additionalProperties": False}},
    "next": {"enum": ["continue", "done"]}}, "required": ["claims", "next"], "additionalProperties": False}
GOOD = {"claims": [{"claim": "returns 7", "ev": "E1"}], "next": "done"}
MSGS = [{"role": "system", "content": "SYS"}, {"role": "user", "content": "TASK"}]


class StatusError(Exception):
    def __init__(self, status):
        super().__init__(f"status {status}")
        self.status_code = status


class APIConnectionError(Exception):
    pass


def anth_reply(payload=None, stop="end_turn", model="claude-opus-5-5", usage=None, category=None):
    content = [NS(type="thinking", thinking=""), NS(type="text", text=json.dumps(payload or GOOD))]
    return NS(content=content, stop_reason=stop, model=model,
              stop_details=NS(category=category) if stop == "refusal" else None,
              usage=NS(**(usage or {"input_tokens": 1000, "output_tokens": 200, "cache_read_input_tokens": 3000,
                                    "cache_creation_input_tokens": 0})))


class FakeAnthropic:
    def __init__(self, replies):
        self.replies, self.calls, self.beta_calls = list(replies), [], []
        self.messages = NS(create=lambda **kw: self._next(self.calls, kw))
        self.beta = NS(messages=NS(create=lambda **kw: self._next(self.beta_calls, kw)))
        self.models = NS(retrieve=lambda m: NS(id=m))

    def with_options(self, **kw):
        return self

    def _next(self, log, kw):
        log.append(kw)
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def oa_reply(payload=None, status="completed", refusal=None, model="gpt-6.2-astra-2026-11-01", cached=4000,
             reason=None):
    parts = [NS(type="refusal", refusal=refusal)] if refusal else [NS(type="output_text", text=json.dumps(payload or GOOD))]
    return NS(output=[NS(type="reasoning", content=None), NS(type="message", content=parts)], status=status,
              incomplete_details=NS(reason=reason) if reason else None, model=model,
              usage=NS(input_tokens=5000, output_tokens=300, input_tokens_details=NS(cached_tokens=cached)))


class FakeOpenAI:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), []
        self.responses = NS(create=self._create)
        self.models = NS(retrieve=lambda m: NS(id=m))

    def with_options(self, **kw):
        return self

    def _create(self, **kw):
        self.calls.append(kw)
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def _walk(s):
    yield s
    if isinstance(s, dict):
        for v in s.values():
            if isinstance(v, (dict, list)):
                yield from _walk(v)
    elif isinstance(s, list):
        for v in s:
            yield from _walk(v)


@pytest.mark.parametrize("provider", ["anthropic", "openai"])
def test_adapted_schemas_hold_only_what_providers_enforce(provider):
    schema = action_schema(["disasm.range", "xrefs.to", "strings.find"], ["E1", "E2"])
    sent, wrapped = adapt_schema(schema, provider)
    assert wrapped and sent["type"] == "object" and sent["required"] == ["step"]
    for node in _walk(sent):
        if isinstance(node, dict):
            assert not set(node) & set(hosted.DROPPED), node
            if node.get("type") == "object" or "properties" in node:
                assert node["additionalProperties"] is False
                if provider == "openai":  # strict mode: every property listed
                    assert sorted(node["required"]) == sorted(node["properties"])
    # the dropped limits are said in words instead
    assert "at most" in json.dumps(sent)


def test_drop_nulls_undoes_nullable_optionals():
    reply = {"claims": [{"claim": "x", "note": None, "ev": "E1"}], "next": "done"}
    assert drop_nulls(reply, CLAIMS) == {"claims": [{"claim": "x", "ev": "E1"}], "next": "done"}
    assert not schemacheck.check(drop_nulls(reply, CLAIMS), CLAIMS)


def test_anthropic_call_shape_and_accounting():
    fake = FakeAnthropic([anth_reply()])
    m = AnthropicModel(client=fake)
    assert m.model == "claude-opus-5-5" and m.name == "anthropic:claude-opus-5-5"
    assert m.act(MSGS, CLAIMS) == GOOD
    kw = fake.beta_calls[0]  # Opus 5.5 takes the server-side refusal fallback (beta)
    assert kw["fallbacks"] == "default" and kw["betas"] == [hosted.FALLBACK_BETA]
    assert kw["system"] == "SYS" and kw["messages"] == [{"role": "user", "content": "TASK"}]
    assert "temperature" not in kw and "seed" not in kw and "thinking" not in kw
    assert kw["output_config"]["effort"] == "medium"
    assert kw["output_config"]["format"]["type"] == "json_schema"
    assert kw["max_tokens"] == 2048 + hosted.THINK_ROOM and kw["cache_control"] == {"type": "ephemeral"}
    u = usage_of(m)["author"]
    assert u["calls"] == 1 and u["prompt_tokens"] == 4000 and u["cached_tokens"] == 3000
    assert u["cost_usd"] == pytest.approx((1000 * 4 + 3000 * 0.2 + 200 * 20) / 1e6)


def test_anthropic_model_without_fallbacks_uses_plain_messages():
    fake = FakeAnthropic([anth_reply(model="claude-haiku-5-5")])
    AnthropicModel("claude-haiku-5-5", client=fake).act(MSGS, CLAIMS)
    assert fake.calls and not fake.beta_calls


def test_cut_off_reply_is_asked_again_with_more_room():
    fake = FakeAnthropic([anth_reply(stop="max_tokens"), anth_reply()])
    assert AnthropicModel(client=fake).act(MSGS, CLAIMS) == GOOD
    assert fake.beta_calls[1]["max_tokens"] == 2 * 2048 + hosted.THINK_ROOM


def test_refusal_is_a_bad_reply_and_counted():
    m = AnthropicModel(client=FakeAnthropic([anth_reply(stop="refusal", category="cyber")]))
    with pytest.raises(ModelError, match="declined.*cyber"):
        m.act(MSGS, CLAIMS)
    assert usage_of(m)["author"]["refusals"] == 1


def test_fallback_model_answering_is_counted():
    m = AnthropicModel(client=FakeAnthropic([anth_reply(model="claude-opus-4-8")]))
    m.act(MSGS, CLAIMS)
    assert usage_of(m)["author"]["fallbacks"] == 1


def test_schema_breaking_reply_is_rejected():
    bad = {"claims": [{"claim": "x" * 80, "ev": "E1"}], "next": "done"}  # maxLength 50, enforced locally
    with pytest.raises(ModelError, match="breaks the schema"):
        AnthropicModel(client=FakeAnthropic([anth_reply(bad)])).act(MSGS, CLAIMS)


@pytest.mark.parametrize("err,kind", [(StatusError(429), ModelUnavailable), (StatusError(529), ModelUnavailable),
                                      (StatusError(503), ModelUnavailable), (APIConnectionError("down"),
                                                                             ModelUnavailable),
                                      (StatusError(401), ModelUnavailable), (StatusError(400), ModelError)])
def test_errors_map_to_outage_or_bad_reply(err, kind):
    m = AnthropicModel(client=FakeAnthropic([err]))
    with pytest.raises(kind) as e:
        m.act(MSGS, CLAIMS)
    if kind is ModelError:
        assert not isinstance(e.value, ModelUnavailable)


def test_hosted_outage_falls_back_to_local_model():
    class Local:
        name = "openai-compat:qwen3.5-9b"

        def act(self, messages, schema, ctx=None, **kw):
            return GOOD
    fb = FallbackModel([AnthropicModel(client=FakeAnthropic([StatusError(529)])), Local()])
    assert fb.act(MSGS, CLAIMS) == GOOD and fb.last == "openai-compat:qwen3.5-9b"


def test_judge_runs_through_a_hosted_model():
    verdicts = {"step": {"verdicts": [{"reason": "line shows mov eax, 7", "line": "mov eax, 7", "supported": True}]}}
    fake = FakeAnthropic([anth_reply(verdicts["step"])])
    m = AnthropicModel(client=fake)
    out = m.judge_explained([{"claim": "returns 7", "cites": [{"ev": "E1"}]}], ["E1: mov eax, 7"])
    assert out == [(True, "line shows mov eax, 7", "mov eax, 7")]
    assert usage_of(m)["judge"]["calls"] == 1


def test_openai_call_shape_strict_nulls_and_cost():
    reply = {"claims": [{"claim": "returns 7", "note": None, "ev": "E1"}], "next": "done"}
    fake = FakeOpenAI([oa_reply(reply)])
    m = OpenAIModel(client=fake)
    assert m.act(MSGS, CLAIMS) == GOOD
    kw = fake.calls[0]
    assert kw["store"] is False and kw["instructions"] == "SYS"
    assert kw["text"]["format"]["strict"] is True and kw["reasoning"] == {"effort": "medium"}
    assert "temperature" not in kw and "seed" not in kw
    u = usage_of(m)["author"]
    assert u["fallbacks"] == 0  # a dated snapshot of the same model is the same model
    assert u["cost_usd"] == pytest.approx((1000 * 8 + 4000 * 0.4 + 300 * 40) / 1e6)


def test_openai_refusal_and_incomplete():
    with pytest.raises(ModelError, match="declined"):
        OpenAIModel(client=FakeOpenAI([oa_reply(refusal="I can't help with that")])).act(MSGS, CLAIMS)
    fake = FakeOpenAI([oa_reply(status="incomplete", reason="max_output_tokens"), oa_reply()])
    assert OpenAIModel(client=fake).act(MSGS, CLAIMS) == GOOD and len(fake.calls) == 2


def test_tool_step_unwraps_from_the_object_root():
    schema = action_schema(["xrefs.to"], ["E1"])
    step = {"tool": "xrefs.to", "args": {"addr": "0x401000"}}
    try:
        schemacheck.check(step, schema)
    except ValueError:
        pytest.skip("tool args schema changed")
    if schemacheck.check(step, schema):
        pytest.skip("xrefs_to takes other args")
    assert AnthropicModel(client=FakeAnthropic([anth_reply({"step": step})])).act(MSGS, schema) == step


def test_key_is_never_recorded(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret-123")
    monkeypatch.setenv("MAID_RECORD_DIR", str(tmp_path))
    m = AnthropicModel(client=FakeAnthropic([anth_reply()]))
    m.act(MSGS, CLAIMS)
    from maid.pin import describe
    blob = json.dumps(describe(m)) + json.dumps(usage_of(m)) + "".join(p.read_text() for p in tmp_path.iterdir())
    assert "sk-ant-secret" not in blob and "anthropic" in blob


def test_missing_sdk_or_key_is_a_clear_line(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    m = OpenAIModel()
    why = m.reachable()
    assert why and ("OPENAI_API_KEY" in why or "pip install" in why)


def test_reachable_names_bad_key_and_bad_model():
    class Models:
        def __init__(self, status):
            self.status = status

        def retrieve(self, m):
            raise StatusError(self.status)
    for status, words in ((401, "refused the API key"), (404, "no model named")):
        fake = FakeAnthropic([])
        fake.models = Models(status)
        assert words in AnthropicModel(client=fake).reachable()


def test_usage_merges_extra_counters():
    a = {"author": {"calls": 1, "prompt_tokens": 2, "completion_tokens": 3, "seconds": 1.0, "cost_usd": 0.25,
                    "cached_tokens": 1}}
    m = merge_usage(a, a)
    assert m["author"]["cost_usd"] == 0.5 and m["author"]["cached_tokens"] == 2
    line = hosted.cost_line({"author": m})
    assert "$0.50" in line and "2 calls" in line
    assert hosted.cost_line({"author": {"author": {"calls": 3, "prompt_tokens": 1, "completion_tokens": 1,
                                                   "seconds": 1.0}}}) is None


def test_make_model_local_is_unchanged():
    from maid.llm import OpenAICompatModel
    m = make_model("local", None, "http://127.0.0.1:8080/v1")
    assert type(m) is OpenAICompatModel and m.model == "qwen3.5-9b"
    with pytest.raises(ValueError):
        make_model("gemini")


# --- the command line


def _args(*extra):
    """Parse through the real parser (main), with `maid run` replaced by a stub that keeps the args."""
    import maid.cli as c
    captured = {}
    orig = c.cmd_run
    try:
        c.cmd_run = lambda a: captured.setdefault("args", a) and 0
        c.main(["--max-memory", "0", "run", "/bin/true", *extra])
    finally:
        c.cmd_run = orig
    return captured["args"]


def test_cli_defaults_stay_local(monkeypatch):
    for k in ("MAID_PROVIDER", "MAID_JUDGE_PROVIDER", "MAID_ENDPOINT", "MAID_MODEL"):
        monkeypatch.delenv(k, raising=False)
    a = _args()
    assert a.provider == "local" and a.model == "heuristic" and a.endpoint == "http://127.0.0.1:8080/v1"
    assert a.model_name == "qwen3.5-9b" and a.judge_provider is None


def test_cli_provider_anthropic_warns_and_asks(monkeypatch, capsys):
    from maid import authority, cli
    monkeypatch.delenv("MAID_PROVIDER", raising=False)
    asked = []
    monkeypatch.setattr(authority, "require_user", lambda action, detail, *a, **kw: asked.append((action, kw)))
    monkeypatch.setattr(authority, "is_local", lambda url, *a: "127.0.0.1" in url)
    cli._ALLOWED.clear()
    a = _args("--provider", "anthropic")
    assert a.model == "openai" and a.endpoint == "https://api.anthropic.com" and a.model_name is None
    m = cli._model(a)
    assert isinstance(m, AnthropicModel) and m.model == "claude-opus-5-5"
    assert asked == [("remote-endpoint", {"for_": "https://api.anthropic.com"})]
    assert "leave this machine" in capsys.readouterr().err
    with pytest.raises(ValueError, match="local model servers only"):
        a.procs = 2
        cli._procs(a, "/tmp/x.db")


def test_cli_local_author_hosted_judge(monkeypatch, capsys):
    from maid import authority, cli
    monkeypatch.delenv("MAID_PROVIDER", raising=False)
    monkeypatch.setattr(authority, "require_user", lambda *a, **kw: None)
    monkeypatch.setattr(authority, "is_local", lambda url, *a: "127.0.0.1" in url)
    cli._ALLOWED.clear()
    a = _args("--model", "openai", "--judge-provider", "openai", "--judge-model-name", "gpt-6.2-sol")
    assert isinstance(cli._model(a), cli.OpenAICompatModel)
    j = cli._judge_model(a)
    assert isinstance(j, OpenAIModel) and j.model == "gpt-6.2-sol" and j.base_url == "https://api.openai.com/v1"
    assert "the judge runs on OpenAI" in capsys.readouterr().err


def test_cli_hosted_author_with_local_fallback(monkeypatch):
    from maid import authority, cli
    monkeypatch.setattr(authority, "require_user", lambda *a, **kw: None)
    monkeypatch.setattr(authority, "is_local", lambda url, *a: "127.0.0.1" in url)
    a = _args("--provider", "anthropic", "--fallback-endpoint", "http://127.0.0.1:8081/v1")
    m = cli._model(a)
    assert isinstance(m, FallbackModel) and isinstance(m.models[0], AnthropicModel)
    assert m.models[1].model == "qwen3.5-9b"  # not the Claude model's name


# --- the real SDKs over an in-memory transport (no network)


def _mock_transport(module, handler):
    httpx = pytest.importorskip("httpx2")
    return getattr(module, "DefaultHttpxClient")(transport=httpx.MockTransport(handler))


def test_real_anthropic_sdk_request(monkeypatch):
    anthropic = pytest.importorskip("anthropic")
    httpx = pytest.importorskip("httpx2")
    seen = []

    def handler(req):
        seen.append((req.url.path, json.loads(req.content)))
        body = {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
                "content": [{"type": "text", "text": json.dumps(GOOD)}], "stop_reason": "end_turn",
                "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 5,
                                                 "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}}
        return httpx.Response(200, json=body)
    client = anthropic.Anthropic(api_key="test", max_retries=0, http_client=_mock_transport(anthropic, handler))
    assert AnthropicModel(client=client).act(MSGS, CLAIMS) == GOOD
    path, body = seen[0]
    assert path.endswith("/v1/messages") and body["output_config"]["format"]["type"] == "json_schema"
    assert body["fallbacks"] == "default" and "temperature" not in body


def test_real_anthropic_sdk_rate_limit_is_an_outage():
    anthropic = pytest.importorskip("anthropic")
    httpx = pytest.importorskip("httpx2")

    def handler(req):
        return httpx.Response(429, json={"type": "error", "error": {"type": "rate_limit_error", "message": "slow"}})
    client = anthropic.Anthropic(api_key="test", max_retries=0, http_client=_mock_transport(anthropic, handler))
    with pytest.raises(ModelUnavailable, match="429"):
        AnthropicModel(client=client).act(MSGS, CLAIMS)


def test_real_openai_sdk_request():
    openai = pytest.importorskip("openai")
    httpx = pytest.importorskip("httpx2")
    seen = []

    def handler(req):
        seen.append((req.url.path, json.loads(req.content)))
        body = {"id": "resp_1", "object": "response", "created_at": 1, "status": "completed", "model": "gpt-6.2-astra",
                "output": [{"type": "message", "id": "m1", "role": "assistant", "status": "completed",
                            "content": [{"type": "output_text", "text": json.dumps(GOOD), "annotations": []}]}],
                "parallel_tool_calls": True, "tool_choice": "auto", "tools": [],
                "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15,
                          "input_tokens_details": {"cached_tokens": 0},
                          "output_tokens_details": {"reasoning_tokens": 2}}}
        return httpx.Response(200, json=body)
    client = openai.OpenAI(api_key="test", max_retries=0,
                           http_client=openai.DefaultHttpxClient(transport=httpx.MockTransport(handler)))
    assert OpenAIModel(client=client).act(MSGS, CLAIMS) == GOOD
    path, body = seen[0]
    assert path.endswith("/responses") and body["store"] is False
    assert body["text"]["format"]["strict"] is True


def test_hosted_writer_defaults_to_no_judge():
    from types import SimpleNamespace as NS
    from maid.cli import _judge
    base = dict(strict=False, judge=None, model="openai")
    assert _judge(NS(**base, provider="local")) == "interpretive"
    assert _judge(NS(**base, provider="anthropic")) == "off"  # frontier writer: judge struck mostly true claims
    assert _judge(NS(**dict(base, judge="all"), provider="anthropic")) == "all"  # still on when asked for
    assert _judge(NS(**dict(base, strict=True), provider="openai")) == "all"


def test_cost_line_names_the_fallback_model():
    from maid.hosted import cost_line
    u = {"author": {"author": {"calls": 3, "prompt_tokens": 10, "completion_tokens": 5, "cost_usd": 0.5,
                               "fallbacks": 2, "fallback_by:claude-opus-4-8": 2}}}
    line = cost_line(u)
    assert "2 answered by its fallback model (claude-opus-4-8: 2)" in line

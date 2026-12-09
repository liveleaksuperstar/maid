"""The MLX backend (maid serve --engine mlx, the maidmlx server) and the reply schema check.

MLX runs only on Apple Silicon, so nearly all of this runs anywhere: the server's HTTP side and
request checks with a stand-in engine, the token mask with the real llguidance when it is
installed, and the memory plan with a made-up model folder. The one test that loads a real
model needs a Mac and MAID_MLX_MODEL (a model folder)."""

import ast
import json
import os
import pathlib
import random
import sys
import threading

import pytest

from maid import schemacheck
from maid.agent import action_schema, batch_schema
from maid.critic import VERDICT_SCHEMA, challenge_schema
from maid.llm import ModelError, OpenAICompatModel
from maid.serve import GiB, is_model_server, mlx_kv_per_token, plan_mlx, serve
from maid.tools import TOOL_SPECS
from maidmlx import server as mlxserver

ROOT = pathlib.Path(__file__).resolve().parent.parent
EV = ["ev1", "ev2"]


# --- schemacheck: what every reply goes through ------------------------------------------------

def test_schemacheck_accepts_good_and_names_what_is_wrong():
    s = batch_schema(EV)
    good = {"claims": [], "next": "done"}
    assert schemacheck.check(good, s) is None
    assert "missing 'next'" in schemacheck.check({"claims": []}, s)
    assert "unexpected field" in schemacheck.check({"claims": [], "next": "done", "x": 1}, s)
    assert "not one of" in schemacheck.check({"claims": [], "next": "maybe"}, s)
    assert "expected array" in schemacheck.check({"claims": "none", "next": "done"}, s)


def test_schemacheck_keywords():
    assert schemacheck.check("0x1f", {"type": "string", "pattern": "^0x[0-9a-f]+$"}) is None
    assert schemacheck.check("1f", {"type": "string", "pattern": "^0x[0-9a-f]+$"})
    assert schemacheck.check(True, {"type": "integer"})  # a bool is not an integer
    assert schemacheck.check(5, {"type": "integer", "minimum": 0, "maximum": 4})
    assert schemacheck.check([1, 2, 3], {"type": "array", "maxItems": 2})
    assert schemacheck.check("abc", {"type": "string", "maxLength": 2})
    assert schemacheck.check({"tool": "b"}, {"anyOf": [{"properties": {"tool": {"const": "a"}}}]})
    with pytest.raises(ValueError):  # a keyword it does not know is never checked by half
        schemacheck.check(1, {"oneOf": []})


def test_every_schema_maid_sends_can_be_checked():
    schemas = [action_schema(sorted(TOOL_SPECS), EV, hyp_ids=[1, 2]), challenge_schema(), VERDICT_SCHEMA]
    for s in schemas:  # raises ValueError on a keyword schemacheck does not understand
        schemacheck.check({}, s)
        schemacheck.check({"claims": [], "next": "done"}, s)


def test_a_reply_that_breaks_the_schema_is_a_bad_reply():
    """mlx_lm.server and Ollama's MLX engine drop response_format: the shape must be checked here."""
    m = OpenAICompatModel("http://127.0.0.1:9/v1")

    class R:
        def __init__(self, content):
            self.content = content

        def json(self):
            return {"choices": [{"finish_reason": "stop", "message": {"content": self.content}}]}

    m._post = lambda body: R('{"claims": [], "next": "done", "note": "free text"}')
    with pytest.raises(ModelError, match="breaks the schema"):
        m.act([{"role": "user", "content": "x"}], batch_schema(EV))
    m._post = lambda body: R('{"claims": [], "next": "done"}')
    assert m.act([{"role": "user", "content": "x"}], batch_schema(EV)) == {"claims": [], "next": "done"}


# --- the server's HTTP side, with a stand-in engine ---------------------------------------------

class FakeEngine:
    path = "/models/Qwen3.5-4B-MLX-4bit"

    def __init__(self, reply=None):
        self.seen = []
        self.reply = reply

    def versions(self):
        return {"mlx": "0.32.5", "mlx-lm": "0.32.2", "llguidance": "1.9.1"}

    def chat(self, req):
        self.seen.append(req)
        if self.reply is not None:
            return self.reply(req)
        # what a schema-constrained model would write for maid's two request shapes
        if "verdicts" in json.dumps(req.schema or {}):
            n = req.schema["properties"]["verdicts"]["minItems"]
            text = json.dumps({"verdicts": [{"reason": "shown", "line": "mov", "supported": True}] * n})
        else:
            text = json.dumps({"claims": [], "next": "done"})
        return mlxserver.Reply(text, "stop", 120, 9)


@pytest.fixture
def live():
    engine = FakeEngine()
    app = mlxserver.App(engine, "qwen3.5-4b", 16384, "4bit")
    srv = mlxserver.make_server(app, "127.0.0.1", 0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/v1", engine
    srv.shutdown()
    srv.server_close()


def test_maid_client_talks_to_the_mlx_server(live):
    url, engine = live
    m = OpenAICompatModel(url)
    assert m.act([{"role": "user", "content": "x"}], batch_schema(EV)) == {"claims": [], "next": "done"}
    req = engine.seen[-1]
    assert req.schema == batch_schema(EV) and req.thinking is False and req.seed == 1 and req.temperature == 0.2
    assert m.judge({"claim": "c", "cites": [{"ev": "ev1"}]}, ["ev1: mov"]) is True
    assert m.slots() == 1
    assert m.usage.snapshot()["author"]["prompt_tokens"] == 120


def test_the_pin_names_the_mlx_backend_and_quant(live):
    from maid.pin import describe
    url, _ = live
    pin = describe(OpenAICompatModel(url))
    assert pin["server"]["backend"] == "mlx" and pin["quant"] == "4bit"
    assert "mlx-lm 0.32.2" in pin["server"]["build"] and pin["server"]["slots"] == 1


def test_bad_requests_are_400_not_retried(live):
    import requests
    url, _ = live
    for body in ({"messages": []}, {"messages": [{"role": "tool", "content": "x"}]},
                 {"messages": [{"role": "user", "content": "x"}], "max_tokens": 10 ** 9},
                 {"messages": [{"role": "user", "content": "x"}], "response_format": {"type": "json_schema"}}):
        r = requests.post(url + "/chat/completions", json=body, timeout=5)
        assert r.status_code == 400, body


def test_engine_failure_is_500_and_schema_failure_400():
    def boom(req):
        raise RuntimeError("metal went away")
    app = mlxserver.App(FakeEngine(boom), "m", 4096)
    body = json.dumps({"messages": [{"role": "user", "content": "x"}]}).encode()
    code, obj = app.complete(body)
    assert code == 500 and "metal went away" in obj["error"]["message"]

    def bad(req):
        raise mlxserver.BadRequest("schema cannot be enforced: x")
    assert mlxserver.App(FakeEngine(bad), "m", 4096).complete(body)[0] == 400


def test_parse_request_reads_what_maid_sends():
    body = {"model": "qwen3.5-4b", "messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}],
            "temperature": 0.2, "max_tokens": 2048, "seed": 7, "cache_prompt": True,
            "chat_template_kwargs": {"enable_thinking": False},
            "response_format": {"type": "json_schema", "json_schema": {"name": "step", "strict": True,
                                                                        "schema": {"type": "object"}}}}
    r = mlxserver.parse_request(json.dumps(body).encode(), 16384)
    assert (r.seed, r.max_tokens, r.thinking, r.schema) == (7, 2048, False, {"type": "object"})
    with pytest.raises(mlxserver.BadRequest):
        mlxserver.parse_request(b"not json", 16384)
    with pytest.raises(mlxserver.BadRequest):
        mlxserver.parse_request(json.dumps({**body, "seed": True}).encode(), 16384)


def test_listens_on_loopback_only():
    app = mlxserver.App(FakeEngine(), "m", 4096)
    with pytest.raises(ValueError):
        mlxserver.make_server(app, "0.0.0.0", 0)
    assert mlxserver.main(["--model", "/nonexistent", "--host", "0.0.0.0"]) == 2


def test_quant_of_reads_the_config(tmp_path):
    (tmp_path / "config.json").write_text(json.dumps({"quantization": {"group_size": 64, "bits": 4}}))
    assert mlxserver.quant_of(str(tmp_path)) == "4bit"
    assert mlxserver.quant_of(str(tmp_path / "missing")) is None


# --- the token mask, with the real llguidance where it is installed -----------------------------

def _tokenizer():
    pytest.importorskip("tokenizers")
    from tokenizers import Tokenizer, decoders, models, pre_tokenizers, trainers
    tok = Tokenizer(models.BPE())
    tok.pre_tokenizer = pre_tokenizers.ByteLevel(add_prefix_space=False)
    tok.decoder = decoders.ByteLevel()
    claim = ('{"claims": [{"claim": "the loop xors each byte", "kind": "interpretation", "cites": '
             '[{"ev": "ev1", "quote": "xor eax, ecx"}]}], "next": "done"}')
    corpus = [claim, '"tool": "fn.view", "args": {}',
              "0x401000 mov eax push rbp ret call jmp true false null"] * 20
    tok.train_from_iterator(corpus, trainers.BpeTrainer(vocab_size=400, special_tokens=["<eos>"],
                                                        initial_alphabet=pre_tokenizers.ByteLevel.alphabet()))
    return tok


def test_schema_mask_forces_valid_json_from_random_logits():
    """Random logits (the worst possible model) under the mask still give a reply that parses and
    satisfies maid's schema: what maidmlx relies on instead of mlx_lm.server's free text."""
    ll = pytest.importorskip("llguidance")
    np = pytest.importorskip("numpy")
    from llguidance.numpy import apply_token_bitmask_inplace
    tok = _tokenizer()
    eos = tok.token_to_id("<eos>")
    lltok = ll.LLTokenizer(tok.to_str(), eos_token=eos)
    vocab = tok.get_vocab_size()
    schema = action_schema(sorted(TOOL_SPECS)[:3], EV)
    rng = random.Random(3)
    finished = 0
    for trial in range(8):
        grammar = ll.LLMatcher.grammar_from_json_schema(schema, defaults={"whitespace_flexible": False})
        matcher = ll.LLMatcher(lltok, grammar)
        assert not matcher.is_error(), matcher.get_error()

        def bitmask(m):
            return np.frombuffer(m.compute_bitmask(), dtype=np.int32).reshape(1, -1)

        def apply(logits, mask):
            apply_token_bitmask_inplace(logits, mask)
            return logits

        fed = [5, 6, 7]  # the prompt tokens this request fed
        mask = mlxserver.SchemaMask(matcher, len(fed), bitmask, apply)
        tokens = list(fed)
        for _ in range(400):
            logits = np.array([[rng.gauss(0, 3) for _ in range(vocab)]], dtype=np.float32)
            nxt = int(np.argmax(mask(tokens, logits)))
            if nxt == eos:
                break
            tokens.append(nxt)
        else:
            continue  # a random walk may not close the JSON in 400 tokens; the mask is what is tested
        text = tok.decode(tokens[len(fed):])
        assert schemacheck.check(json.loads(text), schema) is None, (trial, text)
        finished += 1
    assert finished >= 2  # the mask also lets a reply end


def test_schema_mask_stops_on_a_token_the_matcher_refuses():
    class M:
        def consume_token(self, t):
            return t != 99

        def get_error(self):
            return "refused"

        def is_error(self):
            return False

    mask = mlxserver.SchemaMask(M(), 2, lambda m: None, lambda logits, mask: logits)
    assert mask([1, 2, 3], "logits") == "logits"
    with pytest.raises(RuntimeError, match="not allowed"):
        mask([1, 2, 3, 99], "logits")


# --- maid serve --engine mlx: the memory plan ----------------------------------------------------

QWEN35_4B = {"architectures": ["Qwen3_5ForConditionalGeneration"], "quantization": {"bits": 4, "group_size": 64},
             "text_config": {"num_hidden_layers": 32, "num_attention_heads": 16, "num_key_value_heads": 4,
                             "head_dim": 256, "hidden_size": 2560,
                             "layer_types": (["linear_attention"] * 3 + ["full_attention"]) * 8}}


def mlx_model(tmp_path, gib, config=QWEN35_4B, name="Qwen3.5-4B-MLX-4bit"):
    d = tmp_path / name
    d.mkdir()
    (d / "config.json").write_text(json.dumps(config))
    with open(d / "model.safetensors", "wb") as f:
        f.truncate(int(gib * GiB))
    return str(d)


def test_kv_counts_only_full_attention_layers():
    assert mlx_kv_per_token(QWEN35_4B) == 8 * 4 * 256 * 2 * 2  # 8 of 32 layers keep a KV cache
    dense = {"num_hidden_layers": 28, "num_attention_heads": 16, "num_key_value_heads": 8, "hidden_size": 2048}
    assert mlx_kv_per_token(dense) == 28 * 8 * 128 * 4
    assert mlx_kv_per_token({}) is None


def test_mlx_plan_fits_a_4b_on_a_32gb_mac(tmp_path):
    mem = {"MemTotal": 32 * GiB, "MemAvailable": 20 * GiB}
    p = plan_mlx(mlx_model(tmp_path, 2.4), 8080, mem=mem, others=[], platform="darwin", machine="arm64",
                 python="/usr/bin/python3")
    assert p.ok, p.reason
    assert p.argv[:3] == ["/usr/bin/python3", "-m", "maidmlx"] and "127.0.0.1" in p.argv
    assert int(p.argv[p.argv.index("--memory-limit") + 1]) == p.cap
    assert 4 * GiB < p.need < 5 * GiB  # 2.4 weights + 0.5 KV at 16K + 0.5 cache + 1 overhead


def test_mlx_plan_refusals(tmp_path):
    m = mlx_model(tmp_path, 20)
    mem = {"MemTotal": 32 * GiB, "MemAvailable": 20 * GiB}
    assert "headroom" in plan_mlx(m, 1, mem=mem, others=[], platform="darwin", machine="arm64").reason
    assert "Apple Silicon" in plan_mlx(m, 1, mem=mem, others=[], platform="linux", machine="x86_64").reason
    small = mlx_model(tmp_path, 1, name="small")
    p = plan_mlx(small, 1, mem=mem, others=["python -m maidmlx --model a"], platform="darwin", machine="arm64")
    assert not p.ok and "another model server" in p.reason
    with pytest.raises(FileNotFoundError):
        plan_mlx(str(tmp_path / "nothing"), 1, mem=mem, others=[], platform="darwin", machine="arm64")


def test_mlx_servers_count_as_models_in_memory():
    assert is_model_server("/opt/homebrew/bin/python3 -m maidmlx --model /m --port 8080")
    assert is_model_server("python -m mlx_lm.server --model x")
    assert is_model_server("/usr/local/bin/llama-server -m a.gguf")
    assert not is_model_server("/usr/bin/vim notes.txt")


def test_serve_mlx_refused_off_apple_silicon(tmp_path, capsys):
    if sys.platform == "darwin" and os.uname().machine == "arm64":
        pytest.skip("this machine can run MLX")
    assert serve(mlx_model(tmp_path, 1), 8080, True, dry_run=True, engine="mlx") == 2
    assert "Apple Silicon" in capsys.readouterr().out
    assert serve(mlx_model(tmp_path, 1, name="y"), 8080, False, dry_run=True, engine="mlx") == 2  # no --cpu


def test_doctor_lists_mlx_packages_only_on_apple_silicon(monkeypatch):
    from importlib import metadata

    from maid import doctor
    assert doctor.mlx_rows("linux", "x86_64") == []

    def version(d):
        raise metadata.PackageNotFoundError(d)
    monkeypatch.setattr(doctor.metadata, "version", version)
    rows = doctor.mlx_rows("darwin", "arm64")
    assert [r[1] for r in rows] == ["mlx", "mlx-lm", "llguidance"] and all(r[0] == "warn" for r in rows)


# --- isolation: maid never loads MLX, maidmlx starts nothing ------------------------------------

def _imports(path):
    tree = ast.parse(path.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            yield node.module.split(".")[0]


def test_maid_never_imports_mlx():
    for f in (ROOT / "src" / "maid").rglob("*.py"):
        bad = set(_imports(f)) & {"mlx", "mlx_lm", "llguidance", "maidmlx", "numpy"}
        assert not bad, f"{f.name} imports {bad}"


def test_maidmlx_starts_nothing_and_loads_no_raw_memory_api():
    for f in (ROOT / "src" / "maidmlx").rglob("*.py"):
        bad = set(_imports(f)) & {"subprocess", "ctypes", "cffi", "pickle", "marshal", "mmap", "maid"}
        assert not bad, f"{f.name} imports {bad}"
        assert "unsafe_compute_mask_ptr" not in f.read_text()


@pytest.mark.skipif(not os.environ.get("MAID_MLX_MODEL"), reason="needs a Mac with MLX and MAID_MLX_MODEL")
def test_real_mlx_model_writes_schema_valid_json():
    engine = mlxserver.Engine(os.environ["MAID_MLX_MODEL"], 8192)
    schema = batch_schema(EV)
    req = mlxserver.Request([{"role": "user", "content": "Evidence ev1: 0x401000 xor eax, eax. Make one claim."}],
                            schema, 512, 0.2, 1, False)
    reply = engine.chat(req)
    assert schemacheck.check(json.loads(reply.text), schema) is None
    assert reply.prompt_tokens > 0 and reply.completion_tokens > 0


def test_macos_cap_reads_top_footprint():
    """On Apple Silicon the GPU's memory is the system's: the cap reads top's MEM, which counts
    Metal buffers, as well as the resident size."""
    from maid.serve import top_mem
    out = ("Processes: 612 total, 3 running\nLoad Avg: 2.1\n\nPID    MEM\n"
           "4242   5321M+\n")
    assert top_mem(out, 4242) == 5321 << 20
    assert top_mem("PID MEM\n77 1.5G\n", 77) == int(1.5 * (1 << 30))
    assert top_mem("PID MEM\n77 1.5G\n", 78) is None

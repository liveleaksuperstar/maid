import hashlib
import json

from maid import pin
from maid.binary import Binary
from maid.cli import main as cli
from maid.coordinator import Coordinator
from maid.heuristic import HeuristicModel
from maid.llm import OpenAICompatModel
from maid.report import collect


def test_pin_records_server_weights_and_settings(tmp_path, monkeypatch):
    gguf = tmp_path / "Qwen3.5-9B-Q4_K_M.gguf"
    gguf.write_bytes(b"GGUF" + bytes(5000))
    m = OpenAICompatModel("http://127.0.0.1:8081/v1", "qwen")
    props = {"model_path": str(gguf), "build_info": "b7000-abc", "total_slots": 1,
             "default_generation_settings": {"n_ctx": 16384, "params": {"temperature": 0.8, "top_k": 40}}}
    monkeypatch.setattr(m, "props", lambda: props)
    p = pin.describe(m)
    assert p["gguf_sha256"] == hashlib.sha256(gguf.read_bytes()).hexdigest()
    assert p["quant"] == "Q4_K_M" and p["server"]["build"] == "b7000-abc" and p["server"]["n_ctx"] == 16384
    assert p["server"]["sampling"] == {"temperature": 0.8, "top_k": 40}
    assert p["request"]["temperature"] == m.temperature and p["maid"]
    gguf.write_bytes(b"changed")  # a new file (size and time change): hashed again, not served from the cache
    assert pin.describe(m)["gguf_sha256"] == hashlib.sha256(b"changed").hexdigest()


def test_remote_weights_are_not_hashed(monkeypatch, tmp_path):
    gguf = tmp_path / "m-Q8_0.gguf"
    gguf.write_bytes(b"x")
    m = OpenAICompatModel("https://example.org/v1", "big")
    monkeypatch.setattr(m, "props", lambda: {"model_path": str(gguf)})
    p = pin.describe(m)
    assert "gguf_sha256" not in p and p["quant"] == "Q8_0"


class Spy(HeuristicModel):
    name = "synth-spy"

    def __init__(self):
        self.kinds = []

    def act(self, messages, schema, ctx):
        self.kinds.append(ctx.task["kind"])
        return super().act(messages, schema, ctx)


def test_big_model_pass_writes_only_the_rollup_and_is_pinned(elf_pair, tmp_path):
    spy = Spy()
    c = Coordinator(str(tmp_path / "s.db"), Binary(elf_pair[1]), HeuristicModel(), log=lambda *_: None, timeout=60,
                    synth_model=spy)
    assert c.run().status == "complete"
    assert set(spy.kinds) == {"rollup"}
    pins = collect(c.con)["model_pin"]
    assert pins["author"]["name"] == "heuristic" and pins["synthesis"]["name"] == "synth-spy"


def test_big_model_pass_needs_the_user(elf_pair, tmp_path, capsys):
    rc = cli(["run", elf_pair[1], "--out", str(tmp_path / "o"), "--synth-endpoint", "http://127.0.0.1:9/v1"])
    assert rc == 3
    assert "big-model-pass needs your confirmation" in capsys.readouterr().err

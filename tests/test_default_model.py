"""The 9B is maid's default model (2026-12-09) and fits the 8 GB RX 7600 at maid's default context."""

import inspect

from maid import cli, llm, serve
from test_serve import MEM16, QWEN35_9B, GiB, gguf_file


def test_default_model_is_the_9b():
    assert llm.DEFAULT_MODEL == "qwen3.5-9b"
    assert inspect.signature(llm.OpenAICompatModel).parameters["model"].default == "qwen3.5-9b"
    # the local default is filled in after parsing, so --provider can choose another default
    assert 'os.environ.get("MAID_MODEL", DEFAULT_MODEL)' in inspect.getsource(cli.resolve_providers)
    import argparse
    a = argparse.Namespace(provider="local", model=None, endpoint=None, model_name=None, judge_provider=None,
                           judge_model_name=None, judge_endpoint=None)
    import os
    if "MAID_MODEL" not in os.environ:
        cli.resolve_providers(a)
        assert a.model_name == "qwen3.5-9b" and a.model == "heuristic"
    from maid import mcp_server
    src = inspect.getsource(mcp_server)
    assert "qwen3.5-4b" not in src and 'os.environ.get("MAID_MODEL", DEFAULT_MODEL)' in src


def test_the_9b_fits_the_rx7600_at_the_default_context(tmp_path):
    """serve's default context (16K) with the measured Qwen3.5-9B Q4_K_M layout: it fits an 8 GiB
    card beside a desktop using up to 1.3 GiB (measured 5.4 GiB in use, 5.7 estimated)."""
    ctx = inspect.signature(serve.plan).parameters["ctx"].default
    assert ctx == 16384
    p = gguf_file(tmp_path / "q.gguf", QWEN35_9B, [("token_embd.weight", int(0.53 * GiB)),
                                                 ("output.weight", int(0.78 * GiB)),
                                                 ("blk.0.attn_q.weight", int(3.92 * GiB))])
    ok = serve.plan(p, 8080, gpu=True, mem=MEM16, others=[], platform="linux",
                    gpu_mem={"total": 8 * GiB, "used": int(1.3 * GiB)})
    assert ok.ok, ok.reason

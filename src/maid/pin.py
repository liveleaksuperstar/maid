"""Model pinning (related work P8): what exactly produced a report.

Models served behind an endpoint change silently, so a report that says "qwen3.5-9b" cannot be
reproduced. Each run records, for every model it used (author, judge, synthesis):

  the server's own account  /props: the model file, llama.cpp build, context size, and the
                            server's default sampling settings;
  maid's request settings   temperature, max_tokens, thinking off, JSON-schema output;
  the weights               sha256 of the GGUF file, when the endpoint is on this machine and
                            the file is readable (hashed once, then cached by path, size and
                            modification time), and the quantisation from its name;
  maid itself               maid's version and its tools' version.

Anything the server does not say is left out rather than guessed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re

from . import __version__

QUANT = re.compile(r"(?i)(?:^|[._-])((?:I?Q\d(?:_[0-9A-Z]+)*)|BF16|F16|F32)(?=[._-]|\.gguf$)")


def _cache_path() -> str:
    from .authority import _state_dir
    return os.path.join(_state_dir(), "gguf-sha256.json")


def file_sha256(path: str) -> str | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = f"{os.path.abspath(path)}:{st.st_size}:{int(st.st_mtime)}"
    try:
        cache = json.load(open(_cache_path()))
    except (OSError, ValueError):
        cache = {}
    if key in cache:
        return cache[key]
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1 << 22), b""):
                h.update(block)
    except OSError:
        return None
    cache[key] = h.hexdigest()
    tmp = _cache_path() + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cache, f)
    os.replace(tmp, _cache_path())
    return cache[key]


def describe(model) -> dict:
    """The pin of one model object (OpenAICompatModel, FallbackModel, HeuristicModel, or a test double)."""
    from .tools import VERSION
    out: dict = {"name": getattr(model, "name", "?"), "maid": __version__, "tools": VERSION}
    if hasattr(model, "models"):  # FallbackModel: every model it may use
        out["models"] = [describe(m) for m in model.models]
        return out
    if not hasattr(model, "base_url"):
        return out
    from .authority import is_local
    out["endpoint"] = model.base_url
    out["request"] = {"model": model.model, "temperature": model.temperature, "max_tokens": model.max_tokens,
                      "seed": getattr(model, "seed", None),
                      "thinking": False, "output": "json_schema"}
    props = model.props() if hasattr(model, "props") else None
    if props:
        gen = props.get("default_generation_settings") or {}
        params = gen.get("params", gen)
        out["server"] = {k: v for k, v in {
            "model_path": props.get("model_path"), "build": props.get("build_info"),
            "n_ctx": gen.get("n_ctx"), "slots": props.get("total_slots"),
            "sampling": {k: round(params[k], 4) if isinstance(params.get(k), float) else params.get(k)
                         for k in ("temperature", "top_k", "top_p", "min_p", "seed")
                         if params.get(k) is not None} or None}.items() if v is not None}
        path = props.get("model_path")
        if path:
            m = QUANT.search(os.path.basename(path))
            if m:
                out["quant"] = m[1].upper()
            if is_local(model.base_url):
                sha = file_sha256(path)
                if sha:
                    out["gguf_sha256"] = sha
    return out

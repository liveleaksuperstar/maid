"""An OpenAI-compatible chat server on MLX that enforces the JSON schema maid asks for.

    python -m maidmlx --model ~/models/Qwen3.5-9B-MLX-4bit --port 8080 --ctx 16384

Normally started by `maid serve MODEL_DIR --engine mlx`, which checks that it fits in memory
first and caps it. It answers what maid uses and nothing more:

  POST /v1/chat/completions   messages, max_tokens, temperature, seed, response_format
                              (json_schema), chat_template_kwargs.enable_thinking; replies with
                              choices[0].message.content, finish_reason and usage
  GET  /props                 model folder, versions, slots, context (pinned in maid's report)
  GET  /health, /v1/models

One request runs at a time, on the main thread (one slot, as `maid serve` runs llama-server;
MLX streams belong to the thread that made them). It listens on the loopback interface only,
and refuses any other.

A request with a schema gets constrained decoding: llguidance compiles the schema to a token
mask, and every step the model can only pick a token that keeps the reply valid. A schema
llguidance cannot compile is a 400, never a silent free-text answer.
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from collections.abc import Callable
from typing import Any

LOOPBACK = ("127.0.0.1", "localhost", "::1")
MAX_BODY = 8 << 20  # maid's prompts are a few tens of KiB
ROLES = ("system", "user", "assistant")
CACHE_BYTES = 512 << 20  # prompt-cache cap, as `maid serve` gives llama-server (--cache-ram 512)


class BadRequest(Exception):
    """The request is wrong (400): retrying it will not help."""


@dataclass
class Reply:
    text: str
    finish_reason: str  # "stop" or "length"
    prompt_tokens: int
    completion_tokens: int
    prompt_tps: float = 0.0
    generation_tps: float = 0.0


@dataclass
class Request:
    messages: list[dict]
    schema: dict | None
    max_tokens: int
    temperature: float
    seed: int
    thinking: bool


def parse_request(body: bytes, ctx: int) -> Request:
    """Check a /v1/chat/completions body; BadRequest says what is wrong with it."""
    try:
        d = json.loads(body)
    except (ValueError, UnicodeDecodeError) as e:
        raise BadRequest(f"body is not JSON: {e}") from e
    if not isinstance(d, dict):
        raise BadRequest("body is not a JSON object")
    msgs = d.get("messages")
    if not isinstance(msgs, list) or not msgs:
        raise BadRequest("messages must be a non-empty list")
    for m in msgs:
        if not isinstance(m, dict) or m.get("role") not in ROLES or not isinstance(m.get("content"), str):
            raise BadRequest(f"each message needs a role ({', '.join(ROLES)}) and string content")
    max_tokens = d.get("max_tokens", 2048)
    if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or not 0 < max_tokens <= ctx:
        raise BadRequest(f"max_tokens must be an integer from 1 to {ctx}")
    temperature = d.get("temperature", 0.2)
    if not isinstance(temperature, (int, float)) or isinstance(temperature, bool) or not 0 <= temperature <= 2:
        raise BadRequest("temperature must be a number from 0 to 2")
    seed = d.get("seed", 1)
    if not isinstance(seed, int) or isinstance(seed, bool) or not 0 <= seed < 1 << 32:
        raise BadRequest("seed must be an integer from 0 to 2**32-1")
    schema = None
    rf = d.get("response_format")
    if rf is not None:
        if not isinstance(rf, dict) or rf.get("type") not in ("json_schema", "json_object", "text"):
            raise BadRequest("response_format.type must be json_schema, json_object or text")
        if rf["type"] == "json_schema":
            js = rf.get("json_schema")
            schema = js.get("schema") if isinstance(js, dict) else None
            if not isinstance(schema, dict):
                raise BadRequest("response_format.json_schema.schema must be an object")
        elif rf["type"] == "json_object":
            schema = {"type": "object"}
    kw = d.get("chat_template_kwargs")
    thinking = bool(kw.get("enable_thinking", False)) if isinstance(kw, dict) else False
    return Request(msgs, schema, max_tokens, float(temperature), seed, thinking)


def _tolist(tokens: Any, start: int) -> list[int]:
    part = tokens[start:]
    return [int(t) for t in (part.tolist() if hasattr(part, "tolist") else part)]


class SchemaMask:
    """An mlx_lm logits processor that lets through only the tokens the schema allows.

    mlx_lm calls it with every token fed so far (the prompt part this request fed, then each
    sampled token) and the next token's logits. The matcher is told about each new sampled token;
    one it rejects should be impossible, since only allowed tokens survive the mask, and stops the
    request rather than going on unconstrained."""

    def __init__(self, matcher: Any, fed: int, bitmask: Callable[[Any], Any], apply: Callable[[Any, Any], Any]):
        self.matcher = matcher
        self.fed = fed  # prompt tokens this request feeds: mlx_lm counts them in `tokens`
        self.seen = 0
        self.bitmask = bitmask  # matcher -> int32 mask (numpy), one bit per vocabulary entry
        self.apply = apply  # (logits, mask) -> logits with the masked tokens at -inf

    def __call__(self, tokens: Any, logits: Any) -> Any:
        new = _tolist(tokens, self.fed + self.seen)
        for t in new:
            if not self.matcher.consume_token(t):
                raise RuntimeError(f"schema mask: token {t} was not allowed: {self.matcher.get_error()}")
        self.seen += len(new)
        if self.matcher.is_error():
            raise RuntimeError(f"schema mask: {self.matcher.get_error()}")
        return self.apply(logits, self.bitmask(self.matcher))


class Engine:
    """mlx_lm model, tokenizer and prompt cache; llguidance tokenizer for the masks."""

    def __init__(self, path: str, ctx: int, memory_limit: int | None = None):
        import llguidance
        import llguidance.hf
        import llguidance.mlx
        import mlx.core as mx
        import numpy as np
        from mlx_lm import load
        from mlx_lm.generate import stream_generate
        from mlx_lm.models.cache import LRUPromptCache, make_prompt_cache
        from mlx_lm.sample_utils import make_sampler

        if memory_limit:  # MLX's own limit, below the cap `maid serve` polls for (defence in depth)
            setter = getattr(mx, "set_memory_limit", None) or mx.metal.set_memory_limit
            setter(memory_limit)
        self.mx, self.np, self.ll = mx, np, llguidance
        self.stream_generate, self.make_sampler, self.make_prompt_cache = stream_generate, make_sampler, make_prompt_cache
        self.path, self.ctx = path, ctx
        self.model, self.tokenizer = load(path)
        n_vocab = int(self.model.args.vocab_size) if hasattr(getattr(self.model, "args", None), "vocab_size") else None
        self.lltok = llguidance.hf.from_tokenizer(self.tokenizer._tokenizer, n_vocab=n_vocab,
                                                  eos_token=sorted(self.tokenizer.eos_token_ids))
        self.apply_mask = llguidance.mlx.apply_token_bitmask
        self.cache = LRUPromptCache(max_size=8, max_bytes=CACHE_BYTES)

    def bitmask(self, matcher: Any) -> Any:
        # compute_bitmask returns bytes: no raw pointer into our buffers is handed to native code
        return self.np.frombuffer(matcher.compute_bitmask(), dtype=self.np.int32).reshape(1, -1)

    def versions(self) -> dict:
        from importlib import metadata
        out = {}
        for d in ("mlx", "mlx-lm", "llguidance"):
            try:
                out[d] = metadata.version(d)
            except metadata.PackageNotFoundError:
                pass
        return out

    def chat(self, req: Request) -> Reply:
        prompt = self.tokenizer.apply_chat_template(req.messages, add_generation_prompt=True, tokenize=True,
                                                    enable_thinking=req.thinking)
        prompt = list(prompt)
        if len(prompt) + req.max_tokens > self.ctx:
            raise BadRequest(f"prompt of {len(prompt)} tokens plus max_tokens {req.max_tokens} exceeds the "
                             f"context of {self.ctx}")
        cache, rest = self.cache.fetch_nearest_cache(self.path, prompt)
        if cache is None or not rest:  # nothing to reuse, or nothing left to feed
            cache, rest = self.make_prompt_cache(self.model), prompt
        processors = []
        if req.schema is not None:
            try:
                grammar = self.ll.LLMatcher.grammar_from_json_schema(req.schema,
                                                                     defaults={"whitespace_flexible": False})
                matcher = self.ll.LLMatcher(self.lltok, grammar)
            except (ValueError, TypeError) as e:
                raise BadRequest(f"schema cannot be enforced: {e}") from e
            if matcher.is_error():
                raise BadRequest(f"schema cannot be enforced: {matcher.get_error()}")
            processors.append(SchemaMask(matcher, len(rest), self.bitmask, self.apply_mask))
        self.mx.random.seed(req.seed)
        text, out_tokens, finish, last = [], [], "length", None
        for r in self.stream_generate(self.model, self.tokenizer, self.mx.array(rest), max_tokens=req.max_tokens,
                                      sampler=self.make_sampler(temp=req.temperature), logits_processors=processors,
                                      prompt_cache=cache):
            text.append(r.text)
            out_tokens.append(int(r.token))
            last = r
            if r.finish_reason:
                finish = r.finish_reason
        self.cache.insert_cache(self.path, prompt + out_tokens, cache)
        return Reply("".join(text), "length" if finish == "length" else "stop", len(prompt),
                     last.generation_tokens if last else 0, getattr(last, "prompt_tps", 0.0) or 0.0,
                     getattr(last, "generation_tps", 0.0) or 0.0)


class App:
    """What the HTTP handler calls; holds the engine and the one-request-at-a-time lock."""

    def __init__(self, engine: Any, model_name: str, ctx: int, quant: str | None = None):
        self.engine, self.model_name, self.ctx, self.quant = engine, model_name, ctx, quant
        self.lock = threading.Lock()

    def props(self) -> dict:
        v = self.engine.versions() if hasattr(self.engine, "versions") else {}
        return {"model_path": getattr(self.engine, "path", None),
                "build_info": "maidmlx " + " ".join(f"{k} {x}" for k, x in sorted(v.items())),
                "total_slots": 1, "backend": "mlx", "constrained_output": True, "quant": self.quant,
                "default_generation_settings": {"n_ctx": self.ctx, "params": {"temperature": 0.2, "seed": 1}}}

    def complete(self, body: bytes) -> tuple[int, dict]:
        try:
            req = parse_request(body, self.ctx)
            t0 = time.monotonic()
            with self.lock:
                reply = self.engine.chat(req)
        except BadRequest as e:
            return 400, {"error": {"message": str(e)[:500], "type": "invalid_request_error"}}
        except Exception as e:  # noqa: BLE001  the server answers; the client decides whether to retry
            return 500, {"error": {"message": f"{type(e).__name__}: {str(e)[:400]}", "type": "server_error"}}
        return 200, {
            "id": f"chatcmpl-{int(t0 * 1000)}", "object": "chat.completion", "created": int(time.time()),
            "model": self.model_name,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": reply.text},
                         "finish_reason": reply.finish_reason}],
            "usage": {"prompt_tokens": reply.prompt_tokens, "completion_tokens": reply.completion_tokens,
                      "total_tokens": reply.prompt_tokens + reply.completion_tokens},
            "timings": {"prompt_per_second": round(reply.prompt_tps, 2),
                        "predicted_per_second": round(reply.generation_tps, 2),
                        "seconds": round(time.monotonic() - t0, 3)},
        }


def handler(app: App) -> type[BaseHTTPRequestHandler]:
    class H(BaseHTTPRequestHandler):
        server_version = "maidmlx"

        def _send(self, code: int, obj: dict) -> None:
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/props":
                self._send(200, app.props())
            elif self.path == "/health":
                self._send(200, {"status": "ok"})
            elif self.path in ("/v1/models", "/models"):
                self._send(200, {"object": "list", "data": [{"id": app.model_name, "object": "model"}]})
            else:
                self._send(404, {"error": {"message": "not found"}})

        def do_POST(self):
            if self.path not in ("/v1/chat/completions", "/chat/completions"):
                self._send(404, {"error": {"message": "not found"}})
                return
            try:
                n = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self._send(411, {"error": {"message": "Content-Length required"}})
                return
            if not 0 < n <= MAX_BODY:
                self._send(413, {"error": {"message": f"body must be 1 to {MAX_BODY} bytes"}})
                return
            code, obj = app.complete(self.rfile.read(n))
            self._send(code, obj)

        def log_message(self, fmt, *args):  # one line per request, no bodies (they hold sample text)
            print(f"maidmlx: {self.command} {self.path} {args[1] if len(args) > 1 else ''}", flush=True)

    return H


def make_server(app: App, host: str, port: int) -> HTTPServer:
    if host not in LOOPBACK:
        raise ValueError(f"maidmlx listens on the loopback interface only, not {host}")
    return HTTPServer((host, port), handler(app))


def quant_of(path: str) -> str | None:
    """Weight bits from an MLX model's config.json ("4bit"), or None."""
    try:
        with open(f"{path}/config.json") as f:
            q = (json.load(f) or {}).get("quantization") or {}
    except (OSError, ValueError, AttributeError):
        return None
    bits = q.get("bits") if isinstance(q, dict) else None
    return f"{bits}bit" if isinstance(bits, int) else None


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="maidmlx", description=__doc__.split("\n\n")[0])
    p.add_argument("--model", required=True, help="MLX model folder (config.json, *.safetensors, tokenizer)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--ctx", type=int, default=16384)
    p.add_argument("--model-name", default="qwen3.5-9b", help="the name /v1/models answers with")
    p.add_argument("--memory-limit", type=int, help="bytes MLX may allocate (set by maid serve)")
    a = p.parse_args(argv)
    if a.host not in LOOPBACK:
        print(f"maidmlx: refusing to listen on {a.host}: loopback only", flush=True)
        return 2
    print(f"maidmlx: loading {a.model}", flush=True)
    engine = Engine(a.model, a.ctx, a.memory_limit)
    srv = make_server(App(engine, a.model_name, a.ctx, quant_of(a.model)), a.host, a.port)
    print(f"maidmlx: listening on http://{a.host}:{a.port}/v1", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0

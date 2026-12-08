"""Model backends.

`OpenAICompatModel` talks to any OpenAI-compatible endpoint (llama.cpp `llama-server`,
vLLM, SGLang) and constrains every reply to a JSON schema, so a claim without an
evidence ID from the live store cannot be generated. Thinking is turned off for
these short structured steps (see the design doc's "Thinking mode").

`HeuristicModel` (in heuristic.py) needs no model at all: it writes claims by reading
the same evidence text a model would see. It is the offline baseline and test double.
"""

from __future__ import annotations

import json
from typing import Any, Protocol

import requests


class Model(Protocol):
    name: str

    def act(self, messages: list[dict], schema: dict, ctx: Any) -> dict: ...

    def judge(self, claim: dict, evidence: list[str]) -> bool | None: ...


class ModelError(Exception):
    pass


JUDGE_SYSTEM = ("You check reverse-engineering claims against tool output. Answer supported=true only if the "
                "evidence shows what the claim says. If the claim goes beyond the evidence, contradicts it, or "
                "draws a conclusion the numbers do not support, answer false.")


class OpenAICompatModel:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080/v1",
        model: str = "qwen3.5-4b",
        api_key: str | None = None,
        timeout: float = 600,  # a single-slot local server queues requests from all workers
        temperature: float = 0.2,
        max_tokens: int = 2048,  # four claims with quoted cites can pass 1024 (three cut-off replies on stb_image)
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.name = f"openai-compat:{model}"
        self.timeout = timeout
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.session = requests.Session()
        if api_key:
            self.session.headers["Authorization"] = f"Bearer {api_key}"

    def slots(self) -> int | None:
        """Parallel request slots the server offers (llama-server /props), or None if unknown."""
        root = self.base_url[:-3] if self.base_url.endswith("/v1") else self.base_url
        try:
            r = self.session.get(root + "/props", timeout=5)
            n = r.json().get("total_slots") if r.ok else None
        except (requests.RequestException, ValueError, AttributeError):
            return None
        return n if isinstance(n, int) and 0 < n <= 64 else None

    def _chat(self, messages: list[dict], schema: dict, max_tokens: int | None = None, retry: bool = True) -> dict:
        body = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": max_tokens or self.max_tokens,
            "response_format": {"type": "json_schema", "json_schema": {"name": "step", "strict": True,
                                                                        "schema": schema}},
            "chat_template_kwargs": {"enable_thinking": False},
        }
        try:
            r = self.session.post(f"{self.base_url}/chat/completions", json=body, timeout=self.timeout)
            r.raise_for_status()
            choice = r.json()["choices"][0]
            if choice.get("finish_reason") == "length":
                budget = body["max_tokens"]
                if retry:  # a cut-off reply is never valid JSON: ask once more with twice the room
                    return self._chat(messages, schema, max_tokens=2 * budget, retry=False)
                raise ModelError(f"model reply cut off at {budget} tokens")
            out = json.loads(choice["message"]["content"])
        except (requests.RequestException, KeyError, IndexError, ValueError) as e:
            raise ModelError(f"model call failed: {e}") from e
        if not isinstance(out, dict):
            raise ModelError("model reply is not a JSON object")
        return out

    def act(self, messages: list[dict], schema: dict, ctx: Any = None) -> dict:
        return self._chat(messages, schema)

    def judge_all(self, claims: list[dict], evidence: list[str]) -> list[bool | None]:
        """One call for a task's claims: one model call instead of one per claim on a busy slot."""
        if len(claims) == 1:
            return [self.judge(claims[0], evidence)]
        n = len(claims)
        schema = {"type": "object", "properties": {"supported": {
            "type": "array", "items": {"type": "boolean"}, "minItems": n, "maxItems": n}},
            "required": ["supported"], "additionalProperties": False}
        listed = "\n".join(f"{k + 1}. {c['claim']}" for k, c in enumerate(claims))
        msgs = [
            {"role": "system", "content": JUDGE_SYSTEM + " Give one verdict per claim, in order."},
            {"role": "user", "content": "EVIDENCE:\n" + "\n\n".join(evidence)[:12000]
             + f"\n\nCLAIMS:\n{listed}\n\nFor each claim: does the evidence support it?"},
        ]
        try:
            out = self._chat(msgs, schema, max_tokens=16 + 8 * n)["supported"]
        except (ModelError, KeyError):
            return [None] * n
        if not isinstance(out, list) or len(out) != n:
            return [None] * n
        return [bool(v) if isinstance(v, bool) else None for v in out]

    def judge(self, claim: dict, evidence: list[str]) -> bool | None:
        schema = {"type": "object", "properties": {"supported": {"type": "boolean"}},
                  "required": ["supported"], "additionalProperties": False}
        msgs = [
            {"role": "system", "content": JUDGE_SYSTEM},
            {"role": "user", "content": "EVIDENCE:\n" + "\n\n".join(evidence)[:12000]
             + f"\n\nCLAIM: {claim['claim']}\n\nDoes the evidence support the claim?"},
        ]
        try:
            return bool(self._chat(msgs, schema, max_tokens=32)["supported"])
        except (ModelError, KeyError):
            return None

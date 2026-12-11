"""Hosted model providers: Claude (Anthropic API) and OpenAI, beside the local servers.

maid's default is a small model on this machine (llama-server or maidmlx, both OpenAI-compatible
HTTP servers, in llm.py). This module adds two opt-in providers that run in someone else's data
centre: `--provider anthropic` and `--provider openai`. They are for a frontier-model baseline (how
far is the 9B from the best hosted model on the same evidence and the same checks?) and for users
whose samples may leave the machine.

What they keep from the local path, unchanged:

- the same prompts, tools and checks: every reply is constrained to the step's JSON schema by the
  provider's structured outputs, then checked again by schemacheck.py, so a claim still cannot
  cite evidence the store does not hold;
- graceful failure: rate limits (429), overload (529) and outages (5xx, timeouts, no network) are
  retried by the official SDK (it honours Retry-After), then raise ModelUnavailable, so the worker
  gives the task back unharmed and a --fallback-endpoint (a local model) answers meanwhile. A bad
  request or a refusal is a bad reply (ModelError), like one that does not parse;
- accounting: tokens per purpose, as before, plus cached tokens, refusals, fallbacks and an
  estimated cost in US dollars from the price table below.

What differs, and why:

- Data leaves the machine. Disassembly, strings and decoded data go to the provider. maid asks for
  the user's confirmation (the `remote-endpoint` grant, authority.py) before the first request and
  prints EGRESS_WARNING. OpenAI requests are sent with store=false.
- No temperature or seed: current Claude models reject sampling parameters, and OpenAI's reasoning
  models ignore or reject them. Runs are not bit-for-bit repeatable; self-consistency samples
  (--author-votes) differ by the model's own sampling.
- Thinking is on (it cannot be turned off on Claude Opus 5.5); `--effort` sets how much. The
  plain-text reason-first step (--reason-first) is skipped: the model already reasons first.
- The schemas are adapted (adapt_schema): providers do not enforce some keywords maid uses
  (maxLength, maxItems, pattern, numeric bounds), so those are taken out of the request and said in
  the field's description instead; schemacheck still enforces them on the reply. OpenAI's strict
  mode also wants every property required, so optional ones become nullable and nulls are dropped
  from the reply again. A schema whose root is not an object (a step is "a tool call or claims") is
  wrapped in one.

API keys are read from the environment only (ANTHROPIC_API_KEY, OPENAI_API_KEY; the Anthropic SDK
also finds an `ant auth login` profile), never from a flag, and never logged, recorded or stored.
The SDKs are optional extras: pip install 'maid[claude]' or 'maid[openai]'.
"""

from __future__ import annotations

import copy
import json
import os
import time
from typing import Any

from . import schemacheck
from .llm import DEFAULT_MODEL, ModelError, ModelUnavailable, OpenAICompatModel, record

PROVIDERS = ("local", "anthropic", "openai")
HOSTED = ("anthropic", "openai")

# Defaults (checked 2026-12-10): the current flagship of each. Name a cheaper one with --model-name.
PROVIDER = {
    "anthropic": {"model": "claude-opus-5-5", "base_url": "https://api.anthropic.com",
                  "key_env": "ANTHROPIC_API_KEY", "extra": "claude", "label": "Anthropic (Claude)"},
    "openai": {"model": "gpt-6.2-astra", "base_url": "https://api.openai.com/v1",
               "key_env": "OPENAI_API_KEY", "extra": "openai", "label": "OpenAI"},
}

# US dollars per million tokens: input, output, cache read, cache write. List prices on 2026-12-10
# (Anthropic's model table; OpenAI's model pages). A model not listed is counted in tokens, not dollars.
PRICES: dict[str, tuple[float, float, float, float]] = {
    "claude-fable-5-2": (8.0, 40.0, 0.20, 10.0),
    "claude-opus-5-5": (4.0, 20.0, 0.20, 5.0),
    "claude-opus-5": (5.0, 25.0, 0.50, 6.25),
    "claude-opus-4-8": (5.0, 25.0, 0.50, 6.25),
    "claude-sonnet-5-5": (2.0, 10.0, 0.10, 2.5),
    "claude-sonnet-5": (2.0, 10.0, 0.20, 2.5),
    "claude-haiku-5-5": (0.10, 0.50, 0.01, 0.125),
    "gpt-6.2-astra": (8.0, 40.0, 0.40, 0.0),
    "gpt-6.2-sol": (2.0, 10.0, 0.10, 0.0),
    "gpt-6.1-terra": (1.0, 5.0, 0.10, 0.0),
    "gpt-6-luna": (0.10, 0.50, 0.01, 0.0),
}
PRICES_AS_OF = "2026-12-10"

# Claude models that take server-side refusal fallbacks (beta): a request a safety classifier declines
# (malware analysis can trip the cyber classifier) is re-run on a model that may answer, in the same call.
# usage counts these ("fallbacks"), and the reply's model is recorded, so a baseline says who answered.
FALLBACK_BETA = "server-side-fallback-2026-07-01"
FALLBACK_MODELS = {"claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5"}

EFFORTS = ("low", "medium", "high", "xhigh", "max")
DEFAULT_EFFORT = "medium"
THINK_ROOM = 16000  # thinking counts against the output cap on both providers: room on top of maid's own cap
SDK_RETRIES = 4  # the SDK's own backoff (exponential, honours Retry-After) before maid calls it an outage
DROPPED = ("minLength", "maxLength", "pattern", "minimum", "maximum", "minItems", "maxItems", "format")


def egress_warning(provider: str, role: str = "the model") -> str:
    label = PROVIDER[provider]["label"]
    return (f"maid: WARNING: {role} runs on {label}'s servers. The binary's disassembly, strings, decoded "
            f"data and maid's notes about it will leave this machine and be processed under {label}'s "
            "terms. Do not use a hosted provider for samples that must stay private (incident data, "
            "unreleased malware, client files). Local models (the default) keep everything here.")


def price_of(model: str) -> tuple[float, float, float, float] | None:
    return PRICES.get(model)


def _hint(schema: dict) -> str:
    """The constraints adapt_schema takes out, said in words for the model."""
    parts = []
    if "maxItems" in schema:
        parts.append(f"at most {schema['maxItems']} items")
    if schema.get("minItems"):
        parts.append(f"at least {schema['minItems']} items")
    if "maxLength" in schema:
        parts.append(f"at most {schema['maxLength']} characters")
    if schema.get("minLength"):
        parts.append(f"at least {schema['minLength']} characters")
    if "pattern" in schema:
        parts.append(f"must match the regular expression {schema['pattern']}")
    if "minimum" in schema:
        parts.append(f"at least {schema['minimum']}")
    if "maximum" in schema:
        parts.append(f"at most {schema['maximum']}")
    return "; ".join(parts)


def _adapt(schema: Any, nullable_optionals: bool) -> Any:
    if not isinstance(schema, dict):
        return schema
    out = {}
    for k, v in schema.items():
        if k in DROPPED:
            continue
        if k == "properties" and isinstance(v, dict):
            out[k] = {name: _adapt(s, nullable_optionals) for name, s in v.items()}
        elif k == "items":
            out[k] = _adapt(v, nullable_optionals)
        elif k == "anyOf" and isinstance(v, list):
            out[k] = [_adapt(s, nullable_optionals) for s in v]
        else:
            out[k] = copy.deepcopy(v)
    hint = _hint(schema)
    if hint:
        out["description"] = (schema.get("description", "") + " (" + hint + ")").strip()
    if out.get("type") == "object" or "properties" in out:
        out["additionalProperties"] = False  # both providers require it on every object
        props = out.get("properties", {})
        required = list(out.get("required", []))
        if nullable_optionals:
            for name in props:
                if name not in required:
                    props[name] = {"anyOf": [props[name], {"type": "null"}]}
            out["required"] = list(props)
        elif required:
            out["required"] = required
    return out


def adapt_schema(schema: dict, provider: str) -> tuple[dict, bool]:
    """(the schema to send, whether it was wrapped). The reply is checked against the original."""
    wrapped = schema.get("type") != "object"
    root = {"type": "object", "properties": {"step": schema}, "required": ["step"],
            "additionalProperties": False} if wrapped else schema
    return _adapt(root, nullable_optionals=provider == "openai"), wrapped


def drop_nulls(value: Any, schema: Any) -> Any:
    """Undo the nullable optionals of OpenAI's strict mode: a null where the original schema has an
    optional property means the property was left out. Nulls the schema does allow are kept."""
    if not isinstance(schema, dict):
        return value
    if "anyOf" in schema and isinstance(schema["anyOf"], list):
        first = None
        for s in schema["anyOf"]:
            cleaned = drop_nulls(value, s)
            first = cleaned if first is None else first
            try:
                if not schemacheck.check(cleaned, s):
                    return cleaned
            except ValueError:
                continue
        return value if first is None else first
    if isinstance(value, dict) and isinstance(schema.get("properties"), dict):
        props, required = schema["properties"], set(schema.get("required", []))
        out = {}
        for k, v in value.items():
            if v is None and k not in required and k in props:
                continue
            out[k] = drop_nulls(v, props.get(k))
        return out
    if isinstance(value, list) and isinstance(schema.get("items"), dict):
        return [drop_nulls(v, schema["items"]) for v in value]
    return value


def _transient(e: Exception) -> bool:
    """An outage or a limit (wait, fall back, give the task back), not a bad request.

    Classified by HTTP status and the SDKs' connection error names, so it holds for both SDKs and
    for the fakes the tests use: 408, 409, 429, 5xx and 529 (overloaded), and 401/402/403 (a key
    or account problem that the user fixes outside maid; the run waits rather than burn attempts)."""
    status = getattr(e, "status_code", None)
    if isinstance(status, int):
        return status in (401, 402, 403, 408, 409, 429) or status >= 500
    return type(e).__name__ in ("APIConnectionError", "APITimeoutError") or isinstance(e, (ConnectionError,
                                                                                            TimeoutError))


def _why(e: Exception) -> str:
    """A short, key-free description of an SDK error."""
    status = getattr(e, "status_code", None)
    msg = str(getattr(e, "message", "") or e).replace("\n", " ")[:200]
    return f"{type(e).__name__}{f' {status}' if status else ''}: {msg}"


def _split_system(messages: list[dict]) -> tuple[str, list[dict]]:
    """Leading system messages become the system prompt; any later one is sent as a user turn, which
    both providers accept on every model."""
    system, rest, leading = [], [], True
    for m in messages:
        if m.get("role") == "system" and leading:
            system.append(str(m.get("content", "")))
            continue
        leading = False
        role = m.get("role") if m.get("role") in ("user", "assistant") else "user"
        rest.append({"role": role, "content": str(m.get("content", ""))})
    if not rest or rest[0]["role"] != "user":
        rest.insert(0, {"role": "user", "content": "Begin."})
    return "\n\n".join(system), rest


class HostedModel(OpenAICompatModel):
    """Common ground of the hosted providers: everything OpenAICompatModel does around a call (the
    judge's batching and halving, critique, votes, accounting) with the call itself replaced."""

    provider = ""

    def __init__(self, model: str | None = None, base_url: str | None = None, timeout: float = 600,
                 max_tokens: int = 2048, effort: str = DEFAULT_EFFORT, client: Any = None,
                 reason_first: bool = False, api_key_env: str | None = None):
        from .llm import Usage
        spec = PROVIDER[self.provider]
        # OpenAICompatModel.__init__ is not called: it opens an HTTP session for a local server
        self.base_url = (base_url or spec["base_url"]).rstrip("/")
        self.model = model or spec["model"]
        self.timeout = timeout
        self.max_tokens = max_tokens
        self.retry_delays = ()
        self.usage = Usage()
        self.name = f"{self.provider}:{self.model}"
        self.temperature = None  # not sent: see the module docstring
        self.seed = None
        self.effort = effort if effort in EFFORTS else DEFAULT_EFFORT
        self.reason_first = False  # the model reasons before it answers already
        self.asked_reason_first = reason_first
        self.key_env = api_key_env or spec["key_env"]
        self._client = client
        self._custom_base = base_url not in (None, spec["base_url"])

    # --- the server-side helpers llama-server has and a hosted API does not
    def props(self) -> dict | None:
        return None

    def slots(self) -> int | None:
        return None

    def context_tokens(self) -> int | None:
        return None

    def _reason(self, messages, purpose, meta) -> str:
        return ""

    def client(self):
        if self._client is None:
            self._client = self._make_client()
        return self._client

    def _sdk(self):
        spec = PROVIDER[self.provider]
        try:
            return __import__(self.provider)
        except ImportError as e:
            raise ModelUnavailable(f"--provider {self.provider} needs the {self.provider} package: "
                                   f"pip install 'maid[{spec['extra']}]'") from e

    def reachable(self) -> str | None:
        """None when the provider answers for this key and model; else why not, without the key."""
        try:
            c = self.client()
            if getattr(self, "chatgpt", False):  # the flow's model list has its own shape; a token is enough
                return None
            c.with_options(timeout=15, max_retries=1).models.retrieve(self.model)
        except ModelUnavailable as e:
            return str(e)
        except Exception as e:  # noqa: BLE001 - the SDKs raise their own classes; each becomes one line
            status = getattr(e, "status_code", None)
            if status == 401:
                return f"{self.provider} refused the API key (set {self.key_env}; it is read from the environment only)"
            if status == 404:
                return f"{self.provider} has no model named {self.model!r} (check --model-name)"
            return f"{self.provider} did not answer: {_why(e)}"
        return None

    def _chat(self, messages: list[dict], schema: dict, max_tokens: int | None = None, retry: bool = True,
              kind: str = "act", meta: dict | None = None, purpose: str = "author", seed: int | None = None,
              temperature: float | None = None) -> dict:
        sent, wrapped = adapt_schema(schema, self.provider)
        budget = (max_tokens or self.max_tokens) + THINK_ROOM
        t0 = time.monotonic()
        try:
            text, stop, info = self._call(messages, sent, budget)
        except ModelError:
            raise
        except Exception as e:  # noqa: BLE001 - SDK errors, classified by status (see _transient)
            if _transient(e):
                raise ModelUnavailable(f"{self.provider} unavailable after retries: {_why(e)}") from e
            raise ModelError(f"{self.provider} call failed: {_why(e)}") from e
        self._count_hosted(purpose, info, time.monotonic() - t0)
        if stop == "length":
            if retry:  # a cut-off reply is never valid JSON: ask once more with twice the room
                return self._chat(messages, schema, max_tokens=2 * (max_tokens or self.max_tokens), retry=False,
                                  kind=kind, meta=meta, purpose=purpose)
            raise ModelError(f"model reply cut off at {budget} tokens")
        if stop == "refusal":
            raise ModelError(f"{self.provider} declined to answer ({info.get('refusal') or 'no category'})")
        try:
            out = json.loads(text)
        except (TypeError, ValueError) as e:
            raise ModelError(f"model call failed: {e}") from e
        if not isinstance(out, dict):
            raise ModelError("model reply is not a JSON object")
        if wrapped:
            out = out.get("step")
        if self.provider == "openai":
            out = drop_nulls(out, schema)
        if not isinstance(out, dict):
            raise ModelError("model reply is not a JSON object")
        problem = schemacheck.check(out, schema)
        if problem:
            raise ModelError(f"model reply breaks the schema: {problem[:200]}")
        record(kind, messages, schema, out, {"model": self.model, "provider": self.provider,
                                             "served_by": info.get("served_by"), **(meta or {})})
        return out

    def _count_hosted(self, purpose: str, info: dict, seconds: float) -> None:
        served = info.get("served_by")
        fell_back = bool(served) and served != self.model
        # a fallback answer is billed as the model that answered; maid's table may not price it
        p = None if info.get("plan") else (price_of(served) if fell_back else None) or price_of(self.model)
        cost = None
        if info.get("plan"):  # Sign in with ChatGPT: the user's plan pays, not API credit
            self.usage.add(purpose, info["prompt"], info["completion"], seconds,
                           cached_tokens=info["cache_read"], refusals=int(info.get("refusal") is not None),
                           fallbacks=0, plan_calls=1)
            return
        if p:
            fresh = info["prompt"] - info["cache_read"] - info["cache_write"]
            cost = (fresh * p[0] + info["completion"] * p[1] + info["cache_read"] * p[2]
                    + info["cache_write"] * p[3]) / 1e6
        self.usage.add(purpose, info["prompt"], info["completion"], seconds,
                       cached_tokens=info["cache_read"], refusals=int(info.get("refusal") is not None),
                       fallbacks=int(fell_back), **({f"fallback_by:{served}": 1} if fell_back else {}),
                       **({"cost_usd": cost} if cost is not None else {"unpriced_calls": 1}))

    def _call(self, messages: list[dict], schema: dict, max_tokens: int) -> tuple[str, str, dict]:
        """(reply text, "stop" | "length" | "refusal", token info). Raises the SDK's errors."""
        raise NotImplementedError


def saved_key(provider: str) -> str | None:
    """A key saved by `maid login` (credentials.py), used only when the environment has none."""
    from . import credentials
    return credentials.api_key(provider)[0]


def _n(v) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0


class AnthropicModel(HostedModel):
    """Claude through the Messages API, with JSON outputs (output_config.format)."""

    provider = "anthropic"

    def _make_client(self):
        sdk = self._sdk()
        key = os.environ.get(self.key_env) or saved_key(self.provider)
        kw: dict = {"max_retries": SDK_RETRIES, "timeout": self.timeout}
        if key:
            kw["api_key"] = key
        if self._custom_base:
            kw["base_url"] = self.base_url
        return sdk.Anthropic(**kw)  # with no key, the SDK finds an `ant auth login` profile

    def _call(self, messages, schema, max_tokens):
        system, msgs = _split_system(messages)
        kw: dict = {"model": self.model, "max_tokens": max_tokens, "messages": msgs,
                    "output_config": {"format": {"type": "json_schema", "schema": schema}, "effort": self.effort},
                    "cache_control": {"type": "ephemeral"}}  # the evidence-first prompt prefix repeats per step
        if system:
            kw["system"] = system
        c = self.client()
        if self.model in FALLBACK_MODELS:
            r = c.beta.messages.create(betas=[FALLBACK_BETA], fallbacks="default", **kw)
        else:
            r = c.messages.create(**kw)
        u = getattr(r, "usage", None)
        read, write = _n(getattr(u, "cache_read_input_tokens", 0)), _n(getattr(u, "cache_creation_input_tokens", 0))
        info = {"prompt": _n(getattr(u, "input_tokens", 0)) + read + write, "completion": _n(getattr(u, "output_tokens", 0)),
                "cache_read": read, "cache_write": write, "served_by": getattr(r, "model", None), "refusal": None}
        stop = getattr(r, "stop_reason", None)
        if stop == "refusal":
            d = getattr(r, "stop_details", None)
            info["refusal"] = getattr(d, "category", None) or "refusal"
            return "", "refusal", info
        text = "".join(getattr(b, "text", "") for b in (getattr(r, "content", None) or [])
                       if getattr(b, "type", None) == "text")
        return text, "length" if stop == "max_tokens" else "stop", info


PLAIN_HINT = ("Reply with one JSON object only, no prose and no code fence. It must validate against this "
              "JSON schema: ")


def _schema_refused(e: Exception) -> bool:
    """A 400 that names the structured-output parameter (the ChatGPT flow may not take it)."""
    msg = str(getattr(e, "message", "") or e).lower()
    return any(w in msg for w in ("text.format", "json_schema", "response_format", "structured"))


def _json_object(text: str) -> str:
    """The JSON object in a reply asked for in words: a code fence or a line around it is dropped."""
    t = (text or "").strip()
    if t.startswith("```"):
        t = t.split("\n", 1)[1] if "\n" in t else ""
        t = t.rsplit("```", 1)[0]
    i, j = t.find("{"), t.rfind("}")
    return t[i:j + 1] if 0 <= i < j else t


class OpenAIModel(HostedModel):
    """OpenAI through the Responses API, with strict JSON schema output and store=false."""

    provider = "openai"

    chatgpt = False  # this model draws on a ChatGPT plan through Sign in with ChatGPT (chatgpt_login.py)
    plain = False  # the flow refused maid's JSON schema: ask in words, schemacheck still enforces it

    def _make_client(self):
        """An API key ($OPENAI_API_KEY, then one saved by `maid login openai`) wins; without one, a
        saved Sign in with ChatGPT is used."""
        sdk = self._sdk()
        key = os.environ.get(self.key_env) or saved_key(self.provider)
        if not key and not self._custom_base:
            from . import chatgpt_login
            try:
                key = chatgpt_login.access_token()
            except chatgpt_login.SignInError as e:
                raise ModelUnavailable(str(e)) from None
            self.chatgpt = bool(key)
            self._token = key
        if not key:
            raise ModelUnavailable(f"--provider openai needs {self.key_env} in the environment, a key "
                                   "saved with `maid login openai`, or `maid login openai --chatgpt`")
        kw: dict = {"api_key": key, "max_retries": SDK_RETRIES, "timeout": self.timeout}
        if self._custom_base:
            kw["base_url"] = self.base_url
        return sdk.OpenAI(**kw)

    def client(self):
        """A ChatGPT access token lasts about an hour: a run longer than that gets a renewed one."""
        if self._client is not None and self.chatgpt:
            from . import chatgpt_login
            try:
                tok = chatgpt_login.access_token()
            except chatgpt_login.SignInError as e:
                raise ModelUnavailable(str(e)) from None
            if tok != getattr(self, "_token", None):
                self._client = None
        return super().client()

    def _request(self, messages, schema, max_tokens) -> dict:
        system, msgs = _split_system(messages)
        kw: dict = {"model": self.model, "input": msgs, "max_output_tokens": max_tokens, "store": False,
                    "reasoning": {"effort": self.effort if self.effort in ("low", "medium", "high") else "high"},
                    "text": {"format": {"type": "json_schema", "name": "step", "strict": True, "schema": schema}}}
        if system:
            kw["instructions"] = system
        if self.chatgpt:  # what the ChatGPT flow requires: streamed, unstored, no output cap
            kw.pop("max_output_tokens")
            kw["stream"] = True
        if self.plain:  # no schema enforcement on the server: the schema goes in the words instead
            kw.pop("text")
            kw["instructions"] = (system + "\n\n" if system else "") + PLAIN_HINT + json.dumps(schema)
        return kw

    def _create(self, kw: dict):
        c = self.client().responses
        if not kw.get("stream"):
            return c.create(**kw)
        final = None
        for ev in c.create(**kw):  # the last event carries the whole response
            t = getattr(ev, "type", "")
            if t in ("response.completed", "response.incomplete", "response.failed"):
                final = getattr(ev, "response", None)
            elif t == "error":
                raise ModelError(f"openai stream error: {getattr(ev, 'message', '') or getattr(ev, 'code', '')}")
        if final is None:
            raise ModelUnavailable("openai stream ended without a response")
        if getattr(final, "status", None) == "failed":
            code = getattr(getattr(final, "error", None), "code", "") or ""
            if code.startswith("subscription_sharing_usage"):
                raise ModelUnavailable(f"your ChatGPT plan's usage for maid is used up or unavailable ({code}); "
                                       "wait for it to reset, or use an API key")
            raise ModelError(f"openai response failed: {code or 'no code'}")
        return final

    def _call(self, messages, schema, max_tokens):
        self.client()  # sets self.chatgpt before the request is shaped
        kw = self._request(messages, schema, max_tokens)
        try:
            r = self._create(kw)
        except Exception as e:  # noqa: BLE001
            if not (self.chatgpt and not self.plain and getattr(e, "status_code", None) == 400
                    and _schema_refused(e)):
                raise
            self.plain = True  # once for this model: the flow does not take text.format
            r = self._create(self._request(messages, schema, max_tokens))
        u = getattr(r, "usage", None)
        cached = _n(getattr(getattr(u, "input_tokens_details", None), "cached_tokens", 0))
        info = {"prompt": _n(getattr(u, "input_tokens", 0)), "completion": _n(getattr(u, "output_tokens", 0)),
                "cache_read": cached, "cache_write": 0, "served_by": getattr(r, "model", None), "refusal": None}
        if self.model and isinstance(info["served_by"], str) and info["served_by"].startswith(self.model):
            info["served_by"] = self.model  # OpenAI answers with a dated snapshot of the same model
        text, refusal = "", None
        for item in getattr(r, "output", None) or []:
            for part in getattr(item, "content", None) or []:
                t = getattr(part, "type", None)
                if t == "output_text":
                    text += getattr(part, "text", "") or ""
                elif t == "refusal":
                    refusal = getattr(part, "refusal", None) or "refusal"
        if self.plain:
            text = _json_object(text)
        if self.chatgpt:
            info["plan"] = True
        if refusal is not None and not text:
            info["refusal"] = str(refusal)[:80]
            return "", "refusal", info
        if getattr(r, "status", None) == "incomplete":
            reason = getattr(getattr(r, "incomplete_details", None), "reason", None)
            if reason == "content_filter":
                info["refusal"] = "content_filter"
                return "", "refusal", info
            return text, "length", info
        return text, "stop", info


def make_model(provider: str, model: str | None = None, endpoint: str | None = None, *,
               api_key: str | None = None, reason_first: bool = False, max_tokens: int = 2048,
               effort: str = DEFAULT_EFFORT):
    """The model object for a provider. local: an OpenAI-compatible server at `endpoint`."""
    if provider in (None, "", "local"):
        kw = {"reason_first": reason_first}
        if max_tokens != 2048:
            kw["max_tokens"] = max_tokens
        return OpenAICompatModel(endpoint or "http://127.0.0.1:8080/v1", model or DEFAULT_MODEL, api_key, **kw)
    cls = {"anthropic": AnthropicModel, "openai": OpenAIModel}.get(provider)
    if cls is None:
        raise ValueError(f"unknown provider {provider!r}; one of {', '.join(PROVIDERS)}")
    return cls(model, endpoint, max_tokens=max_tokens, effort=effort, reason_first=reason_first)


def default_endpoint(provider: str) -> str | None:
    return PROVIDER[provider]["base_url"] if provider in PROVIDER else None


def cost_line(usage: dict) -> str | None:
    """One line for a report: calls, tokens and dollars over every role and purpose that ran on a hosted
    model; None when nothing did."""
    calls = toks = cached = refusals = fallbacks = unpriced = plan = 0
    cost, hosted, by_model = 0.0, False, {}
    for by_purpose in (usage or {}).values():
        for u in (by_purpose or {}).values():
            if not isinstance(u, dict) or not any(k in u for k in ("cost_usd", "unpriced_calls", "cached_tokens")):
                continue
            hosted = True
            calls += u.get("calls", 0)
            toks += u.get("prompt_tokens", 0) + u.get("completion_tokens", 0)
            cached += u.get("cached_tokens", 0)
            refusals += u.get("refusals", 0)
            fallbacks += u.get("fallbacks", 0)
            unpriced += u.get("unpriced_calls", 0)
            plan += u.get("plan_calls", 0)
            cost += u.get("cost_usd", 0.0)
            for k, v in u.items():
                if k.startswith("fallback_by:"):
                    by_model[k.split(":", 1)[1]] = by_model.get(k.split(":", 1)[1], 0) + v
    if not hosted:
        return None
    out = (f"- **Hosted model use**: {calls:,} calls, {toks:,} tokens ({cached:,} read from the provider's cache), "
           f"about ${cost:,.2f} at list prices of {PRICES_AS_OF}")
    if unpriced:
        out += f" ({unpriced:,} calls to a model with no price in maid's table are not in that sum)"
    if plan:
        out += f" ({plan:,} calls drew on your ChatGPT plan through Sign in with ChatGPT, not on API credit)"
    if refusals or fallbacks:
        out += f"; {refusals} declined by the provider, {fallbacks} answered by its fallback model"
        if by_model:
            out += " (" + ", ".join(f"{m}: {n}" for m, n in sorted(by_model.items())) + ")"
    return out

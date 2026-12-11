"""Model backends.

`OpenAICompatModel` talks to any OpenAI-compatible endpoint (llama.cpp `llama-server`,
maid's own MLX server `maidmlx` on Apple Silicon, vLLM, SGLang) and constrains every reply to a
JSON schema, so a claim without an evidence ID from the live store cannot be generated. The
reply is checked against the schema again here (schemacheck.py), because not every server
enforces it. Thinking is turned off for these short structured steps (see the design doc's
"Thinking mode").

`HeuristicModel` (in heuristic.py) needs no model at all: it writes claims by reading
the same evidence text a model would see. It is the offline baseline and test double.
"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Protocol

import requests

from . import schemacheck
from .authority import UNTRUSTED_NOTE, fence


class Model(Protocol):
    name: str

    def act(self, messages: list[dict], schema: dict, ctx: Any) -> dict: ...

    def judge(self, claim: dict, evidence: list[str]) -> bool | None: ...


class ModelError(Exception):
    pass


class ModelUnavailable(ModelError):
    """The server could not be reached, timed out, or answered 5xx, even after retries.

    Unlike a bad reply, this says nothing about the task: the caller gives the task back
    (or waits, or falls back) instead of counting it as an attempt."""


RETRY_DELAYS = (1.0, 2.0, 4.0, 8.0)  # a restarting llama-server answers 503 while it loads


JUDGE_SYSTEM = ("You check reverse-engineering claims against tool output. Answer supported=true only if the "
                "evidence shows what the claim says. If the claim goes beyond the evidence, contradicts it, or "
                "draws a conclusion the numbers do not support, answer false. Check every concrete detail "
                "against the lines: each address, register, argument order, number, loop direction, and which "
                "branch leads where. A callee's purpose (printing, logging, encryption, validation) must be "
                "shown by its own code or a cited note, not guessed from its name or its caller. fs:[0x28] "
                "is the compiler's stack canary: a claim that treats it as input, a threshold or data is "
                "false. A fact or label stated in a cited note or proven-facts record counts as shown; it "
                "need not be repeated word for word. Facts proven by code, signature matches and notes in "
                "braces on a line are correct: do not argue against them. Dispute a claim for what its own "
                "words get wrong, not for detail it leaves out. Write the reason first, then the verdict. "
                + UNTRUSTED_NOTE)
# Experimental (docs/ACCURACY.md, "abstaining judge"): with MAID_JUDGE_ABSTAIN=1 the judge answers
# supported, contradicted or not shown, and only "contradicted" strikes. A 4B judge struck true claims
# about as often as false ones (struck claims were 53% true), mostly for "going beyond the evidence";
# this keeps those, marked unjudged, and leaves striking to a shown contradiction. Off until measured.
ABSTAIN_ENV = "MAID_JUDGE_ABSTAIN"
ABSTAIN_VERDICTS = {"supported": True, "contradicted": False, "not shown": None}
JUDGE_ABSTAIN_NOTE = (" Answer with one of three verdicts. supported: the lines show what the claim says. "
                      "contradicted: a line shows that a detail of the claim is wrong (another address, register, "
                      "number, order, branch or callee than the claim says). not shown: the lines neither show "
                      "it nor contradict it. Use contradicted only when you can point to the line that "
                      "disagrees; a claim that goes beyond the evidence without a line against it is not shown.")


def _abstain_system() -> str:
    """JUDGE_SYSTEM with its two-way opening (true only if shown, else false) swapped for the three
    verdicts; every detail rule after it stays."""
    head = JUDGE_SYSTEM.index("Check every concrete detail")
    return "You check reverse-engineering claims against tool output." + JUDGE_ABSTAIN_NOTE + " " + JUDGE_SYSTEM[head:]


def judge_abstains(model: Any = None) -> bool:
    """Whether the judge answers with three verdicts. `--judge-abstain on|off` sets it on the judging
    model (`judge_abstain`), so an A/B run is two commands that differ in one flag and the run records
    which arm it was; a model with no setting follows $MAID_JUDGE_ABSTAIN, as before the flag."""
    own = getattr(model, "judge_abstain", None)
    if isinstance(own, bool):
        return own
    return os.environ.get(ABSTAIN_ENV, "").strip().lower() in ("1", "true", "yes", "on")


RECORD_ENV = "MAID_RECORD_DIR"  # bench/finetune: every request and reply, as JSON lines, one file per process


def record(kind: str, messages: list[dict], schema: dict, reply: Any, meta: dict | None = None) -> None:
    """Append one model call to $MAID_RECORD_DIR/<pid>.jsonl when that is set (`--record-dir`).

    Fine-tuning data (docs/FINETUNE.md) needs the exact prompt the model saw, which the run
    database does not keep. One file per process, so `--procs` workers never share a file; a
    recording that cannot be written is skipped, never a reason to stop the run."""
    d = os.environ.get(RECORD_ENV)
    if not d:
        return
    try:
        os.makedirs(d, exist_ok=True)
        line = json.dumps({"kind": kind, "ts": time.time(), "meta": meta or {}, "messages": messages,
                           "schema": schema, "reply": reply}, ensure_ascii=False)
        with open(os.path.join(d, f"{os.getpid()}.jsonl"), "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except (OSError, TypeError, ValueError):
        pass


# Reason first, then JSON (docs/CALIBRATION.md): JSON-constrained decoding from the first token costs a
# small model accuracy on reasoning (Tam et al., arXiv 2408.02442: 75.1 in text, 48.9 under a schema,
# "nearly identical" to text when it answers freely and converts afterwards). The first call answers in
# words with no schema; the second turns those words into the step's JSON, under the schema as before,
# so every evidence ID and quote is still checked. Closed choices (kind, the tool) stay in the schema.
REASON_ASK = ("Before the JSON, think in plain text (no JSON, at most 200 words): what the code does as a "
              "whole; for each conclusion, the evidence ID and the exact line that shows it; what the "
              "evidence does not show; and whether a tool call (which one, with which arguments) would "
              "answer an open question better than a claim.")
REASON_CONVERT = ("Now write your step as JSON matching the schema: the one tool call your notes asked for, "
                  "or the claims your notes support. Copy every quote exactly from EVIDENCE, not from your "
                  "notes. Leave out anything your notes marked as not shown.")
REASON_TOKENS = 450
REASON_CHARS = 2400

JUDGE_EVIDENCE_CHARS = 16000  # all of a task's cited lines in one call; maid serves 16K tokens of context
CHARS_PER_TOKEN = 2.0  # disassembly and hex tokenize poorly (a guess on the safe side; prose is nearer 4)
MIN_JUDGE_CHARS = 2000


def judge_cap(model) -> int:
    """The most evidence one judge call holds: the run's setting, placed on the model that judges
    (cli._votes: `--judge-chars`, `--limits`), else the default."""
    n = getattr(model, "judge_evidence_chars", None)
    return n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else JUDGE_EVIDENCE_CHARS


SUMMARY_KINDS = ("module", "special", "rollup")


def fit_evidence(texts: list[str], room: int) -> str:
    """The records joined, within `room` characters. When they do not fit, each is cut to an equal
    share, so every record keeps its header and first lines: cutting the joined text at the end
    dropped the last records whole, and the claims citing them were judged on nothing."""
    joined = "\n\n".join(texts)
    if len(joined) <= room or not texts:
        return joined
    per = max(80, room // len(texts) - 2)
    return "\n\n".join(t if len(t) <= per else t[:per - 4] + "\n..." for t in texts)[:room]


class Usage:
    """Inference cost per purpose (author, judge, critic): calls, tokens the server reports, and
    seconds spent waiting for replies. Shared by every worker thread of a run, so it locks."""

    def __init__(self):
        self.lock = threading.Lock()
        self.by: dict[str, dict] = {}

    def add(self, purpose: str, prompt: int, completion: int, seconds: float, **extra: float) -> None:
        """extra: counters a hosted provider adds (hosted.py): cached_tokens, refusals, fallbacks,
        cost_usd, unpriced_calls. A local server's entries keep the four counters only."""
        with self.lock:
            u = self.by.setdefault(purpose, {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "seconds": 0.0})
            u["calls"] += 1
            u["prompt_tokens"] += prompt
            u["completion_tokens"] += completion
            u["seconds"] = round(u["seconds"] + seconds, 3)
            for k, v in extra.items():
                u[k] = round(u.get(k, 0) + v, 6) if isinstance(v, float) else u.get(k, 0) + v

    def snapshot(self) -> dict:
        with self.lock:
            return {k: dict(v) for k, v in self.by.items()}


def merge_usage(*parts: dict) -> dict:
    """Sum usage snapshots: per purpose, every counter added (hosted providers' extra ones too)."""
    out: dict[str, dict] = {}
    for part in parts:
        for purpose, u in (part or {}).items():
            o = out.setdefault(purpose, {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "seconds": 0.0})
            for k, v in (u or {}).items():
                if not isinstance(v, (int, float)) or isinstance(v, bool):
                    continue
                if k == "seconds":
                    o[k] = round(o.get(k, 0) + v, 3)
                elif isinstance(v, float) or isinstance(o.get(k), float):
                    o[k] = round(o.get(k, 0) + v, 6)
                else:
                    o[k] = o.get(k, 0) + v
    return out


def usage_of(model: Any) -> dict:
    """A model's usage snapshot, {} for one that keeps none (the rules)."""
    if model is None:
        return {}
    if hasattr(model, "models"):  # FallbackModel: what each server answered
        return merge_usage(*(usage_of(m) for m in model.models))
    u = getattr(model, "usage", None)
    return u.snapshot() if isinstance(u, Usage) else {}


DEFAULT_MODEL = "qwen3.5-9b"  # 2026-12-09: the 9B's raw claims are true about 19 points more often than
# the 4B's, for about 25 minutes a run instead of 15; the 4B stays an option for speed and low memory


OPTIONAL_FIELDS = ("cache_prompt", "chat_template_kwargs")  # what a stricter server may refuse


class OpenAICompatModel:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080/v1",
        model: str = DEFAULT_MODEL,
        api_key: str | None = None,
        timeout: float = 600,  # a single-slot local server queues requests from all workers
        temperature: float = 0.2,
        max_tokens: int = 2048,  # four claims with quoted cites can pass 1024 (three cut-off replies on stb_image)
        seed: int = 1,  # sent with every request and recorded in the pin, so a run can be repeated (M2.4)
        reason_first: bool = False,  # think in plain text, then convert to the JSON step (REASON_FIRST)
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.name = f"openai-compat:{model}"
        self.timeout = timeout
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.seed = seed
        self.reason_first = reason_first
        self.retry_delays = RETRY_DELAYS
        self.usage = Usage()
        self.session = requests.Session()
        from .authority import is_local
        if is_local(self.base_url):  # a local server: no proxy from the environment may sit in between
            self.session.trust_env = False
        if api_key:
            self.session.headers["Authorization"] = f"Bearer {api_key}"

    def _root(self) -> str:
        return self.base_url[:-3] if self.base_url.endswith("/v1") else self.base_url

    def props(self) -> dict | None:
        """The server's /props (llama-server, maidmlx): model file, build, defaults; None when it has none."""
        try:
            r = self.session.get(self._root() + "/props", timeout=5, allow_redirects=False)
            out = r.json() if r.ok else None
        except (requests.RequestException, ValueError):
            return None
        return out if isinstance(out, dict) else None

    def reachable(self) -> str | None:
        """None when the server answers at all (any HTTP status), else why not. One quick request
        before a run, so a mistyped port is an error, not ten quiet minutes of waiting (review R3)."""
        try:
            self.session.get(self.base_url + "/models", timeout=5, allow_redirects=False)
        except requests.RequestException as e:
            return f"{self.base_url} did not answer: {type(e).__name__}"
        return None

    def slots(self) -> int | None:
        """Parallel request slots the server offers (/props), or None if unknown."""
        n = (self.props() or {}).get("total_slots")
        return n if isinstance(n, int) and not isinstance(n, bool) and 0 < n <= 64 else None

    def _chat(self, messages: list[dict], schema: dict, max_tokens: int | None = None, retry: bool = True,
              kind: str = "act", meta: dict | None = None, purpose: str = "author", seed: int | None = None,
              temperature: float | None = None) -> dict:
        body = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature if temperature is None else temperature,
            "max_tokens": max_tokens or self.max_tokens,
            "response_format": {"type": "json_schema", "json_schema": {"name": "step", "strict": True,
                                                                        "schema": schema}},
            "chat_template_kwargs": {"enable_thinking": False},
            "seed": self.seed if seed is None else seed,
            "cache_prompt": True,  # llama-server reuses the KV cache for the prompt's unchanged prefix (M2.3)
        }
        for k in getattr(self, "_refused", ()):  # fields this server turned down once (see _post_tolerant)
            body.pop(k, None)
        try:
            t0 = time.monotonic()
            r = self._post_tolerant(body)
            reply = r.json()
            self._count(purpose, reply, time.monotonic() - t0)
            choice = reply["choices"][0]
            if choice.get("finish_reason") == "length":
                budget = body["max_tokens"]
                if retry:  # a cut-off reply is never valid JSON: ask once more with twice the room
                    return self._chat(messages, schema, max_tokens=2 * budget, retry=False, kind=kind, meta=meta,
                                      purpose=purpose, seed=seed, temperature=temperature)
                raise ModelError(f"model reply cut off at {budget} tokens")
            out = json.loads(choice["message"]["content"])
        except (requests.RequestException, KeyError, IndexError, ValueError) as e:
            raise ModelError(f"model call failed: {e}") from e
        if not isinstance(out, dict):
            raise ModelError("model reply is not a JSON object")
        problem = schemacheck.check(out, schema)
        if problem:  # a server that ignores response_format (mlx_lm.server, Ollama's MLX engine) gets here
            raise ModelError(f"model reply breaks the schema: {problem[:200]}")
        record(kind, messages, schema, out, {"model": self.model, "seed": self.seed if seed is None else seed,
                                             **({"temperature": temperature} if temperature is not None else {}),
                                             **(meta or {})})
        return out

    def _count(self, purpose: str, reply: Any, seconds: float) -> None:
        """Tokens as the server reports them (OpenAI `usage`); 0 when it reports none."""
        u = reply.get("usage") if isinstance(reply, dict) else None
        u = u if isinstance(u, dict) else {}

        def n(k):
            v = u.get(k)
            return v if isinstance(v, int) and v >= 0 else 0
        self.usage.add(purpose, n("prompt_tokens"), n("completion_tokens"), seconds)

    def _post_tolerant(self, body: dict) -> requests.Response:
        """_post, for servers stricter than llama-server. `cache_prompt` is llama-server's own field
        and `chat_template_kwargs` is not in OpenAI's API: a server that validates its request
        answers 400 or 422 and names the field. Such a field is left out, for this model object from
        then on, and the request sent once more; a refusal that names neither is raised as before
        (a prompt past the context is a 400 too, and dropping fields would not help it)."""
        while True:
            try:
                return self._post(body)
            except requests.HTTPError as e:
                r = e.response
                text = (r.text or "")[:2000] if r is not None and r.status_code in (400, 422) else ""
                named = [k for k in OPTIONAL_FIELDS if k in body and k in text]
                if not named:
                    raise
                self._refused = tuple(dict.fromkeys((*getattr(self, "_refused", ()), *named)))
                for k in named:
                    body.pop(k)

    def _post(self, body: dict) -> requests.Response:
        """POST with retries for transient failures; ModelUnavailable when the server stays away."""
        last: Exception | None = None
        for delay in (*self.retry_delays, None):
            try:
                r = self.session.post(f"{self.base_url}/chat/completions", json=body, timeout=self.timeout,
                                      allow_redirects=False)
                if r.is_redirect or 300 <= r.status_code < 400:  # the grant names this URL, not another
                    raise ModelError(f"model server {self.base_url} redirected ({r.status_code}); refused")
                if r.status_code < 500 and r.status_code not in (408, 429):
                    r.raise_for_status()
                    return r
                # 408 and 429 are "later", like a 5xx: a busy slot or a proxy's rate limit used to count
                # as a bad reply and cost the task its model step
                last = ModelError(f"server answered {r.status_code}")
            except (requests.ConnectionError, requests.Timeout) as e:
                last = e
            if delay is None:
                break
            time.sleep(delay)
        raise ModelUnavailable(f"model server {self.base_url} unavailable: {last}")

    def act(self, messages: list[dict], schema: dict, ctx: Any = None, seed: int | None = None,
            temperature: float | None = None) -> dict:
        """One writer step. seed and temperature override the model's own for this call only
        (self-consistency samples, vote.py); the defaults keep a run repeatable."""
        task = getattr(ctx, "task", None)
        kind = task.get("kind") if isinstance(task, dict) else None
        # summaries over other tasks' notes are the decomposition's own cost: counted apart
        if seed is not None:  # a self-consistency sample (vote.py): straight to JSON, its own seed and temperature
            return self._chat(messages, schema, purpose="vote", seed=seed, temperature=temperature,
                              meta={"task": task.get("id"), "attempt": task.get("attempts")}
                              if isinstance(task, dict) else None)
        purpose = "summary" if kind in SUMMARY_KINDS else "author"
        meta = {"task": task.get("id"), "attempt": task.get("attempts")} if isinstance(task, dict) else None
        if self.reason_first and len(messages) == 2:  # a step, not a repair round (that carries its claim)
            notes = self._reason(messages, purpose, meta)
            if notes:
                return self._chat(messages + [{"role": "assistant", "content": notes},
                                              {"role": "user", "content": REASON_CONVERT}],
                                  schema, kind="act-convert", purpose=purpose, meta=meta)
        return self._chat(messages, schema, purpose=purpose, meta=meta)

    def _reason(self, messages: list[dict], purpose: str, meta: dict | None) -> str:
        """The free-text half of reason-first: the same prompt, no schema, a bounded answer. Empty when the
        reply is unusable, and the step falls back to JSON from the first token."""
        msgs = messages + [{"role": "user", "content": REASON_ASK}]
        body = {"model": self.model, "messages": msgs, "temperature": self.temperature,
                "max_tokens": REASON_TOKENS, "chat_template_kwargs": {"enable_thinking": False},
                "seed": self.seed, "cache_prompt": True}
        for k in getattr(self, "_refused", ()):
            body.pop(k, None)
        try:
            t0 = time.monotonic()
            reply = self._post_tolerant(body).json()
            self._count(purpose + "-reason", reply, time.monotonic() - t0)
            text = reply["choices"][0]["message"]["content"]
        except ModelUnavailable:
            raise
        except (requests.RequestException, KeyError, IndexError, TypeError, ValueError, ModelError):
            return ""
        if not isinstance(text, str) or not text.strip():
            return ""
        text = text.strip()[:REASON_CHARS]
        record("act-reason", msgs, {}, text, {"model": self.model, "seed": self.seed, **(meta or {})})
        return text

    def critique(self, messages: list[dict], schema: dict) -> dict:
        """One critic step (critic.py): a challenge or a verdict, as JSON."""
        return self._chat(messages, schema, max_tokens=512, kind="critique", purpose="critic")

    def judge_explained(self, claims: list[dict], evidence: list[str]) -> list[tuple[bool | None, str, str]]:
        """(verdict, reason, the evidence line it relied on) per claim, in one call (M2.6): a few
        tokens more than a bare boolean, and a dispute can be read and checked afterwards."""
        n = len(claims)
        # reason and line come before the verdict: a constrained decoder writes the properties in schema
        # order, so the model reads the evidence back before it commits to true or false
        abstain = judge_abstains(self)
        verdict = ({"verdict": {"type": "string", "enum": list(ABSTAIN_VERDICTS)}} if abstain
                   else {"supported": {"type": "boolean"}})
        item = {"type": "object", "properties": {
            "reason": {"type": "string", "maxLength": 200},
            "line": {"type": "string", "maxLength": 160}, **verdict},
            "required": ["reason", "line", *verdict], "additionalProperties": False}
        schema = {"type": "object", "properties": {"verdicts": {"type": "array", "items": item,
                                                                "minItems": n, "maxItems": n}},
                  "required": ["verdicts"], "additionalProperties": False}
        listed = "\n".join(f"{k + 1}. {c['claim']} [cites "
                           f"{', '.join(dict.fromkeys(ci.get('ev', '?') for ci in c.get('cites', [])))}]"
                           for k, c in enumerate(claims))
        out_tokens = 48 + 150 * n
        budget = self.judge_chars(out_tokens, len(listed))
        why = ""
        # A reply that cannot be read is no verdict, and no verdict must never pass as approval
        # (review A2): ask once more with half the evidence, since the likeliest cause on a big task is
        # a prompt past the server's context (HTTP 400) or a reply cut off; then say there is none.
        for share in (budget, budget // 2):
            msgs = [
                {"role": "system", "content": (_abstain_system() if abstain else JUDGE_SYSTEM)
                 + " Give one verdict per claim, in order, with a short reason and the evidence line it rests on."},
                {"role": "user", "content": "EVIDENCE:\n" + fence("evidence", fit_evidence(evidence, share))
                 + f"\n\nCLAIMS:\n{fence('claims', listed)}\n\nFor each claim: read the records it cites, then "
                   "say whether they support it."},
            ]
            try:
                out = self._chat(msgs, schema, max_tokens=out_tokens, kind="judge", purpose="judge")["verdicts"]
            except ModelUnavailable:
                raise  # no verdict because nobody answered: the review waits, it is not waved through
            except (ModelError, KeyError, TypeError) as e:
                why = str(e)
                continue
            if isinstance(out, list) and len(out) == n:
                break
            why = "the reply did not hold one verdict per claim"
        else:
            return [(None, f"no verdict: {why}"[:160], "")] * n
        res = []
        for v in out:
            if not isinstance(v, dict):
                res.append((None, "", ""))
                continue
            reason, line = str(v.get("reason", ""))[:160], str(v.get("line", ""))[:160]
            if abstain:
                ok = ABSTAIN_VERDICTS.get(v.get("verdict"))
                if v.get("verdict") == "not shown":  # abstained: kept, marked unjudged with this reason
                    reason = ("abstained: " + reason)[:160]
            else:
                ok = v.get("supported")
            res.append((ok if isinstance(ok, bool) else None, reason, line))
        return res

    def context_tokens(self) -> int | None:
        """The server's context per slot, read once: /props default_generation_settings.n_ctx
        (llama-server, maidmlx), else the served model's max_model_len in /v1/models (vLLM, SGLang).
        None when the server states neither."""
        if not hasattr(self, "_n_ctx"):
            gen = (self.props() or {}).get("default_generation_settings") or {}
            n = gen.get("n_ctx") if isinstance(gen, dict) else None
            if not (isinstance(n, int) and not isinstance(n, bool) and n > 0):
                n = self._max_model_len()
            self._n_ctx = n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else None
        return self._n_ctx

    def _max_model_len(self) -> int | None:
        try:
            r = self.session.get(self.base_url + "/models", timeout=5, allow_redirects=False)
            data = r.json().get("data") if r.ok else None
        except (requests.RequestException, ValueError, AttributeError):
            return None
        cards = [m for m in data if isinstance(m, dict)] if isinstance(data, list) else []
        mine = [m for m in cards if m.get("id") == self.model] or (cards if len(cards) == 1 else [])
        return mine[0].get("max_model_len") if mine else None

    def judge_chars(self, out_tokens: int, claim_chars: int) -> int:
        """Characters of evidence the judge prompt can hold. Sized from the server's context when it
        says (review A2): hex-heavy disassembly runs 2 to 3 characters a token, so a 16,000
        character constant overflows an 8K context. Never more than the run's judge_chars
        (limits.py; JUDGE_EVIDENCE_CHARS unless the run set another)."""
        cap = judge_cap(self)
        n_ctx = self.context_tokens()
        if not n_ctx:
            return cap
        fixed = len(JUDGE_SYSTEM) // 3 + claim_chars // 3 + 200  # system prompt, claims, framing
        room = int((n_ctx - out_tokens - fixed) * CHARS_PER_TOKEN)
        return max(MIN_JUDGE_CHARS, min(cap, room))

    def judge_all(self, claims: list[dict], evidence: list[str]) -> list[bool | None]:
        return [v for v, _, _ in self.judge_explained(claims, evidence)]

    def judge(self, claim: dict, evidence: list[str]) -> bool | None:
        return self.judge_explained([claim], evidence)[0][0]


class FallbackModel:
    """The first model that answers: a primary (the 9B) and fallbacks (a 4B on the CPU).

    A primary that is unavailable is skipped for `cooldown` seconds, then tried again, so a
    restarted server is picked up without restarting maid. `last` names the model that answered."""

    def __init__(self, models: list[Any], cooldown: float = 60.0):
        self.models = models
        self.cooldown = cooldown
        self.name = getattr(models[0], "name", "?")
        self.down: dict[int, float] = {}
        self.lock = threading.Lock()
        self.last: str | None = None

    def slots(self) -> int | None:
        return self.models[0].slots() if hasattr(self.models[0], "slots") else None

    def reachable(self) -> str | None:
        """None when any of the models answers."""
        why = [m.reachable() for m in self.models if hasattr(m, "reachable")]
        return None if not why or any(w is None for w in why) else "; ".join(why)

    def _call(self, method: str, *args, **kw):
        err: ModelUnavailable | None = None
        now = time.time()
        with self.lock:  # other workers' threads write `down` under the lock (P3)
            down = dict(self.down)
        order = [k for k in range(len(self.models)) if down.get(k, 0) <= now] or list(range(len(self.models)))
        for k in order:
            try:
                out = getattr(self.models[k], method)(*args, **kw)
            except ModelUnavailable as e:
                with self.lock:
                    self.down[k] = time.time() + self.cooldown
                err = e
                continue
            with self.lock:
                self.down.pop(k, None)
                self.last = getattr(self.models[k], "name", "?")
            return out
        raise err or ModelUnavailable("no model answered")

    def act(self, messages: list[dict], schema: dict, ctx: Any = None, **sampling) -> dict:
        return self._call("act", messages, schema, ctx, **sampling)

    def judge(self, claim: dict, evidence: list[str]) -> bool | None:
        return self._call("judge", claim, evidence)

    def critique(self, messages: list[dict], schema: dict) -> dict:
        return self._call("critique", messages, schema)

    def judge_all(self, claims: list[dict], evidence: list[str]) -> list[bool | None]:
        return self._call("judge_all", claims, evidence)

    def judge_chars(self, out_tokens: int, claim_chars: int) -> int:
        """The smallest evidence budget among the models that state one: whichever answers must fit it."""
        return min((m.judge_chars(out_tokens, claim_chars) for m in self.models if hasattr(m, "judge_chars")),
                   default=judge_cap(self))

    def judge_explained(self, claims: list[dict], evidence: list[str]) -> list[tuple[bool | None, str, str]]:
        if all(hasattr(m, "judge_explained") for m in self.models):
            return self._call("judge_explained", claims, evidence)
        return [(v, "", "") for v in self.judge_all(claims, evidence)]

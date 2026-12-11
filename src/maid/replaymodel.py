"""A model that answers from a recording: the whole pipeline, end to end, with no model server.

`--record-dir DIR` (llm.record) writes every request and reply of a run as JSON lines. ReplayModel
reads such a folder and answers each request with the reply recorded for it, found by the request's
kind and messages. A change to the validator, the symbolic checks, review, the board or the report
can then be tested against what a real model wrote, in CI, in seconds:

    maid run FILE --db new.db --replay-dir DIR        # no server needed

A request is matched by its kind and messages (`exact`). A prompt can differ between two runs of the
same code: a caller's prompt holds its callees' notes only if review had finished them by then, which
is a race between workers. So a request with no exact match gets the reply recorded for the same
step of the same task and attempt (`by_task`): what the model said at that point. A reply that cites
evidence today's prompt does not hold then fails the schema check, as it would live. A request with
neither match is a miss: it raises ModelError, the step counts as a bad reply, and `misses` says how
many. So this measures the code around the model, not the model: a prompt change needs a new
recording to be measured. Sampling parameters are not part of the key.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import threading
from typing import Any

from .llm import ModelError, OpenAICompatModel


def _key(kind: str, messages: list[dict]) -> str:
    return hashlib.sha256(json.dumps([kind, messages], sort_keys=True, ensure_ascii=False).encode()).hexdigest()


class ReplayModel(OpenAICompatModel):
    def __init__(self, record_dir: str, model: str = "replay"):
        super().__init__("http://127.0.0.1:9/v1", model)
        self.name = f"replay:{os.path.basename(os.path.normpath(record_dir))}"
        self.record_dir = record_dir
        self.replies: dict[str, Any] = {}
        self.steps: dict[tuple, list] = {}  # (kind, task, attempt) -> the replies recorded for it, in order
        self.asked: dict[tuple, int] = {}  # (kind, task, attempt) -> requests this run has made
        self.misses = self.exact = self.by_task = 0
        self._lock = threading.Lock()
        files = sorted(glob.glob(os.path.join(record_dir, "*.jsonl")))
        if not files:
            raise ValueError(f"no recording (*.jsonl) in {record_dir}")
        for path in files:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue  # a line cut off when the recording run was killed
                    kind, meta = row.get("kind", "act"), row.get("meta") or {}
                    self.replies[_key(kind, row.get("messages") or [])] = row.get("reply")
                    if meta.get("task") is not None:
                        self.steps.setdefault((kind, meta["task"], meta.get("attempt")), []).append(row.get("reply"))

    def reachable(self) -> str | None:
        return None

    def props(self) -> dict | None:
        return None

    @property
    def hits(self) -> int:
        return self.exact + self.by_task

    def _answer(self, kind: str, messages: list[dict], meta: dict | None = None) -> Any:
        got = self.replies.get(_key(kind, messages), self)
        step = (kind, (meta or {}).get("task"), (meta or {}).get("attempt"))
        with self._lock:
            k = self.asked.get(step, 0)
            self.asked[step] = k + 1
            if got is not self:
                self.exact += 1
            elif step[1] is not None and k < len(self.steps.get(step, ())):
                got = self.steps[step][k]
                self.by_task += 1
            else:
                self.misses += 1
        if got is self:
            raise ModelError(f"not in the recording: a {kind} request this run makes and the recorded run did not")
        return got

    def _chat(self, messages: list[dict], schema: dict, max_tokens: int | None = None, retry: bool = True,
              kind: str = "act", meta: dict | None = None, purpose: str = "author", seed: int | None = None,
              temperature: float | None = None) -> dict:
        out = self._answer(kind, messages, meta)
        if not isinstance(out, dict):
            raise ModelError("recorded reply is not a JSON object")
        from . import schemacheck
        problem = schemacheck.check(out, schema)
        if problem:  # the schema moved since the recording (a limit, an evidence ID): a bad reply, as live
            raise ModelError(f"recorded reply breaks today's schema: {problem[:200]}")
        self.usage.add(purpose, 0, 0, 0.0)
        return out

    def _reason(self, messages: list[dict], purpose: str, meta: dict | None) -> str:
        from .llm import REASON_ASK
        try:
            out = self._answer("act-reason", messages + [{"role": "user", "content": REASON_ASK}], meta)
        except ModelError:
            return ""
        return out if isinstance(out, str) else ""

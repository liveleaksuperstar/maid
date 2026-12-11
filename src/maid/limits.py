"""The sizes that fit a small model, as settings.

Four numbers in maid exist because the default model is a 9B with 16K tokens of context
(docs/DECISIONS.md): how much evidence one prompt holds, how many claims the model may add to a
task, how many instructions of a long function one part shows, and how much evidence the judge
reads. They were constants. A model with more context can read a whole function with its callees'
notes in one prompt, so they are settings now, with the old values as the defaults:

    prompt_chars  16000   evidence in the writer's prompt (agent.shown_evidence)
    claims        4       claims the model may add to a task after the rules (worker._work)
    part_insns    128     instructions per part of a long function (chunks.plan)
    judge_chars   16000   evidence in one judge call, at most (llm.judge_chars)

`maid run --limits large` sets all four for a model with 64K tokens of context or more; each also
has its own option. The run stores them in the board's meta table, where every worker, thread or
process, reads them (Tools.limits), and a resumed run keeps what it started with: the parts of a
long function are planned once, and a prompt sized for other parts would not show them whole.

Nothing here changes what is checked. The validator, the symbolic checks and the citation rule do
not read these numbers.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, fields, replace

PIN_SHARE = 0.6  # of prompt_chars, at most, for the task's own pages (agent.shown_evidence)
# What one instruction costs in the prompt, with its address, bytes and notes: the defaults show
# 128 instructions in the pinned 9,600 characters.
CHARS_PER_INSN = 75
CHARS_PER_TOKEN = 2.0  # disassembly and hex tokenize poorly (llm.CHARS_PER_TOKEN)
TOKENS_PER_CLAIM = 512  # a claim with four quoted cites; four of them passed 1024 tokens on stb_image
MIN_REPLY_TOKENS = 2048


@dataclass(frozen=True)
class Limits:
    prompt_chars: int = 16000
    claims: int = 4
    part_insns: int = 128
    judge_chars: int = 16000

    @property
    def long_insns(self) -> int:
        """A function longer than this is read in parts: a part and a quarter (160 at the default)."""
        return self.part_insns * 5 // 4

    @property
    def reply_tokens(self) -> int:
        """Room for the writer's reply: more claims need more of it."""
        return max(MIN_REPLY_TOKENS, TOKENS_PER_CLAIM * self.claims)

    @property
    def default(self) -> bool:
        return self == Limits()

    def scale(self, chars: int) -> int:
        """A per-record share of the prompt, sized for the default budget, at this one."""
        return max(chars, chars * self.prompt_chars // Limits.prompt_chars)

    def prompt_tokens(self) -> int:
        """About how many tokens of context one writer call needs, on the safe side: the evidence,
        the reply, and the card, notes and schema around them."""
        return int(self.prompt_chars / CHARS_PER_TOKEN) + self.reply_tokens + 2048

    def problem(self) -> str | None:
        """Why these values do not work together, or None."""
        for f in fields(self):
            v = getattr(self, f.name)
            lo, hi = BOUNDS[f.name]
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                return f"{f.name.replace('_', '-')} must be a whole number from {lo} to {hi}"
        need = -(-self.part_insns * CHARS_PER_INSN // int(PIN_SHARE * 100)) * 100
        if need > self.prompt_chars:  # review C1: a part that is not shown whole is graded as if it were
            return (f"a part of {self.part_insns} instructions needs a prompt of about {need} characters "
                    f"to be shown whole; prompt-chars is {self.prompt_chars}")
        return None


BOUNDS = {"prompt_chars": (4000, 4_000_000), "claims": (1, 32), "part_insns": (32, 16384),
          "judge_chars": (2000, 4_000_000)}

# `large` is sized by arithmetic, not by a graded run: six times the default part, the prompt that
# shows it whole, and the per-step claim cap the schema already had (agent.MAX_CLAIMS).
PRESETS = {"small": Limits(),
           "large": Limits(prompt_chars=96000, claims=8, part_insns=768, judge_chars=96000)}

META = "limits"


def dumps(lim: Limits) -> str:
    return json.dumps(asdict(lim), sort_keys=True)


def loads(text: str | None) -> Limits:
    """The stored limits; the defaults for a board that stores none (every run before this setting)
    or stores something unreadable."""
    try:
        d = json.loads(text) if text else {}
    except ValueError:
        return Limits()
    if not isinstance(d, dict):
        return Limits()
    known = {f.name for f in fields(Limits)}
    lim = Limits(**{k: v for k, v in d.items() if k in known})
    return Limits() if lim.problem() else lim


def load(con) -> Limits:
    from .db import get_meta
    try:
        return loads(get_meta(con, META))
    except Exception:  # noqa: BLE001 - a store without the meta table (tests, MCP): the defaults
        return Limits()


def resolve(preset: str | None, stored: Limits | None = None, **given: int | None) -> Limits:
    """The limits a command runs with: the options given, over the preset if one is named, over
    what the board stores (a resumed run), over the defaults. ValueError says what does not fit."""
    if preset is not None and preset not in PRESETS:
        raise ValueError(f"--limits takes one of: {', '.join(PRESETS)}")
    base = PRESETS[preset] if preset else (stored or Limits())
    lim = replace(base, **{k: v for k, v in given.items() if v is not None})
    why = lim.problem()
    if why:
        raise ValueError(why)
    return lim

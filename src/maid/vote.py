"""Self-consistency voting for the writer: keep an interpretive claim only if most samples make it.

A small model's made-up claims change from sample to sample, while what the evidence shows tends to
come back (self-consistency, Wang et al. 2023; SelfCheckGPT, Manakul et al. 2023). With
`--author-votes N` (N > 1), when the writer answers a step with a claim batch, maid asks the same
prompt N - 1 more times at a higher temperature with other seeds, groups the claims of all N batches
that say the same thing, and keeps a group only when at least half the batches, rounded up, hold it.
Only interpretive claims (behavior, identity, hypothesis) are voted on: data and relation claims are
direct reads that the validator and the symbolic checks already test against the code.

Two claims say the same thing when they give code the same roles (purpose.said) about the same
functions, or, for a claim without a role, when they share most of their words and every number,
address and name in one is in the other. The kept claim is the earliest sample's wording, so with
N = 1 nothing changes.

Voting runs before the validator: a claim that loses the vote is dropped without a repair round, and
one that wins still has to pass every rule.
"""

from __future__ import annotations

import re
from typing import Any

from . import purpose
from .llm import ModelError, ModelUnavailable

VOTED_KINDS = ("behavior", "identity", "hypothesis")
SAMPLE_TEMPERATURE = 0.7  # the extra samples: enough spread that a guess changes, as in the self-consistency work
_STOP = frozenset({"the", "a", "an", "of", "to", "it", "is", "and", "as", "at", "in", "its", "this", "that", "by",
                   "with", "from", "for", "on", "which", "function", "likely", "probably", "most", "be", "then"})


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9_@.]+", text.lower())) - _STOP


def _facts(text: str) -> set[str]:
    """Numbers, addresses and names: the parts of a claim a paraphrase must keep."""
    t = re.sub(r'"[^"]*"', lambda m: " " + m[0].replace(" ", "_") + " ", text)
    return {w.lower().strip(".,;:()") for w in t.split()
            if re.search(r"\d|[_@]|^\"", w) and not re.fullmatch(r"\d+(st|nd|rd|th)", w.strip(".,;:()"))}


def _subjects(text: str) -> set[str]:
    return {m.lower() for m in re.findall(r"\bsub_[0-9a-fA-F]+\b|\bmod_[0-9a-fA-F]+\b|\b[\w.]+@plt\b", text)}


def same(a: dict, b: dict) -> bool:
    """Do two claims say the same thing (see the module doc)?"""
    ta, tb = a.get("claim") or "", b.get("claim") or ""
    ra = {r.id for r, _ in purpose.said(ta)}
    rb = {r.id for r, _ in purpose.said(tb)}
    sa, sb = _subjects(ta), _subjects(tb)
    if ra or rb:
        return ra == rb and (not sa or not sb or bool(sa & sb))
    wa, wb = _words(ta), _words(tb)
    if not wa or not wb or len(wa & wb) < 0.5 * min(len(wa), len(wb)):
        return False
    fa, fb = _facts(ta), _facts(tb)
    return fa <= fb or fb <= fa


def votes_of(model: Any) -> int:
    try:
        return max(1, int(getattr(model, "author_votes", 1) or 1))
    except (TypeError, ValueError):
        return 1


def consensus(model: Any, messages: list[dict], schema: dict, ctx: Any, first: list[dict],
              n: int) -> tuple[list[dict], list[dict], dict[int, str]]:
    """(claims to go on with, claims voted out as {"claim", "errors"}, id(claim) -> "k of n samples").

    first is the batch the writer already gave (sample 1). n - 1 more batches are asked for; a sample
    that fails (a bad reply) counts as a batch with no claims, so a flaky server makes the vote
    stricter, never looser. ModelUnavailable is raised: the worker gives the task back."""
    voted = [c for c in first if isinstance(c, dict) and c.get("kind") in VOTED_KINDS]
    if n <= 1 or not voted:
        return first, [], {}
    samples: list[list[dict]] = [voted]
    base_seed = getattr(model, "seed", 1)
    base_seed = base_seed if isinstance(base_seed, int) else 1
    for k in range(1, n):
        try:
            out = model.act(messages, schema, ctx, seed=base_seed + 1000 * k, temperature=SAMPLE_TEMPERATURE)
        except ModelUnavailable:
            raise
        except (ModelError, TypeError):  # TypeError: a backend without per-call sampling options
            out = {}
        claims = out.get("claims") if isinstance(out, dict) else None
        samples.append([c for c in claims or [] if isinstance(c, dict) and c.get("kind") in VOTED_KINDS])
    need = (n + 1) // 2
    keep_ids: dict[int, str] = {}
    out_claims: list[dict] = []
    dropped: list[dict] = []
    for c in first:
        if not isinstance(c, dict) or c.get("kind") not in VOTED_KINDS:
            out_claims.append(c)
            continue
        hits = 1 + sum(any(same(c, d) for d in s) for s in samples[1:])
        if hits >= need:
            out_claims.append(c)
            keep_ids[id(c)] = f"{hits} of {n} samples"
        else:
            dropped.append({"claim": c, "errors": [f"self-consistency vote: made in {hits} of {n} samples of this "
                                                   f"step, fewer than {need}"]})
    # a claim most later samples agree on that the first sample missed: the earliest wording joins
    seen: list[dict] = [c for c in out_claims if isinstance(c, dict)] + [d["claim"] for d in dropped]
    for j, s in enumerate(samples[1:], start=1):
        for c in s:
            if any(same(c, x) for x in seen):
                continue
            seen.append(c)
            hits = sum(any(same(c, d) for d in t) for t in samples)
            if hits >= need:
                out_claims.append(c)
                keep_ids[id(c)] = f"{hits} of {n} samples"
    return out_claims, dropped, keep_ids

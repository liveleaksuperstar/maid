"""The adversarial critic: the strongest other reading of a headline claim, tested.

The judge asks "does the cited evidence support this claim?", and a small model tends to say
yes to a plausible claim. The critic asks the opposite question, in three steps:

  1. challenge   the model names the most likely OTHER explanation of the same evidence, and
                 one read-only tool call that would tell the two apart (critic.CHECK_TOOLS);
  2. check       code runs that call (an evidence tool: it reads the binary, never runs it);
  3. adjudicate  the model (the judge model, where one is configured) sees the claim, the
                 alternative, the cited evidence and the new evidence, and picks: the claim,
                 the alternative, or neither.

The alternative wins: the claim is refuted (posted as disputed; it goes to the ledger, so no
later task restates it). Neither wins: the claim is kept as a low-confidence hypothesis. The
claim wins: it stands. Only headline claims are challenged: what a function or the program
*is* or *does* (identity, behavior), written by the model, at medium or high confidence; rule
claims are derived by code and are not. At most MAX_PER_TASK per task, identities first, so
the cost is bounded (two model calls and one tool call per challenge).

Modes: off; headline (identity claims anywhere, behaviours in specialist, module and rollup
tasks); all (every headline-kind model claim).
"""

from __future__ import annotations

from typing import Any

from .authority import UNTRUSTED_NOTE, fence
from .tools import TOOL_SPECS, ToolError

MAX_PER_TASK = 2
CHECK_TOOLS = ("disasm.range", "xrefs.to", "data.read", "strings.find", "cfg.view")
SUMMARY_KINDS = ("special", "module", "rollup")

CRITIC_SYSTEM = ("You are a skeptical reverse engineer reviewing a colleague's claim about a binary. Give the "
                 "most likely OTHER explanation of the same evidence (an innocent one, or a different "
                 "algorithm, library or purpose), and one tool call that would tell the claim and your "
                 "alternative apart. If the evidence leaves no reasonable alternative, say so in the "
                 "alternative and still pick the most useful check. " + UNTRUSTED_NOTE)
ADJUDICATE_SYSTEM = ("You decide between two readings of reverse-engineering evidence. Answer 'claim' only if "
                     "the evidence favours the claim over the alternative, 'alternative' if it favours the "
                     "alternative, and 'neither' if it does not decide between them. " + UNTRUSTED_NOTE)


def challenge_schema() -> dict:
    variants = [{"type": "object", "properties": {"tool": {"const": t}, "args": TOOL_SPECS[t]},
                 "required": ["tool", "args"], "additionalProperties": False} for t in CHECK_TOOLS]
    return {"type": "object", "properties": {
        "alternative": {"type": "string", "minLength": 3, "maxLength": 300},
        "check": {"anyOf": variants}},
        "required": ["alternative", "check"], "additionalProperties": False}


VERDICT_SCHEMA = {"type": "object", "properties": {"verdict": {"enum": ["claim", "alternative", "neither"]}},
                  "required": ["verdict"], "additionalProperties": False}


def selected(task: dict, claims: list[dict], by_rules: set[str], mode: str) -> list[dict]:
    """The claims worth challenging: the model's headline claims, identities first."""
    if mode == "off":
        return []
    pick = []
    for c in claims:
        if c["claim"] in by_rules or c.get("confidence") == "low":
            continue
        if c["kind"] == "identity" or (c["kind"] == "behavior"
                                       and (mode == "all" or task["kind"] in SUMMARY_KINDS)):
            pick.append(c)
    pick.sort(key=lambda c: (c["kind"] != "identity", c.get("confidence") != "high"))
    return pick[:MAX_PER_TASK]


def challenge(model: Any, claim: dict, evidence: list[str]) -> dict | None:
    """{"alternative": ..., "check": {"tool", "args"}}, or None when the model gave nothing usable."""
    from .llm import ModelError, ModelUnavailable

    msgs = [{"role": "system", "content": CRITIC_SYSTEM},
            {"role": "user", "content": "EVIDENCE:\n" + fence("evidence", "\n\n".join(evidence)[:10000])
             + f"\n\nCLAIM: {fence('claim', claim['claim'])}\n\nWhat else could this be, and what would show it?"}]
    try:
        out = model.critique(msgs, challenge_schema())
    except ModelUnavailable:
        raise
    except ModelError:
        return None
    chk = out.get("check") if isinstance(out, dict) else None
    if not isinstance(chk, dict) or chk.get("tool") not in CHECK_TOOLS or not isinstance(out.get("alternative"), str):
        return None
    return out


def adjudicate(model: Any, claim: dict, alternative: str, evidence: list[str]) -> str | None:
    from .llm import ModelError, ModelUnavailable

    msgs = [{"role": "system", "content": ADJUDICATE_SYSTEM},
            {"role": "user", "content": "EVIDENCE:\n" + fence("evidence", "\n\n".join(evidence)[:12000])
             + f"\n\nCLAIM: {fence('claim', claim['claim'])}\nALTERNATIVE: {fence('alternative', alternative)}"
             + "\n\nWhich reading does the evidence favour?"}]
    try:
        out = model.critique(msgs, VERDICT_SCHEMA)
    except ModelUnavailable:
        raise
    except ModelError:
        return None
    v = out.get("verdict") if isinstance(out, dict) else None
    return v if v in ("claim", "alternative", "neither") else None


def run(task: dict, claims: list[dict], by_rules: set[str], store, tools, author: Any, judge: Any,
        mode: str) -> tuple[list[dict], list[tuple[dict, str]], list[dict], list[dict]]:
    """(claims kept, (refuted claim, why), downgraded claims, log of challenges).

    The author model challenges (it knows its own weak spots least, so this is the cheap part);
    the judge model, when there is one, adjudicates, so the author never grades its own claim."""
    critic, referee = author, judge or author
    if not hasattr(critic, "critique") or not hasattr(referee, "critique"):
        return claims, [], [], []
    claims = [dict(c) for c in claims]  # a downgrade changes the copy, never the caller's claim (P3)
    refuted: list[tuple[dict, str]] = []
    downgraded: list[dict] = []
    log: list[dict] = []
    gone: set[int] = set()
    for c in selected(task, claims, by_rules, mode):
        cited = list(dict.fromkeys(store.preview(ci["ev"], 3000) for ci in c["cites"]))
        ch = challenge(critic, c, cited)
        if ch is None:
            continue
        try:
            new = tools.call(ch["check"]["tool"], ch["check"]["args"])
            more = [store.preview(e, 3000) for e in new]
        except ToolError as e:
            more = [f"(the check {ch['check']['tool']} failed: {e})"]
        verdict = adjudicate(referee, c, ch["alternative"], cited + more)
        log.append({"claim": c["claim"], "alternative": ch["alternative"], "check": ch["check"],
                    "verdict": verdict})
        if verdict == "alternative":
            refuted.append((c, ch["alternative"]))
            gone.add(id(c))
        elif verdict == "neither":
            c.update(kind="hypothesis", confidence="low")
            downgraded.append(c)
    return [c for c in claims if id(c) not in gone], refuted, downgraded, log

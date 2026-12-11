"""The per-task model loop: small prompt in, one tool call or one claim batch out.

Each step's JSON schema is rebuilt from live state, so the `ev` field of a citation is an
enum of the evidence IDs this task actually holds; the model cannot type any other ID.
Rejected claims go back to the model once with the validator's errors, then are dropped.
"""

from __future__ import annotations

import json
import os

import re
from dataclasses import dataclass, field
from typing import Any, Callable

from .authority import UNTRUSTED_NOTE, fence, injection
from . import purpose, vote
from .evidence import EvidenceStore
from .limits import PIN_SHARE  # of the budget, at most, for the task's own pages; the newest records get the rest
from .llm import ModelError, ModelUnavailable
from .names import ALGORITHMS
from .tools import TOOL_SPECS, ToolError, Tools
from .validator import CONFIDENCE, KINDS, Validator, Verdict, norm

SYSTEM = (
    "You are a careful reverse-engineering analyst working on one small task.\n"
    "Reply ONLY with JSON matching the schema: either one tool call, or a batch of claims.\n"
    "Every claim must cite evidence by its ID (like ev:1a2b3c4d5e6f) and copy an exact quote from that "
    "record; give addr as the instruction or string address the quote is on. Write addresses as 0x hex, "
    "function names as sub_XXXX or `name`, imports as name@plt, string literals in double quotes. "
    "Never state anything the evidence does not show. Prefer several short claims over one long one. "
    "Do not narrate single instructions (\"pushes rbx\", \"compares edi to 1\"): say what the code does "
    "as a whole, what it calls with which strings or arguments, what it returns, and its likely purpose. "
    "Notes in braces on a line are facts about that instruction: {stack-protector canary} marks compiler "
    "code, never input, a threshold or program data; {runs a shell command: system(command)} says what an "
    "import does and which argument is which; {args: 1st edi = 3, 2nd rsi = rdi} on a call line says which "
    "value goes in which argument, so name arguments by those ordinals. Say what a called function does "
    "only from its own code or a cited note, never from its name or from where it is called. "
    "Name a role (validator, checker, dispatcher, decryptor, challenge) only when the code shows it: a "
    "check is a compare whose result picks the return value or a branch; a loop that adds values is a sum. "
    "Two stack buffers are the same only at the same rsp or rbp offset. A compiler-inserted canary check "
    "says nothing about what the programmer intended. When a claim gives code a role (prints, logs, "
    "encrypts, checks a password, uses the network, runs a command, detects a debugger), cite the call, "
    "string or signature that shows it, also for a called function's role. "
    'Set "next" to "done" when the task question is answered.\n'
    "Example. Evidence:\n"
    "[ev:0a1b2c3d4e5f] disasm.range ...\n"
    "; function sub_401126 [0x401126, 0x401150) page 1/1\n"
    "0x401136: call 0x401030  ; <puts@plt>\n"
    "Good claim:\n"
    '{"claim": "sub_401126 calls puts@plt at 0x401136.", "kind": "relation", "confidence": "high", '
    '"cites": [{"ev": "ev:0a1b2c3d4e5f", "addr": "0x401136", "quote": "0x401136: call 0x401030"}, '
    '{"ev": "ev:0a1b2c3d4e5f", "quote": "<puts@plt>"}]}\n'
    "Kinds: data = facts read straight from the evidence (format, architecture, entry point, sizes, "
    "strings, constants, layout); relation = calls and references; behavior = what code does; "
    "identity = names a known algorithm, library or packer (needs a sig.match record); "
    "hypothesis = an interpretation the evidence only suggests. Use confidence high only for direct reads."
)
MAX_CLAIMS = 8  # per step; the interpretive step lowers it (ctx.max_claims)
MODEL_CITES = 4  # cites per model claim in the schema (the validator allows up to MAX_CITES for the rules)
PROMPT_BUDGET_CHARS = 16000  # roughly 4K tokens of working set, per the design doc
MAX_STEPS = 6
PURPOSE_TASKS = ("func", "module", "special", "flow", "rollup", "library")  # tasks that may give code a role
MAX_REPEATS = 2  # tool calls that bring nothing new before tools are closed for the task


@dataclass
class TaskContext:
    task: dict
    card: str
    store: EvidenceStore
    tools: Tools
    evidence: list[str]
    allowed_tools: list[str]
    notes: list[str] = field(default_factory=list)
    notes_cited: bool = False  # the notes are also in a citable rules.proven record
    feedback: str = ""
    heuristic_done: bool = False  # used by HeuristicModel
    kinds: tuple[str, ...] = KINDS  # claim kinds this step may emit
    max_claims: int = MAX_CLAIMS
    budget: int = PROMPT_BUDGET_CHARS  # evidence characters in the prompt (limits.py: prompt_chars)
    tools_closed: bool = False  # set by the stall breaker: the model must submit claims now
    refuted: list[str] = field(default_factory=list)  # ledger: claims about this code that were refuted
    refuted_cites: dict[str, set[str]] = field(default_factory=dict)  # what each refuted claim cited
    hypotheses: list[tuple[int, str]] = field(default_factory=list)  # ledger: open hypotheses (id, text)

    def add(self, ids: list[str]) -> None:
        for i in ids:
            if i not in self.evidence:
                self.evidence.append(i)


def claim_schema(ev_ids: list[str], kinds: tuple[str, ...] = KINDS, hyp_ids: list[int] | None = None) -> dict:
    s = _claim_schema(ev_ids, kinds)
    if hyp_ids:  # a claim may confirm or refute an open hypothesis by its ID
        s["properties"]["confirms"] = {"enum": hyp_ids}
        s["properties"]["refutes"] = {"enum": hyp_ids}
    return s


def _claim_schema(ev_ids: list[str], kinds: tuple[str, ...]) -> dict:
    return {
        "type": "object",
        "properties": {
            "claim": {"type": "string", "minLength": 1, "maxLength": 400},
            "kind": {"enum": list(kinds)},
            "confidence": {"enum": list(CONFIDENCE)},
            "cites": {
                "type": "array",
                "minItems": 1,
                "maxItems": MODEL_CITES,
                "items": {
                    "type": "object",
                    "properties": {
                        "ev": {"enum": ev_ids},
                        "addr": {"type": "string", "pattern": "^0x[0-9a-f]{1,16}$"},
                        "quote": {"type": "string", "minLength": 3, "maxLength": 200},
                    },
                    "required": ["ev", "quote"],
                    "additionalProperties": False,
                },
            },
        },
        "required": ["claim", "kind", "confidence", "cites"],
        "additionalProperties": False,
    }


def batch_schema(ev_ids: list[str], kinds: tuple[str, ...] = KINDS, max_claims: int = MAX_CLAIMS,
                 hyp_ids: list[int] | None = None) -> dict:
    return {
        "type": "object",
        "properties": {
            "claims": {"type": "array", "maxItems": max_claims, "items": claim_schema(ev_ids, kinds, hyp_ids)},
            "next": {"enum": ["continue", "done"]},
        },
        "required": ["claims", "next"],
        "additionalProperties": False,
    }


def action_schema(allowed_tools: list[str], ev_ids: list[str], kinds: tuple[str, ...] = KINDS,
                  max_claims: int = MAX_CLAIMS, hyp_ids: list[int] | None = None) -> dict:
    variants = [batch_schema(ev_ids, kinds, max_claims, hyp_ids)]
    for t in allowed_tools:
        variants.append({
            "type": "object",
            "properties": {"tool": {"const": t}, "args": TOOL_SPECS[t]},
            "required": ["tool", "args"],
            "additionalProperties": False,
        })
    return {"anyOf": variants}


def build_messages(ctx: TaskContext) -> list[dict]:
    """Stable content first (card, limits, proven and refuted claims, evidence in the task's order),
    what changes between steps last (tools, feedback, what was left out), so a server that caches
    the prompt's prefix re-reads only the tail on each step (docs/REVIEW.md M2.3)."""
    # The limits come from the same numbers the schema enforces, so the prompt never disagrees (M2.2)
    parts = [f"TASK: {ctx.card}",
             f"At most {ctx.max_claims} claims in a batch, each with at most {MODEL_CITES} cites."]
    if ctx.kinds != KINDS:
        parts.append(f"The mechanical facts are already proven below. Add only {', '.join(ctx.kinds)} claims, "
                     f"at most {ctx.max_claims}: what the code does as a whole and why. If there is nothing "
                     "to add, reply with an empty claim batch and next done.")
    if ctx.task.get("kind") in PURPOSE_TASKS and ("behavior" in ctx.kinds or "hypothesis" in ctx.kinds):
        parts.append("ROLES. To give code a purpose, use one of these roles and cite what it needs; otherwise say "
                     "what the code does, not what it is for:\n" + purpose.prompt_list())
    if ctx.notes and ctx.notes_cited:
        parts.append("The rules.proven record below lists what is ALREADY PROVEN (calls, references, layout). "
                     "Do not repeat it; build on it, and quote its lines when you rely on them.")
    elif ctx.notes:
        parts.append("ALREADY PROVEN (calls, references and layout are covered; do not repeat them, build on "
                     "them):\n" + fence("rules.proven", "\n".join(ctx.notes)[:6000]))
    if ctx.refuted:
        parts.append("ALREADY REFUTED (an earlier task said this and review showed it wrong; do not restate "
                      "it):\n" + fence("refuted", "\n".join(f"- {t}" for t in ctx.refuted)))
    if ctx.hypotheses:
        parts.append("OPEN HYPOTHESES from other tasks about this code. If your evidence settles one, add a "
                     'claim with "confirms": ID or "refutes": ID that cites evidence the hypothesis did not:\n'
                     + fence("hypotheses", "\n".join(f"H{i}: {t}" for i, t in ctx.hypotheses)))
    shown, left_out = shown_evidence(ctx)
    if any(ctx.store.get(ev)["tool"] == "func.decompile" for ev, _ in shown):
        parts.append("The func.decompile record is the decompiler's C for this function. Read it for what the "
                     "code does: loops, branches, arguments, return value. Its names (FUN_, param_1, local_10, "
                     "DAT_) are the decompiler's, and it can render strings and constants wrongly: cite the "
                     "disassembly or data line for every address, number and string you state.")
    if any(ctx.store.get(ev)["tool"] == "values.view" for ev, _ in shown):
        parts.append("The values.view record holds values computed from the code, not read by a model: which "
                     "value each call receives and where it comes from, which stack buffers are written, what "
                     "the function returns. rdi0 is rdi on entry. Where your reading of the instructions "
                     "differs from it, the record is right; quote its line when a claim rests on it.")
    if any(ctx.store.get(ev)["tool"] == "trace.view" for ev, _ in shown):
        parts.append("The trace.view record shows what this function did when the program was actually run: "
                     "real arguments and return values. A run is checked against your claims, so prefer claims "
                     "it can test, such as 'sub_X(5) returns 120' or 'called with rdi=0x0 it returns -1', and "
                     "quote the trace line they rest on. A run shows only the inputs it was given: do not say "
                     "'always' from it.")
    parts.append("EVIDENCE:\n" + "\n\n".join(fence(ev, p) for ev, p in shown))
    if left_out:  # say what is missing, so the model neither guesses at it nor cites it (M1)
        parts.append(f"NOT SHOWN, to fit the prompt: {len(left_out)} record(s) ({', '.join(left_out[:6])}"
                     f"{', ...' if len(left_out) > 6 else ''}). Cite only records shown above; call a tool "
                     "for a part of the code you need to see.")
    if ctx.feedback:
        # review reasons quote model claims and tool errors, which can carry sample text (S3)
        parts.append("FEEDBACK FROM REVIEW (fix these):\n" + fence("review feedback", ctx.feedback))
    if ctx.tools_closed:
        parts.append("Tool calls are closed for this task: everything you asked for is in EVIDENCE. "
                     "Submit claims now.")
    elif ctx.allowed_tools:
        parts.append("TOOLS you may call: " + ", ".join(ctx.allowed_tools))
    return [{"role": "system", "content": SYSTEM + "\n" + UNTRUSTED_NOTE},
            {"role": "user", "content": "\n\n".join(parts)}]


PIN_TOOLS = ("func.decompile", "disasm.range", "rules.proven", "values.view", "trace.view")
DECOMPILE_PIN_CHARS = 5000  # the pseudo-C's share of the pinned budget: a long function keeps room for its disassembly


def _pinned(ctx: TaskContext) -> list[str]:
    """The task's primary evidence, in order: its own disassembly pages and the rules' proven facts.
    Pinned so later tool results cannot push the function out of the prompt (docs/REVIEW.md M1)."""
    lo, hi = ctx.task.get("lo"), ctx.task.get("hi")
    out = []
    for ev in ctx.evidence:
        rec = ctx.store.get(ev)
        if rec is None or rec["tool"] not in PIN_TOOLS:
            continue
        if rec["tool"] == "rules.proven" or (lo is not None and rec["lo"] is not None
                                             and rec["lo"] < hi and rec["hi"] > lo):
            out.append(ev)
    # the function's pseudo-C first, when the user imported one: a small model reads C better than
    # assembly, and the disassembly pages after it still carry the addresses claims cite (rule 5d)
    return sorted(out, key=lambda ev: ctx.store.get(ev)["tool"] != "func.decompile")


def shown_evidence(ctx: TaskContext, budget: int | None = None) -> tuple[list[tuple[str, str]], list[str]]:
    """([(ev, preview)] in the task's order, [ev left out]). The pinned records come first, up to
    PIN_SHARE of the budget, the first page always; the newest of the rest fill what remains. The
    schema offers exactly the IDs shown, so the model cites only what it saw. The budget is the
    task's (ctx.budget, the run's prompt_chars) unless one is given."""
    previews: dict[str, str] = {}
    pinned = _pinned(ctx)
    budget = ctx.budget if budget is None else budget
    # the pseudo-C's share grows with the budget; a disassembly page is 64 instructions whatever it is
    decompile_cap = max(DECOMPILE_PIN_CHARS, DECOMPILE_PIN_CHARS * budget // PROMPT_BUDGET_CHARS)
    pin_budget = int(budget * PIN_SHARE)
    for ev in pinned:
        cap = decompile_cap if ctx.store.get(ev)["tool"] == "func.decompile" else 4000
        p = ctx.store.preview(ev, limit=min(cap, max(pin_budget, 0)))
        if len(p) > pin_budget and previews:
            break
        previews[ev] = p
        pin_budget -= len(p)
        budget -= len(p)
    rest = [ev for ev in reversed(ctx.evidence) if ev not in pinned] + [ev for ev in pinned if ev not in previews]
    for ev in rest:  # the newest records, then any pinned page past its share, while the budget lasts
        p = ctx.store.preview(ev, limit=min(4000, max(budget, 200)))
        if len(p) > budget and previews:
            break
        previews[ev] = p
        budget -= len(p)
    shown = [(ev, previews[ev]) for ev in ctx.evidence if ev in previews]
    return shown, [ev for ev in ctx.evidence if ev not in previews]


@dataclass
class AgentResult:
    accepted: list[dict] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)
    dropped: list[dict] = field(default_factory=list)  # out of scope for the step, not a citation failure
    tool_errors: list[str] = field(default_factory=list)
    steps: int = 0
    repeats: int = 0  # tool calls that brought no new evidence
    shown: set = field(default_factory=set)  # instruction addresses of the task's range the model was shown (C1)


ADDR_RE = re.compile(r"^(0x[0-9a-fA-F]+):")


def shown_addrs(ctx: TaskContext, shown: list[tuple[str, str]]) -> set[int]:
    """Addresses in the task's range whose disassembly line was in the prompt. A function longer than
    the prompt is shown in part, and "interpreted" must say how much (review C1)."""
    lo, hi = ctx.task.get("lo"), ctx.task.get("hi")
    if lo is None or hi is None:
        return set()
    out = set()
    for ev, text in shown:
        rec = ctx.store.get(ev)
        if not rec or rec["tool"] != "disasm.range":
            continue
        for ln in text.splitlines():
            m = ADDR_RE.match(ln)
            if m and lo <= int(m[1], 16) < hi:
                out.add(int(m[1], 16))
    return out


def run_agent(ctx: TaskContext, model: Any, validator: Validator,
              heartbeat: Callable[[], None] = lambda: None, max_steps: int = MAX_STEPS) -> AgentResult:
    res = AgentResult()
    seen: dict[str, list[str]] = {}  # tool call -> the evidence it returned
    for _ in range(max_steps):
        res.steps += 1
        heartbeat()
        tools = [] if ctx.tools_closed else ctx.allowed_tools
        shown = shown_evidence(ctx)[0]
        res.shown |= shown_addrs(ctx, shown)
        schema = action_schema(tools, [ev for ev, _ in shown], ctx.kinds, ctx.max_claims, [h for h, _ in ctx.hypotheses])
        try:
            out = model.act(build_messages(ctx), schema, ctx)
        except ModelUnavailable:
            raise  # the worker decides: give the task back, wait, or go on without the model
        except ModelError as e:
            res.tool_errors.append(str(e))
            break
        if "tool" in out:
            _tool_step(ctx, out, seen, res)
            continue
        claims = out.get("claims") or []
        if getattr(model, "name", "") != "heuristic":  # the cap is for models; rules may write more
            claims = claims[:ctx.max_claims]
        agreed: dict[int, str] = {}
        n = vote.votes_of(model)
        if n > 1 and claims and getattr(model, "name", "") != "heuristic":  # self-consistency (vote.py)
            shown_ids = [ev for ev, _ in shown_evidence(ctx)[0]]
            claims, outvoted, agreed = vote.consensus(
                model, build_messages(ctx), batch_schema(shown_ids, ctx.kinds, ctx.max_claims,
                                                         [h for h, _ in ctx.hypotheses]), ctx, claims, n)
            res.dropped += outvoted
        said = {c["claim"] for c in res.accepted}
        for claim in claims:
            if isinstance(claim, dict) and claim.get("claim") in said:
                continue  # said already in this attempt (three branches worded alike, a step repeated): once is enough
            gate = _gate(ctx, claim, getattr(model, "name", "") == "heuristic")
            if gate:  # outside what this step may say: dropped without a repair round
                res.dropped.append({"claim": claim, "errors": [gate]})
                continue
            claim_in = claim
            claim, moved = _repoint(ctx, claim)
            v = validator.check(claim)
            if v.ok and moved:
                v.notes.extend(moved)
            long = None if getattr(model, "name", "") == "heuristic" else too_long(claim)
            if v.ok and long:  # an experiment, off unless MAID_MAX_CLAIM_WORDS is set (docs/ACCURACY.md)
                v = Verdict(False, v.claim, [long])
            if v.ok and id(claim_in) in agreed:
                v.notes.append("self-consistency: made in " + agreed[id(claim_in)])
            if not v.ok:
                v = _repair(ctx, model, validator, claim, v.errors)
                if v.ok and long and too_long(v.claim):
                    v = Verdict(False, v.claim, [too_long(v.claim)])
            if v.ok and v.claim["claim"] in said:
                continue  # a repair that came back as a claim already made
            if v.ok:
                res.accepted.append(v.claim | ({"validator_notes": v.notes} if v.notes else {}))
                said.add(v.claim["claim"])
                ctx.notes.append(v.claim["claim"])
            else:
                res.rejected.append({"claim": claim, "errors": v.errors})
        if out.get("next") == "done":
            break
    return res


def _tool_step(ctx: TaskContext, out: dict, seen: dict[str, list[str]], res: AgentResult) -> None:
    """Run one tool call, unless it repeats one already made; close tools after MAX_REPEATS repeats.

    Evidence IDs are content-addressed, so a call whose records the task already holds adds nothing.
    Long runs of such calls are the strongest failure signal in agentic RE studies: the model is
    circling instead of concluding. maid tells it what it already has, and then makes it conclude.
    """
    if out.get("tool") not in ctx.allowed_tools:  # the schema offers only these; a backend may ignore it
        res.repeats += 1
        res.tool_errors.append(f"tool {str(out.get('tool'))[:60]!r} is not offered for this task")
        ctx.feedback = f"Only these tools exist for this task: {', '.join(ctx.allowed_tools) or 'none'}."
        ctx.tools_closed = ctx.tools_closed or res.repeats >= MAX_REPEATS
        return
    if ctx.tools_closed:  # a backend that ignores the schema: count it, the step budget ends the loop
        res.repeats += 1
        ctx.feedback = "Tool calls are closed for this task. Submit claims from the evidence you have."
        return
    key = json.dumps([out.get("tool"), out.get("args") or {}], sort_keys=True, default=str)
    ids = seen.get(key)
    if ids is None:
        try:
            ids = ctx.tools.call(out.get("tool"), out.get("args") or {})
        except ToolError as e:
            res.tool_errors.append(str(e))
            ctx.feedback = f"Tool error: {e}"
            res.repeats += 1  # a failing call is no progress either
            ctx.tools_closed = res.repeats >= MAX_REPEATS
            return
        seen[key] = ids
    new = [i for i in ids if i not in ctx.evidence]
    if new:
        ctx.add(new)
        ctx.feedback = ""
        return
    res.repeats += 1
    held = ", ".join(ids) or "nothing new"
    ctx.feedback = f"You already have {held}: it is in EVIDENCE. Do not call it again; use it."
    if res.repeats >= MAX_REPEATS:
        ctx.tools_closed = True
        ctx.feedback += " Tool calls are now closed for this task: submit claims."


def _repoint(ctx: TaskContext, claim: Any) -> tuple[Any, list[str]]:
    """Move a cite whose quote is verbatim in another record of the task's working set.

    The 9B often copies a line correctly but names the wrong record (a disassembly line under the
    cfg.view id, a proven claim under a note id): 120 of 158 failed quotes on stb_image. The quote
    must still appear, after whitespace folding, in a record the model was shown; when the cite
    has an address, the new record must cover it. Every other validator rule still applies.
    """
    if not isinstance(claim, dict) or not isinstance(claim.get("cites"), list):
        return claim, []
    cites, moved = [], []
    for i, c in enumerate(claim["cites"]):
        if not isinstance(c, dict) or not isinstance(c.get("quote"), str) or not isinstance(c.get("ev"), str):
            cites.append(c)
            continue
        q = norm(c["quote"])
        rec = ctx.store.get(c["ev"])
        if not q or (rec is not None and q in norm(rec["text"])):
            cites.append(c)
            continue
        try:
            a = int(c["addr"], 16) if c.get("addr") else None
        except (TypeError, ValueError):
            a = None
        new = None
        for ev in ctx.evidence:
            r = ctx.store.get(ev)
            if r is None or ev == c["ev"] or q not in norm(r["text"]):
                continue
            if a is not None and r["lo"] is not None and r["hi"] is not None and not r["lo"] <= a < r["hi"]:
                continue
            new = ev
            break
        if new is None:
            cites.append(c)
        else:
            cites.append(c | {"ev": new})
            moved.append(f"cite {i} moved from {c['ev']} to {new}, where the quote is")
    return (claim | {"cites": cites}, moved) if moved else (claim, [])


def too_long(claim: dict) -> str | None:
    """With MAID_MAX_CLAIM_WORDS=N set, a model claim of more than N words is sent back once to be cut
    to one fact. Off by default. Why: in every graded run long claims are the false ones (of the
    4B's claims of 26 words or more, 27 of 44 were true; under 18 words, 14 of 16), and a claim is
    false when any part of it is. Only the model's claims: the rules write long, exact ones."""
    try:
        limit = int(os.environ.get("MAID_MAX_CLAIM_WORDS", "0"))
    except ValueError:
        return None
    text = claim.get("claim") if isinstance(claim, dict) else None
    if limit <= 0 or not isinstance(text, str) or len(text.split()) <= limit:
        return None
    return (f"the claim has {len(text.split())} words; state one fact in at most {limit} words, the one the quote "
            f"shows most directly, and leave the rest for another claim")


def _repair(ctx: TaskContext, model: Any, validator: Validator, claim: dict, errors: list[str]):
    """One retry with the validator's messages, then give up (the caller drops the claim)."""
    if getattr(model, "name", "") == "heuristic":
        return validator.check(claim)
    msgs = build_messages(ctx)
    msgs.append({"role": "assistant", "content": json.dumps({"claims": [claim]}, ensure_ascii=False)})  # M2.1
    msgs.append({"role": "user", "content": "That claim was rejected: " + "; ".join(errors)
                 + ". Reply with a corrected claim batch (or an empty one if the evidence cannot support it)."})
    try:
        out = model.act(msgs, batch_schema([ev for ev, _ in shown_evidence(ctx)[0]], ctx.kinds, 1), ctx)
    except ModelUnavailable:
        raise
    except ModelError:
        return validator.check(claim)
    fixed = (out.get("claims") or [None])[0]
    if fixed and _gate(ctx, fixed):
        fixed = None
    return validator.check(_repoint(ctx, fixed)[0]) if fixed else validator.check(claim)


_LINE = re.compile(r"^\s*(0x[0-9a-fA-F]+):")


_STOP = frozenset({"the", "a", "an", "of", "to", "it", "is", "and", "as", "at", "in", "its", "this", "that", "by",
                   "with", "from", "for", "on", "which", "function"})


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9_@.]+", text.lower())) - _STOP


_NEGATIONS = frozenset({"not", "no", "never", "without", "cannot", "neither", "nor", "none", "doesn't", "isn't"})
_ALG_WORDS = frozenset(a.lower() for a in ALGORITHMS)


def _facts(text: str) -> set[str]:
    """The words that carry a checkable fact: numbers and addresses, names (sub_x, puts@plt,
    CreateFileW, RC4), algorithm names and negations. A correction changes one of these."""
    out = set()
    for w in re.findall(r"[A-Za-z0-9_@.'-]+", text):
        w = w.strip(".,'-")
        lw = w.lower()
        if (re.search(r"\d|[_@]", w) or re.search(r"[A-Z]", w[1:]) or lw in _ALG_WORDS or lw in _NEGATIONS):
            out.add(lw)
    return out


def _restated(text: str, notes: list[str], share: float = 0.7) -> str | None:
    """The note this claim only paraphrases: most of its words are in it and it adds no fact the
    note lacks (docs/REVIEW.md V2: "with XTEA" after a refuted "with RC4" is a correction)."""
    words = _tokens(text)
    if len(words) < 5:
        return None
    facts = _facts(text)
    for n in notes:
        if len(words & _tokens(n)) >= share * len(words) and facts <= _facts(n):
            return n
    return None


def _restates(text: str, notes: list[str], share: float = 0.7) -> bool:
    return _restated(text, notes, share) is not None


VERDICT_RE = re.compile(r"(?i)\b(is|are|looks|appears|seems)( to be)? (benign|harmless|safe|clean|not malicious|"
                        r"legitimate software)\b|\bno (malicious|suspicious) (behaviou?r|code|activity)\b")


def _gate(ctx: TaskContext, claim: Any, rules: bool = False) -> str:
    """Code-side limits the schema may not enforce (test doubles, servers without strict mode)."""
    if not isinstance(claim, dict):
        return ""
    if ctx.kinds != KINDS and claim.get("kind") not in ctx.kinds:
        return f"kind {claim.get('kind')!r} not allowed here: the facts are already proven; add {'/'.join(ctx.kinds)}"
    if ctx.refuted and not rules and isinstance(claim.get("claim"), str):
        hit = claim["claim"] if claim["claim"] in ctx.refuted else _restated(claim["claim"], ctx.refuted)
        cited = {c.get("ev") for c in claim.get("cites") or [] if isinstance(c, dict)}
        before = ctx.refuted_cites.get(hit) if hit else None
        if hit and (before is None or cited <= before):  # new evidence may reopen it; the same may not
            return "restates a claim that was already refuted; cite new evidence to reopen it"
    if ctx.kinds != KINDS and claim.get("claim") in ctx.notes:
        return "repeats a proven claim"
    if ctx.kinds != KINDS and isinstance(claim.get("claim"), str) and _restates(claim["claim"], ctx.notes):
        return "restates a proven claim in other words"
    if isinstance(claim.get("claim"), str):
        own = re.sub(r'"(?:[^"\\]|\\.)*"', '""', claim["claim"])  # the claim's own words, quoted strings removed
        if injection(own):
            return "echoes text from the sample that addresses an AI analyst; describe it as data instead"
        if VERDICT_RE.search(own):
            return "a verdict of safety cannot be cited; say what the code does"
    cites = claim.get("cites") if isinstance(claim.get("cites"), list) else []
    quotes = [c.get("quote", "") for c in cites if isinstance(c, dict)]
    lines = {m.group(1).lower() for q in quotes if (m := _LINE.match(q or ""))}
    if ctx.kinds != KINDS and quotes and len(lines) == 1 and all(_LINE.match(q or "") for q in quotes):
        return "narrates a single instruction; say what the code does as a whole"
    return ""

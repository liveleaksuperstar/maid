"""Verification: an independent reviewer moves a task from Review to Done, or back to Backlog.

A task passes only if, for the latest attempt:
  1. it has at least one accepted claim;
  2. every claim re-passes the validator on a fresh read of the evidence store;
  3. (func/region) at least one claim cites an address inside the task's range;
  4. (func/region) the disassembly evidence it gathered covers every byte of the range;
  4b. (func) at least one claim says what the code does or connects to, not only where it is;
  5. the entailment judge (if enabled) does not dispute it. Disputed claims are set aside for
     human review (kept in the thread and listed in the report as unverified), not turned
     into notes; the task can still pass on its remaining claims. Mode "interpretive" judges only
     the model's behavior, identity and hypothesis claims: data and relation claims are already
     checked mechanically (quote + grounded entities), and the rules' claims are derived by code
     from the lines they cite. Mode "all" judges every claim.
Passing claims are written back as derived evidence (note.write) that later tasks can cite.
"""

from __future__ import annotations

import copy
from typing import Any

from .evidence import EvidenceStore
from .tools import VERSION
from .validator import HEX_RE, INTERPRETIVE, Validator, norm

WHOLE_LINES = 40  # a cited record this short is shown to the judge whole


def latest(thread: list[dict], kind: str, attempt: int) -> list[dict]:
    return [m["body"] for m in thread if m["kind"] == kind and m["body"].get("attempt") == attempt]


def covered(ranges: list[tuple[int, int]], lo: int, hi: int) -> bool:
    cursor = lo
    for a, b in sorted(ranges):
        if a > cursor:
            return False
        cursor = max(cursor, b)
        if cursor >= hi:
            return True
    return cursor >= hi




def review(task: dict, thread: list[dict], store: EvidenceStore, validator: Validator,
           judge: Any = None, judge_mode: str = "all",
           checker: Any = None, blind: Any = None, gate: Any = None) -> tuple[bool, list[str], list[dict], list[dict]]:
    attempt = task["attempts"]
    posted = latest(thread, "claim", attempt)
    claims = [b["claim"] for b in posted]
    by_rules = {b["claim"]["claim"] for b in posted if b.get("by") == "rules"}
    if gate is not None:  # the writer's vote share (vote.py) is a score input; re-validation drops the notes
        from .calibrate import agreement_of
        agree = {b["claim"]["claim"]: a for b in posted if (a := agreement_of(b["claim"])) is not None}
    reasons: list[str] = []
    if not claims:
        reasons.append("no validated claims for this attempt")
    checked = []
    for c in claims:
        v = validator.check(c)
        if not v.ok:
            reasons.append(f"claim failed re-validation: {c.get('claim', '')[:80]!r}: {'; '.join(v.errors)}")
        else:
            checked.append(v.claim)
    disputed: list[dict] = []
    if checker is not None and not reasons:
        checked, refuted = symbolic(task, checked, by_rules, store, checker)
        disputed += refuted
        if refuted and not checked:
            reasons.append("a symbolic check refuted every claim")
    if blind is not None and not reasons:
        checked, contradicted = blind_questions(task, checked, by_rules, store, blind)
        disputed += contradicted
        if contradicted and not checked:
            reasons.append("a blind question contradicted every claim")
    judged: dict[int, bool | None] = {}  # id(claim) -> the judge's verdict, for the calibrated score
    if judge is not None and judge_mode != "off" and not reasons:
        kept, ask = [], []
        for c in checked:
            if (c.get("check") or {}).get("result") == "proved":
                kept.append(c)  # every part the code could check held: not the model's opinion to overturn
            elif judge_mode == "interpretive" and (c["kind"] not in INTERPRETIVE or c["claim"] in by_rules):
                # rule-made claims are derived by code from the cited lines; the judge is for the model's
                kept.append(c)
            else:
                ask.append(c)
        proven = [e for b in latest(thread, "evidence", attempt) for e in b["ev"]
                  if (rec := store.get(e)) and rec["tool"] == "rules.proven"]
        verdicts, reasons_by = judge_claims(store, judge, ask, proven)
        judged = {id(c): v for c, v in zip(ask, verdicts)}
        struck_by_judge = {id(c): dict(c, judge_reason=r, judge_line=ln) if (r or ln) else c
                           for c, v, (r, ln) in zip(ask, verdicts, reasons_by) if v is False}
        gone = set(struck_by_judge)
        by_judge = [struck_by_judge[id(c)] for c in ask if id(c) in gone]
        # no verdict is not approval (review A2): the claim stays, marked unjudged with the reason, and
        # status.py grades it no higher than an unread one; the report counts and marks it
        unjudged = {c["claim"]: r for c, v, (r, _) in zip(ask, verdicts, reasons_by) if v is None}
        if gate is not None:  # the calibrated score decides, the judge's verdict is one of its inputs
            checked, by_judge = calibrated(checked, struck_by_judge, judged, by_rules, store, gate, agree)
        else:
            checked = [c for c in checked if id(c) not in gone]  # keep the claims' order
        checked = [dict(c, judge="unjudged", judge_reason=unjudged[c["claim"]] or "no verdict")
                   if c["claim"] in unjudged else c for c in checked]
        disputed += by_judge
        if not checked:
            reasons.append("the entailment check disputed every claim" if gate is None else
                           "no claim passed the entailment check and the calibrated keep threshold")
    elif gate is not None and not reasons:
        checked, low = calibrated(checked, {}, judged, by_rules, store, gate, agree)
        disputed += low
        if low and not checked:
            reasons.append("every claim scored under the calibrated keep threshold")
    # The model must say what a function does. The rules may know only where it is: a function they
    # can say nothing more about passes on its layout facts, as "accounted for" (review R4)
    if task["kind"] == "func" and checked and all(c["kind"] == "data" for c in checked) and any(
            c["claim"] not in by_rules for c in checked):
        reasons.append("a function needs at least one behavior, relation, identity or hypothesis claim, "
                       "not only layout facts")
    parts = [c for c in (task.get("payload") or {}).get("chunks") or []
             if c not in ((task.get("payload") or {}).get("missing") or [])]
    if task["kind"] in ("func", "region", "chunk") and task["lo"] is not None:
        lo, hi = task["lo"], task["hi"]
        in_scope = any(
            ci.get("addr") and lo <= int(ci["addr"], 16) < hi and _confirms(store.get(ci["ev"]), int(ci["addr"], 16))
            for c in checked for ci in c["cites"]
        ) or parts and any(  # a function read in parts: its parts' notes are its own code's
            (rec := store.get(ci["ev"])) and rec["tool"] == "note.write" and (rec["args"] or {}).get("task") in parts
            for c in checked for ci in c["cites"]
        ) or any(
            (rec := store.get(ci["ev"])) and rec["lo"] is not None and rec["lo"] < hi and rec["hi"] > lo
            for c in checked for ci in c["cites"]
        )
        if not in_scope:
            reasons.append(f"no claim cites evidence inside [{lo:#x}, {hi:#x})")
        evs = [e for b in latest(thread, "evidence", attempt) for e in b["ev"]]
        ranges = []
        for e in evs:
            rec = store.get(e)
            if rec and rec["tool"] == "disasm.range" and rec["lo"] is not None:
                ranges.append((rec["lo"], rec["hi"]))
        if not parts and not covered(ranges, lo, hi):  # a function read in parts: the parts covered it
            reasons.append(f"disassembly evidence does not cover all of [{lo:#x}, {hi:#x})")
    return (not reasons, reasons, checked, disputed)


def _confirms(rec: dict | None, addr: int) -> bool:
    """The record vouches for a cite's address: its range covers it or its text names it. The validator
    can check an address only against a record that has a range or a line for it, so an address typed
    beside a quote from a note or a list was taken on trust, and put the claim "inside" the function."""
    if rec is None:
        return False
    if rec["lo"] is not None and rec["hi"] is not None:
        return rec["lo"] <= addr < rec["hi"]
    return any(int(h, 16) == addr for h in HEX_RE.findall(rec["text"]))


def symbolic(task: dict, claims: list[dict], by_rules: set[str], store: EvidenceStore,
             checker: Any) -> tuple[list[dict], list[dict]]:
    """Check the model's claims by symbolic execution (claimcheck.py). Returns (kept, refuted).
    Each checked claim gets `check` = {"by": "symbolic", "result": proved|refuted|unknown, "ev": the
    symex.check record, "facts": [...]}. A refuted claim carries the counter-evidence as its reason,
    like a judge dispute, and is struck. A check that fails to run leaves the claim as it was."""
    from .claimcheck import VERSION as CK_VERSION

    kept, refuted = [], []
    for c in claims:
        if c["claim"] in by_rules:
            kept.append(c)
            continue
        try:
            res = checker.check(c, task)
        except Exception as e:  # a checker bug must not cost the run a task: the claim goes on unchecked
            kept.append(dict(c, check={"by": "symbolic", "result": "unknown", "ev": None,
                                       "error": f"{type(e).__name__}: {e}"[:200]}))
            continue
        if not res.facts:
            kept.append(c)
            continue
        addrs = sorted({a for f in res.facts for a in f.addrs})
        by = getattr(res, "by", "symbolic")
        tool, what = ("trace.check", "a run of the program") if by == "trace" else ("symex.check", "a symbolic check")
        ev = store.put(tool, CK_VERSION, {"task": task.get("id"), "claim": c["claim"]},
                       f"check by {what} of: {c['claim']}\n" + res.text(),
                       {"result": res.result, "facts": [vars(f) for f in res.facts]},
                       min(addrs) if addrs else None, max(addrs) + 1 if addrs else None)
        chk = {"by": by, "result": res.result, "ev": ev, "facts": [f.line() for f in res.facts]}
        if res.result == "refuted":
            why = "; ".join(f"{f.says}: {f.found}" for f in res.facts if f.result == "refuted")
            refuted.append(dict(c, check=chk, judge_reason=f"refuted by {what}: {why}"[:600],
                                judge_line=ev))
        else:
            kept.append(dict(c, check=chk))
    return kept, refuted


def blind_questions(task: dict, claims: list[dict], by_rules: set[str], store: EvidenceStore,
                    blind: Any) -> tuple[list[dict], list[dict]]:
    """Answer each role claim's blind questions (blindcheck.py) from the binary alone. Returns (kept,
    contradicted). An answered claim carries `blind` = {"result", "ev"}; a contradicted one is struck
    with the answer as its reason ("by": "blind"). A question that fails to run leaves the claim as it was."""
    from .blindcheck import check, record

    kept, out = [], []
    for c in claims:
        if c["claim"] in by_rules:
            kept.append(c)
            continue
        try:
            res = check(blind, c, task)
        except Exception:  # a bug in the questions must not cost the run a task
            kept.append(c)
            continue
        if not res.answers:
            kept.append(c)
            continue
        ev = record(store, task, c, res)
        c = dict(c, blind={"result": res.result, "ev": ev})
        if res.result == "contradicted":
            why = "; ".join(a.line() for a in res.answers if a.answer == "no")
            out.append(dict(c, judge_reason=f"contradicted by a blind question: {why}"[:600], judge_line=ev,
                            struck_by="blind"))
        else:
            kept.append(c)
    return kept, out


def calibrated(checked: list[dict], struck_by_judge: dict[int, dict], judged: dict[int, bool | None],
               by_rules: set[str], store: EvidenceStore, gate: Any,
               agree: dict[str, float] | None = None) -> tuple[list[dict], list[dict]]:
    """The calibrated keep decision (calibrate.KeepGate) over the model's claims that reached the judge
    step, the judge's disputes included (struck_by_judge: id(claim) -> the disputed claim): a claim is
    kept when its combined score passes the threshold, which is what the calibration measured. Rules'
    claims are code-derived and never judged. agree: claim text -> the writer's vote share.
    Returns (kept in their order, struck)."""
    from .calibrate import signals

    kept, struck = [], []
    for c in checked:
        if c["claim"] in by_rules:
            kept.append(c)
            continue
        sig = signals(c, store, judged.get(id(c)), (c.get("check") or {}).get("result", ""),
                      (c.get("blind") or {}).get("result", ""), (agree or {}).get(c["claim"], c.get("agreement")))
        ok, s = gate.keeps(c, sig)
        if ok:
            kept.append(dict(c, keep_score=round(s, 4)))
        elif id(c) in struck_by_judge:
            struck.append(dict(struck_by_judge[id(c)], keep_score=round(s, 4)))
        else:
            struck.append(dict(c, keep_score=round(s, 4), struck_by="calibration",
                               judge_reason=f"score {s:.2f} is under the calibrated keep threshold {gate.threshold} "
                                            f"({gate.mode} mode, target {gate.target:.0%})"))
    return kept, struck


def judge_claims(store: EvidenceStore, judge: Any, ask: list[dict],
                 context: list[str] | None = None, tally: list | None = None) -> tuple[list, list[tuple[str, str]]]:
    """The judge's verdict on each claim (True, False, or None for no answer) and its (reason, line).
    Review and `maid accuracy replay` both judge through here, so a replay measures what a run does.

    context: evidence IDs shown after the cited lines though no claim cites them, such as the task's
    rules.proven record: the code-derived facts (a djb2 signature, a call) a 4B judge otherwise
    argued against ("shl 5 is * 32, not * 33").
    judge.judge_votes > 1: the judge is asked again, each time with the claims in another order and
    another sampling seed (see _vote), and a claim is struck only when every answer disputes it; a
    single 4B verdict disputed 28 of 72 true claims.
    tally: a list to fill with [votes that support, votes that answered] per claim, in the order of
    `ask` (a graded score for measuring a judge: `maid accuracy replay` stores it). The verdicts are
    the same with or without it."""
    if not ask:
        return [], []
    texts = cited_lines(store, ask)  # the cited lines in context, never a prefix that cuts them off (M2.5)
    cited = {ci.get("ev") for c in ask for ci in c.get("cites", [])}
    extra = [ev for ev in dict.fromkeys(context or []) if ev not in cited and store.get(ev)]
    room = judge_room(judge, ask)
    facts = 2500
    if room is not None and sum(len(t) + 2 for t in texts) + (facts if extra else 0) > room:
        # More cited text than the judge's prompt holds. The judge cuts what it is sent at its budget,
        # from the end, so the records of the last claims were dropped whole and those claims judged on
        # nothing ("the evidence does not show ..."). Give every record a share around its quotes instead.
        facts = min(facts, room // 4) if extra else 0
        texts = cited_lines(store, ask, limit=max(MIN_RECORD_CHARS, (room - facts) // max(1, len(texts)) - 2))
    if extra:
        texts = texts + ["; facts proven by code for this task (not claims under review):\n"
                         + "\n".join(store.preview(ev, facts) for ev in extra)[:max(facts, 200)]]
    if hasattr(judge, "judge_explained"):  # one call, with a reason per verdict (M2.6)
        out = judge.judge_explained(ask, texts)
        verdicts, reasons = [v for v, _, _ in out], [(r, ln) for _, r, ln in out]
        votes = [[v] for v in verdicts]
        for k in range(1, max(1, int(getattr(judge, "judge_votes", 1) or 1))):
            again = _vote(judge, ask, texts, k)
            verdicts = [combine(v, w) for v, (w, _, _) in zip(verdicts, again)]
            for vs, (w, _, _) in zip(votes, again):
                vs.append(w)
        if tally is not None:
            tally[:] = [[sum(v is True for v in vs), sum(v is not None for v in vs)] for vs in votes]
        return verdicts, reasons
    if hasattr(judge, "judge_all"):
        verdicts = judge.judge_all(ask, texts)
    else:
        verdicts = [judge.judge(c, cited_lines(store, [c])) for c in ask]
    if tally is not None:
        tally[:] = [[int(v is True), int(v is not None)] for v in verdicts]
    return verdicts, [("", "")] * len(ask)


MIN_RECORD_CHARS = 300  # a cited record's share of a crowded judge prompt is never cut below this


def judge_room(judge: Any, ask: list[dict]) -> int | None:
    """Characters of evidence the judge's prompt holds for these claims (llm.judge_chars: sized from
    the server's context), or None for a judge that does not say."""
    fn = getattr(judge, "judge_chars", None)
    if fn is None:
        return None
    listed = sum(len(c.get("claim", "")) + 20 + 16 * len(c.get("cites", [])) for c in ask)
    try:
        return int(fn(48 + 150 * len(ask), listed))
    except Exception:  # noqa: BLE001 - a judge that cannot say is treated as one that does not
        return None


def combine(v: bool | None, w: bool | None) -> bool | None:
    """Two votes on one claim: kept when either supports it, struck when one disputes it and none
    supports it, no verdict only when neither answered. (It used to call one dispute plus one
    non-answer "supported": a missing answer approved the claim. Review A2.)"""
    if v is True or w is True:
        return True
    if v is False or w is False:
        return False
    return None


def _vote(judge: Any, ask: list[dict], texts: list[str], k: int) -> list:
    """Vote k (from 1) of judge_claims, in the order of `ask`: the claims reversed on odd votes and
    rotated by k // 2, and the judge's seed moved by k, so no extra vote repeats an earlier request
    (a seeded endpoint answers an identical request identically, which would add latency, not a check)."""
    n = len(ask)
    order = list(range(n))
    r = (k // 2) % n
    order = order[r:] + order[:r]
    if k % 2:
        order.reverse()
    seed = getattr(judge, "seed", None)
    if isinstance(seed, int):
        # a copy with its own seed, sharing the session and the usage counters: the judge is one object
        # for every verifier thread, and setting its seed here and back moved the other thread's too
        judge = copy.copy(judge)
        judge.seed = seed + k
    out = judge.judge_explained([ask[i] for i in order], texts)
    back = [None] * n
    for pos, i in enumerate(order):
        back[i] = out[pos] if pos < len(out) else (None, "", "")
    return back

def cited_lines(store: EvidenceStore, claims: list[dict], around: int = 3, limit: int = 3000,
                whole: int = WHOLE_LINES) -> list[str]:
    """For each cited record, its header and the lines each quote is on with `around` lines either
    side; a record with no located quote falls back to its preview. Smaller than whole records, and
    it always holds the quote, wherever it is in the record (docs/REVIEW.md M2.5)."""
    want: dict[str, set[int]] = {}
    quotes: dict[str, list[str]] = {}
    for c in claims:
        named = {f"{int(h, 16):#x}:" for h in HEX_RE.findall(c.get("claim", ""))}
        for ci in c.get("cites", []):
            rec = store.get(ci["ev"])
            if rec is None:
                continue
            lines = rec["text"].splitlines()
            if len(lines) <= whole and len(rec["text"]) <= limit:
                # a short record is shown whole: a claim may rest on more of it than the quoted line,
                # and a judge that sees only the quote disputes true claims (docs/ACCURACY.md)
                want.setdefault(ci["ev"], set()).update(range(len(lines)))
                continue
            q = norm(ci.get("quote", ""))
            hits = {k for k, ln in enumerate(lines) if q and q in norm(ln)}
            if ci.get("addr"):
                hits = {k for k in hits if lines[k].startswith(f"{int(ci['addr'], 16):#x}:")} or hits
            hits |= {k for k, ln in enumerate(lines) if ln.split(" ", 1)[0] in named}  # lines the claim names
            want.setdefault(ci["ev"], set()).update(hits or {-1})
            if ci.get("quote"):
                quotes.setdefault(ci["ev"], []).append(ci["quote"])
    out = []
    for ev, hits in want.items():
        if -1 in hits:
            out.append(store.preview(ev, limit))
            continue
        rec = store.get(ev)
        lines = rec["text"].splitlines()
        body = _window(lines, hits, around)
        if len("\n".join(body)) > limit:  # too long with context: the quoted lines alone, each its share
            share = max(40, limit // max(1, len(hits) + 1) - 2)  # the header line and newlines take a share too
            body = [_excerpt(ln, quotes.get(ev, []), share) for ln in _window(lines, hits, 0)]
        head = store.preview(ev, 0).split("\n", 1)[0]
        out.append(head + "\n" + "\n".join(body)[:limit])
    return out


def _excerpt(line: str, quotes: list[str], width: int) -> str:
    """`width` characters of the line, around the first quote found in it, so a cut keeps it."""
    if len(line) <= width:
        return line
    at = [(line.find(q), len(q)) for q in quotes if q and q in line]
    if not at:
        return line[:width]
    p, n = min(at)
    width -= 3  # room for the "..." that marks the cut
    start = max(0, min(p - max(0, width - n) // 2, len(line) - width))
    return ("..." if start else "") + line[start:start + width]


def _window(lines: list[str], hits: set[int], around: int) -> list[str]:
    keep = sorted({j for k in hits for j in range(max(0, k - around), min(len(lines), k + around + 1))})
    body, prev = [], None
    for j in keep:
        if prev is not None and j != prev + 1:
            body.append("...")
        body.append(lines[j])
        prev = j
    return body


MARKS = ("check", "judge", "judge_reason")


def marks(claims: list[dict]) -> dict[str, dict]:
    """What review learned about each kept claim (the symbolic check, an unjudged mark), by claim
    text. The approved review carries it, so the report and the grades see it: the claim posts in
    the thread were written before review and do not."""
    return {c["claim"]: {k: c[k] for k in MARKS if k in c} for c in claims if any(k in c for k in MARKS)}


def write_notes(task: dict, claims: list[dict], store: EvidenceStore) -> list[str]:
    ids = []
    for c in claims:
        cites = [ci["ev"] for ci in c["cites"]]
        text = f"{c['claim']} [kind={c['kind']}; cites {', '.join(cites)}]"
        ids.append(store.put("note.write", VERSION, {"task": task["id"], "claim": c["claim"]}, text, c,
                             derived_from=cites))
    return ids

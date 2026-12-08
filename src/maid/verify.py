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

from typing import Any

from .evidence import EvidenceStore
from .tools import VERSION
from .validator import INTERPRETIVE, Validator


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
           judge: Any = None, judge_mode: str = "all") -> tuple[bool, list[str], list[dict], list[dict]]:
    attempt = task["attempts"]
    posted = latest(thread, "claim", attempt)
    claims = [b["claim"] for b in posted]
    by_rules = {b["claim"]["claim"] for b in posted if b.get("by") == "rules"}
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
    if judge is not None and judge_mode != "off" and not reasons:
        kept, ask = [], []
        for c in checked:
            if judge_mode == "interpretive" and (c["kind"] not in INTERPRETIVE or c["claim"] in by_rules):
                # rule-made claims are derived by code from the cited lines; the judge is for the model's
                kept.append(c)
            else:
                ask.append(c)
        if ask and hasattr(judge, "judge_all"):  # one call for the task's claims
            texts = list(dict.fromkeys(store.preview(ci["ev"], 3000) for c in ask for ci in c["cites"]))
            verdicts = judge.judge_all(ask, texts)
        else:
            verdicts = [judge.judge(c, [store.preview(ci["ev"], 3000) for ci in c["cites"]]) for c in ask]
        disputed = [c for c, v in zip(ask, verdicts) if v is False]
        checked = [c for c in checked if not any(c is d for d in disputed)]  # keep the claims' order
        if not checked:
            reasons.append("the entailment check disputed every claim")
    if task["kind"] == "func" and checked and all(c["kind"] == "data" for c in checked):
        reasons.append("a function needs at least one behavior, relation, identity or hypothesis claim, "
                       "not only layout facts")
    if task["kind"] in ("func", "region") and task["lo"] is not None:
        lo, hi = task["lo"], task["hi"]
        in_scope = any(
            ci.get("addr") and lo <= int(ci["addr"], 16) < hi for c in checked for ci in c["cites"]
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
        if not covered(ranges, lo, hi):
            reasons.append(f"disassembly evidence does not cover all of [{lo:#x}, {hi:#x})")
    return (not reasons, reasons, checked, disputed)


def write_notes(task: dict, claims: list[dict], store: EvidenceStore) -> list[str]:
    ids = []
    for c in claims:
        cites = [ci["ev"] for ci in c["cites"]]
        text = f"{c['claim']} [kind={c['kind']}; cites {', '.join(cites)}]"
        ids.append(store.put("note.write", VERSION, {"task": task["id"], "claim": c["claim"]}, text, c,
                             derived_from=cites))
    return ids

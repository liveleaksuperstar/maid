"""Verification: an independent reviewer moves a task from Review to Done, or back to Backlog.

A task passes only if, for the latest attempt:
  1. it has at least one accepted claim;
  2. every claim re-passes the validator on a fresh read of the evidence store;
  3. (func/region) at least one claim cites an address inside the task's range;
  4. (func/region) the disassembly evidence it gathered covers every byte of the range;
  4b. (func) at least one claim says what the code does or connects to, not only where it is;
  5. (strict mode) the entailment judge does not say any claim is unsupported.
Passing claims are written back as derived evidence (note.write) that later tasks can cite.
"""

from __future__ import annotations

from typing import Any

from .evidence import EvidenceStore
from .tools import VERSION
from .validator import Validator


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
           judge: Any = None) -> tuple[bool, list[str], list[dict]]:
    attempt = task["attempts"]
    claims = [b["claim"] for b in latest(thread, "claim", attempt)]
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
    if judge is not None and not reasons:
        for c in checked:
            texts = [store.preview(ci["ev"], 3000) for ci in c["cites"]]
            if judge.judge(c, texts) is False:
                reasons.append(f"entailment check disputes: {c['claim'][:80]!r}")
    return (not reasons, reasons, checked)


def write_notes(task: dict, claims: list[dict], store: EvidenceStore) -> list[str]:
    ids = []
    for c in claims:
        cites = [ci["ev"] for ci in c["cites"]]
        text = f"{c['claim']} [kind={c['kind']}; cites {', '.join(cites)}]"
        ids.append(store.put("note.write", VERSION, {"task": task["id"], "claim": c["claim"]}, text, c,
                             derived_from=cites))
    return ids

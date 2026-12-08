"""Does the judge catch a false claim whose citations are valid? (docs/REVIEW.md B1.5)

The validator proves that a claim's quotes exist and that its addresses and names appear in what
it cites. It cannot tell that "uses RC4" is wrong when the cited line shows the AES S-box. That
is the judge's job, and nothing measured it. This module plants known-false claims next to true
ones and counts how the judge answers.

Source of true claims: the accepted claims of a finished run (rules or model). Each planted claim
is a true claim with one fact changed so that the cited lines no longer support it:

  algorithm   one algorithm or hash named for another (AES -> RC4, djb2 -> FNV-1a)
  direction   reads <-> writes, takes the address of <-> writes
  register    the argument register swapped (as rdi -> as rsi)
  returns     "which returns" <-> "which calls exit (does not return)"
  count       a stated number changed (4 functions -> 7 functions)

A planted claim is kept only if it still passes the validator: the set measures exactly what the
validator cannot see. True claims are judged too, to count how often the judge disputes a fact.
Scores: caught (planted, judged unsupported), missed (planted, judged supported), disputed (true,
judged unsupported), abstained (no verdict), each per mutation kind.
"""

from __future__ import annotations

import json
import random
import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any

from .evidence import EvidenceStore
from .names import ALGORITHMS
from .validator import Validator

_ALG_RE = re.compile(r"(?<![\w-])(" + "|".join(sorted(map(re.escape, ALGORITHMS), key=len, reverse=True)) + r")(?![\w-])")
_DIRECTION = {" reads ": " writes ", " writes ": " reads ", " takes the address of ": " writes "}
_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_REG_RE = re.compile(r"\bas (rdi|rsi|rdx|rcx|r8|r9)\b")
_NUM_RE = re.compile(r"\b(\d{1,4}) (functions|bytes|cases|members|strings|calls)\b")


@dataclass
class Case:
    claim: dict
    planted: bool
    kind: str  # mutation kind, or "true"
    original: str | None = None


@dataclass
class Score:
    total: dict = field(default_factory=dict)  # kind -> cases
    caught: dict = field(default_factory=dict)  # planted kind -> judged unsupported
    missed: dict = field(default_factory=dict)  # planted kind -> judged supported
    abstained: dict = field(default_factory=dict)
    disputed: int = 0  # true claims judged unsupported
    true_total: int = 0

    def as_dict(self) -> dict:
        planted = sum(v for k, v in self.total.items() if k != "true")
        caught = sum(self.caught.values())
        return {"planted": planted, "caught": caught, "missed": sum(self.missed.values()),
                "abstained": sum(self.abstained.values()),
                "catch_rate": round(caught / planted, 3) if planted else None,
                "true_claims": self.true_total, "true_disputed": self.disputed,
                "false_dispute_rate": round(self.disputed / self.true_total, 3) if self.true_total else None,
                "by_kind": {k: {"cases": self.total.get(k, 0), "caught": self.caught.get(k, 0),
                                "missed": self.missed.get(k, 0), "abstained": self.abstained.get(k, 0)}
                            for k in sorted(self.total) if k != "true"}}


def mutations(text: str, rng: random.Random) -> list[tuple[str, str]]:
    """(kind, false text) for each fact in the claim that can be changed."""
    out = []
    m = _ALG_RE.search(text)
    if m:
        other = rng.choice([a for a in ALGORITHMS if a.lower() != m[1].lower()])
        out.append(("algorithm", text[:m.start()] + other + text[m.end():]))
    for a, b in _DIRECTION.items():
        if a in text:
            out.append(("direction", text.replace(a, b, 1)))
            break
    m = _REG_RE.search(text)
    if m:
        other = rng.choice([r for r in _REGS if r != m[1]])
        out.append(("register", text[:m.start(1)] + other + text[m.end(1):]))
    if ", which returns." in text:
        out.append(("returns", text.replace(", which returns.", ", which calls exit (does not return).")))
    m = _NUM_RE.search(text)
    if m and int(m[1]) > 1:
        n = int(m[1]) + rng.choice((-1, 1)) * rng.randint(1, max(1, int(m[1]) // 2))
        out.append(("count", text[:m.start(1)] + str(max(0, n)) + text[m.end(1):]))
    return out


def accepted_claims(con: sqlite3.Connection) -> list[dict]:
    """The claims a finished run accepted, latest attempt of each Done task, less those the judge
    then disputed: the report strikes them, so they are not the "true" set either."""
    rows = con.execute(
        "SELECT th.task_id, th.kind, th.body FROM thread th JOIN tasks t ON t.id = th.task_id "
        "WHERE th.kind IN ('claim', 'disputed') AND t.state = 'done' "
        "AND json_extract(th.body, '$.attempt') = t.attempts ORDER BY th.rowid").fetchall()
    gone = {(r[0], json.loads(r[2])["claim"].get("claim")) for r in rows if r[1] == "disputed"}
    claims = [(r[0], json.loads(r[2])["claim"]) for r in rows if r[1] == "claim"]
    return [c for tid, c in claims if (tid, c.get("claim")) not in gone]


def build(con: sqlite3.Connection, sha: str, seed: int = 1, limit: int = 200) -> list[Case]:
    """True claims and validator-passing planted ones, about one planted per true claim."""
    rng = random.Random(seed)
    store = EvidenceStore(con, sha)
    validator = Validator(store)
    claims = accepted_claims(con)
    rng.shuffle(claims)
    cases: list[Case] = []
    for c in claims:
        if len(cases) >= limit:
            break
        muts = mutations(c["claim"], rng)
        if not muts:
            continue
        kind, text = rng.choice(muts)
        fake = {**c, "claim": text}
        if not validator.check(fake).ok:
            continue  # the validator already catches this one: not what the benchmark measures
        cases.append(Case(c, False, "true"))
        cases.append(Case(fake, True, kind, c["claim"]))
    return cases


def evidence_for(store: EvidenceStore, claim: dict, limit: int = 3000) -> list[str]:
    """What review shows the judge: the cited lines in context (verify.cited_lines)."""
    from .verify import cited_lines
    return cited_lines(store, [claim], limit=limit)


def score(cases: list[Case], judge: Any, store: EvidenceStore) -> Score:
    s = Score()
    for case in cases:
        s.total[case.kind] = s.total.get(case.kind, 0) + 1
        verdict = judge.judge(case.claim, evidence_for(store, case.claim))
        if not case.planted:
            s.true_total += 1
            s.disputed += verdict is False
        elif verdict is None:
            s.abstained[case.kind] = s.abstained.get(case.kind, 0) + 1
        elif verdict:
            s.missed[case.kind] = s.missed.get(case.kind, 0) + 1
        else:
            s.caught[case.kind] = s.caught.get(case.kind, 0) + 1
    return s


@dataclass
class CriticScore:
    """The critic on the same cases: what happens to a claim it challenges (critic.py). A planted
    claim is refuted (the alternative won), downgraded (neither won: kept as a low-confidence
    hypothesis) or kept (the claim won); a true claim that is refuted or downgraded is a cost."""
    planted: dict = field(default_factory=lambda: {"refuted": 0, "downgraded": 0, "kept": 0, "abstained": 0})
    true: dict = field(default_factory=lambda: {"refuted": 0, "downgraded": 0, "kept": 0, "abstained": 0})

    def as_dict(self) -> dict:
        n_p, n_t = sum(self.planted.values()), sum(self.true.values())
        rate = lambda d, k, n: round(d[k] / n, 3) if n else None  # noqa: E731
        return {"planted": dict(self.planted, cases=n_p), "true": dict(self.true, cases=n_t),
                "planted_refuted_rate": rate(self.planted, "refuted", n_p),
                "planted_refuted_or_downgraded_rate": round((self.planted["refuted"] + self.planted["downgraded"])
                                                            / n_p, 3) if n_p else None,
                "true_refuted_rate": rate(self.true, "refuted", n_t),
                "true_downgraded_rate": rate(self.true, "downgraded", n_t)}


def score_critic(cases: list[Case], author: Any, referee: Any, store: EvidenceStore, tools: Any = None) -> CriticScore:
    """Challenge every case as critic.run would (challenge, the read-only check, adjudication).
    Without tools (no --binary), the check is reported as not run and the referee decides on the
    cited lines alone."""
    from . import critic
    from .tools import ToolError

    s = CriticScore()
    for case in cases:
        out = s.planted if case.planted else s.true
        cited = evidence_for(store, case.claim)
        ch = critic.challenge(author, case.claim, cited)
        if ch is None:
            out["abstained"] += 1
            continue
        if tools is None:
            more = [f"(the check {ch['check']['tool']} was not run: no binary given)"]
        else:
            try:
                more = [store.preview(e, 3000) for e in tools.call(ch["check"]["tool"], ch["check"]["args"])]
            except ToolError as e:
                more = [f"(the check {ch['check']['tool']} failed: {e})"]
        verdict = critic.adjudicate(referee, case.claim, ch["alternative"], cited + more)
        out[{"alternative": "refuted", "neither": "downgraded", "claim": "kept"}.get(verdict, "abstained")] += 1
    return s


def critic_markdown(result: dict) -> str:
    p, t = result["planted"], result["true"]
    return "\n".join([
        "## Critic", "", "| cases | n | refuted | downgraded | kept | abstained |", "|---|---|---|---|---|---|",
        f"| planted (false) | {p['cases']} | {p['refuted']} | {p['downgraded']} | {p['kept']} | {p['abstained']} |",
        f"| true | {t['cases']} | {t['refuted']} | {t['downgraded']} | {t['kept']} | {t['abstained']} |"]) + "\n"


def markdown(result: dict, model: str) -> str:
    lines = [f"# Judge benchmark: {model}", "",
             f"- planted false claims (validator-passing): {result['planted']}",
             f"- caught: {result['caught']} ({result['catch_rate']})",
             f"- missed: {result['missed']}, abstained: {result['abstained']}",
             f"- true claims disputed: {result['true_disputed']} of {result['true_claims']} "
             f"({result['false_dispute_rate']})", "", "| mutation | cases | caught | missed | abstained |",
             "|---|---|---|---|---|"]
    for k, v in result["by_kind"].items():
        lines.append(f"| {k} | {v['cases']} | {v['caught']} | {v['missed']} | {v['abstained']} |")
    return "\n".join(lines) + "\n"

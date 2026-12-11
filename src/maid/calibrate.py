"""Calibrated keep threshold: one score per claim, and a cut-off with a stated truth floor.

The gate (validator, symbolic checks, judge, critic, blind role questions) gives each model claim a
handful of signals. Each alone is a weak predictor of truth: the 4B judge strikes true claims about
as often as false ones. This module combines them into one score (a small logistic model, pure
Python) and picks the lowest score to keep at which the kept claims are at least `target` true
with probability at least `confidence`, on graded claims held out from the fit. It is the selective
version of conformal factuality (Mohri and Hashimoto, arXiv 2402.10978): their per-output "all
sub-claims true" guarantee is the wrong unit for a report of many claims, so the threshold controls
the share of kept claims that are false instead, as in selective classification with guaranteed
risk (Geifman and El-Yaniv 2017) and Learn-then-Test (Angelopoulos et al., arXiv 2110.01052):

  for each threshold t on a fixed grid GRID, the calibration claims scoring at least t are n draws
  from the claims maid would keep at t; with k of them false, the binomial tail
  P(Binomial(n, 1 - target) <= k) is a p-value for "more than 1 - target of them are false".
  t is certified when that p-value is at most (1 - confidence) / len(GRID) (Bonferroni over the
  grid), and the lowest certified t, which keeps the most, is the threshold.

So: with probability at least `confidence` over the draw of calibration claims, the claims kept at
the threshold are at least `target` true in expectation, for new claims drawn like the calibration
ones. That last clause is the whole assumption. The banks are one binary graded three times, claims
about one function share mistakes, and a new binary, model or prompt is a new distribution: the
guarantee is about claims like the ones in the calibration file and says so in every report.

Splits are by function, never by claim (claims about one function are not independent), after
dropping repeated claim texts across banks. `fit` learns the weights on one part, `threshold` is
computed on another, and `evaluate` reports the third.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import math
import re
from typing import Any

VERSION = 1
GRID = tuple(round(0.45 + 0.05 * k, 2) for k in range(10))  # fixed before seeing data: 0.45 ... 0.9
MODES = ("claims", "functions")
VERIFIED_TOOLS = frozenset({"note.write", "rules.proven", "sig.match", "config.extract", "symex.check", "trace.check",
                            "blind.check", "kb.match"})
CODE_TOOLS = frozenset({"disasm.range", "cfg.view", "vm.handlers", "decompiled"})
HEDGE_RE = re.compile(r"(?i)\b(?:likely|probably|possibly|may|might|appears?|seems?|suggests?|perhaps|could)\b")
NUM_RE = re.compile(r"\b0x[0-9a-fA-F]+\b|\b\d{2,}\b")
BASE = ("bias", "judge_supported", "judge_disputed", "check_proved", "check_unknown", "blind_supported",
        "blind_unknown", "role", "kind_relation", "kind_behavior", "kind_identity", "kind_hypothesis",
        "conf_high", "conf_low", "cites_verified", "cites_code", "numbers", "length", "hedged")
OPTIONAL = ("agreement",)  # vote share across samples (self-consistency), when the run has it


AGREE_RE = re.compile(r"self-consistency: made in (\d+) of (\d+)")


def agreement_of(claim: dict) -> float | None:
    """The share of the writer's samples that made this claim (vote.py, --author-votes), from the claim's
    "agreement" field or the validator note the vote leaves; None when the step was not voted."""
    a = claim.get("agreement")
    if isinstance(a, (int, float)) and not isinstance(a, bool):
        return float(a)
    for note in claim.get("validator_notes") or []:
        m = AGREE_RE.search(str(note))
        if m and int(m.group(2)):
            return int(m.group(1)) / int(m.group(2))
    return None


def signals(claim: dict, store: Any = None, judge: bool | None | str = "", check: str = "", blind: str = "",
            agreement: float | None = None) -> dict:
    """What the gate learned about one claim, in the form features() reads. judge: True supported, False
    disputed, None or "" not asked. check: the symbolic check's result. blind: blindcheck's result."""
    tools = []
    for ci in claim.get("cites") or []:
        rec = store.get(ci.get("ev")) if store is not None and isinstance(ci, dict) else None
        tools.append(rec["tool"] if rec else "?")
    from .blindcheck import asserted_roles
    out = {"judge": "supported" if judge is True else "disputed" if judge is False else "",
           "check": check or "", "blind": blind or "", "cite_tools": tools,
           "roles": asserted_roles(claim.get("claim", ""))}
    if agreement is not None:
        out["agreement"] = float(agreement)
    return out


def features(claim: dict, sig: dict) -> dict[str, float]:
    text = claim.get("claim", "") or ""
    tools = set(sig.get("cite_tools") or [])
    kind, conf = claim.get("kind"), claim.get("confidence")
    f = {"bias": 1.0,
         "judge_supported": float(sig.get("judge") == "supported"),
         "judge_disputed": float(sig.get("judge") == "disputed"),
         "check_proved": float(sig.get("check") == "proved"),
         "check_unknown": float(sig.get("check") == "unknown"),
         "blind_supported": float(sig.get("blind") == "supported"),
         "blind_unknown": float(sig.get("blind") == "unknown"),
         "role": float(bool(sig.get("roles"))),
         "kind_relation": float(kind == "relation"), "kind_behavior": float(kind == "behavior"),
         "kind_identity": float(kind == "identity"), "kind_hypothesis": float(kind == "hypothesis"),
         "conf_high": float(conf == "high"), "conf_low": float(conf == "low"),
         "cites_verified": float(bool(tools & VERIFIED_TOOLS)),
         "cites_code": float(bool(tools & CODE_TOOLS)),
         "numbers": min(len(NUM_RE.findall(text)), 4) / 4,
         "length": min(len(text.split()), 80) / 40,
         "hedged": float(bool(HEDGE_RE.search(text)))}
    if "agreement" in sig:
        f["agreement"] = float(sig["agreement"])
    return f


# ---------------------------------------------------------------------------------------- the model
def _sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-z)) if z >= 0 else math.exp(z) / (1 + math.exp(z))


def _solve(a: list[list[float]], b: list[float]) -> list[float]:
    """Gaussian elimination with partial pivoting (a is small and, with the ridge term, positive definite)."""
    n = len(b)
    m = [row[:] + [b[i]] for i, row in enumerate(a)]
    for c in range(n):
        p = max(range(c, n), key=lambda r: abs(m[r][c]))
        m[c], m[p] = m[p], m[c]
        if abs(m[c][c]) < 1e-12:
            continue
        for r in range(n):
            if r != c and m[r][c]:
                k = m[r][c] / m[c][c]
                m[r] = [x - k * y for x, y in zip(m[r], m[c])]
    return [m[i][n] / m[i][i] if abs(m[i][i]) > 1e-12 else 0.0 for i in range(n)]


def fit(rows: list[dict], names: tuple[str, ...] | None = None, ridge: float = 8.0, iters: int = 30) -> dict:
    """L2-regularised logistic regression by Newton's method on rows with "true" and "signals".
    Returns {"names": [...], "weights": [...]}. The bias is not penalised."""
    xs = [features(r["claim"], r["signals"]) for r in rows]
    if names is None:
        names = BASE + tuple(o for o in OPTIONAL if xs and all(o in x for x in xs))
    X = [[x.get(n, 0.0) for n in names] for x in xs]
    y = [1.0 if r["true"] else 0.0 for r in rows]
    d = len(names)
    w = [0.0] * d
    if X:
        prior = (sum(y) + 1) / (len(y) + 2)
        w[0] = math.log(prior / (1 - prior))
    for _ in range(iters):
        p = [_sigmoid(sum(wi * xi for wi, xi in zip(w, x))) for x in X]
        g = [sum((pi - yi) * x[j] for pi, yi, x in zip(p, y, X)) + (ridge * w[j] if j else 0.0) for j in range(d)]
        h = [[sum(pi * (1 - pi) * x[i] * x[j] for pi, x in zip(p, X)) + (ridge if i == j and i else 0.0)
              + (1e-6 if i == j else 0.0) for j in range(d)] for i in range(d)]
        step = _solve(h, g)
        w = [wi - si for wi, si in zip(w, step)]
        if max(abs(s) for s in step) < 1e-7:
            break
    return {"names": list(names), "weights": [round(v, 6) for v in w]}


def score(model: dict, claim: dict, sig: dict) -> float:
    f = features(claim, sig)
    return _sigmoid(sum(w * f.get(n, 0.0) for n, w in zip(model["names"], model["weights"])))


# ---------------------------------------------------------------------------------------- threshold
def binom_cdf(k: int, n: int, p: float) -> float:
    """P(Binomial(n, p) <= k), summed in log space so a few hundred claims do not underflow."""
    if k >= n:
        return 1.0
    if k < 0:
        return 0.0
    if p <= 0:
        return 1.0
    if p >= 1:
        return 0.0
    lp, lq = math.log(p), math.log1p(-p)
    terms = [math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq
             for i in range(k + 1)]
    top = max(terms)
    return min(1.0, math.exp(top) * sum(math.exp(t - top) for t in terms))


def table(pairs: list[tuple[float, bool]], target: float, confidence: float) -> list[dict]:
    """For each grid threshold: kept, false among kept, the p-value, and whether it is certified."""
    alpha, delta = 1 - target, 1 - confidence
    out = []
    for t in GRID:
        kept = [ok for s, ok in pairs if s >= t]
        n, k = len(kept), sum(not ok for ok in kept)
        p = binom_cdf(k, n, alpha) if n else 1.0
        out.append({"t": t, "kept": n, "false": k, "p": p, "certified": n > 0 and p <= delta / len(GRID)})
    return out


def threshold(pairs: list[tuple[float, bool]], target: float, confidence: float) -> float | None:
    """The lowest certified grid threshold, or None when no threshold meets the target with this much data."""
    ok = [row["t"] for row in table(pairs, target, confidence) if row["certified"]]
    return min(ok) if ok else None


def needed(target: float, confidence: float, false_rate: float | None = None) -> int:
    """Roughly how many kept calibration claims certify `target` when the kept claims are in fact
    `false_rate` false (default: half the allowed rate), so the person can see what grading buys."""
    alpha = 1 - target
    fr = alpha / 2 if false_rate is None else false_rate
    delta = (1 - confidence) / len(GRID)
    for n in range(5, 5001, 5):
        if binom_cdf(int(fr * n), n, alpha) <= delta:
            return n
    return -1


# ---------------------------------------------------------------------------------------- splits
def dedupe(rows: list[dict]) -> list[dict]:
    """One row per claim text (the banks grade the same binary three times: a repeated claim would
    sit in calibration and test at once). The first graded row wins."""
    from .validator import norm
    seen, out = set(), []
    for r in rows:
        k = norm(r["claim"].get("claim", "")).lower()
        if r.get("true") is None or k in seen:
            continue
        seen.add(k)
        out.append(r)
    return out


def group_of(r: dict) -> str:
    """Claims are grouped by the function (or module) they are about: their mistakes are shared."""
    return str(r.get("func") or r.get("task"))


def split(rows: list[dict], parts: tuple[float, ...] = (0.4, 0.3, 0.3), salt: str = "maid") -> list[list[dict]]:
    """Rows into len(parts) parts by a hash of their group, so a function's claims never straddle parts."""
    edges, acc = [], 0.0
    for p in parts:
        acc += p
        edges.append(acc / sum(parts))
    out: list[list[dict]] = [[] for _ in parts]
    for r in rows:
        h = int(hashlib.sha256((salt + group_of(r)).encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
        out[next(i for i, e in enumerate(edges) if h <= e or i == len(edges) - 1)].append(r)
    return out


# ---------------------------------------------------------------------------------------- end to end
def usable(rows: list[dict]) -> list[dict]:
    """Rows the threshold decides: graded model claims that passed the validator and were not refuted
    by a symbolic check or a blind question (those are struck whatever their score), with signals."""
    out = []
    for r in rows:
        if r.get("true") is None or r.get("by") == "rules" or "signals" not in r:
            continue
        why = r.get("replay_why") or ""
        if why.startswith(("validator:", "symbolic:", "trace:", "blind:")):
            continue
        out.append(r)
    return out


def function_risks(pairs_by_group: dict[str, list[tuple[float, bool]]]) -> list[float]:
    """Per function, the score a threshold must exceed to keep none of its false claims (0.0 when it has
    none): Mohri and Hashimoto's per-output conformity score, with a function as the output."""
    return sorted(max([s for s, ok in ps if not ok], default=0.0) for ps in pairs_by_group.values())


def function_threshold(risks: list[float], target: float) -> float | None:
    """Split conformal (Mohri and Hashimoto, Theorem 4.1): keep claims scoring above the
    ceil((n+1) * target)-th smallest risk, and a new function has no false claim kept with probability
    at least target. None when n is too small for the target (it needs n >= target / (1 - target))."""
    n = len(risks)
    k = math.ceil((n + 1) * target)
    return None if k > n or n == 0 else risks[k - 1]


def build(rows: list[dict], target: float = 0.9, confidence: float = 0.9, salt: str = "maid",
          sources: list[str] | None = None, parts: tuple[float, float, float] = (0.4, 0.3, 0.3),
          mode: str = "claims") -> dict:
    """Fit on one part, keep the calibration scores of another, report the third. The result is the
    calibration file `maid run --calibration` reads. It stores the calibration scores, not only a
    threshold, so the target (and the mode) stay settings: KeepGate recomputes the threshold."""
    rows = dedupe(usable(rows))
    fit_rows, cal_rows, test_rows = split(rows, parts, salt=salt)
    model = fit(fit_rows)
    cal = [(round(score(model, r["claim"], r["signals"]), 6), bool(r["true"])) for r in cal_rows]
    by: dict[str, list] = {}
    for r, p in zip(cal_rows, cal):
        by.setdefault(group_of(r), []).append(p)
    out = {"version": VERSION, "made": _dt.date.today().isoformat(), "sources": sources or [],
           "model": model, "calibration": cal, "functions": function_risks(by),
           "mode": mode, "target": target, "confidence": confidence,
           "sizes": {"claims": len(rows), "fit": len(fit_rows), "calibration": len(cal_rows), "test": len(test_rows),
                     "functions": len({group_of(r) for r in rows}), "calibration_functions": len(by)}}
    gate = KeepGate(out)
    out["threshold"] = gate.threshold
    out["test"] = evaluate(gate, test_rows)
    out["test_table"] = [{"t": t, "kept": len(k), "kept_true": sum(k)} for t in GRID
                         for k in [[bool(r["true"]) for r in test_rows if score(model, r["claim"], r["signals"]) >= t]]]
    return out


def evaluate(gate: "KeepGate", rows: list[dict], base_field: str = "replay_kept") -> dict:
    """Kept truth, coverage and the share of functions with no false claim kept, at the gate's threshold
    on graded rows, next to what review alone keeps."""
    sc = [(gate.score(r["claim"], r["signals"]), bool(r["true"]), bool(r.get(base_field, r.get("kept"))),
           group_of(r)) for r in rows]
    base = [(ok, g) for _, ok, k, g in sc if k]
    kept = [(ok, g) for s, ok, k, g in sc if gate.keeps_score(s)] if gate.threshold is not None else base

    def clean(xs):
        groups = {g for _, _, _, g in sc}
        bad = {g for ok, g in xs if not ok}
        return f"{len(groups) - len(bad)}/{len(groups)}"
    return {"claims": len(sc), "true": sum(ok for _, ok, _, _ in sc), "threshold": gate.threshold, "mode": gate.mode,
            "kept": len(kept), "kept_true": sum(ok for ok, _ in kept),
            "kept_true_rate": round(sum(ok for ok, _ in kept) / len(kept), 3) if kept else None,
            "functions_clean": clean(kept),
            "gate_kept": len(base), "gate_kept_true": sum(ok for ok, _ in base),
            "gate_kept_true_rate": round(sum(ok for ok, _ in base) / len(base), 3) if base else None,
            "gate_functions_clean": clean(base),
            "auroc": auroc([(s, ok) for s, ok, _, _ in sc])}


def auroc(pairs: list[tuple[float, bool]]) -> float | None:
    """Probability a true claim scores above a false one (ties count half)."""
    pos = [s for s, ok in pairs if ok]
    neg = [s for s, ok in pairs if not ok]
    if not pos or not neg:
        return None
    wins = sum(1.0 if p > q else 0.5 if p == q else 0.0 for p in pos for q in neg)
    return round(wins / (len(pos) * len(neg)), 3)


def load(path: str) -> dict:
    with open(path) as f:
        cal = json.load(f)
    if not isinstance(cal, dict) or cal.get("version") != VERSION or "model" not in cal:
        raise ValueError(f"{path} is not a maid calibration file (version {VERSION})")
    return cal


# ---------------------------------------------------------------------------------------- in review
class KeepGate:
    """The calibrated keep decision in review.

    mode "claims": kept model claims are at least `target` true with probability `confidence` (the
    binomial bound over GRID). mode "functions": a function has no false claim kept with probability
    at least `target` (split conformal over functions; `confidence` does not apply). When no threshold
    meets the target, `threshold` is None and the gate keeps what the rest of review keeps: the report
    then says the floor could not be certified rather than claiming it."""

    def __init__(self, cal: dict, target: float | None = None, confidence: float | None = None,
                 mode: str | None = None):
        self.cal = cal
        self.model = cal["model"]
        self.mode = mode or cal.get("mode") or "claims"
        if self.mode not in MODES:
            raise ValueError(f"keep mode {self.mode!r}: one of {', '.join(MODES)}")
        self.target = float(target if target is not None else cal.get("target", 0.9))
        self.confidence = float(confidence if confidence is not None else cal.get("confidence", 0.9))
        if not (0 < self.target < 1 and 0 < self.confidence < 1):
            raise ValueError("keep target and confidence are shares between 0 and 1, e.g. 0.9")
        pairs = [(float(s), bool(ok)) for s, ok in cal.get("calibration") or []]
        self.n = len(pairs)
        self.n_functions = len(cal.get("functions") or [])
        if self.mode == "claims":
            self.threshold = threshold(pairs, self.target, self.confidence)
        else:
            self.threshold = function_threshold([float(x) for x in cal.get("functions") or []], self.target)

    def score(self, claim: dict, sig: dict) -> float:
        return score(self.model, claim, sig)

    def keeps_score(self, s: float) -> bool:
        if self.threshold is None:
            return True
        return s > self.threshold if self.mode == "functions" else s >= self.threshold

    def keeps(self, claim: dict, sig: dict) -> tuple[bool, float]:
        s = self.score(claim, sig)
        return self.keeps_score(s), s

    def statement(self) -> str:
        """One line for the report: what the threshold promises, and on what data."""
        src = ", ".join(self.cal.get("sources") or []) or "the graded banks"
        if self.mode == "functions":
            if self.threshold is None:
                return (f"No keep threshold certifies that {self.target:.0%} of functions have no false claim kept "
                        f"with {self.n_functions} calibration functions ({src}); claims were kept as review kept them.")
            return (f"At least {self.target:.0%} of functions have no false model claim kept (split conformal over "
                    f"{self.n_functions} calibration functions from {src}; score threshold {self.threshold:.3f}), "
                    "for functions like those.")
        if self.threshold is None:
            return (f"No keep threshold certifies {self.target:.0%} true at {self.confidence:.0%} confidence with "
                    f"the {self.n} calibration claims in hand ({src}); claims were kept as review kept them.")
        return (f"Kept model claims are at least {self.target:.0%} true with {self.confidence:.0%} confidence, "
                f"for claims like the {self.n} calibration claims ({src}; score threshold {self.threshold}).")

    def describe(self) -> dict:
        return {"mode": self.mode, "target": self.target, "confidence": self.confidence,
                "threshold": self.threshold, "calibration_claims": self.n,
                "calibration_functions": self.n_functions, "sources": self.cal.get("sources") or [],
                "made": self.cal.get("made"), "statement": self.statement()}

"""How sure the accuracy numbers are: intervals, splits, comparisons and sample sizes.

`accuracy.score` gives rates. A rate on 50 claims says little by itself: 43 of 50 is 86%, and the
true rate behind it is anywhere from 74% to 93%. Claims about one function also stand or fall
together (the bank has functions where 2 of 9 claims are true next to ones where 9 of 9 are), so a
hundred claims carry less information than a hundred independent draws. This module puts the
uncertainty next to every number and gives each decision a test:

  intervals      Wilson interval for a count, and a bootstrap interval that resamples whole
                 functions (clusters), which is the honest one for rates over claims.
  clean rate     share of functions whose kept claims hold no false one. Unlike the per-claim rate
                 it does not move when the writer splits one claim into three.
  strata         the kept truth rate by claim kind, task kind and claim length.
  compare        two gates on the same graded claims (paired), or two graded runs (unpaired).
  signals        how well any per-claim score separates true from false: AUROC, and the kept truth
                 rate at each share of claims kept (risk against coverage).
  split          calibration and test halves that never share a function or a claim text.
  plan           how many graded claims a target needs.
  graders        agreement between two people's (or models') grades of the same claims.

Everything is pure Python on bank rows (see accuracy.py for the row format); nothing here runs a
model. Random draws use a seeded generator, so a number can be reproduced.
"""

from __future__ import annotations

import math
import random
from typing import Any, Callable, Iterable

from .validator import norm

Z95 = 1.959964


def _z(conf: float) -> float:
    """The two-sided normal quantile for a confidence level (Acklam's rational approximation)."""
    p = 1 - (1 - conf) / 2
    a = [-3.969683028665376e+01, 2.209460984245205e+02, -2.759285104469687e+02,
         1.383577518672690e+02, -3.066479806614716e+01, 2.506628277459239e+00]
    b = [-5.447609879822406e+01, 1.615858368580409e+02, -1.556989798598866e+02,
         6.680131188771972e+01, -1.328068155288572e+01]
    c = [-7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e+00,
         -2.549732539343734e+00, 4.374664141464968e+00, 2.938163982698783e+00]
    d = [7.784695709041462e-03, 3.224671290700398e-01, 2.445134137142996e+00, 3.754408661907416e+00]
    if p < 0.02425:
        q = math.sqrt(-2 * math.log(p))
        return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / \
               ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1)
    if p > 1 - 0.02425:
        q = math.sqrt(-2 * math.log(1 - p))
        return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / \
                ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1)
    q = p - 0.5
    r = q * q
    return (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q / \
           (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1)


def wilson(k: int, n: int, conf: float = 0.95) -> tuple[float, float] | None:
    """The Wilson score interval for k successes in n independent trials."""
    if n <= 0:
        return None
    z = _z(conf)
    p = k / n
    mid = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, mid - half), min(1.0, mid + half)


def cluster(r: dict) -> tuple:
    """What a claim's errors are tied to: the program and build it is about, then the function
    (the task for claims about no single function). Rows of one cluster are resampled together."""
    return (r.get("program") or r.get("binary") or "", r.get("build") or "",
            r.get("func") or f"task:{r.get('task')}")


def key(r: dict) -> str:
    """Claims with the same text (case and spacing aside) are the same claim."""
    return norm(r["claim"]["claim"]).lower()


def graded(rows: Iterable[dict]) -> list[dict]:
    return [r for r in rows if r.get("true") is not None]


def dedupe(rows: list[dict]) -> tuple[list[dict], list[tuple[dict, dict]]]:
    """One row per claim text and program, the first seen. Banks of several runs on one binary
    repeat claims; counted twice they sit on both sides of a split and inflate every sample size.
    Returns the rows kept and the pairs whose grades disagree (a grading inconsistency to fix)."""
    seen: dict[tuple, dict] = {}
    clash = []
    for r in rows:
        k = (cluster(r)[0], key(r))
        if k not in seen:
            seen[k] = r
        elif r.get("true") is not None and seen[k].get("true") is not None and r["true"] != seen[k]["true"]:
            clash.append((seen[k], r))
    return list(seen.values()), clash


def _groups(rows: list[dict]) -> list[list[dict]]:
    g: dict[tuple, list[dict]] = {}
    for r in rows:
        g.setdefault(cluster(r), []).append(r)
    return [g[k] for k in sorted(g, key=repr)]


def _pct(xs: list[float], q: float) -> float:
    xs = sorted(xs)
    i = q * (len(xs) - 1)
    lo, hi = math.floor(i), math.ceil(i)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


def bootstrap(rows: list[dict], stat: Callable[[list[dict]], float | None], conf: float = 0.95,
              draws: int = 2000, seed: int = 1) -> tuple[float, float] | None:
    """A percentile interval for stat(rows), resampling whole clusters with replacement. None when
    there are fewer than two clusters or the statistic is undefined on most resamples."""
    groups = _groups(rows)
    if len(groups) < 2:
        return None
    rng = random.Random(seed)
    vals = []
    for _ in range(draws):
        v = stat([r for _ in groups for r in rng.choice(groups)])
        if v is not None:
            vals.append(v)
    if len(vals) < draws / 2:
        return None
    return _pct(vals, (1 - conf) / 2), _pct(vals, 1 - (1 - conf) / 2)


def kept_rate(rows: list[dict], field: str = "kept") -> float | None:
    k = [r for r in rows if r[field]]
    return sum(bool(r["true"]) for r in k) / len(k) if k else None


def design_effect(rows: list[dict]) -> float | None:
    """How much wider the variance of the truth rate is than n independent claims would give
    (Kish): 1 means independent; 1.5 means 150 claims tell as much as 100 independent ones."""
    groups = _groups(rows)
    n = len(rows)
    if len(groups) < 2 or not n:
        return None
    p = sum(bool(r["true"]) for r in rows) / n
    if p in (0.0, 1.0):
        return 1.0
    k = len(groups)
    var = sum((sum(bool(r["true"]) for r in g) - p * len(g)) ** 2 for g in groups) * k / (k - 1) / n ** 2
    return var / (p * (1 - p) / n)


def clean(rows: list[dict], field: str = "kept") -> tuple[int, int]:
    """(functions whose kept claims are all true, functions with any kept claim)."""
    groups = [[r for r in g if r[field]] for g in _groups(rows)]
    groups = [g for g in groups if g]
    return sum(all(r["true"] for r in g) for g in groups), len(groups)


def words(r: dict) -> int:
    return len(r["claim"]["claim"].split())


def length_band(r: dict) -> str:
    n = words(r)
    return "under 18 words" if n < 18 else "18 to 25 words" if n < 26 else "26 words or more"


def summary(rows: list[dict], field: str = "kept", conf: float = 0.95, draws: int = 2000, seed: int = 1) -> dict:
    """The rates of accuracy.score with their uncertainty, the per-function rate and the strata."""
    g = graded(rows)
    kept = [r for r in g if r[field]]
    true = [r for r in g if r["true"]]
    false = [r for r in g if not r["true"]]
    kt = sum(bool(r["true"]) for r in kept)

    def stratum(xs: list[dict]) -> dict:
        ks = [r for r in xs if r[field]]
        t = sum(bool(r["true"]) for r in ks)
        return {"graded": len(xs), "true": sum(bool(r["true"]) for r in xs), "kept": len(ks), "kept_true": t,
                "kept_true_rate": round(t / len(ks), 3) if ks else None, "wilson": _r(wilson(t, len(ks), conf))}

    c, cn = clean(g, field)
    return {
        "conf": conf, "graded": len(g), "clusters": len(_groups(g)),
        "kept": len(kept), "kept_true": kt, "kept_true_rate": round(kt / len(kept), 3) if kept else None,
        "kept_true_wilson": _r(wilson(kt, len(kept), conf)),
        "kept_true_cluster": _r(bootstrap(g, lambda xs: kept_rate(xs, field), conf, draws, seed)),
        "design_effect": _r1(design_effect(kept)),
        "true_kept": sum(bool(r[field]) for r in true), "true_total": len(true),
        "true_kept_wilson": _r(wilson(sum(bool(r[field]) for r in true), len(true), conf)),
        "false_struck": sum(not r[field] for r in false), "false_total": len(false),
        "false_struck_wilson": _r(wilson(sum(not r[field] for r in false), len(false), conf)),
        "clean_functions": c, "functions_with_kept": cn, "clean_rate": round(c / cn, 3) if cn else None,
        "clean_wilson": _r(wilson(c, cn, conf)),
        "by_kind": {k: stratum([r for r in g if r["claim"].get("kind") == k])
                    for k in sorted({r["claim"].get("kind") or "?" for r in g})},
        "by_task_kind": {k: stratum([r for r in g if (r.get("task_kind") or "?") == k])
                         for k in sorted({r.get("task_kind") or "?" for r in g})},
        "by_length": {k: stratum([r for r in g if length_band(r) == k])
                      for k in ("under 18 words", "18 to 25 words", "26 words or more")},
    }


def _r(iv: tuple[float, float] | None) -> list[float] | None:
    return None if iv is None else [round(iv[0], 3), round(iv[1], 3)]


def _r1(x: float | None) -> float | None:
    return None if x is None else round(x, 2)


def _iv(iv: list[float] | None) -> str:
    return "-" if iv is None else f"{100 * iv[0]:.0f} to {100 * iv[1]:.0f}%"


def markdown(s: dict) -> str:
    pc = f"{100 * s['conf']:.0f}%"
    lines = [
        f"- kept claims true: {s['kept_true']}/{s['kept']}; {pc} interval {_iv(s['kept_true_wilson'])} "
        f"if claims were independent, {_iv(s['kept_true_cluster'])} resampling whole functions "
        f"({s['clusters']} functions, design effect {s['design_effect'] if s['design_effect'] is not None else '-'})",
        f"- true claims kept: {s['true_kept']}/{s['true_total']} ({_iv(s['true_kept_wilson'])}); "
        f"false claims struck: {s['false_struck']}/{s['false_total']} ({_iv(s['false_struck_wilson'])})",
        f"- functions whose kept claims are all true: {s['clean_functions']}/{s['functions_with_kept']} "
        f"({_iv(s['clean_wilson'])})",
        "", "| group | graded | kept true | interval |", "|---|---|---|---|"]
    for title, part in (("kind", "by_kind"), ("task", "by_task_kind"), ("length", "by_length")):
        for k, v in s[part].items():
            if v["kept"]:
                lines.append(f"| {title}: {k} | {v['graded']} | {v['kept_true']}/{v['kept']} | {_iv(v['wilson'])} |")
    return "\n".join(lines) + "\n"


# ---- comparisons ----------------------------------------------------------------------------

def sign_test(good: int, bad: int) -> float:
    """Two-sided exact binomial p-value that good and bad changes are equally likely."""
    n = good + bad
    if n == 0:
        return 1.0
    k = min(good, bad)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def compare_paired(rows: list[dict], a: str = "kept", b: str = "replay_kept", conf: float = 0.95,
                   draws: int = 2000, seed: int = 1) -> dict:
    """Gate b against gate a on the same graded claims. A change is good when b strikes a false
    claim a kept or keeps a true claim a struck, bad the other way round. The interval on each
    difference resamples functions, keeping each claim's two verdicts together."""
    g = [r for r in graded(rows) if a in r and b in r]
    moved = {"false_now_struck": 0, "true_now_kept": 0, "true_now_struck": 0, "false_now_kept": 0}
    for r in g:
        if r[a] and not r[b]:
            moved["true_now_struck" if r["true"] else "false_now_struck"] += 1
        elif r[b] and not r[a]:
            moved["true_now_kept" if r["true"] else "false_now_kept"] += 1
    good = moved["false_now_struck"] + moved["true_now_kept"]
    bad = moved["true_now_struck"] + moved["false_now_kept"]

    def d_rate(xs):
        ra, rb = kept_rate(xs, a), kept_rate(xs, b)
        return None if ra is None or rb is None else rb - ra

    def d_true_kept(xs):
        t = [r for r in xs if r["true"]]
        return (sum(bool(r[b]) for r in t) - sum(bool(r[a]) for r in t)) / len(t) if t else None

    return {"claims": len(g), **moved, "good": good, "bad": bad, "sign_p": round(sign_test(good, bad), 4),
            "kept_true_rate_a": _r3(kept_rate(g, a)), "kept_true_rate_b": _r3(kept_rate(g, b)),
            "kept_true_rate_diff": _r3(d_rate(g)),
            "kept_true_rate_diff_interval": _r(bootstrap(g, d_rate, conf, draws, seed)),
            "true_kept_diff": _r3(d_true_kept(g)),
            "true_kept_diff_interval": _r(bootstrap(g, d_true_kept, conf, draws, seed)), "conf": conf}


def compare_runs(rows_a: list[dict], rows_b: list[dict], field_a: str = "kept", field_b: str = "kept",
                 conf: float = 0.95, draws: int = 2000, seed: int = 1) -> dict:
    """Two graded samples of different claims (two runs): the difference in kept truth rate, with
    an interval from resampling each sample's functions independently."""
    ga, gb = graded(rows_a), graded(rows_b)
    A, B = _groups(ga), _groups(gb)
    ra, rb = kept_rate(ga, field_a), kept_rate(gb, field_b)
    out = {"kept_true_rate_a": _r3(ra), "kept_true_rate_b": _r3(rb),
           "diff": _r3(None if ra is None or rb is None else rb - ra), "interval": None, "conf": conf}
    if len(A) >= 2 and len(B) >= 2:
        rng = random.Random(seed)
        vals = []
        for _ in range(draws):
            xa = kept_rate([r for _ in A for r in rng.choice(A)], field_a)
            xb = kept_rate([r for _ in B for r in rng.choice(B)], field_b)
            if xa is not None and xb is not None:
                vals.append(xb - xa)
        if len(vals) >= draws / 2:
            out["interval"] = _r((_pct(vals, (1 - conf) / 2), _pct(vals, 1 - (1 - conf) / 2)))
            out["share_of_draws_b_better"] = round(sum(v > 0 for v in vals) / len(vals), 3)
    return out


def _r3(x: float | None) -> float | None:
    return None if x is None else round(x, 3)


# ---- scores ---------------------------------------------------------------------------------

def auroc(scores: list[float], labels: list[bool]) -> float | None:
    """The chance that a true claim scores above a false one (ties count half)."""
    pairs = sorted(zip(scores, labels))
    pos = sum(bool(y) for _, y in pairs)
    neg = len(pairs) - pos
    if not pos or not neg:
        return None
    rank_sum, i = 0.0, 0
    while i < len(pairs):
        j = i
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        mid = (i + j + 1) / 2  # the average 1-based rank of a tie group
        rank_sum += mid * sum(bool(y) for _, y in pairs[i:j])
        i = j
    return (rank_sum - pos * (pos + 1) / 2) / (pos * neg)


def signal(rows: list[dict], get: Callable[[dict], float | None], conf: float = 0.95, draws: int = 1000,
           seed: int = 1, coverages: tuple[float, ...] = (1.0, 0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3)) -> dict:
    """How well a per-claim score (higher: more likely true) ranks true above false, and what
    keeping only the top share of claims by that score would give."""
    g = [r for r in graded(rows) if get(r) is not None]

    def auc(xs):
        return auroc([float(get(r)) for r in xs], [bool(r["true"]) for r in xs])

    ranked = sorted(g, key=lambda r: -float(get(r)))
    curve = []
    for c in coverages:
        top = ranked[:max(1, round(c * len(ranked)))] if ranked else []
        t = sum(bool(r["true"]) for r in top)
        curve.append({"coverage": c, "kept": len(top), "kept_true": t,
                      "kept_true_rate": _r3(t / len(top)) if top else None, "wilson": _r(wilson(t, len(top), conf)),
                      "threshold": float(get(top[-1])) if top else None})
    return {"claims": len(g), "missing": len(graded(rows)) - len(g), "auroc": _r3(auc(g)),
            "auroc_interval": _r(bootstrap(g, auc, conf, draws, seed)), "curve": curve}


BUILTIN_SIGNALS: dict[str, Callable[[dict], float | None]] = {
    # What the bank already holds for every claim, as baselines a new score has to beat.
    "gate": lambda r: 1.0 if r.get("kept") else 0.0,
    "replay_gate": lambda r: None if "replay_kept" not in r else 1.0 if r["replay_kept"] else 0.0,
    "confidence": lambda r: {"high": 2.0, "medium": 1.0, "low": 0.0}.get(r["claim"].get("confidence"), None),
    "shortness": lambda r: -float(words(r)),
}


def signal_getter(name: str) -> Callable[[dict], float | None]:
    """A built-in signal, or a number stored on the row: "score", "signals.probe", ..."""
    if name in BUILTIN_SIGNALS:
        return BUILTIN_SIGNALS[name]

    def get(r: dict) -> float | None:
        v: Any = r
        for part in name.split("."):
            v = v.get(part) if isinstance(v, dict) else None
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else \
            (1.0 if v is True else 0.0 if v is False else None)
    return get


def signals_markdown(results: dict[str, dict]) -> str:
    lines = ["| score | claims | AUROC | interval | kept true at 80% kept | at 60% | at 40% |", "|---|---|---|---|---|---|---|"]
    for name, s in results.items():
        at = {c["coverage"]: c for c in s["curve"]}

        def cell(c):
            v = at.get(c)
            return "-" if not v or v["kept_true_rate"] is None else f"{v['kept_true']}/{v['kept']} ({100 * v['kept_true_rate']:.0f}%)"
        lines.append(f"| {name} | {s['claims']} | {'-' if s['auroc'] is None else s['auroc']} | "
                     f"{'-' if s['auroc_interval'] is None else '%.2f to %.2f' % tuple(s['auroc_interval'])} | "
                     f"{cell(0.8)} | {cell(0.6)} | {cell(0.4)} |")
    return "\n".join(lines) + "\n"


# ---- splits ---------------------------------------------------------------------------------

def split(rows: list[dict], test_share: float = 0.5, seed: int = 1, by: str = "function") -> tuple[list[dict], list[dict]]:
    """(calibration, test). Whole clusters go to one side: by "function" (default) or "program".
    Functions that share a claim text (a module task repeating its function's claim) go together,
    so no function and no text is on both sides. Use
    "program" whenever the bank has more than a few programs: a threshold fitted on one function of
    a binary and tested on its neighbour has still seen that binary."""
    def unit(r):
        c = cluster(r)
        return c[:1] if by == "program" else (c[0], c[2])

    parent: dict[tuple, tuple] = {}

    def find(u):
        while parent.setdefault(u, u) != u:
            parent[u] = parent[parent[u]]
            u = parent[u]
        return u

    first: dict[tuple, tuple] = {}
    for r in rows:  # units that share a claim text are tied together and travel as one
        u, k = unit(r), (cluster(r)[0], key(r))
        a, b = find(first.setdefault(k, u)), find(u)
        if a != b:
            parent[max(a, b, key=repr)] = min(a, b, key=repr)
    units = sorted({find(unit(r)) for r in rows}, key=repr)
    random.Random(seed).shuffle(units)
    n_test = max(1, round(test_share * len(units))) if len(units) > 1 else 0
    test_units = set(units[:n_test])
    cal, test = [], []
    for r in rows:
        (test if find(unit(r)) in test_units else cal).append(r)
    return cal, test


# ---- planning -------------------------------------------------------------------------------

def plan(p0: float = 0.85, p1: float = 0.90, conf: float = 0.95, power: float = 0.8, deff: float = 1.4) -> dict:
    """Graded kept claims needed, with the design effect applied.

    margin      to know one run's rate to within +/- (p1 - p0) / 2
    one_run     to show one run is above p0 when its true rate is p1 (one-sided)
    two_runs    per run, to show a run at p1 beats another at p0 (two-sided, unpaired)"""
    z = _z(conf)
    z1 = _z(1 - 2 * (1 - conf))  # one-sided at the same level
    zb = _z(1 - 2 * (1 - power))
    pm = (p0 + p1) / 2
    h = abs(p1 - p0) / 2
    margin = z * z * pm * (1 - pm) / (h * h)
    one = ((z1 * math.sqrt(p0 * (1 - p0)) + zb * math.sqrt(p1 * (1 - p1))) / (p1 - p0)) ** 2
    two = ((z * math.sqrt(2 * pm * (1 - pm)) + zb * math.sqrt(p0 * (1 - p0) + p1 * (1 - p1))) / (p1 - p0)) ** 2
    return {"p0": p0, "p1": p1, "conf": conf, "power": power, "design_effect": deff,
            "margin": math.ceil(margin * deff), "one_run": math.ceil(one * deff), "two_runs_each": math.ceil(two * deff),
            "if_independent": {"margin": math.ceil(margin), "one_run": math.ceil(one), "two_runs_each": math.ceil(two)}}


def half_width(n: int, p: float = 0.85, conf: float = 0.95, deff: float = 1.4) -> float:
    """The +/- a sample of n kept claims gives around a rate p."""
    return _z(conf) * math.sqrt(p * (1 - p) * deff / n)


def plan_markdown(s: dict) -> str:
    a, b = f"{100 * s['p0']:.0f}%", f"{100 * s['p1']:.0f}%"
    i = s["if_independent"]
    return "\n".join([
        f"Graded kept claims needed (design effect {s['design_effect']}; in brackets, if claims were independent):",
        f"- to know one run's kept truth rate to within half the gap between {a} and {b}: {s['margin']} ({i['margin']})",
        f"- to show one run is above {a} when it is really at {b}: {s['one_run']} ({i['one_run']})",
        f"- to show a run at {b} beats a run at {a}, per run: {s['two_runs_each']} ({i['two_runs_each']})",
        "A gate change measured by replay on the same claims needs far fewer: see `maid accuracy compare`.", ""])


# ---- graders --------------------------------------------------------------------------------

def graders(rows_a: list[dict], rows_b: list[dict]) -> dict:
    """Two gradings of the same claims (matched by program and text): raw agreement, Cohen's
    kappa, and the claims they disagree on."""
    b = {(cluster(r)[0], key(r)): r for r in graded(rows_b)}
    pairs = [(r, b[(cluster(r)[0], key(r))]) for r in graded(rows_a) if (cluster(r)[0], key(r)) in b]
    n = len(pairs)
    if not n:
        return {"both_graded": 0}
    tt = sum(bool(x["true"]) and bool(y["true"]) for x, y in pairs)
    ff = sum(not x["true"] and not y["true"] for x, y in pairs)
    tf = sum(bool(x["true"]) and not y["true"] for x, y in pairs)
    ft = n - tt - ff - tf
    po = (tt + ff) / n
    pe = ((tt + tf) / n) * ((tt + ft) / n) + ((ff + ft) / n) * ((ff + tf) / n)
    return {"both_graded": n, "agree": tt + ff, "agreement": round(po, 3), "agreement_wilson": _r(wilson(tt + ff, n)),
            "kappa": round((po - pe) / (1 - pe), 3) if pe < 1 else None,
            "both_true": tt, "both_false": ff, "a_true_b_false": tf, "a_false_b_true": ft,
            "disagree": [{"claim": x["claim"]["claim"], "func": x.get("func"), "a": x["true"], "a_why": x.get("why") or "",
                          "b": y["true"], "b_why": y.get("why") or ""} for x, y in pairs if bool(x["true"]) != bool(y["true"])]}

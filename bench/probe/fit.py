#!/usr/bin/env python3
"""Train and test a linear truth probe on dumped activations (bench/probe/dump.py). numpy only.

    python bench/probe/fit.py probe/acts --out probe/run [--test-source combo-4b-20261209-size]

The probe is logistic regression with an L2 penalty on the standardised hidden state of one layer
(computed in the span of the training rows, so it stays cheap at 2,560 dimensions). Three
numbers answer "does it work", in order of how much they can be trusted:

  held-out source   with --test-source S: trained on every other source, tested on S. Train on the
                    self-play corpus and test on the hand-graded combo runs: other programs, other
                    grader. This is the number to quote.
  by program        cross-validation in which a program is never on both sides.
  by function       the same, by function: optimistic when one binary dominates.

The layer is chosen inside each training fold (by an inner split), so the reported AUROC is not
the best of many tries. Each row gets "signals": {"probe": p} from the fold that did not see it
(OUT.rows.jsonl), which `maid accuracy signals OUT.rows.jsonl --signal signals.probe --signal gate`
compares with the judge on the same claims. OUT.probe.npz holds a probe fitted on everything, for
scoring new runs (`fit.py NEW --apply OUT.probe.npz --out NEW.scored`).
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))

import numpy as np  # noqa: E402

from maid import accstats, accuracy  # noqa: E402


class Probe:
    """Standardise, rotate into the span of the training rows (no direction is dropped or rescaled
    unless components > 0 keeps only the top ones), logistic regression with an L2 penalty."""

    def __init__(self, components: int = 0, l2: float = 10.0, steps: int = 100):
        self.k, self.l2, self.steps = components, l2, steps

    def fit(self, X: np.ndarray, y: np.ndarray) -> "Probe":
        X = X.astype(np.float64)
        self.mu = X.mean(0)
        self.sd = X.std(0) + 1e-6
        Z = (X - self.mu) / self.sd
        full = min(Z.shape[0] - 1, Z.shape[1])
        k = max(1, min(self.k, full) if self.k > 0 else full)
        _, s, vt = np.linalg.svd(Z, full_matrices=False)
        self.P = vt[:k].T
        self.scale = np.full(k, np.sqrt(Z.shape[1]))  # one scale for all: features of unit order
        F = Z @ self.P / self.scale
        w, b = np.zeros(k), 0.0
        pos = y.mean()
        wt = np.where(y > 0, 0.5 / max(pos, 1e-9), 0.5 / max(1 - pos, 1e-9))  # classes weigh the same
        for _ in range(self.steps):  # Newton steps: k is small
            p = 1 / (1 + np.exp(-(F @ w + b)))
            g = F.T @ (wt * (p - y)) / len(y) + self.l2 * w / len(y)
            gb = (wt * (p - y)).mean()
            r = wt * p * (1 - p) + 1e-9
            H = (F * r[:, None]).T @ F / len(y) + self.l2 * np.eye(k) / len(y)
            step = np.linalg.solve(H, g)
            w -= step
            b -= gb / r.mean()
            if np.abs(step).max() < 1e-7:
                break
        self.w, self.b = w, b
        return self

    def predict(self, X: np.ndarray) -> np.ndarray:
        F = ((X.astype(np.float64) - self.mu) / self.sd) @ self.P / self.scale
        return 1 / (1 + np.exp(-(F @ self.w + self.b)))


def auc(scores, labels) -> float | None:
    return accstats.auroc([float(s) for s in scores], [bool(v) for v in labels])


def folds(groups: list, k: int, seed: int) -> list[np.ndarray]:
    """k test masks; every group is in exactly one."""
    uniq = sorted(set(groups), key=repr)
    rng = np.random.default_rng(seed)
    rng.shuffle(uniq)
    k = min(k, len(uniq))
    where = {g: i % k for i, g in enumerate(uniq)}
    idx = np.array([where[g] for g in groups])
    return [idx == i for i in range(k)]


def best_layer(X, y, groups, comps, l2, seed) -> int:
    """The layer whose probe ranks best on inner folds of the training data only."""
    if X.shape[1] == 1:
        return 0
    if len(set(groups)) < 3:  # one program: split its rows instead of not splitting at all
        groups = list(range(len(y)))
    inner = folds(groups, 3, seed + 1)
    best, at = -1.0, 0
    for li in range(X.shape[1]):
        s = np.zeros(len(y))
        ok = True
        for te in inner:
            if len(set(y[~te])) < 2:
                ok = False
                break
            s[te] = Probe(comps, l2).fit(X[~te, li], y[~te]).predict(X[te, li])
        a = auc(s, y) if ok else None
        if a is not None and a > best:
            best, at = a, li
    return at


def crossval(X, y, groups, comps, l2, seed, k=5):
    """Out-of-fold probabilities and the layer index each fold chose."""
    oof = np.full(len(y), np.nan)
    chosen = []
    for te in folds(groups, k, seed):
        tr = ~te
        if len(set(y[tr])) < 2 or not te.any():
            continue
        li = best_layer(X[tr], y[tr], [g for g, m in zip(groups, tr) if m], comps, l2, seed)
        oof[te] = Probe(comps, l2).fit(X[tr, li], y[tr]).predict(X[te, li])
        chosen.append(li)
    return oof, chosen


def report(name: str, rows: list[dict], scores) -> dict:
    """The probe against the recorded gate and claim length, on the same rows."""
    rs = [dict(r, signals={**(r.get("signals") or {}), "probe": float(s)}) for r, s in zip(rows, scores) if not np.isnan(s)]
    out = {"claims": len(rs)}
    for sig in ("signals.probe", "gate", "shortness"):
        s = accstats.signal(rs, accstats.signal_getter(sig), draws=500)
        out[sig] = {"auroc": s["auroc"], "interval": s["auroc_interval"],
                    "kept_true_at": {str(c["coverage"]): f"{c['kept_true']}/{c['kept']}" for c in s["curve"]
                                     if c["coverage"] in (0.8, 0.6, 0.4)}}
    print(f"{name}: {json.dumps(out)}", flush=True)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("acts", help="the prefix dump.py wrote (ACTS.npz, ACTS.rows.jsonl)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--components", type=int, default=0, help="keep only the top N principal directions (0: all)")
    ap.add_argument("--l2", type=float, default=10.0, help="penalty; raise it when by-program AUROC trails by-function")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--test-source", action="append", default=[],
                    help="a source (bank or corpus name) never trained on; repeat to hold out several")
    ap.add_argument("--apply", help="score ACTS with a saved probe instead of training")
    a = ap.parse_args(argv)

    d = np.load(a.acts + ".npz")
    X, layers = d["X"].astype(np.float32), [int(v) for v in d["layers"]]
    rows = accuracy.load(a.acts + ".rows.jsonl")
    if len(rows) != len(X):
        raise SystemExit(f"{len(rows)} rows for {len(X)} activations: the two files are not from one dump")
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)

    if a.apply:
        p = np.load(a.apply)
        pr = Probe()
        pr.mu, pr.sd, pr.P, pr.scale, pr.w, pr.b = p["mu"], p["sd"], p["P"], p["scale"], p["w"], float(p["b"])
        s = pr.predict(X[:, layers.index(int(p["layer"]))])
        accuracy.save(a.out + ".rows.jsonl", [dict(r, signals={**(r.get("signals") or {}), "probe": round(float(v), 4)})
                                              for r, v in zip(rows, s)])
        if any(r.get("true") is not None for r in rows):
            report("applied", rows, s)
        return 0

    y = np.array([1.0 if r["true"] else 0.0 for r in rows])
    prog = [accstats.cluster(r)[0] for r in rows]
    func = [accstats.cluster(r) for r in rows]
    result: dict = {"claims": len(rows), "true": int(y.sum()), "layers": layers, "sources": sorted({r.get("source", "") for r in rows})}

    scores = np.full(len(y), np.nan)
    held = np.array([r.get("source") in a.test_source for r in rows])
    if a.test_source:
        if not held.any() or len(set(y[~held])) < 2:
            raise SystemExit("--test-source matched nothing, or nothing with both labels is left to train on")
        tg = [g for g, m in zip(prog, ~held) if m]
        if len(set(tg)) < 3:
            tg = [g for g, m in zip(func, ~held) if m]
        li = best_layer(X[~held], y[~held], tg, a.components, a.l2, a.seed)
        scores[held] = Probe(a.components, a.l2).fit(X[~held, li], y[~held]).predict(X[held, li])
        result["held_out_source"] = {"layer": layers[li], **report("held-out source", [r for r, m in zip(rows, held) if m], scores[held])}
    if len(set(prog)) >= 3:
        oof, ch = crossval(X, y, prog, a.components, a.l2, a.seed)
        result["by_program"] = {"layers": [layers[c] for c in ch], **report("by program", rows, oof)}
        scores = np.where(np.isnan(scores), oof, scores)
    oof, ch = crossval(X, y, func, a.components, a.l2, a.seed)
    result["by_function"] = {"layers": [layers[c] for c in ch], **report("by function", rows, oof)}
    scores = np.where(np.isnan(scores), oof, scores)

    accuracy.save(a.out + ".rows.jsonl", [dict(r, signals={**(r.get("signals") or {}), "probe": None if np.isnan(s) else round(float(s), 4)})
                                          for r, s in zip(rows, scores)])
    li = best_layer(X, y, prog if len(set(prog)) >= 3 else func, a.components, a.l2, a.seed)
    pr = Probe(a.components, a.l2).fit(X[:, li], y)
    np.savez(a.out + ".probe.npz", mu=pr.mu, sd=pr.sd, P=pr.P, scale=pr.scale, w=pr.w, b=pr.b, layer=layers[li])
    result["final_layer"] = layers[li]
    with open(a.out + ".json", "w") as f:
        json.dump(result, f, indent=2)
    print(f"wrote {a.out}.json, {a.out}.rows.jsonl (out-of-fold scores), {a.out}.probe.npz", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

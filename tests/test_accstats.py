"""Uncertainty of the accuracy numbers (accstats.py): intervals, splits, comparisons, plans."""

import json
import os
import random

from conftest import HERE

from maid import accstats, accuracy, agent
from maid.cli import main

BANK = os.path.join(HERE, "..", "bench", "accuracy")
SIZE_4B = os.path.join(BANK, "combo-4b-20261209-size.jsonl")
SIZE_9B = os.path.join(BANK, "combo-9b-20261209-size.jsonl")


def row(text, true, kept=True, func="f", **kw):
    return {"task": 1, "func": func, "claim": {"claim": text, "kind": "behavior", "cites": []},
            "kept": kept, "struck_by": None if kept else "judge", "true": true, **kw}


def test_wilson_matches_known_intervals():
    lo, hi = accstats.wilson(43, 50)
    assert round(lo, 2) == 0.74 and round(hi, 2) == 0.93  # the review's figures for the PR 27 run
    lo, hi = accstats.wilson(37, 52)
    assert round(lo, 2) == 0.58 and round(hi, 2) == 0.82
    assert accstats.wilson(0, 0) is None
    assert accstats.wilson(10, 10)[1] == 1.0 and accstats.wilson(0, 10)[0] == 0.0


def test_auroc_counts_ties_as_half():
    assert accstats.auroc([3, 2, 1], [True, True, False]) == 1.0
    assert accstats.auroc([1, 2, 3], [True, True, False]) == 0.0
    assert accstats.auroc([1, 1, 1, 1], [True, False, True, False]) == 0.5
    assert accstats.auroc([2, 1, 1, 0], [True, True, False, False]) == 0.875
    assert accstats.auroc([1, 2], [True, True]) is None


def test_the_cluster_interval_is_wider_when_functions_stand_or_fall_together():
    # ten functions of ten claims, each all true or all false: 100 claims, but ten coin flips
    rows = [row(f"c{f}-{i}", f < 7, func=f"sub_{f}") for f in range(10) for i in range(10)]
    s = accstats.summary(rows, draws=500)
    assert s["kept_true"] == 70 and s["design_effect"] > 5
    w, c = s["kept_true_wilson"], s["kept_true_cluster"]
    assert c[1] - c[0] > 2 * (w[1] - w[0])
    assert (s["clean_functions"], s["functions_with_kept"]) == (7, 10)
    # independent claims: the two intervals agree to a few points
    rng = random.Random(3)
    rows = [row(f"c{i}", rng.random() < 0.7, func=f"sub_{i}") for i in range(200)]
    s = accstats.summary(rows, draws=500)
    assert abs((s["kept_true_cluster"][1] - s["kept_true_cluster"][0]) -
               (s["kept_true_wilson"][1] - s["kept_true_wilson"][0])) < 0.03


def test_the_per_function_rate_does_not_move_when_claims_are_split():
    one = [row("a does x and y", False, func="a"), row("b does z", True, func="b")]
    split = [row("a does x", True, func="a"), row("a does y", False, func="a"), row("b does z", True, func="b")]
    assert accstats.kept_rate(one) == 0.5 and round(accstats.kept_rate(split), 2) == 0.67  # the per-claim rate moves
    assert accstats.clean(one) == accstats.clean(split) == (1, 2)


def test_summary_of_the_graded_size_runs():
    s4 = accstats.summary(accuracy.load(SIZE_4B), draws=300)
    s9 = accstats.summary(accuracy.load(SIZE_9B), draws=300)
    assert (s4["kept_true"], s4["kept"]) == (39, 45) and (s9["kept_true"], s9["kept"]) == (64, 68)
    assert (s4["true_kept"], s4["true_total"]) == (39, 70)  # the gate drops 31 of the 4B's 70 true claims
    assert s4["kept_true_wilson"][0] < 0.80 < s4["kept_true_wilson"][1]  # iteration 2's 80% is inside the interval
    md = accstats.markdown(s4)
    assert "39/45" in md and "resampling whole functions" in md and "26 words or more" in md


def test_dedupe_and_split_never_share_a_function_or_a_text():
    rows = accuracy.load(SIZE_4B) + accuracy.load(SIZE_9B)
    rows += [dict(rows[0], func="elsewhere")]  # the same text again under another function
    kept, clash = accstats.dedupe(rows)
    assert len(kept) < len(rows) and clash == []
    cal, test = accstats.split(rows, 0.5, seed=4)
    assert cal and test and len(cal) + len(test) == len(rows)
    assert not {accstats.key(r) for r in cal} & {accstats.key(r) for r in test}
    assert not {accstats.cluster(r) for r in cal} & {accstats.cluster(r) for r in test}
    a, b = accstats.dedupe([row("same", True), row("Same ", False)])
    assert len(a) == 1 and len(b) == 1  # one claim graded both ways: reported, not hidden


def test_split_by_program_keeps_programs_whole():
    rows = [row(f"c{p}-{i}", True, func=f"f{i}", program=f"p{p}") for p in range(6) for i in range(5)]
    cal, test = accstats.split(rows, 0.5, seed=2, by="program")
    assert not {r["program"] for r in cal} & {r["program"] for r in test}
    assert len({r["program"] for r in test}) == 3


def test_paired_compare_counts_good_and_bad_changes():
    rows = [row("t1", True, kept=True, replay_kept=True), row("f1", False, kept=True, replay_kept=False),
            row("f2", False, kept=True, replay_kept=False, func="g"), row("t2", True, kept=False, replay_kept=True, func="g"),
            row("t3", True, kept=True, replay_kept=False, func="h"), row("f3", False, kept=False, replay_kept=False, func="h")]
    c = accstats.compare_paired(rows, draws=200)
    assert (c["false_now_struck"], c["true_now_kept"], c["true_now_struck"], c["false_now_kept"]) == (2, 1, 1, 0)
    assert (c["good"], c["bad"]) == (3, 1) and c["sign_p"] == 0.625
    assert c["kept_true_rate_a"] == 0.5 and c["kept_true_rate_b"] == 1.0
    assert accstats.sign_test(10, 0) < 0.01 and accstats.sign_test(0, 0) == 1.0


def test_two_runs_compare_says_the_9b_lead_on_kept_claims_is_not_shown():
    c = accstats.compare_runs(accuracy.load(SIZE_4B), accuracy.load(SIZE_9B), draws=400)
    assert c["diff"] > 0 and c["interval"][0] < 0 < c["interval"][1]


def test_signals_rank_the_gate_and_claim_length_on_a_graded_run():
    rows = accuracy.load(SIZE_4B)
    gate = accstats.signal(rows, accstats.signal_getter("gate"), draws=200)
    short = accstats.signal(rows, accstats.signal_getter("shortness"), draws=200)
    assert 0.6 < gate["auroc"] < 0.75 and 0.55 < short["auroc"] < 0.75  # the judge is about as good as a word count
    rows = [dict(r, signals={"oracle": 1.0 if r["true"] else 0.0}) for r in rows]
    o = accstats.signal(rows, accstats.signal_getter("signals.oracle"), draws=100)
    assert o["auroc"] == 1.0 and o["curve"][-1]["kept_true_rate"] == 1.0
    assert accstats.signal(rows, accstats.signal_getter("nothing"))["claims"] == 0
    assert "| gate |" in accstats.signals_markdown({"gate": gate})


def test_plan_sizes_grow_with_the_design_effect_and_shrink_with_the_gap():
    p = accstats.plan(0.85, 0.90, deff=1.0)
    assert 250 < p["one_run"] < 330 and 600 < p["two_runs_each"] < 760
    assert accstats.plan(0.85, 0.90, deff=1.4)["one_run"] > p["one_run"]
    assert accstats.plan(0.80, 0.95)["two_runs_each"] < p["two_runs_each"]
    assert 0.09 < accstats.half_width(61, 0.80, deff=1.0) < 0.11  # 61 kept claims: +/- 10 points


def test_graders_agreement_and_kappa():
    a = [row("c1", True), row("c2", True), row("c3", False), row("c4", False), row("c5", True)]
    b = [row("c1", True), row("c2", False, why="wrong register"), row("c3", False), row("c4", False), row("x", True)]
    g = accstats.graders(a, b)
    assert g["both_graded"] == 4 and g["agree"] == 3 and g["kappa"] == 0.5
    assert g["disagree"][0]["claim"] == "c2" and g["disagree"][0]["b_why"] == "wrong register"
    assert accstats.graders(a, [row("zzz", True)]) == {"both_graded": 0}
    a[1]["why"] = None  # a true claim's reason is often null in a hand-edited sheet
    assert accstats.graders(a, b)["disagree"][0]["a_why"] == ""


def test_cli_actions(tmp_path, capsys):
    assert main(["accuracy", "score", SIZE_4B]) == 0
    out = capsys.readouterr().out
    assert "39/45 (87%" in out and "95% interval" in out  # fix/fable-review adds the interval in the same brackets
    assert main(["accuracy", "score", SIZE_4B, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["intervals"]["kept_true"] == 39
    assert main(["accuracy", "plan"]) == 0 and "Graded kept claims needed" in capsys.readouterr().out
    assert main(["accuracy", "signals", SIZE_9B]) == 0 and "| shortness |" in capsys.readouterr().out
    assert main(["accuracy", "compare", SIZE_4B, "--other", SIZE_9B]) == 0 and "unpaired" in capsys.readouterr().out
    assert main(["accuracy", "compare", SIZE_4B]) == 2  # no replay verdicts on a plain bank
    capsys.readouterr()
    rows = [dict(r, replay_kept=r["kept"] and r["true"]) for r in accuracy.load(SIZE_4B)]
    accuracy.save(str(tmp_path / "replayed.jsonl"), rows)
    assert main(["accuracy", "compare", str(tmp_path / "replayed.jsonl")]) == 0
    assert "6 false now struck" in capsys.readouterr().out
    assert main(["accuracy", "split", SIZE_4B, "--out", str(tmp_path / "s")]) == 0
    assert accuracy.load(str(tmp_path / "s.cal.jsonl")) and accuracy.load(str(tmp_path / "s.test.jsonl"))
    assert main(["accuracy", "graders", SIZE_4B, "--other", SIZE_4B]) == 0
    assert "Cohen's kappa 1.0" in capsys.readouterr().out
    flipped = [dict(r, true=not r["true"], why=None) for r in accuracy.load(SIZE_4B)[:5]]
    accuracy.save(str(tmp_path / "second.jsonl"), flipped)
    assert main(["accuracy", "graders", SIZE_4B, "--other", str(tmp_path / "second.jsonl")]) == 0
    assert "other: " in capsys.readouterr().out  # a null reason prints as empty, it does not raise
    assert main(["accuracy", "score"]) == 2


def test_claim_length_limit_is_off_unless_asked(monkeypatch):
    long = {"claim": " ".join(["word"] * 31)}
    monkeypatch.delenv("MAID_MAX_CLAIM_WORDS", raising=False)
    assert agent.too_long(long) is None
    monkeypatch.setenv("MAID_MAX_CLAIM_WORDS", "30")
    assert "31 words" in agent.too_long(long) and agent.too_long({"claim": "short claim"}) is None
    monkeypatch.setenv("MAID_MAX_CLAIM_WORDS", "many")
    assert agent.too_long(long) is None

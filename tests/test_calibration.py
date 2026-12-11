"""Calibrated claim keeping (docs/CALIBRATION.md): blind role questions, the combined score, the keep
threshold, its use in review and replay, and reason-first author steps."""

import json
import os
import random

import pytest
from conftest import HERE

from maid import accuracy, blindcheck, calibrate, llm
from maid.binary import open_binary
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.llm import OpenAICompatModel
from maid.verify import blind_questions, calibrated

BANK = os.path.join(HERE, "..", "bench", "accuracy")
COMBO = os.path.join(BANK, "combo.strip")


# ------------------------------------------------------------------ blind questions
def test_asserted_roles_skip_negations_and_quoted_strings():
    assert blindcheck.asserted_roles("sub_1 prints the result and runs a shell command") == ["prints", "command"]
    assert blindcheck.asserted_roles("sub_1 returns without logging anything") == []
    assert blindcheck.asserted_roles('sub_1 compares the input to "password"') == []
    assert blindcheck.asserted_roles("sub_1 checks the password with strcmp") == ["compare"]
    assert blindcheck.asserted_roles("sub_1 decrypts the buffer") == ["crypto"]
    assert blindcheck.asserted_roles("sub_1 adds two numbers") == []


@pytest.fixture(scope="module")
def combo():
    return blindcheck.BlindChecker(open_binary(COMBO))


def test_a_role_the_code_cannot_have_is_contradicted(combo):
    # sub_155f calls system@plt: the graded banks hold three claims that it "prints a string"
    res = blindcheck.check(combo, {"claim": "sub_155f prints a hardcoded string to the console."}, None)
    assert res.result == "contradicted" and res.answers[0].answer == "no"
    ok = blindcheck.check(combo, {"claim": "sub_155f runs a shell command through system."}, None)
    assert ok.result == "supported" and "system" in ok.answers[0].shown_by[0]


def test_the_answer_never_reads_the_claims_citations(combo):
    a = {"claim": "sub_155f prints a string.", "cites": [{"ev": "ev:000000000000", "quote": "call puts"}]}
    b = {"claim": "sub_155f prints a string."}
    assert blindcheck.check(combo, a, None).text() == blindcheck.check(combo, b, None).text()


def test_a_caller_reaches_its_callees(combo):
    # sub_156d calls sub_155f (system): it runs a command through its callee, and prints nothing
    assert blindcheck.check(combo, {"claim": "sub_156d runs a command."}, None).result == "supported"
    assert blindcheck.check(combo, {"claim": "sub_156d prints a string."}, None).result == "contradicted"


def test_no_named_function_uses_the_tasks(combo):
    task = {"id": 1, "kind": "func", "lo": 0x155f, "hi": 0x156d}
    assert blindcheck.check(combo, {"claim": "This function logs its input."}, task).result == "contradicted"
    assert blindcheck.check(combo, {"claim": "It logs its input."}, None).result == "unknown"  # nothing to look at


def test_blind_questions_in_review_strike_and_record(tmp_path, combo):
    store = EvidenceStore(connect(str(tmp_path / "b.db")), "sha")
    claims = [{"claim": "sub_155f prints a string.", "kind": "behavior"},
              {"claim": "sub_155f runs a shell command.", "kind": "behavior"},
              {"claim": "sub_155f adds 8 to rsp.", "kind": "behavior"}]
    kept, struck = blind_questions({"id": 3, "kind": "func"}, claims, set(), store, combo)
    assert [c["claim"] for c in kept] == ["sub_155f runs a shell command.", "sub_155f adds 8 to rsp."]
    assert struck[0]["struck_by"] == "blind" and "blind question" in struck[0]["judge_reason"]
    assert store.get(struck[0]["blind"]["ev"])["tool"] == "blind.check"
    assert kept[0]["blind"]["result"] == "supported" and "blind" not in kept[1]


# ------------------------------------------------------------------ score and threshold
def test_binomial_tail():
    assert calibrate.binom_cdf(0, 10, 0.1) == pytest.approx(0.9 ** 10)
    assert calibrate.binom_cdf(10, 10, 0.3) == 1.0
    assert calibrate.binom_cdf(2, 400, 0.1) < 1e-15  # no underflow to garbage


def _rows(n=400, seed=0):
    rnd = random.Random(seed)
    out = []
    for k in range(n):
        ok = rnd.random() < 0.7
        judge = rnd.random() < (0.85 if ok else 0.3)
        out.append({"func": f"f{k // 4}", "true": ok, "kept": judge, "replay_kept": judge,
                    "claim": {"claim": f"claim {k}", "kind": "behavior", "confidence": "high"},
                    "signals": {"judge": "supported" if judge else "disputed", "check": "", "blind": "",
                                "cite_tools": [], "roles": []}})
    return out


def test_fit_learns_the_judge_and_the_threshold_certifies_the_target():
    rows = _rows()
    m = calibrate.fit(rows)
    w = dict(zip(m["names"], m["weights"]))
    assert w["judge_supported"] > 0.5 > -0.5 > w["judge_disputed"]
    pairs = [(calibrate.score(m, r["claim"], r["signals"]), r["true"]) for r in rows]
    t = calibrate.threshold(pairs, 0.8, 0.9)
    assert t is not None
    kept = [ok for s, ok in pairs if s >= t]
    assert sum(kept) / len(kept) >= 0.8
    assert calibrate.threshold(pairs, 0.99, 0.9) is None  # the data cannot support 99%


def test_split_keeps_a_functions_claims_together_and_dedupe_drops_repeats():
    rows = _rows(200)
    parts = calibrate.split(rows)
    seen = [{calibrate.group_of(r) for r in p} for p in parts]
    assert not (seen[0] & seen[1]) and not (seen[1] & seen[2]) and sum(map(len, parts)) == 200
    twice = rows[:3] + [dict(rows[0])]
    assert len(calibrate.dedupe(twice)) == 3


def test_function_mode_is_split_conformal():
    assert calibrate.function_threshold([0.0] * 5 + [0.5, 0.6, 0.7, 0.8], 0.8) == 0.7  # the 8th of 9
    assert calibrate.function_threshold([0.1, 0.2], 0.9) is None  # 2 functions cannot certify 90%
    risks = calibrate.function_risks({"a": [(0.9, True), (0.4, False)], "b": [(0.7, True)]})
    assert risks == [0.0, 0.4]


def test_keep_gate_without_a_threshold_keeps_and_says_so():
    cal = {"version": 1, "model": calibrate.fit(_rows(40)), "calibration": [[0.9, True], [0.8, False]],
           "functions": [0.1], "sources": ["bank.jsonl"]}
    g = calibrate.KeepGate(cal, 0.9, 0.9)
    assert g.threshold is None and g.keeps({"claim": "x", "kind": "behavior"}, {})[0]
    assert "No keep threshold certifies 90%" in g.statement()
    with pytest.raises(ValueError):
        calibrate.KeepGate(cal, 90, 0.9)


def test_calibrated_review_strikes_low_scores_and_can_keep_a_disputed_claim(tmp_path):
    store = EvidenceStore(connect(str(tmp_path / "c.db")), "sha")
    model = {"names": ["bias", "judge_supported", "judge_disputed", "hedged"], "weights": [0.0, 3.0, -2.0, -6.0]}
    gate = calibrate.KeepGate({"version": 1, "model": model, "calibration": [[0.95, True]] * 60,
                               "functions": []}, 0.9, 0.9)
    assert gate.threshold is not None
    sure = {"claim": "sub_1 calls puts.", "kind": "behavior"}
    hedged = {"claim": "sub_1 likely decodes a string.", "kind": "hypothesis"}
    disputed = {"claim": "sub_1 prints a string.", "kind": "behavior"}
    rules = {"claim": "sub_1 calls sub_2.", "kind": "relation"}
    checked = [sure, hedged, disputed, rules]
    judged = {id(sure): True, id(hedged): True, id(disputed): False}
    kept, struck = calibrated(checked, {id(disputed): dict(disputed, judge_reason="no")}, judged,
                              {rules["claim"]}, store, gate)
    assert [c["claim"] for c in kept] == [sure["claim"], rules["claim"]]
    assert {c["claim"]: c.get("struck_by") for c in struck} == {hedged["claim"]: "calibration", disputed["claim"]: None}
    model["weights"][2] = 5.0  # a score that trusts what the judge disputed keeps it: the score decides
    kept, _ = calibrated(checked, {id(disputed): disputed}, judged, set(), store, gate)
    assert disputed["claim"] in [c["claim"] for c in kept]


def test_agreement_comes_from_the_vote_note():
    assert calibrate.agreement_of({"validator_notes": ["self-consistency: made in 2 of 3 samples"]}) == 2 / 3
    assert calibrate.agreement_of({"agreement": 1}) == 1.0 and calibrate.agreement_of({}) is None
    rows = _rows(60)
    for r in rows:
        r["signals"]["agreement"] = 1.0 if r["true"] else 0.34
    assert "agreement" in calibrate.fit(rows)["names"]  # a signal every row has joins the score


def test_replay_writes_signals_and_calibrate_builds_a_file(tmp_path):
    from maid.cli import main
    rows = accuracy.load(os.path.join(BANK, "combo-4b-20261208.jsonl"))
    out = accuracy.replay(rows, connect(os.path.join(BANK, "combo-4b-20261208.db")), None, None,
                          blind=blindcheck.BlindChecker(open_binary(COMBO)))
    sig = [r for r in out if "signals" in r]
    # claims the validator strikes (rule 8 among them) never reach the signals
    assert len(sig) > 70 and all(set(r["signals"]) >= {"judge", "check", "blind", "cite_tools"} for r in sig)
    assert any(r.get("replay_why", "").startswith("blind:") for r in out)
    p = tmp_path / "rp.jsonl"
    accuracy.save(str(p), out)
    assert main(["accuracy", "calibrate", str(p), "--out", str(tmp_path / "cal.json"), "--keep-mode", "functions",
                 "--keep-target", "0.6"]) == 0
    cal = calibrate.load(str(tmp_path / "cal.json"))
    assert cal["mode"] == "functions" and cal["sizes"]["claims"] > 50 and cal["calibration"]
    gate = calibrate.KeepGate(cal)
    re = accuracy.replay(rows[:20], connect(os.path.join(BANK, "combo-4b-20261208.db")), None, None, gate=gate)
    assert all("score" in r for r in re if "signals" in r and r.get("by") != "rules")


def test_run_writes_the_keep_settings_for_review(tmp_path):
    from maid.cli import main
    from maid.db import get_meta
    out = tmp_path / "run"
    assert main(["run", COMBO, "--out", str(out), "--quiet", "--blind", "off", "--timeout", "120"]) in (0, 1)
    assert json.loads(get_meta(connect(str(out / "maid.db")), "keep_gate")) == {"blind": False, "ledger_disputes": True}
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert main(["run", COMBO, "--out", str(tmp_path / "r2"), "--quiet", "--calibration", str(bad)]) == 2


# ------------------------------------------------------------------ reason first, then JSON
class _Reply:
    status_code = 200
    is_redirect = False

    def __init__(self, content):
        self.content = content

    def raise_for_status(self):
        pass

    def json(self):
        c = self.content if isinstance(self.content, str) else json.dumps(self.content)
        return {"choices": [{"finish_reason": "stop", "message": {"content": c}}]}


def test_reason_first_thinks_in_text_then_converts(monkeypatch):
    m = OpenAICompatModel("http://127.0.0.1:9/v1", reason_first=True)
    bodies = []

    def post(body):
        bodies.append(body)
        if "response_format" not in body:
            return _Reply("sub_1 calls puts at 0x10 (ev:1). Nothing else shown.")
        return _Reply({"claims": [], "next": "done"})
    monkeypatch.setattr(m, "_post", post)
    monkeypatch.delenv(llm.RECORD_ENV, raising=False)
    out = m.act([{"role": "system", "content": "s"}, {"role": "user", "content": "u"}], {"type": "object"})
    assert out == {"claims": [], "next": "done"}
    assert len(bodies) == 2 and "response_format" not in bodies[0] and bodies[0]["max_tokens"] == llm.REASON_TOKENS
    conv = bodies[1]["messages"]
    assert conv[2] == {"role": "assistant", "content": "sub_1 calls puts at 0x10 (ev:1). Nothing else shown."}
    assert conv[3]["content"] == llm.REASON_CONVERT and "response_format" in bodies[1]
    assert set(m.usage.snapshot()) == {"author", "author-reason"}


def test_reason_first_skips_repairs_and_falls_back_on_a_bad_reply(monkeypatch):
    m = OpenAICompatModel("http://127.0.0.1:9/v1", reason_first=True)
    bodies = []

    def post(body):
        bodies.append(body)
        return _Reply("" if "response_format" not in body else {"claims": [], "next": "done"})
    monkeypatch.setattr(m, "_post", post)
    monkeypatch.delenv(llm.RECORD_ENV, raising=False)
    m.act([{"role": "system", "content": "s"}, {"role": "user", "content": "u"}], {"type": "object"})
    assert len(bodies) == 2 and len(bodies[1]["messages"]) == 2  # empty notes: JSON from the first token
    bodies.clear()
    m.act([{"role": "system", "content": "s"}, {"role": "user", "content": "u"},
           {"role": "assistant", "content": "{}"}, {"role": "user", "content": "rejected"}], {"type": "object"})
    assert len(bodies) == 1  # a repair round is one call


def test_review_holds_back_low_scores_and_the_report_says_what_the_threshold_promises(elf_pair, tmp_path):
    from maid.binary import Binary
    from maid.board import Board
    from maid.coordinator import Coordinator
    from maid.db import set_meta, tx
    from maid.heuristic import HeuristicModel
    from maid.report import collect, markdown
    from maid.validator import Validator
    from maid.verify import review

    c = Coordinator(str(tmp_path / "k.db"), Binary(elf_pair[1]), HeuristicModel(), log=lambda *_: None, timeout=120)
    assert c.run().status == "complete"
    board, store = Board(c.con), EvidenceStore(c.con, c.binary.sha256)
    # a score that trusts everything but hypotheses, with a calibration that certifies 0.45
    model = {"names": ["bias", "kind_hypothesis"], "weights": [3.0, -6.0]}
    cal = {"version": 1, "model": model, "calibration": [[0.95, True]] * 60, "functions": [0.0] * 20,
           "sources": ["test"], "mode": "claims", "target": 0.9, "confidence": 0.9}
    gate = calibrate.KeepGate(cal)
    held = 0
    for t in c.con.execute("SELECT * FROM tasks WHERE state = 'done'").fetchall():
        task = dict(t)
        task["payload"] = json.loads(task["payload"] or "{}")
        thread = board.thread(task["id"])
        for m in thread:  # as if the model had written them: the rules' own claims are never scored
            if m["kind"] == "claim":
                m["body"] = dict(m["body"], by="model")
        _, _, kept, disputed = review(task, thread, store, Validator(store, c.binary.known_names()),
                                             None, "off", None, None, gate)
        assert all(k["kind"] != "hypothesis" for k in kept) and all("keep_score" in k for k in kept)
        assert all(d["struck_by"] == "calibration" and d["kind"] == "hypothesis" for d in disputed)
        held += len(disputed)
        if disputed and held == len(disputed):  # post one as the worker does, for the report
            board.post(task["id"], "verify-1", "disputed", {"attempt": task["attempts"],
                                                            "claim": {k: v for k, v in disputed[0].items()
                                                                      if k != "struck_by"}, "by": "calibration"})
    assert held
    with tx(c.con):
        set_meta(c.con, "keep_gate", json.dumps({"blind": True, "calibration": cal}))
    md = markdown(collect(c.con))
    assert "Keep threshold: Kept model claims are at least 90% true" in md and "_held back: " in md

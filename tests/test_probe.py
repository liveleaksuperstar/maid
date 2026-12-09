"""bench/probe: judge requests for graded claims, and the probe fit on stand-in activations (no torch)."""

import json
import os
import sys

import pytest
from conftest import HERE

np = pytest.importorskip("numpy")

sys.path.insert(0, os.path.join(HERE, "..", "bench", "probe"))
import dump  # noqa: E402
import fit  # noqa: E402

from maid import accuracy  # noqa: E402

BANK = os.path.join(HERE, "..", "bench", "accuracy")


def spec(name):
    return f"{os.path.join(BANK, name)}.jsonl:{os.path.join(BANK, name)}.db"


@pytest.fixture(scope="module")
def items():
    return dump.gather([spec("combo-4b-20261209-size"), spec("combo-9b-20261209-size")], [])


def test_each_graded_claim_gets_its_own_judge_request(items):
    assert len(items) >= 180
    row, messages = items[0]
    assert row["source"] == "combo-4b-20261209-size" and row["program"] == "combo"
    assert [m["role"] for m in messages] == ["system", "user"]
    assert row["claim"]["claim"] in messages[1]["content"] and "EVIDENCE:" in messages[1]["content"]
    assert messages[1]["content"].count("\n1. ") == 1 and "\n2. " not in messages[1]["content"].split("CLAIMS:")[1]


def test_layers_kept():
    assert dump.pick_layers(8, 2) == [2, 4, 6, 8] and dump.pick_layers(9, 4) == [4, 8, 9]


def dumped(tmp_path, items, strength):
    """A stand-in model: noise, plus a truth direction that grows with depth."""
    rng = np.random.default_rng(0)
    state = {}

    def encode(messages):
        state["true"] = truth[id(messages)]
        return [0] * (7000 if "sub_1aa8" in messages[1]["content"][-400:] else 40)

    def forward(ids):
        sign = 1.0 if state["true"] else -1.0
        return [rng.normal(size=48) + strength * (layer / 8) * sign * np.eye(48)[5] for layer in range(9)]

    truth = {id(m): r["true"] for r, m in items}
    X, rows, skipped = dump.collect(items, encode, forward, dump.pick_layers(8, 2), 6144, log=lambda *a, **k: None)
    assert X.shape == (len(rows), 4, 48) and X.dtype == np.float16
    assert skipped > 0 and len(rows) + skipped == len(items)  # over-long requests are skipped, not cut
    np.savez_compressed(tmp_path / "acts.npz", X=X, layers=np.array(dump.pick_layers(8, 2)))
    accuracy.save(str(tmp_path / "acts.rows.jsonl"), rows)
    return str(tmp_path / "acts")


def test_probe_finds_a_planted_direction_on_a_held_out_run(tmp_path, items, capsys):
    acts = dumped(tmp_path, items, 5.0)
    assert fit.main([acts, "--out", str(tmp_path / "run"), "--test-source", "combo-9b-20261209-size"]) == 0
    res = json.load(open(tmp_path / "run.json"))
    assert res["held_out_source"]["signals.probe"]["auroc"] > 0.85
    assert res["held_out_source"]["layer"] in (6, 8) and res["final_layer"] in (6, 8)
    assert res["by_function"]["signals.probe"]["auroc"] > 0.85
    assert 0.55 < res["by_function"]["gate"]["auroc"] < 0.8  # the judge, on the same rows
    scored = accuracy.load(str(tmp_path / "run.rows.jsonl"))
    assert all(0 <= r["signals"]["probe"] <= 1 for r in scored)
    capsys.readouterr()
    assert fit.main([acts, "--apply", str(tmp_path / "run.probe.npz"), "--out", str(tmp_path / "again")]) == 0
    assert json.loads(capsys.readouterr().out.split("applied: ")[1])["signals.probe"]["auroc"] > 0.85


def test_probe_reports_chance_on_noise(tmp_path, items):
    acts = dumped(tmp_path, items, 0.0)
    assert fit.main([acts, "--out", str(tmp_path / "noise")]) == 0
    res = json.load(open(tmp_path / "noise.json"))
    assert 0.35 < res["by_function"]["signals.probe"]["auroc"] < 0.65  # no signal in, none reported

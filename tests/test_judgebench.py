"""The judge benchmark plants validator-passing false claims and scores a judge (docs/REVIEW.md B1.5)."""

import os
import random
import shutil
import subprocess

import pytest
from conftest import CC, HERE

from maid.binary import Binary
from maid.coordinator import Coordinator
from maid.evidence import EvidenceStore
from maid.heuristic import HeuristicModel
from maid.judgebench import build, mutations, score


def test_mutations_change_one_fact():
    rng = random.Random(0)
    kinds = dict(mutations("`f` uses the AES S-box at 0x2000 and reads `g` (0x4000), from 0x1000.", rng))
    assert "AES" not in kinds["algorithm"] and kinds["direction"].count(" writes ") == 1
    reg = dict(mutations("input from read@plt is handed to `h` at 0x10 as rdi.", rng))["register"]
    assert "as rdi" not in reg and "as r" in reg
    assert dict(mutations("In `f`, when x it goes to 0x1, which returns.", rng))["returns"].endswith("(does not return).")


@pytest.fixture(scope="module")
def finished_run(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("compiler not available")
    d = tmp_path_factory.mktemp("jb")
    exe = str(d / "crypto")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", exe, os.path.join(HERE, "fixtures", "crypto.c")], check=True)
    b = Binary(exe)
    c = Coordinator(str(d / "run.db"), b, HeuristicModel(), log=lambda *_: None, timeout=120)
    c.run()
    return c.con, b.sha256


class Oracle:
    """Knows which claims were planted: an upper bound the scoring must report as perfect."""

    def __init__(self, planted):
        self.planted = planted

    def judge(self, claim, evidence):
        return claim["claim"] not in self.planted


class Agreeable:
    def judge(self, claim, evidence):
        return True


def test_planted_claims_pass_the_validator_and_are_scored(finished_run):
    con, sha = finished_run
    cases = build(con, sha, limit=120)
    planted = [c for c in cases if c.planted]
    assert len(planted) >= 10, len(planted)
    assert len({c.kind for c in planted}) >= 2, {c.kind for c in planted}
    store = EvidenceStore(con, sha)
    perfect = score(cases, Oracle({c.claim["claim"] for c in planted}), store).as_dict()
    assert perfect["catch_rate"] == 1.0 and perfect["true_disputed"] == 0
    blind = score(cases, Agreeable(), store).as_dict()
    assert blind["catch_rate"] == 0.0 and blind["missed"] == len(planted)


def test_disputed_claims_are_not_in_the_true_set(tmp_path):
    """Codex on PR 16: a claim the judge disputed after it was posted still counted as true."""
    from maid.board import Board
    from maid.db import connect
    from maid.judgebench import accepted_claims
    con = connect(str(tmp_path / "j.db"))
    b = Board(con)
    tid = b.add("func", "0x10", 0x10, 0x20)
    con.execute("UPDATE tasks SET state='done', attempts=1 WHERE id=?", (tid,))
    con.commit()
    keep, drop = {"claim": "`f` calls `g`."}, {"claim": "`f` calls `h`."}
    for kind, c in (("claim", keep), ("claim", drop), ("disputed", drop)):
        b.post(tid, "w", kind, {"attempt": 1, "claim": c})
    assert accepted_claims(con) == [keep]


class OracleCritic:
    """Challenges every claim; as referee, picks the alternative exactly for planted claims."""

    def __init__(self, planted):
        self.planted = planted

    def critique(self, msgs, schema):
        text = msgs[-1]["content"]
        if "verdict" in schema["properties"]:
            return {"verdict": "alternative" if any(p in text for p in self.planted) else "claim"}
        return {"alternative": "something else", "check": {"tool": "xrefs.to", "args": {"addr": "0x0"}}}


def test_critic_is_scored_on_the_same_cases(finished_run):
    from maid.judgebench import score_critic
    con, sha = finished_run
    cases = build(con, sha, limit=40)
    planted = {c.claim["claim"] for c in cases if c.planted}
    store = EvidenceStore(con, sha)
    o = OracleCritic(planted)
    res = score_critic(cases, o, o, store).as_dict()
    assert res["planted"]["refuted"] == len(planted) and res["planted_refuted_rate"] == 1.0
    assert res["true"]["refuted"] == 0 and res["true"]["kept"] == res["true"]["cases"]

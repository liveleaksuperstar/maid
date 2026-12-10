"""Hostile input, slow models, and gaming the coverage rule."""

import json
import os
import random
import time

import pytest

from macho_builder import build as build_macho
from maid.binary import Binary, UnsupportedBinary
from maid.coordinator import Coordinator
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.heuristic import HeuristicModel
from maid.inventory import inventory
from maid.tools import Tools
from pe_builder import build as build_pe


def fuzz_seed(label: str) -> int:
    """1234 in CI, so a failure repeats. MAID_FUZZ_SEED=random (the nightly job) draws a new seed and
    prints it, so a failure found there can be repeated with MAID_FUZZ_SEED=<that number> (review T5)."""
    want = os.environ.get("MAID_FUZZ_SEED", "1234")
    seed = random.SystemRandom().randrange(1 << 32) if want == "random" else int(want)
    print(f"fuzz seed for {label}: MAID_FUZZ_SEED={seed}")
    return seed


def _seeds(elf_pair):
    return {"elf": open(elf_pair[1], "rb").read(), "pe": build_pe(), "macho": build_macho()}


@pytest.mark.parametrize("fmt", ["elf", "pe", "macho"])
def test_fuzzed_files_fail_cleanly(elf_pair, tmp_path, fmt):
    """Mutated and truncated files either load or raise UnsupportedBinary: nothing else, no hang."""
    seed = _seeds(elf_pair)[fmt]
    rng = random.Random(fuzz_seed(fmt))
    p = tmp_path / "f"
    store_db = connect(str(tmp_path / "f.db"))
    loaded = 0
    deadline = time.time() + 60
    for n in range(150):
        data = bytearray(seed)
        if n % 5 == 0:
            data = data[: rng.randrange(4, len(data))]
        else:
            for _ in range(rng.randrange(1, 24)):
                i = rng.randrange(0, min(len(data), 0x800 if n % 2 else len(data)))
                data[i] = rng.randrange(256)
        p.write_bytes(bytes(data))
        try:
            b = Binary(str(p))
        except UnsupportedBinary:
            continue
        loaded += 1
        inventory(b)
        tools = Tools(b, EvidenceStore(store_db, b.sha256))
        tools.bin_info()
        tools.imports_list()
        tools.strings_find()
        assert time.time() < deadline, "fuzzing is too slow; something is pathological"
    assert loaded > 0  # mutations that miss the headers must still load


def test_unwind_tables_give_function_ranges(elf_pair):
    b = Binary(elf_pair[1])  # stripped
    assert b.func_range_source == "eh_frame" and b.func_ranges
    truth = Binary(elf_pair[0])
    sizes = {a: n for a, (_, n) in truth.symbols.items() if n}
    funcs = {i.lo: i.hi - i.lo for i in inventory(b) if i.kind == "func"}
    for a, n in sizes.items():
        if a in b.func_ranges:
            assert funcs[a] == n  # FDE size matches the symbol size from the unstripped build


class SlowModel(HeuristicModel):
    def act(self, messages, schema, ctx):
        if ctx.task["kind"] == "func":
            time.sleep(0.6)  # longer than the lease
        return super().act(messages, schema, ctx)


def test_heartbeat_keeps_slow_model_tasks(elf_pair, tmp_path):
    c = Coordinator(str(tmp_path / "s.db"), Binary(elf_pair[1]), SlowModel(), {"function": 4},
                    lease=0.3, log=lambda *_: None, timeout=120)
    res = c.run()
    assert res.status == "complete"
    expired = c.con.execute("SELECT COUNT(*) n FROM transitions WHERE note='lease expired'").fetchone()["n"]
    assert expired == 0


def test_layout_only_claims_do_not_count_as_coverage(elf_pair, tmp_path):
    from maid.validator import Validator
    from maid.verify import review

    b = Binary(elf_pair[1])
    store = EvidenceStore(connect(str(tmp_path / "l.db")), b.sha256)
    f = next(i for i in inventory(b) if i.kind == "func")
    ev = Tools(b, store).disasm_range(f.lo, f.hi)
    header = store.get(ev[0])["text"].splitlines()[0]
    claim = {"claim": f"Function {f.name} occupies [{f.lo:#x}, {f.hi:#x}).", "kind": "data",
             "confidence": "high", "cites": [{"ev": ev[0], "quote": header}]}
    task = {"id": 1, "kind": "func", "lo": f.lo, "hi": f.hi, "attempts": 1}
    thread = [{"kind": "claim", "body": {"attempt": 1, "claim": claim}},
              {"kind": "evidence", "body": {"attempt": 1, "ev": ev}}]
    ok, reasons, _, _ = review(task, thread, store, Validator(store))
    assert not ok and any("layout" in r for r in reasons)


class ExplodingModel(HeuristicModel):
    name = "exploding"

    def act(self, messages, schema, ctx):
        if ctx.task["kind"] == "region":
            raise AssertionError("trivial regions must not reach the model")
        return super().act(messages, schema, ctx)


def test_padding_and_stub_regions_skip_the_model(elf_pair, tmp_path):
    c = Coordinator(str(tmp_path / "p.db"), Binary(elf_pair[1]), ExplodingModel(), log=lambda *_: None,
                    timeout=60)
    assert c.run().status == "complete"


class SkepticalJudge(HeuristicModel):
    """Authors one interpretation per task on top of the rules; disputes every interpretive claim."""

    name = "skeptic"

    def __init__(self):
        self.judged = []

    def act(self, messages, schema, ctx):
        out = super().act(messages, schema, ctx)
        if ctx.kinds != ("identity", "behavior", "data", "relation", "hypothesis"):  # the model's turn
            out["claims"] = [dict(c, claim=c["claim"].rstrip(".") + ", which suggests it is important.",
                                  kind="hypothesis", confidence="low")
                             for c in out["claims"] if c["kind"] == "relation" and len(c["cites"]) > 1][:1]
        return out

    def judge(self, claim, evidence):
        self.judged.append(claim["kind"])
        return claim["kind"] not in ("behavior", "identity", "hypothesis")


def test_interpretive_judge_blocks_disputed_findings(elf_pair, tmp_path):
    m = SkepticalJudge()
    c = Coordinator(str(tmp_path / "j.db"), Binary(elf_pair[1]), m, log=lambda *_: None, timeout=60,
                    strict="interpretive")
    res = c.run()
    assert m.judged and set(m.judged) <= {"behavior", "identity", "hypothesis"}  # data/relation never judged
    rule_claims = {json.loads(r["body"])["claim"]["claim"] for r in c.con.execute(
        "SELECT body FROM thread WHERE kind='claim' AND json_extract(body, '$.by') = 'rules'")}
    assert rule_claims
    assert res.status in ("complete", "stalled")
    disputed = {json.loads(r["body"])["claim"]["claim"]
                for r in c.con.execute("SELECT body FROM thread WHERE kind='disputed'")}
    assert disputed and not disputed & rule_claims  # only the model's own claims go to the judge
    notes = {r["text"].split(" [kind=")[0] for r in c.con.execute("SELECT text FROM evidence WHERE tool='note.write'")}
    assert not disputed & notes  # a disputed claim never becomes citable evidence


@pytest.mark.parametrize("fmt", ["elf", "pe", "macho"])
def test_fuzzed_files_run_the_whole_pipeline(elf_pair, tmp_path, fmt):
    """Mutants that load go through the full rules-only pipeline (coordinator, workers, report):
    no worker may record an error and no task may end Blocked because a rule tripped on the
    sample's bytes (docs/REVIEW.md S2)."""
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    from maid.report import collect, markdown

    seed = _seeds(elf_pair)[fmt]
    rng = random.Random(fuzz_seed(fmt + "-pipeline") if os.environ.get("MAID_FUZZ_SEED") else 4321)
    ran = 0
    for n in range(25):
        data = bytearray(seed)
        for _ in range(rng.randint(1, 12)):
            i = rng.randrange(len(data))
            data[i] = rng.randrange(256)
        p = tmp_path / f"m{n}"
        p.write_bytes(bytes(data))
        try:
            b = Binary(str(p))
        except UnsupportedBinary:
            continue
        ran += 1
        c = Coordinator(str(tmp_path / f"m{n}.db"), b, HeuristicModel(), log=lambda *_: None, timeout=20)
        res = c.run()
        errors = {k: v["errors"] for k, v in res.workers.items() if v.get("errors")}
        assert not errors, (n, errors)
        if res.coverage.exec_bytes:
            assert res.status == "complete", (n, res.status, res.coverage.blocked)
        markdown(collect(c.con))  # the report renders
    assert ran > 0

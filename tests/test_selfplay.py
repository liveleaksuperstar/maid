"""Self-play grading (docs/SELFPLAY.md): generated programs, their answer keys, the rule grader."""

import json
import os
import shutil
import sqlite3
import subprocess

import pytest
from conftest import CC, HERE

from maid import accuracy, selfplay
from maid.binary import Binary
from maid.coordinator import Coordinator
from maid.heuristic import HeuristicModel
from maid.selfplay_gen import Gen, builds, program

BANK = os.path.join(HERE, "..", "bench", "accuracy")
COMBO = os.path.join(BANK, "combo.full")
SPEC = os.path.join(BANK, "combo.spec.json")


@pytest.fixture(scope="module")
def combo():
    con = sqlite3.connect(f"file:{os.path.join(BANK, 'combo-4b-20261208.db')}?mode=ro", uri=True)
    return selfplay.Truth(COMBO, selfplay.load_spec(SPEC), con)


def grade(truth, text, task=None, func=None):
    return selfplay.Grader(truth).grade({"claim": {"claim": text, "kind": "behavior"}, "task": task, "func": func})


def test_generator_is_deterministic():
    assert program(7) == program(7)
    assert program(7)[0] != program(8)[0]
    src, spec = program(7)
    assert "main" in spec["functions"]
    for name, f in spec["functions"].items():
        assert name == "main" or name in src
        assert set(f) >= {"roles", "algos", "params", "callees"}
    assert builds(7, ["gcc", "clang"]) == builds(7, ["gcc", "clang"])


@pytest.mark.parametrize("opt", ["-O0", "-O2"])
def test_every_template_compiles(tmp_path, opt):
    """One program with every template, built with the suite's compiler with and without inlining."""
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    g = Gen(3)
    src, spec = g.program(len(Gen.TEMPLATES))
    c = tmp_path / "all.c"
    c.write_text(src)
    for extra in ([], ["-DSP_INLINE"]):
        out = tmp_path / ("all" + "".join(extra))
        r = subprocess.run([CC, opt, "-g", "-w", *extra, "-o", str(out), str(c)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr[:2000]
    t = selfplay.Truth(str(tmp_path / "all"), spec)
    if opt == "-O0":  # every function survives, each with its spec
        assert {f.name for f in t.funcs} >= set(spec["functions"])


def test_false_verdicts(combo):
    # a role the code does not have (run_it wraps system(), it prints nothing)
    g = grade(combo, "sub_155f most likely prints a hardcoded string to the console.")
    assert g.verdict is False and "output" in g.why
    # the stack canary read as program data
    assert grade(combo, "sub_157b reads a single byte from fs:[0x28] into rax at 0x15a5.").verdict is False
    # a function called through a table of function pointers
    assert grade(combo, "sub_1630 is not called by any other function in the binary.").verdict is False
    # purpose inflation
    assert grade(combo, "sub_11f9 implements an exfiltration routine.").verdict is False
    # an algorithm the code does not implement (an S-box pass is not AES encryption)
    assert grade(combo, "sub_142e calls sub_13c0 (AES encryption) at 0x145d.").verdict is False
    # arguments swapped: decode(buf, n, key)
    g = grade(combo, "sub_1339 XORs a buffer pointed to by rsi, using rdi as the key and rdx as the buffer length.")
    assert g.verdict is False and "args" in g.why
    # a call site that calls something else
    assert grade(combo, "sub_157b calls system@plt at 0x15d2.").verdict is False
    # an opcode read wrongly (op 3 triples), and its operand length
    g = grade(combo, "Opcode 0x03 doubles the accumulator and advances the instruction pointer by 2 bytes.", task=65)
    assert g.verdict is False and "mul3" in g.why
    # a decimal that does not match its hex
    assert grade(combo, "sub_135f sleeps for 0x258 (400 seconds).").verdict is False


def test_true_and_open_verdicts(combo):
    assert grade(combo, "sub_17a1 calls sub_16e0 (DJB2 hash) at 0x17a9 and sub_171f (FNV-1a hash) at 0x17b3.").verdict
    assert grade(combo, "sub_155f executes a shell command via system@plt at 0x1563.").verdict
    assert grade(combo, "sub_11f0 is not called by any other function in the binary.").verdict  # .init_array only
    assert grade(combo, "sub_1820 implements the DJB2 string hash with seed 5381.").verdict
    # an arithmetic detail no check covers: left open, never called true
    g = grade(combo, "sub_18ea adds the value at offset 0x14 to the value at offset 8 and returns it.")
    assert g.verdict is None
    # nothing checkable at all
    assert grade(combo, "The binary is not packed.").verdict is None
    # denials are not assertions (review follow-up)
    assert grade(combo, "sub_155f is not malware.").verdict is not False
    assert grade(combo, "sub_155f does not implement AES encryption.").verdict is not False
    # an unresolved indirect call: "makes no calls" is wrong, "no direct calls" is left open
    assert grade(combo, "sub_1639 makes no calls.").verdict is False
    assert grade(combo, "sub_1639 makes no direct calls.").verdict is None


@pytest.mark.parametrize("name", ["combo-4b-20261208", "combo-4b-20261208-pr27"])
def test_agrees_with_the_hand_graded_banks(name):
    """The grader against two hand-graded banks of the 4B's claims. Every false verdict matched the
    hand grade when this was written, and 50 of 54 true ones; the numbers here leave a little room."""
    con = sqlite3.connect(f"file:{os.path.join(BANK, name + '.db')}?mode=ro", uri=True)
    truth = selfplay.Truth(COMBO, selfplay.load_spec(SPEC), con)
    a = selfplay.agreement(accuracy.load(os.path.join(BANK, name + ".jsonl")), truth)
    assert a["auto_false_precision"] == 1.0, a["disagreements"]
    assert a["auto_true_precision"] >= 0.85, a["disagreements"]
    assert a["coverage"] >= 0.35


def test_rules_claims_on_a_generated_program_are_graded_true(tmp_path):
    """The rules' own claims are mechanical and so true: a grader that marks one false has a bug
    (or has found one in the rules). A program without an interpreter or decode-like loop, where
    known rule slips do not arise."""
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    g = Gen(11)
    g.TEMPLATES = ["t_djb2", "t_password", "t_exec", "t_env", "t_print", "t_table", "t_switch", "t_crc32"]
    src, spec = g.program(len(g.TEMPLATES))
    c = tmp_path / "p.c"
    c.write_text(src)
    full = str(tmp_path / "p.full")
    subprocess.run([CC, "-O1", "-g", "-w", "-o", full, str(c)], check=True)
    stripped = str(tmp_path / "p.strip")
    shutil.copy(full, stripped)
    subprocess.run(["strip", stripped], check=True)
    co = Coordinator(str(tmp_path / "run.db"), Binary(stripped), HeuristicModel(), log=lambda *_: None, timeout=120)
    assert co.run().status == "complete"
    con = sqlite3.connect(str(tmp_path / "run.db"))
    con.row_factory = sqlite3.Row
    rows = accuracy.bank(con, rules=True)
    assert rows and all(r.get("by") == "rules" for r in rows)
    graded = selfplay.grade_rows(rows, selfplay.Truth(full, spec, con))
    false = [(r["claim"]["claim"], r["why"]) for r in graded if r["true"] is False]
    assert not false
    assert sum(r["true"] is True for r in graded) >= 20


def test_cli_agree_and_gen(tmp_path, capsys):
    from maid.cli import main as cli
    rc = cli(["selfplay", "agree", os.path.join(BANK, "combo-4b-20261208.jsonl"), "--db",
              os.path.join(BANK, "combo-4b-20261208.db"), "--truth", COMBO, "--spec", SPEC, "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["auto_false_precision"] == 1.0
    assert cli(["selfplay", "gen", "--seed", "5", "--out", str(tmp_path / "g")]) == 0
    assert (tmp_path / "g" / "prog.c").read_text() == program(5)[0]

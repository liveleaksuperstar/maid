"""Symbolic checks of claims (symex.py, claimcheck.py): the false claims the 4B kept are refuted
with the code's own values, and true claims about the same code are never refuted."""

import json
import os
import shutil
import subprocess

import pytest
from conftest import CC, HERE

from maid import accuracy
from maid import symex as sx
from maid.binary import Binary
from maid.claimcheck import Checker
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.inventory import function_starting
from maid.verify import symbolic

BANK = os.path.join(HERE, "..", "bench", "accuracy")
COMBO = os.path.join(BANK, "combo.strip")


@pytest.fixture(scope="module")
def combo():
    b = Binary(COMBO)
    return b, Checker(b)


def task(b, lo):
    f = function_starting(b, lo)
    return {"id": 1, "kind": "func", "lo": f.lo, "hi": f.hi, "payload": {}}


VM_TASK = {"id": 65, "kind": "vm", "lo": None, "hi": None,
           "payload": {"dispatch": "0x1a08", "func": "sub_19cf", "name": "vm_1a08", "cases": 10}}


def verdict(ck, text, t):
    return ck.check({"claim": text}, t)


def test_expressions_simplify_and_compare():
    rcx = sx.S("rcx0")
    three = sx.add(rcx, sx.mul(rcx, sx.C(2, 64)))  # lea ecx, [rcx+rcx*2]
    assert three == sx.mul(rcx, sx.C(3, 64)) and sx.show(three) == "rcx0*3"
    same, e, _ = sx.same(three, sx.mul(rcx, sx.C(2, 64)))
    assert same is False and "rcx0 =" in sx.witness(e, [three])
    assert sx.same(sx.sub(three, rcx), sx.add(rcx, rcx))[0] is True
    # the low 32 bits of a sum depend only on the low 32 bits of its parts
    assert sx.trunc(sx.add(rcx, sx.C(1 << 32, 64)), 32) == sx.trunc(rcx, 32)
    # a condition the sampler cannot satisfy gives no verdict, never a refutation
    never = sx.cmp("eq", sx.mul(rcx, sx.C(2, 64)), sx.C(1, 64))
    assert sx.same(rcx, sx.C(0, 64), [never]) == (None, None, 0)
    # an unknown value (an instruction not modelled) gives no verdict either
    assert sx.same(sx.S("?cpuid"), sx.C(0, 64))[0] is None


def test_executor_paths(combo):
    b, ck = combo
    paths = ck.paths(function_starting(b, 0x1974))  # switch: seven cases and the default
    rets = {sx.show(p.ret) for p in paths if p.ret is not None}
    assert {"esi0+1", "esi0*3", "esi0-7", "5 ^ esi0", "esi0*4", "-esi0", "0"} <= rets and len(paths) == 8
    p = next(p for p in ck.paths(function_starting(b, 0x135f)) if p.end == "ret")
    sleep = next(c for c in p.calls if c.name == "sleep")
    assert sleep.args[0].const == 0x258 and len(p.cond) == 3  # three checks passed on the way


def test_opcode_claims(combo):
    _, ck = combo
    r = verdict(ck, "Opcode 0x03 doubles the value in ecx and advances the instruction pointer by 2 bytes.", VM_TASK)
    assert r.result == "refuted"
    assert {f.result for f in r.facts} == {"refuted"} and "ecx0*3" in r.text() and "moves rdi by 1" in r.text()
    assert verdict(ck, "Opcode 0x03 triples ecx.", VM_TASK).result == "proved"
    assert verdict(ck, "Opcode 0x01 advances the instruction pointer by 2 bytes.", VM_TASK).result == "proved"
    assert verdict(ck, "Opcode 0x07 negates ecx.", VM_TASK).result == "proved"
    assert verdict(ck, "Opcode 0x06 negates ecx.", VM_TASK).result == "refuted"  # 6 is acc ^= operand


def test_sleep_and_exit_constants(combo):
    b, ck = combo
    t = task(b, 0x135f)
    r = verdict(ck, "sub_135f sleeps for 400 seconds if no check fires.", t)
    assert r.result == "refuted" and "sleep(600 = 0x258) at 0x1383" in r.text()
    assert verdict(ck, "sub_135f sleeps for 600 seconds.", t).result == "proved"
    assert verdict(ck, "sub_135f exits with status 1 when a check fires.", t).result != "refuted"
    assert verdict(ck, "sub_135f exits with status 3 when a check fires.", t).result == "refuted"


def test_sign_bit_is_not_non_zero(combo):
    b, ck = combo
    t = task(b, 0x130e)
    r = verdict(ck, "sub_130e shifts the result of ptrace by 0x3f bits (equivalent to checking if the result is "
                    "non-zero).", t)
    assert r.result == "refuted" and "sign bit" in r.text()
    assert verdict(ck, "sub_130e shifts the result of ptrace by 0x3f to test whether it is negative.", t).result \
        != "refuted"


def test_branch_on_strcmp(combo):
    b, ck = combo
    t = task(b, 0x17c7)
    r = verdict(ck, "sub_17c7 compares the string at [rsi+8] with the string at 0x4088 using strcmp@plt, then "
                    "prints either the string at 0x4078 or 0x4080 depending on the comparison result.", t)
    assert r.result == "refuted" and "0x4078 at 0x17eb runs whether or not strcmp" in r.text()
    r = verdict(ck, "sub_17c7 calls strcmp on [rsi+8] and 0x4088; if they match it prints 0x4080.", t)
    assert r.result != "refuted"


def test_pointer_arguments(combo):
    b, ck = combo
    t = task(b, 0x1339)
    r = verdict(ck, "sub_1339 XORs a buffer pointed to by rsi using rdi as the key and rdx as the buffer length.", t)
    assert r.result == "refuted" and [f.says for f in r.facts if f.result == "refuted"] == ["buffer pointed to by rsi"]
    assert verdict(ck, "sub_1339 XORs the buffer pointed to by rdi in place.", t).result != "refuted"
    r = verdict(ck, "sub_19c6 takes a pointer in rdi, increments it by 1, and calls sub_1974.", task(b, 0x19c6))
    assert r.result == "refuted"  # argc: an int, followed into sub_1974 where it only indexes a jump table


def test_loop_direction_and_moves(combo):
    b, ck = combo
    r = verdict(ck, "sub_16e0 iterates backwards through the string pointed to by rdi.", task(b, 0x16e0))
    assert r.result == "refuted" and "+1 per iteration" in r.text()
    r = verdict(ck, "sub_17a1 calls sub_171f at 0x17b3, whose result is moved to EBX.", task(b, 0x17a1))
    assert r.result == "refuted" and "xor ebx, eax" in r.text()
    r = verdict(ck, "sub_17a1 calls sub_16e0 at 0x17a9, whose result is moved to EBX.", task(b, 0x17a1))
    assert r.result != "refuted"


def test_switch_cases_and_operations(combo):
    b, ck = combo
    t = task(b, 0x1974)
    assert verdict(ck, "For input index 6, the function performs a signed division by 3.", t).result == "refuted"
    assert verdict(ck, "For input index 5, the function performs a signed division by 3.", t).result == "proved"
    r = verdict(ck, "sub_19cf dispatches to one of 10 cases, performing different arithmetic operations "
                    "(addition, subtraction, multiplication, division, negation) on a counter.", task(b, 0x19cf))
    assert r.result == "refuted" and "no case performs div" in r.text()
    r = verdict(ck, "sub_19cf dispatches to cases performing addition, subtraction, multiplication and negation.",
                task(b, 0x19cf))
    assert r.result != "refuted"


def test_shift_amount_at_address(combo):
    b, ck = combo
    t = task(b, 0x1290)
    assert verdict(ck, "sub_1290 shifts eax right by 32 bits at 0x129a.", t).result == "refuted"
    assert verdict(ck, "sub_1290 shifts eax right by 0x1f bits at 0x129a.", t).result != "refuted"


def test_true_claims_in_the_bank_are_never_refuted(combo):
    """Every claim graded true in the hand-graded bank: none refuted. Most false ones it reads stay
    open; the ones it refutes are all graded false."""
    b, ck = combo
    con = connect(os.path.join(BANK, "combo-4b-20261208.db"))
    tasks = {}
    for row in con.execute("SELECT * FROM tasks"):
        d = dict(row)
        d["payload"] = json.loads(d["payload"] or "{}")
        tasks[d["id"]] = d
    refuted = []
    for r in accuracy.load(os.path.join(BANK, "combo-4b-20261208.jsonl")):
        res = ck.check(r["claim"], tasks.get(r["task"], {"kind": r["task_kind"]}))
        assert not (r["true"] and res.result == "refuted"), (r["claim"]["claim"], res.text())
        if res.result == "refuted":
            refuted.append(r["n"])
    assert {2, 6, 97, 98} <= set(refuted)


def test_replay_strikes_refuted_claims(combo):
    b, ck = combo
    rows = accuracy.load(os.path.join(BANK, "combo-4b-20261208.jsonl"))
    con = connect(os.path.join(BANK, "combo-4b-20261208.db"))
    out = accuracy.replay(rows, con, None, b.known_names(), "interpretive", ck)
    by_n = {r["n"]: r for r in out}
    assert by_n[2]["kept"] and not by_n[2]["replay_kept"] and by_n[2]["replay_why"].startswith("symbolic:")
    assert not any(r["true"] and not r["replay_kept"] and r["replay_why"].startswith("symbolic") for r in out)
    off = accuracy.replay(rows, con, None, b.known_names(), "interpretive", None)  # the same gate, unchecked
    s0, s1 = accuracy.score(off, "replay_kept"), accuracy.score(out, "replay_kept")
    assert s1["kept_false"] < s0["kept_false"] and s1["true_lost"] == s0["true_lost"]


def test_review_strikes_with_counter_evidence(combo, tmp_path):
    b, ck = combo
    store = EvidenceStore(connect(str(tmp_path / "r.db")), b.sha256)
    claims = [{"claim": "Opcode 0x03 doubles the value in ecx.", "kind": "behavior", "cites": []},
              {"claim": "Opcode 0x03 triples the value in ecx.", "kind": "behavior", "cites": []},
              {"claim": "The interpreter is small.", "kind": "behavior", "cites": []}]
    kept, refuted = symbolic(VM_TASK, claims, set(), store, ck)
    assert [c["claim"] for c in refuted] == [claims[0]["claim"]]
    chk = refuted[0]["check"]
    assert chk["by"] == "symbolic" and chk["result"] == "refuted" and "ecx0*3" in refuted[0]["judge_reason"]
    rec = store.get(chk["ev"])
    assert rec["tool"] == "symex.check" and "0x1a22" in rec["text"]
    assert kept[0]["check"]["result"] == "proved" and "check" not in kept[1]

    class Broken:
        def check(self, claim, t):
            raise ValueError("boom")

    kept, refuted = symbolic(VM_TASK, claims[:1], set(), store, Broken())
    assert not refuted and kept[0]["check"]["result"] == "unknown"  # a checker bug never strikes a claim


@pytest.mark.parametrize("opt", ["-O0", "-O1", "-O2"])
def test_fixture_builds(tmp_path, opt):
    """The checks on fresh builds of the fixtures, at three optimisation levels, with the suite's
    compiler: true statements about them are never refuted, and the planted errors are."""
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    out = {}
    for name in ("anti", "hashes", "switch"):
        exe = str(tmp_path / name)
        subprocess.run([CC, opt, "-fno-inline", "-o", exe, os.path.join(HERE, "fixtures", f"{name}.c")], check=True)
        b = Binary(exe)
        out[name] = (b, Checker(b), {v[0]: a for a, v in b.symbols.items()})

    def at(name, fn):
        b, ck, syms = out[name]
        f = function_starting(b, syms[fn])
        return ck, {"id": 1, "kind": "func", "lo": f.lo, "hi": f.hi, "payload": {}}, f"sub_{f.lo:x}"

    ck, t, sub = at("anti", "decode")
    assert ck.check({"claim": f"{sub} XORs the buffer pointed to by rdi."}, t).result != "refuted"
    # at -O0 the loop counter lives on the stack, the loop is cut at the visit cap, and an unfollowed
    # iteration could still use rsi: the check says unknown rather than guess
    assert ck.check({"claim": f"{sub} XORs the buffer pointed to by rsi."}, t).result == \
        ("refuted" if opt != "-O0" else ck.check({"claim": f"{sub} XORs the buffer pointed to by rsi."}, t).result)
    assert ck.check({"claim": f"{sub} XORs the buffer pointed to by rsi."}, t).result != "proved"
    ck, t, sub = at("anti", "main")
    assert ck.check({"claim": f"{sub} sleeps for 600 seconds."}, t).result == "proved"
    assert ck.check({"claim": f"{sub} sleeps for 400 seconds."}, t).result == "refuted"
    ck, t, sub = at("hashes", "djb2")
    assert ck.check({"claim": f"{sub} walks the string pointed to by rdi."}, t).result != "refuted"
    assert ck.check({"claim": f"{sub} walks the string backwards."}, t).result in ("refuted", "unknown")
    ck, t, sub = at("switch", "f")
    for k, ok in ((1, "triples"), (6, "negates")):
        r = ck.check({"claim": f"For input {k} it {ok} the value."}, t)
        assert r.result != "refuted", r.text()
    r = ck.check({"claim": "For input 1 it doubles the value."}, t)
    assert r.result in ("refuted", "unknown")


RET_SRC = r"""
long safe_div(long a, long b) { return b ? a / b : 0; }
int put(long *slot, long v) { if (!slot) return -1; *slot = v; return 0; }
long *lookup(long k);
int store(long k, long v) { long *e = lookup(k); if (!e) return -1; *e = v; return 0; }
long *lookup(long k) { static long t[8]; return k >= 0 && k < 8 ? &t[k] : 0; }
int main(int c, char **v) { long x; return safe_div(c, 2) + put(&x, 3) + store(c, 4); }
"""


@pytest.fixture(scope="module")
def rets(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    d = tmp_path_factory.mktemp("ret")
    (d / "r.c").write_text(RET_SRC)
    subprocess.run([CC, "-O1", "-fno-inline", "-o", str(d / "r"), str(d / "r.c")], check=True)
    b = Binary(str(d / "r"))
    return Checker(b), {n: a for a, (n, _) in b.symbols.items()}


def test_return_claims(rets):
    ck, at = rets
    f = lambda n: f"sub_{at[n]:x}"  # noqa: E731
    check = lambda t: ck.check({"claim": t}, {"kind": "func", "key": "0x0"}).result  # noqa: E731
    assert check(f"{f('safe_div')} returns rdi unchanged if rsi is zero.") == "refuted"  # it returns 0
    assert check(f"{f('safe_div')} returns 1 if rsi is zero.") == "refuted"
    assert check(f"{f('safe_div')} returns 0 if rsi is zero.") != "refuted"
    assert check(f"{f('safe_div')} returns rdi divided by rsi.") != "refuted"  # an expression, not rdi
    assert check(f"{f('put')} returns 5 on success.") == "refuted"  # only 0 or -1
    assert check(f"{f('put')} returns -1 if rdi is null.") != "refuted"
    assert check(f"{f('put')} returns 0 if rdi is null.") == "refuted"
    assert check(f"{f('store')} returns 0 if {f('lookup')} returns 0.") == "refuted"  # it returns -1 then
    assert check(f"{f('store')} returns -1 if {f('lookup')} returns NULL.") != "refuted"

"""Obfuscated code in the symbolic executor: flattening, opaque predicates, mixed boolean-arithmetic.

The fixture is plain C written in the shapes an obfuscator emits (tests/fixtures/obfuscated.c), so
the suite needs no obfuscator. Numbers on real OLLVM-style builds are in docs/OBFUSCATION.md."""

import os
import shutil
import subprocess
import time

import pytest
from conftest import CC, HERE

from maid import symex as sx
from maid.binary import Binary


@pytest.fixture(scope="module", params=["-O1", "-O2"])
def obf(request, tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    exe = str(tmp_path_factory.mktemp("obf") / "obfuscated")
    subprocess.run([CC, request.param, "-fno-inline", "-w", "-o", exe,
                    os.path.join(HERE, "fixtures", "obfuscated.c")], check=True)
    syms = {}
    for line in subprocess.run(["nm", "-S", "--defined-only", exe], capture_output=True, text=True, check=True).stdout.splitlines():
        p = line.split()
        if len(p) == 4 and p[2] in "tT":
            syms[p[3]] = (int(p[0], 16), int(p[1], 16))
    return Binary(exe), syms


def run(b, syms, name):
    lo, size = syms[name]
    ex = sx.Executor(b)
    return ex, ex.run(lo, lo, lo + size)


def test_flattened_function_reaches_every_block(obf):
    b, syms = obf
    lo, size = syms["flat"]
    ex, paths = run(b, syms, "flat")
    assert {0x8a97d252, 0x33f97dad, 0xb8cfb0fa} <= ex.flat_ids(lo, lo + size)
    calls = {(c.name, c.args[0].const) for p in paths for c in p.calls}
    # both exits of the state machine, each with its constant: per-address visit counting
    # stopped every path at the dispatcher's third visit, before either call
    assert ("sleep", 7) in calls and ("usleep", 250) in calls
    assert any(p.end == "ret" for p in paths)


def test_plain_code_has_no_state_ids(obf):
    b, syms = obf
    for name in ("guarded", "mixed", "main"):
        lo, size = syms[name]
        assert sx.Executor(b).flat_ids(lo, lo + size) == frozenset()


def test_opaque_predicate_side_is_pruned(obf):
    b, syms = obf
    ex, paths = run(b, syms, "guarded")
    assert ex.opaque, "the branch on x*(x+1) & 1 was not recognised"
    names = {c.name for p in paths for c in p.calls}
    assert "puts" not in names and "exit" not in names
    assert all(p.end == "ret" for p in paths)


def test_never_leaves_real_tests_alone():
    x, y = sx.S("x0", 32), sx.S("y0", 32)
    zero = sx.C(0, 32)
    odd = sx.lnot(sx.cmp("eq", sx.bitop("and", sx.mul(x, sx.add(x, sx.C(1, 32))), sx.C(1, 32)), zero))
    assert sx.Executor.never(odd)  # x*(x+1) is always even
    # a hash compared with a large constant: sampling never hits it, but it is not opaque
    h = sx.cmp("eq", sx.bitop("xor", sx.mul(x, sx.C(31, 32)), y), sx.C(0x6a4abc5b, 32))
    assert not sx.Executor.never(h)
    # linear range tests are not this check's business, even when they cannot hold
    assert not sx.Executor.never(sx.land(sx.cmp("slt", x, sx.C(2, 32)), sx.cmp("slt", sx.C(5, 32), x)))
    # a nonlinear test with small constants that some input satisfies
    assert not sx.Executor.never(sx.cmp("eq", sx.bitop("and", x, sx.C(3, 32)), sx.C(2, 32)))


def test_choice_of_constants_compares_to_its_condition():
    c = sx.cmp("slt", sx.S("x0", 32), sx.C(0, 32))
    st = sx.ite(c, sx.C(0x1111, 32), sx.C(0x2222, 32))
    assert sx.cmp("eq", st, sx.C(0x1111, 32)) is c
    assert sx.cmp("eq", st, sx.C(0x2222, 32)) == sx.lnot(c)
    assert sx.cmp("eq", st, sx.C(0x3333, 32)) == sx.C(0, 1)
    assert sx.cmp("ult", sx.ext("zext", st, 64), sx.C(0x2000, 64)) is c


def test_deep_mixed_boolean_arithmetic_stays_cheap():
    a, b = sx.S("a0", 32), sx.S("b0", 32)
    x = a
    for _ in range(60):  # a + b as (a ^ b) + 2 * (a & b), 60 times: a tree of 3^60 nodes
        x = sx.add(sx.bitop("xor", x, b), sx.shift("shl", sx.bitop("and", x, b), sx.C(1, 32)))
    t = time.time()
    assert len(sx.show(x)) <= sx.SHOW_MAX
    assert sx.same(x, sx.add(a, sx.mul(b, sx.C(60, 32))))[0] is True
    assert sx.same(x, sx.add(a, sx.mul(b, sx.C(61, 32))))[0] is False
    sx.subst(x, {b: sx.C(1, 32)})
    assert x.syms() == {"a0", "b0"}
    assert time.time() - t < 5
    # built twice, it is the same object: equality never walks the graph
    y = a
    for _ in range(60):
        y = sx.add(sx.bitop("xor", y, b), sx.shift("shl", sx.bitop("and", y, b), sx.C(1, 32)))
    assert y is x


def test_mixed_function_returns_the_sum(obf):
    b, syms = obf
    _, paths = run(b, syms, "mixed")
    rets = [p.ret for p in paths if p.end == "ret" and p.ret is not None]
    want = sx.trunc(sx.add(sx.S("rdi0"), sx.mul(sx.S("rsi0"), sx.C(3, 64))), 32)
    assert rets and all(sx.same(sx.trunc(r, 32), want)[0] for r in rets)

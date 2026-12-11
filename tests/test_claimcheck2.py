"""claimcheck2.py's shapes: what a call receives, a value returned by a function that returns none, the
bytes at a "string" address, the strings a compare call gets. A true claim must never be refuted."""

import os
import shutil
import subprocess

import pytest
from conftest import CC, HERE

from maid.binary import Binary
from maid.claimcheck import Checker

FIX = os.path.join(HERE, "fixtures")
BUILDS = [(cc, o) for cc in (CC, "clang") for o in ("-O0", "-O1", "-O2", "-Os")]


def _syms(exe):
    out = {}
    for line in subprocess.run(["nm", "--defined-only", exe], capture_output=True, text=True,
                               check=True).stdout.splitlines():
        p = line.split()
        if len(p) == 3:
            out[p[2]] = int(p[0], 16)
    return out


@pytest.fixture(scope="module", params=BUILDS, ids=lambda b: f"{b[0]}{b[1]}")
def build(request, tmp_path_factory):
    cc, opt = request.param
    if shutil.which(cc) is None:
        pytest.skip(f"{cc} not available")
    exe = str(tmp_path_factory.mktemp("args") / "args")
    subprocess.run([cc, opt, "-fno-inline", "-w", "-o", exe, os.path.join(FIX, "args.c")], check=True)
    b = Binary(exe)
    s = _syms(exe)
    ro = next(x for x in b.sections if x.name == ".rodata")
    raw = b.read(ro.addr, ro.size)
    s["fmt"] = ro.addr + raw.index(b"%ld\n\0")
    return b, Checker(b), s, (cc, opt)


def _c(build, fn, text):
    b, ck, s, _ = build
    text = text.format(**{k: f"sub_{v:x}" if k != "table" and k != "fmt" else f"{v:#x}" for k, v in s.items()
                          if k.isidentifier()})
    return ck.check({"claim": text, "kind": "behavior"}, {"kind": "func", "lo": s[fn]}), text


TRUE = [
    ("setter", "{setter} calls {put} with the second argument set to 1."),
    ("getter", "{getter} calls {put} with the second argument set to 0."),
    ("chain", "{chain} calls {weigh}, passing 3 as the first argument and rdi as the second argument."),
    ("chain", "{chain} calls {weigh} with the input (rdi) as the second argument."),
    ("relay", "{relay} calls printf with a format string at {fmt} and the result of {weigh} as the argument."),
    ("relay", "{relay} calls {weigh} with rdi as the first argument and rsi as the second argument."),
    ("lookup", "{lookup} calls {pick} with the address {table} as the first argument and 4 as the second argument."),
    ("command", 'It uses strncmp to compare the input against "sum" (length 3) and "quit" (length 4).'),
    ("relay", "{relay} prints the string at {fmt}."),
    ("area", "{area} returns the product of the two values."),
    ("find", "{find} returns the pointer strchr finds."),
    ("pick", "{pick} returns the byte at that index."),
    ("weigh", "{weigh} returns the sum."),
    ("setter", "{setter} returns the result of {put}."),
    ("thrice", "{weigh} is called three times from {thrice}."),
    ("thrice", "{thrice} calls {weigh} three times."),
    ("spin", "{spin} loops 32 times over the input bytes."),
    ("readin", "{readin} reads up to 300 bytes with read."),
    ("dupe", "{dupe} allocates 40 bytes with malloc and copies at most 39 bytes with strncpy."),
    ("dupe", "{dupe} allocates a buffer via malloc."),
    ("drop", "{drop} frees the buffer via free."),
    ("is_big", "{is_big} returns 1 if x is greater than 1000."),
    ("is_big", "{is_big} returns 0 when the input is small."),
    ("half", "{half} reads the value at [rdi+8], a pointer to the structure in rdi."),
    ("weigh", "{weigh} adds rsi to the value in rdi multiplied by 7 and returns it."),
    ("relay", "{relay} adds nothing and returns the result of {weigh}."),
    ("fill", "{fill} stores rsi into [rdi], increments the counter at [rdi+0x10] and sets [rdi+0x14] to 0x78."),
    ("setup", "{setup} calls {fill}, which sets the key at offset 0 of the structure in rdi to 9."),
    ("setup", "{setup} writes 9 to [rdi]."),
    ("swap2", "{swap2} calls {weigh} with rsi in rdi and rdi in rsi."),
    ("viastack", "{viastack} calls {fill} with a stack buffer as the first argument and 5 in rsi."),
    ("relay", "{relay} prints the result of {weigh} with printf."),
]
FALSE = [
    ("setter", "{setter} calls {put} with the second argument set to 0."),
    ("chain", "{chain} calls {weigh}, passing rdi as the first argument."),
    ("scramble", "{scramble} XORs each byte and returns the modified buffer."),
    ("bump", "{bump} increments the counter and returns the new count."),
    ("lookup", "{lookup} loads the string at {table}."),
    ("command", 'It uses strncmp to compare the input against "set" (length 3).'),
    ("command", 'It uses strncmp to compare the input against "sum" (length 4).'),
    ("thrice", "{weigh} is called twice from {thrice}."),
    ("spin", "{spin} loops 100 times over the input bytes."),
    ("readin", "{readin} reads up to 256 bytes with read."),
    ("drop", "{drop} allocates the buffer via free."),
    ("dupe", "{dupe} frees the buffer via malloc."),
    ("is_big", "{is_big} returns -1 if x is small."),
    ("fill", "{fill} sets [rdi+0x14] to 0x55."),
    ("fill", "{fill} writes 0 to [rdi+0x20]."),
    ("setup", "{setup} writes 7 to [rdi]."),
    ("swap2", "{swap2} calls {weigh} with rdi in rdi and rsi in rsi."),
    ("viastack", "{viastack} calls {fill} with 6 in rsi."),
    ("lookup", "{lookup} prints the result of {scramble}."),
]


@pytest.mark.parametrize("fn,text", TRUE)
def test_true_claims_are_never_refuted(build, fn, text):
    res, t = _c(build, fn, text)
    assert res.result != "refuted", (build[3], t, res.text())


@pytest.mark.parametrize("fn,text", FALSE)
def test_false_claims_are_never_proved(build, fn, text):
    res, t = _c(build, fn, text)
    assert res.result != "proved", (build[3], t, res.text())


@pytest.mark.parametrize("fn,text", FALSE)
def test_false_claims_are_refuted_at_O1(build, fn, text):
    if build[3][1] != "-O1":
        pytest.skip("checked at -O1; other builds may inline or tail-call the call a claim names")
    res, t = _c(build, fn, text)
    assert res.result == "refuted", (build[3], t, res.text())


def test_combo_bank_claims():
    """Claims from the graded combo banks (docs/ACCURACY.md) whose part these shapes read."""
    b = Binary(os.path.join(HERE, "..", "bench", "accuracy", "combo.strip"))
    ck = Checker(b)
    cases = [
        (0x18f7, "sub_18f7 calls sub_18ea at 0x190a, passing the input pointer (rdi) as the first argument (rsi).",
         "refuted"),
        (0x14d3, "sub_14d3 calls printf@plt at 0x153a with the address 0x2120 and the result of sub_14a0 as "
                 "arguments.", "refuted"),
        (0x14d3, "sub_14d3 calls printf@plt at 0x153a, printing a formatted string from address 0x2120 with the "
                 "result of sub_14ac as the argument.", "not refuted"),
        (0x1a93, "sub_1a93 loads the address of a string literal at 0x22c8 into rdi.", "refuted"),
        (0x1a93, "sub_1a93 calls sub_19cf at 0x1a9e, passing the address 0x22c8 as its first argument (rdi).",
         "proved"),
        (0x1339, "sub_1339 XORs the buffer in place and returns the modified buffer address.", "refuted"),
        (0x14ac, "sub_14ac walks the list and returns the total.", "not refuted"),
    ]
    for lo, text, want in cases:
        r = ck.check({"claim": text, "kind": "behavior"}, {"kind": "func", "lo": lo}).result
        assert (r != "refuted") if want == "not refuted" else r == want, (text, r)

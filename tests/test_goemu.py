"""The confined interpreter on Go programs (emulate.py, emufast.py): a stand-in goroutine for the
stack checks, the runtime's allocator and memory primitives computed in Python, rcr/rcl and SSE2
doubles, and the compiled fast path checked against the plain one. The Go fixture is built here
from source in this file and read statically; nothing is run."""

import os
import random
import re
import shutil
import subprocess

import iced_x86 as ix
import pytest

from maid import emulate
from maid.binary import Section, open_binary
from maid.db import connect, set_meta
from maid.evidence import EvidenceStore
from maid.inventory import function_at
from maid.tools import Tools

GO = shutil.which("go")
SECRETS = [("https://c2.example.test/api/v1", 0x26D5D), ("Mozilla/5.0 (maid test)", 0x444DC)]

# A literal decoder in the style of Go obfuscators: the key stream divides by a constant (which the
# compiler turns into a multiply and a rotate through carry), the output comes from make and copy
# (runtime.mallocgc, runtime.memmove), and one step goes through float64 (x87 helpers on 386, SSE2
# on x86-64). The plaintext is never in the binary: main.go holds the encoded bytes.
SOURCE = '''package main

import "os"

//go:noinline
func unhide(data []byte, seed uint32) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	k := seed
	for i := range out {
		k = k*1103515245 + 12345
		q := k / 19
		f := float64(q%%251) * 1.0
		out[i] ^= byte(uint32(f)) ^ byte(k>>16)
	}
	return out
}

func main() {
	a := unhide([]byte{%s}, %#x)
	b := unhide([]byte{%s}, %#x)
	os.Stdout.Write(a)
	os.Stdout.Write(b)
}
'''


def encode(text: str, seed: int) -> bytes:
    out, k = bytearray(text.encode()), seed
    for i in range(len(out)):
        k = (k * 1103515245 + 12345) & 0xFFFFFFFF
        out[i] ^= int(float((k // 19) % 251)) & 0xFF ^ (k >> 16) & 0xFF
    return bytes(out)


@pytest.fixture(scope="module")
def gobuild(tmp_path_factory):
    root = tmp_path_factory.mktemp("gostr")
    (root / "go.mod").write_text("module example.com/strdec\ngo 1.21\n")
    args = []
    for text, seed in SECRETS:
        args += [", ".join(f"{b:#x}" for b in encode(text, seed)), seed]
    (root / "main.go").write_text(SOURCE % tuple(args))
    built = {}

    def build(goos, goarch):
        if (goos, goarch) not in built:
            exe = str(root / f"strdec_{goos}_{goarch}")
            env = dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED="0", GOFLAGS="-mod=mod",
                       GOCACHE=str(root / "cache"), GOPATH=str(root / "gopath"))
            subprocess.run([GO, "build", "-ldflags=-s -w", "-o", exe, "."], cwd=root, env=env, check=True)
            built[goos, goarch] = exe
        return built[goos, goarch]
    return build


@pytest.mark.skipif(GO is None, reason="go toolchain not available")
@pytest.mark.parametrize("goos, goarch", [("windows", "386"), ("linux", "386"), ("windows", "amd64"),
                                          ("linux", "amd64")])
def test_go_string_decoder_runs_from_each_call_site(gobuild, goos, goarch):
    b = open_binary(gobuild(goos, goarch))
    lo = next(a for a, (n, _) in b.symbols.items() if n == "main.unhide")
    if goarch == "386":  # what the Lumma loader's decoder needed: the TLS read, rcr and the x87 helper
        text = "\n".join(i.text for i in b.decode(lo, lo + b.symbols[lo][1]))
        assert re.search(r"(fs|gs):\[", text) and "rcr " in text and "float64touint32" in str(
            [b.symbols.get(i.target, ("",))[0] for i in b.decode(lo, lo + b.symbols[lo][1]) if i.flow == "call"])
    got = []
    for why, start, stop in emulate.plan(b, function_at(b, lo)):
        r = emulate.run_from(b, start, stop)
        assert r.reached, (why, r.reason)
        got += [d for _, d in r.heap]
    assert got == [t.encode() for t, _ in SECRETS]


@pytest.mark.skipif(GO is None, reason="go toolchain not available")
def test_decode_emulate_reports_what_go_allocated(gobuild, tmp_path):
    b = open_binary(gobuild("windows", "386"))
    lo = next(a for a, (n, _) in b.symbols.items() if n == "main.unhide")
    con = connect(str(tmp_path / "g.db"))
    set_meta(con, "emulate", "on")
    t = Tools(b, EvidenceStore(con, b.sha256))
    text = t.store.get(t.decode_emulate(lo))["text"]
    assert "Go: a stand-in goroutine (g)" in text
    assert re.search(r'run 1 wrote 0x[0-9a-f]+-0x[0-9a-f]+ \(30 bytes\) in memory the run allocated: '
                     r'"https://c2\.example\.test/api/v1"', text), text
    from maid.heuristic import (
        HeuristicModel,  # the claim cites the run and the line it wrote
    )

    recs = [t.store.get(t.decode_emulate(lo))] + [t.store.get(e) for e in t.disasm_range(lo, lo + 0x40)]
    claims = HeuristicModel._anti("main.unhide", recs)
    assert any('writes the text "https://c2.example.test/api/v1"' in c["claim"] for c in claims), claims


class Flat:
    """A made-up image: code at 0x1000, data at 0x2000."""

    def __init__(self, code: bytes, bitness: int = 64):
        self.bitness = bitness
        self.blob = code.ljust(0x1000, b"\xcc") + bytes(0x100)
        self.sections = [Section(".text", 0x1000, 0x1000, 0, "AX", True, False),
                         Section(".data", 0x2000, 0x100, 0x1000, "WA", False, False)]

    def section_for(self, a):
        return next((s for s in self.sections if s.contains(a)), None)

    def read(self, a, n):
        s = self.section_for(a)
        return self.blob[s.offset + a - s.addr:s.offset + min(a + n, s.end) - s.addr] if s else b""

    def plt_names(self):
        return {}

    is_stub_section = staticmethod(lambda s: False)


def _run(code_hex: str, bitness: int = 32):
    m = emulate.Machine(Flat(bytes.fromhex(code_hex), bitness))
    r = m.run(0x1000, 0x1000 + len(bytes.fromhex(code_hex)))
    assert r.reached, r.reason
    return m


@pytest.mark.parametrize("code, eax, cf, of", [
    ("b802000000f9d1d8", 0x80000001, 0, 1),  # mov eax,2; stc; rcr eax,1
    ("b801000000f8d1d8", 0x00000000, 1, 0),  # mov eax,1; clc; rcr eax,1
    ("b800000080f9d1d0", 0x00000001, 1, 1),  # mov eax,0x80000000; stc; rcl eax,1: CF out, OF = msb ^ CF
    ("b8f0000000f9c0d804", 0x0000001F, 0, 0),  # mov eax,0xf0; stc; rcr al,4: (CF:al) rotated, the rest kept
])
def test_rotate_through_carry(code, eax, cf, of):
    m = _run(code)
    assert (m.get_reg(ix.Register.EAX), m.flags["cf"]) == (eax, cf)
    if code.endswith(("d1d8", "d1d0")):  # OF is defined for one-bit rotates
        assert m.flags["of"] == of


def test_sse2_doubles():
    # mov eax,7; cvtsi2sd xmm0,eax; mulsd xmm0,xmm0; cvttsd2si ecx,xmm0; mov edx,3; cvtsi2sd xmm1,edx;
    # divsd xmm0,xmm1 (49/3); cvttsd2si ebx,xmm0 (16, toward zero); ucomisd xmm0,xmm1 (above: CF=ZF=0)
    m = _run("b807000000f20f2ac0f20f59c0f20f2cc8ba03000000f20f2acaf20f5ec1f20f2cd8660f2ec1")
    assert (m.get_reg(ix.Register.ECX), m.get_reg(ix.Register.EBX)) == (49, 16)
    assert (m.flags["cf"], m.flags["zf"]) == (0, 0)


def test_fs_reads_give_zero_outside_go():
    m = _run("64a114000000")  # mov eax, fs:[0x14]: not a Go program, the thread block reads as 0
    assert m.get_reg(ix.Register.EAX) == 0


def _random_program(rng: random.Random, bitness: int) -> bytes:
    """Straight-line code over the instructions emufast compiles, with memory on the fake stack."""
    R = ix.Register
    regs = [R.EAX, R.ECX, R.EDX, R.EBX, R.ESI, R.EDI]
    sp = R.RSP if bitness == 64 else R.ESP
    out = []
    for r in regs:
        out.append(ix.Instruction.create_reg_u32(ix.Code.MOV_R32_IMM32, r, rng.getrandbits(32)))
    for _ in range(300):
        a, b = rng.choice(regs), rng.choice(regs)
        mem = ix.MemoryOperand(sp, displ=rng.randrange(0, 64, 4), displ_size=1)
        k = rng.randrange(14)
        if k == 0:
            out.append(ix.Instruction.create_reg_reg(rng.choice(
                [ix.Code.ADD_R32_RM32, ix.Code.SUB_R32_RM32, ix.Code.XOR_R32_RM32, ix.Code.AND_R32_RM32,
                 ix.Code.OR_R32_RM32, ix.Code.CMP_R32_RM32, ix.Code.ADC_R32_RM32, ix.Code.SBB_R32_RM32]), a, b))
        elif k == 1:
            out.append(ix.Instruction.create_reg_u32(rng.choice(
                [ix.Code.SHL_RM32_IMM8, ix.Code.SHR_RM32_IMM8, ix.Code.SAR_RM32_IMM8, ix.Code.ROL_RM32_IMM8,
                 ix.Code.ROR_RM32_IMM8, ix.Code.RCR_RM32_IMM8, ix.Code.RCL_RM32_IMM8]), a, rng.randrange(32)))
        elif k == 2:
            out.append(ix.Instruction.create_reg_reg_u32(ix.Code.IMUL_R32_RM32_IMM32, a, b, rng.getrandbits(31)))
        elif k == 3:
            out.append(ix.Instruction.create_reg_reg(ix.Code.IMUL_R32_RM32, a, b))
        elif k == 4:
            out.append(ix.Instruction.create_mem_reg(ix.Code.MOV_RM32_R32, mem, a))
        elif k == 5:
            out.append(ix.Instruction.create_reg_mem(ix.Code.MOV_R32_RM32, a, mem))
        elif k == 6:
            out.append(ix.Instruction.create_reg_mem(ix.Code.MOVZX_R32_RM8, a, mem))
        elif k == 7:
            out.append(ix.Instruction.create_reg_mem(ix.Code.MOVSX_R32_RM16, a, mem))
        elif k == 8:
            out.append(ix.Instruction.create_mem_reg(ix.Code.XOR_RM32_R32, mem, a))
        elif k == 9:
            out.append(ix.Instruction.create_reg_reg(ix.Code.XCHG_RM32_R32, a, b))
        elif k == 10:
            out.append(ix.Instruction.create_reg(rng.choice([ix.Code.INC_RM32, ix.Code.DEC_RM32]), a))
        elif k == 11:
            out.append(ix.Instruction.create_reg_mem(ix.Code.LEA_R32_M, a, ix.MemoryOperand(
                b, rng.choice(regs), rng.choice([1, 2, 4, 8]), rng.getrandbits(16), 4)))
        elif k == 12:
            out.append(ix.Instruction.create_mem_reg(ix.Code.MOV_RM8_R8, mem, rng.choice([R.AL, R.CL, R.AH, R.BH])))
        else:
            out.append(ix.Instruction.create_reg_reg(ix.Code.SHL_RM32_CL, a, R.CL))
    enc = ix.BlockEncoder(bitness)
    enc.add_many(out)
    return enc.encode(0x1000)


@pytest.mark.parametrize("seed", range(6))
@pytest.mark.parametrize("bitness", [32, 64])
def test_compiled_steps_match_the_plain_interpreter(seed, bitness):
    code = _random_program(random.Random(seed), bitness)
    state = []
    for fast in (False, True):
        m = emulate.Machine(Flat(code, bitness), fast=fast)
        r = m.run(0x1000, 0x1000 + len(code))
        assert r.reached, r.reason
        state.append((dict(m.regs), dict(m.flags), r.stack, r.writes))
    assert state[0] == state[1]

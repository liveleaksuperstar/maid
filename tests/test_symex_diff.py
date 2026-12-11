"""The symbolic executor against the concrete interpreter, on random straight-line code.

symex.py turns each instruction into expressions over the inputs; emulate.py computes the same
instructions on numbers. Neither was checked against anything but itself (emufast.py is compared
with emulate.py, which shares its reading of each instruction). Here the same code runs through
both: every register the symbolic run knows must, evaluated on the concrete run's inputs, give the
concrete run's value. The first run of this test found a fault in the interpreter (a 32-bit shift
by a count of 0 left the register's upper half), fixed in emulate.py and emufast.py.
"""

import random

import iced_x86 as ix
import pytest

from maid import emulate
from maid import symex as sx
from maid.binary import Section

R, C, I = ix.Register, ix.Code, ix.Instruction
R64 = [R.RAX, R.RCX, R.RDX, R.RBX, R.RSI, R.RDI]
R32 = [R.EAX, R.ECX, R.EDX, R.EBX, R.ESI, R.EDI]
R16 = [R.AX, R.CX, R.DX, R.BX, R.SI, R.DI]
R8 = [R.AL, R.CL, R.DL, R.BL]
NAMES = ["rax", "rcx", "rdx", "rbx", "rsi", "rdi"]
SETCC = [C.SETE_RM8, C.SETNE_RM8, C.SETB_RM8, C.SETAE_RM8, C.SETBE_RM8, C.SETA_RM8, C.SETL_RM8, C.SETGE_RM8,
         C.SETLE_RM8, C.SETG_RM8, C.SETS_RM8, C.SETNS_RM8]
CMOV32 = [C.CMOVE_R32_RM32, C.CMOVNE_R32_RM32, C.CMOVB_R32_RM32, C.CMOVA_R32_RM32, C.CMOVL_R32_RM32,
          C.CMOVG_R32_RM32, C.CMOVBE_R32_RM32, C.CMOVGE_R32_RM32]
CMOV64 = [C.CMOVLE_R64_RM64, C.CMOVAE_R64_RM64, C.CMOVS_R64_RM64, C.CMOVNE_R64_RM64]


class Flat:
    """A made-up image: code at 0x1000, data at 0x2000."""
    format = "elf"

    def __init__(self, code: bytes):
        self.bitness = 64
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

    def jump_tables(self):
        return {}

    def in_code(self, a):
        return 0x1000 <= a < 0x2000

    is_stub_section = staticmethod(lambda s: False)


def program(rng: random.Random, n: int = 40) -> bytes:
    """Straight-line code: arithmetic and logic at 32 and 64 bits, shifts by constants and by cl,
    lea, extensions, sub-register writes, compares read back through setcc and cmov, and stack
    slots that are read only after a full-width store."""
    out, written = [], []
    for _ in range(n):
        i, j, k = rng.randrange(6), rng.randrange(6), rng.randrange(26)
        slot = -rng.randrange(8, 72, 8)
        if k == 0:
            out.append(I.create_reg_reg(rng.choice([C.ADD_R32_RM32, C.SUB_R32_RM32, C.XOR_R32_RM32, C.AND_R32_RM32,
                                                    C.OR_R32_RM32]), R32[i], R32[j]))
        elif k == 1:
            out.append(I.create_reg_reg(rng.choice([C.ADD_R64_RM64, C.SUB_R64_RM64, C.XOR_R64_RM64, C.AND_R64_RM64,
                                                    C.OR_R64_RM64]), R64[i], R64[j]))
        elif k == 2:
            out.append(I.create_reg_u32(rng.choice([C.SHL_RM32_IMM8, C.SHR_RM32_IMM8, C.SAR_RM32_IMM8]), R32[i],
                                        rng.randrange(0, 32)))
        elif k == 3:
            out.append(I.create_reg_u32(rng.choice([C.SHL_RM64_IMM8, C.SHR_RM64_IMM8, C.SAR_RM64_IMM8]), R64[i],
                                        rng.randrange(0, 64)))
        elif k == 4:
            out.append(I.create_reg_reg_u32(C.IMUL_R32_RM32_IMM32, R32[i], R32[j], rng.getrandbits(16)))
        elif k == 5:
            out.append(I.create_reg_reg(C.IMUL_R64_RM64, R64[i], R64[j]) if rng.random() < 0.5 else
                       I.create_reg_reg(C.IMUL_R32_RM32, R32[i], R32[j]))
        elif k == 6:
            out.append(I.create_reg_mem(C.LEA_R64_M, R64[i],
                                        ix.MemoryOperand(R64[j], R64[rng.randrange(6)], rng.choice([1, 2, 4, 8]),
                                                         displ=rng.getrandbits(12), displ_size=1)))
        elif k == 7:
            out.append(I.create_reg_mem(C.LEA_R32_M, R32[i], ix.MemoryOperand(
                R64[j], R64[rng.randrange(6)], rng.choice([1, 2, 4, 8]), displ=rng.getrandbits(12), displ_size=1)))
        elif k == 8:
            out.append(I.create_reg_reg(C.MOVZX_R32_RM8, R32[i], R8[rng.randrange(4)]))
        elif k == 9:
            out.append(I.create_reg_reg(C.MOVSX_R64_RM8, R64[i], R8[rng.randrange(4)]))
        elif k == 10:
            out.append(I.create_reg_reg(C.MOVSXD_R64_RM32, R64[i], R32[j]))
        elif k == 11:
            out.append(I.create_reg(rng.choice([C.NOT_RM64, C.NEG_RM64, C.INC_RM64, C.DEC_RM64]), R64[i]))
        elif k == 12:
            out.append(I.create_reg(rng.choice([C.NOT_RM32, C.NEG_RM32, C.INC_RM32, C.DEC_RM32]), R32[i]))
        elif k == 13:
            out.append(I.create_reg_reg(C.CMP_R64_RM64, R64[i], R64[j]))
            out.append(I.create_reg(rng.choice(SETCC), R8[rng.randrange(4)]))
        elif k == 14:
            out.append(I.create_reg_reg(C.CMP_R32_RM32, R32[i], R32[j]))
            a, b = rng.randrange(6), rng.randrange(6)
            if rng.random() < 0.7:
                out.append(I.create_reg_reg(rng.choice(CMOV32), R32[a], R32[b]))
            else:
                out.append(I.create_reg_reg(rng.choice(CMOV64), R64[a], R64[b]))
        elif k == 15:
            out.append(I.create_reg_reg(C.TEST_RM32_R32, R32[i], R32[j]) if rng.random() < 0.5 else
                       I.create_reg_reg(C.TEST_RM64_R64, R64[i], R64[j]))
            out.append(I.create_reg(rng.choice(SETCC), R8[rng.randrange(4)]))
        elif k == 16:
            out.append(I.create_mem_reg(C.MOV_RM64_R64, ix.MemoryOperand(R.RSP, displ=slot, displ_size=1), R64[i]))
            written.append(slot)
        elif k == 17 and written:
            mem = ix.MemoryOperand(R.RSP, displ=rng.choice(written), displ_size=1)
            out.append(I.create_reg_mem(C.MOV_R64_RM64, R64[i], mem))
        elif k == 18 and written:
            mem = ix.MemoryOperand(R.RSP, displ=rng.choice(written), displ_size=1)
            out.append(I.create_reg_mem(rng.choice([C.MOV_R32_RM32, C.ADD_R32_RM32, C.XOR_R32_RM32]), R32[i], mem))
        elif k == 19:
            out.append(I.create_reg_u64(C.MOV_R64_IMM64, R64[i], rng.getrandbits(64)))
        elif k == 20:
            out.append(I.create_reg_reg(rng.choice([C.SHL_RM32_CL, C.SHR_RM32_CL, C.SAR_RM32_CL]), R32[i], R.CL))
        elif k == 21:
            out.append(I.create_reg_reg(rng.choice([C.SHL_RM64_CL, C.SHR_RM64_CL, C.SAR_RM64_CL]), R64[i], R.CL))
        elif k == 22:
            out.append(I.create_reg_reg(C.MOV_R8_RM8, R8[rng.randrange(4)], R8[rng.randrange(4)]))
        elif k == 23:
            out.append(I.create_reg_reg(C.MOV_R16_RM16, R16[i], R16[j]))
        elif k == 24:
            out.append(I.create_reg_i32(rng.choice([C.ADD_RM64_IMM32, C.SUB_RM64_IMM32, C.AND_RM64_IMM32,
                                                    C.XOR_RM64_IMM32]), R64[i], rng.randrange(-2**31, 2**31)))
        else:
            out.append(I.create_reg_reg(C.XCHG_RM64_R64, R64[i], R64[j]))
    enc = ix.BlockEncoder(64)
    enc.add_many(out)
    return enc.encode(0x1000)


def compare(seed: int) -> tuple[int, list]:
    """(registers compared, mismatches) for one random program on one random input."""
    rng = random.Random(seed)
    code = program(rng)
    image = Flat(code)
    init = {n: rng.choice([rng.getrandbits(64), rng.getrandbits(8), (1 << 63) + rng.getrandbits(8),
                           2**64 - 1 - rng.getrandbits(4), 0]) for n in NAMES}
    m = emulate.Machine(image, fast=bool(seed & 1))
    for n, r in zip(NAMES, R64):
        m.set_reg(r, init[n])
    end = 0x1000 + len(code)
    assert m.run(0x1000, end).reached
    paths = sx.Executor(image).run(0x1000, 0x1000, end, stop=lambda pc, n: pc == end)
    assert [p.end for p in paths] == ["stop"]
    env = sx.Env(0, {**{n + "0": v for n, v in init.items()}, "rsp0": m.sp0 - 8})  # the run pushed a return address
    checked, bad = 0, []
    for n, r in zip(NAMES, R64):
        x = paths[0].regs[n]
        if x.opaque:  # an instruction the symbolic run does not model: it says so, and claims nothing
            continue
        checked += 1
        if sx.ev(x, env) != m.get_reg(r):
            bad.append((n, hex(sx.ev(x, env)), hex(m.get_reg(r))))
    return checked, bad


@pytest.mark.parametrize("block", range(8))
def test_symbolic_values_match_the_interpreter(block):
    checked = 0
    for seed in range(block * 40, block * 40 + 40):
        n, bad = compare(seed)
        assert not bad, (seed, bad)
        checked += n
    assert checked >= 120  # most registers are known to the symbolic run: the test is not vacuous


def test_a_32_bit_shift_by_zero_clears_the_upper_half():
    code = bytes.fromhex("48b8f0debc9a78563412"  # mov rax, 0x123456789abcdef0
                         "31c9"                  # xor ecx, ecx
                         "d3e0")                 # shl eax, cl
    for fast in (False, True):
        m = emulate.Machine(Flat(code), fast=fast)
        assert m.run(0x1000, 0x1000 + len(code)).reached
        assert m.get_reg(R.RAX) == 0x9abcdef0

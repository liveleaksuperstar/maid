"""A confined x86 interpreter for decode loops: run a few hundred instructions of the sample's own
code in Python, on a copy of its bytes, to see what a decoder writes. Off unless the user allows it.

This is not a sandbox and nothing of the sample runs on the CPU. Each instruction is decoded by
iced-x86 (Rust) and its effect computed here, in Python, on a dictionary of registers and a
copy-on-write view of the file's bytes. What it cannot do, by construction:

- no system calls: syscall, sysenter, int, in, out, cpuid, rdtsc and every privileged
  instruction stop the run; there is no host API to reach, because none is implemented;
- no imports: a call into an import, a PLT stub or anything outside the file's code stops the
  run; indirect calls and jumps through memory stop it too;
- no host memory: reads and writes go to the file's sections and a 1 MiB fake stack, all of
  them Python bytearrays; any other address stops it. A read through fs or gs (the stack canary,
  the TEB) gives 0 and a write through them stops it;
- bounded: an instruction cap, a cap on bytes written, a call-depth cap and a wall-clock cap.

Instructions it does not model (most of SSE, x87, AVX) stop the run with their name, so a
result is either the exact effect of the instructions it ran or a stated stop. It is Python,
never a C emulator such as Unicorn (QEMU's C code would parse the sample's bytes: see
tests/test_memory_safety.py and docs/DECISIONS.md).

Registers the run did not set start at zero, so a result depends on where it starts: maid
starts at a call site with its argument set-up (decode_call) or at a function's entry.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

import iced_x86 as ix

PAGE = 4096
M = ix.Mnemonic
CC = ix.ConditionCode
_HIGH8 = {ix.Register.AH, ix.Register.CH, ix.Register.DH, ix.Register.BH}
_IMM = {getattr(ix.OpKind, n) for n in dir(ix.OpKind) if n.startswith("IMMEDIATE")}
_BRANCH = {ix.OpKind.NEAR_BRANCH16, ix.OpKind.NEAR_BRANCH32, ix.OpKind.NEAR_BRANCH64}
# instructions that would reach the OS, the hardware or the host: never modelled
FORBIDDEN = {M.SYSCALL, M.SYSENTER, M.SYSEXIT, M.SYSRET, M.INT, M.INT1, M.INT3, M.INTO, M.IN, M.OUT,
             M.INSB, M.INSW, M.INSD, M.OUTSB, M.OUTSW, M.OUTSD, M.CPUID, M.RDTSC, M.RDTSCP, M.HLT, M.UD2,
             M.IRET, M.IRETD, M.IRETQ, M.INVALID}


class Stop(Exception):
    """The run ended before the stop address, with the reason in words."""


@dataclass
class Limits:
    insns: int = 200_000
    write_bytes: int = 1 << 20
    depth: int = 3
    seconds: float = 5.0


@dataclass
class Result:
    start: int
    stop_at: int
    reason: str  # "reached <addr>" or why it stopped
    reached: bool
    executed: int
    writes: list[tuple[int, bytes]] = field(default_factory=list)  # changed bytes in the file's sections
    stack: list[tuple[int, bytes]] = field(default_factory=list)  # changed bytes on the fake stack


def _mask(bits: int) -> int:
    return (1 << bits) - 1


def _signed(v: int, bits: int) -> int:
    return v - (1 << bits) if v >> (bits - 1) & 1 else v


class Machine:
    def __init__(self, binary, limits: Limits | None = None):
        self.b = binary
        self.bits = binary.bitness
        self.word = self.bits // 8
        self.lim = limits or Limits()
        self.regs: dict[int, int] = {}
        self.flags = {"cf": 0, "zf": 0, "sf": 0, "of": 0, "pf": 0, "df": 0}
        self.pages: dict[int, bytearray] = {}  # copy-on-write pages
        self.dirty: dict[int, bytearray] = {}  # per page, 1 where this run wrote a byte
        self.written = 0
        self.stack_top = 0x7FFF_0000_0000 if self.bits == 64 else 0x7FF0_0000
        self.stack_lo = self.stack_top - (1 << 20)
        self.ret_sentinel = self.stack_top + 0x1000  # popped by the outermost ret: stop there
        self.sp_reg = ix.Register.RSP
        self.set_reg(ix.Register.RSP if self.bits == 64 else ix.Register.ESP, self.stack_top - 0x2000)
        self._decoded: dict[int, ix.Instruction] = {}
        self._code = [s for s in binary.sections if s.exec and not s.nobits]
        self._extern = set(getattr(binary, "plt_names", lambda: {})() or {})

    # ------------------------------------------------------------------ memory
    def _backing(self, addr: int) -> bytes | None:
        """The original 4 KiB page at addr: file bytes, zeros for .bss and the stack, None elsewhere."""
        base = addr - addr % PAGE
        if self.stack_lo <= base < self.stack_top:
            return bytes(PAGE)
        out = bytearray(PAGE)
        hit = False
        for s in self.b.sections:
            lo, hi = max(base, s.addr), min(base + PAGE, s.addr + s.size)
            if lo >= hi:
                continue
            hit = True
            if not s.nobits:
                chunk = self.b.read(lo, hi - lo)
                out[lo - base:lo - base + len(chunk)] = chunk
        return bytes(out) if hit else None

    def _mapped(self, addr: int) -> bool:
        return self.stack_lo <= addr < self.stack_top or self.b.section_for(addr) is not None

    def read(self, addr: int, n: int) -> bytes:
        out = bytearray()
        for a in range(addr, addr + n):
            if not self._mapped(a):
                raise Stop(f"read outside the file's sections at {a:#x}")
            p = self.pages.get(a // PAGE)
            if p is None:
                back = self._backing(a)
                if back is None:
                    raise Stop(f"read outside the file's sections at {a:#x}")
                p = self.pages[a // PAGE] = bytearray(back)
            out.append(p[a % PAGE])
        return bytes(out)

    def write(self, addr: int, data: bytes) -> None:
        for k, v in enumerate(data):
            a = addr + k
            if not self._mapped(a):
                raise Stop(f"write outside the file's sections at {a:#x}")
            p = self.pages.get(a // PAGE)
            if p is None:
                p = self.pages[a // PAGE] = bytearray(self._backing(a) or bytes(PAGE))
            d = self.dirty.setdefault(a // PAGE, bytearray(PAGE))
            if not d[a % PAGE]:
                d[a % PAGE] = 1
                self.written += 1
                if self.written > self.lim.write_bytes:
                    raise Stop(f"wrote more than {self.lim.write_bytes} bytes")
            p[a % PAGE] = v
            if self._decoded and self.b.section_for(a) is not None and self.b.section_for(a).exec:
                for pc in range(a - 14, a + 1):  # self-modifying code: decode the new bytes next time
                    self._decoded.pop(pc, None)

    def changed(self) -> tuple[list[tuple[int, bytes]], list[tuple[int, bytes]]]:
        """Runs of bytes this run wrote whose value differs from the file's: (sections, stack)."""
        secs, stack = [], []
        for pn in sorted(self.dirty):
            d, p = self.dirty[pn], self.pages[pn]
            back = self._backing(pn * PAGE) or bytes(PAGE)
            for i in range(PAGE):
                if d[i] and p[i] != back[i]:
                    a = pn * PAGE + i
                    dst = stack if self.stack_lo <= a < self.stack_top else secs
                    if dst and dst[-1][0] + len(dst[-1][1]) == a:
                        dst[-1] = (dst[-1][0], dst[-1][1] + bytes([p[i]]))
                    else:
                        dst.append((a, bytes([p[i]])))
        return secs, stack

    # ------------------------------------------------------------------ registers
    def get_reg(self, r: int) -> int:
        info = ix.RegisterInfo(r)
        v = self.regs.get(info.full_register, 0)
        if r in _HIGH8:
            return (v >> 8) & 0xFF
        return v & _mask(info.size * 8)

    def set_reg(self, r: int, v: int) -> None:
        info = ix.RegisterInfo(r)
        full, size = info.full_register, info.size
        old = self.regs.get(full, 0)
        if r in _HIGH8:
            self.regs[full] = (old & ~0xFF00) | ((v & 0xFF) << 8)
        elif size >= 4 and size <= 8:  # a 32-bit write clears the upper half, as the CPU does
            self.regs[full] = v & _mask(size * 8)
        else:
            m = _mask(size * 8)
            self.regs[full] = (old & ~m) | (v & m)

    @property
    def sp(self) -> int:
        return self.regs.get(ix.Register.RSP, 0) & _mask(self.bits)

    @sp.setter
    def sp(self, v: int) -> None:
        self.regs[ix.Register.RSP] = v & _mask(self.bits)

    def push(self, v: int) -> None:
        self.sp = self.sp - self.word
        self.write(self.sp, (v & _mask(self.bits)).to_bytes(self.word, "little"))

    def pop(self) -> int:
        v = int.from_bytes(self.read(self.sp, self.word), "little")
        self.sp = self.sp + self.word
        return v

    # ------------------------------------------------------------------ operands
    @staticmethod
    def _segment(ins) -> bool:
        return ins.memory_segment in (ix.Register.FS, ix.Register.GS)

    def addr_of(self, ins) -> int:
        if self._segment(ins):
            raise Stop(f"{'fs' if ins.memory_segment == ix.Register.FS else 'gs'}: segment address at {ins.ip:#x}")
        if ins.is_ip_rel_memory_operand:
            return ins.ip_rel_memory_address
        a = ins.memory_displacement
        if ins.memory_base != ix.Register.NONE:
            a += self.get_reg(ins.memory_base)
        if ins.memory_index != ix.Register.NONE:
            a += self.get_reg(ins.memory_index) * ins.memory_index_scale
        return a & _mask(self.bits)

    def width(self, ins, i: int) -> int:
        k = ins.op_kind(i)
        if k == ix.OpKind.REGISTER:
            return ix.RegisterInfo(ins.op_register(i)).size * 8
        if k == ix.OpKind.MEMORY:
            return ix.MemorySizeInfo(ins.memory_size).size * 8
        return 0

    def get(self, ins, i: int, bits: int) -> int:
        k = ins.op_kind(i)
        if k == ix.OpKind.REGISTER:
            return self.get_reg(ins.op_register(i))
        if k == ix.OpKind.MEMORY:
            if self._segment(ins):  # thread block (stack canary, TEB, PEB): a zeroed stand-in, never the host's
                return 0
            return int.from_bytes(self.read(self.addr_of(ins), bits // 8), "little")
        if k in _IMM:
            return ins.immediate(i) & _mask(bits)
        if k in _BRANCH:
            return ins.near_branch_target
        raise Stop(f"operand kind {k} of {ix_mnemonic(ins)}")

    def put(self, ins, i: int, v: int, bits: int) -> None:
        k = ins.op_kind(i)
        if k == ix.OpKind.REGISTER:
            self.set_reg(ins.op_register(i), v)
        elif k == ix.OpKind.MEMORY:
            if self._segment(ins):
                raise Stop(f"write through {'fs' if ins.memory_segment == ix.Register.FS else 'gs'} at {ins.ip:#x}: "
                           "the thread block is not modelled")
            self.write(self.addr_of(ins), (v & _mask(bits)).to_bytes(bits // 8, "little"))
        else:
            raise Stop(f"cannot write operand {i} of {ix_mnemonic(ins)}")

    # ------------------------------------------------------------------ flags
    def _szp(self, r: int, bits: int) -> None:
        r &= _mask(bits)
        self.flags["zf"] = int(r == 0)
        self.flags["sf"] = r >> (bits - 1) & 1
        self.flags["pf"] = int(bin(r & 0xFF).count("1") % 2 == 0)

    def _add(self, a: int, b: int, bits: int, carry: int = 0) -> int:
        r = a + b + carry
        self.flags["cf"] = int(r >> bits != 0)
        sa, sb, sr = a >> (bits - 1) & 1, b >> (bits - 1) & 1, r >> (bits - 1) & 1
        self.flags["of"] = int(sa == sb and sr != sa)
        self._szp(r, bits)
        return r & _mask(bits)

    def _sub(self, a: int, b: int, bits: int, borrow: int = 0) -> int:
        r = (a - b - borrow) & _mask(bits)
        self.flags["cf"] = int(a < b + borrow)
        sa, sb, sr = a >> (bits - 1) & 1, b >> (bits - 1) & 1, r >> (bits - 1) & 1
        self.flags["of"] = int(sa != sb and sr != sa)
        self._szp(r, bits)
        return r

    def _logic(self, r: int, bits: int) -> int:
        self.flags["cf"] = self.flags["of"] = 0
        self._szp(r, bits)
        return r & _mask(bits)

    def cond(self, cc) -> bool:
        f = self.flags
        return {
            CC.O: f["of"] == 1, CC.NO: f["of"] == 0, CC.B: f["cf"] == 1, CC.AE: f["cf"] == 0,
            CC.E: f["zf"] == 1, CC.NE: f["zf"] == 0, CC.BE: f["cf"] == 1 or f["zf"] == 1,
            CC.A: f["cf"] == 0 and f["zf"] == 0, CC.S: f["sf"] == 1, CC.NS: f["sf"] == 0,
            CC.P: f["pf"] == 1, CC.NP: f["pf"] == 0, CC.L: f["sf"] != f["of"], CC.GE: f["sf"] == f["of"],
            CC.LE: f["zf"] == 1 or f["sf"] != f["of"], CC.G: f["zf"] == 0 and f["sf"] == f["of"],
        }[cc]

    # ------------------------------------------------------------------ decoding
    def fetch(self, pc: int):
        ins = self._decoded.get(pc)
        if ins is None:
            sec = self.b.section_for(pc)
            if sec is None or not sec.exec:
                raise Stop(f"jumped outside the file's code to {pc:#x}")
            ins = next(iter(ix.Decoder(self.bits, self.read(pc, 15) if pc // PAGE in self.dirty
                                       else self.b.read(pc, 15), ip=pc)))
            if ins.code == ix.Code.INVALID:
                raise Stop(f"invalid instruction at {pc:#x}")
            self._decoded[pc] = ins
        return ins

    def _external(self, target: int) -> bool:
        sec = self.b.section_for(target)
        if sec is None or not sec.exec or target in self._extern:
            return True
        return sec.name.startswith((".plt", ".idata")) or self.b.is_stub_section(sec)

    # ------------------------------------------------------------------ the run
    def run(self, start: int, stop_at: int) -> Result:
        pc, n, depth, reason, reached = start, 0, 0, "", False
        deadline = time.monotonic() + self.lim.seconds
        try:
            if self.sp == self.stack_top - 0x2000:  # the outermost return lands here and ends the run
                self.push(self.ret_sentinel)
            while True:
                if pc == stop_at:
                    reached, reason = True, f"reached {stop_at:#x}"
                    break
                if pc == self.ret_sentinel:
                    raise Stop("returned from the function it started in")
                if n >= self.lim.insns:
                    raise Stop(f"ran {n} instructions without reaching {stop_at:#x}")
                if n % 4096 == 0 and time.monotonic() > deadline:
                    raise Stop(f"took longer than {self.lim.seconds:g} s")
                ins = self.fetch(pc)
                n += 1
                pc, depth = self.step(ins, depth)
        except Stop as e:
            reason = str(e)
        secs, stack = self.changed()
        return Result(start, stop_at, reason, reached, n, secs, stack)

    def step(self, ins, depth: int) -> tuple[int, int]:
        mn = ins.mnemonic
        nxt = ins.next_ip
        if mn in FORBIDDEN or ins.is_privileged:
            raise Stop(f"{ix_mnemonic(ins)} at {ins.ip:#x} would reach the system: not modelled")
        if ins.has_rep_prefix or ins.has_repe_prefix or ins.has_repne_prefix:
            if ins.is_string_instruction:
                return self.string_op(ins, rep=True), depth
        if ins.is_string_instruction:
            return self.string_op(ins, rep=False), depth
        bits = self.width(ins, 0) if ins.op_count else 0
        if mn in (M.NOP, M.ENDBR64, M.ENDBR32, M.PAUSE, M.LFENCE, M.MFENCE, M.SFENCE, M.PREFETCHNTA,
                  M.PREFETCHT0, M.PREFETCHT1, M.PREFETCHT2):
            return nxt, depth
        if mn == M.MOV:
            self.put(ins, 0, self.get(ins, 1, bits), bits)
        elif mn in (M.MOVZX, M.MOVSX, M.MOVSXD):
            sb = self.width(ins, 1)
            v = self.get(ins, 1, sb)
            if mn != M.MOVZX:
                v = _signed(v, sb) & _mask(bits)
            self.put(ins, 0, v, bits)
        elif mn == M.LEA:
            self.set_reg(ins.op_register(0), self.addr_of(ins))
        elif mn == M.XCHG:
            a, b = self.get(ins, 0, bits), self.get(ins, 1, bits)
            self.put(ins, 0, b, bits)
            self.put(ins, 1, a, bits)
        elif mn in (M.ADD, M.ADC, M.SUB, M.SBB, M.CMP, M.AND, M.OR, M.XOR, M.TEST):
            a, b = self.get(ins, 0, bits), self.get(ins, 1, bits)
            if mn in (M.ADD, M.ADC):
                r = self._add(a, b, bits, self.flags["cf"] if mn == M.ADC else 0)
            elif mn in (M.SUB, M.SBB, M.CMP):
                r = self._sub(a, b, bits, self.flags["cf"] if mn == M.SBB else 0)
            elif mn in (M.AND, M.TEST):
                r = self._logic(a & b, bits)
            elif mn == M.OR:
                r = self._logic(a | b, bits)
            else:
                r = self._logic(a ^ b, bits)
            if mn not in (M.CMP, M.TEST):
                self.put(ins, 0, r, bits)
        elif mn in (M.INC, M.DEC):
            cf = self.flags["cf"]
            a = self.get(ins, 0, bits)
            r = self._add(a, 1, bits) if mn == M.INC else self._sub(a, 1, bits)
            self.flags["cf"] = cf
            self.put(ins, 0, r, bits)
        elif mn == M.NOT:
            self.put(ins, 0, ~self.get(ins, 0, bits), bits)
        elif mn == M.NEG:
            a = self.get(ins, 0, bits)
            r = self._sub(0, a, bits)
            self.flags["cf"] = int(a != 0)
            self.put(ins, 0, r, bits)
        elif mn in (M.SHL, M.SAL, M.SHR, M.SAR, M.ROL, M.ROR):
            self.shift(ins, mn, bits)
        elif mn == M.BSWAP:
            v = self.get(ins, 0, bits)
            self.put(ins, 0, int.from_bytes(v.to_bytes(bits // 8, "little"), "big"), bits)
        elif mn in (M.IMUL, M.MUL, M.DIV, M.IDIV):
            self.muldiv(ins, mn, bits)
        elif mn in (M.CBW, M.CWDE, M.CDQE):
            src = {M.CBW: (ix.Register.AL, ix.Register.AX), M.CWDE: (ix.Register.AX, ix.Register.EAX),
                   M.CDQE: (ix.Register.EAX, ix.Register.RAX)}[mn]
            sb = ix.RegisterInfo(src[0]).size * 8
            self.set_reg(src[1], _signed(self.get_reg(src[0]), sb))
        elif mn in (M.CWD, M.CDQ, M.CQO):
            a, d, sb = {M.CWD: (ix.Register.AX, ix.Register.DX, 16), M.CDQ: (ix.Register.EAX, ix.Register.EDX, 32),
                        M.CQO: (ix.Register.RAX, ix.Register.RDX, 64)}[mn]
            self.set_reg(d, _mask(sb) if self.get_reg(a) >> (sb - 1) & 1 else 0)
        elif mn == M.PUSH:
            self.push(self.get(ins, 0, bits or self.bits))
        elif mn == M.POP:
            self.put(ins, 0, self.pop(), bits)
        elif mn == M.LEAVE:
            self.sp = self.regs.get(ix.Register.RBP, 0)
            self.set_reg(ix.Register.RBP if self.bits == 64 else ix.Register.EBP, self.pop())
        elif mn in (M.CLC, M.STC, M.CMC, M.CLD, M.STD):
            if mn == M.CLD or mn == M.STD:
                self.flags["df"] = int(mn == M.STD)
            else:
                self.flags["cf"] = {M.CLC: 0, M.STC: 1, M.CMC: 1 - self.flags["cf"]}[mn]
        elif ins.condition_code != CC.NONE and ix_mnemonic(ins).startswith("set"):
            self.put(ins, 0, int(self.cond(ins.condition_code)), 8)
        elif ins.condition_code != CC.NONE and ix_mnemonic(ins).startswith("cmov"):
            v = self.get(ins, 1, bits)
            if self.cond(ins.condition_code):
                self.put(ins, 0, v, bits)
            elif bits == 32:  # cmov with a 32-bit destination clears the upper half either way
                self.set_reg(ins.op_register(0), self.get_reg(ins.op_register(0)))
        elif ins.is_jcc_short_or_near:
            return (ins.near_branch_target if self.cond(ins.condition_code) else nxt), depth
        elif ins.is_jmp_short_or_near:
            return ins.near_branch_target, depth
        elif ins.is_loop or ins.is_loopcc:
            creg = ix.Register.RCX if self.bits == 64 else ix.Register.ECX
            c = (self.get_reg(creg) - 1) & _mask(self.bits)
            self.set_reg(creg, c)
            ok = c != 0
            if mn == M.LOOPE:
                ok = ok and self.flags["zf"] == 1
            elif mn == M.LOOPNE:
                ok = ok and self.flags["zf"] == 0
            return (ins.near_branch_target if ok else nxt), depth
        elif ins.is_jcx_short:
            reg = {M.JRCXZ: ix.Register.RCX, M.JECXZ: ix.Register.ECX, M.JCXZ: ix.Register.CX}[mn]
            return (ins.near_branch_target if self.get_reg(reg) == 0 else nxt), depth
        elif ins.is_call_near:
            t = ins.near_branch_target
            if self._external(t):
                raise Stop(f"call at {ins.ip:#x} leaves the file's own code ({t:#x}): imports are not modelled")
            if depth >= self.lim.depth:
                raise Stop(f"call at {ins.ip:#x}: deeper than {self.lim.depth} calls")
            self.push(nxt)
            return t, depth + 1
        elif mn == M.RET:
            ret = self.pop()
            if ins.op_count:
                self.sp = self.sp + ins.immediate(0)
            return ret, max(0, depth - 1)
        elif mn in (M.MOVD, M.MOVQ, M.MOVDQA, M.MOVDQU, M.MOVAPS, M.MOVUPS, M.PXOR, M.XORPS, M.PAND, M.POR,
                    M.ANDPS, M.ORPS):
            self.vector(ins, mn)
        else:
            if ins.is_call_near_indirect or ins.is_jmp_near_indirect or ins.flow_control in (
                    ix.FlowControl.INDIRECT_CALL, ix.FlowControl.INDIRECT_BRANCH):
                raise Stop(f"indirect {ix_mnemonic(ins)} at {ins.ip:#x}: not followed")
            raise Stop(f"{ix_mnemonic(ins)} at {ins.ip:#x} is not modelled")
        return nxt, depth

    def shift(self, ins, mn, bits: int) -> None:
        a = self.get(ins, 0, bits)
        c = (self.get(ins, 1, 8) if ins.op_count > 1 else 1) & (0x3F if bits == 64 else 0x1F)
        if c == 0:
            return
        top = bits - 1
        if mn in (M.SHL, M.SAL):
            r = (a << c) & _mask(bits)
            self.flags["cf"] = (a >> (bits - c)) & 1 if c <= bits else 0
            self._szp(r, bits)
            self.flags["of"] = (r >> top & 1) ^ self.flags["cf"]
        elif mn == M.SHR:
            r = a >> c
            self.flags["cf"] = (a >> (c - 1)) & 1
            self._szp(r, bits)
            self.flags["of"] = a >> top & 1
        elif mn == M.SAR:
            r = (_signed(a, bits) >> c) & _mask(bits)
            self.flags["cf"] = (_signed(a, bits) >> (c - 1)) & 1
            self._szp(r, bits)
            self.flags["of"] = 0
        else:  # OF is defined for one-bit rotates; the same formula is kept for longer ones
            c %= bits
            r = ((a << c) | (a >> (bits - c))) & _mask(bits) if mn == M.ROL else \
                ((a >> c) | (a << (bits - c))) & _mask(bits)
            self.flags["cf"] = (r & 1) if mn == M.ROL else (r >> top) & 1
            self.flags["of"] = ((r >> top & 1) ^ self.flags["cf"]) if mn == M.ROL else \
                ((r >> top) ^ (r >> (top - 1))) & 1
        self.put(ins, 0, r, bits)

    def muldiv(self, ins, mn, bits: int) -> None:
        if mn == M.IMUL and ins.op_count >= 2:
            a = self.get(ins, 1 if ins.op_count == 3 else 0, bits)
            b = self.get(ins, 2, bits) if ins.op_count == 3 else self.get(ins, 1, bits)
            full = _signed(a, bits) * _signed(b, bits)
            r = full & _mask(bits)
            self.flags["cf"] = self.flags["of"] = int(_signed(r, bits) != full)
            self.put(ins, 0, r, bits)
            return
        regs = {8: (ix.Register.AL, ix.Register.AH), 16: (ix.Register.AX, ix.Register.DX),
                32: (ix.Register.EAX, ix.Register.EDX), 64: (ix.Register.RAX, ix.Register.RDX)}[bits]
        src = self.get(ins, 0, bits)
        if mn in (M.MUL, M.IMUL):
            a = self.get_reg(regs[0])
            full = a * src if mn == M.MUL else (_signed(a, bits) * _signed(src, bits)) & _mask(2 * bits)
            lo, hi = full & _mask(bits), (full >> bits) & _mask(bits)
            if bits == 8:
                self.set_reg(ix.Register.AX, full & 0xFFFF)
            else:
                self.set_reg(regs[0], lo)
                self.set_reg(regs[1], hi)
            self.flags["cf"] = self.flags["of"] = int(hi != 0)
            return
        if src == 0:
            raise Stop(f"division by zero at {ins.ip:#x}")
        if bits == 8:
            num = self.get_reg(ix.Register.AX)
        else:
            num = (self.get_reg(regs[1]) << bits) | self.get_reg(regs[0])
        if mn == M.DIV:
            q, r = divmod(num, src)
        else:
            n, d = _signed(num, 2 * bits), _signed(src, bits)
            q = abs(n) // abs(d) * (1 if (n < 0) == (d < 0) else -1)
            r = n - q * d
        if not -(1 << bits) < q < (1 << bits):
            raise Stop(f"division overflow at {ins.ip:#x}")
        if bits == 8:
            self.set_reg(ix.Register.AL, q)
            self.set_reg(ix.Register.AH, r)
        else:
            self.set_reg(regs[0], q)
            self.set_reg(regs[1], r)

    def vector(self, ins, mn) -> None:
        bits = self.width(ins, 0) or 128
        sbits = self.width(ins, 1) or bits
        if mn in (M.MOVD, M.MOVQ):
            v = self.get(ins, 1, min(sbits, 64)) & _mask(32 if mn == M.MOVD else 64)
            if ins.op_kind(0) == ix.OpKind.REGISTER and ix.RegisterInfo(ins.op_register(0)).size == 16:
                self.regs[ix.RegisterInfo(ins.op_register(0)).full_register] = v  # zero-extended into xmm
            else:
                self.put(ins, 0, v, min(bits, 64))
            return
        if bits != 128:
            raise Stop(f"{ix_mnemonic(ins)} on {bits}-bit registers is not modelled")
        b = self.get(ins, 1, 128)
        if mn in (M.MOVDQA, M.MOVDQU, M.MOVAPS, M.MOVUPS):
            self.put(ins, 0, b, 128)
            return
        a = self.get(ins, 0, 128)
        r = a ^ b if mn in (M.PXOR, M.XORPS) else a & b if mn in (M.PAND, M.ANDPS) else a | b
        self.put(ins, 0, r, 128)

    def string_op(self, ins, rep: bool) -> int:
        mn = ix_mnemonic(ins)
        size = {"b": 1, "w": 2, "d": 4, "q": 8}.get(mn[-1])
        if size is None or not mn.startswith(("movs", "stos", "lods")):
            raise Stop(f"{mn} at {ins.ip:#x} is not modelled")
        creg = ix.Register.RCX if self.bits == 64 else ix.Register.ECX
        si = ix.Register.RSI if self.bits == 64 else ix.Register.ESI
        di = ix.Register.RDI if self.bits == 64 else ix.Register.EDI
        acc = {1: ix.Register.AL, 2: ix.Register.AX, 4: ix.Register.EAX, 8: ix.Register.RAX}[size]
        step = -size if self.flags["df"] else size
        count = self.get_reg(creg) if rep else 1
        if count * size > self.lim.write_bytes:
            raise Stop(f"rep {mn} of {count} items at {ins.ip:#x} is over the write cap")
        for _ in range(count):
            if mn.startswith("movs"):
                self.write(self.get_reg(di), self.read(self.get_reg(si), size))
                self.set_reg(si, self.get_reg(si) + step)
                self.set_reg(di, self.get_reg(di) + step)
            elif mn.startswith("stos"):
                self.write(self.get_reg(di), self.get_reg(acc).to_bytes(size, "little"))
                self.set_reg(di, self.get_reg(di) + step)
            else:
                self.set_reg(acc, int.from_bytes(self.read(self.get_reg(si), size), "little"))
                self.set_reg(si, self.get_reg(si) + step)
        if rep:
            self.set_reg(creg, 0)
        return ins.next_ip


_FMT = ix.Formatter(ix.FormatterSyntax.INTEL)


def ix_mnemonic(ins) -> str:
    return _FMT.format_mnemonic(ins).split()[-1]


def run_from(binary, start: int, stop_at: int, limits: Limits | None = None) -> Result:
    """Interpret from start until stop_at, a stop, or a limit."""
    return Machine(binary, limits).run(start, stop_at)


SETUP_INSNS = 24  # instructions before a call that may set up its arguments
MAX_CALLERS = 3
MAX_LOOPS = 2


def setup_start(binary, call) -> int:
    """Where a call's argument set-up begins: after the last branch, call or branch target before
    it in its function, at most SETUP_INSNS instructions back."""
    from .inventory import function_at

    f = function_at(binary, call.addr)
    lo = f.lo if f is not None else max(call.addr - 0x100, 0)
    insns = [i for i in binary.decode(lo, call.addr + 1) if i.addr <= call.addr]
    if not insns or insns[-1].addr != call.addr:
        return call.addr
    targets = {i.target for i in insns if i.target is not None and i.flow in ("jump", "cjump")}
    k = len(insns) - 1
    first = max(0, k - SETUP_INSNS)
    for j in range(k - 1, first - 1, -1):
        if insns[j].flow in ("call", "jump", "cjump", "ret", "ijump", "icall"):
            return insns[j + 1].addr
        if insns[j].addr in targets:
            return insns[j].addr
    return insns[first].addr


def plan(binary, f) -> list[tuple[str, int, int]]:
    """The runs that show what f writes: (why, start, stop). First from each direct caller's set-up
    to the instruction after the call (the arguments are the caller's constants), then from f's
    entry to the exit of each tight backward loop in it (a decoder working on its own data)."""
    runs: list[tuple[str, int, int]] = []
    for ins in binary.xref_index().get(f.lo, [])[:16]:
        if ins.flow == "call" and ins.target == f.lo:
            runs.append((f"set-up before the call at {ins.addr:#x}", setup_start(binary, ins), ins.end))
            if len(runs) >= MAX_CALLERS:
                break
    loops = 0
    for ins in binary.decode(f.lo, f.hi):
        if ins.flow == "cjump" and ins.target is not None and f.lo <= ins.target < ins.addr:
            runs.append((f"entry to the exit of the loop at {ins.target:#x}", f.lo, ins.end))
            loops += 1
            if loops >= MAX_LOOPS:
                break
    return runs

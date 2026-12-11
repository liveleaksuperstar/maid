"""A confined x86 interpreter for decode loops: run a few hundred instructions of the sample's own
code in Python, on a copy of its bytes, to see what a decoder writes. Off unless the user allows it.

This is not a sandbox and nothing of the sample runs on the CPU. Each instruction is decoded by
iced-x86 (Rust) and its effect computed here, in Python, on a dictionary of registers and a
copy-on-write view of the file's bytes. What it cannot do, by construction:

- no system calls: syscall, sysenter, int, in, out, cpuid, rdtsc and every privileged
  instruction stop the run; there is no host API to reach, because none is implemented;
- no imports: a call into an import, a PLT stub or anything outside the file's code stops the
  run; indirect calls and jumps through memory stop it too;
- no host memory: reads and writes go to the file's sections and a 16 MiB fake stack, all of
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

import math
import re
import struct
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
    heap: list[tuple[int, bytes]] = field(default_factory=list)  # bytes in memory the run allocated (Go)
    written: int = 0  # bytes written in all, changed or not


# Caps for one run that decodes a whole embedded file: Lumma loader 4e73 copies a 909 KB blob into
# its frame and decodes it in 79 million instructions (47 s in maid's interpreter). Used only for a
# run that stopped on the ordinary caps after its set-up had written a large buffer.
LONG = Limits(insns=300_000_000, write_bytes=64 << 20, depth=3, seconds=300.0)
BIG_SETUP = 64 << 10  # bytes a set-up writes before maid tries the long caps


# Go runtime functions the run computes in Python instead of following: the allocator and the
# memory primitives (the real ones reach the scheduler, the GC and CPU-feature flags set at start-up),
# and the x87 float conversions the 386 port calls. Each takes Go's arguments and gives Go's results:
# on the stack after the arguments on 386 (ABI0), in registers on x86-64 (ABIInternal).
GO_STUBS = {"runtime.mallocgc", "runtime.memmove", "runtime.memclrNoHeapPointers", "runtime.float64touint32",
            "runtime.uint32tofloat64", "runtime.float64toint64", "runtime.int64tofloat64",
            "runtime.float64touint64", "runtime.uint64tofloat64"}
# calls that mean the Go code failed or wants the scheduler: the run stops there, with the name
GO_STOPS = ("runtime.panic", "runtime.goPanic", "runtime.gopanic", "runtime.throw", "runtime.fatal",
            "runtime.morestack", "runtime.newstack", "runtime.gopark", "runtime.Gosched", "runtime.newproc",
            "runtime.chansend", "runtime.chanrecv", "runtime.selectgo", "runtime.lock", "runtime.cgocall",
            "runtime.asmcgocall", "runtime.stdcall", "runtime.entersyscall", "syscall.", "internal/syscall")
_GO_REGS = ("RAX", "RBX", "RCX", "RDI", "RSI", "R8", "R9", "R10", "R11")


_ONES = bytes([0] + [0xFF] * 255)  # a 0/1 mask byte to 0x00/0xFF
_RINFO: dict[int, tuple[int, int]] = {}


def _rinfo(r: int) -> tuple[int, int]:
    """(full register, size in bytes), cached: iced's RegisterInfo is built once per register."""
    v = _RINFO.get(r)
    if v is None:
        info = ix.RegisterInfo(r)
        v = _RINFO[r] = (info.full_register, info.size)
    return v


_MSIZE: dict[int, int] = {}


def _msize(m: int) -> int:
    v = _MSIZE.get(m)
    if v is None:
        v = _MSIZE[m] = ix.MemorySizeInfo(m).size
    return v


def _mask(bits: int) -> int:
    return (1 << bits) - 1


def _signed(v: int, bits: int) -> int:
    return v - (1 << bits) if v >> (bits - 1) & 1 else v


class Machine:
    def __init__(self, binary, limits: Limits | None = None, fast: bool = True):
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
        self.stack_lo = self.stack_top - (16 << 20)  # pages are made when touched: the size costs nothing
        self.ret_sentinel = self.stack_top + 0x1000  # popped by the outermost ret: stop there
        self.sp_reg = ix.Register.RSP
        # the run starts 4 MiB below the top, so a caller's frame above it is fake stack too (a Go
        # function may keep a whole embedded payload in its frame, at [esp+0xde000])
        self.sp0 = self.stack_top - (4 << 20)
        self.set_reg(ix.Register.RSP if self.bits == 64 else ix.Register.ESP, self.sp0)
        self._decoded: dict[int, ix.Instruction] = {}
        self._fast: dict[int, object] = {}  # pc -> compiled step (emufast.py)
        self.use_fast = fast
        self._full: dict[int, bool] = {}  # page -> every byte of it is mapped
        self._merged: list[tuple[int, int]] | None = None
        self._execp: dict[int, bool] = {}  # page -> it holds (or ends just before) code
        self._code = [s for s in binary.sections if s.exec and not s.nobits]
        self._extern = set(getattr(binary, "plt_names", lambda: {})() or {})
        self._zero = list(getattr(binary, "zero_fill", []) or [])  # PE .bss past a section's file bytes
        # A Go program checks its stack on entry to every function, reading the goroutine (g) from
        # thread-local storage. For a Go binary the run gets a fake g: a zeroed block whose stack guard
        # is the fake stack's floor, so each check passes. Every read through fs or gs gives the
        # block's address T, and the TLS slot forms all find g there: 32-bit Windows reads the cell
        # at T and then g from it ([T] = g), 32-bit Linux reads g one word below ([T - 4] = g). So
        # g sits at T, its first word (stack.lo, read only by the runtime, which never runs here)
        # holds T, and so does the word before it. On x86-64 g lives in r14.
        self.go = bool(getattr(binary, "go_functions", 0))
        self.g_page = self.stack_top + 0x10000
        self.g_addr = self.g_page + 0x100 if self.go else 0
        if self.go:
            w = self.word
            page = bytearray(PAGE)
            at = self.g_addr - self.g_page
            for off, v in ((-w, self.g_addr), (0, self.g_addr), (w, self.stack_top),  # stack.lo, stack.hi
                           (2 * w, self.stack_lo + 0x1000), (3 * w, self.stack_lo + 0x1000)):  # stackguard0, 1
                page[at + off:at + off + w] = v.to_bytes(w, "little")
            self.pages[self.g_page // PAGE] = page
            if self.bits == 64:
                self.set_reg(ix.Register.R14, self.g_addr)
        # memory the run's Go code allocates (runtime.mallocgc): a bump allocator above g, at most
        # write_bytes in all, zeroed as Go's allocator gives it
        self.heap_lo = self.heap_hi = self.stack_top + 0x20000
        self.allocs: list[tuple[int, int]] = []  # (address, size) of each allocation
        self._go_call: dict[int, str] = {}
        if self.go:
            for a, (n, _) in binary.symbols.items():
                if n in GO_STUBS or n.startswith(GO_STOPS):
                    self._go_call[a] = n

    # ------------------------------------------------------------------ memory
    def _backing(self, addr: int) -> bytes | None:
        """The original 4 KiB page at addr: file bytes, zeros for .bss and the stack, None elsewhere."""
        base = addr - addr % PAGE
        if self.stack_lo <= base < self.stack_top or self._in_zero(addr) or self.heap_lo <= base < self.heap_hi:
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

    def _in_zero(self, addr: int) -> bool:
        return any(lo <= addr < hi for lo, hi in self._zero) and self.b.section_for(addr) is None

    def _mapped(self, addr: int) -> bool:
        return (self.stack_lo <= addr < self.stack_top or self.b.section_for(addr) is not None
                or (self.go and self.g_page <= addr < self.g_page + PAGE) or self.heap_lo <= addr < self.heap_hi
                or self._in_zero(addr))

    def _whole(self, a: int, k: int) -> bool:
        """True when [a, a+k), inside one page, is all mapped: checked once per page, not per byte."""
        if self.heap_lo <= a and a + k <= self.heap_hi:
            return True
        pn = a // PAGE
        full = self._full.get(pn)
        if full is None:
            base = pn * PAGE
            if self.heap_lo - PAGE <= base < self.heap_lo + self.lim.write_bytes + PAGE:
                return all(self._mapped(x) for x in range(a, a + k))  # the heap grows: not cached
            full = self._full[pn] = any(lo <= base and base + PAGE <= hi for lo, hi in self._spans())
        return full or all(self._mapped(x) for x in range(a, a + k))

    def _spans(self) -> list[tuple[int, int]]:
        """The fixed mapped ranges (sections, .bss tails, stack, g), adjacent ones merged."""
        if self._merged is None:
            iv = sorted([(x.addr, x.addr + x.size) for x in self.b.sections] + self._zero
                        + [(self.stack_lo, self.stack_top)] + ([(self.g_page, self.g_page + PAGE)] if self.go else []))
            merged: list[tuple[int, int]] = []
            for lo, hi in iv:
                if merged and lo <= merged[-1][1]:
                    merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
                else:
                    merged.append((lo, hi))
            self._merged = merged
        return self._merged

    def _page(self, pn: int, verb: str, a: int) -> bytearray:
        p = self.pages.get(pn)
        if p is None:
            back = self._backing(a)
            if back is None:
                raise Stop(f"{verb} outside the file's sections at {a:#x}")
            p = self.pages[pn] = bytearray(back)
        return p

    def _check(self, a: int, k: int, verb: str) -> None:
        if not self._whole(a, k):
            bad = next(x for x in range(a, a + k) if not self._mapped(x))
            raise Stop(f"{verb} outside the file's sections at {bad:#x}")

    def read(self, addr: int, n: int) -> bytes:
        out, a, end = [], addr, addr + n
        while a < end:
            pn, off = divmod(a, PAGE)
            k = min(end - a, PAGE - off)
            self._check(a, k, "read")
            out.append(bytes(self._page(pn, "read", a)[off:off + k]))
            a += k
        return b"".join(out)

    def write(self, addr: int, data: bytes) -> None:
        a, end, i = addr, addr + len(data), 0
        while a < end:
            pn, off = divmod(a, PAGE)
            k = min(end - a, PAGE - off)
            self._check(a, k, "write")
            p = self._page(pn, "write", a)
            d = self.dirty.get(pn)
            if d is None:
                d = self.dirty[pn] = bytearray(PAGE)
            fresh = d[off:off + k].count(0)
            if self.written + fresh > self.lim.write_bytes:
                raise Stop(f"wrote more than {self.lim.write_bytes} bytes")
            self.written += fresh
            d[off:off + k] = b"\x01" * k
            p[off:off + k] = data[i:i + k]
            if self._decoded and self._exec_page(pn):
                for pc in range(a - 14, a + k):  # self-modifying code: decode the new bytes next time
                    self._decoded.pop(pc, None)
                    self._fast.pop(pc, None)
            a, i = a + k, i + k

    def _exec_page(self, pn: int) -> bool:
        e = self._execp.get(pn)
        if e is None:
            lo, hi = pn * PAGE - 16, (pn + 1) * PAGE
            e = self._execp[pn] = any(s.addr < hi and lo < s.addr + s.size for s in self._code)
        return e

    def changed(self) -> tuple[list[tuple[int, bytes]], list[tuple[int, bytes]], list[tuple[int, bytes]]]:
        """Runs of bytes this run wrote whose value differs from the file's: (sections, stack, heap)."""
        out: dict[str, list[tuple[int, list[bytes]]]] = {"secs": [], "stack": []}
        for pn in sorted(self.dirty):
            if self.go and pn == self.g_page // PAGE:
                continue  # the fake g
            d, p = self.dirty[pn], self.pages[pn]
            back = self._backing(pn * PAGE) or bytes(PAGE)
            diff = int.from_bytes(p, "little") ^ int.from_bytes(back, "little")
            sel = (diff & int.from_bytes(d.translate(_ONES), "little")).to_bytes(PAGE, "little")
            for m in re.finditer(rb"[^\x00]+", sel):  # written and different
                a = pn * PAGE + m.start()
                if self.heap_lo <= a < self.heap_hi:
                    continue  # reported by allocation below
                kind = "stack" if self.stack_lo <= a < self.stack_top else "secs"
                dst, chunk = out[kind], bytes(p[m.start():m.end()])
                if dst and dst[-1][0] + sum(map(len, dst[-1][1])) == a:
                    dst[-1][1].append(chunk)
                else:
                    dst.append((a, [chunk]))
        secs, stack = ([(a, b"".join(c)) for a, c in out[k]] for k in ("secs", "stack"))
        heap = []  # each allocation the run wrote into, whole: a decoded buffer keeps its zero bytes
        for a, n in self.allocs:
            if n and any(self.dirty.get(pn, b"").find(1, max(a, pn * PAGE) - pn * PAGE,
                                                      min(a + n, (pn + 1) * PAGE) - pn * PAGE) >= 0
                         for pn in range(a // PAGE, (a + n - 1) // PAGE + 1)):
                heap.append((a, self.read(a, n)))
        return secs, stack, heap

    # ------------------------------------------------------------------ registers
    def get_reg(self, r: int) -> int:
        full, size = _rinfo(r)
        v = self.regs.get(full, 0)
        if r in _HIGH8:
            return (v >> 8) & 0xFF
        return v & ((1 << (size * 8)) - 1)

    def set_reg(self, r: int, v: int) -> None:
        full, size = _rinfo(r)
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
            return _rinfo(ins.op_register(i))[1] * 8
        if k == ix.OpKind.MEMORY:
            return _msize(ins.memory_size) * 8
        return 0

    def get(self, ins, i: int, bits: int) -> int:
        k = ins.op_kind(i)
        if k == ix.OpKind.REGISTER:
            return self.get_reg(ins.op_register(i))
        if k == ix.OpKind.MEMORY:
            if self._segment(ins):  # thread block (stack canary, TEB, PEB): a stand-in, never the host's
                return self.g_addr & _mask(bits) if self.go else 0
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
        from .emufast import compile_insn
        fast, limit = self._fast, self.lim.insns
        try:
            if self.sp == self.sp0:  # the outermost return lands here and ends the run
                self.push(self.ret_sentinel)
            while True:
                if pc == stop_at:
                    reached, reason = True, f"reached {stop_at:#x}"
                    break
                if pc == self.ret_sentinel:
                    raise Stop("returned from the function it started in")
                if n >= limit:
                    raise Stop(f"ran {n} instructions without reaching {stop_at:#x}")
                if n & 4095 == 0 and time.monotonic() > deadline:
                    raise Stop(f"took longer than {self.lim.seconds:g} s")
                fn = fast.get(pc)
                if fn is None:
                    ins = self.fetch(pc)
                    fn = (compile_insn(self, ins) if self.use_fast else None) or \
                        (lambda d, ins=ins: self.step(ins, d))
                    fast[pc] = fn
                n += 1
                pc, depth = fn(depth)
        except Stop as e:
            reason = str(e)
        secs, stack, heap = self.changed()
        return Result(start, stop_at, reason, reached, n, secs, stack, heap, self.written)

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
        elif mn in (M.SHL, M.SAL, M.SHR, M.SAR, M.ROL, M.ROR, M.RCL, M.RCR):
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
            if t in self._go_call:
                self.go_runtime(ins, self._go_call[t])
                return nxt, depth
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
        elif mn in (M.MOVSD, M.ADDSD, M.SUBSD, M.MULSD, M.DIVSD, M.CVTSI2SD, M.CVTTSD2SI, M.CVTSD2SI,
                    M.UCOMISD, M.COMISD, M.SQRTSD):
            self.scalar_double(ins, mn)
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
        r = self.shift_value(mn, a, c, bits)
        if r is None and zero_extends(self, ins, bits):
            r = a  # a 32-bit register is written even when the count is 0: its upper half is cleared
        if r is not None:
            self.put(ins, 0, r, bits)

    def shift_value(self, mn, a: int, c: int, bits: int) -> int | None:
        """The shift or rotate of a by c (already masked), setting the flags; None when c leaves
        the operand and the flags as they were."""
        if c == 0:
            return None
        top = bits - 1
        if mn in (M.RCL, M.RCR):  # rotate through the carry: a (bits + 1)-bit rotation
            c %= bits + 1
            if c == 0:
                return None
            cf = self.flags["cf"]
            r = a
            if mn == M.RCL:
                for _ in range(c):
                    r, cf = ((r << 1) | cf) & _mask(bits), r >> top & 1
                self.flags["of"] = (r >> top & 1) ^ cf
            else:
                self.flags["of"] = (a >> top & 1) ^ cf
                for _ in range(c):
                    r, cf = (r >> 1) | (cf << top), r & 1
            self.flags["cf"] = cf
            return r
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
        return r

    def imul_value(self, a: int, b: int, bits: int) -> int:
        full = _signed(a, bits) * _signed(b, bits)
        r = full & _mask(bits)
        self.flags["cf"] = self.flags["of"] = int(_signed(r, bits) != full)
        return r

    def muldiv(self, ins, mn, bits: int) -> None:
        if mn == M.IMUL and ins.op_count >= 2:
            a = self.get(ins, 1 if ins.op_count == 3 else 0, bits)
            b = self.get(ins, 2, bits) if ins.op_count == 3 else self.get(ins, 1, bits)
            self.put(ins, 0, self.imul_value(a, b, bits), bits)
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

    # ------------------------------------------------------------------ SSE2 doubles
    def _xmm_lo(self, ins, i: int) -> int:
        if ins.op_kind(i) == ix.OpKind.REGISTER:
            return self.get_reg(ins.op_register(i)) & _mask(64)
        return self.get(ins, i, 64)

    def _set_xmm_lo(self, r: int, v: int, clear_high: bool = False) -> None:
        full = ix.RegisterInfo(r).full_register
        old = 0 if clear_high else self.regs.get(full, 0) & (_mask(128) ^ _mask(64))
        self.regs[full] = old | (v & _mask(64))

    @staticmethod
    def _d(v: int) -> float:
        return struct.unpack("<d", v.to_bytes(8, "little"))[0]

    @staticmethod
    def _q(x: float) -> int:
        return int.from_bytes(struct.pack("<d", x), "little")

    @staticmethod
    def _trunc(x: float, bits: int) -> int:
        """cvttsd2si: toward zero; NaN or out of range gives the 'integer indefinite' value."""
        if math.isnan(x) or math.isinf(x) or not -(1 << (bits - 1)) <= math.trunc(x) < (1 << (bits - 1)):
            return 1 << (bits - 1)
        return math.trunc(x) & _mask(bits)

    def scalar_double(self, ins, mn) -> None:
        if mn == M.MOVSD:
            if ins.op_kind(0) == ix.OpKind.MEMORY:
                self.put(ins, 0, self._xmm_lo(ins, 1), 64)
            else:  # from memory the upper half is cleared; from a register it is kept
                self._set_xmm_lo(ins.op_register(0), self._xmm_lo(ins, 1), ins.op_kind(1) == ix.OpKind.MEMORY)
            return
        if mn == M.CVTSI2SD:
            sb = self.width(ins, 1)
            self._set_xmm_lo(ins.op_register(0), self._q(float(_signed(self.get(ins, 1, sb), sb))))
            return
        if mn in (M.CVTTSD2SI, M.CVTSD2SI):
            x = self._d(self._xmm_lo(ins, 1))
            if mn == M.CVTSD2SI and not (math.isnan(x) or math.isinf(x)):
                x = float(round(x))  # round half to even, the default MXCSR mode
            self.put(ins, 0, self._trunc(x, self.width(ins, 0)), self.width(ins, 0))
            return
        a, b = self._d(self._xmm_lo(ins, 0)), self._d(self._xmm_lo(ins, 1))
        if mn in (M.UCOMISD, M.COMISD):
            un = math.isnan(a) or math.isnan(b)
            self.flags.update(zf=int(un or a == b), pf=int(un), cf=int(un or a < b), of=0, sf=0)
            return
        try:
            r = {M.ADDSD: lambda: a + b, M.SUBSD: lambda: a - b, M.MULSD: lambda: a * b,
                 M.DIVSD: lambda: a / b, M.SQRTSD: lambda: math.sqrt(b)}[mn]()
        except ZeroDivisionError:
            r = math.nan if a == 0 or math.isnan(a) else math.copysign(math.inf, a) * math.copysign(1.0, b)
        except (ValueError, OverflowError):
            r = math.nan if mn == M.SQRTSD else math.copysign(math.inf, a)
        self._set_xmm_lo(ins.op_register(0), self._q(r))

    # ------------------------------------------------------------------ Go runtime
    def _alloc(self, n: int) -> int:
        if n < 0 or self.heap_hi - self.heap_lo + n > self.lim.write_bytes:
            raise Stop(f"Go allocation of {n} bytes is over the cap of {self.lim.write_bytes}")
        a = self.heap_hi
        self.heap_hi += max(8, (n + 7) & ~7)
        self.allocs.append((a, n))
        return a

    def go_runtime(self, ins, name: str) -> None:
        """A call into one of the Go runtime functions in GO_STUBS or GO_STOPS."""
        if name not in GO_STUBS:
            raise Stop(f"call at {ins.ip:#x} to {name}: the Go runtime's "
                       f"{'panic' if 'anic' in name or name.endswith(('throw', 'fatal')) else 'scheduler or system'} "
                       "path is not followed")
        w, regs = self.word, [getattr(ix.Register, r) for r in _GO_REGS]
        base = self.sp  # 386: the arguments start at the caller's stack pointer

        def arg(i: int) -> int:
            if self.bits == 64:
                return self.get_reg(regs[i])
            return int.from_bytes(self.read(base + i * w, w), "little")

        def results(off: int, *vals: int) -> None:  # off: words of arguments on 386
            for k, v in enumerate(vals):
                if self.bits == 64:
                    self.set_reg(regs[k], v)
                else:
                    self.write(base + (off + k) * w, (v & _mask(32)).to_bytes(4, "little"))

        if name == "runtime.mallocgc":  # (size, typ, needzero) -> pointer
            results(3, self._alloc(arg(0)))
        elif name == "runtime.memmove":  # (to, from, n): overlapping copies as memmove does
            to, frm, n = arg(0), arg(1), arg(2)
            if n > self.lim.write_bytes:
                raise Stop(f"memmove of {n} bytes at {ins.ip:#x} is over the write cap")
            self.write(to, self.read(frm, n))
        elif name == "runtime.memclrNoHeapPointers":  # (ptr, n)
            if arg(1) > self.lim.write_bytes:
                raise Stop(f"memclr of {arg(1)} bytes at {ins.ip:#x} is over the write cap")
            self.write(arg(0), bytes(arg(1)))
        else:  # the float conversions: 386 only (x86-64 converts inline)
            if self.bits == 64:
                raise Stop(f"call at {ins.ip:#x} to {name}: not modelled on x86-64")
            if name.startswith("runtime.float64"):
                x = self._d(int.from_bytes(self.read(base, 8), "little"))
                if name.endswith("touint32"):  # x87 fistp to 64 bits, low half kept
                    v = self._trunc(x, 64) & _mask(32)
                    self.write(base + 8, v.to_bytes(4, "little"))
                else:
                    v = self._trunc(x, 64) if name.endswith("toint64") else (
                        math.trunc(x) & _mask(64) if not (math.isnan(x) or math.isinf(x)) and 0 <= x < 2.0 ** 64
                        else 1 << 63)
                    self.write(base + 8, v.to_bytes(8, "little"))
            else:
                size = 4 if name == "runtime.uint32tofloat64" else 8
                v = int.from_bytes(self.read(base, size), "little")
                if name == "runtime.int64tofloat64":
                    v = _signed(v, 64)
                self.write(base + size, self._q(float(v)).to_bytes(8, "little"))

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
        if rep and count and not self.flags["df"] and not mn.startswith("lods"):
            # forward rep movs / stos in one copy: the same bytes as item by item, unless the
            # destination starts inside the source (a pattern fill), which goes item by item
            di_v, n = self.get_reg(di), count * size
            if mn.startswith("stos"):
                self.write(di_v, self.get_reg(acc).to_bytes(size, "little") * count)
                self.set_reg(di, di_v + n)
                self.set_reg(creg, 0)
                return ins.next_ip
            si_v = self.get_reg(si)
            if not si_v < di_v < si_v + n:
                self.write(di_v, self.read(si_v, n))
                self.set_reg(si, si_v + n)
                self.set_reg(di, di_v + n)
                self.set_reg(creg, 0)
                return ins.next_ip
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


def zero_extends(m: "Machine", ins, bits: int) -> bool:
    """A 32-bit operation on a register in 64-bit code clears the register's upper half whatever it
    computes, a shift by a count of 0 included: the flags stay, the write still happens. Leaving the
    register alone kept stale upper bits (found by comparing with symex.py on random code)."""
    return bits == 32 and m.bits == 64 and ins.op0_kind == ix.OpKind.REGISTER


def ix_mnemonic(ins) -> str:
    return _FMT.format_mnemonic(ins).split()[-1]


def run_from(binary, start: int, stop_at: int, limits: Limits | None = None) -> Result:
    """Interpret from start until stop_at, a stop, or a limit."""
    return Machine(binary, limits).run(start, stop_at)


SETUP_INSNS = 48  # instructions before a call that may set up its arguments
MAX_CALLERS = 12  # a string decoder has a caller per string: each run is short
MAX_LOOPS = 2
_INFO = ix.InstructionInfoFactory()
_READS = {ix.OpAccess.READ, ix.OpAccess.COND_READ, ix.OpAccess.READ_WRITE, ix.OpAccess.READ_COND_WRITE}
_WRITES = {ix.OpAccess.WRITE, ix.OpAccess.COND_WRITE, ix.OpAccess.READ_WRITE, ix.OpAccess.READ_COND_WRITE}
_FRAME = {ix.Register.RSP, ix.Register.RBP}
_SEGMENTS = {ix.Register.ES, ix.Register.CS, ix.Register.SS, ix.Register.DS, ix.Register.FS, ix.Register.GS}


def _known_from(binary, insns: list, s: int, k: int) -> int:
    """Move a set-up's start s past every instruction that addresses memory through a register
    whose value was computed before the start (it would be 0 in the run): a store through it is
    earlier work, not the call's set-up. Registers count as known from the stack and frame
    pointers, constants and known memory onward."""
    while True:
        known = set(_FRAME)
        moved = False
        for j in range(s, k):
            ins = next(iter(ix.Decoder(binary.bitness, binary.read(insns[j].addr, 15), ip=insns[j].addr)))
            used = [u for u in _INFO.info(ins).used_registers() if u.register not in _SEGMENTS]
            mem = [u.register for u in used if u.access in _READS and ins.op_count and any(
                ins.op_kind(i) == ix.OpKind.MEMORY for i in range(ins.op_count))
                and u.register in (ins.memory_base, ins.memory_index)]
            if ins.is_string_instruction:  # rep movs / stos address through rsi, rdi and count with rcx
                mem = [u.register for u in used if u.access in _READS]
            if any(_rinfo(r)[0] not in known for r in mem if r != ix.Register.NONE):
                s, moved = j + 1, True
                break
            srcs = {_rinfo(u.register)[0] for u in used if u.access in _READS}
            ok = srcs <= known or ins.mnemonic == M.XOR and ins.op_count == 2 and \
                ins.op_kind(1) == ix.OpKind.REGISTER and ins.op_register(0) == ins.op_register(1)
            for u in used:
                if u.access in _WRITES:
                    full = _rinfo(u.register)[0]
                    (known.add if ok else known.discard)(full)
        if not moved:
            return s


def setup_start(binary, call) -> int:
    """Where a call's argument set-up begins: after the last branch, call or branch target before
    it in its function, at most SETUP_INSNS instructions back, and past any access to memory
    through a register the set-up did not compute (that belongs to earlier work)."""
    from .inventory import function_at

    f = function_at(binary, call.addr)
    lo = f.lo if f is not None else max(call.addr - 0x100, 0)
    insns = [i for i in binary.decode(lo, call.addr + 1) if i.addr <= call.addr]
    if not insns or insns[-1].addr != call.addr:
        return call.addr
    targets = {i.target for i in insns if i.target is not None and i.flow in ("jump", "cjump")}
    k = len(insns) - 1
    first = max(0, k - SETUP_INSNS)
    s = first
    for j in range(k - 1, first - 1, -1):
        if insns[j].flow in ("call", "jump", "cjump", "ret", "ijump", "icall"):
            s = j + 1
            break
        if insns[j].addr in targets:
            s = j
            break
    return insns[_known_from(binary, insns, s, k)].addr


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

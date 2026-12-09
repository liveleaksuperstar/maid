"""Switch jump tables and computed-goto dispatch: the indirect jumps compilers emit, resolved to their targets.

Rather than matching instruction text, maid evaluates the few instructions that lead to an indirect
jump symbolically. It walks back from the jump along its straight-line path (following a single jump
into a block when nothing falls into it), then runs that path forward over expressions: registers,
stack slots and loads become terms of the jump target. A bounds check on the path (`cmp i, N` with
`ja`, `jae`, `jbe` or `jb`, or clang's `sub i, N` with `ja`) gives the table's size; each case index is
then substituted and the target computed, reading table entries through Binary.read and
Binary.pointer_at (relocations applied), which are bounds-checked. The shapes this covers include

  absolute       jmp [r*8+T]                          (x86-64 non-PIC, i386, MSVC x86)
  relative       lea b, [T]; movsxd r, [b+i*4]; add r, b; jmp r          (x86-64 PIC, gcc and clang)
  image-relative mov e, [base+i*4+RVA]; add e, base; jmp e                (MSVC x64)
  GOT-relative   call thunk; add g, K; ...; add g, [g+i*4+D]; jmp g     (i386 PIC, gcc and clang)
  -O0            the index spilled to the stack and reloaded before the table read
  hoisted bases  a table base loaded once before a dispatch loop (clang interpreters)
  two-level      a byte table that maps the case to a slot of the jump table
  computed goto  goto *ops[op & 7], or ops[byte]: the index's own width bounds the table

A table found this way is `resolved` when the range of the index is proven, by the bounds check or
by a mask or the width of the load the index comes from, and every target lands in the jump's code
section. When nothing bounds the index (a computed goto on a wide value, a check maid could not
read), entries are read from the start of the table while they land inside the function, and the
result is only a set of `candidates`: the CFG may show them, but the call graph says they are not
proven to be complete.

All of this is pure Python over iced-x86's decoded operands; nothing here executes the target.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import TYPE_CHECKING

import iced_x86 as ix

if TYPE_CHECKING:
    from .binary import Binary, Insn

MAX_CASES = 1024
MAX_SCAN = 512  # entries read from an unbounded table
MAX_PATH = 48  # instructions evaluated before the jump
MAX_DEF_LOOKBACK = 2048  # how far back a hoisted table base is looked for
_M64 = (1 << 64) - 1

# ---------------------------------------------------------------------------- expressions
# An expression is an int (a constant, modulo 2**64) or a tuple:
#   ("s", name, bits)           an unknown value of at most `bits` bits (a register or a load at path start)
#   ("+", terms, const)         sum of non-constant terms plus a constant
#   ("*", e, k)                 e times a constant
#   ("&", e, k) ("|", e, k) ("^", e, k)  with a constant
#   ("<<", e, k) (">>", e, k)   shifts by a constant
#   ("sx", e, bits)             sign-extend the low `bits` of e
#   ("tr", e, bits)             the low `bits` of e
#   ("ld", addr, nbytes)        a little-endian load
#   ("?",)                      unknown, never evaluated


def _add(a, b):
    if isinstance(a, int) and isinstance(b, int):
        return (a + b) & _M64
    terms: list = []
    const = 0
    for x in (a, b):
        if isinstance(x, int):
            const += x
        elif x[0] == "+":
            terms.extend(x[1])
            const += x[2]
        else:
            terms.append(x)
    if any(t == _UNK for t in terms):
        return _UNK
    const &= _M64
    if not terms:
        return const
    if len(terms) == 1 and const == 0:
        return terms[0]
    return ("+", tuple(sorted(terms, key=repr)), const)


def _neg(a):
    return (-a) & _M64 if isinstance(a, int) else _mul(a, _M64)


def _mul(a, k: int):
    if a == _UNK:
        return _UNK
    if isinstance(a, int):
        return (a * k) & _M64
    k &= _M64
    if k == 0:
        return 0
    if k == 1:
        return a
    return ("*", a, k)


def _bin(op: str, a, k: int):
    if a == _UNK:
        return _UNK
    if isinstance(a, int):
        return _apply(op, a, k)
    if op == "&" and k == _M64:
        return a
    if op == "&":  # a mask that keeps only bits a narrower write set: look through the wider value
        inner = a
        while isinstance(inner, tuple) and inner[0] == "tr" and k < (1 << inner[2]):
            inner = inner[1]
        if isinstance(inner, tuple) and inner[0] == "mg" and k < (1 << inner[3]):
            return _bin("&", inner[2], k)
    return (op, a, k)


def _apply(op: str, v: int, k: int) -> int:
    if op == "&":
        return v & k
    if op == "|":
        return (v | k) & _M64
    if op == "^":
        return (v ^ k) & _M64
    if op == "<<":
        return (v << k) & _M64
    if op == ">>":
        return v >> k
    raise ValueError(op)


def _tr(a, bits: int):
    if bits >= 64 or a == _UNK:
        return a
    if isinstance(a, int):
        return a & ((1 << bits) - 1)
    if a[0] == "mg" and bits <= a[3]:
        return _tr(a[2], bits)
    if a[0] == "+":  # the low bits of a sum depend only on the low bits of its terms
        terms = [_tr(t, bits) for t in a[1]]
        if any(t == _UNK for t in terms):
            return _UNK
        inner = _add(a[2] & ((1 << bits) - 1), 0)
        for t in terms:
            inner = _add(inner, t)
        return inner if isinstance(inner, int) and inner < (1 << bits) else ("tr", inner, bits)
    if a[0] == "*":
        inner = _tr(a[1], bits)
        return _UNK if inner == _UNK else ("tr", _mul(inner, a[2]), bits)
    if a[0] == "s" and a[2] <= bits:
        return a
    if a[0] == "ld" and a[2] * 8 <= bits:
        return a
    if a[0] == "tr" and a[2] <= bits:
        return a
    if a[0] == "tr":  # the low 8 bits of the low 32 bits
        return _tr(a[1], bits)
    return ("tr", a, bits)


def _sx(a, bits: int):
    if bits >= 64 or a == _UNK:
        return a
    if isinstance(a, int):
        a &= (1 << bits) - 1
        return (a - (1 << bits)) & _M64 if a >> (bits - 1) else a
    return ("sx", a, bits)


_UNK = ("?",)


def _syms(e, out: dict) -> dict:
    if isinstance(e, tuple):
        if e[0] == "s":
            out[e[1]] = e[2]
        elif e[0] == "+":
            for t in e[1]:
                _syms(t, out)
        elif e[0] == "mg":
            _syms(e[1], out)
            _syms(e[2], out)
        elif e[0] != "?":
            _syms(e[1], out)
    return out


def _kids(e) -> tuple:
    if e[0] == "+":
        return e[1]
    if e[0] == "mg":
        return (e[1], e[2])
    return (e[1],)


class _Unreadable(Exception):
    pass


def _eval(e, env: dict, load) -> int:
    if isinstance(e, int):
        return e
    op = e[0]
    if op == "s":
        if e[1] not in env:
            raise _Unreadable(e[1])
        return env[e[1]] & ((1 << e[2]) - 1)
    if op == "+":
        return (sum(_eval(t, env, load) for t in e[1]) + e[2]) & _M64
    if op == "*":
        return (_eval(e[1], env, load) * e[2]) & _M64
    if op in ("&", "|", "^", "<<", ">>"):
        return _apply(op, _eval(e[1], env, load), e[2])
    if op == "tr":
        return _eval(e[1], env, load) & ((1 << e[2]) - 1)
    if op == "sx":
        return _sx(_eval(e[1], env, load), e[2])
    if op == "mg":
        m = (1 << e[3]) - 1
        return (_eval(e[1], env, load) & ~m & _M64) | (_eval(e[2], env, load) & m)
    if op == "ld":
        return load(_eval(e[1], env, load), e[2])
    raise _Unreadable("unknown")


def _index_load(e):
    """The innermost load whose address depends on a symbol: the table read."""
    if not isinstance(e, tuple) or e[0] in ("s", "?"):
        return None
    if e[0] == "mg":
        return _index_load(e[2]) or _index_load(e[1])
    if e[0] == "ld":
        inner = _index_load(e[1])
        if inner is not None:
            return inner
        return e if _syms(e[1], {}) else None
    kids = _kids(e)
    for k in kids:
        hit = _index_load(k)
        if hit is not None:
            return hit
    return None


# ---------------------------------------------------------------------------- evaluation

_CALL_CLOBBER_64 = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
_CALL_CLOBBER_32 = ("rax", "rcx", "rdx")
_COND = {ix.Mnemonic.JA: "a", ix.Mnemonic.JAE: "ae", ix.Mnemonic.JB: "b", ix.Mnemonic.JBE: "be"}
_IMM_KINDS = {ix.OpKind.IMMEDIATE8, ix.OpKind.IMMEDIATE16, ix.OpKind.IMMEDIATE32, ix.OpKind.IMMEDIATE64,
              ix.OpKind.IMMEDIATE8TO16, ix.OpKind.IMMEDIATE8TO32, ix.OpKind.IMMEDIATE8TO64,
              ix.OpKind.IMMEDIATE32TO64}
_WRITES = (ix.OpAccess.WRITE, ix.OpAccess.COND_WRITE, ix.OpAccess.READ_WRITE, ix.OpAccess.READ_COND_WRITE)
_NAMES = {getattr(ix.Register, n): n.lower() for n in dir(ix.Register) if not n.startswith("_")}


def _rname(reg: int) -> str:
    return _NAMES.get(ix.RegisterExt.full_register(reg), str(reg))


@dataclass
class _Bound:
    expr: object  # the compared value
    hi: int  # largest case index
    bits: int


class _State:
    def __init__(self, ev: "_Evaluator"):
        self.ev = ev
        self.regs: dict[str, object] = {}
        self.mem: dict[str, object] = {}
        self.flags = None  # (lhs, rhs, bits) of the last cmp or sub
        self.bound: _Bound | None = None


class _Evaluator:
    def __init__(self, b: "Binary", lin: list["Insn"], start: int, resolve_depth: int = 3, lo: int | None = None):
        self.b = b
        self.lo = lo  # the function's first address, when known: earlier writes are another function's
        self.lin = lin
        self.start = start  # index in lin where evaluation begins: earlier writes are looked up lazily
        self.bits = b.bitness
        self.depth = resolve_depth
        self._info = ix.InstructionInfoFactory()
        self.cur = 0  # the instruction being evaluated
        self.origins: dict[str, tuple[int, int]] = {}  # memory symbol -> (loading instruction, bytes)

    def decode(self, ins: "Insn") -> ix.Instruction:
        cache = _cache(self.b, "decoded")
        hit = cache.get(ins.addr)
        if hit is None:
            raw = self.b.read(ins.addr, ins.length)
            hit = cache[ins.addr] = ix.Decoder(self.bits, raw, ip=ins.addr).decode()
        return hit

    # -- register and memory access
    def reg(self, st: _State, reg: int):
        size = ix.RegisterExt.size(reg)
        if reg in (ix.Register.AH, ix.Register.BH, ix.Register.CH, ix.Register.DH):
            return _UNK
        name = _rname(reg)
        if name not in st.regs:
            st.regs[name] = self.earlier(name)
        return self.tr(st.regs[name], size * 8)

    def tr(self, v, bits: int):
        """The low `bits` of v; in 32-bit code a full-width value only has its constant wrapped."""
        return self.norm(v) if bits >= self.bits else _tr(v, bits)

    def earlier(self, name: str):
        """A register read before it is written on the path: a constant set earlier (a hoisted table
        base, the GOT address in i386 PIC) when the last write before the path gives one."""
        if self.depth > 0:
            v = _resolve_const(self.b, self.lin, self.start, name, self.depth - 1, self.lo)
            if v is not None:
                return v
        return ("s", name, self.bits)

    def earlier_slot(self, a, size: int):
        """A frame slot read before it is written on the path (-O0 keeps the GOT address there)."""
        if self.depth <= 0:
            return None
        return _resolve_const(self.b, self.lin, self.start, ("m", a, size), self.depth - 1, self.lo)

    def set_reg(self, st: _State, reg: int, v):
        size = ix.RegisterExt.size(reg)
        name = _rname(reg)
        if size == 8 or (size == 4 and self.bits == 32):
            st.regs[name] = self.norm(v)
        elif size == 4:
            st.regs[name] = _tr(v, 32)  # a 32-bit write zero-extends
        else:  # an 8- or 16-bit write keeps the upper bits
            old = st.regs.get(name, _UNK)
            st.regs[name] = ("mg", old, _tr(v, size * 8), size * 8)

    def addr(self, st: _State, ins: ix.Instruction):
        if ins.memory_segment in (ix.Register.FS, ix.Register.GS):
            return _UNK
        base, index = ins.memory_base, ins.memory_index
        if base in (ix.Register.RIP, ix.Register.EIP):
            return ins.memory_displacement & _M64
        disp = ins.memory_displacement
        if self.bits == 32:
            disp = disp - (1 << 32) if disp >= 1 << 31 else disp
        a = disp & _M64
        if base != ix.Register.NONE:
            a = _add(a, self.reg(st, base))
        if index != ix.Register.NONE:
            a = _add(a, _mul(self.reg(st, index), ins.memory_index_scale))
        return self.norm(a)

    def norm(self, a):
        """An address: in 32-bit code the constant part wraps at 2**32 (keeps [ebp-8] one key)."""
        if self.bits == 64 or a == _UNK:
            return a
        if isinstance(a, int):
            return a & 0xFFFFFFFF
        if a[0] == "+":
            return ("+", a[1], a[2] & 0xFFFFFFFF) if a[2] & 0xFFFFFFFF else (a[1][0] if len(a[1]) == 1 else
                                                                               ("+", a[1], 0))
        return a

    def load(self, st: _State, a, size: int):
        if a == _UNK:
            return _UNK
        if isinstance(a, int):
            if _read_only(self.b, a):
                return ("ld", a, size)
            return ("s", f"[{a:#x}]", size * 8)  # a global variable: its value is the program's, not the file's
        key = repr(("m", a, size))
        if key in st.mem:
            return st.mem[key]
        if not _is_stack(a) and self.b.section_for(_const_part(a)) is not None:
            return ("ld", a, size)  # a table read: keep it symbolic so the index can be substituted
        v = self.earlier_slot(a, size) if _is_frame(a) else None
        if v is None:
            v = ("s", key, size * 8)  # an unknown value in memory at path start, the same on every read
            self.origins.setdefault(key, (self.cur, size))
        st.mem[key] = v
        return v

    def store(self, st: _State, a, size: int, v):
        if a == _UNK:
            return
        if isinstance(a, int) or not _is_stack(a):
            return  # a global may alias anything; the path never reads one back as an index
        st.mem[repr(("m", a, size))] = self.tr(v, size * 8)
        for other in (1, 2, 4, 8):
            if other != size:
                st.mem.pop(repr(("m", a, other)), None)

    def operand(self, st: _State, ins: ix.Instruction, i: int):
        k = ins.op_kind(i)
        if k == ix.OpKind.REGISTER:
            return self.reg(st, ins.op_register(i))
        if k == ix.OpKind.MEMORY:
            return self.load(st, self.addr(st, ins), ix.MemorySizeExt.size(ins.memory_size))
        if k in _IMM_KINDS:
            return ins.immediate(i) & _M64
        return _UNK

    def write(self, st: _State, ins: ix.Instruction, i: int, v):
        k = ins.op_kind(i)
        if k == ix.OpKind.REGISTER:
            self.set_reg(st, ins.op_register(i), v)
        elif k == ix.OpKind.MEMORY:
            self.store(st, self.addr(st, ins), ix.MemorySizeExt.size(ins.memory_size), v)

    def opsize(self, ins: ix.Instruction, i: int = 0) -> int:
        k = ins.op_kind(i)
        if k == ix.OpKind.REGISTER:
            return ix.RegisterExt.size(ins.op_register(i))
        if k == ix.OpKind.MEMORY:
            return ix.MemorySizeExt.size(ins.memory_size)
        return self.bits // 8

    # -- one instruction
    def step(self, st: _State, insn: "Insn", nxt: int | None) -> object | None:
        """Apply insn; for the final indirect jump, return its target expression."""
        ins = self.decode(insn)
        self.cur = insn.addr
        m = ins.mnemonic
        M = ix.Mnemonic
        if insn.flow == "ijump":
            return self.operand(st, ins, 0)
        if m in (M.NOP, M.ENDBR64, M.ENDBR32) or insn.flow == "jump":
            return None
        if insn.flow == "cjump":
            cond = _COND.get(m)
            taken = nxt is not None and nxt == insn.target and nxt != insn.end
            if cond and st.flags is not None and isinstance(st.flags[1], int):
                lhs, n, bits = st.flags
                hi = None
                if not taken and cond in ("a", "ae"):
                    hi = n if cond == "a" else n - 1
                elif taken and cond in ("be", "b"):
                    hi = n if cond == "be" else n - 1
                if hi is not None and 0 <= hi < MAX_CASES:
                    st.bound = _Bound(lhs, hi, bits)
            return None
        if insn.flow == "call":
            if insn.target == insn.end:  # clang i386 PIC: call next; pop R
                self.push(st, insn.end)
                return None
            thunk = _thunk_reg(self.b, insn.target) if insn.target is not None else None
            # Only the return value is replaced. The ABI lets a callee clobber more, but a compiler never
            # reads a register after a call unless it knows the value survived (gcc's IPA-RA keeps
            # rsi live across a call to a leaf it compiled), so a read after the call sees the old value.
            for r in ("rax", "rdx"):
                st.regs[r] = ("s", f"{r}@{insn.addr:#x}", self.bits)
            if thunk is not None:  # gcc i386 PIC: call __x86.get_pc_thunk.R
                st.regs[thunk] = insn.end
            st.flags = None
            return None
        size = self.opsize(ins)
        bits = size * 8
        if m == M.MOV:
            self.write(st, ins, 0, self.operand(st, ins, 1))
        elif m == M.MOVZX:
            self.write(st, ins, 0, self.tr(self.operand(st, ins, 1), self.opsize(ins, 1) * 8))
        elif m in (M.MOVSX, M.MOVSXD):
            self.write(st, ins, 0, self.tr(_sx(self.operand(st, ins, 1), self.opsize(ins, 1) * 8), bits))
        elif m == M.CDQE:
            st.regs["rax"] = _sx(self.tr(st.regs.get("rax") if "rax" in st.regs else self.reg(st, ix.Register.RAX),
                                     32), 32)
        elif m == M.CWDE:
            self.set_reg(st, ix.Register.EAX, self.tr(_sx(self.reg(st, ix.Register.AX), 16), 32))
        elif m == M.LEA:
            self.write(st, ins, 0, self.tr(self.addr(st, ins), bits))
        elif m in (M.ADD, M.SUB, M.CMP):
            a, c = self.operand(st, ins, 0), self.operand(st, ins, 1)
            if m != M.ADD:
                st.flags = (self.tr(a, bits), c if isinstance(c, int) else _UNK, bits)
                if isinstance(c, int):
                    st.flags = (self.tr(a, bits), c & ((1 << bits) - 1), bits)
            else:
                st.flags = None
            if m != M.CMP:
                self.write(st, ins, 0, self.tr(_add(a, c) if m == M.ADD else _add(a, _neg(c)), bits))
        elif m in (M.AND, M.OR, M.XOR):
            a, c = self.operand(st, ins, 0), self.operand(st, ins, 1)
            st.flags = None
            if m == M.XOR and ins.op_count == 2 and ins.op0_kind == ix.OpKind.REGISTER and \
                    ins.op1_kind == ix.OpKind.REGISTER and ins.op0_register == ins.op1_register:
                v = 0
            elif isinstance(c, int):
                v = _bin({M.AND: "&", M.OR: "|", M.XOR: "^"}[m], a, c)
            elif isinstance(a, int) and m == M.AND:
                v = _bin("&", c, a)
            else:
                v = _UNK
            self.write(st, ins, 0, self.tr(v, bits))
        elif m in (M.SHL, M.SAL, M.SHR) and ins.op_count == 2:
            a, c = self.operand(st, ins, 0), self.operand(st, ins, 1)
            st.flags = None
            v = _bin("<<" if m != M.SHR else ">>", self.tr(a, bits), c & (bits - 1)) if isinstance(c, int) else _UNK
            self.write(st, ins, 0, self.tr(v, bits))
        elif m == M.IMUL and ins.op_count in (2, 3):
            a = self.operand(st, ins, 1 if ins.op_count == 3 else 0)
            c = self.operand(st, ins, 2 if ins.op_count == 3 else 1)
            st.flags = None
            v = _mul(a, c) if isinstance(c, int) else (_mul(c, a) if isinstance(a, int) else _UNK)
            self.write(st, ins, 0, self.tr(v, bits))
        elif m in (M.INC, M.DEC):
            st.flags = None
            self.write(st, ins, 0, self.tr(_add(self.operand(st, ins, 0), 1 if m == M.INC else _M64), bits))
        elif m == M.NEG:
            st.flags = None
            self.write(st, ins, 0, self.tr(_neg(self.operand(st, ins, 0)), bits))
        elif m == M.PUSH:
            self.push(st, self.operand(st, ins, 0))
        elif m == M.POP:
            self.write(st, ins, 0, self.pop(st))
        elif m == M.XCHG and ins.op_count == 2 and ins.op0_kind == ins.op1_kind == ix.OpKind.REGISTER:
            a, c = self.operand(st, ins, 0), self.operand(st, ins, 1)
            self.write(st, ins, 0, c)
            self.write(st, ins, 1, a)
        elif m == M.TEST:
            st.flags = None
        else:
            self.clobber(st, ins)
        return None

    def push(self, st: _State, v):
        w = self.bits // 8
        sp = ix.Register.RSP if self.bits == 64 else ix.Register.ESP
        a = self.norm(_add(self.reg(st, sp), _neg(w)))
        self.set_reg(st, sp, a)
        self.store(st, a, w, v)

    def pop(self, st: _State):
        w = self.bits // 8
        sp = ix.Register.RSP if self.bits == 64 else ix.Register.ESP
        a = self.reg(st, sp)
        v = self.load(st, a, w)
        self.set_reg(st, sp, self.norm(_add(a, w)))
        return v

    def clobber(self, st: _State, ins: ix.Instruction):
        st.flags = None
        for u in self._info.info(ins).used_registers():
            if u.access in _WRITES and ix.RegisterExt.is_gpr(u.register):
                name = _rname(u.register)
                st.regs[name] = ("s", f"{name}@{ins.ip:#x}", self.bits)  # a value maid does not model


# writable in the file but read-only once loaded: RELRO data and GOTs (not .got.plt, bound lazily)
_RELRO = (".got", ".data.rel.ro", "__got", "__auth_got", "__const", "__DATA_CONST")


def _read_only(b: "Binary", a: int) -> bool:
    sec = b.section_for(a)
    if sec is None or sec.nobits:
        return False
    if "W" not in sec.flags:
        return True
    return sec.name != ".got.plt" and sec.name.startswith(_RELRO)


def _const_part(a) -> int:
    if isinstance(a, int):
        return a
    if a[0] == "+":
        return a[2]
    return 0


def _is_frame(a) -> bool:
    """[rbp+K]: a frame slot whose address stays the same through the function."""
    return isinstance(a, tuple) and a[0] == "+" and a[1] == (("s", "rbp", 64),) or \
        isinstance(a, tuple) and a[0] == "+" and a[1] == (("s", "rbp", 32),)


def _is_stack(a) -> bool:
    syms = _syms(a, {})
    return bool(syms) and all(s in ("rsp", "rbp") for s in syms)


def _thunk_reg(b: "Binary", addr: int) -> str | None:
    """The register a get-PC thunk (mov R, [esp]; ret) loads, or None."""
    reg = b._pc_thunk_reg(addr) if hasattr(b, "_pc_thunk_reg") else None
    return _rname(reg) if reg is not None else None


def _writes(ev: _Evaluator, ins: "Insn", name) -> bool:
    if isinstance(name, tuple):  # a frame slot ("m", addr, size): a store through rbp at that offset
        try:
            dec = ev.decode(ins)
        except Exception:  # pragma: no cover
            return True
        if dec.op_count < 1 or dec.op0_kind != ix.OpKind.MEMORY or dec.memory_base not in (ix.Register.RBP,
                                                                                              ix.Register.EBP):
            return False
        disp = dec.memory_displacement
        if ev.bits == 32:
            disp = disp - (1 << 32) if disp >= 1 << 31 else disp
        mask = _M64 if ev.bits == 64 else 0xFFFFFFFF
        return dec.memory_index == ix.Register.NONE and (disp & mask) == name[1][2] & mask
    if ins.flow == "call":
        # A call clobbers the caller-saved registers, but linear order is not a path: a value the
        # compiler keeps live in one (a table base hoisted out of a dispatch loop) is never live
        # across a call on a real path, and the calls seen here belong to other blocks.
        return ins.target is not None and (ins.target == ins.end or _thunk_reg(ev.b, ins.target) == name)
    cache = _cache(ev.b, "writes")
    regs = cache.get(ins.addr)
    if regs is None:
        dec = ev.decode(ins)
        regs = cache[ins.addr] = frozenset(_rname(u.register) for u in ev._info.info(dec).used_registers()
                                           if u.access in _WRITES and ix.RegisterExt.is_gpr(u.register))
    return name in regs


def _ends_in_ret(lin: list["Insn"], k: int, before: int) -> bool:
    """lin[k] sits in a block that returns (an epilogue's pop, a return value): it reaches no later code."""
    for j in range(k + 1, min(before, k + 16)):
        f = lin[j].flow
        if f == "ret":
            return True
        if f in ("jump", "cjump", "ijump"):
            return False
    return False


def _cache(b: "Binary", what: str) -> dict:
    caches = b.__dict__.setdefault("_jt_cache", {})
    return caches.setdefault(what, {})


def _resolve_const(b: "Binary", lin: list["Insn"], before: int, name, depth: int,
                   func_lo: int | None = None) -> int | None:
    """The constant `name` holds at lin[before], from its last write earlier in linear order, within the
    function (from its symbol or unwind range, or back to the previous return when there is none)."""
    if before >= len(lin):
        return None
    key = (lin[before].addr, repr(name), depth, func_lo)
    cache = _cache(b, "const")
    if key not in cache:
        cache[key] = _resolve_const_uncached(b, lin, before, name, depth, func_lo)
    return cache[key]


def _resolve_const_uncached(b: "Binary", lin: list["Insn"], before: int, name, depth: int,
                            func_lo: int | None) -> int | None:
    ev = _Evaluator(b, lin, before, depth, func_lo)
    lo = max(0, before - MAX_DEF_LOOKBACK)
    for k in range(before - 1, lo - 1, -1):
        ins = lin[k]
        if ins.flow == "invalid" or (func_lo is not None and ins.addr < func_lo):
            return None
        if func_lo is None and ins.flow == "ret":
            return None
        if not _writes(ev, ins, name) or _ends_in_ret(lin, k, before):
            continue
        # evaluate the few instructions that end in the write: `call next; pop R; add R, K` needs three
        start = max(lo, k - 3)
        sub = _Evaluator(b, lin, start, depth, func_lo)
        st = _State(sub)
        for j in range(start, k + 1):
            if lin[j].flow in ("jump", "cjump", "ijump", "ret", "invalid"):
                st = _State(sub)  # a branch between: only what follows it is known on this path
                continue
            sub.step(st, lin[j], None)
        v = st.mem.get(repr(name)) if isinstance(name, tuple) else st.regs.get(name)
        # Only an address is taken from code before the path: a table base, the GOT, the image base.
        # A small number set earlier in linear order is usually some other path's value of a variable.
        if not isinstance(v, int):
            return None
        v &= _M64 if b.bitness == 64 else 0xFFFFFFFF
        return v if v >= 0x1000 and b.section_for(v) is not None else None
    return None


# ---------------------------------------------------------------------------- the path to a jump


def _path(lin: list["Insn"], idx: int, jumpers: dict[int, list[int]], pick: int = 0) -> list[int]:
    """Indexes into lin of the straight-line path ending at the jump lin[idx], oldest first. Where a
    block is entered only by jumps from several places, `pick` chooses which of them the path takes."""
    out = [idx]
    cur = idx
    merged = False
    while len(out) < MAX_PATH:
        prev = cur - 1
        here = lin[cur].addr
        falls = prev >= 0 and lin[prev].end == here and lin[prev].flow not in ("jump", "ijump", "ret", "invalid")
        if falls:
            cur = prev
        else:
            from_jumps = [j for j in jumpers.get(here, []) if j != cur]
            if len(from_jumps) == 1:
                cur = from_jumps[0]
            elif 1 < len(from_jumps) <= 64 and pick < len(from_jumps) and not merged:
                # the jump's own block is entered by jumps from several places (-O0 computed goto
                # shares one `jmp rax`): each way in reads the same table, so follow the one picked
                cur = from_jumps[pick]
                merged = True
            else:
                break
        out.append(cur)
    out.reverse()
    return out


# ---------------------------------------------------------------------------- results


@dataclass(frozen=True)
class JumpTable:
    jump: int
    table: int  # address of the first entry read
    targets: tuple[int, ...]  # one per case index, in order
    status: str  # resolved, candidates
    how: str  # what bounds the table: "bounds check", "index width", "mask", "scanned"
    fetch: int | None = None  # the instruction that loaded the case index from memory (bytecode dispatch)
    fetch_size: int | None = None  # bytes it loaded
    bias: int = 0  # case value = table index + bias, when the index is the fetched value less a constant
    kind: str = "switch"  # switch (targets inside the function), calls (a tail call through a table
    #                      of function pointers: the targets are other functions)


def _loader(b: "Binary"):
    width = b.bitness // 8

    def load(a: int, n: int) -> int:
        a &= _M64 if b.bitness == 64 else 0xFFFFFFFF
        if n == width:
            v = b.pointer_at(a)
            if v is None:
                raise _Unreadable(hex(a))
            return v
        sec = b.section_for(a)
        if sec is None or sec.exec and n > 4:
            raise _Unreadable(hex(a))
        raw = b.read(a, n)
        if len(raw) != n:
            raise _Unreadable(hex(a))
        return int.from_bytes(raw, "little")

    return load


def recover_table(b: "Binary", lin: list["Insn"], idx: int, jumpers: dict[int, list[int]] | None = None,
                  func: tuple[int, int] | None = None) -> JumpTable | None:
    """The table behind the indirect jump lin[idx], or None."""
    if jumpers is None:
        jumpers = _jumpers(lin)
    hit = _recover_path(b, lin, idx, jumpers, func, 0)
    if hit is None:  # a register taken from code before the path may be another path's value: without
        hit = _recover_path(b, lin, idx, jumpers, func, 0, lazy=False)  # them, it stays unknown
    k = idx  # the start of the jump's block: where several jumps may come in
    while k and lin[k - 1].end == lin[k].addr and lin[k - 1].flow not in ("jump", "cjump", "ijump", "ret",
                                                                           "invalid") \
            and lin[k].addr not in jumpers:
        k -= 1
    ways = len(jumpers.get(lin[k].addr, []))
    falls = k and lin[k - 1].end == lin[k].addr and lin[k - 1].flow not in ("jump", "ijump", "ret", "invalid")
    if hit is None and ways > 1 and not falls:
        for pick in range(1, min(ways, 8)):
            hit = _recover_path(b, lin, idx, jumpers, func, pick)
            if hit is not None:
                break
    return hit


def _recover_path(b: "Binary", lin: list["Insn"], idx: int, jumpers: dict[int, list[int]],
                  func: tuple[int, int] | None, pick: int, lazy: bool = True) -> JumpTable | None:
    path = _path(lin, idx, jumpers, pick)
    if func is not None:
        path = [k for k in path if lin[k].addr >= func[0]] or [idx]
    # A block entered by a jump may also be entered from a switch case or a loop maid does not see,
    # so what the path set before such a jump can be one way in among several: when the whole path
    # gives nothing, try it from after each jump in, nearest the indirect jump last.
    cuts = [n for n in range(1, len(path)) if path[n] != path[n - 1] + 1]
    for start in [0] + cuts[-3:]:
        hit = _eval_path(b, lin, idx, path[start:], func, lazy)
        if hit is not None:
            return hit
    return None


def _eval_path(b: "Binary", lin: list["Insn"], idx: int, path: list[int], func: tuple[int, int] | None,
               lazy: bool) -> JumpTable | None:
    jmp = lin[idx]
    ev = _Evaluator(b, lin, path[0], resolve_depth=3 if lazy else 0, lo=func[0] if func else None)
    st = _State(ev)
    target = None
    for n, k in enumerate(path):
        nxt = lin[path[n + 1]].addr if n + 1 < len(path) else None
        target = ev.step(st, lin[k], nxt)
    if target is None or target == _UNK or isinstance(target, int):
        return None
    bound = st.bound
    fetch, fetch_size = _fetch(ev, bound.expr if bound is not None and bound.expr != _UNK else target)
    bias = 0
    if fetch is not None and bound is not None and bound.expr != _UNK:
        # entry k handles the fetched value k - c0: a switch whose lowest case is K subtracts K first
        bsyms = _syms(bound.expr, {})
        if len(bsyms) == 1 and next(iter(bsyms)) in ev.origins:
            try:
                name = next(iter(bsyms))
                c0 = _eval(bound.expr, {name: 0}, _loader(b))
                c1 = _eval(bound.expr, {name: 1}, _loader(b))
                m = (1 << bound.bits) - 1
                if (c1 - c0) & m == 1 and (-c0) & m < 256:
                    bias = (-c0) & m
            except _Unreadable:
                pass
    if bound is not None and isinstance(bound.expr, tuple) and bound.expr != _UNK:
        # the compared value appears as is in the target (a case number computed by a lookup, as in a
        # yacc parser): it becomes the only unknown, whatever it was computed from
        swapped = _replace(target, bound.expr, ("s", "#case", bound.bits))
        if swapped is not target and _syms(swapped, {}) == {"#case": bound.bits}:
            target = swapped
            bound = _Bound(("s", "#case", bound.bits), bound.hi, bound.bits)
    syms = _syms(target, {})
    if len(syms) != 1:
        return None
    (sym, sbits), = syms.items()
    load = _loader(b)
    mask = 0xFFFFFFFF if b.bitness == 32 else _M64
    sec = b.section_for(jmp.addr)
    if sec is None:
        return None
    slot_load = _index_load(target)

    def at(env) -> tuple[int, int] | None:
        try:
            t = _eval(target, env, load) & mask
            slot = _eval(slot_load[1], env, load) & mask if slot_load else None
        except _Unreadable:
            return None
        return t, slot

    def inside(t: int, strict: bool) -> bool:
        if not sec.contains(t):
            return False
        if strict and func is not None:
            return func[0] <= t < func[1]
        return True

    if bound is not None and bound.expr != _UNK and _syms(bound.expr, {}) == {sym: sbits}:
        # solve bound.expr == case for the symbol: the compared value must be sym + c
        try:
            c0 = _eval(bound.expr, {sym: 0}, load)
            c1 = _eval(bound.expr, {sym: 1}, load)
        except _Unreadable:
            return None
        bmask = (1 << bound.bits) - 1
        if (c1 - c0) & bmask != 1:
            return None
        targets, slots = [], []
        for case in range(bound.hi + 1):
            env = {sym: (case - c0) & bmask}
            r = at(env)
            if r is None or not inside(r[0], False):
                return None
            targets.append(r[0])
            slots.append(r[1])
        table = min(s for s in slots if s is not None) if any(s is not None for s in slots) else 0
        return JumpTable(jmp.addr, table, tuple(targets), "resolved", "bounds check", fetch, fetch_size, bias)
    if slot_load is None:
        return None
    # no bounds check: the index's own range (a byte load, a mask) bounds the table, or nothing does
    span = _range(target, sym, sbits)
    if span is not None and span <= 256:
        seen: dict[int, int] = {}
        ok = True
        for v in range(span):
            r = at({sym: v})
            if r is None or r[1] is None:
                ok = False
                break
            seen.setdefault(r[1], r[0])
        if ok and seen:
            slots = sorted(seen)
            targets = [seen[s] for s in slots]
            if all(inside(t, True) for t in targets):
                return JumpTable(jmp.addr, slots[0], tuple(targets), "resolved",
                                 "mask" if _masked(target, sym) else "index width", fetch, fetch_size)
    # scan: read entries from index 0 while they land in the function
    if func is None:
        return None
    targets, first = [], None
    stride = slot_load[2]
    for v in range(MAX_SCAN):
        r = at({sym: v})
        if r is None or r[1] is None or not inside(r[0], True):
            break
        if first is None:
            first = r[1]
        elif r[1] != first + v * stride:
            break  # the index is not a plain table index
        targets.append(r[0])
    if len(targets) < 2 or first is None:
        return None
    return JumpTable(jmp.addr, first, tuple(targets), "candidates", "scanned", fetch, fetch_size)


def _fetch(ev: "_Evaluator", e) -> tuple[int, int] | tuple[None, None]:
    """The latest load (instruction, bytes) of at most four bytes the case index comes from, if any.
    A load from the frame is a spilled local, not a fetch, unless it holds a byte (-O0)."""
    loads = [ev.origins[n] for n in _syms(e, {}) if n in ev.origins and ev.origins[n][1] <= 4]
    return max(loads) if loads else (None, None)


def _replace(e, old, new):
    """e with every subexpression equal to old replaced by new (e itself when nothing matched)."""
    if e == old:
        return new
    if not isinstance(e, tuple) or e[0] in ("s", "?"):
        return e
    if e[0] == "+":
        terms = tuple(_replace(t, old, new) for t in e[1])
        return e if all(a is b for a, b in zip(terms, e[1])) else ("+", terms, e[2])
    if e[0] == "mg":
        a, c = _replace(e[1], old, new), _replace(e[2], old, new)
        return e if a is e[1] and c is e[2] else ("mg", a, c, e[3])
    inner = _replace(e[1], old, new)
    return e if inner is e[1] else (e[0], inner) + e[2:]


def _masked(e, sym: str) -> bool:
    if not isinstance(e, tuple) or e[0] in ("s", "?"):
        return False
    if e[0] == "&" and _syms(e[1], {}).keys() == {sym}:
        return True
    kids = _kids(e)
    return any(_masked(k, sym) for k in kids)


def _range(e, sym: str, sbits: int) -> int | None:
    """How many distinct values of the symbol can change the table slot read: 2**bits of a narrow
    symbol, or the mask applied to it."""
    load = _index_load(e)
    if load is None:
        return None
    idx = load[1]
    best = 1 << sbits if sbits <= 16 else None
    m = _mask_of(idx, sym)
    if m is not None and (best is None or m + 1 < best):
        best = m + 1
    return best


def _mask_of(e, sym: str) -> int | None:
    if not isinstance(e, tuple) or e[0] in ("s", "?"):
        return None
    if e[0] == "&" and _syms(e[1], {}).keys() == {sym} and e[2] < 4096:
        return e[2]
    kids = _kids(e)
    for k in kids:
        m = _mask_of(k, sym)
        if m is not None:
            return m
    return None


def _jumpers(lin: list["Insn"]) -> dict[int, list[int]]:
    out: dict[int, list[int]] = {}
    for k, ins in enumerate(lin):
        if ins.flow in ("jump", "cjump") and ins.target is not None:
            out.setdefault(ins.target, []).append(k)
    return out


def _func_spans(b: "Binary") -> tuple[list[int], list[int]]:
    """Function extents from symbols, else from unwind data (.eh_frame, .pdata) in stripped files."""
    spans = dict(getattr(b, "func_ranges", {}) or {})
    spans.update({a: size for a, (_, size) in b.symbols.items() if size})
    ordered = sorted((a, a + size) for a, size in spans.items() if size > 0 and b.in_code(a))
    return [s for s, _ in ordered], [e for _, e in ordered]


def recover(b: "Binary", insns: list["Insn"], idx: int) -> tuple[int, list[int]] | None:
    """(table address, case targets) for the indirect jump insns[idx] when the table is resolved."""
    hit = recover_table(b, insns, idx)
    if hit is None or hit.status != "resolved":
        return None
    return hit.table, list(hit.targets)


def scan_all(b: "Binary") -> dict[int, JumpTable]:
    out: dict[int, JumpTable] = {}
    starts, ends = _func_spans(b)
    for insns in b.sweep().values():
        jumpers = None
        for i, ins in enumerate(insns):
            if ins.flow != "ijump":
                continue
            if jumpers is None:
                jumpers = _jumpers(insns)
            k = bisect.bisect_right(starts, ins.addr) - 1
            func = (starts[k], ends[k]) if k >= 0 and ins.addr < ends[k] else None
            try:
                hit = recover_table(b, insns, i, jumpers, func)
            except (RecursionError, ValueError, OverflowError):
                hit = None
            if hit:
                out[ins.addr] = _kind(hit, func, set(starts))
    return out


def _kind(t: JumpTable, func: tuple[int, int] | None, starts: set[int]) -> JumpTable:
    """A table whose entries are function starts, or leave the function, is a tail call through a
    table of function pointers (`return handlers[i](x)`), not a switch: its targets are functions."""
    own = func[0] if func else None
    outside = func is not None and any(not func[0] <= x < func[1] for x in t.targets)
    entry = any(x in starts and x != own for x in t.targets)
    if outside and (entry or not any(func[0] <= x < func[1] for x in t.targets)) or entry and func is None:
        return JumpTable(t.jump, t.table, t.targets, t.status, t.how, t.fetch, t.fetch_size, t.bias, "calls")
    return t


def scan(b: "Binary") -> dict[int, tuple[int, list[int]]]:
    """Resolved tables only: indirect jump -> (table address, case targets)."""
    return {a: (t.table, list(t.targets)) for a, t in scan_all(b).items()
            if t.status == "resolved" and t.kind == "switch"}

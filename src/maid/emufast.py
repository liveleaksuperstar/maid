"""Compiled steps for emulate.Machine: the common instructions of a decode loop, turned once into a
Python closure with their operands resolved, so a loop that runs a million times does not ask
iced-x86 about its operands a million times.

Each closure has the exact effect Machine.step would have (same flags, same memory checks, same
stops), and anything it does not cover goes to Machine.step. tests/test_payload.py runs both on
the same code and compares registers, flags and memory.
"""

from __future__ import annotations

import iced_x86 as ix

from .emulate import _HIGH8, _IMM, CC, PAGE, M, Stop, _mask, _msize, _rinfo, _signed

_ALU = {M.ADD, M.SUB, M.CMP, M.AND, M.OR, M.XOR, M.TEST, M.ADC, M.SBB}


def _reg_get(m, r: int):
    full, size = _rinfo(r)
    regs = m.regs
    if r in _HIGH8:
        return lambda: (regs.get(full, 0) >> 8) & 0xFF
    mask = (1 << (size * 8)) - 1
    return lambda: regs.get(full, 0) & mask


def _reg_set(m, r: int):
    full, size = _rinfo(r)
    regs = m.regs
    if r in _HIGH8:
        def set_high(v):
            regs[full] = (regs.get(full, 0) & ~0xFF00) | ((v & 0xFF) << 8)
        return set_high
    mask = (1 << (size * 8)) - 1
    if 4 <= size <= 8:  # a 32-bit write clears the upper half
        def set_wide(v):
            regs[full] = v & mask
        return set_wide

    def set_part(v):
        regs[full] = (regs.get(full, 0) & ~mask) | (v & mask)
    return set_part


def _addr(m, ins):
    """A closure giving the memory operand's address, or None for the cases left to Machine.step."""
    if ins.memory_segment in (ix.Register.FS, ix.Register.GS):
        return None
    if ins.is_ip_rel_memory_operand:
        a = ins.ip_rel_memory_address
        return lambda: a
    disp, mask = ins.memory_displacement, _mask(m.bits)
    base, index, scale = ins.memory_base, ins.memory_index, ins.memory_index_scale
    regs = m.regs
    if base != ix.Register.NONE and index == ix.Register.NONE:
        bf, bs = _rinfo(base)
        bm = (1 << (bs * 8)) - 1
        return lambda: (disp + (regs.get(bf, 0) & bm)) & mask
    if base != ix.Register.NONE:
        bf, bs = _rinfo(base)
        xf, xs = _rinfo(index)
        bm, xm = (1 << (bs * 8)) - 1, (1 << (xs * 8)) - 1
        return lambda: (disp + (regs.get(bf, 0) & bm) + (regs.get(xf, 0) & xm) * scale) & mask
    if index != ix.Register.NONE:
        xf, xs = _rinfo(index)
        xm = (1 << (xs * 8)) - 1
        return lambda: (disp + (regs.get(xf, 0) & xm) * scale) & mask
    return lambda: disp & mask


def _mem_get(m, addr, n: int):
    pages, full = m.pages, m._full

    def get():
        a = addr()
        pn, off = divmod(a, PAGE)
        if off + n <= PAGE:
            p = pages.get(pn)
            if p is not None and (full.get(pn) or m.heap_lo <= a and a + n <= m.heap_hi):
                return int.from_bytes(p[off:off + n], "little")
        return int.from_bytes(m.read(a, n), "little")
    return get


def _mem_set(m, addr, n: int):
    pages, full, dirty, execp, lim = m.pages, m._full, m.dirty, m._execp, m.lim
    ones = b"\x01" * n

    def put(v):
        a = addr()
        pn, off = divmod(a, PAGE)
        if off + n <= PAGE:
            p, d = pages.get(pn), dirty.get(pn)
            if p is not None and d is not None and execp.get(pn) is False and (
                    full.get(pn) or m.heap_lo <= a and a + n <= m.heap_hi):
                fresh = d[off:off + n].count(0)
                if fresh:
                    if m.written + fresh > lim.write_bytes:
                        raise Stop(f"wrote more than {lim.write_bytes} bytes")
                    m.written += fresh
                    d[off:off + n] = ones
                p[off:off + n] = (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
                return
        m.write(a, (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little"))
        m._exec_page(pn)  # cached for the fast path above
    return put


def _operand(m, ins, i: int, bits: int):
    """(getter, setter or None) for operand i, or None when Machine.step must handle it."""
    k = ins.op_kind(i)
    if k == ix.OpKind.REGISTER:
        r = ins.op_register(i)
        if _rinfo(r)[1] > 8:  # vector registers
            return None
        return _reg_get(m, r), _reg_set(m, r)
    if k == ix.OpKind.MEMORY:
        addr = _addr(m, ins)
        if addr is None:
            return None
        n = _msize(ins.memory_size)
        if n not in (1, 2, 4, 8):
            return None
        return _mem_get(m, addr, n), _mem_set(m, addr, n)
    if k in _IMM:
        v = ins.immediate(i) & _mask(bits)
        return (lambda: v), None
    return None


def compile_insn(m, ins):
    """A closure f(depth) -> (next pc, depth) for ins, or None to use Machine.step."""
    mn, nxt = ins.mnemonic, ins.next_ip
    if ins.is_string_instruction or ins.has_rep_prefix or ins.has_repe_prefix or ins.has_repne_prefix \
            or ins.is_privileged:
        return None
    flags = m.flags
    if ins.is_jcc_short_or_near:
        t, cc = ins.near_branch_target, ins.condition_code
        test = _COND.get(cc)
        if test is None:
            return None
        return lambda d: (t if test(flags) else nxt, d)
    if ins.is_jmp_short_or_near:
        t = ins.near_branch_target
        return lambda d: (t, d)
    if not ins.op_count:
        return None
    bits = m.width(ins, 0)
    if mn == M.MOV and bits in (8, 16, 32, 64):
        dst, src = _operand(m, ins, 0, bits), _operand(m, ins, 1, bits)
        if not dst or not src or dst[1] is None:
            return None
        g, s = src[0], dst[1]

        def mov(d):
            s(g())
            return nxt, d
        return mov
    if mn in (M.MOVZX, M.MOVSX, M.MOVSXD):
        sb = m.width(ins, 1)
        dst, src = _operand(m, ins, 0, bits), _operand(m, ins, 1, sb)
        if not dst or not src:
            return None
        g, s, bm = src[0], dst[1], _mask(bits)
        if mn == M.MOVZX:
            def movzx(d):
                s(g())
                return nxt, d
            return movzx

        def movsx(d):
            s(_signed(g(), sb) & bm)
            return nxt, d
        return movsx
    if mn == M.LEA:
        addr = _addr(m, ins)
        if addr is None:
            return None
        s = _reg_set(m, ins.op_register(0))

        def lea(d):
            s(addr())
            return nxt, d
        return lea
    if mn in _ALU and bits:
        a_op, b_op = _operand(m, ins, 0, bits), _operand(m, ins, 1, bits)
        if not a_op or not b_op:
            return None
        ga, sa, gb = a_op[0], a_op[1], b_op[0]
        keep = mn not in (M.CMP, M.TEST)
        if keep and sa is None:
            return None
        if mn in (M.ADD, M.ADC):
            carry = mn == M.ADC

            def op(d):
                r = m._add(ga(), gb(), bits, flags["cf"] if carry else 0)
                sa(r)
                return nxt, d
            return op
        if mn in (M.SUB, M.SBB, M.CMP):
            borrow = mn == M.SBB

            def op(d):
                r = m._sub(ga(), gb(), bits, flags["cf"] if borrow else 0)
                if keep:
                    sa(r)
                return nxt, d
            return op
        f = {M.AND: int.__and__, M.TEST: int.__and__, M.OR: int.__or__, M.XOR: int.__xor__}[mn]

        def op(d):
            r = m._logic(f(ga(), gb()), bits)
            if keep:
                sa(r)
            return nxt, d
        return op
    if mn in (M.INC, M.DEC) and bits:
        a_op = _operand(m, ins, 0, bits)
        if not a_op:
            return None
        ga, sa = a_op
        inc = mn == M.INC

        def incdec(d):
            cf = flags["cf"]
            r = m._add(ga(), 1, bits) if inc else m._sub(ga(), 1, bits)
            flags["cf"] = cf
            sa(r)
            return nxt, d
        return incdec
    if mn == M.XCHG and bits:
        a_op, b_op = _operand(m, ins, 0, bits), _operand(m, ins, 1, bits)
        if not a_op or not b_op:
            return None

        def xchg(d):
            x, y = a_op[0](), b_op[0]()
            a_op[1](y)
            b_op[1](x)
            return nxt, d
        return xchg
    if mn in (M.SHL, M.SAL, M.SHR, M.SAR, M.ROL, M.ROR, M.RCL, M.RCR) and bits:
        a_op = _operand(m, ins, 0, bits)
        c_op = _operand(m, ins, 1, 8) if ins.op_count > 1 else ((lambda: 1), None)
        if not a_op or not c_op or a_op[1] is None:
            return None
        ga, sa, gc, cm = a_op[0], a_op[1], c_op[0], 0x3F if bits == 64 else 0x1F
        value = m.shift_value
        from .emulate import zero_extends
        zx = zero_extends(m, ins, bits)  # a count of 0 still clears a 32-bit register's upper half

        def shift(d):
            a = ga()
            r = value(mn, a, gc() & cm, bits)
            if r is not None:
                sa(r)
            elif zx:
                sa(a)
            return nxt, d
        return shift
    if mn == M.IMUL and ins.op_count >= 2 and bits:
        three = ins.op_count == 3
        a_op = _operand(m, ins, 1 if three else 0, bits)
        b_op = _operand(m, ins, 2 if three else 1, bits)
        d_op = _operand(m, ins, 0, bits)
        if not a_op or not b_op or not d_op or d_op[1] is None:
            return None
        ga, gb, sd, value = a_op[0], b_op[0], d_op[1], m.imul_value

        def imul(d):
            sd(value(ga(), gb(), bits))
            return nxt, d
        return imul
    return None


_COND = {
    CC.O: lambda f: f["of"] == 1, CC.NO: lambda f: f["of"] == 0, CC.B: lambda f: f["cf"] == 1,
    CC.AE: lambda f: f["cf"] == 0, CC.E: lambda f: f["zf"] == 1, CC.NE: lambda f: f["zf"] == 0,
    CC.BE: lambda f: f["cf"] == 1 or f["zf"] == 1, CC.A: lambda f: f["cf"] == 0 and f["zf"] == 0,
    CC.S: lambda f: f["sf"] == 1, CC.NS: lambda f: f["sf"] == 0, CC.P: lambda f: f["pf"] == 1,
    CC.NP: lambda f: f["pf"] == 0, CC.L: lambda f: f["sf"] != f["of"], CC.GE: lambda f: f["sf"] == f["of"],
    CC.LE: lambda f: f["zf"] == 1 or f["sf"] != f["of"], CC.G: lambda f: f["zf"] == 0 and f["sf"] == f["of"],
}

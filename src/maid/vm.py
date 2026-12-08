"""Bytecode interpreters: a loop that fetches a byte through a moving pointer and dispatches on it.

Virtualising obfuscators and custom script engines hide logic in bytecode; the handler table is
the thing to dissect (BAR: agents solved 6 of 8 VM tasks by writing a bytecode disassembler).
Decompiled C of a dispatcher hides the machine's state in a giant switch, so maid keeps the
disassembly for these functions and adds a `vm` task that lists every handler.

Shape: a switch jump table (jumptables.py) whose index was loaded, a few instructions before the
jump, as a byte from memory through a register the function also advances, and a jump back to the
dispatcher from somewhere below it (the loop).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .inventory import function_at

MIN_CASES = 8
MAX_HANDLERS = 64
HANDLER_INSNS = 12
FETCH_RE = re.compile(r"^movzx (\w+), byte ptr \[(\w+)(?:\+[^\]]*)?\]$")


@dataclass(frozen=True)
class Interp:
    func_lo: int
    func: str
    dispatch: int  # the indirect jump
    table: int
    targets: tuple[int, ...]
    fetch: int  # the byte load
    pc: str  # the register that points into the bytecode


def _r64(r: str) -> str:
    return {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi", "edi": "rdi", "ebp": "rbp"}.get(
        r, r[:-1] if re.fullmatch(r"r\d+d", r) else r)


def interpreters(b) -> list[Interp]:
    cached = getattr(b, "_interpreters", None)
    if cached is not None:
        return cached
    out = []
    for jmp, (table, targets) in b.jump_tables().items():
        if len(set(targets)) < MIN_CASES:
            continue
        f = function_at(b, jmp)
        if f is None:
            continue
        insns = list(b.decode(f.lo, f.hi))
        k = next((i for i, x in enumerate(insns) if x.addr == jmp), None)
        if k is None:
            continue
        fetch = next((x for x in reversed(insns[max(0, k - 10):k]) if FETCH_RE.match(x.text)), None)
        if fetch is None:
            continue
        pc = _r64(FETCH_RE.match(fetch.text)[2])
        steps = any(re.match(rf"^(?:add|inc|lea) {pc}\b", x.text) or re.match(rf"^(?:add|inc|lea) e{pc[1:]}\b", x.text)
                    for x in insns)
        loops = any(x.target is not None and x.flow in ("jump", "cjump") and fetch.addr - 0x40 <= x.target <= jmp
                    and x.addr > jmp for x in insns)
        if steps and loops and not any(o.func_lo == f.lo for o in out):  # one task per function
            out.append(Interp(f.lo, f.name, jmp, table, tuple(targets), fetch.addr, pc))
    b._interpreters = out
    return out


def is_interpreter(b, func_lo: int) -> bool:
    return any(i.func_lo == func_lo for i in interpreters(b))

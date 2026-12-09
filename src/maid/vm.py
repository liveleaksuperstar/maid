"""Bytecode interpreters: a loop that fetches a byte through a moving pointer and dispatches on it.

Virtualising obfuscators and custom script engines hide logic in bytecode; the handler table is
the thing to dissect (BAR: agents solved 6 of 8 VM tasks by writing a bytecode disassembler).
Decompiled C of a dispatcher hides the machine's state in a giant switch, so maid keeps the
disassembly for these functions and adds a `vm` task that lists every handler.

Shape: a jump table (jumptables.py) whose case index the path to the jump loaded as one byte from
memory, in a loop: a jump back from below the dispatch, or one dispatch jump per handler through the
same table (threaded code). -O0 builds that spill the byte to the stack first count too.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .inventory import function_at

MIN_CASES = 8
MAX_HANDLERS = 64
HANDLER_INSNS = 12


@dataclass(frozen=True)
class Interp:
    func_lo: int
    func: str
    dispatch: int  # the indirect jump
    table: int
    targets: tuple[int, ...]
    fetch: int  # the byte load
    pc: str  # the register that points into the bytecode
    bias: int = 0  # opcode = table index + bias (a `sub eax, 3` or `dec` ahead of the bounds check)


def _r64(r: str) -> str:
    return {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi", "edi": "rdi", "ebp": "rbp"}.get(
        r, r[:-1] if re.fullmatch(r"r\d+d", r) else r)


def _fam(r: str) -> str:
    """eax, rax, ax, al -> a; r8d, r8b, r8 -> r8: the register whatever its width."""
    r = r.lower()
    m = re.fullmatch(r"(r\d+)[dwb]?", r)
    if m:
        return m[1]
    m = re.fullmatch(r"[re]?([abcd])[xlh]|([abcd])l", r)
    if m:
        return m[1] or m[2]
    m = re.fullmatch(r"[re]?(si|di|bp|sp)l?", r)
    return m[1] if m else r


def _bias(insns, fetch_reg: str) -> int:
    """What the code subtracts from the fetched byte before indexing the table: a switch whose lowest
    case is K is compiled as `sub eax, K` (or `dec`, `add eax, -K`, `lea r, [rax-K]`) ahead of the
    bounds check, so table entry i handles opcode i + K."""
    fam, bias = _fam(fetch_reg), 0
    for x in insns:
        t = x.text
        m = re.match(r"^(sub|add) (\w+), (-?0x[0-9a-f]+|-?\d+)$", t)
        if m and _fam(m[2]) == fam:
            k = int(m[3], 0)
            if k >= 1 << 31:
                k -= 1 << 32
            bias += k if m[1] == "sub" else -k
            continue
        m = re.match(r"^(dec|inc) (\w+)$", t)
        if m and _fam(m[2]) == fam:
            bias += 1 if m[1] == "dec" else -1
            continue
        m = re.match(r"^lea (\w+), \[(\w+)([+-]0x[0-9a-f]+)\]$", t)
        if m and _fam(m[2]) == fam:
            bias -= int(m[3], 16)
            fam = _fam(m[1])
            continue
        m = re.match(r"^(?:movzx|movsx|movsxd|mov) (\w+), (\w+)$", t)
        if m and _fam(m[2]) == fam:
            fam = _fam(m[1])
    return bias if 0 <= bias < 256 else 0


def interpreters(b) -> list[Interp]:
    """Dispatchers: a jump table (resolved or candidates) of at least MIN_CASES handlers whose case
    index was loaded as one byte (jumptables.JumpTable.fetch), inside a loop: a jump from below the
    dispatch back above it, or several dispatch jumps through the same table (threaded code, one
    `goto *ops[*pc++]` per handler)."""
    cached = getattr(b, "_interpreters", None)
    if cached is not None:
        return cached
    out = []
    details = b.jump_table_details()
    shared: dict[int, int] = {}
    for t in details.values():
        shared[t.table] = shared.get(t.table, 0) + 1
    for jmp, t in sorted(details.items()):
        if t.kind != "switch" or t.fetch is None or len(set(t.targets)) < MIN_CASES:
            continue
        f = function_at(b, jmp)
        if f is None or any(o.func_lo == f.lo for o in out):  # one task per function
            continue
        insns = list(b.decode(f.lo, f.hi))
        fetch = next((x for x in insns if x.addr == t.fetch), None)
        if fetch is None:
            continue
        loops = shared[t.table] > 1 or any(
            x.target is not None and x.flow in ("jump", "cjump") and x.addr > jmp and f.lo <= x.target <= jmp
            for x in insns) or any(tgt <= t.fetch for tgt in t.targets)
        if not loops:
            continue
        pc = _pc(fetch.text)
        if t.fetch_size != 1 and not _steps(insns, pc):  # a 16- or 32-bit opcode (regex engines use
            continue  # them): only through a pointer the function advances, not any field in a loop
        out.append(Interp(f.lo, f.name, jmp, t.table, tuple(t.targets), fetch.addr, pc, t.bias))
    b._interpreters = out
    return out


def _steps(insns, pc: str) -> bool:
    regs = [r for r in pc.split("+") if r not in ("rbp", "rsp", "?")]
    def stepped(r: str, text: str) -> bool:  # the pointer moves by a constant: add r, 4; inc r; lea r, [r+8]
        alias = rf"(?:{r}|e{r[1:]}|{r}d)"
        return bool(re.match(rf"^(?:add {alias}, (?:0x)?[0-9a-f]+|inc {alias}|lea {alias}, \[{r}\+(?:0x)?[0-9a-f]+\])$",
                             text))
    return any(stepped(r, x.text) for r in regs for x in insns)


def _pc(text: str) -> str:
    """The bytecode pointer, from the fetch's memory operand: [r14+rbp] -> r14+rbp, [rdi-1] -> rdi."""
    m = re.search(r"\[([^\]]+)\]", text)
    if not m:
        return "?"
    regs = [r for r in re.split(r"[+\-*]", m[1]) if r and not r[0].isdigit()]
    return "+".join(_r64(r) for r in regs) or "?"


def is_interpreter(b, func_lo: int) -> bool:
    return any(i.func_lo == func_lo for i in interpreters(b))

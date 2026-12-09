"""Switch jump tables: the indirect jumps compilers emit for `switch`, resolved to their cases.

Recognised shapes (gcc and clang, -O1 and up):

  absolute   cmp r, N; ja default; ...; jmp qword ptr [r*8+T]          (x86-64 non-PIC, i386)
  relative   cmp r, N; ja default; lea b, [T]; movsxd r, [b+i*4];
             add r, b; jmp r                                           (x86-64 PIC)
  GOT-based  call get_pc_thunk; add g, K; ...; cmp i, N; ja default;
             add g, [g+i*4+D]; jmp g                                    (i386 PIC)

The table size comes from the bounds check; every entry must land in the same code section or
recovery is abandoned for that jump. Reads go through Binary.read, which is bounds-checked.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .binary import Binary, Insn

MAX_CASES = 1024
LOOKBACK = 12

_ABS = re.compile(r"^jmp (?:qword|dword) ptr \[(\w+)\*(4|8)\+(0x[0-9a-f]+)\]$")
_REG = re.compile(r"^jmp (\w+)$")
_LEA = re.compile(r"^lea (\w+), \[(0x[0-9a-f]+)\]$")
_MOVSXD = re.compile(r"^movsxd (\w+), (?:dword ptr )?\[(\w+)\+(\w+)\*4\]$")
_ADDREG = re.compile(r"^add (\w+), ([a-z][a-z0-9]*)$")
_ADDGOT = re.compile(r"^add (\w+), (?:dword ptr )?\[(\w+)\+(\w+)\*4([+-]0x[0-9a-f]+)?\]$")
_ADDIMM = re.compile(r"^add (\w+), (0x[0-9a-f]+)$")
_CMP = re.compile(r"^cmp (\w+|byte ptr \[[^\]]+\]), (0x[0-9a-f]+|\d+)$")  # a byte compared in memory: bytecode dispatch


_FLAG_NEUTRAL = {"lea", "mov", "movzx", "movsx", "movsxd", "nop"}


def _bound(window: list["Insn"]) -> int | None:
    """Entries in the table, from the last `cmp r, N` + `ja`/`jae` before the jump."""
    for k in range(len(window) - 1, 0, -1):
        j = window[k]
        if j.mnemonic in ("ja", "jae", "jnbe", "jnb"):
            # the cmp may sit a few instructions earlier when the compiler schedules flag-neutral
            # instructions (lea, mov, movzx) between it and the branch (gcc 13 -O2)
            m = None
            for p in range(k - 1, max(-1, k - 4), -1):
                m = _CMP.match(window[p].text)
                if m or window[p].mnemonic not in _FLAG_NEUTRAL:
                    break
            if m:
                n = int(m[2], 0)
                return n + 1 if j.mnemonic in ("ja", "jnbe") else n
    return None


def _entries(b: "Binary", at: int, n: int, width: int, signed: bool) -> list[int] | None:
    raw = b.read(at, n * width)
    if len(raw) != n * width:
        return None
    return [int.from_bytes(raw[i * width:(i + 1) * width], "little", signed=signed) for i in range(n)]


def recover(b: "Binary", insns: list["Insn"], idx: int) -> tuple[int, list[int]] | None:
    """(table address, case targets) for the indirect jump insns[idx], or None."""
    jmp = insns[idx]
    window = insns[max(0, idx - LOOKBACK):idx + 1]
    n = _bound(window)
    if not n or n > MAX_CASES:
        return None
    sec = b.section_for(jmp.addr)
    if sec is None:
        return None
    targets: list[int] | None = None
    table = None
    text = jmp.text[8:] if jmp.text.startswith("notrack ") else jmp.text  # CET: notrack jmp
    m = _ABS.match(text)
    if m:
        width = int(m[2])
        table = int(m[3], 16)
        targets = _entries(b, table, n, width, False)
    else:
        m = _REG.match(text)
        if not m:
            return None
        r = m[1]
        prev = [w.text for w in window[:-1]]
        add = next((p for p in reversed(prev) if _ADDREG.match(p) and _ADDREG.match(p)[1] == r), None)
        if add:  # x86-64 PIC: entries are int32 offsets from the table
            base = _ADDREG.match(add)[2]
            lea = next((_LEA.match(p) for p in reversed(prev) if _LEA.match(p) and _LEA.match(p)[1] == base), None)
            mov = next((_MOVSXD.match(p) for p in reversed(prev)
                        if _MOVSXD.match(p) and _MOVSXD.match(p)[1] == r and _MOVSXD.match(p)[2] == base), None)
            if lea and mov:
                table = int(lea[2], 16)
                offs = _entries(b, table, n, 4, True)
                targets = [(table + o) & 0xFFFFFFFFFFFFFFFF for o in offs] if offs is not None else None
        else:  # i386 PIC: add g, [g+i*4+D] with g = GOT from the get-PC thunk
            got_add = next((_ADDGOT.match(p) for p in reversed(prev)
                            if _ADDGOT.match(p) and _ADDGOT.match(p)[1] == r == _ADDGOT.match(p)[2]), None)
            got = _got_value(b, insns[max(0, idx - 60):idx + 1], r)
            if got_add and got is not None:
                disp = int(got_add[4].replace("+", ""), 16) if got_add[4] else 0
                table = (got + disp) & 0xFFFFFFFF
                offs = _entries(b, table, n, 4, True)
                targets = [(got + o) & 0xFFFFFFFF for o in offs] if offs is not None else None
    if not targets or table is None or not all(sec.contains(t) for t in targets):
        return None
    return table, targets


def _got_value(b: "Binary", window: list["Insn"], reg: str) -> int | None:
    """reg's value after `call thunk; add reg, K` earlier in the window (i386 PIC)."""
    for k in range(len(window) - 1, 0, -1):
        m = _ADDIMM.match(window[k].text)
        if not m or m[1] != reg:
            continue
        prev = window[k - 1]
        if prev.flow == "call" and prev.target is not None:  # gcc: call __x86.get_pc_thunk.R
            return (prev.end + int(m[2], 16)) & 0xFFFFFFFF
        if k >= 2 and prev.text == f"pop {reg}" and window[k - 2].flow == "call" \
                and window[k - 2].target == window[k - 2].end:  # clang: call next; pop R
            return (window[k - 2].end + int(m[2], 16)) & 0xFFFFFFFF
    return None


def scan(b: "Binary") -> dict[int, tuple[int, list[int]]]:
    out: dict[int, tuple[int, list[int]]] = {}
    for insns in b.sweep().values():
        for i, ins in enumerate(insns):
            if ins.flow == "ijump":
                hit = recover(b, insns, i)
                if hit:
                    out[ins.addr] = hit
    return out

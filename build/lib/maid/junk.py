"""Junk-code clusters: thousands of generated functions that only stall an analyst.

Loaders such as Lumma pad their code with generated functions (3,369 in one sample) that do
arithmetic on random constants, call no imports, touch no strings, and sit next to each other.
One task per function would swamp a small model and the board. A run of such functions is
collapsed into one `junk` task: the rules describe it as a whole, and its members count as
covered once that task is verified. Real code that happens to be pure arithmetic (codecs, math)
is protected by three conditions: the cluster is long, its functions carry no symbol names, and
they look generated (many large random immediates, or many functions with the same shape).
"""

from __future__ import annotations

from dataclasses import dataclass

from .binary import Binary
from .inventory import Item

MIN_CLUSTER = 64
ARITH = frozenset({
    "add", "sub", "xor", "and", "or", "not", "neg", "imul", "mul", "div", "idiv", "shl", "shr", "sar", "sal",
    "rol", "ror", "mov", "movzx", "movsx", "movsxd", "lea", "cmp", "test", "inc", "dec", "push", "pop", "ret",
    "nop", "cdq", "cdqe", "cqo", "cwde", "xchg", "bswap", "adc", "sbb", "call", "jmp", "leave", "endbr64",
    "endbr32",
})


@dataclass
class Shape:
    insns: int
    arith: float  # share of instructions that are arithmetic, moves, stack ops or plain jumps
    big_imm: float  # share of instructions with an immediate above 0xff
    clean: bool  # no import call, no string or import-slot reference
    shape: int  # hash of the mnemonic sequence


def shape(b: Binary, f: Item, plt: dict[int, str]) -> Shape:
    insns = b.decode(f.lo, f.hi, limit=4096)
    insns = [i for i in insns if not i.pad]
    if not insns:
        return Shape(0, 0.0, 0.0, False, 0)
    arith = sum(1 for i in insns if i.mnemonic in ARITH or i.flow == "cjump" or i.mnemonic.startswith(("set", "cmov")))
    big = sum(1 for i in insns if any(abs(v) > 0xFF for v in i.imms))
    clean = True
    for i in insns:
        if i.target is not None and i.target in plt:
            clean = False
        if i.flow in ("icall", "ijump"):
            clean = False
        for r in i.refs:
            if r in b.got_names or r in plt or b.string_at(r) is not None:
                clean = False
        if not clean:
            break
    return Shape(len(insns), arith / len(insns), big / len(insns), clean, hash(tuple(i.mnemonic for i in insns)))


def clusters(b: Binary, items: list[Item], min_size: int = MIN_CLUSTER) -> list[list[Item]]:
    """Runs of adjacent generated-looking functions, at least min_size long."""
    funcs = sorted((i for i in items if i.kind == "func"), key=lambda i: i.lo)
    plt = b.plt_names()
    out: list[list[Item]] = []
    run: list[tuple[Item, Shape]] = []

    def close():
        if len(run) >= min_size and _generated([s for _, s in run]):
            out.append([f for f, _ in run])
        run.clear()

    for f in funcs:
        s = shape(b, f, plt)
        junk = (f.source not in ("symbol", "entry") and f.lo != b.entry and s.clean and s.insns >= 3
                and s.arith >= 0.9)
        if junk and (not run or run[-1][0].section == f.section):
            run.append((f, s))
        else:
            close()
            if junk:
                run.append((f, s))
    close()
    return out


def _generated(shapes: list[Shape]) -> bool:
    big = sum(s.big_imm for s in shapes) / len(shapes)
    seen: dict[int, int] = {}
    for s in shapes:
        seen[s.shape] = seen.get(s.shape, 0) + 1
    repeated = sum(n for n in seen.values() if n > 1) / len(shapes)
    return big >= 0.2 or repeated >= 0.3

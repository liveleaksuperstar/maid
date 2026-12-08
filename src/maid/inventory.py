"""Partition every executable byte of the binary into functions and non-function regions.

The partition is what makes "fully dissected" measurable: each function and each region
becomes exactly one kanban task, and together they cover every executable byte once.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .binary import PADDING_MNEMONICS, Binary


@dataclass(frozen=True)
class Item:
    kind: str  # "func" or "region"
    lo: int
    hi: int
    name: str
    section: str
    source: str  # entry, symbol, call, pointer, gap, plt

    @property
    def key(self) -> str:
        return f"{self.lo:#x}"

    def as_dict(self) -> dict:
        return asdict(self) | {"key": self.key}


def discover(b: Binary) -> list[Item]:
    sweep = b.sweep()
    boundaries = {i.addr for s in b.code_sections for i in sweep.get(s.name, [])}
    starts: dict[int, str] = {}
    if b.in_code(b.entry):
        starts[b.entry] = "entry"
    for a in b.symbols:
        if b.in_code(a):
            starts[a] = "symbol"
    for s in b.code_sections:
        if s.name in (".init", ".fini"):  # ELF init/fini sections are single functions
            starts.setdefault(s.addr, "section")
    for a in b.data_pointers():
        if a in boundaries:
            starts.setdefault(a, "data-pointer")
    for s in b.code_sections:
        insns = sweep.get(s.name, [])
        # ret/jmp, then alignment padding, then a 16-aligned instruction: a new function begins
        i = 0
        while i < len(insns) - 1:
            if insns[i].flow in ("ret", "jump", "ijump"):
                j = i + 1
                while j < len(insns) and insns[j].mnemonic in PADDING_MNEMONICS:
                    j += 1
                if j > i + 1 and j < len(insns) and insns[j].addr % 16 == 0:
                    starts.setdefault(insns[j].addr, "after-padding")
                i = j
            else:
                i += 1
        for ins in insns:
            if ins.flow == "call" and ins.target is not None and ins.target in boundaries \
                    and b.reloc_in(ins) is None:  # unrelocated object-file calls point at the next insn
                starts.setdefault(ins.target, "call")
            if ins.mnemonic in ("lea", "mov", "push"):
                for r in ins.refs:
                    # small immediates (mov eax, 1) are constants, not code pointers
                    if r in boundaries and (ins.mnemonic == "lea" or r >= 0x1000):
                        starts.setdefault(r, "pointer")

    items: list[Item] = []
    for s in b.exec_sections:
        if b.is_stub_section(s):
            items.append(Item("region", s.addr, s.end, f"{s.name} stubs", s.name, "plt"))
            continue
        sec_starts = sorted(a for a in starts if s.contains(a))
        cursor = s.addr
        for idx, a in enumerate(sec_starts):
            nxt = sec_starts[idx + 1] if idx + 1 < len(sec_starts) else s.end
            end = nxt
            if a in b.symbols and b.symbols[a][1] and a + b.symbols[a][1] < nxt:
                end = a + b.symbols[a][1]
            if a > cursor:
                items.append(Item("region", cursor, a, f"gap in {s.name}", s.name, "gap"))
            name = b.symbols[a][0] if a in b.symbols else f"sub_{a:x}"
            items.append(Item("func", a, end, name, s.name, starts[a]))
            cursor = end
        if cursor < s.end:
            items.append(Item("region", cursor, s.end, f"gap in {s.name}", s.name, "gap"))
    return items


def exec_bytes(b: Binary) -> int:
    return sum(s.size for s in b.exec_sections)


def inventory(b: Binary) -> list[Item]:
    if b._inventory is None:
        b._inventory = discover(b)
    return b._inventory

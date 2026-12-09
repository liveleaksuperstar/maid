"""Partition every executable byte of the binary into functions and non-function regions.

The partition is what makes coverage measurable: each function and each region
becomes exactly one kanban task, and together they cover every executable byte once.
"""

from __future__ import annotations

import bisect
from dataclasses import asdict, dataclass

from .binary import Binary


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
    for a in b.func_ranges:  # unwind tables / function-starts: precise, present when stripped
        if a in boundaries:
            starts.setdefault(a, b.func_range_source or "metadata")
    for s in b.code_sections:
        if s.name in (".init", ".fini"):  # ELF init/fini sections are single functions
            starts.setdefault(s.addr, "section")
    # Ranges we trust; weaker heuristics may not split them.
    known = sorted((a, a + n) for a, n in b.func_ranges.items() if n)
    known += sorted((a, a + b.symbols[a][1]) for a in b.symbols if b.symbols[a][1])
    known.sort()
    known_lo = [k[0] for k in known]

    def inside_known(a: int) -> bool:
        i = bisect.bisect_right(known_lo, a) - 1
        return i >= 0 and known[i][0] < a < known[i][1]

    # switch cases are not functions (candidate tables too: their entries are checked to stay in the function)
    cases = {x for t in b.jump_table_details().values() if t.kind == "switch" for x in t.targets}

    def weak(a: int, source: str) -> None:
        if a not in starts and a not in cases and not inside_known(a):
            starts[a] = source

    # A pointer is only a plausible function start where the code before it cannot fall through:
    # after ret / jmp / padding, or at the start of a section. Values in data that happen to land
    # mid-function (image tables, PIC offsets) are common, above all in small 32-bit images.
    at_boundary: set[int] = set()
    for s in b.code_sections:
        prev = None
        for ins in sweep.get(s.name, []):
            if not ins.pad and (prev is None or prev.pad or prev.flow in ("ret", "jump", "ijump")
                                or prev.mnemonic in ("hlt", "ud2")):
                at_boundary.add(ins.addr)
            prev = ins

    for a in sorted(b.data_pointers(at_boundary)):
        weak(a, "data-pointer")
    for s in b.code_sections:
        insns = sweep.get(s.name, [])
        # ret/jmp, then alignment padding, then a 16-aligned instruction: a new function begins
        i = 0
        while i < len(insns) - 1:
            if insns[i].flow in ("ret", "jump", "ijump"):
                j = i + 1
                while j < len(insns) and insns[j].pad:
                    j += 1
                if j > i + 1 and j < len(insns) and insns[j].addr % 16 == 0:
                    weak(insns[j].addr, "after-padding")
                i = j
            else:
                i += 1
        for ins in insns:
            if ins.flow == "call" and ins.target is not None and ins.target in boundaries \
                    and ins.target != ins.end and b.reloc_in(ins) is None:
                # (call-next-instruction is the 32-bit get-PC idiom or an unrelocated object-file call)
                starts.setdefault(ins.target, "call")
            if ins.mnemonic in ("lea", "mov", "push"):
                for r in ins.refs:
                    # small immediates (mov eax, 1) are constants, not code pointers
                    if r in at_boundary and (ins.mnemonic == "lea" or r >= 0x1000):
                        weak(r, "pointer")

    items: list[Item] = []
    stubs = b.plt_names() if b.from_segments else {}
    for a in stubs:
        if any(s.contains(a) for s in b.exec_sections):
            starts.setdefault(a, "plt")
    for s in b.exec_sections:
        if b.is_stub_section(s):
            items.append(Item("region", s.addr, s.end, f"{s.name} stubs", s.name, "plt"))
            continue
        sec_starts = sorted(a for a in starts if s.contains(a))
        cursor = s.addr
        for idx, a in enumerate(sec_starts):
            nxt = sec_starts[idx + 1] if idx + 1 < len(sec_starts) else s.end
            end = nxt
            size = (b.symbols[a][1] if a in b.symbols else 0) or b.func_ranges.get(a, 0)
            if size and a + size < nxt:
                end = a + size
            if a > cursor:
                items.append(Item("region", cursor, a, f"gap in {s.name}", s.name, "gap"))
            if stubs and a in stubs:  # an import stub found by its jmp [GOT slot] (ELF without sections)
                items.append(Item("region", a, end, f"{stubs[a]}@plt stub", s.name, "plt"))
                cursor = end
                continue
            name = b.symbols[a][0] if a in b.symbols else f"sub_{a:x}"
            items.append(Item("func", a, end, name, s.name, starts[a]))
            cursor = end
        if cursor < s.end:
            items.append(Item("region", cursor, s.end, f"gap in {s.name}", s.name, "gap"))
    return items


def exec_bytes(b: Binary) -> int:
    return sum(s.size for s in b.exec_sections)


def inventory(b: Binary) -> list[Item]:
    with b._inv_lock:
        if b._inventory is None:
            b._inventory = discover(b)
            funcs = sorted((i for i in b._inventory if i.kind == "func"), key=lambda i: i.lo)
            b._func_by_start = {f.lo: f for f in funcs}
            b._func_starts = [f.lo for f in funcs]
            b._funcs_sorted = funcs
    return b._inventory


def function_at(b: Binary, addr: int) -> Item | None:
    """The function containing addr, in O(log n)."""
    inventory(b)
    i = bisect.bisect_right(b._func_starts, addr) - 1
    if i >= 0 and b._funcs_sorted[i].lo <= addr < b._funcs_sorted[i].hi:
        return b._funcs_sorted[i]
    return None


def function_starting(b: Binary, addr: int) -> Item | None:
    inventory(b)
    return b._func_by_start.get(addr)


NOT_DATA = (".got", ".got.plt", ".plt.got", ".dynamic", ".eh_frame", ".eh_frame_hdr", ".gcc_except_table",
            ".idata", ".pdata", ".xdata", ".reloc", "__got", "__la_symbol_ptr", "__nl_symbol_ptr",
            "__unwind_info", "__eh_frame")
MAX_OBJECT = 4096


def data_objects(b: Binary) -> list[Item]:
    """Global variables and tables: data addresses that code references, plus data symbols.

    Strings are catalogued by the strings task, import slots by the imports task and switch
    tables belong to their function, so none of those become objects here.
    """
    tables = {t.table for t in b.jump_table_details().values() if t.kind == "switch"}
    addrs: set[int] = set()
    for s in b.code_sections:
        for ins in b.sweep().get(s.name, []):
            for t in ins.refs:
                addrs.add(t)
    addrs |= set(b.data_symbols)
    objs: dict[str, list[int]] = {}
    for a in addrs:
        sec = b.section_for(a)
        if sec is None or sec.exec or sec.name in NOT_DATA or a in b.got_names or a in tables:
            continue
        if b.string_at(a) and a not in b.data_symbols:
            continue
        objs.setdefault(sec.name, []).append(a)
    items: list[Item] = []
    for name, lst in objs.items():
        sec = next(x for x in b.sections if x.name == name)
        lst.sort()
        for k, a in enumerate(lst):
            nxt = lst[k + 1] if k + 1 < len(lst) else sec.end
            size = b.data_symbols.get(a, ("", 0))[1] or (nxt - a)
            size = max(1, min(size, nxt - a, MAX_OBJECT))
            label = b.data_symbols[a][0] if a in b.data_symbols else f"data_{a:x}"
            items.append(Item("data", a, a + size, label, name, "symbol" if a in b.data_symbols else "xref"))
    return items

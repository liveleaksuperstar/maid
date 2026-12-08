"""COFF object files (.obj from MSVC, clang-cl, mingw), pure Python.

Sections sit at address 0 in an object, so they are laid out from 0x10000 like a linker would.
Relocations name external calls (`<name@reloc>`) and resolve references to the object's own
symbols, so strings and static calls are annotated. Every read goes through `_u`.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .binary import Binary

MACHINES = {0x8664: (64, "x86-64"), 0x14C: (32, "x86")}
MAX_SECTIONS = 4096
MAX_SYMBOLS = 2_000_000
SCN_CODE = 0x20
SCN_UNINIT = 0x80
SCN_EXEC = 0x20000000
SCN_WRITE = 0x80000000
SCN_LNK_REMOVE = 0x800
SCN_LNK_INFO = 0x200
# relocation type -> pc-relative extra bytes after the field (None: absolute)
RELOCS_64 = {1: None, 2: None, 4: 0, 5: 1, 6: 2, 7: 3, 8: 4, 9: 5}  # ADDR64, ADDR32, REL32, REL32_1..5
RELOCS_32 = {6: None, 0x14: 0}  # DIR32, REL32
SYM_CLASS_EXTERNAL, SYM_CLASS_STATIC = 2, 3


def _u(data: bytes, fmt: str, off: int) -> tuple:
    from .binary import UnsupportedBinary

    size = struct.calcsize(fmt)
    if off < 0 or off + size > len(data):
        raise UnsupportedBinary(f"COFF read past end of file at {off:#x}")
    return struct.unpack_from(fmt, data, off)


def looks_like(data: bytes) -> bool:
    """A COFF object has no magic: check the machine, section count and symbol table bounds."""
    if len(data) < 20:
        return False
    machine, nsec, _, symptr, nsym, opt, _ = struct.unpack_from("<HHIIIHH", data, 0)
    return (machine in MACHINES and 0 < nsec <= MAX_SECTIONS and opt == 0
            and symptr + 18 * nsym <= len(data) and 20 + 40 * nsec <= len(data))


def load(b: "Binary") -> None:
    from .binary import Section, UnsupportedBinary

    data = b.data
    machine, nsec, _, symptr, nsym, _, _ = _u(data, "<HHIIIHH", 0)
    if nsym > MAX_SYMBOLS:
        raise UnsupportedBinary("COFF symbol table too large")
    b.bitness, b.arch = MACHINES[machine]
    b.format, b.file_type, b.entry = "COFF", "COFF_OBJ", 0
    strtab = symptr + 18 * nsym

    def name8(raw: bytes) -> str:
        if raw[:4] == b"\0\0\0\0":  # long name: offset into the string table
            off = strtab + struct.unpack_from("<I", raw, 4)[0]
            end = data.find(b"\0", off, off + 4096)
            return data[off:end if end >= 0 else off + 4096].decode("utf-8", "replace")
        if raw[:1] == b"/" and raw[1:].rstrip(b"\0").isdigit():  # section long name "/123"
            off = strtab + int(raw[1:].rstrip(b"\0"))
            end = data.find(b"\0", off, off + 4096)
            return data[off:end if end >= 0 else off + 4096].decode("utf-8", "replace")
        return raw.rstrip(b"\0").decode("utf-8", "replace")

    base: dict[int, int] = {}  # 1-based section number -> laid-out address
    raw_secs = []
    cursor = 0x10000
    for i in range(nsec):
        off = 20 + 40 * i
        raw = data[off:off + 8]
        _, _, size, ptr, relptr, _, nrel, _, chars = _u(data, "<IIIIIIHHI", off + 8)
        nm = name8(raw)
        raw_secs.append((nm, size, ptr, relptr, nrel, chars))
        if chars & (SCN_LNK_REMOVE | SCN_LNK_INFO) or size == 0 or nm.startswith(".debug"):
            continue
        align = 1 << max(((chars >> 20) & 0xF) - 1, 0) if (chars >> 20) & 0xF else 16
        cursor = (cursor + align - 1) // align * align
        nobits = bool(chars & SCN_UNINIT) or ptr == 0
        if not nobits and ptr + size > len(data):
            raise UnsupportedBinary(f"section {nm} extends past end of file")
        exe = bool(chars & (SCN_EXEC | SCN_CODE))
        flags = "A" + ("W" if chars & SCN_WRITE else "") + ("X" if exe else "")
        b.sections.append(Section(nm, cursor, size, ptr, flags, exe, nobits))
        base[i + 1] = cursor
        cursor += size

    # symbols (with aux records skipped)
    syms: dict[int, tuple[str, int, int, int]] = {}  # index -> (name, value, section, type)
    i = 0
    while i < nsym:
        off = symptr + 18 * i
        raw = data[off:off + 8]
        value, secnum, typ, cls, naux = _u(data, "<IhHBB", off + 8)
        name = name8(raw)
        syms[i] = (name, value, secnum, typ)
        if secnum == 0 and cls == SYM_CLASS_EXTERNAL and name:
            b.imports.add(name)
        elif secnum in base and (typ >> 4) == 2 and cls in (SYM_CLASS_EXTERNAL, SYM_CLASS_STATIC):
            b.symbols.setdefault(base[secnum] + value, (name, 0))  # function; size from the next start
            if cls == SYM_CLASS_EXTERNAL:
                b.exports.add(name)
        i += 1 + naux

    table = RELOCS_64 if b.bitness == 64 else RELOCS_32
    for idx, (nm, size, ptr, relptr, nrel, chars) in enumerate(raw_secs, start=1):
        if idx not in base or not nrel:
            continue
        for k in range(min(nrel, 1_000_000)):
            va, symidx, rtype = _u(data, "<IIH", relptr + 10 * k)
            sym = syms.get(symidx)
            if sym is None or rtype not in table:
                continue
            site = base[idx] + va
            sname, value, secnum, _ = sym
            if secnum == 0 and sname:
                b.reloc_names[site] = sname
                continue
            if secnum not in base:
                continue
            field_off = ptr + va
            width = 8 if (b.bitness == 64 and rtype == 1) else 4
            if field_off + width > len(data):
                continue
            addend = int.from_bytes(data[field_off:field_off + width], "little", signed=True)
            extra = table[rtype]
            target = base[secnum] + value + addend
            if extra is None:
                b.reloc_ptrs[site] = (target & ((1 << 64) - 1), False)
            else:  # value = S + A - (P + 4 + extra); our decoder adds (insn end - P)
                b.reloc_ptrs[site] = ((target - 4 - extra) & ((1 << 64) - 1), True)

    # function sizes: up to the next function start in the same section
    b.sections.sort(key=lambda x: x.addr)
    starts = sorted(b.symbols)
    for n, a in enumerate(starts):
        sec = next((x for x in b.sections if x.contains(a)), None)
        if sec is None:
            continue
        nxt = next((s for s in starts[n + 1:] if sec.contains(s)), sec.end)
        name, _ = b.symbols[a]
        b.symbols[a] = (name, nxt - a)


def image_symbols(data: bytes, symptr: int, nsym: int, bases: list[int]) -> list[tuple[str, int, bool]]:
    """COFF symbol table of a linked PE image (mingw keeps one; lld-link /debug:symtab writes one).
    bases[i] is the address of section i+1. Returns (name, address, typed as a function)."""
    out: list[tuple[str, int, bool]] = []
    if not symptr or not 0 < nsym <= MAX_SYMBOLS or symptr + 18 * nsym > len(data):
        return out
    strtab = symptr + 18 * nsym
    i = 0
    while i < nsym:
        off = symptr + 18 * i
        raw = data[off:off + 8]
        value, secnum, typ, cls, naux = _u(data, "<IhHBB", off + 8)
        i += 1 + naux
        if not 0 < secnum <= len(bases) or cls not in (SYM_CLASS_EXTERNAL, SYM_CLASS_STATIC):
            continue
        if raw[:4] == b"\0\0\0\0":
            soff = strtab + struct.unpack_from("<I", raw, 4)[0]
            end = data.find(b"\0", soff, soff + 4096)
            name = data[soff:end if end >= 0 else soff + 4096].decode("utf-8", "replace")
        else:
            name = raw.rstrip(b"\0").decode("utf-8", "replace")
        if not name or name.startswith((".", "$")):
            continue
        out.append((name, bases[secnum - 1] + value, (typ >> 4) == 2))
    return out

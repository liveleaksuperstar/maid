"""Read-only view of the target binary. Parsing and decoding use memory-safe libraries only.

* ELF parsing: pyelftools (pure Python).
* x86 / x86-64 decoding: iced-x86 (Rust).

The target is never executed. All reads are bounds-checked slices of an in-memory copy.
"""

from __future__ import annotations

import bisect
import dataclasses
import hashlib
import io
import itertools
import math
import re
import struct
import sys
import threading
from dataclasses import dataclass, field

import iced_x86 as ix
import pefile
from pefile import ordlookup

from . import coff, golib, gopclntab, inflate, jumptables, macho, sigs
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

from .names import safe_name

MAX_FILE = 256 * 1024 * 1024
MAX_SWEEP_INSNS = 2_000_000
MAX_SECTIONS = 16_384  # a crafted file can declare 60,000 sections; real ones (even -ffunction-sections objects) stay far below (P2)
MAX_SYMBOLS = 2_000_000  # as for Mach-O and COFF
EXEC_STRING_MIN = 24  # printable bytes that x86 code almost never produces in a row
MIN_STRING = 4
_MASK64 = (1 << 64) - 1


class UnsupportedBinary(Exception):
    pass


@dataclass(frozen=True)
class Section:
    name: str
    addr: int
    size: int
    offset: int
    flags: str
    exec: bool
    nobits: bool

    @property
    def end(self) -> int:
        return self.addr + self.size

    def contains(self, a: int) -> bool:
        return self.addr <= a < self.end


# Sections that describe the file rather than hold the program's data: a value there that equals a
# function's address is a relocation entry, a symbol or unwind data, not a pointer the program uses.
_META_SECTIONS = (".rel", ".dyn", ".gnu", ".eh_frame", ".sframe", ".note", ".debug", ".symtab", ".strtab",
                  ".interp", ".hash", ".gcc_except_table", ".pdata", ".xdata", ".reloc", "__LINKEDIT")


@dataclass(slots=True)
class Insn:
    addr: int
    length: int
    text: str
    mnemonic: str
    flow: str  # call, jump, cjump, ijump, icall, ret, other, invalid
    target: int | None = None  # direct branch target
    refs: list[int] = field(default_factory=list)  # memory / immediate references
    pad: bool = False  # alignment filler: nop, int3, or a no-op like lea esi, [esi+0]
    imms: tuple[int, ...] = ()  # immediate operand values (for code-idiom signatures)

    @property
    def end(self) -> int:
        return self.addr + self.length


_NO_REFS: list[int] = []  # shared by every instruction without references; never mutated

_FLOW = {
    ix.FlowControl.CALL: "call",
    ix.FlowControl.UNCONDITIONAL_BRANCH: "jump",
    ix.FlowControl.CONDITIONAL_BRANCH: "cjump",
    ix.FlowControl.INDIRECT_BRANCH: "ijump",
    ix.FlowControl.INDIRECT_CALL: "icall",
    ix.FlowControl.RETURN: "ret",
}
_ALL_IMM_KINDS = {getattr(ix.OpKind, n) for n in dir(ix.OpKind) if n.startswith("IMMEDIATE")}
_IMM_KINDS = {
    ix.OpKind.IMMEDIATE32,
    ix.OpKind.IMMEDIATE64,
    ix.OpKind.IMMEDIATE32TO64,
}


def _formatter() -> ix.Formatter:
    f = ix.Formatter(ix.FormatterSyntax.INTEL)
    f.hex_prefix = "0x"
    f.hex_suffix = ""
    f.uppercase_hex = False
    f.space_after_operand_separator = True
    f.first_operand_char_index = 0
    f.branch_leading_zeros = False
    f.leading_zeros = False
    return f


def escape(s: str) -> str:
    """Render a string the same way everywhere it is shown, so quotes can match byte-for-byte."""
    out = s.encode("unicode_escape").decode("ascii").replace('"', '\\"')
    return out


def entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    n = len(buf)
    return max(0.0, -sum(c / n * math.log2(c / n) for c in counts if c))  # never "-0.00"


class Binary:
    def __init__(self, path: str, data: bytes | None = None):
        """path: the file, or only a label when data (the bytes, already in memory) is given."""
        try:
            data, self.layout = inflate.load(path, MAX_FILE, data)
        except ValueError as e:
            raise UnsupportedBinary(f"file too large: {e}") from e
        self.path = path
        self.data = data
        self.sha256 = self.layout.sha256  # of the whole file, padding included: the sample's identity
        self.sections: list[Section] = []
        self.clipped: dict[str, int] = {}  # section -> bytes past the cut of an inflated file
        # a PE section's memory past its file bytes (VirtualSize > SizeOfRawData): zeros when loaded,
        # where a Go or MSVC program keeps its .bss. (start, end); not a Section, so file scans skip it
        self.zero_fill: list[tuple[int, int]] = []
        self.symbols: dict[int, tuple[str, int]] = {}  # addr -> (name, size)
        self.got_names: dict[int, str] = {}  # import slot (ELF GOT / PE IAT) -> imported symbol
        self.slot_suffix = "@got"
        self.stub_suffix = "@plt"
        self.stub_names: dict[int, str] = {}  # stub address -> import (Mach-O __stubs; ELF PLT is derived)
        self.reloc_names: dict[int, str] = {}  # relocated field address -> symbol (object files)
        # relocated field address -> (S + A, pc-relative?) for symbols defined in the object itself,
        # section symbols included: how an object file reaches its own strings and static functions
        self.reloc_ptrs: dict[int, tuple[int, bool]] = {}
        self.fat_slice: tuple[int, int] | None = None
        self.image_base: int | None = None  # where other tools put RVA 0 (ELF lowest PT_LOAD, PE ImageBase)
        self.imports: set[str] = set()
        self.import_dlls: dict[str, str] = {}  # import -> the DLL it comes from (PE)
        self.delay_imports: set[str] = set()  # PE delay-load imports
        self.imphash: str | None = None
        self.exports: set[str] = set()
        self.func_ranges: dict[int, int] = {}  # start -> size, from unwind / function-start metadata
        self.func_range_source = ""
        self.reloc_targets: set[int] = set()  # addends of relative relocations (pointers into the image)
        self.relative_slots: dict[int, int] = {}  # slot -> value a relative relocation stores there
        self.data_symbols: dict[int, tuple[str, int]] = {}  # global variables: addr -> (name, size)
        self.go_library: set[int] = set()  # Go runtime / standard-library functions (golib.py)
        self.go_modules: tuple[str, ...] = ()  # a Go program's own package and module paths
        self.library: dict[int, str] = {}  # other toolchain library functions and why (libcode.py, coordinator)
        self.notes: list[str] = []  # how the file was read, when it is unusual (shown in bin.info)
        self.sweep_cut: dict[str, tuple[int, int]] = {}  # section -> [from, to) the sweep did not reach
        self.from_segments = False  # an ELF whose code came from PT_LOAD, not section headers
        self._starts: list[int] | None = None  # section starts, once the loader has sorted them
        self._overlap = True
        self._lock = threading.Lock()
        self._sweep: dict[str, list[Insn]] | None = None
        self._strings: list[tuple[int, str, str]] | None = None
        self._string_starts: list[int] = []
        self._plt_names: dict[int, str] | None = None
        self._inventory = None
        self._inv_lock = threading.Lock()
        self._xrefs: dict[int, list[Insn]] | None = None
        loader = next((ld for magic, ld in LOADERS if data.startswith(magic)), None)
        if loader is None and coff.looks_like(data):
            loader = _load_coff
        if loader is _load_macho and data.startswith(b"\xca\xfe\xba\xbe") and not macho.is_fat(data):
            loader = None  # a Java class file, not a universal binary
        if loader is None:
            raise UnsupportedBinary("unknown format (supported: ELF, PE, Mach-O, COFF objects)")
        try:
            loader(self)
        except UnsupportedBinary:
            raise
        except Exception as e:  # parsers raise many types on malformed input
            raise UnsupportedBinary(f"malformed file: {e}") from e
        if len(self.sections) > MAX_SECTIONS:
            raise UnsupportedBinary(f"too many sections ({len(self.sections)}; maid reads at most {MAX_SECTIONS})")
        self.sections.sort(key=lambda x: x.addr)
        self._drop_overlapping_code()
        self._starts = [x.addr for x in self.sections]
        self._overlap = any(b.addr < a.end for a, b in zip(self.sections, self.sections[1:]))
        if self.bitness not in DECODERS:
            raise UnsupportedBinary(f"architecture {self.arch} has no decoder yet")
        self._go_names()
        self._sanitize_names()

    def _drop_overlapping_code(self) -> None:
        """An executable section over bytes an earlier one already covers is swept once, not N times:
        it stays readable as data, and bin.info says so (P2)."""
        covered_to, dropped, trimmed = -1, 0, 0
        for i, sec in enumerate(self.sections):
            if not sec.exec or sec.nobits:
                continue
            if sec.end <= covered_to:  # wholly inside code already swept
                self.sections[i] = dataclasses.replace(sec, exec=False)
                dropped += 1
            elif sec.addr < covered_to:  # partly: the bytes past the earlier code are still swept
                cut = covered_to - sec.addr
                self.sections[i] = dataclasses.replace(sec, addr=covered_to, size=sec.size - cut,
                                                       offset=sec.offset + cut)
                trimmed += 1
                covered_to = sec.end
            else:
                covered_to = sec.end
        if dropped:
            self.notes.append(f"{dropped} executable section(s) overlap earlier code and were not swept again")
        if trimmed:
            self.notes.append(f"{trimmed} executable section(s) partly overlap earlier code: only the rest is swept")

    def _sanitize_names(self) -> None:
        """Every name read from the file, made safe to render as evidence (docs/REVIEW.md S1).
        Names the file defines get symbol=True, so a local `system@plt` cannot pass for an import."""
        sym = lambda n: safe_name(n, symbol=True)  # noqa: E731
        self.symbols = {a: (sym(n), sz) for a, (n, sz) in self.symbols.items()}
        self.data_symbols = {a: (sym(n), sz) for a, (n, sz) in self.data_symbols.items()}
        self.got_names = {a: safe_name(n) for a, n in self.got_names.items()}
        self.stub_names = {a: safe_name(n) for a, n in self.stub_names.items()}
        self.reloc_names = {a: safe_name(n) for a, n in self.reloc_names.items()}
        self.imports = {safe_name(n) for n in self.imports}
        self.import_dlls = {safe_name(n): safe_name(d) for n, d in self.import_dlls.items()}
        self.delay_imports = {safe_name(n) for n in self.delay_imports}
        self.exports = {sym(n) for n in self.exports}
        renamed = {}
        seen: dict[str, int] = {}
        for i, sec in enumerate(self.sections):
            new = safe_name(sec.name)
            seen[new] = seen.get(new, 0) + 1
            if seen[new] > 1:  # names are not unique (COFF /Gy, -ffunction-sections): .text, .text#2 (C3)
                new = f"{new}#{seen[new]}"
                while new in seen:
                    new += "'"
                seen[new] = 1
            if new != sec.name:
                renamed[sec.name] = new
                self.sections[i] = dataclasses.replace(sec, name=new)
        self.clipped = {renamed.get(k, k): v for k, v in self.clipped.items()}  # first section of a name keeps it

    def _go_names(self) -> None:
        """Name a Go binary's functions from its pclntab, which survives stripping."""
        cands = [x for x in self.sections if x.name in (".gopclntab", "__gopclntab")]
        if not cands and getattr(self, "file_type", "") not in ("MH_OBJECT", "COFF_OBJ", "ET_REL"):
            cands = [x for x in self.sections if not x.exec and not x.nobits and x.size < 64 << 20
                     and x.name in (".rdata", ".rodata", ".data.rel.ro", "__rodata", "__const", ".noptrdata")]
        for sec in cands:
            buf = self.read(sec.addr, sec.size)
            k = 0 if sec.name in (".gopclntab", "__gopclntab") else gopclntab.find(buf)
            if k < 0:
                continue
            text = next((x.addr for x in self.exec_sections if x.name in (".text", "__text")), None)
            names = gopclntab.parse(buf[k:], text)
            hits = {a: n for a, n in names.items() if self.in_code(a)}
            if len(hits) >= max(2, len(names) // 2):  # most entries land in code: it is a real table
                # Go functions are laid out back to back: each runs to the next entry, so a weaker
                # heuristic (a pointer into a function's tail) cannot split one in two
                starts = sorted(hits)
                ends = dict(zip(starts, starts[1:]))
                for a, n in hits.items():
                    sec = self.section_for(a)
                    end = ends.get(a)
                    size = end - a if end and (sec is None or end <= sec.end) and end - a <= 1 << 20 else 0
                    self.symbols.setdefault(a, (n, size))
                self.go_functions = len(hits)
                # runtime and standard-library functions, by the name the pclntab gives them: triage
                # covers them as a group, so model time goes to the program's own code (golib.py)
                self.go_modules = golib.module_paths(self.data)
                self.go_library = {a for a, n in hits.items()
                                   if self.symbols[a][0] == n and golib.is_library(n, self.go_modules, bare=True)}
                return

    # ------------------------------------------------------------------ parsing
    def _load_elf(self) -> None:
        elf = ELFFile(io.BytesIO(self.data))
        machine = elf["e_machine"]
        if machine == "EM_X86_64":
            self.bitness, self.arch = 64, "x86-64"
        elif machine == "EM_386":
            self.bitness, self.arch = 32, "x86"
        else:
            raise UnsupportedBinary(f"ELF architecture {machine} not supported (maid targets x86 and x86-64)")
        self.format = f"ELF{elf.elfclass}"
        self.file_type = elf["e_type"]
        self.entry = elf["e_entry"]
        relocatable = self.file_type == "ET_REL"
        if elf.num_sections() > MAX_SECTIONS:
            raise UnsupportedBinary(f"too many sections ({elf.num_sections()}; maid reads at most {MAX_SECTIONS})")
        nsyms = sum(sec.num_symbols() for sec in elf.iter_sections() if isinstance(sec, SymbolTableSection))
        if nsyms > MAX_SYMBOLS:
            raise UnsupportedBinary(f"too many symbols ({nsyms}; maid reads at most {MAX_SYMBOLS})")
        loads = [seg["p_vaddr"] for seg in elf.iter_segments() if seg["p_type"] == "PT_LOAD"]
        self.image_base = min(loads) & ~0xFFF if loads and not relocatable else None
        # Object files put every section at address 0; lay them out like a linker would so
        # addresses are unique. base[i] is section i's address.
        base: dict[int, int] = {}
        cursor = 0x10000
        for idx, s in enumerate(elf.iter_sections()):
            flags = s["sh_flags"]
            if not flags & SH_FLAGS.SHF_ALLOC or s["sh_size"] == 0 or not s.name:
                continue
            addr = s["sh_addr"]
            if relocatable:
                align = max(int(s["sh_addralign"] or 1), 1)
                cursor = (cursor + align - 1) // align * align
                addr, cursor = cursor, cursor + s["sh_size"]
            base[idx] = addr
            fl = ("A" if flags & SH_FLAGS.SHF_ALLOC else "") + ("W" if flags & SH_FLAGS.SHF_WRITE else "")
            fl += "X" if flags & SH_FLAGS.SHF_EXECINSTR else ""
            nobits = s["sh_type"] == "SHT_NOBITS"
            if not nobits and s["sh_offset"] + s["sh_size"] > len(self.data):
                raise UnsupportedBinary(f"section {s.name} extends past end of file")
            self.sections.append(Section(s.name, addr, s["sh_size"], s["sh_offset"], fl,
                                         bool(flags & SH_FLAGS.SHF_EXECINSTR), nobits))
        if relocatable:
            self.entry = 0
        for sec in elf.iter_sections():
            if isinstance(sec, SymbolTableSection):
                for sym in sec.iter_symbols():
                    st = sym["st_info"]["type"]
                    if not sym.name:
                        continue
                    shndx = sym["st_shndx"]
                    if shndx == "SHN_UNDEF":
                        if st in ("STT_FUNC", "STT_NOTYPE", "STT_OBJECT"):
                            self.imports.add(sym.name)
                    elif st == "STT_OBJECT" and not relocatable and sym["st_value"]:
                        self.data_symbols.setdefault(sym["st_value"], (sym.name, sym["st_size"]))
                    elif st == "STT_FUNC":
                        value = sym["st_value"]
                        if relocatable:
                            if not isinstance(shndx, int) or shndx not in base:
                                continue
                            value += base[shndx]
                        elif not value:
                            continue
                        self.symbols.setdefault(value, (sym.name, sym["st_size"]))
                        if sec.name == ".dynsym":
                            self.exports.add(sym.name)
            elif isinstance(sec, RelocationSection):
                link = sec["sh_link"]
                if not link:
                    for r in sec.iter_relocations():
                        if r.is_RELA() and r["r_addend"]:
                            self.reloc_targets.add(r["r_addend"])
                            self.relative_slots[r["r_offset"]] = r["r_addend"]
                    continue
                symtab = elf.get_section(link)
                if not isinstance(symtab, SymbolTableSection):
                    continue
                target_base = base.get(sec["sh_info"]) if relocatable else None
                if relocatable and target_base is None:
                    continue  # relocations for debug or other non-loaded sections
                for r in sec.iter_relocations():
                    if not relocatable and not r["r_info_sym"] and r.is_RELA() and r["r_addend"]:
                        self.reloc_targets.add(r["r_addend"])
                        self.relative_slots[r["r_offset"]] = r["r_addend"]
                    idx = r["r_info_sym"]
                    if not idx:
                        continue
                    sym = symtab.get_symbol(idx)
                    if relocatable:
                        self._object_reloc(elf, sec, r, sym, base, target_base)
                    if not sym.name or sym["st_info"]["type"] == "STT_SECTION" or sym.name.startswith(".L"):
                        continue  # section symbols and assembler-local labels carry no useful name
                    if relocatable:
                        self.reloc_names[target_base + r["r_offset"]] = sym.name
                    else:
                        self.got_names[r["r_offset"]] = sym.name
        self.sections.sort(key=lambda x: x.addr)
        if not relocatable and not any(x.exec for x in self.sections):
            self._elf_from_segments(elf)  # sstrip, UPX and much Linux malware: no usable section headers
            return
        self._elf_unwind_ranges(elf)

    def _elf_from_segments(self, elf: ELFFile) -> None:
        """Sections from PT_LOAD segments (seg0, seg1, ...), imports from PT_DYNAMIC, function starts
        from PT_GNU_EH_FRAME, for an ELF whose section headers are missing or name no code
        (docs/REVIEW.md C1). Section headers are optional at run time; the loader reads segments."""
        from elftools.elf.dynamic import DynamicSegment
        from elftools.elf.relocation import RelrRelocationTable

        kept = [x for x in self.sections if not x.exec]
        self.sections = []
        self.from_segments = True
        self.notes.append("no section headers with code: loaded from program headers")
        k = 0
        for seg in elf.iter_segments():
            t = seg["p_type"]
            if t == "PT_LOAD" and seg["p_filesz"]:
                off, size = seg["p_offset"], min(seg["p_filesz"], max(0, len(self.data) - seg["p_offset"]))
                if size <= 0:
                    continue
                pf = seg["p_flags"]
                fl = "A" + ("W" if pf & 2 else "") + ("X" if pf & 1 else "")
                self.sections.append(Section(f"seg{k}", seg["p_vaddr"], size, off, fl, bool(pf & 1), False))
                k += 1
        segs = self.sections
        # a header-named section inside a loaded segment would answer section_for and read() for the
        # segment's bytes with its own (non-code) view: the segment is what the loader maps
        self.sections = segs + [x for x in kept if not any(x.addr < g.addr + g.size and g.addr < x.addr + x.size
                                                             for g in segs)]
        self.sections.sort(key=lambda x: x.addr)
        for seg in elf.iter_segments():
            if isinstance(seg, DynamicSegment):
                try:
                    # RELR (packed relative relocations) entries carry only an offset, no symbol
                    tables = [list(t.iter_relocations()) for t in seg.get_relocation_tables().values()
                              if not isinstance(t, RelrRelocationTable)]
                    # pyelftools counts dynamic symbols from DT_GNU_HASH, which leaves out every symbol
                    # below symoffset when nothing is hashed (a PIE that exports nothing: count 1). The
                    # relocations name the indexes they need, so read at least that many.
                    need = max((r["r_info_sym"] + 1 for t in tables for r in t), default=0)
                    count = min(max(seg.num_symbols(), need), MAX_SYMBOLS, len(self.data) // 16)  # Elf32_Sym is 16 bytes
                    syms = [seg.get_symbol(i) for i in range(count)]
                    for sym in syms:
                        if not sym.name:
                            continue
                        if sym["st_shndx"] == "SHN_UNDEF":
                            self.imports.add(sym.name)
                        elif sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"]:
                            self.symbols.setdefault(sym["st_value"], (sym.name, sym["st_size"]))
                            self.exports.add(sym.name)
                    for table in tables:
                        for r in table:
                            i = r["r_info_sym"]
                            if i and i < len(syms) and syms[i].name:
                                self.got_names[r["r_offset"]] = syms[i].name
                            elif not i and r.is_RELA() and r["r_addend"]:
                                self.reloc_targets.add(r["r_addend"])
                                self.relative_slots[r["r_offset"]] = r["r_addend"]
                except Exception:  # noqa: BLE001 - a damaged dynamic table loses imports, not the file
                    self.notes.append("dynamic segment unreadable: imports unknown")
            elif seg["p_type"] == "PT_GNU_EH_FRAME":
                self._eh_frame_hdr_ranges(seg["p_vaddr"], seg["p_memsz"])

    def _eh_frame_hdr_ranges(self, hdr: int, size: int) -> None:
        """Function ranges from .eh_frame_hdr's sorted table (the common encodings only: table
        datarel sdata4, FDE pc-relative sdata4). Each FDE's start must match its table entry."""
        try:
            raw = self.read(hdr, min(size, 1 << 24))
            if len(raw) < 12 or raw[0] != 1 or raw[2] != 0x03 or raw[3] != 0x3B:
                return
            count = struct.unpack_from("<I", raw, 8)[0]
            if count > 1 << 20 or 12 + count * 8 > len(raw):
                return
            for i in range(count):
                loc, fde = struct.unpack_from("<ii", raw, 12 + i * 8)
                start, fde = (hdr + loc) & 0xFFFFFFFFFFFFFFFF, (hdr + fde) & 0xFFFFFFFFFFFFFFFF
                body = self.read(fde, 16)
                if len(body) < 16:
                    continue
                begin = (fde + 8 + struct.unpack_from("<i", body, 8)[0]) & 0xFFFFFFFFFFFFFFFF
                rng = struct.unpack_from("<I", body, 12)[0]
                if begin == start and rng and self.in_code(start):
                    self.func_ranges.setdefault(start, rng)
            if self.func_ranges:
                self.func_range_source = "eh_frame_hdr"
        except Exception:  # noqa: BLE001 - unwind data is a hint
            self.func_ranges.clear()

    # x86-64: R_X86_64_64, _PC32, _PLT32, _32, _32S; i386: R_386_32, _PC32, _PLT32
    _ABS_RELOCS = {64: {1, 10, 11}, 32: {1}}
    _PC_RELOCS = {64: {2, 4}, 32: {2, 4}}

    def _object_reloc(self, elf: ELFFile, sec: RelocationSection, r, sym, base: dict[int, int],
                      target_base: int) -> None:
        shndx = sym["st_shndx"]
        rtype = r["r_info_type"]
        pcrel = rtype in self._PC_RELOCS[self.bitness]
        if not isinstance(shndx, int) or shndx not in base or not (pcrel or rtype in self._ABS_RELOCS[self.bitness]):
            return
        if r.is_RELA():
            addend = r["r_addend"]
        else:  # REL (i386): the addend is the 32-bit value already in the field
            field_off = elf.get_section(sec["sh_info"])["sh_offset"] + r["r_offset"]
            if field_off + 4 > len(self.data):
                return
            addend = struct.unpack_from("<i", self.data, field_off)[0]
        value = sym["st_value"] if sym["st_info"]["type"] != "STT_SECTION" else 0
        self.reloc_ptrs[target_base + r["r_offset"]] = ((base[shndx] + value + addend) & _MASK64, pcrel)

    def _elf_unwind_ranges(self, elf: ELFFile) -> None:
        """Function ranges from .eh_frame FDEs: present even in stripped binaries."""
        try:
            from elftools.dwarf.callframe import FDE

            dwarf = elf.get_dwarf_info(relocate_dwarf_sections=False)
            if not dwarf.has_EH_CFI():
                return
            for entry in dwarf.EH_CFI_entries():
                if isinstance(entry, FDE):
                    start, size = entry.header["initial_location"], entry.header["address_range"]
                    if size and self.section_for(start) is not None:
                        self.func_ranges.setdefault(start, size)
            self.func_range_source = "eh_frame"
        except Exception:  # noqa: BLE001 - unwind data is a hint; a malformed table is ignored
            self.func_ranges.clear()

    def _load_pe(self) -> None:
        pe = pefile.PE(data=self.data, fast_load=True)
        machine = pe.FILE_HEADER.Machine
        if machine == 0x8664:
            self.bitness, self.arch = 64, "x86-64"
        elif machine == 0x14C:
            self.bitness, self.arch = 32, "x86"
        else:
            raise UnsupportedBinary(f"PE machine {machine:#x} not supported (maid targets x86 and x86-64)")
        self.format = "PE32+" if pe.OPTIONAL_HEADER.Magic == 0x20B else "PE32"
        self.file_type = "DLL" if pe.FILE_HEADER.Characteristics & 0x2000 else "EXE"
        self.slot_suffix = "@iat"
        self.stub_suffix = "@stub"  # import thunks: jmp [__imp_name]
        base = pe.OPTIONAL_HEADER.ImageBase
        self.image_base = base
        self.entry = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
        for sec in pe.sections:
            name = sec.Name.rstrip(b"\0").decode("ascii", "replace") or f"sect_{sec.VirtualAddress:x}"
            raw, vsize = sec.SizeOfRawData, sec.Misc_VirtualSize
            size = min(raw, vsize) if vsize else raw
            if vsize > raw and vsize - raw <= 1 << 30:
                self.zero_fill.append((base + sec.VirtualAddress + size, base + sec.VirtualAddress + vsize))
            if size == 0:
                continue
            if sec.PointerToRawData + size > len(self.data):
                if not self.layout.trimmed or sec.PointerToRawData + size > self.layout.size:
                    raise UnsupportedBinary(f"section {name} extends past end of file")
                # an inflated file cut at its padding: keep the part of the section before the cut
                size = max(0, len(self.data) - sec.PointerToRawData)
                self.clipped[name] = sec.PointerToRawData + min(raw, vsize or raw) - len(self.data)
                if size == 0:
                    continue
            ch = sec.Characteristics
            fl = "A" + ("W" if ch & 0x80000000 else "") + ("X" if ch & 0x20000000 else "")
            self.sections.append(Section(name, base + sec.VirtualAddress, size, sec.PointerToRawData, fl,
                                         bool(ch & 0x20000000), False))
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
        ])
        for rf in getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", []) or []:  # x64 .pdata RUNTIME_FUNCTIONs
            st = getattr(rf, "struct", None)
            if st is not None and st.EndAddress > st.BeginAddress:
                self.func_ranges.setdefault(base + st.BeginAddress, st.EndAddress - st.BeginAddress)
        if self.func_ranges:
            self.func_range_source = "pdata"
        # Q1: keep each import's DLL, name well-known ordinals (ws2_32 115 is WSAStartup), and read
        # delay-load imports, which are as much a part of what the program calls as the rest.
        for delayed, entries in ((False, getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or []),
                                 (True, getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", None) or [])):
            for dll in entries:
                dname = (dll.dll or b"").decode("ascii", "replace").lower()
                for imp in dll.imports:
                    if imp.name:
                        name = imp.name.decode("ascii", "replace")
                    else:
                        known = ordlookup.ordLookup(dll.dll or b"", imp.ordinal, make_name=False)
                        name = known.decode("ascii", "replace") if known else f"ord{imp.ordinal}"
                    self.imports.add(name)
                    self.import_dlls.setdefault(name, dname)
                    if delayed:
                        self.delay_imports.add(name)
                    if imp.address:
                        self.got_names[imp.address] = name
        try:
            self.imphash = pe.get_imphash() or None
        except Exception:  # noqa: BLE001 - a hash for triage, never a reason to refuse the file
            self.imphash = None
        bases = [base + sec.VirtualAddress for sec in pe.sections]
        for name, addr, is_func in coff.image_symbols(self.data, pe.FILE_HEADER.PointerToSymbolTable,
                                                      pe.FILE_HEADER.NumberOfSymbols, bases):
            sec = next((x for x in self.sections if x.contains(addr)), None)
            if sec is not None and sec.exec and (is_func or not name.startswith("__")):
                self.symbols.setdefault(addr, (name, 0))
        exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        for sym in (exp.symbols if exp else []):
            if sym.name and sym.address:
                name = sym.name.decode("ascii", "replace")
                self.symbols.setdefault(base + sym.address, (name, 0))
                self.exports.add(name)
        pe.close()

    # ------------------------------------------------------------------ memory
    def section_for(self, addr: int) -> Section | None:
        if self._starts is None:  # still loading: sections are not sorted yet
            return next((s for s in self.sections if s.contains(addr)), None)
        k = bisect.bisect_right(self._starts, addr)  # called per operand: a bisect, not a scan (P2)
        if self._overlap:  # sections overlap: the first that holds addr, as the loader listed them
            return next((s for s in itertools.islice(self.sections, k) if s.contains(addr)), None)
        return self.sections[k - 1] if k and self.sections[k - 1].contains(addr) else None

    def read(self, addr: int, n: int) -> bytes:
        sec = self.section_for(addr)
        if sec is None or sec.nobits or n <= 0:
            return b""
        n = min(n, sec.end - addr)
        off = sec.offset + (addr - sec.addr)
        return self.data[off : off + n]

    def data_pointers(self, among: set[int]) -> set[int]:
        """Which of `among` (candidate code addresses) are stored as aligned pointer-sized values in a
        non-executable section, or are relative relocation targets. Never a set of every word in the
        data: a 250 MiB section of distinct values would need about 2 GiB (P2). The intersection runs
        in C over a memoryview, so it is also fast."""
        out = among & self.reloc_targets
        if self.file_type in ("MH_OBJECT", "COFF_OBJ") or not among:  # unlinked: raw values are offsets
            return out
        size = self.bitness // 8
        fmt = "<Q" if size == 8 else "<I"
        native = struct.pack("=I", 1) == struct.pack("<I", 1)
        for s in self.sections:
            if s.exec or s.nobits:
                continue
            buf = self.read(s.addr, s.size)
            buf = buf[:len(buf) - len(buf) % size]
            if native:
                out |= among.intersection(memoryview(buf).cast("Q" if size == 8 else "I"))
            else:  # pragma: no cover - big-endian hosts
                out |= among.intersection(v for (v,) in struct.iter_unpack(fmt, buf))
        return {v for v in out if v >= 0x1000}  # small values are lengths and flags, not code pointers

    @property
    def exec_sections(self) -> list[Section]:
        return [s for s in self.sections if s.exec and not s.nobits]

    @staticmethod
    def is_stub_section(s: Section) -> bool:
        return s.name.startswith(".plt") or s.name in STUB_SECTIONS

    @property
    def code_sections(self) -> list[Section]:
        """Executable sections that hold functions (import stubs are handled as regions)."""
        return [s for s in self.exec_sections if not self.is_stub_section(s)]

    def reloc_in(self, ins: "Insn") -> str | None:
        """Name of the external symbol a relocation inside this instruction refers to."""
        if not self.reloc_names:
            return None
        for a in range(ins.addr, ins.end):
            if a in self.reloc_names:
                return self.reloc_names[a]
        return None

    def in_code(self, a: int) -> bool:
        return any(s.contains(a) for s in self.code_sections)

    # ------------------------------------------------------------------ decoding
    def decode(self, start: int, end: int, limit: int | None = None) -> list[Insn]:
        sec = self.section_for(start)
        if sec is None or sec.nobits or not sec.exec:
            return []
        end = min(end, sec.end)
        buf = self.read(start, end - start)
        dec = ix.Decoder(self.bitness, buf, ip=start)
        fmt = _formatter()
        out: list[Insn] = []
        # i386 PIC: a register holding the GOT address, set by `call __x86.get_pc_thunk.R; add R, imm`.
        # PLT stubs get the GOT in ebx from their caller, by the ABI.
        pic: dict[int, int] = {}
        got_plt = self._got_plt_base() if self.bitness == 32 else None
        plt_sec = sec.name.startswith(".plt") and got_plt is not None
        info = ix.InstructionInfoFactory() if got_plt is not None else None
        prev = None
        limit = MAX_SWEEP_INSNS if limit is None else limit
        for ins in dec:
            if len(out) >= limit:
                break
            if ins.code == ix.Code.INVALID:
                ln = max(ins.len, 1)
                raw = buf[ins.ip - start : ins.ip - start + ln]
                out.append(Insn(ins.ip, ln, "db " + ", ".join(f"{b:#04x}" for b in raw), "db", "invalid"))
                continue
            flow = _FLOW.get(ins.flow_control, "other")
            target = ins.near_branch_target if flow in ("call", "jump", "cjump") else None
            refs: list[int] = []
            imms: list[int] = []
            if ins.is_ip_rel_memory_operand:
                refs.append(ins.ip_rel_memory_address)
            for i in range(ins.op_count):
                k = ins.op_kind(i)
                if k == ix.OpKind.MEMORY and ins.memory_base == ix.Register.NONE and ins.memory_displacement \
                        and (ins.memory_index == ix.Register.NONE or ins.memory_index_scale == self.bitness // 8):
                    refs.append(ins.memory_displacement)  # a global, or the start of a pointer array
                elif k in _ALL_IMM_KINDS:
                    v = ins.immediate(i)
                    imms.append(v & 0xFFFFFFFF if v >> 32 == 0xFFFFFFFF else v)
                    if k not in _IMM_KINDS:
                        continue
                    if v and self.section_for(v) is not None:
                        refs.append(v)
            if info is not None:  # the address uses the register's value before this instruction writes it
                base = ins.memory_base
                if ins.op_count and any(ins.op_kind(i) == ix.OpKind.MEMORY for i in range(ins.op_count)) \
                        and (ins.memory_index == ix.Register.NONE or ins.memory_index_scale == 4):
                    known = got_plt if plt_sec and base == ix.Register.EBX else pic.get(base)
                    if known is not None:
                        disp = ins.memory_displacement
                        disp = disp - (1 << 32) if disp >= 1 << 31 else disp
                        refs.append((known + disp) & 0xFFFFFFFF)
                self._track_pic(ins, prev, pic, info)
            prev = ins
            text = fmt.format(ins)
            if self.reloc_ptrs:  # an object file: the field holds a placeholder until linked
                for a in range(ins.ip, ins.ip + ins.len):
                    if a in self.reloc_ptrs:
                        val, pcrel = self.reloc_ptrs[a]
                        t = (val + (ins.ip + ins.len - a)) & _MASK64 if pcrel else val
                        if flow in ("call", "jump", "cjump") and ins.near_branch_target:
                            placeholder, target = ins.near_branch_target, t
                        elif ins.is_ip_rel_memory_operand:
                            placeholder, refs = ins.ip_rel_memory_address, [t]
                        else:
                            raw = self.read(a, 4)
                            placeholder = int.from_bytes(raw, "little") if len(raw) == 4 else None
                            refs = [t]
                        text = _show_linked(text, placeholder, t)
                        break
            # slots and interned mnemonics: about half the memory per instruction (docs/REVIEW.md C2)
            out.append(Insn(ins.ip, ins.len, text, sys.intern(fmt.format_mnemonic(ins)), flow, target or None,
                            refs or _NO_REFS, _is_padding(ins), tuple(imms) if imms else ()))
        return out

    _THUNK_REGS = (ix.Register.EAX, ix.Register.ECX, ix.Register.EDX, ix.Register.EBX,
                   ix.Register.ESP, ix.Register.EBP, ix.Register.ESI, ix.Register.EDI)
    _WRITES = (ix.OpAccess.WRITE, ix.OpAccess.COND_WRITE, ix.OpAccess.READ_WRITE, ix.OpAccess.READ_COND_WRITE)

    def pointer_at(self, addr: int) -> int | None:
        """The pointer-sized value stored at addr once loaded (relative relocations applied)."""
        if addr in self.relative_slots:
            return self.relative_slots[addr]
        width = self.bitness // 8
        raw = self.read(addr, width) if self.section_for(addr) is not None else b""
        return int.from_bytes(raw, "little") if len(raw) == width else None

    def pointer_slots(self, target: int, limit: int = 16) -> list[int]:
        """Aligned data slots (non-executable sections) that hold a pointer to target once loaded: an
        address taken into a table of callbacks or a vtable, a function called indirectly."""
        if target < 0x1000 or self.file_type in ("MH_OBJECT", "COFF_OBJ"):
            return []
        out = sorted(a for a, v in self.relative_slots.items() if v == target)[:limit]
        width = self.bitness // 8
        needle = target.to_bytes(width, "little")
        for s in self.sections:
            if s.exec or s.nobits or len(out) >= limit or s.name.startswith(_META_SECTIONS):
                continue
            buf = self.read(s.addr, s.size)
            at = buf.find(needle)
            while at != -1 and len(out) < limit:
                if (s.addr + at) % width == 0:
                    out.append(s.addr + at)
                at = buf.find(needle, at + 1)
        return sorted(set(out))[:limit]

    def got_pointer(self, slot: int) -> int | None:
        """The link-time value of an unnamed .got slot, if it points into code."""
        if slot in self.got_names:
            return None
        sec = self.section_for(slot)
        if sec is None or sec.name not in (".got", ".got.plt") or sec.nobits:
            return None
        width = self.bitness // 8
        raw = self.read(slot, width)
        if len(raw) != width:
            return None
        v = int.from_bytes(raw, "little")
        return v if v and self.in_code(v) else None

    def _got_plt_base(self) -> int | None:
        for name in (".got.plt", ".got"):
            s = next((x for x in self.sections if x.name == name), None)
            if s is not None:
                return s.addr
        return None

    def _pc_thunk_reg(self, addr: int):
        """The register a get-PC thunk (mov R, [esp]; ret) loads, or None."""
        code = self.read(addr, 4) if self.section_for(addr) is not None else b""
        if len(code) == 4 and code[0] == 0x8B and code[2] == 0x24 and code[3] == 0xC3 and code[1] & 0xC7 == 0x04:
            return self._THUNK_REGS[(code[1] >> 3) & 7]
        return None

    def _track_pic(self, ins, prev, pic: dict, info) -> None:
        if ins.flow_control == ix.FlowControl.RETURN:
            pic.clear()
            return
        if prev is not None and prev.flow_control == ix.FlowControl.CALL and ins.mnemonic == ix.Mnemonic.ADD \
                and ins.op0_kind == ix.OpKind.REGISTER and ins.op1_kind in (ix.OpKind.IMMEDIATE32,
                                                                            ix.OpKind.IMMEDIATE8TO32):
            reg = self._pc_thunk_reg(prev.near_branch_target)
            if reg is not None and reg == ins.op0_register:
                pic[reg] = (prev.next_ip + ins.immediate(1)) & 0xFFFFFFFF
                return
        if prev is not None and prev.flow_control == ix.FlowControl.CALL and ins.mnemonic == ix.Mnemonic.POP \
                and prev.near_branch_target == prev.next_ip and ins.op0_kind == ix.OpKind.REGISTER:
            pic[ins.op0_register] = prev.next_ip  # clang: call next; pop R
            return
        if ins.mnemonic == ix.Mnemonic.ADD and ins.op0_kind == ix.OpKind.REGISTER and ins.op0_register in pic \
                and ins.op1_kind in (ix.OpKind.IMMEDIATE32, ix.OpKind.IMMEDIATE8TO32):
            pic[ins.op0_register] = (pic[ins.op0_register] + ins.immediate(1)) & 0xFFFFFFFF
            return
        if pic:
            for u in info.info(ins).used_registers():
                if u.access in self._WRITES:
                    pic.pop(ix.RegisterExt.full_register32(u.register), None)

    def sweep(self) -> dict[str, list[Insn]]:
        """Linear sweep of every executable section, computed once and shared."""
        with self._lock:
            if self._sweep is None:
                self._sweep = {s.name: self._sweep_section(s) for s in self.exec_sections}
                for sec in self.exec_sections:  # the cap is a memory bound; where it cut, say so (C2)
                    insns = self._sweep[sec.name]
                    if len(insns) >= MAX_SWEEP_INSNS and insns[-1].end < sec.end:
                        self.sweep_cut[sec.name] = (insns[-1].end, sec.end)
            return self._sweep

    def _sweep_section(self, sec: Section) -> list[Insn]:
        """Linear sweep that restarts at every known function start (symbols, unwind ranges, entry).
        Data placed in code just before a function (a string, a jump table) would otherwise shift the
        decoding into the function and hide its first instructions (gcc 16 no longer pads `main`)."""
        starts = sorted({a for a in (*self.func_ranges, *self.symbols, self.entry)
                         if a is not None and sec.addr < a < sec.end})
        out: list[Insn] = []
        lo = sec.addr
        for hi in (*starts, sec.end):
            if hi <= lo:
                continue
            out += self.decode(lo, hi, limit=MAX_SWEEP_INSNS - len(out))
            if len(out) >= MAX_SWEEP_INSNS:
                break
            lo = hi
        return out

    def jump_tables(self) -> dict[int, tuple[int, list[int]]]:
        """Indirect jump address -> (table address, case targets), for switch tables whose size is proven."""
        if getattr(self, "_jump_tables_resolved", None) is None:
            self._jump_tables_resolved = {a: (t.table, list(t.targets)) for a, t in self.jump_table_details().items()
                                          if t.status == "resolved" and t.kind == "switch"}
        return self._jump_tables_resolved

    def jump_table_details(self) -> dict[int, "jumptables.JumpTable"]:
        """Every table recovered, resolved or only candidates (no bound proven); see jumptables.py."""
        if getattr(self, "_jump_tables", None) is None:
            jt = jumptables.scan_all(self)
            with self._lock:
                self._jump_tables = jt
                self._jump_tables_resolved = None
        return self._jump_tables

    def sig_hits(self):
        """Signature matches over every file-backed section, plus code idioms (computed once)."""
        sw = self.sweep()
        with self._lock:
            if getattr(self, "_sig_hits", None) is None:
                secs = [(x.name, x.addr, self.read(x.addr, x.size), x.exec) for x in self.sections if not x.nobits]
                self._sig_hits = sigs.scan(secs) + sigs.scan_masked(secs)
                for name, insns in sw.items():
                    self._sig_hits += sigs.scan_code(insns, name)
                self._sig_hits.sort(key=lambda h: (h[1], h[0].name))
                self._sig_at = {a: r for r, a, _ in self._sig_hits}
            return self._sig_hits

    def sig_at(self, addr: int):
        self.sig_hits()
        return self._sig_at.get(addr)

    def xref_index(self) -> dict[int, list[Insn]]:
        """target address -> instructions that branch to or reference it (built once)."""
        sw = self.sweep()
        with self._lock:
            if self._xrefs is None:
                idx: dict[int, list[Insn]] = {}
                for insns in sw.values():
                    for ins in insns:
                        for t in {ins.target, *ins.refs}:
                            if t is not None:
                                idx.setdefault(t, []).append(ins)
                self._xrefs = idx
            return self._xrefs

    def plt_names(self) -> dict[int, str]:
        """Map each PLT stub's start address to the imported name it jumps to via the GOT."""
        with self._lock:
            if self._plt_names is not None:
                return self._plt_names
        names: dict[int, str] = dict(self.stub_names)
        sw = self.sweep()
        # import thunks anywhere in code: jmp [IAT/GOT slot] after a boundary. PE always; an ELF read
        # from its program headers has no .plt section names to go by (C1).
        if self.format.startswith("PE") or self.from_segments:
            for insns in sw.values():
                prev = before = None
                for ins in insns:
                    endbr = prev is not None and prev.mnemonic in ("endbr64", "endbr32")
                    edge = lambda p: p is None or p.pad or p.flow in ("ret", "jump", "ijump")  # noqa: E731
                    if ins.flow == "ijump" and (edge(prev) or (endbr and edge(before))):
                        slot = next((r for r in ins.refs if r in self.got_names), None)
                        if slot is not None:
                            names.setdefault(prev.addr if endbr else ins.addr, self.got_names[slot])
                    before, prev = prev, ins
        for s in self.exec_sections:
            if not s.name.startswith(".plt"):
                continue
            stub = None
            for ins in sw.get(s.name, []):
                if stub is None and not ins.pad and ins.text not in ("add [eax], al", "add [rax], al"):
                    stub = ins.addr  # (zero bytes between PLT0 and the first stub decode as add [eax], al)
                if ins.flow in ("jump", "ijump", "ret"):
                    for r in ins.refs:
                        if r in self.got_names and stub is not None:
                            names.setdefault(stub, self.got_names[r])
                    stub = None
        with self._lock:
            self._plt_names = names
        return names

    # ------------------------------------------------------------------ strings
    def strings(self) -> list[tuple[int, str, str]]:
        """(address, section, text) for ASCII and UTF-16LE strings in allocated sections; in executable
        sections only those code references or that are long (EXEC_STRING_MIN)."""
        with self._lock:
            if self._strings is not None:
                return self._strings
        found: list[tuple[int, str, str]] = []
        refs: set[int] | None = None
        for s in self.sections:
            if s.nobits:
                continue
            buf = self.read(s.addr, s.size)
            runs = [(s.addr + o, s.name, t) for o, t in _ascii_runs(buf)]
            runs += [(s.addr + o, s.name, t) for o, t in _utf16_runs(buf)]
            if s.exec:
                # Constants in code sections (MSVC and Delphi, merged .rdata, shellcode, RWX packers):
                # keep a run only where code references its start, or where it is long enough that
                # instruction bytes would not produce it by chance (docs/REVIEW.md C4).
                if refs is None:
                    refs = {r for insns in self.sweep().values() for i in insns for r in i.refs}
                runs = [x for x in runs if len(x[2]) >= EXEC_STRING_MIN or (
                    x[0] in refs and len(x[2]) >= 6 and x[0] not in self.symbols and x[0] not in self.func_ranges)]
            found += runs
        found.sort()
        with self._lock:
            self._strings = found
            self._string_starts = [a for a, _, _ in found]
        return found

    def string_at(self, addr: int) -> str | None:
        """The string containing addr (suffix if addr points into the middle), or None."""
        strs = self.strings()
        i = bisect.bisect_right(self._string_starts, addr) - 1
        if i < 0:
            return None
        a, _, t = strs[i]
        if a <= addr < a + len(t):
            return t[addr - a :]
        return None

    # ------------------------------------------------------------------ names
    def name_of(self, addr: int) -> str | None:
        if addr in self.symbols:
            return self.symbols[addr][0]
        plt = self.plt_names()
        if addr in plt:
            return plt[addr] + self.stub_suffix
        if addr in self.got_names:
            return self.got_names[addr] + self.slot_suffix
        if addr in self.data_symbols:
            return self.data_symbols[addr][0]
        return None

    def known_names(self) -> set[str]:
        names = {n for n, _ in self.symbols.values()} | set(self.imports)
        names |= {n + self.stub_suffix for n in self.plt_names().values()}
        names |= {n + "@reloc" for n in self.reloc_names.values()}
        names |= {n + self.slot_suffix for n in self.got_names.values()}
        names |= {n for n, _ in self.data_symbols.values()}
        return names


def _is_padding(ins: "ix.Instruction") -> bool:
    m = ins.mnemonic
    if m in (ix.Mnemonic.NOP, ix.Mnemonic.INT3):
        return True
    # lea r32, [r32 + 0] with no index: the classic 32-bit multi-byte filler (also with a cs: prefix)
    return (m == ix.Mnemonic.LEA and ins.op0_register == ins.memory_base and ins.memory_index == ix.Register.NONE
            and ins.memory_displacement == 0)


_ASCII_RUN = re.compile(rb"[\x20-\x7e\t]{%d,}" % MIN_STRING)
# possessive ({n,}+): a plain repeated group keeps backtracking state per repetition, about 30 bytes of
# memory per byte scanned (an 8 MiB run of "A\0" took 270 MiB); nothing follows the group, so the
# matches are the same
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}+" % MIN_STRING)


def _ascii_runs(buf: bytes):
    """Printable ASCII runs of MIN_STRING or more (a compiled regex: a byte loop is 4x slower)."""
    for m in _ASCII_RUN.finditer(buf):
        yield m.start(), m.group().decode("ascii")


def _utf16_runs(buf: bytes):
    for m in _UTF16_RUN.finditer(buf):
        yield m.start(), m.group().decode("utf-16-le")


# Format and decoder registries: add a loader (magic bytes -> method) or a decoder to extend.
def _show_linked(text: str, placeholder: int | None, value: int) -> str:
    """Write the resolved address where the disassembly shows a relocation's placeholder."""
    if placeholder is None or " " not in text:
        return text
    mnem, ops = text.split(" ", 1)
    for tok in (f"{placeholder:#x}", str(placeholder)) if placeholder < 10 else (f"{placeholder:#x}",):
        k = ops.rfind(tok)
        if k >= 0 and (k + len(tok) == len(ops) or not ops[k + len(tok)].isalnum()) \
                and (k == 0 or not ops[k - 1].isalnum()):
            return f"{mnem} {ops[:k]}{value:#x}{ops[k + len(tok):]}"
    return text


def _load_macho(b: Binary) -> None:
    macho.load(b)


def _load_coff(b: Binary) -> None:
    coff.load(b)


STUB_SECTIONS = ("__stubs", "__stub_helper", "__auth_stubs", "__symbol_stub", "__symbol_stub1")
LOADERS = [
    (b"\x7fELF", Binary._load_elf),
    (b"MZ", Binary._load_pe),
    (b"\xcf\xfa\xed\xfe", _load_macho),
    (b"\xce\xfa\xed\xfe", _load_macho),
    (b"\xca\xfe\xba\xbe", _load_macho),
]
DECODERS = {32: "iced-x86", 64: "iced-x86"}


def open_binary(path: str) -> Binary:
    """A file, or a sample inside a password-protected ZIP (password "infected"), read into memory:
    the sample is never written to disk."""
    import zipfile

    from .samplezip import SampleZipError, read

    if path.lower().endswith(".zip") and zipfile.is_zipfile(path):
        try:
            name, data = read(path)
        except (SampleZipError, zipfile.BadZipFile) as e:
            raise UnsupportedBinary(f"{path}: {e}") from e
        return Binary(f"{path}!{name}", data)
    return Binary(path)

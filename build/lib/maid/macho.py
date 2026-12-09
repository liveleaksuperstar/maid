"""Mach-O loader (x86-64 and i386), written in plain Python with `struct`.

Supports thin and fat (universal) files, MH_EXECUTE / MH_DYLIB / MH_BUNDLE / MH_OBJECT:
segments and sections, the symbol table, LC_MAIN / LC_UNIXTHREAD entry points, import stubs
and pointer slots via the indirect symbol table, and external relocations in object files.
Every read goes through `_u` so a truncated or lying file raises UnsupportedBinary.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .binary import Binary

MH_MAGIC, MH_MAGIC_64, FAT_MAGIC = 0xFEEDFACE, 0xFEEDFACF, 0xCAFEBABE
CPU_X86, CPU_X86_64 = 7, 0x01000007
LC_SEGMENT, LC_SEGMENT_64, LC_SYMTAB, LC_DYSYMTAB, LC_UNIXTHREAD, LC_MAIN = 0x1, 0x19, 0x2, 0xB, 0x5, 0x80000028
LC_FUNCTION_STARTS = 0x26
S_ZEROFILL, S_NON_LAZY_PTRS, S_LAZY_PTRS, S_SYMBOL_STUBS = 0x1, 0x6, 0x7, 0x8
S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL = 0xC, 0x12
S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS = 0x80000000, 0x400
INDIRECT_LOCAL, INDIRECT_ABS = 0x80000000, 0x40000000
FILETYPES = {1: "MH_OBJECT", 2: "MH_EXECUTE", 6: "MH_DYLIB", 8: "MH_BUNDLE"}
MAX_LOAD_COMMANDS = 4096
MAX_SYMBOLS = 2_000_000


def _u(data: bytes, fmt: str, off: int) -> tuple:
    from .binary import UnsupportedBinary

    size = struct.calcsize(fmt)
    if off < 0 or off + size > len(data):
        raise UnsupportedBinary(f"Mach-O read past end of file at {off:#x}")
    return struct.unpack_from(fmt, data, off)


def _cstr(data: bytes, off: int, limit: int = 4096) -> str:
    end = data.find(b"\0", off, off + limit)
    return data[off : end if end >= 0 else off + limit].decode("utf-8", "replace")


def is_fat(data: bytes) -> bool:
    # 0xCAFEBABE is also a Java class file; real fat headers have a small arch count.
    return data[:4] == b"\xca\xfe\xba\xbe" and 0 < _u(data, ">I", 4)[0] < 32


def load(b: "Binary") -> None:
    from .binary import Section, UnsupportedBinary

    data, base = b.data, 0
    if is_fat(data):
        n = _u(data, ">I", 4)[0]
        slices = [_u(data, ">IIIII", 8 + 20 * i) for i in range(n)]
        pick = next((s for s in slices if s[0] == CPU_X86_64), None) or next(
            (s for s in slices if s[0] == CPU_X86), None)
        if pick is None:
            raise UnsupportedBinary("fat Mach-O has no x86 slice (maid supports x86 and x86-64 only)")
        base = pick[2]
        if base + pick[3] > len(data):
            raise UnsupportedBinary("fat slice extends past end of file")
        b.fat_slice = (base, pick[3])
    magic = _u(data, "<I", base)[0]
    if magic == MH_MAGIC_64:
        hdr = _u(data, "<IiiIIII", base)
        off, bits = base + 32, 64
    elif magic == MH_MAGIC:
        hdr = _u(data, "<IiiIIII", base)
        off, bits = base + 28, 32
    else:
        raise UnsupportedBinary("not a little-endian Mach-O")
    _, cpu, _, filetype, ncmds, _, _ = hdr
    if cpu not in (CPU_X86, CPU_X86_64):
        raise UnsupportedBinary(f"Mach-O CPU type {cpu:#x} not supported (x86 and x86-64 only)")
    if ncmds > MAX_LOAD_COMMANDS:
        raise UnsupportedBinary("too many load commands")
    b.bitness, b.arch = (64, "x86-64") if cpu == CPU_X86_64 else (32, "x86")
    b.format = "Mach-O 64" if bits == 64 else "Mach-O"
    b.file_type = FILETYPES.get(filetype, f"filetype {filetype}")
    b.stub_suffix = "@stub"
    ptr = bits // 8
    sects: list[tuple] = []  # (name, addr, size, fileoff, flags, reserved1, reserved2, reloff, nreloc)
    text_vmaddr, entryoff, thread_rip = None, None, None
    symtab = dysymtab = None
    fstarts = None
    text_seg_vmaddr = None
    for _ in range(ncmds):
        cmd, cmdsize = _u(data, "<II", off)
        if cmdsize < 8:
            raise UnsupportedBinary("bad load command size")
        if cmd in (LC_SEGMENT_64, LC_SEGMENT):
            if cmd == LC_SEGMENT_64:
                segname, vmaddr, _, fileoff, _, _, _, nsects, _ = _u(data, "<16sQQQQiiII", off + 8)
                sp, sfmt, ssize = off + 72, "<16s16sQQIIIIIIII", 80
            else:
                segname, vmaddr, _, fileoff, _, _, _, nsects, _ = _u(data, "<16sIIIIiiII", off + 8)
                sp, sfmt, ssize = off + 56, "<16s16sIIIIIIIII", 68
            seg = segname.rstrip(b"\0").decode("ascii", "replace")
            if seg == "__TEXT" and text_vmaddr is None:
                text_vmaddr = vmaddr - fileoff
                text_seg_vmaddr = vmaddr
                b.image_base = vmaddr
            for i in range(nsects):
                f = _u(data, sfmt, sp + i * ssize)
                sect = f[0].rstrip(b"\0").decode("ascii", "replace")
                addr, size, foff, _, reloff, nreloc, flags, r1, r2 = f[2:11]
                sects.append((sect, seg, addr, size, foff, flags, r1, r2, reloff, nreloc))
        elif cmd == LC_SYMTAB:
            symtab = _u(data, "<IIII", off + 8)
        elif cmd == LC_DYSYMTAB:
            dysymtab = _u(data, "<18I", off + 8)
        elif cmd == LC_FUNCTION_STARTS:
            fstarts = _u(data, "<II", off + 8)
        elif cmd == LC_MAIN:
            entryoff = _u(data, "<Q", off + 8)[0]
        elif cmd == LC_UNIXTHREAD:
            flavor = _u(data, "<I", off + 8)[0]
            if flavor == 4 and bits == 64:  # x86_THREAD_STATE64: rip is register 16
                thread_rip = _u(data, "<Q", off + 16 + 16 * 8)[0]
            elif flavor == 1 and bits == 32:  # i386_THREAD_STATE: eip is register 10
                thread_rip = _u(data, "<I", off + 16 + 10 * 4)[0]
        off += cmdsize

    names_seen: set[str] = set()
    for sect, seg, addr, size, foff, flags, *_ in sects:
        if size == 0:
            continue
        stype = flags & 0xFF
        nobits = stype in (S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL) or foff == 0
        name = sect if sect not in names_seen else f"{seg}.{sect}"
        names_seen.add(name)
        if not nobits and base + foff + size > len(data):
            raise UnsupportedBinary(f"section {name} extends past end of file")
        is_exec = bool(flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS))
        fl = "A" + ("W" if seg not in ("__TEXT",) else "") + ("X" if is_exec else "")
        b.sections.append(Section(name, addr, size, base + foff, fl, is_exec, nobits))

    if entryoff is not None and text_vmaddr is not None:
        b.entry = text_vmaddr + entryoff
    elif thread_rip is not None:
        b.entry = thread_rip
    else:
        b.entry = next((s.addr for s in b.sections if s.exec), 0)

    if fstarts and text_seg_vmaddr is not None:  # ULEB128 deltas from the __TEXT segment start
        dataoff, datasize = fstarts
        if base + dataoff + datasize > len(data):
            raise UnsupportedBinary("LC_FUNCTION_STARTS past end of file")
        blob, addr, i, starts = data[base + dataoff : base + dataoff + datasize], text_seg_vmaddr, 0, []
        while i < len(blob):
            val, shift = 0, 0
            while i < len(blob):
                byte = blob[i]
                i += 1
                val |= (byte & 0x7F) << shift
                shift += 7
                if not byte & 0x80 or shift > 63:
                    break
            if val == 0:
                break
            addr += val
            starts.append(addr)
        for a in starts:
            b.func_ranges.setdefault(a, 0)
        if starts:
            b.func_range_source = "LC_FUNCTION_STARTS"

    syms: list[str] = []
    if symtab:
        symoff, nsyms, stroff, strsize = symtab
        if nsyms > MAX_SYMBOLS:
            raise UnsupportedBinary("too many symbols")
        nl_fmt, nl_size = ("<IBBHQ", 16) if bits == 64 else ("<IBBhI", 12)
        for i in range(nsyms):
            strx, ntype, nsect, _, value = _u(data, nl_fmt, base + symoff + i * nl_size)
            name = _cstr(data, base + stroff + strx) if strx < strsize else ""
            syms.append(name)
            clean = name[1:] if name.startswith("_") else name
            if not clean or ntype & 0xE0:  # stab / debug entries
                continue
            kind = ntype & 0x0E
            if kind == 0x0E and nsect and b.section_for(value) is not None:  # N_SECT
                if b.section_for(value).exec:
                    b.symbols.setdefault(value, (clean, 0))
                    if ntype & 0x01:
                        b.exports.add(clean)
            elif kind == 0x00 and ntype & 0x01:  # N_UNDF | N_EXT
                b.imports.add(clean)

    if dysymtab and symtab:
        indirectsymoff, nindirect = dysymtab[12], dysymtab[13]
        for sect, seg, addr, size, foff, flags, r1, r2, *_ in sects:
            stype = flags & 0xFF
            if stype not in (S_SYMBOL_STUBS, S_NON_LAZY_PTRS, S_LAZY_PTRS):
                continue
            step = r2 if stype == S_SYMBOL_STUBS else ptr
            if not step:
                continue
            for i in range(size // step):
                if r1 + i >= nindirect:
                    break
                idx = _u(data, "<I", base + indirectsymoff + 4 * (r1 + i))[0]
                if idx & (INDIRECT_LOCAL | INDIRECT_ABS) or idx >= len(syms):
                    continue
                name = syms[idx][1:] if syms[idx].startswith("_") else syms[idx]
                if stype == S_SYMBOL_STUBS:
                    b.stub_names[addr + i * step] = name
                else:
                    b.got_names[addr + i * step] = name

    if b.file_type == "MH_OBJECT" and symtab:  # external relocations name call/data targets
        for sect, seg, addr, size, foff, flags, r1, r2, reloff, nreloc in sects:
            for i in range(min(nreloc, 1_000_000)):
                r_address, info = _u(data, "<iI", base + reloff + 8 * i)
                if r_address < 0:  # scattered relocation: no symbol
                    continue
                symnum, is_extern = info & 0xFFFFFF, (info >> 27) & 1
                if is_extern and symnum < len(syms):
                    name = syms[symnum][1:] if syms[symnum].startswith("_") else syms[symnum]
                    b.reloc_names[addr + r_address] = name

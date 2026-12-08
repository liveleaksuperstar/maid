"""Function names from a Go binary's pclntab, which stripping leaves in place.

Go keeps a table of every function's entry address and name for stack traces and the
garbage collector (.gopclntab on ELF, __gopclntab on Mach-O, inside .rdata on PE). It
survives `strip` and `-ldflags=-s`, so a stripped Go binary still names all its functions.
Formats: Go 1.2-1.15 (magic 0xfffffffb), 1.16-1.17 (0xfffffffa), 1.18-1.19 (0xfffffff0) and
1.20+ (0xfffffff1). Every offset is bounds-checked; a malformed table yields nothing.
"""

from __future__ import annotations

import struct

MAGICS = {0xFFFFFFFB: "1.2", 0xFFFFFFFA: "1.16", 0xFFFFFFF0: "1.18", 0xFFFFFFF1: "1.20"}
MAX_FUNCS = 500_000
MAX_NAME = 1024


def _cstr(buf: bytes, off: int) -> str | None:
    if not 0 <= off < len(buf):
        return None
    end = buf.find(b"\0", off, off + MAX_NAME)
    if end < 0:
        return None
    name = buf[off:end].decode("utf-8", "replace")
    return name if name and name.isprintable() else None


def find(buf: bytes) -> int:
    """Offset of a pclntab header inside buf (for PE, where it has no section of its own), or -1."""
    for magic in (b"\xf1\xff\xff\xff", b"\xf0\xff\xff\xff", b"\xfa\xff\xff\xff", b"\xfb\xff\xff\xff"):
        start = 0
        while True:
            k = buf.find(magic + b"\x00\x00", start)
            if k < 0:
                break
            if k + 8 <= len(buf) and buf[k + 6] in (1, 2, 4) and buf[k + 7] in (4, 8):
                return k
            start = k + 1
    return -1


def parse(buf: bytes, text_start: int | None = None) -> dict[int, str]:
    """Function entry address -> name. buf starts at the pclntab header."""
    if len(buf) < 16:
        return {}
    magic = struct.unpack_from("<I", buf, 0)[0]
    ver = MAGICS.get(magic)
    if ver is None or buf[4:6] != b"\0\0" or buf[7] not in (4, 8):
        return {}
    ps = buf[7]
    word = "<Q" if ps == 8 else "<I"

    def uptr(off: int) -> int:
        if off < 0 or off + ps > len(buf):
            raise ValueError
        return struct.unpack_from(word, buf, off)[0]

    def u32(off: int) -> int:
        if off < 0 or off + 4 > len(buf):
            raise ValueError
        return struct.unpack_from("<I", buf, off)[0]

    def i32(off: int) -> int:
        if off < 0 or off + 4 > len(buf):
            raise ValueError
        return struct.unpack_from("<i", buf, off)[0]

    out: dict[int, str] = {}
    try:
        nfunc = uptr(8)
        if not 0 < nfunc <= MAX_FUNCS:
            return {}
        if ver in ("1.18", "1.20"):
            text = uptr(8 + 2 * ps)
            if text_start is not None and text == 0:
                text = text_start
            names = uptr(8 + 3 * ps)
            pcln = uptr(8 + 7 * ps)
            for k in range(nfunc):
                entry_off, func_off = u32(pcln + 8 * k), u32(pcln + 8 * k + 4)
                name = _cstr(buf, names + i32(pcln + func_off + 4))
                if name:
                    out[text + entry_off] = name
        elif ver == "1.16":
            names = uptr(8 + 2 * ps)
            pcln = uptr(8 + 6 * ps)
            for k in range(nfunc):
                entry, func_off = uptr(pcln + 2 * ps * k), uptr(pcln + 2 * ps * k + ps)
                name = _cstr(buf, names + i32(pcln + func_off + ps))
                if name:
                    out[entry] = name
        else:  # 1.2 - 1.15: functab follows the header; name offsets are from the table's start
            tab = 8 + ps
            for k in range(nfunc):
                entry, func_off = uptr(tab + 2 * ps * k), uptr(tab + 2 * ps * k + ps)
                name = _cstr(buf, i32(func_off + ps))
                if name:
                    out[entry] = name
    except (ValueError, struct.error):
        return {}
    return out

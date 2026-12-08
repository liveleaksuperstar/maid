"""Build a tiny linked Mach-O x86-64 executable (MH_EXECUTE with stubs, GOT, LC_MAIN) in pure Python."""

import struct

VM = 0x100000000
TEXT, STUBS, CSTR, GOT = VM + 0x400, VM + 0x500, VM + 0x600, VM + 0x1000
SYMOFF, STROFF, INDOFF = 0x2000, 0x2100, 0x2200


def _code() -> bytes:
    c = bytearray()
    here = lambda: TEXT + len(c)  # noqa: E731
    c += b"\x55"  # push rbp
    a = here(); c += b"\x48\x8d\x3d" + struct.pack("<i", CSTR - (a + 7))  # lea rdi, [rip -> cstring]
    a = here(); c += b"\xe8" + struct.pack("<i", STUBS - (a + 5))  # call puts stub
    a = here(); c += b"\xe8" + struct.pack("<i", TEXT + 0x20 - (a + 5))  # call helper
    c += b"\x31\xff"  # xor edi, edi
    a = here(); c += b"\xe8" + struct.pack("<i", STUBS + 6 - (a + 5))  # call exit stub
    c += b"\x5d\xc3"  # pop rbp; ret
    c += b"\xcc" * (0x20 - len(c))
    c += b"\xb8\x07\x00\x00\x00\xc3"  # helper: mov eax, 7; ret
    return bytes(c)


def build() -> bytes:
    code = _code()
    stubs = b"".join(b"\xff\x25" + struct.pack("<i", GOT + 8 * i - (STUBS + 6 * i + 6)) for i in range(2))
    cstr = b"hi from macho\0"
    strtab = b"\0_main\0_helper\0_puts\0_exit\0"
    sx = {n: strtab.index(n.encode() + b"\0") for n in ("_main", "_helper", "_puts", "_exit")}
    syms = b"".join([
        struct.pack("<IBBHQ", sx["_main"], 0x0F, 1, 0, TEXT),
        struct.pack("<IBBHQ", sx["_helper"], 0x0E, 1, 0, TEXT + 0x20),
        struct.pack("<IBBHQ", sx["_puts"], 0x01, 0, 0, 0),
        struct.pack("<IBBHQ", sx["_exit"], 0x01, 0, 0, 0),
    ])
    indirect = struct.pack("<4I", 2, 3, 2, 3)

    def sect(name, seg, addr, size, off, flags, r1=0, r2=0):
        return struct.pack("<16s16sQQIIIIIIII", name, seg, addr, size, off, 0, 0, 0, flags, r1, r2, 0)

    text_seg = struct.pack("<II16sQQQQiiII", 0x19, 72 + 3 * 80, b"__TEXT", VM, 0x1000, 0, 0x1000, 5, 5, 3, 0)
    text_seg += sect(b"__text", b"__TEXT", TEXT, len(code), 0x400, 0x80000400)
    text_seg += sect(b"__stubs", b"__TEXT", STUBS, len(stubs), 0x500, 0x80000408, 0, 6)
    text_seg += sect(b"__cstring", b"__TEXT", CSTR, len(cstr), 0x600, 0x2)
    data_seg = struct.pack("<II16sQQQQiiII", 0x19, 72 + 80, b"__DATA_CONST", GOT, 0x1000, 0x1000, 0x1000, 3, 3, 1, 0)
    data_seg += sect(b"__got", b"__DATA_CONST", GOT, 16, 0x1000, 0x6, 2)
    symtab = struct.pack("<6I", 0x2, 24, SYMOFF, 4, STROFF, len(strtab))
    dys = [0] * 18
    dys[0:6] = [0, 2, 2, 0, 2, 2]  # local / extdef / undef ranges
    dys[12], dys[13] = INDOFF, 4
    dysymtab = struct.pack("<II18I", 0xB, 80, *dys)
    main = struct.pack("<IIQQ", 0x80000028, 24, 0x400, 0)
    cmds = text_seg + data_seg + symtab + dysymtab + main
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 5, len(cmds), 0, 0)
    out = bytearray(0x2300)
    out[0 : len(hdr) + len(cmds)] = hdr + cmds
    out[0x400 : 0x400 + len(code)] = code
    out[0x500 : 0x500 + len(stubs)] = stubs
    out[0x600 : 0x600 + len(cstr)] = cstr
    out[SYMOFF : SYMOFF + len(syms)] = syms
    out[STROFF : STROFF + len(strtab)] = strtab
    out[INDOFF : INDOFF + len(indirect)] = indirect
    return bytes(out)


def build_fat() -> bytes:
    thin = build()
    hdr = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x01000007, 3, 0x1000, len(thin), 12)
    return hdr.ljust(0x1000, b"\0") + thin


if __name__ == "__main__":
    import sys

    open(sys.argv[1], "wb").write(build())

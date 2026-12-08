"""Build a tiny, valid PE32+ x86-64 executable in pure Python (no Windows toolchain needed)."""

import struct

BASE = 0x140000000
TEXT_RVA, RDATA_RVA = 0x1000, 0x2000
IAT = RDATA_RVA + 0xA0  # ExitProcess slot; WriteConsoleA slot at +8


def _rip(insn_rva: int, insn_len: int, target_rva: int) -> bytes:
    return struct.pack("<i", target_rva - (insn_rva + insn_len))


def build(ordinal: bool = False, delay: bool = False) -> bytes:
    """ordinal: also import WS2_32 ordinal 115 (WSAStartup) by number; delay: also delay-load
    ADVAPI32!RegOpenKeyExA (docs/REVIEW.md Q1)."""
    code = bytearray()

    def emit(b: bytes):
        code.extend(b)

    rva = lambda: TEXT_RVA + len(code)  # noqa: E731
    emit(b"\x48\x83\xec\x28")  # sub rsp, 0x28
    r = rva(); emit(b"\x48\x8d\x0d" + _rip(r, 7, RDATA_RVA))  # lea rcx, [rip -> "Hello from PE"]
    r = rva(); emit(b"\xff\x15" + _rip(r, 6, IAT + 8))  # call [WriteConsoleA]
    emit(b"\x31\xc9")  # xor ecx, ecx
    r = rva(); emit(b"\xe8" + struct.pack("<i", (TEXT_RVA + 0x30) - (r + 5)))  # call helper
    r = rva(); emit(b"\xff\x15" + _rip(r, 6, IAT))  # call [ExitProcess]
    emit(b"\x48\x83\xc4\x28\xc3")  # add rsp, 0x28; ret
    emit(b"\xcc" * (0x30 - len(code)))  # int3 padding
    emit(b"\xb8\x2a\x00\x00\x00\xc3")  # helper: mov eax, 42; ret
    vsize_text = len(code)

    rdata = bytearray(0x200)
    rdata[0:14] = b"Hello from PE\0"
    struct.pack_into("<IIIII", rdata, 0x20, RDATA_RVA + 0x80, 0, 0, RDATA_RVA + 0xC0, RDATA_RVA + 0xA0)
    struct.pack_into("<QQQ", rdata, 0x80, RDATA_RVA + 0xD0, RDATA_RVA + 0xF0, 0)  # ILT
    struct.pack_into("<QQQ", rdata, 0xA0, RDATA_RVA + 0xD0, RDATA_RVA + 0xF0, 0)  # IAT
    rdata[0xC0:0xCD] = b"KERNEL32.dll\0"
    rdata[0xD0:0xDE] = b"\0\0ExitProcess\0"
    rdata[0xF0:0x100] = b"\0\0WriteConsoleA\0"
    vsize_rdata = 0x100
    import_size = 40
    if ordinal:
        struct.pack_into("<IIIII", rdata, 0x34, RDATA_RVA + 0x110, 0, 0, RDATA_RVA + 0x130, RDATA_RVA + 0x120)
        struct.pack_into("<QQ", rdata, 0x110, (1 << 63) | 115, 0)  # ILT: by ordinal
        struct.pack_into("<QQ", rdata, 0x120, (1 << 63) | 115, 0)  # IAT
        rdata[0x130:0x13B] = b"WS2_32.dll\0"
        import_size, vsize_rdata = 60, 0x200
    if delay:
        struct.pack_into("<IIIIIIII", rdata, 0x140, 1, RDATA_RVA + 0x180, RDATA_RVA + 0x1D0, RDATA_RVA + 0x1C0,
                         RDATA_RVA + 0x190, 0, 0, 0)
        rdata[0x180:0x18D] = b"ADVAPI32.dll\0"
        struct.pack_into("<QQ", rdata, 0x190, RDATA_RVA + 0x1A0, 0)  # delay INT
        rdata[0x1A0:0x1B0] = b"\0\0RegOpenKeyExA\0"
        struct.pack_into("<QQ", rdata, 0x1C0, BASE + TEXT_RVA, 0)  # delay IAT (points at a stub before binding)
        vsize_rdata = 0x200

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    fh = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
    opt = struct.pack("<HBBIIIII", 0x20B, 14, 0, 0x200, 0x200, 0, TEXT_RVA, TEXT_RVA)
    opt += struct.pack("<QII", BASE, 0x1000, 0x200)
    opt += struct.pack("<HHHHHHI", 6, 0, 0, 0, 6, 0, 0)
    opt += struct.pack("<III", 0x3000, 0x200, 0)
    opt += struct.pack("<HH", 3, 0)
    opt += struct.pack("<QQQQ", 0x100000, 0x1000, 0x100000, 0x1000)
    opt += struct.pack("<II", 0, 16)
    dirs = [(0, 0)] * 16
    dirs[1] = (RDATA_RVA + 0x20, import_size)  # import directory
    if delay:
        dirs[13] = (RDATA_RVA + 0x140, 64)  # delay-load import directory
    dirs[12] = (RDATA_RVA + 0xA0, 24)  # IAT
    opt += b"".join(struct.pack("<II", *d) for d in dirs)
    assert len(opt) == 0xF0
    sec = lambda name, vs, va, raw, ptr, ch: struct.pack(  # noqa: E731
        "<8sIIIIIIHHI", name, vs, va, raw, ptr, 0, 0, 0, 0, ch)
    hdr = dos + b"PE\0\0" + fh + opt
    hdr += sec(b".text", vsize_text, TEXT_RVA, 0x200, 0x200, 0x60000020)
    hdr += sec(b".rdata", vsize_rdata, RDATA_RVA, 0x200, 0x400, 0x40000040)
    hdr = hdr.ljust(0x200, b"\0")
    return bytes(hdr) + bytes(code).ljust(0x200, b"\0") + bytes(rdata)


if __name__ == "__main__":
    import sys

    open(sys.argv[1], "wb").write(build())

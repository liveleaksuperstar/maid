"""docs/REVIEW.md P2: a crafted file is refused or handled within bounded memory and time."""

import struct
import time

import pytest

from maid.binary import MAX_SECTIONS, Binary, UnsupportedBinary
from maid.inventory import inventory


def elf(sections, path, symtab_entries=0):
    """A minimal ELF64 x86-64 executable. sections: (name, addr, data_or_size, flags, type)."""
    names = b"\0" + b"".join(n.encode() + b"\0" for n, *_ in sections) + b".shstrtab\0.symtab\0"
    blobs, off = [], 64
    layout = []
    for n, addr, data, flags, typ in sections:
        layout.append((n, addr, off, len(data), flags, typ))
        blobs.append(data)
        off += len(data)
    str_off = off
    off += len(names)
    shoff = (off + 7) & ~7
    count = len(sections) + 2 + (1 if symtab_entries else 0)
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    hdr += struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, sections[0][1], 0, shoff, 0, 64, 56, 0, 64, count,
                       len(sections) + 1)
    sh = [b"\0" * 64]
    pos = 1
    for n, addr, o, size, flags, typ in layout:
        sh.append(struct.pack("<IIQQQQIIQQ", pos, typ, flags, addr, o, size, 0, 0, 16, 0))
        pos += len(n) + 1
    sh.append(struct.pack("<IIQQQQIIQQ", pos, 3, 0, 0, str_off, len(names), 0, 0, 1, 0))
    if symtab_entries:  # declared, not present: the count alone must be refused
        sh.append(struct.pack("<IIQQQQIIQQ", pos + len(".shstrtab") + 1, 2, 0, 0, str_off,
                              24 * symtab_entries, len(sections) + 1, 0, 8, 24))
    body = hdr + b"".join(blobs) + names
    body += b"\0" * (shoff - len(body)) + b"".join(sh)
    path.write_bytes(body)
    return str(path)


CODE = b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3" + b"\xcc" * 8  # push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret
AX, AW = 0x6, 0x3  # SHF_ALLOC|SHF_EXECINSTR, SHF_ALLOC|SHF_WRITE


def test_overlapping_code_sections_are_swept_once(tmp_path):
    secs = [(".text", 0x401000, CODE, AX, 1)] + [(f".t{k}", 0x401000, CODE, AX, 1) for k in range(200)]
    b = Binary(elf(secs, tmp_path / "overlap"))
    assert len(b.exec_sections) == 1 and any("200 executable section" in n for n in b.notes)
    assert sum(len(v) for v in b.sweep().values()) == len(b.decode(0x401000, 0x401010))
    assert b.section_for(0x401004).name == ".text"


def test_too_many_sections_are_refused(tmp_path):
    secs = [(f".t{k}", 0x401000, CODE, AX, 1) for k in range(MAX_SECTIONS + 1)]
    t = time.time()
    with pytest.raises(UnsupportedBinary, match="too many sections"):
        Binary(elf(secs, tmp_path / "many"))
    assert time.time() - t < 30


def test_too_many_symbols_are_refused(tmp_path):
    with pytest.raises(UnsupportedBinary, match="too many symbols"):
        Binary(elf([(".text", 0x401000, CODE, AX, 1)], tmp_path / "syms", symtab_entries=3_000_000))


def test_a_data_section_of_distinct_words_costs_no_set_of_its_own(tmp_path):
    n = 4 << 20  # 32 MiB of counting words, every one distinct
    data = struct.pack(f"<{n}Q", *range(0x500000, 0x500000 + n))
    data = data[:8 * 16] + struct.pack("<Q", 0x401000) + data[8 * 17:]  # one real code pointer
    path = elf([(".text", 0x401000, CODE, AX, 1), (".data", 0x500000, data, AW, 1)], tmp_path / "words")
    b = Binary(path)
    t = time.time()
    assert b.data_pointers({0x401000, 0x401008}) == {0x401000}
    assert time.time() - t < 10
    assert inventory(b)  # the whole pipeline's use of it


def test_the_cli_caps_its_own_memory():
    import subprocess
    import sys
    code = ("import resource, sys; from maid.cli import limit_memory; assert limit_memory(1);"
            "x = None\ntry:\n x = bytearray(2 << 30)\nexcept MemoryError:\n sys.exit(7)\nsys.exit(0)")
    if not sys.platform.startswith("linux"):
        pytest.skip("RLIMIT_DATA is enforced on Linux")
    assert subprocess.run([sys.executable, "-c", code]).returncode == 7

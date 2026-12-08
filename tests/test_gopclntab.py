"""Go pclntab parsing on synthetic tables in each layout, and on garbage."""
import random
import struct

from maid.gopclntab import find, parse

NAMES = ["runtime.main", "main.main", "main.(*Server).Serve"]
ENTRIES = [0x401000, 0x401200, 0x401480]


def table_118(magic=0xFFFFFFF1, ps=8):
    w = "<Q" if ps == 8 else "<I"
    header = 8 + 8 * ps
    names = b"".join(n.encode() + b"\0" for n in NAMES)
    name_offs = [sum(len(n) + 1 for n in NAMES[:k]) for k in range(len(NAMES))]
    funcnames = header
    pcln = funcnames + len(names)
    nf = len(NAMES)
    functab = b"".join(struct.pack("<II", e - ENTRIES[0], 8 * (nf + 1) + 8 * k) for k, e in enumerate(ENTRIES))
    functab += struct.pack("<II", 0x600, 0)
    funcs = b"".join(struct.pack("<Ii", e - ENTRIES[0], name_offs[k]) for k, e in enumerate(ENTRIES))
    hdr = struct.pack("<IHBB", magic, 0, 1, ps) + b"".join(
        struct.pack(w, v) for v in (nf, 1, ENTRIES[0], funcnames, 0, 0, 0, pcln))
    return hdr + names + functab + funcs


def table_116(ps=8):
    w = "<Q" if ps == 8 else "<I"
    header = 8 + 7 * ps
    names = b"".join(n.encode() + b"\0" for n in NAMES)
    name_offs = [sum(len(n) + 1 for n in NAMES[:k]) for k in range(len(NAMES))]
    funcnames, pcln, nf = header, header + len(names), len(NAMES)
    tab_len = 2 * ps * (nf + 1)
    functab = b"".join(struct.pack(w, e) + struct.pack(w, tab_len + (ps + 4) * k) for k, e in enumerate(ENTRIES))
    functab += struct.pack(w, 0x401600) + struct.pack(w, 0)
    funcs = b"".join(struct.pack(w, e) + struct.pack("<i", name_offs[k]) for k, e in enumerate(ENTRIES))
    hdr = struct.pack("<IHBB", 0xFFFFFFFA, 0, 1, ps) + b"".join(
        struct.pack(w, v) for v in (nf, 1, funcnames, 0, 0, 0, pcln))
    return hdr + names + functab + funcs


def table_12(ps=8):
    w = "<Q" if ps == 8 else "<I"
    nf = len(NAMES)
    tab = 8 + ps
    funcs_at = tab + 2 * ps * (nf + 1)
    fsize = ps + 4
    names_at = funcs_at + fsize * nf
    names = b"".join(n.encode() + b"\0" for n in NAMES)
    name_offs = [names_at + sum(len(n) + 1 for n in NAMES[:k]) for k in range(nf)]
    functab = b"".join(struct.pack(w, e) + struct.pack(w, funcs_at + fsize * k) for k, e in enumerate(ENTRIES))
    functab += struct.pack(w, 0x401600) + struct.pack(w, 0)
    funcs = b"".join(struct.pack(w, e) + struct.pack("<i", name_offs[k]) for k, e in enumerate(ENTRIES))
    return struct.pack("<IHBB", 0xFFFFFFFB, 0, 1, ps) + struct.pack(w, nf) + functab + funcs + names


def test_every_layout_and_pointer_size():
    want = dict(zip(ENTRIES, NAMES))
    for ps in (8, 4):
        assert parse(table_118(0xFFFFFFF1, ps)) == want
        assert parse(table_118(0xFFFFFFF0, ps)) == want
        assert parse(table_116(ps)) == want
        assert parse(table_12(ps)) == want


def test_find_inside_a_larger_section():
    blob = b"\x00" * 100 + b"\xf1\xff\xff\xff\x00\x00junk" + b"\x11" * 50 + table_118()
    k = find(blob)
    assert parse(blob[k:]) == dict(zip(ENTRIES, NAMES))


def test_garbage_and_truncation_yield_nothing_or_names_only():
    good = table_118()
    for n in range(0, len(good), 7):
        out = parse(good[:n])
        assert set(out.values()) <= set(NAMES)
    rng = random.Random(9)
    for _ in range(3000):
        b = bytearray(good)
        for _ in range(rng.randint(1, 6)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        out = parse(bytes(b))
        assert all(isinstance(k, int) and isinstance(v, str) for k, v in out.items())
    assert parse(b"\xf1\xff\xff\xff\x00\x00\x01\x08" + b"\xff" * 64) == {}

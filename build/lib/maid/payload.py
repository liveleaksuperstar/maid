"""Static payload decryption: undo the common ways loaders hide an embedded executable, in Python,
on bytes read from the file. Nothing of the sample runs; this is arithmetic on its data.

Sources: PE resources, the PE overlay, islands after padding, and high-entropy blobs in data
sections (file.layout lists them all). Methods, cheapest first, each only kept when its output
checks out (a PE whose e_lfanew points at "PE\\0\\0", or another file magic):

- xor: a repeating key of 1-64 bytes, recovered from the plaintext every Windows linker writes
  at the start of a PE (the DOS header and the "This program cannot be run in DOS mode" stub),
  then checked on the whole header;
- xor-rolling: one byte key that grows by one per byte (key + i);
- base64: text that decodes to a file;
- zlib / gzip: a compressed stream (CPython's zlib, already used for sample ZIPs).

Every result can be made again from its record (source, method, key): `maid payload` writes the
bytes to a file for a separate `maid run`, and decoded strings and the inner PE's headers are
stored as evidence that claims cite.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import zlib

from .binary import Binary, UnsupportedBinary, entropy

MAX_SOURCE = 16 << 20  # bytes of one source decoded in full
MAX_SOURCES = 24
MAX_KEY = 64
DOS_TEXT = b"This program cannot be run in DOS mode"
DOS_AT = 0x4E
# The 64-byte DOS header and stub as Microsoft's linker, Go and most others write them; e_lfanew
# (0x3c-0x3f) varies, so it is left out.
STD_HEAD = bytes.fromhex("4d5a90000300000004000000ffff0000b8000000000000004000000000000000") + bytes(28)
STD_STUB = (bytes.fromhex("0e1fba0e00b409cd21b8014ccd21") + DOS_TEXT + b".\r\r\n$" + bytes(7))
KNOWN = {i: v for i, v in enumerate(STD_HEAD)} | {0x40 + i: v for i, v in enumerate(STD_STUB)}
MAGICS = ((b"MZ", "MZ"), (b"\x7fELF", "ELF"), (b"PK\x03\x04", "ZIP"), (b"7z\xbc\xaf\x27\x1c", "7Z"),
          (b"Rar!", "RAR"), (b"MSCF", "CAB"), (b"\xcf\xfa\xed\xfe", "Mach-O"))


def magic(blob: bytes) -> str | None:
    """The file type at the start of blob; a PE only when e_lfanew points at its signature."""
    if blob.startswith(b"MZ") and len(blob) >= 0x40:
        k = int.from_bytes(blob[0x3C:0x40], "little")
        return "PE" if 0x40 <= k < min(len(blob) - 4, 0x1000) and blob[k:k + 4] == b"PE\0\0" else None
    for sig, name in MAGICS[1:]:
        if blob.startswith(sig):
            return name
    return None


def xor_repeat(data: bytes, key: bytes) -> bytes:
    """data XOR key repeated; big integers do it in C-speed chunks, without a per-byte loop."""
    if not data:
        return b""
    n = len(data)
    reps = key * (n // len(key) + 1)
    return (int.from_bytes(data, "little") ^ int.from_bytes(reps[:n], "little")).to_bytes(n, "little")


def xor_rolling(data: bytes, k: int, step: int = 1) -> bytes:
    pat = bytes((k + step * i) & 0xFF for i in range(256))
    return xor_repeat(data, pat)


def _period(key: bytes) -> bytes:
    for p in range(1, len(key) + 1):
        if len(key) % p == 0 and key[:p] * (len(key) // p) == key:
            return key[:p]
    return key


def find_xor_key(head: bytes) -> bytes | None:
    """The shortest repeating key under which head starts with a standard PE header, or None.

    For each key length, every key byte is read off a position whose plaintext is known; it is kept
    only if most known positions agree and the decrypted header is a real PE."""
    if len(head) < 0x200:
        return None
    for n in range(1, MAX_KEY + 1):
        votes: list[dict[int, int]] = [{} for _ in range(n)]
        for i, p in KNOWN.items():
            v = votes[i % n]
            k = head[i] ^ p
            v[k] = v.get(k, 0) + 1
        if any(not v for v in votes):
            continue
        key = bytes(max(v, key=v.get) for v in votes)
        agree = sum(1 for i, p in KNOWN.items() if head[i] ^ key[i % n] == p)
        if agree < len(KNOWN) * 0.85:
            continue
        if magic(xor_repeat(head[:0x1000], key)) == "PE":
            return _period(key)
    return None


def _b64(blob: bytes) -> bytes | None:
    head = blob[:4096].strip()
    if len(head) < 64 or not re.fullmatch(rb"[A-Za-z0-9+/=\r\n]+", head):
        return None
    try:
        return base64.b64decode(re.sub(rb"\s+", b"", blob[:MAX_SOURCE]), validate=False)
    except (binascii.Error, ValueError):
        return None


def _inflate(blob: bytes) -> bytes | None:
    wbits = 31 if blob.startswith(b"\x1f\x8b") else 15 if blob[:1] == b"\x78" and (blob[0] * 256 + blob[1]) % 31 == 0 \
        else None
    if wbits is None:
        return None
    try:
        d = zlib.decompressobj(wbits)
        out = d.decompress(blob[:MAX_SOURCE], MAX_SOURCE)
    except zlib.error:
        return None
    return out if d.eof else None  # cut off by the size cap or the source: never pass on part of a file


def try_decode(blob: bytes) -> tuple[str, bytes, bytes] | None:
    """(method, key, plaintext) for the first method whose output is a file, else None."""
    if magic(blob):
        return None  # already plain: file.layout says so
    key = find_xor_key(blob[:0x1000])
    if key is not None:
        return "xor", key, xor_repeat(blob[:MAX_SOURCE], key)
    if len(blob) >= 0x200:
        k = blob[0] ^ 0x4D
        if magic(xor_rolling(blob[:0x1000], k)) == "PE":
            return "xor-rolling", bytes([k]), xor_rolling(blob[:MAX_SOURCE], k)
    for k in range(1, 256):  # one-byte XOR over other file types (ELF, ZIP, ...)
        if magic(xor_repeat(blob[:16], bytes([k]))) not in (None, "PE"):
            return "xor", bytes([k]), xor_repeat(blob[:MAX_SOURCE], bytes([k]))
    dec = _b64(blob)
    if dec and magic(dec):
        return "base64", b"", dec
    inf = _inflate(blob)
    if inf and magic(inf):
        return "zlib", b"", inf
    return None


def redo(method: str, key: bytes, blob: bytes) -> bytes:
    """The plaintext again, from a stored record."""
    if method == "xor":
        return xor_repeat(blob[:MAX_SOURCE], key)
    if method == "xor-rolling":
        return xor_rolling(blob[:MAX_SOURCE], key[0])
    if method == "base64":
        return _b64(blob) or b""
    if method == "zlib":
        return _inflate(blob) or b""
    raise ValueError(f"unknown method {method!r}")


def sources(b: Binary, layout: dict | None) -> list[dict]:
    """Where an encrypted payload may sit, from file.layout's result: each {kind, label, offset, size}
    in file offsets, plus blob candidates aligned on the code's references into the blob's section."""
    out: list[dict] = []
    lay = layout or {}
    for r in lay.get("resources", []):
        if r.get("size", 0) >= 0x200 and r.get("magic", "-") == "-":
            out.append({"kind": "resource", "label": f"{r['type']}/{r['name']}/{r['lang']}",
                        "offset": r["offset"], "size": r["size"]})
    ov = lay.get("overlay")
    if ov and ov.get("size", 0) >= 0x200:
        out.append({"kind": "overlay", "label": "overlay", "offset": ov["offset"], "size": ov["size"]})
    for isl in lay.get("islands", []):
        if isl.get("magic", "-") == "-":
            out.append({"kind": "island", "label": "island", "offset": isl["offset"], "size": isl["size"]})
    for bl in lay.get("blobs", []):
        sec = b.section_for(bl["addr"])
        if sec is None:
            continue
        refs = sorted(t for t in b.xref_index() if bl["addr"] - (1 << 16) <= t < bl["addr"] + 64
                      and sec.contains(t))
        starts = list(dict.fromkeys(refs[-16:] + [bl["addr"], max(sec.addr, bl["addr"] - (1 << 16))]))
        for a in starts:
            out.append({"kind": "blob", "label": f"blob in {sec.name}", "addr": a,
                        "offset": sec.offset + (a - sec.addr), "size": bl["size"] + (bl["addr"] - a)})
    return out[:MAX_SOURCES]


URL_RE = re.compile(rb"(?:https?|ftp)://[\x21-\x7e]{4,200}")
HOST_RE = re.compile(rb"(?<![\w.-])(?:[a-z0-9-]{1,63}\.){1,4}(?:com|net|org|ru|xyz|top|shop|info|biz|io|cc|su|"
                     rb"click|site|online|live|store|pw|tk|cn|de|uk|fun|space|pro|icu|cfd|sbs|lat)(?![\w.-])")
IP_RE = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?(?![\d.])")


def notable(plain: bytes, limit: int = 12) -> list[tuple[int, str]]:
    """URLs, hosts and IP addresses in the plaintext (ASCII), with their offsets."""
    seen, out = set(), []
    for rx in (URL_RE, IP_RE, HOST_RE):
        for m in rx.finditer(plain[:MAX_SOURCE]):
            s = m[0].decode("latin-1")
            if s in seen or (rx is IP_RE and not all(int(x) < 256 for x in s.split(":")[0].split("."))):
                continue
            seen.add(s)
            out.append((m.start(), s))
            if len(out) >= limit:
                return sorted(out)
    return sorted(out)


def describe_pe(plain: bytes, sha: str) -> list[str]:
    """The inner file's headers, read by maid's own loader (pure Python), as evidence lines."""
    try:
        inner = Binary(f"payload:{sha[:12]}", plain)
    except (UnsupportedBinary, ValueError, OSError):
        return [f"payload {sha[:12]}: not readable as an executable"]
    lines = [f"payload {sha[:12]}: {inner.format} {inner.arch} ({inner.file_type}), entry {inner.entry:#x}, "
             f"{len(inner.sections)} sections"]
    for s in inner.sections[:12]:
        ent = entropy(inner.read(s.addr, min(s.size, 1 << 20))) if not s.nobits else 0.0
        lines.append(f"payload {sha[:12]} section {s.name} size={s.size:#x} entropy={ent:.2f}")
    imps = sorted(inner.imports)
    if imps:
        lines.append(f"payload {sha[:12]} imports ({len(imps)}): " + ", ".join(imps[:24]))
    return lines


def rc4_like(insns) -> bool:
    """RC4's key schedule: a loop bounded by 256 that loads two bytes of one table and stores both
    back (the swap). Only a reason to try RC4 on the function's data; never a claim by itself."""
    if not any(0x100 in i.imms or (0xFF in i.imms and i.mnemonic.startswith("cmp")) for i in insns):
        return False
    loads = sum(1 for i in insns if re.match(r"movzx \w+, byte ptr \[", i.text) or re.match(r"mov \w+l, byte ptr \[", i.text))
    stores = sum(1 for i in insns if re.match(r"mov (?:byte ptr )?\[[^\]]+\], (?:[abcd]l|[sd]il|r\d+b)$", i.text))
    back = any(i.flow == "cjump" and i.target is not None and i.target < i.addr for i in insns)
    return back and loads >= 3 and stores >= 2


def entropy_of(blob: bytes) -> float:
    return entropy(blob[:1 << 20])


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

"""Configuration extractors for malware families whose config layouts are published: Lumma
Stealer, AgentTesla, Emotet. Each one decodes the family's layout in Python, on bytes of the file,
and reports each indicator with the address it came from and how it was decoded. Nothing is run.

A layout match is evidence about the data, not proof of the family: a decode that yields a host
name under Lumma's C2 layout says "this file stores a C2 address the way Lumma does". The rules
word their claims that way.

Layouts (from public analyses; docs/DECISIONS.md names them):

- Lumma, 2023-2024: C2 hosts as base64 strings; the decoded bytes start with a 32-byte XOR key
  for the rest.
- Lumma, 2025: C2 hosts in a table of 0x80-byte slots, ChaCha20 with a 32-byte key followed by
  an 8-byte nonce (djb layout, 64-bit counter), the counter running on from slot to slot.
- AgentTesla v3: every string in one byte array, decoded as b[i] ^ (i & 0xff) ^ 0xAA, where i is
  the index in the array; found by its decoded markers (browser profile paths), at any start.
- Emotet, before 2022: an encrypted block whose first dword is a key, whose second is the length
  XOR the key, then data XORed with the key dword by dword; the C2 list is IPv4 and port pairs.
- Emotet, 2022 on: one small function per C2 that stores the IP and a port word through a
  pointer argument. Decoded only by emulation (emulate.py), so only when the user turned it on.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import struct
from dataclasses import dataclass

from . import cipherref
from .binary import Binary, entropy
from .payload import xor_repeat

MAX_SCAN = 16 << 20
HOST = re.compile(rb"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{2,5})?(?:/[\x21-\x7e]{0,200})?$")
EMAIL = re.compile(rb"[\w.+-]{1,64}@(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}", re.I)
TG = re.compile(rb"\d{6,12}:[A-Za-z0-9_-]{30,40}")
URL = re.compile(rb"(?:https?|ftp)://[\x21-\x7e]{4,200}")
SMTP = re.compile(rb"(?<![\w.-])(?:smtp|mail)\.(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}", re.I)


@dataclass
class Found:
    family: str
    kind: str  # c2, url, email, smtp, telegram, table
    value: str
    addr: int  # where the encoded bytes are (virtual address)
    how: str  # one line: the layout and its key


def _host(pt: bytes) -> str | None:
    pt = pt.split(b"\0", 1)[0].strip()
    if 4 <= len(pt) <= 255 and HOST.match(pt.lower()):
        return pt.decode("ascii")
    return None


# ---------------------------------------------------------------------------- Lumma

def lumma_base64(b: Binary) -> list[Found]:
    out = []
    for addr, _sec, text in b.strings():
        if not 48 <= len(text) <= 512 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", text) or len(text) % 4:
            continue
        try:
            raw = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) <= 36:
            continue
        key = raw[:32]
        host = _host(xor_repeat(raw[32:], key))
        if host:
            out.append(Found("Lumma", "c2", host, addr,
                             f"base64 string, then XOR with its first 32 bytes ({key[:8].hex()}...)"))
    return out[:32]


SLOT = 0x80


def _chacha_djb(key: bytes, nonce8: bytes, data: bytes, counter: int) -> bytes:
    """ChaCha20 with an 8-byte nonce and a 64-bit counter: the RFC 7539 cipher with the counter's
    high word in front of the nonce (the same keystream while the counter stays under 2^32)."""
    return cipherref.chacha20(key, data, b"\0\0\0\0" + nonce8, counter)


def _data_refs(b: Binary) -> list[int]:
    out = []
    for t in b.xref_index():
        s = b.section_for(t)
        if s is not None and not s.exec and not s.nobits:
            out.append(t)
    return sorted(out)


def lumma_chacha(b: Binary, refs: list[int] | None = None) -> list[Found]:
    refs = _data_refs(b) if refs is None else refs
    keys = []
    for a in refs:
        kn = b.read(a, 40)
        if len(kn) == 40 and entropy(kn[:32]) >= 4.4 and kn[32:].count(0) <= 4:
            keys.append(a)
    tables = []
    for a in refs:
        blk = b.read(a, 2 * SLOT)
        if len(blk) == 2 * SLOT and entropy(blk[:SLOT]) >= 6.0 and entropy(blk[SLOT:]) >= 6.0:
            tables.append(a)
    for k in keys[:64]:
        kn = b.read(k, 40)
        key, nonce = kn[:32], kn[32:]
        for t in tables[:64]:
            if abs(t - k) < 40:
                continue
            first = b.read(t, SLOT)
            for c0 in range(5):
                if not _host(_chacha_djb(key, nonce, first, c0)):
                    continue
                sec = b.section_for(t)
                raw = b.read(t, min(0xFF * SLOT, sec.end - t))
                plain = _chacha_djb(key, nonce, raw[:len(raw) // SLOT * SLOT], c0)
                out = []
                for i in range(len(plain) // SLOT):
                    host = _host(plain[i * SLOT:(i + 1) * SLOT])
                    if host is None:
                        break
                    out.append(Found("Lumma", "c2", host, t + i * SLOT,
                                     f"ChaCha20 slot {i} of the table at {t:#x}, key at {k:#x}, nonce at "
                                     f"{k + 32:#x}, counter from {c0}"))
                return out
    return []


# ---------------------------------------------------------------------------- AgentTesla

AT_MARKERS = (b"\\Google\\Chrome\\User Data\\", b"\\Mozilla\\Firefox\\", b"\\Opera Software\\",
              b"\\Comodo\\Dragon\\User Data\\", b"\\Yandex\\YandexBrowser\\User Data\\", b"logins.json",
              b"\\Microsoft\\Edge\\User Data\\", b"SELECT * FROM Win32_", b"\\Thunderbird\\")


def dotnet(b: Binary) -> bool:
    """A .NET assembly: it imports the CLR's entry point from mscoree.dll."""
    return any(n in b.imports for n in ("_CorExeMain", "_CorDllMain"))


def agenttesla(b: Binary) -> list[Found]:
    """The string table decoded at each of the 256 phases of (i & 0xff) ^ 0xAA; a phase counts when
    three browser-path markers decode within 64 KiB of each other."""
    out = []
    if not dotnet(b):  # AgentTesla is a .NET program
        return out
    for s in b.sections:
        if s.nobits or s.size < 64:
            continue
        data = b.read(s.addr, min(s.size, MAX_SCAN))
        for phase in range(256):
            pat = bytes(((j - phase) & 0xFF) ^ 0xAA for j in range(256))
            plain = xor_repeat(data, pat)
            hits = sorted(p for m in AT_MARKERS if (p := plain.find(m)) >= 0)
            if len(hits) < 3 or hits[2] - hits[0] > 1 << 16:
                continue
            lo, hi = _printable_span(plain, hits[0])
            how = f"AgentTesla string table at {s.addr + lo:#x}: byte ^ (index & 0xff) ^ 0xaa"
            # The strings run together; the IL's accessor calls give each one's offset and length from
            # the array's first byte, whose position is the phase modulo 256.
            spans, base = _il_spans(b), lo
            if spans:
                starts = [st for st in range(lo, hits[0] + 1) if (st - phase) % 256 == 0] or [lo]
                base = max(starts, key=lambda st: sum(1 for o, n in spans if cipherref.printable(
                    plain[st + o:st + o + n]) == 1.0))
                spans = [(o, n) for o, n in spans if base + o + n <= len(plain)
                         and cipherref.printable(plain[base + o:base + o + n]) == 1.0]
            how = f"AgentTesla string table at {s.addr + base:#x}: byte ^ (index & 0xff) ^ 0xaa"
            size = max(o + n for o, n in spans) if spans else hi - base
            out.append(Found("AgentTesla", "table", f"{size} bytes, {len(hits)} browser-path markers, "
                             f"{len(spans)} strings delimited by accessor calls", s.addr + base, how))
            pieces = [(base + o, plain[base + o:base + o + n]) for o, n in spans] or [(lo, plain[lo:hi])]
            for kind, rx in (("smtp", SMTP), ("email", EMAIL), ("telegram", TG), ("url", URL)):
                k = 0
                for at, piece in pieces:
                    for m in rx.finditer(piece):
                        if spans and m.start() == 0 and m.end() == len(piece) or not spans:
                            out.append(Found("AgentTesla", kind, m[0].decode("latin-1"), s.addr + at + m.start(),
                                             how + (f", string at +{at - base:#x} ({len(piece)} bytes)" if spans
                                                    else ", strings not delimited")))
                            k += 1
                    if k >= 8:
                        break
            return out
    return out


_LDC = rb"(?:\x20[\s\S]{4}|\x1f[\s\S])"
IL_ACCESSOR = re.compile(rb"(" + _LDC + rb")(" + _LDC + rb")(" + _LDC + rb")\x28[\s\S]{3}\x06")


def _ldc(op: bytes) -> int:
    return struct.unpack("<i", op[1:])[0] if op[0] == 0x20 else struct.unpack("<b", op[1:])[0]


def _il_spans(b: Binary) -> list[tuple[int, int]]:
    """(offset, length) pairs from IL accessor calls `ldc.i4 id; ldc.i4 offset; ldc.i4 length; call
    <method token 0x06...>`, sorted. Fewer than four: none (not this layout)."""
    spans = set()
    for s in b.sections:
        if s.nobits:
            continue
        for m in IL_ACCESSOR.finditer(b.read(s.addr, min(s.size, MAX_SCAN))):
            off, n = _ldc(m[2]), _ldc(m[3])
            if 0 <= off < MAX_SCAN and 0 < n <= 512:
                spans.add((off, n))
    return sorted(spans) if len(spans) >= 4 else []


def _printable_span(plain: bytes, at: int, gap: int = 64) -> tuple[int, int]:
    """The run around at where decoded bytes stay text, allowing short stretches of noise."""
    def ok(c: int) -> bool:
        return 32 <= c < 127 or c in (0, 9, 10, 13)
    lo = at
    bad = 0
    while lo > 0 and bad < gap:
        lo -= 1
        bad = 0 if ok(plain[lo]) else bad + 1
    hi, bad = at, 0
    while hi < len(plain) and bad < gap:
        bad = 0 if ok(plain[hi]) else bad + 1
        hi += 1
    return lo + bad if lo else 0, hi - bad


# ---------------------------------------------------------------------------- Emotet

PORTS = {20, 21, 22, 25, 53, 80, 443, 465, 587, 990, 995, 993, 2222, 3389, 4143, 4443, 7080, 8000, 8080,
         8081, 8443, 8888, 50000}


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast


def _reading(plain: bytes, order: str) -> list[str] | None:
    """One reading of 8-byte entries (IPv4 address, little-endian port, flags): the address bytes as
    stored (">") or as a little-endian dword ("<"). None unless every entry is a public address
    without a zero octet on a known port, and no entry repeats."""
    out = []
    for i in range(len(plain) // 8):
        ip = struct.unpack_from(f"{order}I", plain, i * 8)[0]
        port = struct.unpack_from("<H", plain, i * 8 + 4)[0]
        dotted = str(ipaddress.IPv4Address(ip))
        if not (_public(dotted) and port in PORTS) or dotted.split(".").count("0"):
            return None
        out.append(f"{dotted}:{port}")
    return out if len(out) >= 2 and len(set(out)) == len(out) else None


def _c2_pairs(plain: bytes) -> list[tuple[str, str | None]] | None:
    """The C2 entries, each with the other byte order's reading when that one is plausible too: the
    layout does not say which order the address has, so an ambiguous list is reported as such."""
    stored, reversed_ = _reading(plain, ">"), _reading(plain, "<")
    if stored:
        return [(v, r) for v, r in zip(stored, reversed_ or [None] * len(stored))]
    if reversed_:
        return [(v, None) for v in reversed_]
    return None


def emotet_blocks(b: Binary) -> list[Found]:
    out = []
    for s in b.sections:
        if s.nobits or s.exec:
            continue
        data = b.read(s.addr, min(s.size, 1 << 18))
        for off in range(0, len(data) - 16, 4):
            key, xlen = struct.unpack_from("<II", data, off)
            n = key ^ xlen
            if sum(1 for c in struct.pack("<I", key) if c) < 3 or not 16 <= n <= 0x2000 or n % 8 \
                    or off + 8 + n > len(data):
                continue
            plain = xor_repeat(data[off + 8:off + 8 + n], struct.pack("<I", key))
            pairs = _c2_pairs(plain)
            if pairs:
                for i, (p, alt) in enumerate(pairs):
                    out.append(Found("Emotet", "c2", p, s.addr + off + 8 + 8 * i,
                                     f"XOR block at {s.addr + off:#x}: key {key:#010x}, length {n} (second dword "
                                     "XOR the key), entry " + str(i)
                                     + (f"; byte order unknown: read as a little-endian dword it is {alt}"
                                        if alt else "")))
                return out
    return out


def emotet_functions(b: Binary, limit: int = 64) -> list[Found]:
    """Emulate small single-block functions that store two dwords through their pointer argument;
    keep them when at least three give a public address and a known port. Needs emulation."""
    from iced_x86 import Register

    from .emulate import Limits, Machine
    from .inventory import inventory

    arg = "rcx" if b.format in ("PE32+", "COFF") else "rdi"
    got = []
    for f in inventory(b):
        if getattr(f, "kind", "func") != "func" or not 8 <= f.hi - f.lo <= 0x400:
            continue
        insns = b.decode(f.lo, f.hi)
        if not insns or insns[-1].flow != "ret" or any(i.flow in ("call", "cjump", "jump", "icall", "ijump")
                                                         for i in insns[:-1]):
            continue
        if not any(re.match(r"mov (?:dword ptr |qword ptr )?\[", i.text) for i in insns) or not any(i.imms for i in insns):
            continue
        m = Machine(b, Limits(insns=2000, seconds=0.5))
        scratch = m.stack_top - 0x1000
        first, second = (Register.RCX, Register.RDX) if arg == "rcx" else (Register.RDI, Register.RSI)
        m.regs[first], m.regs[second] = scratch, scratch + 4  # one struct pointer, or two dword pointers
        r = m.run(f.lo, -1)
        if "returned" not in r.reason:
            continue
        raw = m.read(scratch, 8)
        ip, word = struct.unpack("<II", raw)
        readings = [f"{d}:{p}" for d, p in ((str(ipaddress.IPv4Address(ip)), word >> 16),
                                            (str(ipaddress.IPv4Address(int.from_bytes(raw[:4], "big"))), word >> 16),
                                            (str(ipaddress.IPv4Address(ip)), word & 0xFFFF))
                    if _public(d) and p in PORTS and not d.split(".").count("0")]
        readings = list(dict.fromkeys(readings))
        if readings and readings[0] not in {g.value for g in got}:
            alt = f"; other readings: {', '.join(readings[1:])}" if len(readings) > 1 else ""
            got.append(Found("Emotet", "c2", readings[0], f.lo,
                             f"emulated sub_{f.lo:x}: it stores {ip:#010x} and {word:#010x} through its pointer "
                             f"argument (address as the dword's value, port in its high word){alt}"))
        if len(got) >= limit:
            break
    return got if len(got) >= 3 else []


def extract(b: Binary, emulate: bool = False) -> list[Found]:
    out = lumma_base64(b) + lumma_chacha(b) + agenttesla(b) + emotet_blocks(b)
    if emulate and b.bitness == 64:
        out += emotet_functions(b)
    return out

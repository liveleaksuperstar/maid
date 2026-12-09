"""The results disk a T1 guest writes: a raw record stream, never a filesystem, so the host kernel
never mounts anything the sample could have shaped. Read on the host after the VM is destroyed,
as hostile input, with caps on every count and size.

Layout: b"MAIDGST1", then records: 1 byte type (L = one JSON line of a named trace file, B = a
named blob such as a memory dump, E = end), 1 byte name length, the ASCII name, 4 byte length,
the payload.
"""

from __future__ import annotations

import json
import re
import struct
from typing import BinaryIO

MAGIC = b"MAIDGST1"
NAME = re.compile(r"^(?:api|events|dumps)/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_LINE = 64 * 1024
MAX_BLOB = 64 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
MAX_RECORDS = 2_000_000


class GuestOutputError(ValueError):
    pass


def write_record(out: BinaryIO, typ: bytes, name: str, payload: bytes) -> None:
    n = name.encode("ascii")
    out.write(typ + bytes([len(n)]) + n + struct.pack("<I", len(payload)) + payload)


def read(f: BinaryIO) -> tuple[dict[str, list[dict]], dict[str, bytes], bool]:
    """(lines by file, blobs by name, ended cleanly). A malformed record ends reading: what came
    before it is kept and the run is marked as not having ended cleanly, since a sample may well
    corrupt its own results disk."""
    if f.read(8) != MAGIC:
        raise GuestOutputError("results disk has no header (the guest never wrote it)")
    lines: dict[str, list[dict]] = {}
    blobs: dict[str, bytes] = {}
    total = 0
    for _ in range(MAX_RECORDS):
        head = f.read(2)
        if len(head) < 2:
            return lines, blobs, False
        typ, nlen = head[:1], head[1]
        if typ == b"E":
            return lines, blobs, True
        if typ not in (b"L", b"B"):
            return lines, blobs, False
        try:
            name = f.read(nlen).decode("ascii")
        except UnicodeDecodeError:
            return lines, blobs, False
        raw = f.read(4)
        if len(raw) < 4 or not NAME.match(name):
            return lines, blobs, False
        (size,) = struct.unpack("<I", raw)
        cap = MAX_LINE if typ == b"L" else MAX_BLOB
        if size > cap or total + size > MAX_TOTAL:
            return lines, blobs, False
        payload = f.read(size)
        if len(payload) < size:
            return lines, blobs, False
        total += size
        if typ == b"L":
            try:
                obj = json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return lines, blobs, False
            if not isinstance(obj, dict):
                return lines, blobs, False
            lines.setdefault(name, []).append(obj)
        else:
            if name in blobs:
                return lines, blobs, False
            blobs[name] = payload
    return lines, blobs, False

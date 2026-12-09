"""Inflated files: find long runs of one repeated byte, and cut them off a file too big to load.

Malware loaders are often pumped to hundreds of megabytes or more (a 1.27 GB Lumma loader, for
one) so that scanners and sandboxes skip them; the bulk is a single byte repeated, appended as
overlay or as the tail of a section. Instead of refusing such a file, maid reads it in blocks,
records every run of one byte value of at least PAD_MIN, and loads the file only up to the first
run after which nothing but padding and a few small islands of content remain. Islands (for
example an encrypted blob or a second MZ after the padding) are kept separately, so they can still
be listed and searched. Offsets never change: the loaded prefix is the file's own first bytes.
"""

from __future__ import annotations

import hashlib
import io
import struct
from dataclasses import dataclass, field
from typing import BinaryIO

BLOCK = 1 << 20
PAD_MIN = 8 * BLOCK  # a run this long is padding, not data
ISLAND_CAP = 32 * BLOCK  # content after the cut that is kept and reported


@dataclass
class Run:
    start: int
    end: int
    byte: int

    @property
    def size(self) -> int:
        return self.end - self.start


@dataclass
class Layout:
    size: int  # the file's size on disk
    sha256: str  # of the whole file
    runs: list[Run] = field(default_factory=list)  # single-byte runs of at least PAD_MIN
    cut: int = 0  # bytes loaded from the start of the file
    islands: list[tuple[int, bytes]] = field(default_factory=list)  # content after the cut

    @property
    def padding(self) -> int:
        return sum(r.size for r in self.runs)

    @property
    def trimmed(self) -> bool:
        return self.cut < self.size


def scan(fh: BinaryIO, size: int, min_run: int = PAD_MIN, block: int = BLOCK) -> tuple[list[Run], str]:
    """Single-byte runs of at least min_run, found block by block, and the file's sha256."""
    h = hashlib.sha256()
    runs: list[Run] = []
    cur: Run | None = None  # the run that reaches the end of the blocks read so far
    pos = 0
    while True:
        b = fh.read(block)
        if not b:
            break
        h.update(b)
        v = b[0]
        if cur is not None and cur.end == pos and cur.byte == v and not b.strip(bytes([v])):
            cur.end += len(b)  # the whole block continues the run
        else:
            if cur is not None and cur.end == pos:  # the run may continue into this block's head
                k = len(b) - len(b.lstrip(bytes([cur.byte])))
                cur.end += k
            if cur is not None and cur.size >= min_run:
                runs.append(cur)
            t = b[-1]
            tail = len(b) - len(b.rstrip(bytes([t])))  # a run starting in this block's tail
            cur = Run(pos + len(b) - tail, pos + len(b), t)
        pos += len(b)
    if cur is not None and cur.size >= min_run:
        runs.append(cur)
    return _merge(runs), h.hexdigest()


def _merge(runs: list[Run]) -> list[Run]:
    out: list[Run] = []
    for r in runs:
        if out and out[-1].end >= r.start and out[-1].byte == r.byte:
            out[-1].end = max(out[-1].end, r.end)
        elif not out or r.start >= out[-1].end:
            out.append(r)
    return out


def plan(size: int, runs: list[Run], limit: int, island_cap: int = ISLAND_CAP) -> tuple[int, list[tuple[int, int]]]:
    """Where to cut, and the content ranges after the cut. (size, []) when nothing needs cutting.

    The cut is the start of the earliest run after which the content left (the gaps between later
    runs) is at most island_cap. Raises ValueError when no such cut is within the limit."""
    if size <= limit:
        return size, []
    for k, r in enumerate(runs):
        gaps, prev = [], r.end
        for later in runs[k + 1:]:
            if later.start > prev:
                gaps.append((prev, later.start))
            prev = later.end
        if size > prev:
            gaps.append((prev, size))
        if sum(b - a for a, b in gaps) <= island_cap:
            if r.start > limit:
                break
            return r.start, gaps
    raise ValueError(f"{size} bytes, and the content does not fit in {limit} bytes once padding is removed")


def image_end(head: bytes) -> int:
    """Where the image's own headers say its last section's file data ends (PE, ELF), or 0.

    Read from the header bytes only, every offset bounds-checked; a cut is moved up to this point
    so a section whose tail happens to be zeros is not clipped."""
    try:
        if head[:2] == b"MZ" and len(head) >= 0x40:
            pe = struct.unpack_from("<I", head, 0x3C)[0]
            if head[pe:pe + 4] != b"PE\0\0":
                return 0
            nsec, optsize = struct.unpack_from("<H", head, pe + 6)[0], struct.unpack_from("<H", head, pe + 20)[0]
            table = pe + 24 + optsize
            end = 0
            for k in range(min(nsec, 96)):
                raw_size, raw_ptr = struct.unpack_from("<II", head, table + 40 * k + 16)
                end = max(end, raw_ptr + raw_size)
            return end
        if head[:4] == b"\x7fELF":
            wide, little = head[4] == 2, head[5] == 1
            e = "<" if little else ">"
            if wide:
                shoff, = struct.unpack_from(e + "Q", head, 0x28)
                shentsize, shnum = struct.unpack_from(e + "HH", head, 0x3A)
            else:
                shoff, = struct.unpack_from(e + "I", head, 0x20)
                shentsize, shnum = struct.unpack_from(e + "HH", head, 0x2E)
            return shoff + shentsize * min(shnum, 65535)  # the section header table usually comes last
    except struct.error:
        return 0
    return 0


def load(path: str, limit: int, data: bytes | None = None) -> tuple[bytes, Layout]:
    """The file's bytes (or its first `cut` bytes if it is inflated past the limit) and its layout.
    With data, the bytes are already in memory (a sample read out of a ZIP) and path is a label."""
    with (io.BytesIO(data) if data is not None else open(path, "rb")) as fh:
        fh.seek(0, 2)
        size = fh.tell()
        fh.seek(0)
        if size <= limit:  # one read; the runs are still worth knowing (padding inside the file)
            data = fh.read(limit + 1)
            runs, digest = scan(io.BytesIO(data), len(data))
            return data, Layout(len(data), digest, runs, len(data), [])
        runs, digest = scan(fh, size)
        cut, gaps = plan(size, runs, limit)
        fh.seek(0)
        end = image_end(fh.read(1 << 16))
        if cut < end <= limit:  # never cut inside the image the headers describe
            cut = end
            gaps = [(max(a, end), b) for a, b in gaps if b > end]
        fh.seek(0)
        data = fh.read(cut)
        islands = []
        for a, b in gaps:
            fh.seek(a)
            islands.append((a, fh.read(b - a)))
    return data, Layout(size, digest, runs, cut, islands)

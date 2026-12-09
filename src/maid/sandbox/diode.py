"""One-way file transfer for the data diodes (SANDBOX.md, layer 5).

A diode carries frames one way only, so there are no acknowledgements and no retransmission on
request. The sender splits a file into chunks, adds one XOR parity chunk per group of GROUP data
chunks (any one lost chunk per group is rebuilt), and sends every frame `repeats` times. The
receiver writes chunks into a spool file, rebuilds what parity allows, and accepts the file only
when its SHA-256 matches the one every frame carries.

The receiver is the first code on the maid PC that reads bytes the detonation host chose, so it is
written for a hostile sender: fixed-size headers, a CRC on every frame, hard caps on file size,
files in flight and spool bytes, and a count of every frame that is not well-formed protocol (on a
diode that should carry nothing else, that count is an alarm, SANDBOX.md layer 6).

Transports: UDP (tests, loopback), a byte stream (the single-host exchange partition, a serial
line), and raw Ethernet frames on an interface with no IP address (AF_PACKET, Linux), so that the
kernel's IP and UDP code never parses what the detonation host sends.
"""

from __future__ import annotations

import hashlib
import os
import socket
import struct
import zlib
from dataclasses import dataclass, field
from typing import BinaryIO, Iterable, Iterator

MAGIC = b"MDD1"
HDR = struct.Struct("<4s32sQHIB")  # magic, file sha256, file size, chunk size, index, kind
CRC = struct.Struct("<I")
DATA, PARITY = 0, 1
GROUP = 8
CHUNK = 1400  # fits one Ethernet frame with the header
MAX_FRAME = HDR.size + 9000 + CRC.size
ETHERTYPE = 0x88B5  # IEEE local experimental ethertype: not IP, so no IP stack parses it


def chunks_of(size: int, chunk: int) -> int:
    return max(1, -(-size // chunk))


def encode(sha: bytes, size: int, chunk: int, index: int, kind: int, payload: bytes) -> bytes:
    body = HDR.pack(MAGIC, sha, size, chunk, index, kind) + payload
    return body + CRC.pack(zlib.crc32(body))


def decode(frame: bytes) -> tuple[bytes, int, int, int, int, bytes] | None:
    """(sha, size, chunk, index, kind, payload), or None for anything that is not a sound frame."""
    if not HDR.size + CRC.size <= len(frame) <= MAX_FRAME:
        return None
    body, (crc,) = frame[:-CRC.size], CRC.unpack(frame[-CRC.size:])
    if zlib.crc32(body) != crc:
        return None
    magic, sha, size, chunk, index, kind = HDR.unpack_from(body)
    payload = body[HDR.size:]
    if magic != MAGIC or kind not in (DATA, PARITY) or not 1 <= chunk <= 9000 or len(payload) != chunk:
        return None
    n = chunks_of(size, chunk)
    if (kind == DATA and index >= n) or (kind == PARITY and index >= chunks_of(n, GROUP)):
        return None
    return sha, size, chunk, index, kind, payload


def frames(data: bytes, chunk: int = CHUNK, repeats: int = 2) -> Iterator[bytes]:
    """Every frame for one file, `repeats` times; the last chunk is zero-padded to `chunk`."""
    sha = hashlib.sha256(data).digest()
    n = chunks_of(len(data), chunk)
    parts = [data[i * chunk:(i + 1) * chunk].ljust(chunk, b"\0") for i in range(n)]
    parities = []
    for g in range(chunks_of(n, GROUP)):
        acc = bytearray(chunk)
        for p in parts[g * GROUP:(g + 1) * GROUP]:
            for i, v in enumerate(p):
                acc[i] ^= v
        parities.append(bytes(acc))
    for _ in range(repeats):
        for i, p in enumerate(parts):
            yield encode(sha, len(data), chunk, i, DATA, p)
        for g, p in enumerate(parities):
            yield encode(sha, len(data), chunk, g, PARITY, p)


@dataclass
class _Partial:
    size: int
    chunk: int
    path: str
    have: set[int] = field(default_factory=set)
    parity: dict[int, bytes] = field(default_factory=dict)


@dataclass
class Stats:
    frames: int = 0
    foreign: int = 0  # not protocol at all: bad length, CRC, magic or fields
    conflicting: int = 0  # protocol, but disagrees with what this file's earlier frames said
    refused: int = 0  # a file over the caps, or too many files at once
    bad_hash: int = 0
    done: int = 0


class Receiver:
    """Reassembles files from frames into spool_dir. Completed files are returned by feed() as
    (sha256 hex, path); the caller moves them to quarantine."""

    def __init__(self, spool_dir: str, max_file: int = 2 * 1024 ** 3, max_files: int = 4,
                 max_spool: int = 4 * 1024 ** 3):
        self.dir = spool_dir
        os.makedirs(spool_dir, mode=0o700, exist_ok=True)
        self.max_file, self.max_files, self.max_spool = max_file, max_files, max_spool
        self.partial: dict[bytes, _Partial] = {}
        self.finished: set[bytes] = set()
        self.stats = Stats()

    def _spooled(self) -> int:
        return sum(chunks_of(p.size, p.chunk) * p.chunk for p in self.partial.values())

    def feed(self, frame: bytes) -> tuple[str, str] | None:
        self.stats.frames += 1
        d = decode(frame)
        if d is None:
            self.stats.foreign += 1
            return None
        sha, size, chunk, index, kind, payload = d
        if sha in self.finished:
            return None
        p = self.partial.get(sha)
        if p is None:
            padded = chunks_of(size, chunk) * chunk
            if size > self.max_file or len(self.partial) >= self.max_files or \
                    self._spooled() + padded > self.max_spool:
                self.stats.refused += 1
                return None
            path = os.path.join(self.dir, sha.hex() + ".part")
            with open(path, "wb") as f:
                f.truncate(padded)
            p = self.partial[sha] = _Partial(size, chunk, path)
        elif (p.size, p.chunk) != (size, chunk):
            self.stats.conflicting += 1
            return None
        if kind == PARITY:
            p.parity.setdefault(index, payload)
        elif index not in p.have:
            with open(p.path, "r+b") as f:
                f.seek(index * chunk)
                f.write(payload)
            p.have.add(index)
        return self._try_finish(sha, p)

    def _try_finish(self, sha: bytes, p: _Partial) -> tuple[str, str] | None:
        n = chunks_of(p.size, p.chunk)
        if len(p.have) < n:
            missing = [i for i in range(n) if i not in p.have]
            groups = {i // GROUP for i in missing}
            if len(missing) != len(groups) or any(g not in p.parity for g in groups):
                return None  # more than one lost chunk in a group, or its parity has not arrived
            with open(p.path, "r+b") as f:
                for i in missing:
                    g = i // GROUP
                    acc = bytearray(p.parity[g])
                    for j in range(g * GROUP, min((g + 1) * GROUP, n)):
                        if j != i:
                            f.seek(j * p.chunk)
                            for k, v in enumerate(f.read(p.chunk)):
                                acc[k] ^= v
                    f.seek(i * p.chunk)
                    f.write(acc)
                    p.have.add(i)
        with open(p.path, "r+b") as f:
            f.truncate(p.size)
            h = hashlib.sha256()
            while block := f.read(1 << 20):
                h.update(block)
        del self.partial[sha]
        if h.digest() != sha:
            self.stats.bad_hash += 1
            os.unlink(p.path)
            return None
        self.finished.add(sha)
        self.stats.done += 1
        final = p.path[:-len(".part")]
        os.replace(p.path, final)
        return sha.hex(), final


# ------------------------------------------------------------------ transports
def send_udp(frames_: Iterable[bytes], addr: tuple[str, int]) -> int:
    n = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for f in frames_:
            s.sendto(f, addr)
            n += 1
    return n


def recv_udp(sock: socket.socket, rx: Receiver, until: int = 1, idle: float = 2.0) -> list[tuple[str, str]]:
    """Feed datagrams from a bound socket until `until` files are done or nothing came for `idle` s."""
    out: list[tuple[str, str]] = []
    sock.settimeout(idle)
    while len(out) < until:
        try:
            frame = sock.recv(MAX_FRAME + 1)
        except TimeoutError:
            break
        got = rx.feed(frame)
        if got:
            out.append(got)
    return out


STREAM_LEN = struct.Struct("<H")


def write_stream(frames_: Iterable[bytes], out: BinaryIO) -> int:
    """Length-prefixed frames on a byte stream (exchange partition, serial line)."""
    n = 0
    for f in frames_:
        out.write(STREAM_LEN.pack(len(f)) + f)
        n += 1
    return n


def read_stream(inp: BinaryIO, rx: Receiver, max_bytes: int) -> list[tuple[str, str]]:
    """Read at most max_bytes; a frame that does not decode costs one byte of resync, so garbage
    cannot desynchronise the reader for long and cannot make it read past the cap."""
    out: list[tuple[str, str]] = []
    buf = b""
    read = 0
    more = b""
    while read < max_bytes or len(buf) >= STREAM_LEN.size:
        if len(buf) < MAX_FRAME + STREAM_LEN.size and read < max_bytes:
            more = inp.read(min(1 << 16, max_bytes - read))
            read += len(more)
            buf += more
            if not more and len(buf) < STREAM_LEN.size:
                break
        if len(buf) < STREAM_LEN.size:
            break
        (n,) = STREAM_LEN.unpack_from(buf)
        if n > MAX_FRAME or n < HDR.size + CRC.size or not buf[2:6] == MAGIC:
            rx.stats.foreign += 1
            buf = buf[1:]
            continue
        if len(buf) < 2 + n:
            if read >= max_bytes or not more:
                break
            continue
        frame = buf[2:2 + n]
        before = rx.stats.foreign
        got = rx.feed(frame)
        if rx.stats.foreign != before:
            buf = buf[1:]
            continue
        buf = buf[2 + n:]
        if got:
            out.append(got)
    return out


def ether_frame(dst: bytes, src: bytes, payload: bytes) -> bytes:
    return dst + src + struct.pack("!H", ETHERTYPE) + payload


def recv_ether(ifname: str, rx: Receiver, until: int = 1, idle: float = 5.0) -> list[tuple[str, str]]:
    """Receive on a raw AF_PACKET socket bound to an interface that has no IP address. Every frame
    with another ethertype is counted as foreign (an alarm on a diode). Linux only, needs CAP_NET_RAW."""
    out: list[tuple[str, str]] = []
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)) as s:  # ETH_P_ALL
        s.bind((ifname, 0))
        s.settimeout(idle)
        while len(out) < until:
            try:
                pkt = s.recv(MAX_FRAME + 64)
            except TimeoutError:
                break
            if len(pkt) < 14 or struct.unpack_from("!H", pkt, 12)[0] != ETHERTYPE:
                rx.stats.frames += 1
                rx.stats.foreign += 1
                continue
            got = rx.feed(pkt[14:])
            if got:
                out.append(got)
    return out

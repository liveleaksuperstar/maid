"""The results bundle from the detonation host, read as hostile input (SANDBOX.md, layer 5).

The bundle is a plain ustar archive. maid does not use the tarfile module and never extracts
anything to disk: this reader walks the 512-byte headers itself and accepts only what the
packer writes, so the whole of tar's feature set (links, devices, sparse files, pax and GNU
extensions, absolute paths, "..") is refused rather than filtered. Every listed file is checked
against the SHA-256 the manifest gives for it, and every cap is checked before a byte is used.

This module runs inside the confined child process of ingest.py; nothing here writes files or
opens sockets.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import BinaryIO, Iterator

BLOCK = 512
MAX_BUNDLE = 2 * 1024 ** 3
MAX_FILES = 4096
MAX_MANIFEST = 1024 * 1024
MAX_JSONL = 256 * 1024 * 1024
MAX_LINE = 64 * 1024
MAX_LINES = 2_000_000
MAX_DUMP = 64 * 1024 * 1024
MAX_PCAP = 512 * 1024 * 1024
SOURCES = ("tap", "sinkhole", "vmi", "host", "guest")
RESULTS = ("completed", "timeout", "killed", "vmm-crash", "tripwire", "error")
_NAME = re.compile(r"^(?:manifest\.json|(?:api|events|net|dumps|host)/[A-Za-z0-9][A-Za-z0-9._-]{0,63})$")
# magics of archives and compressed streams: none may sit inside the bundle (no archive in an
# archive), except as a memory dump, which maid only ever reads as a binary and never unpacks
_NESTED = (b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"\xfd7zXZ\x00", b"BZh", b"\x28\xb5\x2f\xfd",
           b"MSCF")


class BundleError(ValueError):
    """The bundle breaks the format or a cap; nothing from it is stored."""


@dataclass(frozen=True)
class Member:
    name: str
    offset: int  # of the data, in the bundle
    size: int


def _octal(field: bytes, what: str) -> int:
    s = field.rstrip(b"\0 ").lstrip(b" ")
    if not s or any(c not in b"01234567" for c in s):
        raise BundleError(f"{what} is not an octal number")
    return int(s, 8)


def members(f: BinaryIO, total: int) -> list[Member]:
    """Walk the archive's headers. Only regular files with safe, unique names, flat under the known
    folders, are accepted; anything else refuses the whole bundle."""
    if total > MAX_BUNDLE:
        raise BundleError(f"bundle is {total} bytes; the cap is {MAX_BUNDLE}")
    out: list[Member] = []
    seen: set[str] = set()
    pos = 0
    zeros = 0
    while pos + BLOCK <= total:
        f.seek(pos)
        hdr = f.read(BLOCK)
        if len(hdr) < BLOCK:
            raise BundleError("truncated header")
        if hdr == b"\0" * BLOCK:
            zeros += 1
            pos += BLOCK
            if zeros == 2:
                break
            continue
        if zeros:
            raise BundleError("data after an end-of-archive block")
        stored = _octal(hdr[148:156], "header checksum")
        if stored != sum(hdr[:148]) + 8 * 32 + sum(hdr[156:]):
            raise BundleError("header checksum mismatch")
        if hdr[257:263] not in (b"ustar\0", b"ustar "):
            raise BundleError("not a ustar header")
        typ = hdr[156:157]
        if typ not in (b"0", b"\0"):
            raise BundleError(f"member type {typ!r} refused (only regular files)")
        if hdr[345:500].strip(b"\0"):
            raise BundleError("ustar name prefix refused (names are short and flat)")
        raw = hdr[0:100].split(b"\0")[0]
        try:
            name = raw.decode("ascii")
        except UnicodeDecodeError as e:
            raise BundleError("member name is not ASCII") from e
        if not _NAME.match(name) or ".." in name:
            raise BundleError(f"member name {name[:80]!r} refused")
        if name in seen:
            raise BundleError(f"member {name!r} appears twice")
        seen.add(name)
        size = _octal(hdr[124:136], "member size")
        data_at = pos + BLOCK
        if data_at + size > total:
            raise BundleError(f"member {name!r} runs past the end of the bundle")
        out.append(Member(name, data_at, size))
        if len(out) > MAX_FILES:
            raise BundleError(f"more than {MAX_FILES} members")
        pos = data_at + -(-size // BLOCK) * BLOCK
    if zeros < 2:
        raise BundleError("no end-of-archive marker")
    rest = total - pos
    if rest > 20 * BLOCK:  # tar pads to a 10 KiB record; more than that after the end is not padding
        raise BundleError("data after the end-of-archive marker")
    f.seek(pos)
    if f.read(rest).strip(b"\0"):
        raise BundleError("data after the end-of-archive marker")
    return out


def _cap(name: str) -> int:
    if name == "manifest.json":
        return MAX_MANIFEST
    if name.startswith("dumps/") and name.endswith(".bin"):
        return MAX_DUMP
    if name.endswith(".pcap"):
        return MAX_PCAP
    if name.endswith(".jsonl") or name.endswith(".json"):
        return MAX_JSONL
    raise BundleError(f"member {name!r} has no known kind")


def _int(v, what: str, hi: int = 2 ** 64 - 1) -> int:
    if type(v) is not int or not 0 <= v <= hi:
        raise BundleError(f"{what} must be an integer in [0, {hi}]")
    return v


def _str(v, what: str, n: int = 256) -> str:
    if not isinstance(v, str) or len(v) > n:
        raise BundleError(f"{what} must be a string of at most {n} characters")
    return v


def _hex(v, what: str, n: int = 64) -> str:
    if not isinstance(v, str) or len(v) != n or any(c not in "0123456789abcdef" for c in v):
        raise BundleError(f"{what} must be {n} lowercase hex digits")
    return v


def manifest(f: BinaryIO, ms: list[Member]) -> dict:
    by = {m.name: m for m in ms}
    m = by.get("manifest.json")
    if m is None:
        raise BundleError("no manifest.json")
    if m.size > MAX_MANIFEST:
        raise BundleError("manifest.json too large")
    f.seek(m.offset)
    try:
        man = json.loads(f.read(m.size).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise BundleError(f"manifest.json is not JSON: {e}") from e
    keys = {"v", "run_id", "job_id", "sample_sha256", "tier", "env", "mode", "started", "ended", "result",
            "patched", "files", "modules"}
    if not isinstance(man, dict) or set(man) != keys:
        raise BundleError("manifest fields wrong")
    if man["v"] != 1:
        raise BundleError("manifest version")
    _hex(man["run_id"], "run_id", 32)
    _hex(man["job_id"], "job_id")
    _hex(man["sample_sha256"], "sample_sha256")
    for k in ("tier", "env", "mode"):
        _str(man[k], k, 32)
    _int(man["started"], "started", 2 ** 40)
    _int(man["ended"], "ended", 2 ** 40)
    if man["ended"] < man["started"]:
        raise BundleError("run ended before it started")
    if man["result"] not in RESULTS:
        raise BundleError("unknown result")
    if type(man["patched"]) is not bool:
        raise BundleError("patched must be true or false")
    files = man["files"]
    if not isinstance(files, dict):
        raise BundleError("files must be an object")
    listed = set(files)
    present = set(by) - {"manifest.json"}
    if listed != present:
        raise BundleError(f"manifest and archive disagree: unlisted {sorted(present - listed)[:3]}, "
                          f"missing {sorted(listed - present)[:3]}")
    for name, meta in files.items():
        if not isinstance(meta, dict) or set(meta) != {"sha256", "source"}:
            raise BundleError(f"files[{name!r}] must have sha256 and source")
        _hex(meta["sha256"], f"{name} sha256")
        if meta["source"] not in SOURCES:
            raise BundleError(f"{name}: unknown source")
    mods = man["modules"]
    if not isinstance(mods, list) or len(mods) > 1024:
        raise BundleError("modules must be a list of at most 1024")
    for mod in mods:
        if not isinstance(mod, dict) or set(mod) != {"name", "base", "size", "sample"}:
            raise BundleError("a module has name, base, size, sample")
        _str(mod["name"], "module name", 260)
        _int(mod["base"], "module base")
        _int(mod["size"], "module size", 2 ** 32)
        if type(mod["sample"]) is not bool:
            raise BundleError("module sample flag")
    return man


def check_members(f: BinaryIO, ms: list[Member], man: dict) -> None:
    """Every member within its cap, hashing to what the manifest says, and no archive inside."""
    for m in ms:
        if m.name == "manifest.json":
            continue
        if m.size > _cap(m.name):
            raise BundleError(f"{m.name} is {m.size} bytes; the cap is {_cap(m.name)}")
        f.seek(m.offset)
        h = hashlib.sha256()
        left = m.size
        head = b""
        while left:
            block = f.read(min(left, 1 << 20))
            if not block:
                raise BundleError(f"{m.name} truncated")
            if not head:
                head = block[:8]
            h.update(block)
            left -= len(block)
        if h.hexdigest() != man["files"][m.name]["sha256"]:
            raise BundleError(f"{m.name} does not match its sha256")
        if not (m.name.startswith("dumps/") and m.name.endswith(".bin")) and not m.name.endswith(".pcap") \
                and any(head.startswith(x) for x in _NESTED):
            raise BundleError(f"{m.name} is an archive or compressed stream; nested archives are refused")


def jsonl(f: BinaryIO, m: Member) -> Iterator[dict]:
    """Objects, one per line, with the line and count caps. A malformed line refuses the bundle:
    a sample that can corrupt its trace gains nothing by having the rest believed."""
    f.seek(m.offset)
    left = m.size
    buf = b""
    count = 0
    while left or buf:
        if left and len(buf) <= MAX_LINE:
            block = f.read(min(left, 1 << 16))
            left -= len(block)
            buf += block
        nl = buf.find(b"\n")
        if nl < 0:
            if len(buf) > MAX_LINE:
                raise BundleError(f"{m.name}: a line longer than {MAX_LINE} bytes")
            if left:
                continue
            line, buf = buf, b""
        else:
            line, buf = buf[:nl], buf[nl + 1:]
        if len(line) > MAX_LINE:
            raise BundleError(f"{m.name}: a line longer than {MAX_LINE} bytes")
        if not line.strip():
            continue
        count += 1
        if count > MAX_LINES:
            raise BundleError(f"{m.name}: more than {MAX_LINES} lines")
        try:
            obj = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            raise BundleError(f"{m.name} line {count}: not JSON") from e
        if not isinstance(obj, dict):
            raise BundleError(f"{m.name} line {count}: not an object")
        yield obj

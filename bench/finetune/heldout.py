"""Programs maid is measured on, which no fine-tune may ever train on (docs/FINETUNE.md, "Held out").

Three kinds of check, because a held-out program can come back in more than one shape:

- binaries: the SHA-256 of every built file under bench/heldout, bench/diverse, bench/stem and
  bench/rebuild. Catches the measured binaries themselves.
- sources: the SHA-256 of their source files. A rebuild with another compiler gives another
  binary, so a self-play or corpus program whose source is one of these is refused too.
- projects: real programs used as held-out measures (bench/stem: KiCad's kimath geometry, Eigen's
  dense solve, ERFA/pyerfa's astronomy; and ngspice's sparse solver; bench/rebuild: cmark, xxHash,
  jo, Artistic Style, pugixml). A corpus recipe or run whose name, group or git URL names one of
  them is refused, whichever part of the project it builds.

corpus.py refuses such a recipe; data.py refuses such a run. The lists are here, in one place.
"""

from __future__ import annotations

import glob
import hashlib
import os
import re

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
BENCHES = ("heldout", "diverse", "stem", "rebuild")
# bench/diverse (sched, ini, b64, bits, shapes, ring, wordfreq, serial, unlz, luhn) and bench/heldout
# (beacon, kvstore, rle, tok): checked by content, since names like "ini" collide with real projects
PROGRAMS = ("sched", "ini", "b64", "bits", "shapes", "ring", "wordfreq", "serial", "unlz", "luhn",
            "beacon", "kvstore", "rle", "tok", "kigeom", "eigsolve", "skycalc",
            # bench/rebuild (rebuild-and-compare bench, 2026-12-11)
            "dates", "huffman", "lru", "csvstat", "stackvm", "utf8", "bigfact", "glob", "ledger", "maze",
            "roman", "bracket")
PROJECTS = ("kicad", "kimath", "ngspice", "eigen", "erfa", "pyerfa",
            # bench/rebuild's real tools (REAL in rebuild.py)
            "cmark", "commonmark", "xxhash", "xxhsum", "jo", "astyle", "pugixml")
SOURCE_EXT = (".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".go")
MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe")


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _files(root: str = ROOT):
    for bench in BENCHES:
        for p in glob.glob(os.path.join(root, "bench", bench, "**", "*"), recursive=True):
            if os.path.isfile(p):
                yield p


def source_shas(root: str = ROOT) -> set[str]:
    return {sha256(p) for p in _files(root) if p.endswith(SOURCE_EXT)}


def binary_shas(root: str = ROOT) -> set[str]:
    out = set()
    for p in _files(root):
        with open(p, "rb") as f:
            head = f.read(4)
        if head.startswith(MAGIC) or p.endswith((".strip", ".full", ".sym", ".bin", ".elf", ".exe")):
            out.add(sha256(p))
    return out


def project_hit(*texts: str | None) -> str | None:
    """The held-out project a name, group or URL refers to, by whole word ("libeigen/eigen" is Eigen;
    "eigenvalue" is not)."""
    for t in texts:
        words = set(re.split(r"[^a-z0-9]+", (t or "").lower()))
        for p in PROJECTS:
            if p in words:
                return p
    return None


def recipe_hit(r: dict) -> str | None:
    return project_hit(r.get("name"), r.get("group"), r.get("git"), r.get("program"))

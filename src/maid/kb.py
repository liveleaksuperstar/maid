"""The local knowledge base: functions maid has seen before, recognised with an abstain path.

Entries come from two places, both added by the user on the command line (never by a model,
never by MCP, never automatically, so a sample cannot write itself into the KB):

  maid kb add BINARY --library NAME [--version V]   every named function of a build with symbols
                                                     (FLIRT's idea: zlib, OpenSSL, a CRT)
  maid kb learn RUN_DB                                 the verified identities of a finished run
  maid feedback mark|import|accept                     an analyst's verdicts on claims (feedback.py),
                                                       each batch confirmed on the terminal

Each function is described by two independent views (BinRex: retrieval helps, but only when two
views agree; otherwise abstain and fall back to the call graph and xrefs):

  code     3-instruction shingles of normalised instructions: registers and small immediates
           kept, addresses, displacements and large immediates replaced, branch targets dropped,
           imported callees kept by name. Survives relinking and ASLR, not a different compiler.
  profile  what the function touches outside itself: imported callees, constants of at least
           0x100, and the text of the strings it references.

Each view becomes a 32-value MinHash; 8 bands of 4 values index the entries, so a lookup reads
a few candidates instead of the whole KB. A candidate is accepted only when BOTH estimated
similarities reach THRESHOLD (0.75) and the function has at least MIN_INSNS instructions and a
non-empty profile. Anything less is an abstention: nothing is shown to the model.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import struct
import time

THRESHOLD = 0.75
MIN_INSNS = 8
PERMS = 32
BANDS = 8
ROWS = PERMS // BANDS
_P = (1 << 61) - 1
_A = [int.from_bytes(hashlib.sha256(b"a%d" % i).digest()[:8], "little") % _P or 1 for i in range(PERMS)]
_B = [int.from_bytes(hashlib.sha256(b"b%d" % i).digest()[:8], "little") % _P for i in range(PERMS)]

HEX = re.compile(r"0x[0-9a-f]+")
TARGET = re.compile(r"\s+0x[0-9a-f]+(?:\s+<[^>]*>)?$")
IMPORT = re.compile(r"<([\w.$?@]+?)@(?:plt|got|iat|stub)>")
SCHEMA = """
CREATE TABLE IF NOT EXISTS entries(
  id INTEGER PRIMARY KEY, label TEXT NOT NULL, library TEXT, version TEXT, source TEXT NOT NULL,
  provenance TEXT NOT NULL, insns INTEGER NOT NULL, code BLOB NOT NULL, profile BLOB NOT NULL,
  key TEXT NOT NULL UNIQUE, added REAL NOT NULL);
CREATE TABLE IF NOT EXISTS bands(view INTEGER NOT NULL, band INTEGER NOT NULL, h TEXT NOT NULL,
  entry INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS bands_h ON bands(view, band, h);
CREATE TABLE IF NOT EXISTS analyst(
  id INTEGER PRIMARY KEY, verdict TEXT NOT NULL, text TEXT NOT NULL, why TEXT NOT NULL, names TEXT NOT NULL,
  provenance TEXT NOT NULL, code BLOB NOT NULL, profile BLOB NOT NULL, key TEXT NOT NULL UNIQUE, added REAL NOT NULL);
CREATE TABLE IF NOT EXISTS analyst_bands(view INTEGER NOT NULL, band INTEGER NOT NULL, h TEXT NOT NULL,
  row INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS analyst_bands_h ON analyst_bands(view, band, h);
"""


def path() -> str:
    return os.environ.get("MAID_KB") or os.path.join(os.path.expanduser("~"), ".local", "share", "maid", "kb.sqlite")


def connect(p: str | None = None, create: bool = False) -> sqlite3.Connection | None:
    p = p or path()
    if not create and not os.path.exists(p):
        return None
    os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    con = sqlite3.connect(p, timeout=30)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con


def _norm(ins) -> str:
    imp = IMPORT.search(ins.text)
    if ins.flow in ("call", "jump", "cjump") and imp is None:
        return ins.mnemonic  # where a branch goes is layout, not code
    if imp:
        return f"{ins.mnemonic} {imp[1]}"
    text = ins.text.split("  ;")[0]
    return HEX.sub(lambda m: m[0] if int(m[0], 16) < 0x100 else "N", text)


def features(b, lo: int, hi: int) -> tuple[list[str], set[str], int]:
    """(code shingles, profile, instruction count) of the function at [lo, hi)."""
    insns = [i for i in b.decode(lo, hi) if not i.pad]
    norm = [_norm(i) for i in insns]
    code = [" | ".join(norm[k:k + 3]) for k in range(max(0, len(norm) - 2))]
    prof: set[str] = set()
    for i in insns:
        imp = IMPORT.search(i.text)
        if imp:
            prof.add("call:" + imp[1].lstrip("_"))
        for v in i.imms:
            if 0x100 <= v < (1 << 64) and v not in (0xffffffff, 0xffffffffffffffff):
                prof.add(f"const:{v:#x}")
        for r in i.refs:
            s = b.string_at(r)
            if s and len(s) >= 4:
                prof.add("str:" + s[:64])
    return code, prof, len(insns)


def minhash(items) -> tuple[int, ...]:
    hs = [int.from_bytes(hashlib.blake2b(x.encode(), digest_size=8).digest(), "little") for x in set(items)]
    if not hs:
        return tuple([_P] * PERMS)
    return tuple(min((a * h + bb) % _P for h in hs) for a, bb in zip(_A, _B))


def similarity(x: tuple[int, ...], y: tuple[int, ...]) -> float:
    if x[0] == _P or y[0] == _P:
        return 0.0
    return sum(1 for a, c in zip(x, y) if a == c) / PERMS


def _pack(mh) -> bytes:
    return struct.pack(f"<{PERMS}Q", *mh)


def _unpack(blob: bytes) -> tuple[int, ...]:
    return struct.unpack(f"<{PERMS}Q", blob)


def _bands(mh) -> list[str]:
    return [hashlib.blake2b(_pack(mh)[8 * ROWS * k:8 * ROWS * (k + 1)], digest_size=8).hexdigest()
            for k in range(BANDS)]


def describe(b, lo: int, hi: int) -> tuple[tuple, tuple, int, int] | None:
    """(code MinHash, profile MinHash, instructions, profile size), or None when too small to know."""
    code, prof, n = features(b, lo, hi)
    if n < MIN_INSNS or not prof:
        return None
    return minhash(code), minhash(prof), n, len(prof)


def add(con: sqlite3.Connection, label: str, desc, library: str | None, version: str | None, source: str,
        provenance: dict) -> bool:
    code, prof, n, _ = desc
    key = hashlib.sha256(_pack(code) + _pack(prof) + label.encode()).hexdigest()
    cur = con.execute("INSERT OR IGNORE INTO entries(label, library, version, source, provenance, insns, code, "
                      "profile, key, added) VALUES(?,?,?,?,?,?,?,?,?,?)",
                      (label, library, version, source, json.dumps(provenance), n, _pack(code), _pack(prof), key,
                       time.time()))
    if not cur.rowcount:
        return False
    eid = cur.lastrowid
    con.executemany("INSERT INTO bands(view, band, h, entry) VALUES(?,?,?,?)",
                    [(v, k, h, eid) for v, mh in ((0, code), (1, prof)) for k, h in enumerate(_bands(mh))])
    return True


def lookup(con: sqlite3.Connection, desc, limit: int = 3) -> tuple[list[dict], dict]:
    """(accepted matches, best scores seen), accepted only when both views reach THRESHOLD."""
    code, prof, n, _ = desc
    ids: set[int] = set()
    for v, mh in ((0, code), (1, prof)):
        for k, h in enumerate(_bands(mh)):
            ids.update(r[0] for r in con.execute("SELECT entry FROM bands WHERE view=? AND band=? AND h=?", (v, k, h)))
    best = {"code": 0.0, "profile": 0.0}
    out = []
    refused = refused_names(con, desc)
    for eid in ids:
        r = con.execute("SELECT * FROM entries WHERE id=?", (eid,)).fetchone()
        sc, sp = similarity(code, _unpack(r["code"])), similarity(prof, _unpack(r["profile"]))
        if sc + sp > best["code"] + best["profile"]:
            best = {"code": sc, "profile": sp}
        if sc >= THRESHOLD and sp >= THRESHOLD and r["label"] not in refused:  # the analyst said it is not
            out.append({"label": r["label"], "library": r["library"], "version": r["version"], "source": r["source"],
                        "code": round(sc, 2), "profile": round(sp, 2), "entry": eid})
    out.sort(key=lambda m: -(m["code"] + m["profile"]))
    return out[:limit], best


def add_binary(con, b, library: str, version: str | None = None) -> tuple[int, int]:
    """Every named function of a build with symbols: (added, skipped as too small or duplicate)."""
    from .inventory import inventory
    added = skipped = 0
    for f in inventory(b):
        if f.kind != "func" or f.name.startswith("sub_") or "@" in f.name:
            continue
        d = describe(b, f.lo, f.hi)
        if d is None or not add(con, f.name, d, library, version, "symbols", {"sha256": b.sha256, "addr": hex(f.lo)}):
            skipped += 1
            continue
        added += 1
    con.commit()
    return added, skipped


def learn(con, run: sqlite3.Connection, b) -> int:
    """The verified identity notes of a finished run, one entry per function: what it was proven to be."""
    sha = run.execute("SELECT v FROM meta WHERE k='sha256'").fetchone()
    if sha is None or sha[0] != b.sha256:
        raise ValueError("the run belongs to another binary")
    n = 0
    rows = run.execute(
        "SELECT t.lo, t.hi, e.text, e.ev_id FROM evidence e JOIN tasks t ON t.id = json_extract(e.args, '$.task')"
        " WHERE e.tool='note.write' AND t.kind='func' AND t.state='done' AND e.text LIKE '%[kind=identity%'")
    for r in rows:
        text = r["text"].split(" [kind=")[0]
        d = describe(b, r["lo"], r["hi"])
        if d is None:
            continue
        label = f"as {text[:180]} (run on {b.sha256[:12]})"
        if add(con, label, d, None, None, "analysis", {"sha256": b.sha256, "addr": hex(r["lo"]),
                                                           "note": r["ev_id"]}):
            n += 1
    con.commit()
    return n


def add_verdict(con: sqlite3.Connection, desc, verdict: str, text: str, why: str, names: list[str],
                provenance: dict) -> bool:
    """An analyst's verdict on a claim about the function `desc` describes (feedback.py). A later
    lookup of a matching function shows it, and a "wrong" verdict on a claim naming `x` stops `x`
    being offered as that function's identity. Only feedback.apply calls this, after the user
    confirmed the batch on the terminal."""
    code, prof, _, _ = desc
    key = hashlib.sha256(_pack(code) + _pack(prof) + json.dumps([verdict, text, provenance], sort_keys=True)
                         .encode()).hexdigest()  # a later verdict on the same claim is a new row
    cur = con.execute("INSERT OR IGNORE INTO analyst(verdict, text, why, names, provenance, code, profile, key, added)"
                      " VALUES(?,?,?,?,?,?,?,?,?)",
                      (verdict, text, why, json.dumps(sorted(set(names))), json.dumps(provenance), _pack(code),
                       _pack(prof), key, time.time()))
    if not cur.rowcount:
        return False
    rid = cur.lastrowid
    con.executemany("INSERT INTO analyst_bands(view, band, h, row) VALUES(?,?,?,?)",
                    [(v, k, h, rid) for v, mh in ((0, code), (1, prof)) for k, h in enumerate(_bands(mh))])
    return True


def verdicts(con: sqlite3.Connection, desc, limit: int | None = 8) -> list[dict]:
    """The analyst's verdicts recorded on functions that match `desc` in both views (THRESHOLD),
    oldest first; with a limit, only the newest `limit` of them."""
    code, prof, _, _ = desc
    ids: set[int] = set()
    for v, mh in ((0, code), (1, prof)):
        for k, h in enumerate(_bands(mh)):
            ids.update(r[0] for r in con.execute("SELECT row FROM analyst_bands WHERE view=? AND band=? AND h=?",
                                                 (v, k, h)))
    out = []
    for rid in sorted(ids):
        r = con.execute("SELECT * FROM analyst WHERE id=?", (rid,)).fetchone()
        if similarity(code, _unpack(r["code"])) >= THRESHOLD and similarity(prof, _unpack(r["profile"])) >= THRESHOLD:
            out.append({"verdict": r["verdict"], "text": r["text"], "why": r["why"], "names": json.loads(r["names"]),
                        "provenance": json.loads(r["provenance"])})
    return out if limit is None else out[-limit:]


def refused_names(con: sqlite3.Connection, desc) -> set[str]:
    """Names the analyst's latest word on a matching function says it is not: every verdict is
    read in order, so a later "right" (or a name the analyst gave) lifts an earlier "wrong"."""
    out: set[str] = set()
    for v in verdicts(con, desc, None):
        if v["verdict"] == "wrong":
            out |= set(v["names"])
        elif v["verdict"] == "right":
            out -= set(v["names"])
    return out

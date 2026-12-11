#!/usr/bin/env python3
"""Real samples from MalwareBazaar, as a held-out test set for the fine-tune (never training data).

    python bench/corpus/bazaar.py fetch --out ~/maid-samples/bazaar --key-file ~/.config/maid/abuse-ch.key \\
        [--families mirai,gafgyt,tsunami] [--per-family 15]
    python bench/corpus/bazaar.py list ~/maid-samples/bazaar          # what is there, x86 ELF/PE only
    python bench/corpus/bazaar.py forbid ~/maid-samples/bazaar > bazaar.sha256   # for data.py --forbid

Samples have no source code, so there is no answer key to train on: they measure how the tuned
model does on real, unseen binaries of the families the corpus built from leaked source (Mirai,
Gafgyt) and of one it never saw (Tsunami/Kaiten). Their claims are graded by people, through
`maid feedback` (CLI, Ghidra or MCP), as docs/CORPUS.md describes.

Every sample stays in the password-protected ZIP MalwareBazaar serves (password "infected"). Nothing
here unpacks one to disk: the architecture check reads the ZIP in memory (maid.samplezip), and maid
itself opens a sample ZIP the same way (`maid run sample.zip`, `maid bench`). The folder must not be
in a git work tree or a shared folder; files are written read-only (0444).

The MalwareBazaar API needs a free Auth-Key (https://auth.abuse.ch/). It is read from --key-file or
the MB_AUTH_KEY environment variable and sent only to mb-api.abuse.ch.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import struct
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))
sys.path.insert(0, HERE)

API = "https://mb-api.abuse.ch/api/v1/"
NO_EXEC = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH
# MalwareBazaar signatures (its "signature" field and tags) per corpus family
FAMILIES = {"mirai": ["Mirai"], "gafgyt": ["Gafgyt", "Bashlite"], "tsunami": ["Tsunami", "Kaiten"]}
X86_ELF = {3: "x86", 62: "x86-64"}
X86_PE = {0x14C: "x86", 0x8664: "x86-64"}


def _key(a) -> str:
    k = os.environ.get("MB_AUTH_KEY", "")
    if a.key_file:
        with open(os.path.expanduser(a.key_file)) as f:
            k = f.read().strip()
    if not k:
        raise SystemExit("MalwareBazaar needs an Auth-Key: --key-file or MB_AUTH_KEY (free at https://auth.abuse.ch/)")
    return k


def _post(key: str, fields: dict, raw: bool = False):
    req = urllib.request.Request(API, data=urllib.parse.urlencode(fields).encode(),
                                 headers={"Auth-Key": key, "User-Agent": "maid-corpus"})
    with urllib.request.urlopen(req, timeout=120) as r:
        body = r.read()
    return body if raw else json.loads(body)


def arch(zip_path: str) -> tuple[str, str] | None:
    """(format, arch) of the sample inside the ZIP, read in memory; None if not ELF or PE."""
    from maid import samplezip
    _, data = samplezip.read(zip_path)
    if data[:4] == b"\x7fELF" and len(data) > 20:
        endian = "<" if data[5] == 1 else ">"
        mach = struct.unpack(endian + "H", data[18:20])[0]
        return "elf", X86_ELF.get(mach, f"machine-{mach}")
    if data[:2] == b"MZ" and len(data) > 0x40:
        pe = struct.unpack("<I", data[0x3C:0x40])[0]
        if data[pe:pe + 4] == b"PE\0\0":
            mach = struct.unpack("<H", data[pe + 4:pe + 6])[0]
            return "pe", X86_PE.get(mach, f"machine-{mach:#x}")
    return None


def cmd_fetch(a) -> int:
    import corpus
    if (why := corpus.unsafe_place(a.out)):
        print(f"refusing to store samples {why}: {a.out}", file=sys.stderr)
        return 2
    key = _key(a)
    fams = [f for f in a.families.split(",") if f]
    got = 0
    for fam in fams:
        d = os.path.join(a.out, fam)
        os.makedirs(d, exist_ok=True)
        have = {n[:-4] for n in os.listdir(d) if n.endswith(".zip")}
        seen: dict[str, dict] = {}
        for tag in FAMILIES.get(fam, [fam]):
            res = _post(key, {"query": "get_siginfo", "signature": tag, "limit": str(a.query_limit)})
            if res.get("query_status") != "ok":
                res = _post(key, {"query": "get_taginfo", "tag": tag, "limit": str(a.query_limit)})
            for s in res.get("data") or []:
                if (s.get("file_type") or "").lower() in ("elf", "exe", "dll"):
                    seen.setdefault(s["sha256_hash"], s)
        kept = len(have)
        for sha, s in seen.items():
            if kept >= a.per_family:
                break
            path = os.path.join(d, sha + ".zip")
            if sha in have:
                continue
            body = _post(key, {"query": "get_file", "sha256_hash": sha}, raw=True)
            if not body.startswith(b"PK"):
                print(f"{fam} {sha[:12]}: not a ZIP ({body[:80]!r})", file=sys.stderr)
                continue
            with open(path + ".tmp", "wb") as f:
                f.write(body)
            try:
                fa = arch(path + ".tmp")
            except Exception as e:  # noqa: BLE001 - an archive maid cannot read is skipped, not fatal
                fa = None
                print(f"{fam} {sha[:12]}: unreadable ZIP: {e}", file=sys.stderr)
            if not fa or not fa[1].startswith("x86"):
                os.remove(path + ".tmp")  # x86 only: maid's disassembler
                continue
            os.replace(path + ".tmp", path)
            os.chmod(path, NO_EXEC)
            meta = {"sha256": sha, "family": fam, "format": fa[0], "arch": fa[1],
                    "signature": s.get("signature"), "tags": s.get("tags"), "first_seen": s.get("first_seen"),
                    "file_name": s.get("file_name"), "source": "MalwareBazaar"}
            with open(os.path.join(d, sha + ".json"), "w") as f:
                json.dump(meta, f, indent=1)
            kept += 1
            got += 1
            time.sleep(1)  # be polite to the API
        print(f"{fam}: {kept} x86 samples in {d}", file=sys.stderr)
    print(f"{got} new samples", file=sys.stderr)
    return 0


def _samples(root: str):
    for fam in sorted(os.listdir(root)):
        d = os.path.join(root, fam)
        if not os.path.isdir(d):
            continue
        for n in sorted(os.listdir(d)):
            if n.endswith(".json"):
                with open(os.path.join(d, n)) as f:
                    yield json.load(f)


def cmd_list(a) -> int:
    for m in _samples(a.root):
        print(f"{m['family']:10} {m['format']} {m['arch']:7} {m['sha256'][:16]} {m.get('signature') or ''}")
    return 0


def cmd_forbid(a) -> int:
    for m in _samples(a.root):
        print(m["sha256"])
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--out", required=True)
    f.add_argument("--key-file")
    f.add_argument("--families", default="mirai,gafgyt,tsunami")
    f.add_argument("--per-family", type=int, default=15)
    f.add_argument("--query-limit", type=int, default=200, help="candidates asked for per signature")
    f.set_defaults(fn=cmd_fetch)
    for nm, fn in (("list", cmd_list), ("forbid", cmd_forbid)):
        p = sub.add_parser(nm)
        p.add_argument("root")
        p.set_defaults(fn=fn)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())

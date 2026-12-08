"""The malware benchmark: static only.

Each sample is a password-protected ZIP (as malware repositories serve them). maid reads the
sample out of the ZIP into memory (samplezip.py), dissects it like any binary, and scores the
report against what public write-ups say the family does (bench/families.json): a trait is
found when a validated claim matches its pattern. Nothing is executed; the samples stay zipped
and outside the repository.

Write-ups describe the unpacked payload. When maid says a sample is packed, the traits it
misses are expected misses: the per-sample table shows both, so a packed sample's low score is
read as "packed", not as a detection failure.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3

HERE = os.path.dirname(os.path.abspath(__file__))
FAMILIES = os.path.join(HERE, "..", "..", "bench", "families.json")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
# maid said the code is packed, or the file carries an encrypted payload for later (a loader)
PACKED = re.compile(r"suggests packed|probably packed|may hold a payload|encrypted or compressed payload|"
                    r"embedded (PE|ELF) executable|embedded encrypted or compressed payload")


def load_families(path: str | None = None) -> dict:
    with open(path or FAMILIES) as f:
        return {k: v for k, v in json.load(f).items() if not k.startswith("_")}


def family_of(name: str, families: dict) -> str | None:
    n = name.lower().replace("_", "").replace("-", "")
    for fam, spec in families.items():
        if any(a in n for a in spec.get("aliases", [fam])):
            return fam
    return None


def score(report: dict, spec: dict) -> dict:
    texts = [c["claim"] for t in report["tasks"] for c in t["claims"]]
    traits = []
    for tr in spec["traits"]:
        rx = re.compile(tr["pattern"])
        hit = next((t for t in texts if rx.search(t)), None)
        traits.append({"id": tr["id"], "what": tr["what"], "source": tr["source"], "found": hit is not None,
                       "claim": hit[:200] if hit else None})
    packed = any(PACKED.search(t) for t in texts)
    return {"traits": traits, "found": sum(t["found"] for t in traits), "total": len(traits), "packed": packed,
            "claims": len(texts)}


def rejected(db: str) -> int:
    con = sqlite3.connect(db)
    try:
        return con.execute("SELECT COUNT(*) FROM thread WHERE kind='rejected'").fetchone()[0]
    finally:
        con.close()


def markdown(rows: list[dict]) -> str:
    out = ["# maid malware benchmark (static only)", "",
           "| Sample | Family | Status | Time | Functions | Packed or loader | Traits found | Rejected claims |",
           "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        s = r.get("score") or {}
        out.append(f"| {r['sample'][:16]} | {r.get('family') or '?'} | {r['status']} | {r.get('elapsed', 0):.0f} s | "
                   f"{r.get('functions', '?')} | {s.get('packed', '?')} | {s.get('found', 0)}/{s.get('total', 0)} | "
                   f"{r.get('rejected', '?')} |")
    for r in rows:
        if not r.get("score"):
            continue
        out += ["", f"## {r['sample']}", ""]
        for t in r["score"]["traits"]:
            mark = "found" if t["found"] else "missed"
            out.append(f"- **{t['id']}** ({mark}): {t['what']} [{t['source']}]"
                       + (f"  \n  maid: {t['claim']}" if t["claim"] else ""))
    return "\n".join(out) + "\n"

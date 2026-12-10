"""The malware benchmark: static only.

Each sample is a password-protected ZIP (as malware repositories serve them). maid reads the
sample out of the ZIP into memory (samplezip.py), dissects it like any binary, and scores the
report against what public write-ups say the family does (maid/data/families.json): a trait is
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

from . import golib

HERE = os.path.dirname(os.path.abspath(__file__))
FAMILIES = os.path.join(HERE, "data", "families.json")  # package data, so `maid bench` works after pip install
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


# Task kinds whose claims are about code the sample runs (not a string table or a data dump)
CODE_KINDS = frozenset({"func", "chunk", "flow", "vm", "special", "module"})
# a disassembly line ("0x401000: xor eax, eax"), not a data.read dump ("0x4c0000: de ad be ef  |....|")
INSN_RE = re.compile(r"^(?:0x)?[0-9a-f]+: (?![0-9a-f]{2}(?: |$))[a-z]{2,}\b")
# where a cited line says it is: "0x40af99: call 0x476630 (in internal/chacha8rand.(*State).Init)",
# or a disassembly header "; function runtime.mallocgc [0x40b000, ..."
LOCATED_IN = re.compile(r"\(in ((?:[^()\s]|\([^()]*\))+)\)|^; (?:function|region) (\S+)")


def _library_claim(task: dict, claim: dict) -> bool:
    """True when a claim is about Go runtime or standard-library code (golib.py): its task is a
    library task or a function of one, or every line it cites is inside one. Every Go program
    carries that code: its runtime random generator is ChaCha8, and encoding/base64 holds the
    Base64 alphabet (the first Lumma run scored both as traits). A claim about the sample's own
    code that only names a library call (main.run calling time.Sleep) still counts."""
    if task.get("kind") == "library" or golib.is_library(task.get("name") or ""):
        return True
    quotes = [c.get("quote", "") for c in claim.get("cites", [])]
    return bool(quotes) and all(any(golib.is_library(a or b) for a, b in LOCATED_IN.findall(q)) for q in quotes)


def _qualifies(tr: dict, task: dict, claim: dict, others: list[str]) -> bool:
    """Whether a claim that matches a trait's pattern may score it. A trait with evidence "code"
    (crypto, encoding) needs more than a constant in a string or data dump: the claim comes from
    a task about the sample's code, cites at least one disassembly line, and when the trait has a
    `with` pattern, some claim of the same task shows the data being worked on (a loop, an XOR, a
    decode), so a stray constant table does not count."""
    if tr.get("evidence") != "code":
        return True
    if task.get("kind") not in CODE_KINDS:
        return False
    if not any(INSN_RE.match(c.get("quote", "")) for c in claim.get("cites", [])):
        return False
    w = tr.get("with")
    return not w or any(re.search(w, t) for t in others)


def score(report: dict, spec: dict) -> dict:
    found = [(t, c) for t in report["tasks"] for c in t["claims"] if not _library_claim(t, c)]
    texts = [c["claim"] for _, c in found]
    by_task: dict[int, list[str]] = {}
    for t, c in found:
        by_task.setdefault(id(t), []).append(c["claim"])
    traits = []
    for tr in spec["traits"]:
        rx = re.compile(tr["pattern"])
        hit = next((c["claim"] for t, c in found if rx.search(c["claim"]) and _qualifies(tr, t, c, by_task[id(t)])),
                   None)
        traits.append({"id": tr["id"], "what": tr["what"], "source": tr["source"], "found": hit is not None,
                       "claim": hit[:200] if hit else None})
    packed = any(PACKED.search(t) for t in texts)
    return {"traits": traits, "found": sum(t["found"] for t in traits), "total": len(traits), "packed": packed,
            "claims": len(texts)}


def controls(report: dict, families: dict) -> list[dict]:
    """Traits a clean program "has": every family's patterns run over a program that is not malware
    (curl, a browser helper). Each hit is a false positive of the regex scoring (B1.3)."""
    out = []
    for fam, spec in families.items():
        for t in score(report, spec)["traits"]:
            if t["found"]:
                out.append({"family": fam, "id": t["id"], "claim": t["claim"]})
    return out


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
    ctl = [r for r in rows if r.get("control")]
    if ctl:
        n = sum(len(r.get("false_traits") or []) for r in ctl)
        out += ["", "## Clean controls", "",
                f"Programs that are not malware, scored against every family's traits: {n} trait match(es), "
                "each a false positive of the pattern scoring.", ""]
        for r in ctl:
            hits = r.get("false_traits") or []
            out.append(f"- {r['sample']}: " + (", ".join(f"{h['family']}/{h['id']}" for h in hits) or "none"))
    for r in rows:
        if not r.get("score"):
            continue
        out += ["", f"## {r['sample']}", ""]
        for t in r["score"]["traits"]:
            mark = "found" if t["found"] else "missed"
            out.append(f"- **{t['id']}** ({mark}): {t['what']} [{t['source']}]"
                       + (f"  \n  maid: {t['claim']}" if t["claim"] else ""))
    return "\n".join(out) + "\n"

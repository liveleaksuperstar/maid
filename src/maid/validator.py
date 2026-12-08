"""Claim validator: the only gate between model output and the report. No model is involved.

Rules, in order (from the design doc):
 0. Shape: the claim matches the schema (kind, confidence, 1..8 cites).
 1. Exists: every cited ev ID is in the store for this binary.
 2. In range: every cited addr lies inside the record's address range.
 3. Quote matches: the quote appears in the record's text after whitespace normalisation
    (and, when the record has a line for addr, on that line).
 4. Entities grounded: every address, sub_XXXX, quoted string literal and known symbol name
    written as `name` or name@plt in the claim text appears in at least one cited record.
 5. Kind fits evidence: an identity claim needs a sig.match record or two independent code
    records; otherwise it is downgraded to hypothesis (not dropped).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .evidence import EvidenceStore

KINDS = ("identity", "behavior", "data", "relation", "hypothesis")
CONFIDENCE = ("low", "medium", "high")
INTERPRETIVE = ("behavior", "identity", "hypothesis")  # kinds that need judgement, not a direct read
CODE_TOOLS = {"disasm.range", "cfg.view", "func.decompile"}
MAX_CITES = 8

HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
SUB_RE = re.compile(r"\bsub_([0-9a-fA-F]+)\b")
STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
TICK_RE = re.compile(r"`([^`]+)`")
AT_RE = re.compile(r"\b([A-Za-z_][\w.]*@(?:plt|got|iat|stub|reloc))\b")


def norm(s: str) -> str:
    return " ".join(s.split())


@dataclass
class Verdict:
    ok: bool
    claim: dict
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class Validator:
    def __init__(self, store: EvidenceStore, known_names: set[str] | None = None):
        self.store = store
        self.known = known_names or set()

    def check(self, claim: object) -> Verdict:
        errors = self._shape(claim)
        if errors:
            return Verdict(False, claim if isinstance(claim, dict) else {}, errors)
        assert isinstance(claim, dict)
        claim = dict(claim)
        recs = []
        for i, c in enumerate(claim["cites"]):
            rec = self.store.get(c["ev"])
            if rec is None:  # rule 1
                errors.append(f"cite {i}: {c['ev']} does not exist")
                continue
            recs.append(rec)
            text = norm(rec["text"])
            quote = norm(c["quote"])
            addr = c.get("addr")
            a = int(addr, 16) if addr else None
            if a is not None and rec["lo"] is not None and rec["hi"] is not None:  # rule 2
                if not rec["lo"] <= a < rec["hi"]:
                    errors.append(f"cite {i}: addr {addr} is outside {c['ev']} range "
                                  f"[{rec['lo']:#x}, {rec['hi']:#x})")
            if quote not in text:  # rule 3
                errors.append(f"cite {i}: quote not found in {c['ev']}")
            elif a is not None:
                line = next((ln for ln in rec["text"].splitlines() if ln.startswith(f"{a:#x}:")), None)
                if line is not None and quote not in norm(line):
                    errors.append(f"cite {i}: quote is not on the line for {addr} in {c['ev']}")
        if errors:
            return Verdict(False, claim, errors)

        corpus = " ".join(norm(r["text"]) for r in recs)  # rule 4
        corpus_nums = {int(h, 16) for h in HEX_RE.findall(corpus)}
        text = claim["claim"]
        for h in HEX_RE.findall(text):
            if int(h, 16) not in corpus_nums:
                errors.append(f"address {h} in claim text is not in the cited evidence")
        for s in SUB_RE.findall(text):
            if int(s, 16) not in corpus_nums and f"sub_{s}" not in corpus:
                errors.append(f"function sub_{s} in claim text is not in the cited evidence")
        for lit in STR_RE.findall(text):
            if norm(lit) and norm(lit) not in corpus:
                errors.append(f'string "{lit}" in claim text is not in the cited evidence')
        for name in set(TICK_RE.findall(text)) | set(AT_RE.findall(text)):
            if name not in corpus:
                errors.append(f"name {name} in claim text is not in the cited evidence")
        if errors:
            return Verdict(False, claim, errors)

        notes = []
        if claim["kind"] == "identity":  # rule 5
            sig = any(r["tool"] == "sig.match" for r in recs)
            code = {r["ev_id"] for r in recs if r["tool"] in CODE_TOOLS}
            if not sig and len(code) < 2:
                claim["kind"] = "hypothesis"
                notes.append("identity claim downgraded to hypothesis: needs sig.match or two code records")
        return Verdict(True, claim, [], notes)

    @staticmethod
    def _shape(claim: object) -> list[str]:
        if not isinstance(claim, dict):
            return ["claim must be an object"]
        e = []
        text = claim.get("claim")
        if not isinstance(text, str) or not text.strip() or len(text) > 400:
            e.append("claim text must be 1..400 characters")
        if claim.get("kind") not in KINDS:
            e.append(f"kind must be one of {KINDS}")
        if claim.get("confidence", "medium") not in CONFIDENCE:
            e.append(f"confidence must be one of {CONFIDENCE}")
        cites = claim.get("cites")
        if not isinstance(cites, list) or not 1 <= len(cites) <= MAX_CITES:
            e.append(f"cites must have 1..{MAX_CITES} entries")
            return e
        for i, c in enumerate(cites):
            if not isinstance(c, dict) or not isinstance(c.get("ev"), str):
                e.append(f"cite {i}: needs an ev ID")
                continue
            q = c.get("quote")
            if not isinstance(q, str) or len(norm(q)) < 3 or len(q) > 300:
                e.append(f"cite {i}: quote must be 3..300 characters")
            addr = c.get("addr")
            if addr is not None and (not isinstance(addr, str) or not re.fullmatch(r"0x[0-9a-fA-F]{1,16}", addr)):
                e.append(f"cite {i}: addr must be a hex string like 0x401000")
        return e

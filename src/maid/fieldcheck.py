"""Score structure-field claims against DWARF debug information (an answer key, not a run input).

For every function claim "X treats rdi as a pointer to a structure: it reads offsets ..." (or
"its stack argument N"), the parameter is looked up in the -g build's DWARF, followed through
pointer, const and typedef to its structure, and each claimed offset is checked against the
structure's layout: it must be the start of a member (nested members included) or fall inside
an array member. Only x86-64 SysV integer registers and i386 stack slots are mapped.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from elftools.elf.elffile import ELFFile

CLAIM_RE = re.compile(r"treats (rdi|rsi|rdx|rcx|r8|r9|its stack argument (\d+)) as a pointer to a structure"
                      r"(?: or array)?: it (.*)\.$")
ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
FLOAT_TYPES = ("float", "double", "long double", "_Float128", "__float128")


@dataclass
class FieldScore:
    claims: int = 0
    scored: int = 0  # claims whose parameter is a pointer to a structure in the DWARF
    offsets: int = 0
    correct: int = 0
    not_a_struct: int = 0  # the parameter is not a structure pointer (an array, a char *, ...)
    wrong: list[str] = field(default_factory=list)

    @property
    def precision(self) -> float | None:
        return self.correct / self.offsets if self.offsets else None


def _strip(die):
    """Follow typedef / const / volatile to the underlying type DIE."""
    seen = 0
    while die is not None and die.tag in ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type",
                                          "DW_TAG_restrict_type") and seen < 32:
        die = die.get_DIE_from_attribute("DW_AT_type") if "DW_AT_type" in die.attributes else None
        seen += 1
    return die


def _layout(struct, base: int = 0, depth: int = 0) -> tuple[set[int], list[tuple[int, int, int]]]:
    """(member start offsets, array spans (start, end, element size)) of a structure."""
    starts: set[int] = set()
    spans: list[tuple[int, int, int]] = []
    if depth > 8:
        return starts, spans
    for m in struct.iter_children():
        if m.tag != "DW_TAG_member" or "DW_AT_data_member_location" not in m.attributes:
            continue
        loc = m.attributes["DW_AT_data_member_location"].value
        if not isinstance(loc, int):
            continue
        off = base + loc
        starts.add(off)
        t = _strip(m.get_DIE_from_attribute("DW_AT_type")) if "DW_AT_type" in m.attributes else None
        if t is None:
            continue
        if t.tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_class_type"):
            s, sp = _layout(t, off, depth + 1)
            starts |= s
            spans += sp
        elif t.tag == "DW_TAG_array_type" and "DW_AT_type" in t.attributes:
            elem = _strip(t.get_DIE_from_attribute("DW_AT_type"))
            esize = elem.attributes["DW_AT_byte_size"].value if elem is not None and "DW_AT_byte_size" in elem.attributes else 1
            total = 0
            for sub in t.iter_children():
                if sub.tag == "DW_TAG_subrange_type":
                    n = sub.attributes.get("DW_AT_count") or sub.attributes.get("DW_AT_upper_bound")
                    if n is not None and isinstance(n.value, int):
                        total = (n.value + (1 if sub.attributes.get("DW_AT_upper_bound") is n else 0)) * esize
            if total:
                if elem is not None and elem.tag in ("DW_TAG_structure_type", "DW_TAG_union_type"):
                    inner, _ = _layout(elem, 0, depth + 1)  # an array of structures: every element's members
                    starts |= {off + i * esize + x for i in range(min(total // esize, 64)) for x in inner}
                else:
                    spans.append((off, off + total, esize))
    return starts, spans


def _params(path: str) -> dict[int, list]:
    """Function entry address -> its formal parameter DIEs, in order."""
    out: dict[int, list] = {}
    with open(path, "rb") as f:
        elf = ELFFile(f)
        if not elf.has_dwarf_info():
            return out
        dwarf = elf.get_dwarf_info()
        for cu in dwarf.iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag != "DW_TAG_subprogram" or "DW_AT_low_pc" not in die.attributes:
                    continue
                params = [c for c in die.iter_children() if c.tag == "DW_TAG_formal_parameter"]
                ret = _strip(die.get_DIE_from_attribute("DW_AT_type")) if "DW_AT_type" in die.attributes else None
                if ret is not None and ret.tag in ("DW_TAG_structure_type", "DW_TAG_union_type") \
                        and ret.attributes.get("DW_AT_byte_size") and ret.attributes["DW_AT_byte_size"].value > 16:
                    params = [None] + params  # returned in memory: the hidden result pointer comes first
                out[die.attributes["DW_AT_low_pc"].value] = params
        # keep the DIEs usable after the file closes: pyelftools reads lazily, so resolve now
        resolved = {}
        for lo, params in out.items():
            resolved[lo] = [_resolve(p) if p is not None else {"type": "sret", "name": None, "struct": None}
                            for p in params]
        return resolved


def _resolve(param):
    t = _strip(param.get_DIE_from_attribute("DW_AT_type")) if "DW_AT_type" in param.attributes else None
    info = {"type": t.tag if t is not None else None, "name": None, "struct": None}
    if t is not None and "DW_AT_name" in t.attributes:
        info["name"] = t.attributes["DW_AT_name"].value.decode(errors="replace")
    if t is not None and t.tag == "DW_TAG_pointer_type" and "DW_AT_type" in t.attributes:
        pointee = _strip(t.get_DIE_from_attribute("DW_AT_type"))
        if pointee is not None and pointee.tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_class_type"):
            info["struct"] = _layout(pointee)
    return info


def score_fields(debug_binary: str, tasks: list[dict], bits: int) -> FieldScore:
    params = _params(debug_binary)
    sc = FieldScore()
    for t in tasks:
        if t.get("kind") != "func" or t.get("lo") is None:
            continue
        for c in t.get("claims", []):
            m = CLAIM_RE.search(c["claim"])
            if not m:
                continue
            sc.claims += 1
            plist = params.get(t["lo"])
            if plist is None:
                continue
            if m[2]:  # i386 stack argument N
                k = int(m[2]) - 1
                p = plist[k] if bits == 32 and k < len(plist) else None
            else:
                ints = [p for p in plist if p["name"] not in FLOAT_TYPES]
                k = ARG_REGS.index(m[1])
                p = ints[k] if bits == 64 and k < len(ints) else None
            if p is None:
                continue
            if p["struct"] is None:
                sc.not_a_struct += 1
                continue
            sc.scored += 1
            starts, spans = p["struct"]
            for o in re.findall(r"\b(0x[0-9a-f]+|\d+)\b", m[3]):
                off = int(o, 0)
                sc.offsets += 1
                if off in starts or any(a <= off < b and (off - a) % e == 0 for a, b, e in spans):
                    sc.correct += 1
                else:
                    sc.wrong.append(f"{t.get('name')}: offset {o} ({c['claim']})")
    return sc

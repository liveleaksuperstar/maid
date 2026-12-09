"""Decompiler output as evidence: maid reads a JSON export, it never runs the decompiler itself.

`integrations/ghidra/maid_export_decompiled.py` writes the file from Ghidra (headless or GUI):

    {"tool": "Ghidra 11.0.3", "sha256": "...", "functions": [{"rva": "0x1149", "name": "FUN_00101149",
     "c": "undefined8 FUN_00101149(int param_1) { ... }"}, ...]}

Addresses are RVAs (offsets from the image base) because Ghidra rebases position-independent
images (ELF PIE starts at 0x100000 there); maid adds its own image base. Each function that
matches one in maid's inventory becomes a `func.decompile` record over that function's range,
so a claim can quote the C and the validator checks the quote like any other.
"""

from __future__ import annotations

import json

from .binary import Binary
from .evidence import EvidenceStore
from .inventory import function_starting

MAX_C = 12000
MAX_FILE = 64 * 1024 * 1024


class DecompiledError(Exception):
    pass


def import_file(store: EvidenceStore, binary: Binary, path: str) -> int:
    """Store each decompiled function as evidence. Returns how many matched maid's functions."""
    with open(path, "rb") as fh:
        raw = fh.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise DecompiledError("decompiled export is larger than 64 MiB")
    try:
        doc = json.loads(raw)
    except ValueError as e:
        raise DecompiledError(f"not JSON: {e}") from e
    if not isinstance(doc, dict) or not isinstance(doc.get("functions"), list):
        raise DecompiledError("expected an object with a functions list")
    if not doc["functions"]:  # a failed decompiler run that still wrote a file: never analyse nothing
        raise DecompiledError("the export lists no functions: the decompiler run probably failed")
    sha = str(doc.get("sha256") or "").lower()
    if sha and sha != binary.sha256:
        raise DecompiledError("the export is for a different file (sha256 mismatch)")
    if binary.image_base is None:
        raise DecompiledError("this file type has no image base to map RVAs (object files are not supported)")
    tool = str(doc.get("tool") or "decompiler")[:64]
    n = 0
    for f in doc["functions"]:
        if not isinstance(f, dict) or not isinstance(f.get("c"), str):
            continue
        try:
            rva = int(str(f.get("rva")), 16)
        except ValueError:
            continue
        item = function_starting(binary, binary.image_base + rva)
        if item is None:
            continue
        c = f["c"]
        if len(c) > MAX_C:
            c = c[:MAX_C] + "\n/* ... truncated by maid */"
        text = f"; decompiled {item.name} [{item.lo:#x}, {item.hi:#x}) by {tool}\n{c}"
        store.put("func.decompile", tool, {"addr": f"{item.lo:#x}"}, text,
                  {"name": str(f.get("name") or "")[:128]}, item.lo, item.hi)
        n += 1
    if n == 0:
        raise DecompiledError("no exported function matches a function of this file: wrong file or image base")
    return n


def find(store: EvidenceStore, lo: int) -> str | None:
    row = store.con.execute(
        "SELECT ev_id FROM evidence WHERE sha=? AND tool='func.decompile' AND lo=? ORDER BY created LIMIT 1",
        (store.sha, store_lo(lo))).fetchone()
    return row["ev_id"] if row else None


def store_lo(lo: int) -> int:
    from .db import to_db

    return to_db(lo)

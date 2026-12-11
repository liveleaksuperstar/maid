"""Compiler and C-runtime start-up stubs, recognised from what they reference.

gcc/glibc executables carry the same handful of helpers (_start, _init, register_tm_clones, ...).
They are named here by rule so model time goes to the program's own code. Matches are claimed as
hypotheses citing the line that gave them away; stubs past MAX_STUB bytes are left to the model,
since a real stub is tiny and a large function that references these names is doing more.
"""

from __future__ import annotations

import re

MAX_STUB = 0x60

# (marker name in a disassembly annotation, runtime function, what it does)
MARKERS: tuple[tuple[str, str, str], ...] = (
    ("__libc_start_main", "_start", "the C runtime entry point, which hands main to __libc_start_main"),
    ("_ITM_deregisterTMCloneTable", "deregister_tm_clones", "a gcc transactional-memory clone table stub"),
    ("_ITM_registerTMCloneTable", "register_tm_clones", "a gcc transactional-memory clone table stub"),
    ("__cxa_finalize", "__do_global_dtors_aux", "the gcc stub that runs global destructors at exit"),
    ("__gmon_start__", "_init", "the ELF .init stub that starts gprof profiling when linked in"),
)

_REF = re.compile(r"<(?:sub_[0-9a-f]+|[^<>@]+)>")


# Two gcc stubs reference nothing by name, so they are known by their exact shape. Models wrote
# stories about them ("a constructor for a global object", "ensures the relocation order") on every
# program of the combo and held-out banks where they were left to the model.
SHAPES: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (("jmp sub",), "frame_dummy",
     "the gcc start-up stub registered in .init_array; it only jumps on to register_tm_clones"),
    (("sub rsp, 8", "add rsp, 8", "ret"), "_fini", "the ELF .fini stub: an empty frame, run when the program exits"),
)
_PAD = ("endbr64", "endbr32", "nop", "int3", "xchg ax, ax", "data16")
_INSN = re.compile(r"^0x[0-9a-f]+: ([^;]*?)\s*(?:;.*)?$")


def _shape(text: str) -> tuple[list[str], list[str]]:
    """The instructions of a stub without padding, with a direct jump to a function written "jmp sub",
    and the lines they come from."""
    ops, lines = [], []
    for line in text.splitlines():
        m = _INSN.match(line)
        if not m or m.group(1).startswith(_PAD):
            continue
        op = m.group(1).strip()
        if re.fullmatch(r"jmp (?:short )?0x[0-9a-f]+", op) and "<sub_" in line:
            op = "jmp sub"
        ops.append(op)
        lines.append(line)
    return ops, lines


def match(text: str, size: int) -> tuple[str, str, str] | None:
    """(runtime name, description, the disassembly line that shows it) for a small stub."""
    if size > MAX_STUB:
        return None
    for marker, name, desc in MARKERS:
        for line in text.splitlines():
            if f"<{marker}@" in line or f"<{marker}>" in line:
                return name, desc, line
    if size <= 0x20:
        ops, lines = _shape(text)
        for shape, name, desc in SHAPES:
            if tuple(ops) == shape:
                return name, desc, lines[0]
    return None


def main_from_start(text: str) -> tuple[str, str] | None:
    """In _start, the function reference loaded just before the __libc_start_main call is main.
    Returns (function name, the line that loads it)."""
    last = None
    for line in text.splitlines():
        if "__libc_start_main" in line:
            return last
        m = re.search(r"<(sub_[0-9a-f]+|[A-Za-z_][\w.]*)>", line)
        if m and "@" not in m.group(0) and not line.startswith(";") and ("lea " in line or "push " in line
                                                                          or "mov " in line):
            last = (m.group(1), line)
    return None

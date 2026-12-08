"""Import and symbol names: one place that turns a spelled variant into the API it stands for.

Toolchains and platforms spell the same API several ways: glibc fortified builds call
`__strcpy_chk`, `__isoc99_sscanf` or `fopen64`; stdio has `_unlocked` twins; Windows exports
`CreateProcessA` and `CreateProcessW`; the MSVC CRT adds `_s` and leading underscores; 32-bit
stdcall decorates `_Sleep@4`; ELF versions `socket@GLIBC_2.2.5`; import thunks are `__imp_X`.
Rule tables (flow sources and sinks, capabilities, anti-analysis, specialists) list the plain
name once, and `lookup` finds it for any of these spellings.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

_PREFIX = re.compile(r"^(?:__imp_|_imp__|__isoc99_|__isoc23_)")
_SUFFIXES = ("_unlocked", "_chk", "_s", "64")


def strip_decoration(name: str) -> str:
    """socket@GLIBC_2.2.5 -> socket, _Sleep@4 -> Sleep, __imp_X -> X, kernel32!X -> X."""
    n = name.strip().strip("`")
    n = n.rsplit("!", 1)[-1]
    n = n.split("@", 1)[0]
    n = _PREFIX.sub("", n)
    return n.lstrip("_")


def candidates(name: str) -> list[str]:
    """Spellings to try, most specific first: the name, then with each variant suffix removed,
    then without a trailing A/W (or ExA/ExW kept as Ex)."""
    n = strip_decoration(name)
    out = [n]
    changed = True
    cur = n
    while changed:
        changed = False
        for s in _SUFFIXES:
            if len(cur) > len(s) + 1 and cur.endswith(s):
                cur = cur[: -len(s)].rstrip("_")
                out.append(cur)
                changed = True
                break
    for c in list(out):
        if len(c) > 2 and c[-1] in "AW" and (c[-2].islower() or c[-2].isdigit() or c.endswith(("ExA", "ExW"))):
            out.append(c[:-1])
    seen: list[str] = []
    for c in out:
        if c and c not in seen:
            seen.append(c)
    return seen


def lookup(name: str | None, table: Mapping | set | frozenset | tuple, *, fold: bool = False) -> str | None:
    """The key of `table` that `name` is a spelling of, or None. With fold, compare case-insensitively."""
    if not name:
        return None
    if fold:
        low = {str(k).lower(): k for k in table}
        for c in candidates(name):
            if c.lower() in low:
                return low[c.lower()]
        return None
    for c in candidates(name):
        if c in table:
            return c
    return None


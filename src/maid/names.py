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



# ---------------------------------------------------------------- names read from the sample
# Symbol, section, import and export names are written by the sample's author. They are rendered
# into evidence text, and evidence lines are what claims are validated against, so a name that
# contains a line break or the evidence grammar's own delimiters could forge a line of "tool
# output" (docs/REVIEW.md S1). Every loader's names pass through safe_name once, at load time.

MAX_NAME = 200
_LINE_BREAKS = {"\x85", " ", " "}  # str.splitlines() breaks on these too
_DELIMS = {"<": "\\x3c", ">": "\\x3e", '"': "\\x22", "`": "\\x60", ";": "\\x3b"}
# Forms only maid itself produces: an import stub or slot, a placeholder name, a reloc note.
_MAID_FORM = re.compile(r"@(?:plt|iat|got|stub|reloc)\b|\b(?:sub|data|loc)_[0-9a-fA-F]+\b|^sig:|^sym:")


def _esc(ch: str) -> str:
    o = ord(ch)
    return f"\\x{o:02x}" if o < 0x100 else f"\\u{o:04x}"


def safe_name(name: str | bytes | None, *, symbol: bool = False) -> str:
    """A name from the file made safe to render as evidence: control characters, line separators
    and the delimiters `< > " ` ;` escaped as \\xNN, the length capped. With symbol=True (a name the
    file defines, not one maid derived from an import) a name that imitates maid's own annotations
    (`x@plt`, `sub_401000`) is prefixed `sym:` so that only maid can produce those forms."""
    if name is None:
        return ""
    if isinstance(name, bytes):
        name = name.decode("utf-8", "backslashreplace")
    out = []
    for ch in name:
        o = ord(ch)
        if o < 0x20 or 0x7F <= o < 0xA0 or ch in _LINE_BREAKS or 0xD800 <= o < 0xE000:
            out.append(_esc(ch))
        elif ch in _DELIMS:
            out.append(_DELIMS[ch])
        else:
            out.append(ch)
    s = "".join(out)
    if len(s) > MAX_NAME:
        s = s[:MAX_NAME - 3] + "..."
    if symbol and _MAID_FORM.search(s):
        s = "sym:" + re.sub(r"@(?=(?:plt|iat|got|stub|reloc)\b)", r"\\x40", s)
    return s


def safe_text(text: str) -> str:
    """Evidence text whose only line break is \\n: other characters that str.splitlines() treats as a
    break (\\r, \\v, \\f, \\x1c-\\x1e, \\x85, U+2028, U+2029) are escaped, so a record's lines are
    exactly the lines its tool wrote."""
    if not any(c in text for c in _SPLITTERS):
        return text
    return "".join(_esc(c) if c in _SPLITTERS else c for c in text)


_SPLITTERS = frozenset("\r\x0b\x0c\x1c\x1d\x1e") | _LINE_BREAKS


# Algorithm names a claim may state; a claim that swaps one for another states a different fact.
ALGORITHMS = ("AES", "RC4", "ChaCha20", "Salsa20", "XTEA", "TEA", "Blowfish", "DES", "SHA-256", "SHA-1", "MD5",
              "CRC-32", "djb2", "sdbm", "FNV-1a", "MurmurHash3", "Base64", "SipHash", "Adler-32")

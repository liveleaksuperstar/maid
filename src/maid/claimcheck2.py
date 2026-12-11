"""More claim shapes for claimcheck.Checker: what a call receives, what a function returns when it
returns nothing, what is at a "string" address, and which strings a compare call is given.

Each shape refutes only on a fact the code fixes for every path and call site it reads, and answers
"unknown" otherwise; the rule is the same as claimcheck.py's: a true claim must never be refuted.

- callarg:  "calls sub_X with the second argument set to 1", "passing rdi as the first argument",
            "with the address 0x2120 and the result of sub_14a0 as arguments", "with a format string
            at 0x2120": the argument a call site receives, against a constant, the caller's own input
            register, or the value another call returned;
- void:     "returns the modified buffer", "returns 0 if rsi is 0": a path that reaches `ret` without
            writing rax returns nothing, so a value claimed for it is wrong;
- string:   "the string literal at 0x22c8": the bytes there, in a read-only section, are a C string
            or are not; a quoted string said to be there is compared with them;
- cmpstr:   "uses strncmp to compare the input against "set" (length 3)": the strings the compare
            calls of that function are given, and their length argument;
- callcount, length, loopbound, allocverb, arith: how many times a call runs on each path, the length a
            library call gets, a loop's bound among the function's immediates, "allocates via operator
            delete", one operation on two named inputs against the return value (docs/ACCURACY.md).
"""

from __future__ import annotations

import re

from . import symex as sx
from .symex import S

NUM = r"(-?0x[0-9a-fA-F]+|-?\d[\d,]*)"
ORDS = {"first": 0, "1st": 0, "second": 1, "2nd": 1, "third": 2, "3rd": 2, "fourth": 3, "4th": 3,
        "fifth": 4, "5th": 4, "sixth": 5, "6th": 5}
ORD = r"(first|second|third|fourth|fifth|sixth|1st|2nd|3rd|4th|5th|6th)"
CALLEE = r"\b(?:calls?|calling|invokes?|invoking|call\s+to)\s+(sub_[0-9a-fA-F]+|[A-Za-z_][\w]*?)(?:@plt|@got)?\b"
REGS64 = r"(rdi|rsi|rdx|rcx|r8|r9|edi|esi|edx|ecx|r8d|r9d)"
_REGFAM = {"edi": "rdi", "esi": "rsi", "edx": "rdx", "ecx": "rcx", "r8d": "r8", "r9d": "r9"}
# a value as a claim names it: a number, the caller's input register, or another call's result
VALUE = (r"(?:the\s+(?:value|constant|address|immediate)\s+|(?:a|the)\s+(?:size|length|count|flag|mode)\s+of\s+)?"
         + NUM + r"(?![\w.])"
         r"|(?:the\s+)?(?:(?:caller's|original|input|incoming|same)\s+)?(?:\w+\s+){0,2}?\(?" + REGS64 + r"\)?(?![\w\[+])"
         r"|the\s+(?:result|return\s+value|output)\s+of\s+(sub_[0-9a-fA-F]+|[A-Za-z_]\w*?)(?:@plt)?\b")
FMT_ARG = {"printf": 0, "fprintf": 1, "sprintf": 1, "dprintf": 1, "snprintf": 2, "vprintf": 0, "wprintf": 0,
           "__printf_chk": 1, "__fprintf_chk": 2, "__sprintf_chk": 3, "puts": 0, "scanf": 0, "sscanf": 1,
           "__isoc99_scanf": 0, "__isoc99_sscanf": 1, "fscanf": 1, "__isoc99_fscanf": 1}
CMP_LEN = {"strncmp": 2, "memcmp": 2, "strncasecmp": 2, "bcmp": 2, "wcsncmp": 2, "_strnicmp": 2}
HEXRE = re.compile(r"0x[0-9a-fA-F]+")
FP_RET = re.compile(r"\b(?:xmm0|ymm0|zmm0|st0|st\(0\))\b|\bf(?:ld|ild|stp?)\b", re.IGNORECASE)
RET_WORD = re.compile(r"\breturn(?:s|ing)\s+(?:the\s+|a\s+|an\s+|its\s+)(?:[\w-]+\s+){0,3}?"
                      r"(result|value|sum|total|count|pointer|address|buffer|length|size|number|hash|checksum|index|"
                      r"byte|status|code|flag|string|key|handle|offset|difference|product|accumulator)s?\b", re.IGNORECASE)


def _base(name: str) -> str:
    return (name or "").split("@")[0].lstrip("_") if name else ""


def _same(n1: str | None, want: str) -> bool:
    w = want.lower()
    if w.startswith("sub_"):
        return False
    return _base(n1 or "").lower() == w.lstrip("_") or (n1 or "").split("@")[0].lower() == w


def _cstr(b, addr: int, n: int = 256) -> tuple[str | None, str]:
    """(text, why): the C string at addr in a read-only, file-backed section; text None when the bytes
    there are not one (why says how), or when the section is writable (why is "")."""
    sec = b.section_for(addr)
    if sec is None or sec.exec or sec.nobits or "W" in (sec.flags or "").upper():
        return None, ""
    try:
        raw = b.read(addr, n)
    except Exception:
        return None, ""
    if not raw:
        return None, ""
    if len(raw) > 1 and raw[1] == 0 and 32 <= raw[0] < 127:  # UTF-16 text is still a string
        try:
            t = raw.decode("utf-16-le").split("\0")[0]
            return t, "utf-16"
        except UnicodeDecodeError:
            return None, ""
    end = raw.find(b"\0")
    if end == 0:
        return None, ""  # an empty string is a string; the claim may still be right
    if end < 0:
        return None, ""  # longer than read: leave it
    body = raw[:end]
    try:
        t = body.decode("utf-8")
    except UnicodeDecodeError:
        return False, f"bytes {raw[:8].hex(' ')} are not text"  # type: ignore[return-value]
    bad = [ch for ch in t if ord(ch) < 32 and ch not in "\t\n\r\x1b\x0b\x0c"]
    if bad:
        return False, f"bytes {raw[:min(8, end + 1)].hex(' ')} are not text"  # type: ignore[return-value]
    return t, "utf-8"


def _unescape(s: str) -> str:
    return s.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r").replace('\\"', '"').replace("\\\\", "\\")


class MoreShapes:
    """Mixed into claimcheck.Checker."""

    # ------------------------------------------------------------------ callarg
    def _call_sites(self, f, callee: str):
        want = callee.lower()
        tgt = int(want[4:], 16) if want.startswith("sub_") else None
        out = []
        for c in self.calls([f]):
            if (tgt is not None and c.target == tgt) or _same(c.name, callee):
                out.append(c)
        return out

    def _match_value(self, c, k: int, val: tuple, f) -> str | None:
        """'held', 'refuted' or None for argument k of call c against the value a claim names."""
        if k >= len(c.args):
            return None
        a = c.args[k]
        if a.opaque:
            return None
        kind, v = val
        a64, a32 = a.const, sx.trunc(a, 32).const
        if kind == "num":
            if a64 is not None or a32 is not None:
                ok = (a64 is not None and a64 == v % (1 << 64)) or (a32 is not None and a32 == v % (1 << 32))
                return "held" if ok else "refuted"
            if a.op == "s" or (a.op == "trunc" and a.a[0].op == "s"):
                return "refuted"  # an input register or a call's result as it arrived: not that constant
            return None
        if kind == "reg":
            r0 = S(v + "0")
            if a == r0 or sx.trunc(a, 32) == sx.trunc(r0, 32) or a == sx.ext("zext", sx.trunc(r0, 32), 64) \
                    or a == sx.ext("sext", sx.trunc(r0, 32), 64):
                return "held"
            if a64 is not None:
                return "refuted"  # a constant is not the caller's input register
            return None
        if kind == "ret":
            sites = [s.site for s in self._call_sites(f, v)]
            if not sites:
                return None
            if any(a.has(S(f"ret@{s:#x}")) for s in sites):
                return "held"
            syms = a.syms()
            if any(n.startswith("?") for n in syms):
                return None
            return "refuted"
        return None

    def _value(self, m: re.Match, gnum: int, greg: int, gret: int, f) -> tuple | None:
        if m.group(gnum):
            try:
                s = m.group(gnum).replace(",", "")
                v = int(s, 16) if s.lower().lstrip("-").startswith("0x") else int(s)
                if s.startswith("-") and s.lower().startswith("-0x"):
                    v = -int(s[1:], 16)
            except ValueError:
                return None
            return ("num", v)
        if m.group(greg):
            r = m.group(greg).lower()
            fm = _REGFAM.get(r, r)
            return ("reg", fm)
        if m.group(gret):
            return ("ret", m.group(gret))
        return None

    def _callarg(self, text: str, task: dict) -> list:
        from .claimcheck import Fact
        if self.b.bitness != 64:
            return []
        out = []
        win = sx.win64(self.b)
        for sent in re.finditer(r"[^.;]+", text):
            s0 = sent.start()
            st = sent.group(0)
            cm = list(re.finditer(CALLEE, st, re.IGNORECASE))
            if not cm:
                continue
            items = []  # (index, value-match, span, how)
            for m in re.finditer(r"\b(?:passing|passes|pass|with|using|and)\s+(?:" + VALUE + r")\s+(?:again\s+|also\s+)?(?:passed\s+|given\s+)?as\s+(?:the\s+|its\s+)?"
                                 + ORD + r"\s+(?:argument|parameter|arg)\b", st, re.IGNORECASE):
                items.append((ORDS[m.group(4).lower()], m, 1, 2, 3))
            for m in re.finditer(r"\b(?:with|and|where)\s+(?:the\s+|its\s+)?" + ORD + r"\s+(?:argument|parameter|arg)"
                                 r"\s+(?:set\s+to|as|being|equal\s+to|=|of|is)\s+(?:" + VALUE + r")", st, re.IGNORECASE):
                items.append((ORDS[m.group(1).lower()], m, 2, 3, 4))
            fmt = re.search(r"\b(?:a\s+|the\s+)?(?:format(?:\s+string)?|string)\s+(?:at\s+|from\s+)?(?:address\s+)?"
                            r"(0x[0-9a-fA-F]+)\b", st, re.IGNORECASE)
            pair = re.search(r"\bwith\s+(?:" + VALUE + r")\s+and\s+(?:" + VALUE + r")\s+as\s+(?:its\s+|the\s+)?"
                             r"arguments\b", st, re.IGNORECASE)
            for k, m, g1, g2, g3 in items:
                self._one_arg(out, Fact, st, s0, cm, m.start(), k, m, (g1, g2, g3), m.span(), task, text)
            if pair:
                self._one_arg(out, Fact, st, s0, cm, pair.start(), 0, pair, (1, 2, 3), pair.span(), task, text)
                self._one_arg(out, Fact, st, s0, cm, pair.start(), 1, pair, (4, 5, 6), pair.span(), task, text)
            if fmt and not win:
                callee = self._callee_before(cm, fmt.start())
                key = (callee or "").split("@")[0]
                key = key if key in FMT_ARG else key.lstrip("_")
                if callee and key in FMT_ARG:
                    k = FMT_ARG[key]
                    fake = re.match(r"(0x[0-9a-fA-F]+)()()", fmt.group(1))
                    self._one_arg(out, Fact, st, s0, cm, fmt.start(), k, fake, (1, 2, 3), fmt.span(), task, text)
                    after = re.search(r"\b(?:with|and|passing)\s+(?:" + VALUE + r")\s+as\s+(?:the|its)\s+(?:only\s+)?"
                                      r"argument\b", st[fmt.end():], re.IGNORECASE)
                    if after:
                        sp = (fmt.end() + after.start(), fmt.end() + after.end())
                        self._one_arg(out, Fact, st, s0, cm, fmt.start(), k + 1, after, (1, 2, 3), sp, task, text)
        return out

    @staticmethod
    def _callee_before(cm, pos: int) -> str | None:
        before = [m for m in cm if m.start() < pos]
        return before[-1].group(1) if before else None

    def _one_arg(self, out, Fact, st, s0, cm, pos, k, m, groups, span, task, text):
        callee = self._callee_before(cm, pos)
        if not callee or callee.lower() in ("a", "an", "the", "it", "itself", "function", "functions"):
            return
        cmatch = [c for c in cm if c.start() < pos][-1]
        f = self.clause_func(task, text, s0 + cmatch.start())  # the caller: the last function named before "calls"
        if f is None:
            return
        val = self._value(m, *groups, f)
        if val is None:
            return
        if val[0] == "reg":
            # the caller's own input register: only an argument register names an input
            regs = sx.WIN64_ARGS if sx.win64(self.b) else sx.SYSV_ARGS
            if val[1] not in regs:
                return
        sites = self._call_sites(f, callee)
        if not sites:
            return
        if sx.win64(self.b) and k >= 4:
            return
        res = [self._match_value(c, k, val, f) for c in sites]
        shown = "; ".join(f"{c.name or hex(c.target or 0)} at {c.site:#x} gets {sx.show(c.args[k])}" for c in sites[:3]
                          if k < len(c.args))
        says = st[span[0]:span[1]].strip()
        sp = (s0 + span[0], s0 + span[1])
        if all(r == "held" for r in res):
            out.append(Fact("callarg", "held", says, f"argument {k + 1}: {shown}", [c.site for c in sites], sp))
        elif all(r == "refuted" for r in res):
            out.append(Fact("callarg", "refuted", says, f"argument {k + 1}: {shown}", [c.site for c in sites], sp))

    # ------------------------------------------------------------------ void
    def _untouched_paths(self, f):
        """Complete paths through f that reach `ret` without writing rax; None if f ends in a tail call."""
        if self.b.bitness != 64 or self.b.go_library:
            return None  # Go's ABI0 returns results on the stack, not in rax
        if any(FP_RET.search(i.text) for i in self.b.decode(f.lo, f.hi)):
            return None  # a float or double comes back in xmm0 (x87: st0), which leaves rax untouched
        paths = self.paths(f)
        if not paths or any(p.end == "tail" for p in paths):
            return None
        r0 = S("rax0")
        return [p for p in paths if p.end == "ret" and p.ret is not None
                and (p.ret == r0 or sx.trunc(p.ret, 32) == sx.trunc(r0, 32))]

    def _void(self, text: str, task: dict) -> list:
        from .claimcheck import Fact
        out = []
        for m in RET_WORD.finditer(text):
            pre = text[max(0, text.rfind(".", 0, m.start()) + 1):m.start()]
            last = list(re.finditer(r"\bsub_[0-9a-fA-F]+\b", pre))
            tail = pre[last[-1].end():] if last else pre
            if "@plt" in tail or re.search(r"\b(?:which|that|whose|it|this|callee)\b", tail, re.IGNORECASE) and not last:
                continue  # the verb may belong to an import or another subject
            f = self.clause_func(task, text, m.start())
            if f is None:
                continue
            un = self._untouched_paths(f)
            if not un:
                continue
            # A function that returns a value writes eax on every path to ret (Go and float returns are
            # excluded above); one path that does not means the function is void, whatever the other
            # paths leave in rax (decode's loop leaves the end pointer there).
            out.append(Fact("void", "refuted", m.group(0), f"a path through {f.name} reaches ret at "
                            f"{un[0].addr:#x} without writing eax or rax: it returns no value",
                            [p.addr for p in un][:4], m.span()))
        return out

    # ------------------------------------------------------------------ string at an address
    STR_AT = re.compile(r"\bstring(?:\s+literal)?\s*(?:[\"'“]([^\"'”]{1,80})[\"'”]\s*)?(?:\(|,)?\s*(?:at|located\s+at|"
                        r"stored\s+at|from)\s+(?:address\s+)?(0x[0-9a-fA-F]+)\b"
                        r"|[\"'“]([^\"'”]{1,80})[\"'”]\s*(?:\(|,)?\s*(?:at|located\s+at|stored\s+at)\s+(?:address\s+)?"
                        r"(0x[0-9a-fA-F]+)\b", re.IGNORECASE)

    def _string(self, text: str, task: dict) -> list:
        from .claimcheck import Fact
        out = []
        for m in self.STR_AT.finditer(text):
            quoted = m.group(1) or m.group(3)
            addr = int(m.group(2) or m.group(4), 16)
            t, why = _cstr(self.b, addr)
            if t is None:
                continue
            if t is False:
                if quoted is not None:
                    raw = self.b.read(addr, len(quoted.encode("utf-8", "replace")) + 1)
                    if raw.startswith(_unescape(quoted).encode("utf-8", "replace")):
                        continue  # the bytes the claim quotes are there: calling them a string is a reading
                out.append(Fact("string", "refuted", m.group(0), f"the bytes at {addr:#x} are not a string: {why}",
                                [addr], m.span()))
                continue
            if quoted is None:
                out.append(Fact("string", "held", m.group(0), f"{addr:#x} holds the string {t[:60]!r}", [addr], m.span()))
                continue
            q = _unescape(quoted)
            if q and (q in t or t in q) or not q.isprintable():
                out.append(Fact("string", "held", m.group(0), f"{addr:#x} holds {t[:60]!r}", [addr], m.span()))
            elif len(t) >= 2 and len(q) >= 2:
                out.append(Fact("string", "refuted", m.group(0), f"{addr:#x} holds {t[:60]!r}", [addr], m.span()))
        return out

    def _inline_compare(self, f, s: str) -> bool:
        """Does f hold an immediate whose low byte is s's first byte: the start of an inline compare?"""
        if not s:
            return True
        first = s.encode("utf-8", "replace")[0]
        for i in self.b.decode(f.lo, f.hi):
            for v in re.findall(r"(?<![\w\[+-])(0x[0-9a-fA-F]+|\d+)\b(?!\])", i.text.split(" ", 1)[-1]):
                try:
                    n = int(v, 16) if v.lower().startswith("0x") else int(v)
                except ValueError:
                    continue
                if n & 0xff == first:
                    return True
        return False

    # ------------------------------------------------------------------ strings given to a compare call
    CMP_RE = re.compile(r"\bcompar\w*\b[^.;]{0,80}?\b(?:against|with|to)\s+(?:the\s+)?(?:(?:hard-?coded|literal|"
                        r"expected|command)\s+)?(?:strings?\s+|literals?\s+|commands?\s+)?"
                        r"((?:[\"'“][^\"'”]{1,40}[\"'”](?:\s*\((?:length|len|size)\s+\d+\))?(?:\s*,\s*(?:and\s+|or\s+)?|"
                        r"\s+(?:and|or)\s+)?)+)", re.IGNORECASE)

    def _cmpstr(self, text: str, task: dict) -> list:
        from .claimcheck import CMP_FUNCS, Fact
        out = []
        for sent in re.finditer(r"[^.;]+", text):
            st, s0 = sent.group(0), sent.start()
            names = [n for n in re.findall(r"\b([A-Za-z_]\w*?)(?:@plt)?\b", st) if n in CMP_FUNCS]
            if not names:
                continue
            for m in self.CMP_RE.finditer(st):
                f = self.clause_func(task, text, s0 + m.start())
                if f is None:
                    continue
                calls = [c for c in self.calls([f]) if _base(c.name or "") in {_base(n) for n in names}]
                if not calls:
                    continue
                seen = []  # (call, string, address)
                ok = True
                for c in calls:
                    got = None
                    for a in c.args[:2]:
                        v = a.const
                        if v is not None and self.is_addr(v):
                            t, _ = _cstr(self.b, v)
                            if isinstance(t, str):
                                got = (c, t, v)
                    if got is None:
                        ok = False
                        break
                    seen.append(got)
                if not ok:
                    continue
                for q in re.finditer(r"[\"'“]([^\"'”]{1,40})[\"'”](?:\s*\((?:length|len|size)\s+(\d+)\))?", m.group(1)):
                    s = _unescape(q.group(1))
                    hits = [(c, t, v) for c, t, v in seen if t.startswith(s) or s.startswith(t)]
                    sp = (s0 + m.start(1) + q.start(), s0 + m.start(1) + q.end())
                    have = ", ".join(f"{c.name.split('@')[0]}(…, {t!r}) at {c.site:#x}" for c, t, _ in seen[:4])
                    if not hits and self._inline_compare(f, s):
                        continue  # a compiler may compare a short literal inline (cmp byte [rdi], 0x73)
                    if not hits:
                        out.append(Fact("cmpstr", "refuted", q.group(0), f"the compare calls get only: {have}",
                                        [c.site for c, _, _ in seen], sp))
                        continue
                    if q.group(2):
                        n = int(q.group(2))
                        lens = set()
                        for c, t, v in hits:
                            k = CMP_LEN.get(_base(c.name or ""))
                            lens.add(None if k is None else sx.trunc(c.args[k], 32).const)
                        if None in lens:
                            continue
                        out.append(Fact("cmpstr", "held" if lens == {n} else "refuted", q.group(0),
                                        f"length argument {' or '.join(map(str, sorted(lens)))}: {have}",
                                        [c.site for c, _, _ in hits], sp))
                    else:
                        out.append(Fact("cmpstr", "held", q.group(0), have, [c.site for c, _, _ in hits], sp))
        return out

    # ------------------------------------------------------------------ how many times a call happens
    COUNT_WORDS = {"once": 1, "one": 1, "twice": 2, "two": 2, "three": 3, "thrice": 3, "four": 4, "five": 5,
                   "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10}
    _N = r"(once|twice|thrice|(?:one|two|three|four|five|six|seven|eight|nine|ten|\d+)\s+times)"
    CALLED_RE = re.compile(r"\b(sub_[0-9a-fA-F]+|[A-Za-z_]\w*?)(?:@plt)?\s+is\s+(?:called|invoked)\s+" + _N
                           + r"\s+(?:from|by|in|within)\s+(?:within\s+)?(sub_[0-9a-fA-F]+)\b", re.IGNORECASE)
    CALLS_RE = re.compile(r"\b(sub_[0-9a-fA-F]+)\s+(?:calls|invokes)\s+(sub_[0-9a-fA-F]+|[A-Za-z_]\w*?)(?:@plt)?\s+"
                          + _N + r"(?!\s+(?:in|per|each|for|inside|within)\b)", re.IGNORECASE)

    def _count_word(self, w: str) -> int | None:
        w = w.lower().replace(" times", "").strip()
        return int(w) if w.isdigit() else self.COUNT_WORDS.get(w)

    def _call_count(self, text: str, task: dict) -> list:
        """ "sub_1a40 is called four times from sub_13b0": the calls on each path through the caller. A path
        holds each call site it passes once, so with no loop (every path complete, none cut at the loop
        cap) the counts over the paths are every number of calls a run can make."""
        from .claimcheck import Fact
        out = []
        hits = [(m.group(3), m.group(1), m.group(2), m) for m in self.CALLED_RE.finditer(text)]
        hits += [(m.group(1), m.group(2), m.group(3), m) for m in self.CALLS_RE.finditer(text)]
        for caller, callee, nw, m in hits:
            n = self._count_word(nw)
            f = self.func(caller[4:])
            if n is None or f is None or f.lo != int(caller[4:], 16):
                continue
            paths = self.paths(f)
            if not paths or any(p.end not in ("ret", "exit", "tail") for p in paths):
                continue  # a loop or a cut path: a site may run any number of times
            if any(i.flow in ("icall", "ijump") for i in self.b.decode(f.lo, f.hi)):
                continue
            want = callee.lower()
            tgt = int(want[4:], 16) if want.startswith("sub_") else None
            counts = {sum(1 for c in p.calls if (tgt is not None and c.target == tgt) or
                          (tgt is None and _same(c.name, callee))) for p in paths}
            sites = sorted({c.site for p in paths for c in p.calls
                            if (tgt is not None and c.target == tgt) or (tgt is None and _same(c.name, callee))})
            if not sites:
                continue  # no call by that name: perhaps another name for it; the validator reads names
            shown = f"each path through {f.name} makes {' or '.join(map(str, sorted(counts)))} such call(s); " \
                    f"sites: {', '.join(f'{a:#x}' for a in sites[:8])}"
            res, span = ("held" if n in counts else "refuted"), m.span()
            at = re.match(r"\s*,?\s*(?:at|from)\s+(?:the\s+)?(?:call\s+)?(?:sites?\s+|address(?:es)?\s+)?"
                          r"((?:0x[0-9a-fA-F]+(?:\s*,?\s*and\s+|\s*,\s*)?)+)", text[m.end():])
            if at:  # the sites it lists are part of what is checked
                listed = {int(h, 16) for h in HEXRE.findall(at.group(1))}
                span = (m.start(), m.end() + at.end())
                if not listed <= set(sites):
                    res = "refuted"
                    shown += f"; {', '.join(f'{a:#x}' for a in sorted(listed - set(sites)))} is not one"
                elif listed != set(sites) and res == "held":
                    res = "unknown"
            out.append(Fact("callcount", res, m.group(0), shown, sites[:8], span))
        return out

    # ------------------------------------------------------------------ the length a library call gets
    LEN_ARGS = {"fgets": (1,), "read": (2,), "recv": (2,), "pread": (2,), "write": (2,), "send": (2,),
                "memcpy": (2,), "memmove": (2,), "memset": (2,), "strncpy": (2,), "strncat": (2,), "memcmp": (2,),
                "strncmp": (2,), "bzero": (1,), "explicit_bzero": (1,), "snprintf": (1,), "malloc": (0,),
                "fread": (1, 2), "fwrite": (1, 2), "calloc": (0, 1), "realloc": (1,), "getcwd": (1,),
                "readlink": (2,), "mmap": (1,), "strncasecmp": (2,), "memchr": (2,), "wcsncpy": (2,)}
    LEN_RE = re.compile(r"\b(?:reads?|reading|copies|copy|copying|compares?|comparing|fills?|zeroes|zeros|clears?|"
                        r"writes?|writing|sends?|receives?|allocates?|allocating|sets?)\s+"
                        r"(?:up\s+to\s+|at\s+most\s+|the\s+first\s+|exactly\s+)?" + NUM[:-1] + r")\s*(?:bytes?|characters?|"
                        r"chars?)\b(?!\s+(?:of|from|into|at)\s+(?:a|the|each|every)\b)"
                        r"|\b(?:with\s+)?(?:a\s+|the\s+)?(?:size|length|count|limit|maximum)\s+(?:argument\s+|parameter\s+)?"
                        r"(?:of\s+|set\s+to\s+|=\s*)" + NUM[:-1] + r")\b", re.IGNORECASE)

    def _length(self, text: str, task: dict) -> list:
        """ "reads up to 64 bytes with fgets", "memcpy ... copies 16 bytes": the length argument of the
        library call named in the same sentence, at every site of it in the function."""
        from .claimcheck import Fact
        out = []
        for sent in re.finditer(r"[^.;]+", text):
            st, s0 = sent.group(0), sent.start()
            for m in self.LEN_RE.finditer(st):
                raw = (m.group(1) or m.group(2)).replace(",", "")
                try:
                    n = int(raw, 16) if raw.lower().lstrip("-").startswith("0x") else int(raw)
                except ValueError:
                    continue
                names = [(abs(x.start() - m.start()), x.group(1)) for x in
                         re.finditer(r"\b([A-Za-z_]\w*?)(?:@plt|@got)?\b", st) if x.group(1) in self.LEN_ARGS]
                if len({nm for _, nm in names}) != 1:
                    continue  # no library call named, or two: which one has this length is not read
                name = names[0][1]
                f = self.clause_func(task, text, s0 + m.start())
                if f is None:
                    continue
                calls = [c for c in self.calls([f]) if _same(c.name, name)]
                if not calls or self.b.bitness != 64:
                    continue
                vals = []
                for c in calls:
                    ks = self.LEN_ARGS[name]
                    if sx.win64(self.b) and max(ks) >= 4:
                        vals = None
                        break
                    cs = [sx.trunc(c.args[k], 32).const if c.args[k].w > 32 and sx.trunc(c.args[k], 32).const
                          is not None and c.args[k].const is None else c.args[k].const for k in ks]
                    if any(v is None for v in cs):
                        vals = None
                        break
                    prod = 1
                    for v in cs:
                        prod *= v
                    vals.append((c, cs, prod))
                if not vals:
                    continue
                ok = any(n in cs or n == prod for _, cs, prod in vals)
                shown = "; ".join(f"{c.name.split('@')[0]} at {c.site:#x} gets {' x '.join(map(str, cs))}"
                                  for c, cs, _ in vals[:4])
                out.append(Fact("length", "held" if ok else "refuted", m.group(0).strip(), shown,
                                [c.site for c, _, _ in vals], (s0 + m.start(), s0 + m.end())))
        return out


def possible(x) -> set[int] | None:
    """Every value x can take, when its form bounds them to a few: a constant, a compare widened
    (setcc: 0 or 1), a choice between such values, a low mask of few bits. None otherwise."""
    op = x.op
    if op == "c":
        return {x.a[0]}
    if op in ("eq", "ne", "ult", "ule", "slt", "sle", "lnot", "land", "lor"):
        return {0, 1}
    if op == "zext":
        return possible(x.a[0])
    if op == "sext":
        inner = x.a[0]
        vs = possible(inner)
        if vs is None:
            return None
        return {v - (1 << inner.w) & ((1 << x.w) - 1) if v >> (inner.w - 1) & 1 else v for v in vs}
    if op == "trunc":
        vs = possible(x.a[0])
        return None if vs is None else {v & ((1 << x.w) - 1) for v in vs}
    if op == "ite":
        a, b = possible(x.a[1]), possible(x.a[2])
        return None if a is None or b is None else a | b
    if op == "and":
        for i, j in ((0, 1), (1, 0)):
            k = x.a[i].const if hasattr(x.a[i], "const") else None
            if k is not None and bin(k).count("1") <= 4:
                bits = [1 << b for b in range(x.w) if k >> b & 1]
                out = {0}
                for b in bits:
                    out |= {v | b for v in out}
                vs = possible(x.a[j])
                return out if vs is None else {v & k for v in vs}
        a, b = possible(x.a[0]), possible(x.a[1])
        if a is None or b is None or len(a) * len(b) > 64:
            return None
        return {p & q for p in a for q in b}
    if op in ("or", "xor"):
        a, b = possible(x.a[0]), possible(x.a[1])
        if a is None or b is None or len(a) * len(b) > 64:
            return None
        return {(p | q) if op == "or" else (p ^ q) for p in a for q in b}
    if op == "lin":
        const, terms = x.a
        out = {const}
        for t, coef in terms:
            vs = possible(t)
            if vs is None or len(out) * len(vs) > 64:
                return None
            out = {o + coef * v for o in out for v in vs}
        return {v & ((1 << x.w) - 1) for v in out}
    return None


FREES = {"free", "_ZdlPv", "_ZdlPvm", "_ZdaPv", "_ZdaPvm", "_ZdlPvSt11align_val_t", "HeapFree", "VirtualFree",
         "LocalFree", "GlobalFree", "munmap", "cfree", "g_free", "operator delete"}
ALLOCS = {"malloc", "calloc", "realloc", "_Znwm", "_Znam", "_Znwj", "_Znaj", "HeapAlloc", "VirtualAlloc",
          "LocalAlloc", "GlobalAlloc", "mmap", "strdup", "strndup", "g_malloc", "aligned_alloc", "posix_memalign"}
VERB_ALLOC = re.compile(r"\b(allocat\w*|reserv\w*)\b[^.;]{0,60}?\b(?:via|using|with|through|by\s+calling|calls?)\s+"
                        r"([A-Za-z_]\w*?)(?:@plt|@got)?\b|\b(free(?:s|ing)?|releas\w*|deallocat\w*)\b[^.;]{0,60}?"
                        r"\b(?:via|using|with|through|by\s+calling|calls?)\s+([A-Za-z_]\w*?)(?:@plt|@got)?\b",
                        re.IGNORECASE)
LOOP_N = re.compile(r"\b(?:loops?|iterates?|repeats?|runs?)\b[^.;]{0,30}?\b(?:up\s+to\s+|at\s+most\s+|exactly\s+)?"
                    r"(0x[0-9a-fA-F]+|\d+)\s+times\b", re.IGNORECASE)


class LoopShapes:
    """Mixed into claimcheck.Checker after MoreShapes."""

    def _alloc_verb(self, text: str, task: dict) -> list:
        """ "allocates 24 bytes via _ZdlPvm": operator delete frees; the verb names the opposite of the
        call it cites. Only calls the function makes are read, and only names with one known meaning."""
        from .claimcheck import Fact
        out = []
        for m in VERB_ALLOC.finditer(text):
            alloc = m.group(1) is not None
            name = (m.group(2) or m.group(4) or "").split("@")[0]
            wrong = FREES if alloc else ALLOCS
            if name not in wrong and name.lstrip("_") not in {w.lstrip("_") for w in wrong}:
                continue
            f = self.clause_func(task, text, m.start())
            if f is None or not any(_same(c.name, name) for c in self.calls([f])):
                continue
            out.append(Fact("allocverb", "refuted", m.group(0),
                            f"{name} {'releases' if alloc else 'allocates'} memory; it does not "
                            f"{'allocate' if alloc else 'free'} it", [c.site for c in self.calls([f])
                                                                    if _same(c.name, name)][:4], m.span()))
        return out

    def _loop_bound(self, text: str, task: dict) -> list:
        """ "loops up to 32 times": a counted loop compares with its bound, or a multiple or fraction of it
        (a stride, an unrolled step, an end pointer), or starts a down-counter at it. If no immediate in
        the function is any of those, the bound is not that number."""
        from .claimcheck import Fact
        out = []
        for m in LOOP_N.finditer(text):
            n = int(m.group(1), 16) if m.group(1).lower().startswith("0x") else int(m.group(1))
            if n < 3:
                continue  # "loops 2 times" is an unrolled pair as often as a counted loop
            f = self.clause_func(task, text, m.start())
            if f is None:
                continue
            ins = self.b.decode(f.lo, f.hi)
            if not any(i.flow == "cjump" and i.target is not None and i.target <= i.addr for i in ins):
                continue  # no backward branch: no loop this can read (it may be in a callee)
            ok = set()
            for k in (1, 2, 4, 8, 16, 32, 64):
                ok |= {n * k, n * k - 1, n * k + 1, n * k - k}
                if n % k == 0:
                    ok |= {n // k, n // k - 1, n // k + 1}
            imms = set()
            for i in ins:
                for v in re.findall(r"(?<![\w])(-?0x[0-9a-fA-F]+|-?\d+)\b", i.text.split(" ", 1)[-1]):
                    try:
                        x = int(v, 16) if "0x" in v.lower() else int(v)
                    except ValueError:
                        continue
                    imms.add(abs(x))
            if imms & ok:
                continue
            out.append(Fact("loopbound", "refuted", m.group(0), f"no immediate in {f.name} is {n}, a multiple or "
                            f"fraction of it, or one off: its loops compare with other bounds",
                            [f.lo], m.span()))
        return out


_OPND = (r"(?:the\s+)?(?:(?:64|32|16|8)-bit\s+)?(?:value|qword|dword|word|byte|field|integer|number)?\s*"
         r"(?:(?:stored\s+)?at\s+(?:offset\s+(0x[0-9a-fA-F]+|\d+)\s+(?:of|from|in)\s+(?:the\s+)?(?:structure|struct|"
         r"buffer|object|memory|array)?\s*(?:pointed\s+to\s+by|at|in|referenced\s+by)\s+)?\[?(r[a-ds][xi]|r[89]|e[a-ds][xi])"
         r"(?:\s*\+\s*(0x[0-9a-fA-F]+|\d+))?\]?"
         r"|(?:in|of)\s+(r[a-ds][xi]|r[89]|e[a-ds][xi])|(r[a-ds][xi]|r[89]|e[a-ds][xi]))")
ARITH = re.compile(r"\b(adds|multiplies|subtracts|xors)\s+" + _OPND + r"\s+(?:to|by|from|with)\s+" + _OPND,
                   re.IGNORECASE)
ARITH_VERBS = re.compile(r"\b(?:add|adds|adding|added|sum|sums|summing|multipl\w+|subtract\w*|xor\w*|shift\w*|"
                         r"divid\w*|negat\w*|increment\w*|decrement\w*|product|difference|combin\w*|plus|minus|"
                         r"times|scal\w*|computes?|calculat\w*|mask\w*|rotat\w*|or-?s|and-?s)\b", re.IGNORECASE)


class ArithShapes:
    """ "adds the value at offset 0x14 of the structure in rsi to the value at offset 8 and returns the
    result": one operation on two named inputs, against what the function returns."""

    def _operand(self, g: tuple, said: str = "") -> list | None:
        off, reg, off2, reg_in, reg_bare = g
        if reg and not off and not off2 and "[" not in said:
            # "the value at rdi" is read both ways by graders: the register's value, or memory at it
            regs = self._operand((None, None, None, reg, None))
            mem = self._operand((None, reg, "0", None, None))
            return None if regs is None or mem is None else regs + mem
        if reg:  # memory: every width and extension the claim leaves open
            fm = _REGFAM.get(reg.lower(), reg.lower())
            if fm not in (sx.WIN64_ARGS if sx.win64(self.b) else sx.SYSV_ARGS):
                return None
            k = off or off2
            k = (int(k, 16) if k.lower().startswith("0x") else int(k)) if k else 0
            if off and off2:
                return None
            addr = sx.add(S(fm + "0"), sx.C(k, 64)) if k else S(fm + "0")
            out = []
            for n in (1, 2, 4, 8):
                ld = sx.Ld(addr, n)
                out += [ld] if n == 8 else [sx.ext("zext", ld, 64), sx.ext("sext", ld, 64)]
            return out
        r = (reg_in or reg_bare).lower()
        fm = _REGFAM.get(r, r)
        if fm not in (sx.WIN64_ARGS if sx.win64(self.b) else sx.SYSV_ARGS):
            return None
        r0 = S(fm + "0")
        return [r0, sx.ext("sext", sx.trunc(r0, 32), 64), sx.ext("zext", sx.trunc(r0, 32), 64)]

    def _arith(self, text: str, task: dict) -> list:
        from .claimcheck import Fact
        if self.b.bitness != 64:
            return []
        out = []
        for sent in re.finditer(r"[^.;]+", text):
            st, s0 = sent.group(0), sent.start()
            if not re.search(r"\breturn(?:s|ing)?\b|\bresult\s+in\s+[re]ax\b", st, re.IGNORECASE):
                continue
            ms = list(ARITH.finditer(st))
            if len(ms) != 1 or len(ARITH_VERBS.findall(st)) != 1:
                continue  # one operation only: "multiplies ... and adds ..." is two
            m = ms[0]
            a, b = self._operand(m.groups()[1:6], m.group(0)), self._operand(m.groups()[6:11], m.group(0))
            if not a or not b:
                continue
            f = self.clause_func(task, text, s0 + m.start())
            if f is None:
                continue
            paths = self.paths(f)
            if not paths or any(p.end not in ("ret", "exit") for p in paths):
                continue
            rets = [p.ret for p in paths if p.end == "ret" and p.ret is not None]
            if not rets or any(r.opaque for r in rets) or any(p.calls for p in paths):
                continue
            verb = m.group(1).lower()
            op = {"adds": sx.add, "multiplies": sx.mul, "xors": lambda x, y: sx.bitop("xor", x, y),
                  "subtracts": lambda x, y: sx.sub(y, x)}[verb]  # "subtracts A from B" is B - A
            cands = [op(x, y) for x in a for y in b]
            envs = list(sx.envs(64))
            match = False
            for r in rets:
                for e in cands:
                    for w in (64, 32):
                        mk = (1 << w) - 1
                        if all(sx.ev(r, v) & mk == sx.ev(e, v) & mk for v in envs):
                            match = True
                            break
                    if match:
                        break
                if match:
                    break
            shown = " or ".join(dict.fromkeys(sx.show(r) for r in rets))
            sp = (s0 + m.start(), s0 + m.end())
            if match:
                out.append(Fact("arith", "held", m.group(0), f"it returns {shown}", [p.addr for p in paths][:4], sp))
            else:
                out.append(Fact("arith", "refuted", m.group(0), f"it returns {shown}, which differs on sampled inputs "
                                "for every width of the named values", [p.addr for p in paths][:4], sp))
        return out


_GPR = r"(r[a-d]x|r[sd]i|r[sb]p|r(?:8|9|1[0-5])d?|e[a-d]x|e[sd]i|e[sb]p)"
STACKDESC = (r"(?:a|the|its)\s+(?:pointer\s+to\s+(?:a|the|its)\s+)?(?:own\s+)?(?:stack(?:-allocated)?\s+(?:buffer|address|"
             r"frame(?:\s+address)?|slot|variable|array|structure|struct)|local\s+(?:buffer|variable|array|structure|struct))")
CANARY = r"(?:the\s+)?(?:stack\s+)?(?:canary|stack\s+protector|cookie)(?:\s+value)?"


class FlowShapes:
    """What reaches a call, read with the registers as the call is made (symex.Call.regs) as well as at
    the function's entry, and what a named callee returns. A claim is refuted only when every reading
    of it disagrees with the code."""

    def _readings(self, c, reg: str) -> list:
        """The values a register name in a claim may mean at call c: the function's input, or the
        register as the call is made."""
        fm = _REGFAM.get(reg.lower(), reg.lower())
        fm = {"eax": "rax", "ebx": "rbx", "ebp": "rbp"}.get(fm, fm)
        if re.fullmatch(r"r(8|9|1[0-5])d", fm):
            fm = fm[:-1]
        out = [S(fm + "0")]
        if c.regs and fm in c.regs:
            out.append(c.regs[fm])
        return out

    @staticmethod
    def _eq(a, b) -> bool:
        return a == b or sx.trunc(a, 32) == sx.trunc(b, 32)

    def _arg_reg(self, reg: str) -> int | None:
        fm = _REGFAM.get(reg.lower(), reg.lower())
        regs = sx.WIN64_ARGS if sx.win64(self.b) else sx.SYSV_ARGS
        return regs.index(fm) if fm in regs else None

    def _flow(self, text: str, task: dict) -> list:
        from .claimcheck import Fact
        if self.b.bitness != 64:
            return []
        out = []
        for sent in re.finditer(r"[^.;]+", text):
            st, s0 = sent.group(0), sent.start()
            cm = list(re.finditer(CALLEE, st, re.IGNORECASE))
            if not cm:
                continue
            # "with rdi in rsi and ebx in rdi", "passing ebx in rdi", "with the canary in rsi"
            items = []
            for m in re.finditer(r"\b(?:with|passing|passes|and|,)\s+(?:the\s+(?:value\s+(?:of|in)\s+)?)?(?:caller's\s+)?"
                                 + _GPR + r"\s+(?:again\s+)?(?:in|into|as)\s+" + _GPR + r"\b", st, re.IGNORECASE):
                items.append(("reg", m.group(1), m.group(2), None, m))
            for m in re.finditer(r"\b(?:with|passing|passes|and|,)\s+(?:the\s+(?:value|constant)\s+)?(0x[0-9a-fA-F]+|\d+)\s+"
                                 r"(?:in|into|as)\s+" + _GPR + r"\b", st, re.IGNORECASE):
                items.append(("num", m.group(1), m.group(2), None, m))
            for m in re.finditer(r"\b(?:with|passing|passes|using|and|,)\s+(" + STACKDESC + "|" + CANARY + r")\s+"
                                 r"(?:\(\s*" + _GPR + r"\s*\)\s+)?(?:as|in)\s+(?:the\s+|its\s+)?(?:" + ORD
                                 + r"\s+(?:argument|parameter|arg)\b|" + _GPR + r"\b)", st, re.IGNORECASE):
                kind = "canary" if re.search(r"canary|protector|cookie", m.group(1), re.IGNORECASE) else "stack"
                dest = m.group(4) if m.group(3) is not None else m.group(4)
                k = ORDS[m.group(3).lower()] if m.group(3) else None
                items.append((kind, None, m.group(4), k, m))
            for kind, src, dest, k, m in items:
                if k is None:
                    k = self._arg_reg(dest) if dest else None
                if k is None:
                    continue
                callee = self._callee_before(cm, m.start())
                if not callee:
                    continue
                cmatch = [c for c in cm if c.start() < m.start()][-1]
                f = self.clause_func(task, text, s0 + cmatch.start())
                if f is None:
                    continue
                sites = self._call_sites(f, callee)
                if not sites or (sx.win64(self.b) and k >= 4):
                    continue
                res = []
                for c in sites:
                    a = c.args[k]
                    if a.opaque:
                        res.append(None)
                        continue
                    if kind == "num":
                        v = int(src, 16) if src.lower().startswith("0x") else int(src)
                        got = [x for x in (a.const, sx.trunc(a, 32).const) if x is not None]
                        res.append(None if not got else "held" if v in got else "refuted")
                        continue
                    if kind == "reg":
                        rs = self._readings(c, src)
                        if self._arg_reg(src) == k or _REGFAM.get(src.lower(), src.lower()) == _REGFAM.get(
                                dest.lower(), dest.lower()):
                            rs = rs[:1]  # "rdi in rdi" as the call is made says nothing: only the input reading
                        if any(self._eq(a, r) for r in rs):
                            res.append("held")
                        elif all(not r.opaque for r in rs):
                            res.append("refuted")
                        else:
                            res.append(None)
                    elif kind == "stack":
                        if a.has(S("rsp0")):
                            res.append("held")
                        elif a.const is not None or (a.op == "s" and not a.a[0].startswith("[")) or \
                                (a.op == "trunc" and a.a[0].op == "s"):
                            res.append("refuted")  # a constant, an input register, a call's result
                        else:
                            res.append(None)
                    else:  # canary
                        names = a.syms()
                        res.append("held" if any(":" in n for n in names) else "refuted")
                sp = (s0 + m.start(), s0 + m.end())
                shown = "; ".join(f"{c.name or hex(c.target or 0)} at {c.site:#x} gets {sx.show(c.args[k])} as argument "
                                  f"{k + 1}" for c in sites[:3])
                if kind == "reg" and sites:
                    shown += f"; {src} is {' or '.join(dict.fromkeys(sx.show(r) for r in self._readings(sites[0], src)))}"
                if res and all(r == "held" for r in res):
                    out.append(Fact("flow", "held", m.group(0).strip(" ,"), shown, [c.site for c in sites], sp))
                elif res and all(r == "refuted" for r in res):
                    out.append(Fact("flow", "refuted", m.group(0).strip(" ,"), shown, [c.site for c in sites], sp))
        return out

    # ------------------------------------------------------------------ the result of a callee
    RESULT_OF = re.compile(r"\b(?:the\s+)?(?:result|return\s+value|output|value\s+returned)\s+(?:of|from|by)\s+"
                           r"(sub_[0-9a-fA-F]+)\b", re.IGNORECASE)

    def _result_of(self, text: str, task: dict) -> list:
        """ "prints the result of sub_14a0" when sub_14a0 returns nothing (a path reaches ret without
        writing rax); and which of a printf's value arguments carry the named call's result."""
        from .claimcheck import Fact
        out = []
        for m in self.RESULT_OF.finditer(text):
            g = self.func(m.group(1)[4:])
            if g is None or g.lo != int(m.group(1)[4:], 16):
                continue
            un = self._untouched_paths(g)
            if un:
                out.append(Fact("result", "refuted", m.group(0), f"{g.name} returns no value: a path reaches ret at "
                                f"{un[0].addr:#x} without writing eax or rax", [p.addr for p in un][:4], m.span()))
                continue
            st0 = text.rfind(".", 0, m.start()) + 1
            pre = text[st0:m.start()]
            if not re.search(r"\b(?:prints?|printing|outputs?|displays?|logs?|formats?)\b", pre, re.IGNORECASE):
                continue
            f = self.clause_func(task, text, st0)
            if f is None or f.lo == g.lo:
                continue
            prints = [c for c in self.calls([f]) if (c.name or "").split("@")[0] in FMT_ARG]
            xs = [c.site for c in self._call_sites(f, m.group(1))]
            if not prints or not xs or self.b.bitness != 64 or sx.win64(self.b):
                continue
            verdicts = []
            for c in prints:
                k = FMT_ARG[(c.name or "").split("@")[0]]
                fa = c.args[k].const
                t = _cstr(self.b, fa)[0] if fa is not None and self.is_addr(fa) else None
                if not isinstance(t, str) or re.search(r"%[-+ #0-9.]*[lhLqjzt]*[fFeEgGaA]", t):
                    verdicts = None  # an unknown format, or a float, which travels in xmm registers
                    break
                n = len(re.findall(r"%(?!%)[-+ #0-9.*]*[lhLqjzt]*[diouxXcspn]", t))
                vals = c.args[k + 1:k + 1 + n]
                if n == 0 or len(vals) < n or any(v.opaque for v in vals) or "*" in t:
                    verdicts = None
                    break
                verdicts.append(any(v.has(S(f"ret@{x:#x}")) for v in vals for x in xs))
            if verdicts is None or any(verdicts):
                continue
            out.append(Fact("result", "refuted", m.group(0), "no value printed by "
                            + ", ".join(f"{c.name.split('@')[0]} at {c.site:#x}" for c in prints[:3])
                            + f" comes from {m.group(1)}", [c.site for c in prints][:4], m.span()))
        return out


_K = r"(0x[0-9a-fA-F]+|\d+)"
_AREG = r"(r[sd]i|r[a-d]x|r[89]|e[sd]i|e[a-d]x|r[89]d)"
DEST = (r"(?:\[\s*" + _AREG + r"(?:\s*\+\s*" + _K + r")?\s*\]"
        r"|(?:the\s+)?(?:[\w-]+\s+){0,2}?(?:at\s+)?offset\s+" + _K + r"\s+(?:of|in|from|within)\s+(?:the\s+|a\s+)?"
        r"(?:[\w-]+\s+){0,2}?(?:pointed\s+to\s+by|in|at|referenced\s+by|passed\s+in)\s+" + _AREG + r"\b)")
SVAL = r"(?:the\s+(?:value|constant)\s+)?(0x[0-9a-fA-F]+|\d+|zero|null|NULL)\b|(?:the\s+)?(?:value\s+(?:of|in)\s+)?" + _AREG + r"\b"
STORE_RE = [
    ("put", re.compile(r"\b(?:stores?|storing|writes?|writing|saves?|saving|puts?|placing|places?|copies|copying|moves?|moving)\s+(?:" + SVAL
                       + r")\s+(?:in|into|to|at)\s+" + DEST, re.IGNORECASE)),
    ("set", re.compile(r"\b(?:sets?|setting|initiali[sz]es?|initiali[sz]ing)\s+" + DEST + r"\s+to\s+(?:" + SVAL + r")",
                       re.IGNORECASE)),
    ("inc", re.compile(r"\b(increments?|incrementing|decrements?|decrementing)\s+(?:a\s+|the\s+)?(?:[\w-]+\s+){0,2}?"
                       r"(?:at\s+|stored\s+at\s+)?" + DEST, re.IGNORECASE)),
]


def _holds(x, base) -> bool:
    """Does x carry the pointer base itself (not only a value loaded through it)?"""
    if x == base:
        return True
    if x.op == "ld" or x.op in ("c", "s"):
        return False
    return any(_holds(k, base) for k in x.a if isinstance(k, sx.X)) or (
        x.op == "lin" and any(_holds(t, base) for t, _ in x.a[1]))


class StoreShapes:
    """ "sets [rdi+0x10] to 1", "stores rsi into [rdi]", "increments the counter at offset 0x10 of the
    structure in rdi": the stores on every path through the function, and through the functions it
    calls (their stores rewritten in the caller's terms, one level deep)."""

    def _dest(self, g: tuple):
        reg, k, k2, reg2 = g
        r = (reg or reg2 or "").lower()
        fm = _REGFAM.get(r, r)
        if fm not in (sx.WIN64_ARGS if sx.win64(self.b) else sx.SYSV_ARGS):
            return None, None
        kk = k or k2
        off = (int(kk, 16) if kk.lower().startswith("0x") else int(kk)) if kk else 0
        base = S(fm + "0")
        return (sx.add(base, sx.C(off, 64)) if off else base), base

    def _stores(self, f, base, depth: int = 1):
        """(stores, escaped): every (address, value, bytes, where) f or its callees write, in f's terms;
        escaped when base may be written somewhere this does not read."""
        out, escaped = [], False
        paths = self.paths(f)
        if not paths or any(p.end == "unknown" for p in paths):
            return out, True
        odd = {int(u.split(":")[0], 16) for p in paths for u in p.unmodelled if u.startswith("0x")}
        if odd and any(i.addr in odd and "[" in i.text for i in self.b.decode(f.lo, f.hi)):
            escaped = True  # an unmodelled instruction writes or reads memory: it may be this
        for p in paths:
            widths = {(at, id(a)): n for at, a, n, kind in p.derefs if kind == "w"}
            for at, a, v in p.stored:
                out.append((a, v, widths.get((at, id(a))) or v.w // 8, at))
            for _, a, v in p.stored:
                if _holds(v, base):
                    escaped = True  # the pointer itself is saved: written through later, elsewhere
            for c in p.calls:
                if not any(_holds(x, base) for x in c.args[:6]):
                    continue
                g = self.func(c.target) if c.target is not None and c.name not in self._imports else None
                if g is None or depth <= 0:
                    escaped = True
                    continue
                regs = sx.WIN64_ARGS if sx.win64(self.b) else sx.SYSV_ARGS
                m = {S(r + "0"): c.args[i] for i, r in enumerate(regs)}
                sub, esc = self._stores(g, S("__none__"), depth - 1)
                for ca, cv, n, at in sub:
                    if ca.has(S("rsp0")):
                        continue
                    out.append((sx.subst(ca, m), sx.subst(cv, m), n, at))
                for r_, x in m.items():  # the callee passes our base on: follow its own escapes
                    if _holds(x, base):
                        _, e2 = self._stores(g, r_, depth - 1)
                        escaped = escaped or e2
        return out, escaped

    @staticmethod
    def _same_val(x, y, w: int) -> bool | None:
        if x.opaque or y.opaque:
            return None
        mk = (1 << w) - 1
        envs = list(sx.envs(32))
        return all(sx.ev(x, e) & mk == sx.ev(y, e) & mk for e in envs)

    def _store(self, text: str, task: dict) -> list:
        from .claimcheck import Fact
        if self.b.bitness != 64:
            return []
        out = []
        for kind, rx in STORE_RE:
            for m in rx.finditer(text):
                g = m.groups()
                if kind == "put":
                    sval, sreg, dg = g[0], g[1], g[2:6]
                elif kind == "set":
                    dg, sval, sreg = g[0:4], g[4], g[5]
                else:
                    dg, sval, sreg = g[1:5], None, None
                addr, base = self._dest(dg)
                if addr is None:
                    continue
                f = self.clause_func(task, text, m.start())
                if f is None:
                    continue
                stores, escaped = self._stores(f, base)
                mine = [(a, v, n, at) for a, v, n, at in stores if self._same_val(a, addr, 64)]
                loose = [a for a, _, _, _ in stores if a.has(base) and sx.sub(a, base).const is None]
                verdicts = []
                for a, v, n, at in mine:
                    w = n * 8
                    if kind == "inc":
                        step = -1 if m.group(1).lower().startswith("dec") else 1
                        exp = [sx.add(sx.Ld(addr, k), sx.C(step, k * 8)) for k in (1, 2, 4, 8) if k * 8 >= w]
                        oks = [self._same_val(v, e, w) for e in exp]
                        verdicts.append("held" if any(oks) else None if any(o is None for o in oks) else "refuted")
                    elif sval is not None:
                        want = 0 if sval.lower() in ("zero", "null") else int(sval, 16) if sval.lower().startswith(
                            "0x") else int(sval)
                        c = v.const
                        verdicts.append(None if c is None else "held" if c & ((1 << w) - 1) == want & ((1 << w) - 1)
                                        else "refuted")
                    else:
                        r = _REGFAM.get(sreg.lower(), sreg.lower())
                        ok = self._same_val(v, S(r + "0"), w)
                        verdicts.append("held" if ok else "refuted" if (ok is False and v.const is not None) else None)
                sp = m.span()
                where = [at for _, _, _, at in mine][:4]
                if any(x == "held" for x in verdicts):
                    out.append(Fact("store", "held", m.group(0), "stores there: " + "; ".join(
                        f"{at:#x}: {sx.show(v)}" for _, v, _, at in mine[:3]), where, sp))
                elif verdicts and all(x == "refuted" for x in verdicts) and not escaped and not loose:
                    out.append(Fact("store", "refuted", m.group(0), "every store there writes another value: " + "; ".join(
                        f"{at:#x}: {sx.show(v)}" for _, v, _, at in mine[:3]), where, sp))
                elif not mine and not escaped and not loose and all(
                        p.end in ("ret", "exit", "tail", "cap") for p in self.paths(f)) and not any(
                        p.end == "tail" for p in self.paths(f)):
                    out.append(Fact("store", "refuted", m.group(0), f"no path through {f.name} or the functions it "
                                    f"calls writes {sx.show(addr)}", [f.lo], sp))
        return out

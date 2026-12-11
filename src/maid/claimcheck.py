"""Deterministic checks of what a claim says about values and branches, by symbolic execution.

The entailment judge is the same small model that wrote the claims, so it repeats the author's
reasoning errors: it kept "0x258 (400 seconds)", "opcode 3 doubles ecx" and "prints either 0x4078
or 0x4080 depending on strcmp" (docs/ACCURACY.md). Each of those is a statement about what the
code computes, and code can answer it. This module reads a claim for statements of a few fixed
shapes and asks symex.py about each:

- arg:       the constant a call receives ("sleeps for 400 seconds", "exits with status 2");
- opcode:    what a bytecode handler does to a register, and how far it moves the bytecode pointer;
- case:      what a switch case returns ("for input 6 it divides by 3");
- ops:       which operations a dispatcher's cases perform ("addition, ..., division");
- signbit:   what a shift by width-1 tests ("shr rax, 0x3f, i.e. non-zero");
- branch:    whether a call happens on one outcome of a string compare or on both;
- pointer:   whether a register the claim calls a pointer or buffer is ever used as an address;
- direction: whether a loop walks memory forwards or backwards;
- moved:     whether a call's result is copied into the register the claim names;
- shift:     the shift amount of the instruction the claim describes;
- returns:   a value or argument a function is said to return ("returns -1 if ...", "returns rdi
             unchanged"), refuted only when every path's return value is known and none can be it,
             or when no path writes rax at all (the function returns nothing).

Each statement found gets a verdict: "held" (the code agrees on every sampled input), "refuted"
(a counterexample or a contradicting constant, quoted with its instruction addresses), or
"unknown" (the shape matched but the code could not decide it: an unknown value, a cap, no such
call). A claim is "refuted" if any statement is; "proved" only if at least one statement held,
none failed or was unknown, and the statements cover nearly all of the claim's words, so a
claim with an unchecked remainder stays "unknown". Phrases outside these shapes are not read.
"""

from __future__ import annotations

from fractions import Fraction

import re
from collections import Counter
from dataclasses import dataclass, field

from . import symex as sx
from .inventory import function_at, function_starting
from .claimcheck2 import ArithShapes, FlowShapes, LoopShapes, MoreShapes, StoreShapes, possible
from .symex import C, S, X

VERSION = "claimcheck-1"
ARGREGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_REG = r"(r[a-d]x|r[sd]i|r[sb]p|r\d{1,2}[dwb]?|e[a-d]x|e[sd]i|e[sb]p|[a-d]x|[a-d][lh]|[sd]il?|[sd]i|[sb]pl?)"
_FAMS = {"ax": "rax", "bx": "rbx", "cx": "rcx", "dx": "rdx", "si": "rsi", "di": "rdi", "bp": "rbp", "sp": "rsp"}
_NOTLEN = r"(?!\s*(?:length|size|count|len|index|offset)\b)"
HEX = re.compile(r"\b0x[0-9a-fA-F]+\b")
FUNC = re.compile(r"\bsub_([0-9a-fA-F]+)\b")
NUM = r"(0x[0-9a-fA-F]+|\d[\d,]*)"
CMP_FUNCS = {"strcmp", "strncmp", "memcmp", "wcscmp", "strcasecmp", "strncasecmp", "lstrcmpA", "lstrcmpW",
             "lstrcmpiA", "lstrcmpiW", "_stricmp", "_strcmpi", "wcsncmp", "bcmp", "strcmpi", "_wcsicmp"}
SLEEP = {"sleep": 1, "usleep": 1_000_000, "nanosleep": None, "Sleep": 1000, "SleepEx": 1000}  # argument units a second
UNIT_SECONDS = (("ms", Fraction(1, 1000)), ("milli", Fraction(1, 1000)), ("us", Fraction(1, 10**6)),
                ("µs", Fraction(1, 10**6)), ("micro", Fraction(1, 10**6)), ("ns", Fraction(1, 10**9)),
                ("nano", Fraction(1, 10**9)), ("min", Fraction(60)), ("h", Fraction(3600)), ("s", Fraction(1)))


def sleep_matches(n, unit: str, arg: int, per_second: int) -> bool:
    """Does "sleeps for n <unit>" match a call whose argument is `arg`, in 1/per_second seconds?
    A claim that names a unit is converted and compared exactly: usleep(5) is 5 microseconds, never
    "5 seconds" (review A5). Only a claim with no unit may mean the bare argument."""
    if not unit:
        return arg == n or Fraction(arg, per_second) == Fraction(n)
    scale = next((f for pre, f in UNIT_SECONDS if unit.startswith(pre)), None)
    if scale is None:
        return False
    try:
        return Fraction(n) * scale == Fraction(arg, per_second)
    except (TypeError, ValueError):
        return False
EXIT = {"exit", "_exit", "_Exit", "ExitProcess", "quick_exit"}
STOP = set("""a an the of to in on at by for with and or it its is are be as that this which from into
then than if when only also any each every register registers its their was were will would""".split())


@dataclass
class Fact:
    shape: str
    result: str  # held, refuted, unknown
    says: str  # the part of the claim checked
    found: str  # what the code shows
    addrs: list[int] = field(default_factory=list)
    span: tuple[int, int] = (0, 0)
    source: str = "symbolic"  # or "trace": a run of the program (tracecheck.py)

    def line(self) -> str:
        at = ", ".join(f"{a:#x}" for a in self.addrs[:6])
        by = "[run] " if self.source == "trace" else ""
        return f"{by}{self.result}: {self.says!r}: {self.found}" + (f" [{at}]" if at else "")


@dataclass
class Check:
    result: str  # proved, refuted, unknown
    facts: list[Fact]
    by: str = "symbolic"  # which checker decided it: "symbolic" or "trace"

    def text(self) -> str:
        return "\n".join(f.line() for f in self.facts)


def fam(reg: str) -> str | None:
    r = reg.lower()
    if re.fullmatch(r"r\d{1,2}[dwb]?", r):
        return re.sub(r"[dwb]$", "", r)
    if r.startswith("r") and r[1:] in _FAMS:
        return _FAMS[r[1:]]
    if r.startswith("e") and r[1:] in _FAMS:
        return _FAMS[r[1:]]
    if r in _FAMS:
        return _FAMS[r]
    if re.fullmatch(r"[a-d][lh]", r):
        return _FAMS[r[0] + "x"]
    if r in ("sil", "dil", "bpl", "spl"):
        return _FAMS[r[:2]]
    return None


def width(reg: str) -> int:
    r = reg.lower()
    if r.startswith("r"):
        return {"d": 32, "w": 16, "b": 8}.get(r[-1], 64) if r[1:-1].isdigit() or r[1:].isdigit() else 64
    if r.startswith("e"):
        return 32
    if len(r) == 2 and r[1] in "lh" or r in ("sil", "dil", "bpl", "spl"):
        return 8
    return 16


def num(s: str) -> int:
    s = s.replace(",", "")
    return int(s, 16) if s.lower().startswith("0x") else int(s)


class Checker(MoreShapes, LoopShapes, ArithShapes, FlowShapes, StoreShapes):
    """Checks for one binary; function paths are computed once and reused."""

    def __init__(self, binary):
        self.b = binary
        self.ex = sx.Executor(binary)
        self._paths: dict[int, list[sx.Path]] = {}
        self._idx: dict[int, X | None] = {}
        self._imports = {v.split("@")[0] for v in (binary.plt_names() or {}).values()}

    # ------------------------------------------------------------------ plumbing
    def paths(self, f) -> list[sx.Path]:
        if f.lo not in self._paths:
            self._paths[f.lo] = self.ex.run(f.lo, f.lo, f.hi)
        return self._paths[f.lo]

    def func(self, name_or_addr) -> object | None:
        a = int(name_or_addr, 16) if isinstance(name_or_addr, str) else name_or_addr
        return function_starting(self.b, a) or function_at(self.b, a)

    def scope(self, task: dict, text: str) -> list:
        """Functions the claim may be about: the task's, those it names, those inside its range."""
        out = []
        if task.get("kind") == "func" and task.get("lo") is not None:
            out.append(self.func(task["lo"]))
        pay = task.get("payload") or {}
        if task.get("kind") == "vm" and pay.get("func"):
            out.append(self.func(pay["func"].split("_")[-1]))
        out += [self.func(h) for h in FUNC.findall(text)]
        if task.get("kind") in ("module", "region") and task.get("lo") is not None and task.get("hi") is not None:
            a = task["lo"]
            while a < task["hi"]:
                f = function_at(self.b, a)
                if f is None:
                    a += 1
                    continue
                out.append(f)
                a = f.hi
        seen, res = set(), []
        for f in out:
            if f is not None and f.lo not in seen:
                seen.add(f.lo)
                res.append(f)
        return res

    def clause_func(self, task: dict, text: str, pos: int):
        """The function a phrase at pos is about: the last sub_X named before it, else the task's."""
        before = [m for m in FUNC.finditer(text) if m.start() < pos]
        if before:
            f = self.func(before[-1].group(1))
            if f is not None:
                return f
        sc = self.scope(task, text)
        return sc[0] if sc else None

    def calls(self, funcs) -> list[sx.Call]:
        seen, out = set(), []
        for f in funcs:
            for p in self.paths(f):
                for c in p.calls:
                    key = (c.site, tuple(sx.show(a) for a in c.args[:4]))
                    if key not in seen:
                        seen.add(key)
                        out.append(c)
        return out

    def is_addr(self, v: int) -> bool:
        return v >= 0x1000 and self.b.section_for(v) is not None

    # ------------------------------------------------------------------ the claim
    def check(self, claim: dict, task: dict) -> Check:
        text = claim.get("claim", "")
        facts: list[Fact] = []
        for fn in (self._arg, self._opcode, self._case, self._ops, self._signbit, self._branch, self._pointer,
                   self._direction, self._moved, self._shift, self._returns, self._swapped, self._same_buffer,
                   self._index_range, self._case_count, self._threshold, self._callarg, self._void,
                   self._string, self._cmpstr, self._call_count, self._length,
                   self._alloc_verb, self._loop_bound, self._arith,
                   self._flow, self._result_of, self._store):
            try:
                facts += fn(text, task)
            except RecursionError:
                continue
        if not facts:
            return Check("unknown", [])
        for f in facts:  # the shapes read statements, not their negations: "never sleeps for 600 seconds"
            # was proved by the sleep(600) it denies, and "does not exit with status 3" refuted by exit(2)
            if f.result != "unknown" and _negated(text, f.span):
                f.found = f"the claim negates this statement, which is not a shape this checks ({f.result} as a " \
                          f"plain statement: {f.found})"
                f.result = "unknown"
        if any(f.result == "refuted" for f in facts):
            return Check("refuted", facts)
        if all(f.result == "held" for f in facts) and _covered(text, [f.span for f in facts]):
            return Check("proved", facts)
        return Check("unknown", facts)

    # ------------------------------------------------------------------ arg: constants passed to calls
    def _arg(self, text: str, task: dict) -> list[Fact]:
        out = []
        pats = [
            (r"\b(?:sleeps?|sleeping|delays?(?: execution)?|waits?|pauses?)\b[^.;]{0,40}?\bfor\s+" + NUM
             + r"\s*(ms|milliseconds?|us|µs|microseconds?|ns|nanoseconds?|seconds?|secs?|s|minutes?|mins?"
             r"|hours?|hrs?)?\b", "sleep"),
            (r"\bexit(?:s|ing)?\b[^.;]{0,30}?\b(?:status|code|value)\s+(?:of\s+)?" + NUM + r"()", "exit"),
            (r"\bexit(?:@plt)?\(\s*" + NUM + r"()\s*\)", "exit"),
            (r"\b(sleep|usleep|Sleep|SleepEx)(?:@plt)?\b[^.;]{0,30}?\bargument\s+" + NUM
             + r"\s*(?:\(\s*\d[\d,]*\s*)?(ms|milliseconds?|seconds?|secs?)?", "sleep*"),
        ]
        for pat, kind in pats:
            for m in re.finditer(pat, text, re.I):
                g = m.groups()
                if kind == "sleep*":
                    kind_, n, unit = "sleep", num(g[1]), (g[2] or "").lower()
                else:
                    kind_, n, unit = kind, num(g[0]), (g[1] or "").lower()
                if kind_ == "exit" and self.is_addr(n):
                    continue
                funcs = [f for f in [self.clause_func(task, text, m.start())] if f] + self.scope(task, text)
                calls = [c for c in self.calls(funcs) if (c.name or "") in (SLEEP if kind_ == "sleep" else EXIT)]
                if not calls:
                    continue
                vals = []
                for c in calls:
                    a = sx.trunc(c.args[0], 32)
                    vals.append((c, a.const))
                if any(v is None for _, v in vals):
                    out.append(Fact("arg", "unknown", m.group(0), "the argument is not a constant at every call",
                                    [c.site for c, _ in vals], m.span()))
                    continue
                ok = False
                for c, v in vals:
                    if kind == "sleep" and SLEEP.get(c.name):
                        ok = ok or sleep_matches(n, unit, v, SLEEP[c.name])
                    elif v == n:  # an exit status, or "usleep argument 5": the raw argument
                        ok = True
                got = "; ".join(f"{c.name}({v} = {v:#x}) at {c.site:#x}" for c, v in vals)
                out.append(Fact("arg", "held" if ok else "refuted", m.group(0),
                                f"the code calls {got}", [c.site for c, _ in vals], m.span()))
        return out

    # ------------------------------------------------------------------ opcode handlers
    def _interp(self, task: dict, text: str):
        from .vm import interpreters
        cands = {f.lo for f in self.scope(task, text)}
        pay = task.get("payload") or {}
        for it in interpreters(self.b):
            if it.func_lo in cands or (pay.get("dispatch") and int(pay["dispatch"], 16) == it.dispatch):
                return it
        return None

    def _head(self, it) -> int | None:
        f = self.func(it.func_lo)
        tg = Counter(i.target for i in self.b.decode(f.lo, f.hi)
                     if i.flow in ("jump", "cjump") and i.target is not None and i.addr > it.dispatch
                     and i.target <= it.dispatch)
        return tg.most_common(1)[0][0] if tg else None

    def handler(self, it, k: int) -> list[sx.Path]:
        head = self._head(it)
        if head is None:
            return []
        f = self.func(it.func_lo)
        return self.ex.run(head, f.lo, f.hi, stop=lambda pc, n: pc == head, case={it.dispatch: k})

    def opcode_index(self, it, opcode: int) -> int | None:
        """The jump-table entry an opcode byte selects: the table index is the fetched byte, or the
        byte less a bias (`sub eax, 3` before the bound check when the lowest opcode is not 0)."""
        key = it.dispatch
        if key not in self._idx:
            head = self._head(it)
            f = self.func(it.func_lo)
            idx = None
            if head is not None:
                for p in self.ex.run(head, f.lo, f.hi, stop=lambda pc, n: pc == head, case={it.dispatch: 0}):
                    for c in p.cond:  # the test that picked entry 0: on the fetched opcode byte
                        if c.op == "eq" and c.a[1].const == 0 and [x for x in _loads(c.a[0]) if x.a[1] == 1]:
                            idx = c.a[0]
                            break
                    if idx is not None:
                        break
            self._idx[key] = idx
        idx = self._idx[key]
        if idx is None:
            return None
        lds = _loads(idx)
        if len(lds) != 1 or lds[0].a[1] != 1:
            return None
        k = sx.ev(sx.subst(idx, {lds[0]: C(opcode, 8)}), sx.Env(0))
        k = sx.signed(k, idx.w)
        return k if 0 <= k < len(it.targets) else None

    def _opcode(self, text: str, task: dict) -> list[Fact]:
        ms = list(re.finditer(r"\b[Oo]pcode\s+(0x[0-9a-fA-F]+|\d+)\b", text))
        if not ms:
            return []
        it = self._interp(task, text)
        if it is None:
            return []
        out = []
        for j, m in enumerate(ms):
            end = ms[j + 1].start() if j + 1 < len(ms) else len(text)
            clause = text[m.end():end]
            op_ = num(m.group(1))
            k = self.opcode_index(it, op_)
            if k is None:
                continue
            paths = [p for p in self.handler(it, k) if p.end == "stop"]
            if not paths:
                continue
            pcf = sx.S(it.pc + "0")
            for p in paths:
                p.cond = list(p.cond)
            # what the handler does to a register
            op = _op_phrase(clause)
            if op is not None:
                name, fn, ospan = op
                rm = re.search(r"\b" + _REG + r"\b", clause[ospan[0]:ospan[0] + 60] if ospan else clause)
                fams = [fam(rm.group(1))] if rm else [r for r in sx.GPR64 if r not in (it.pc, "rsp")]
                w = width(rm.group(1)) if rm else 32
                verdict, shown = self._effect(paths, fams, w, fn)
                if verdict == "refuted" and w == 64 and self._effect(paths, fams, 32, fn)[0] == "held":
                    # `lea ecx, [rcx+rcx*2]` does triple the counter: the claim named the 64-bit register
                    # for a 32-bit operation. A width slip is not a wrong reading (docs/ACCURACY.md), so
                    # it is neither refuted nor proved, and the claim goes on to the judge.
                    verdict = None
                if verdict is not None:
                    span = (m.end() + ospan[0], m.end() + ospan[1])
                    out.append(Fact("opcode", verdict, f"opcode {op_:#x} {name}", shown,
                                    [it.targets[k]], (m.start(), span[1])))
            # how far it moves the bytecode pointer
            am = re.search(r"\b(?:advances?|increments?|moves?|bumps?|skips?)\b[^.;]{0,50}?\bby\s+" + NUM
                           + r"\s*(?:bytes?)?", clause)
            # "advances rdi by 2" names the bytecode pointer by its register
            if am and (re.search(r"instruction pointer|\bpc\b|\bip\b|bytecode|pointer|program counter|\bbytes?\b",
                                 am.group(0)) or any(fam(r) == it.pc for r in re.findall(r"\b" + _REG + r"\b",
                                                                                          am.group(0)))):
                n = num(am.group(1))
                deltas = set()
                for p in paths:
                    d = sx.sub(p.regs[it.pc], pcf)
                    deltas.add(sx.signed(d.const, 64) if d.const is not None else None)
                if None not in deltas:
                    ok = deltas == {n}
                    out.append(Fact("opcode", "held" if ok else "refuted", f"opcode {op_:#x}: {am.group(0)}",
                                    f"the handler at {it.targets[k]:#x} moves {it.pc} by "
                                    + " or ".join(str(d) for d in sorted(deltas)),
                                    [it.targets[k]], (m.end() + am.start(), m.end() + am.end())))
        return out

    def _effect(self, paths, fams, w, fn) -> tuple[str | None, str]:
        """held if some named register ends as fn(its old value) on every path; refuted if none
        does and every value involved is known."""
        seen, opaque = [], False
        for f in fams:
            old = sx.trunc(S(f + "0"), w)
            ok_all = True
            for p in paths:
                new = sx.trunc(p.regs[f], w)
                if new.opaque:
                    opaque = True
                    ok_all = False
                    break
                same, _, _ = sx.same(new, fn(old), p.cond)
                if same is None:  # no input satisfies the path's conditions as sampled: cannot say
                    opaque = True
                    ok_all = False
                    break
                if same is not True:
                    ok_all = False
                    if new != old:
                        seen.append(f"{sx._subname(f, w) if w < 64 else f} becomes {sx.show(new)}")
                    break
            if ok_all:
                return "held", f"{sx._subname(f, w) if w < 64 else f} becomes {sx.show(sx.trunc(paths[0].regs[f], w))}"
        if opaque:
            return None, ""
        return "refuted", "; ".join(dict.fromkeys(seen)) or "no register changes that way"

    # ------------------------------------------------------------------ returns: what a function hands back
    RET_NUM = re.compile(r"\breturns?\s+(?:the\s+value\s+|the\s+constant\s+)?\(?(-?\s?(?:" + NUM[1:-1] + r"))\)?"
                         r"(?![\w-]*\s*(?:bytes?|elements?|items?|characters?|entries|times))", re.I)
    RET_ARG = re.compile(r"\breturns?\s+(?:the\s+)?(?:original\s+|unchanged\s+)?(?:input\s+)?\(?"
                         r"(rdi|rsi|rdx|rcx|edi|esi|edx|ecx|first argument|second argument|third argument)\)?"
                         r"(?!\s*(?:divided|plus|minus|times|multiplied|shifted|xor|mod\w*|added|[-+*/%&|^<>\[]))", re.I)
    ORD = {"first argument": "rdi", "second argument": "rsi", "third argument": "rdx"}
    ORD_WIN = {"first argument": "rcx", "second argument": "rdx", "third argument": "r8"}

    def ordinal(self, word: str) -> str:
        """The register an ordinal names under the binary's convention ("first argument" is rcx on Windows x64)."""
        return (self.ORD_WIN if sx.win64(self.b) else self.ORD).get(word, word)

    def _rets(self, f):
        """Return values of every path through f, or None when a path is cut off or a value is opaque."""
        paths = self.paths(f)
        if not paths or any(p.end not in ("ret", "exit", "tail") for p in paths):
            return None
        rets = [(p, sx.trunc(p.ret, 32)) for p in paths if p.end == "ret" and p.ret is not None]
        if not rets or any(r.opaque for _, r in rets):
            return None
        return rets

    COND_REG = re.compile(r"^\s*(?:\([^)]{0,30}\)\s*)?,?\s*(?:if|when)\s+(?:the\s+)?(?:input\s+|value\s+(?:in\s+)?)?"
                          r"(rdi|rsi|rdx|rcx|edi|esi|edx|ecx|r8d?|r9d?|first argument|second argument|third argument)"
                          r"\s+(?:is\s+(?:zero|0|null|NULL)\b|==\s*0\b|equals\s+(?:zero|0)\b)", re.I)
    COND_CALL = re.compile(r"^\s*(?:\([^)]{0,30}\)\s*)?,?\s*(?:if|when)\s+(sub_[0-9a-f]+|\w+@plt)\s+returns\s+"
                           r"(?:zero|0|null|NULL)\b", re.I)

    def _ret_condition(self, after: str, f) -> dict | None:
        """The input a "returns K if ..." condition fixes, as symbol values for symex.Env: an argument
        register that is zero, or a call in f that returns zero (every call site to it). None when
        the condition is another shape: then only the value is checked."""
        m = self.COND_REG.match(after)
        if m:
            reg = self.ordinal(m.group(1).lower())
            fam = {"edi": "rdi", "esi": "rsi", "edx": "rdx", "ecx": "rcx", "r8d": "r8", "r9d": "r9"}.get(reg, reg)
            return {fam + "0": 0, "_said": m.group(0).strip()}
        m = self.COND_CALL.match(after)
        if m:
            name = m.group(1).lower().split("@")[0]
            sites = {c.site for p in self.paths(f) for c in p.calls
                     if (c.name or "").split("@")[0].lower() == name
                     or (c.target is not None and f"sub_{c.target:x}" == name)}
            if sites:
                return {**{f"ret@{a:#x}": 0 for a in sites}, "_said": m.group(0).strip()}
        return None

    def _values_under(self, rets, fixed: dict) -> set[int] | None:
        """The 32-bit values the paths allowed by `fixed` return, over sampled inputs; None if no path is."""
        fx = {k: v for k, v in fixed.items() if k != "_said"}
        got: set[int] = set()
        for p, r in rets:
            for e in sx.envs(24, p.cond, fx):
                got.add(sx.ev(r, e) & 0xffffffff)
        return got or None

    def _returns(self, text: str, task: dict) -> list[Fact]:
        out = []
        for m in list(self.RET_NUM.finditer(text)) + list(self.RET_ARG.finditer(text)):
            f = self.clause_func(task, text, m.start())
            if f is None:
                continue
            rets = self._rets(f)
            if rets is None:
                continue
            addrs = [p.addr for p, _ in rets]
            untouched = all(r == sx.trunc(S("rax0"), 32) for _, r in rets)
            shown = " or ".join(dict.fromkeys(sx.show(r) for _, r in rets))
            if untouched:
                out.append(Fact("returns", "refuted", m.group(0), "no path writes eax or rax: the function "
                                "returns no value", addrs, m.span()))
                continue
            # the number may be written "- 1"; an ordinal keeps its space ("first argument" with the space
            # removed matched no register, so "returns the first argument" was refuted for every function)
            word = m.group(1).lower() if m.re is self.RET_ARG else m.group(1).replace(" ", "").lower()
            word = " ".join(word.split())
            if m.re is self.RET_NUM:
                try:
                    v = num(word.lstrip("-")) * (-1 if word.startswith("-") else 1)
                except ValueError:
                    continue
                v32 = v & 0xffffffff
                fixed = self._ret_condition(text[m.end():m.end() + 80], f)
                if fixed:  # "returns -1 if rsi is zero": only the paths that condition allows
                    un = self._untouched_paths(f) or []
                    fx = {k: v for k, v in fixed.items() if k != "_said"}
                    allowed = [p for p in self.paths(f) if p.end == "ret" and sx.satisfiable(p.cond, fx) is not None]
                    if allowed and all(p in un for p in allowed):
                        out.append(Fact("returns", "refuted", m.group(0) + " " + fixed["_said"],
                                        "under that condition the path reaches ret without writing eax or rax: it "
                                        "returns no value", [p.addr for p in allowed][:4], m.span()))
                        continue
                    got = self._values_under(rets, fixed)
                    if got is None or v32 in got:
                        continue
                    out.append(Fact("returns", "refuted", m.group(0) + " " + fixed["_said"],
                                    "under that condition it returns " + " or ".join(
                                        dict.fromkeys(f"{sx.signed(g, 32)}" for g in sorted(got))), addrs, m.span()))
                    continue
                consts = set()
                for _, r in rets:  # a computed value counts only when its form bounds it (setcc: 0 or 1)
                    vs = possible(r)
                    if vs is None:
                        consts = None
                        break
                    consts |= {v & 0xffffffff for v in vs}
                if consts is None:  # a computed value could be anything: nothing is refuted
                    continue
                if v32 in consts:
                    continue  # one path returns it; when it does is not checked here
                out.append(Fact("returns", "refuted", m.group(0), f"every path returns {shown}", addrs, m.span()))
            else:
                reg = self.ordinal(word)
                fam = _FAMS.get(reg[1:], reg) if reg.startswith("e") else reg
                if any(r == sx.trunc(S(fam + "0"), 32) or p.ret == S(fam + "0") for p, r in rets):
                    fixed = self._ret_condition(text[m.end():m.end() + 80], f)
                    if not fixed:
                        continue
                    ok = [p for p, r in rets if sx.satisfiable(p.cond, {k: v for k, v in fixed.items() if k != "_said"})
                          is not None]
                    if not ok or any(r == sx.trunc(S(fam + "0"), 32) or p.ret == S(fam + "0") for p, r in rets
                                     if p in ok):
                        continue
                    out.append(Fact("returns", "refuted", m.group(0) + " " + fixed["_said"],
                                    f"under that condition it returns {' or '.join(dict.fromkeys(sx.show(r) for p, r in rets if p in ok))}",
                                    addrs, m.span()))
                    continue
                out.append(Fact("returns", "refuted", m.group(0), f"no path returns {fam}: they return {shown}",
                                addrs, m.span()))
        return out

    # ------------------------------------------------------------------ switch cases
    def _case(self, text: str, task: dict) -> list[Fact]:
        out = []
        for m in re.finditer(r"\b(?:for |when |with )?(?:the )?(?:input |case |selector )(?:index |value )?" + NUM
                             + r"\b", text, re.I):
            clause = text[m.end():m.end() + 160]
            op = _op_phrase(clause)
            if op is None:
                continue
            f = self.clause_func(task, text, m.start())
            if f is None:
                continue
            jt = [(a, t) for a, t in self.ex.tables.items() if f.lo <= a < f.hi]
            if len(jt) != 1:
                continue
            k = num(m.group(1))
            disp, (table, targets) = jt[0]
            if k >= len(targets):
                continue
            paths = [p for p in self.ex.run(f.lo, f.lo, f.hi, case={disp: k}) if p.end in ("ret", "tail")
                     and disp in p.trace]
            # the index must be an argument register itself, so case k is input k
            if not paths or any(not _index_is_arg(p, k) for p in paths):
                continue
            name, fn, _ = op
            rets = [p.ret for p in paths]
            if any(r is None or r.opaque for r in rets):
                continue
            held, undecided = False, False
            for a in ARGREGS:
                for w in (32, 64):
                    x = sx.trunc(S(a + "0"), w)
                    got = [sx.same(sx.trunc(r, w), fn(x), p.cond)[0] for r, p in zip(rets, paths)]
                    held |= all(g is True for g in got)
                    undecided |= any(g is None for g in got)
            if undecided and not held:
                continue
            out.append(Fact("case", "held" if held else "refuted", m.group(0) + " " + name,
                            f"case {k} at {targets[k]:#x} returns " + " or ".join(dict.fromkeys(
                                sx.show(sx.trunc(r, 32)) for r in rets)), [targets[k]], (m.start(), m.end() + 40)))
        return out

    # ------------------------------------------------------------------ the operations a dispatcher performs
    OPWORDS = {"addition": "add", "adds": "add", "subtraction": "sub", "subtracts": "sub",
               "multiplication": "mul", "multiplies": "mul", "division": "div", "divides": "div",
               "divide": "div", "negation": "neg", "negates": "neg", "xor": "xor", "shift": "shift",
               "shifts": "shift", "modulo": "mod"}

    def _ops(self, text: str, task: dict) -> list[Fact]:
        words = re.findall(r"\b(" + "|".join(self.OPWORDS) + r")\b", text, re.I)
        listed = {self.OPWORDS[w.lower()] for w in words}
        if len(listed) < 3 or not re.search(r"\b(cases?|handlers?|opcodes?|operations?|dispatch)", text, re.I):
            return []
        f = None
        it = self._interp(task, text)
        cases: list[list[sx.Path]] = []
        if it is not None:
            cases = [[p for p in self.handler(it, k) if p.end == "stop"] for k in range(len(it.targets))]
            fams = [r for r in sx.GPR64 if r not in (it.pc, "rsp")]
        else:
            f = self.clause_func(task, text, len(text))
            if f is None:
                return []
            jt = [(a, t) for a, t in self.ex.tables.items() if f.lo <= a < f.hi]
            if len(jt) != 1:
                return []
            disp, (_, targets) = jt[0]
            cases = [[p for p in self.ex.run(f.lo, f.lo, f.hi, case={disp: k}) if p.end == "ret"]
                     for k in range(len(targets))]
            fams = None
        found: set[str] = set()
        for paths in cases:
            for p in paths:
                if sx.satisfiable(p.cond) is None:  # a case the sampler cannot enter: not classified
                    return []
                vals = ([(sx.trunc(p.regs[r], 32), sx.trunc(S(r + "0"), 32)) for r in fams] if fams is not None
                        else [(sx.trunc(p.ret, 32), sx.trunc(S(a + "0"), 32)) for a in ARGREGS if p.ret is not None])
                for new, old in vals:
                    if new.opaque:
                        return []
                    if new == old:
                        continue
                    found |= _classify(new, old, p.cond)
        missing = sorted(listed - found)
        say = ", ".join(dict.fromkeys(w.lower() for w in words))
        if missing:
            return [Fact("ops", "refuted", say, f"no case performs {', '.join(missing)}; the cases perform "
                         + ", ".join(sorted(found)), [it.dispatch] if it else [f.lo], (0, 0))]
        return [Fact("ops", "held", say, "every operation listed is performed by some case", [], (0, 0))]

    # ------------------------------------------------------------------ shift by width-1
    def _signbit(self, text: str, task: dict) -> list[Fact]:
        m = re.search(r"\bshift\w*\b[^.;]{0,60}?\bby\s+(0x3f|63|0x1f|31)\b(?:\s*bits?)?[^.;]{0,80}?"
                      r"\b(non-?zero|zero|negative|sign|positive)\b", text, re.I)
        if not m:
            return []
        k = num(m.group(1))
        f = self.clause_func(task, text, m.start())
        if f is None:
            return []
        ins = [i for i in self.b.decode(f.lo, f.hi) if i.mnemonic == "shr" and i.text.endswith(f", {k:#x}")]
        if not ins:
            return []
        w = k + 1
        x = S("x", w)
        got = sx.cmp("ne", sx.shift("lshr", x, C(k, w)), C(0, w))
        want = {"non-zero": sx.cmp("ne", x, C(0, w)), "nonzero": sx.cmp("ne", x, C(0, w)),
                "zero": sx.cmp("eq", x, C(0, w)), "negative": sx.cmp("slt", x, C(0, w)),
                "sign": sx.cmp("slt", x, C(0, w)), "positive": sx.lnot(sx.cmp("sle", x, C(0, w)))}[
            m.group(2).lower().replace("non zero", "non-zero")]
        same, e, _ = sx.same(sx.ext("zext", got, 8), sx.ext("zext", want, 8))
        found = (f"{ins[0].text} at {ins[0].addr:#x} keeps only the sign bit: 1 when the value is negative"
                 + (f" (for x = {sx.signed(e.sym('x', w), w)} it gives {sx.ev(got, e)}, the claim gives "
                    f"{sx.ev(want, e)})" if e else ""))
        return [Fact("signbit", "held" if same else "refuted", m.group(0), found, [ins[0].addr], m.span())]

    # ------------------------------------------------------------------ which outcome of a compare a call is on
    def _branch(self, text: str, task: dict) -> list[Fact]:
        if not re.search(r"depending on|either\b|otherwise|\bif\b[^.;]*\bmatch|only if|\belse\b|if they differ",
                         text, re.I):
            return []
        names = re.findall(r"\b(" + "|".join(CMP_FUNCS) + r")\b", text)
        if not names:
            return []
        f = self.clause_func(task, text, text.find(names[0]))
        if f is None:
            return []
        paths = [p for p in self.paths(f) if p.end in ("ret", "exit", "tail")]
        cmps = [c for p in paths for c in p.calls if c.name in CMP_FUNCS]
        sites = {c.site for c in cmps}
        if len(sites) != 1:
            return []
        site = sites.pop()
        cmp_args = {a for c in cmps for a in c.args[:2]}
        ret = sx.trunc(S(f"ret@{site:#x}"), 32)
        iszero = sx.cmp("eq", ret, C(0, 32))
        outcome = {}
        for i, p in enumerate(paths):
            if not any(c.site == site for c in p.calls):
                continue
            a = sx.always(iszero, p.cond)
            b = sx.always(sx.lnot(iszero), p.cond)
            outcome[i] = "match" if a else ("differ" if b else None)
        targets = []
        for h in HEX.findall(text):
            v = int(h, 16)
            if not self.is_addr(v) or self.b.in_code(v):
                continue
            if any(_points(a, v) for a in cmp_args):
                continue
            targets.append(v)
        if not targets:
            return []
        out = []
        pol = _polarity(text, targets)
        for t in dict.fromkeys(targets):
            on = set()
            sites_t = set()
            for i, p in enumerate(paths):
                if outcome.get(i) is None:
                    continue
                for c in p.calls:
                    if c.site != site and c.n > next(x.n for x in p.calls if x.site == site) and \
                            any(_points(a, t) for a in c.args[:4]):
                        on.add(outcome[i])
                        sites_t.add(c.site)
            if not on:
                continue
            want = pol.get(t)
            both = on == {"match", "differ"}
            span = _span_of(text, t)
            desc = (f"the call with {t:#x} at " + ", ".join(f"{s:#x}" for s in sorted(sites_t))
                    + (" runs whether or not " if both else " runs only when ")
                    + (f"{names[0]} at {site:#x} matches" if both else
                       f"{names[0]} at {site:#x} {'matches' if 'match' in on else 'differs'}"))
            if want is None:
                res = "refuted" if both else "held"
            else:
                res = "held" if on == {want} else "refuted"
            out.append(Fact("branch", res, f"the call with {t:#x} depends on {names[0]}", desc,
                            sorted(sites_t) + [site], span))
        return out

    # ------------------------------------------------------------------ is a register used as a pointer
    def _pointer(self, text: str, task: dict) -> list[Fact]:
        pats = [r"\b(?:pointer|buffer|string|structure|struct|array|list|table|address)\s+(?:pointed\s+to\s+|"
                r"referenced\s+|held\s+|passed\s+)?(?:by|in)\s+(?:register\s+)?" + _REG + r"\b",
                r"\b(?:takes|receives|gets) a pointer (?:in|as) " + _REG + r"\b",
                r"\b(?:takes|receives|gets) a pointer (?:argument|parameter) \(\s*" + _REG + r"\s*\)",
                r"\busing " + _REG + r" as (?:the |a )?(?:buffer|pointer|destination|source)\b" + _NOTLEN,
                r"\b" + _REG + r" (?:as|is) (?:the |a )?(?:buffer|pointer)\b" + _NOTLEN]
        out = []
        done = set()
        for pat in pats:
            for m in re.finditer(pat, text, re.I):
                reg = m.group(1)
                fm = fam(reg)
                if fm not in ARGREGS or self.b.bitness != 64 or sx.win64(self.b):
                    continue
                f = self.clause_func(task, text, m.start())
                if f is None or (f.lo, fm) in done:
                    continue
                done.add((f.lo, fm))
                used, how = self.pointer_use(f, fm, 2)
                if used is None:
                    continue
                if used:
                    out.append(Fact("pointer", "held", m.group(0), f"{fm} is used as an address: {how}",
                                    [], m.span()))
                else:
                    uses = [i for i in self.b.decode(f.lo, f.hi)
                            if re.search(r"\b(" + "|".join(_names_of(fm)) + r")\b", i.text)][:4]
                    out.append(Fact("pointer", "refuted", m.group(0),
                                    f"{fm} is never used as a memory address in {f.name} or the functions it is "
                                    f"passed to ({how}); its uses: "
                                    + "; ".join(f"{i.addr:#x}: {i.text}" for i in uses),
                                    [i.addr for i in uses], m.span()))
        return out

    def pointer_use(self, f, fm: str, depth: int) -> tuple[bool | None, str]:
        """(True, where) if the entry value of fm is dereferenced in f, or in a callee it is passed
        to; (False, why) if every path is followed and it never is; (None, why) if it escapes
        somewhere this cannot follow (an import, memory, the return value) or a path was cut."""
        r0 = S(fm + "0")
        paths = self.paths(f)
        if any(p.end in ("cap", "unknown") for p in paths) and not any(p.end in ("ret", "exit", "tail") for p in paths):
            return None, "no complete path"
        escapes = []
        for p in paths:
            for at, a, nb, kind in p.derefs:
                if _base(a, r0):
                    return True, f"{f.name} at {at:#x}"
            for c in p.calls:
                for j, arg in enumerate(c.args):
                    if _base(arg, r0):
                        escapes.append((c, j))
            if p.ret is not None and _base(p.ret, r0):
                return None, "returned"
            if any(_base(v, r0) and not _base(a, S("rsp0")) for _, a, v in p.stored):
                return None, "stored to memory"  # where it goes from there is not followed
        for c, j in escapes:
            if j >= len(ARGREGS):
                return None, "passed beyond the register arguments"
            callee = self.func(c.target) if c.target is not None and c.name not in self._imports else None
            if callee is None or depth <= 0:
                return None, f"passed to {c.name or 'an indirect call'} at {c.site:#x}"
            used, how = self.pointer_use(callee, ARGREGS[j], depth - 1)
            if used is not False:
                return used, how
        if any(p.end == "cap" for p in paths):
            return None, "a path was cut at the loop cap"
        # An instruction symex does not model (movsd xmm0, [rdi+0x10]) records no dereference: if the
        # register is written inside brackets anywhere in f, its use as an address cannot be ruled out.
        regs = "|".join(_names_of(fm))
        odd = {int(u.split(":")[0], 16) for p in paths for u in p.unmodelled if u.startswith("0x")}
        if any(i.addr in odd and re.search(r"\[[^\]]*\b(?:" + regs + r")\b[^\]]*\]", i.text)
               for i in self.b.decode(f.lo, f.hi)):
            return None, "an address expression names it in an instruction this does not model"
        return False, "all paths followed"

    # ------------------------------------------------------------------ loop direction
    def _direction(self, text: str, task: dict) -> list[Fact]:
        m = re.search(r"\b(backwards?|in reverse|reverse order|from the end)\b", text, re.I)
        if not m:
            return []
        f = self.clause_func(task, text, m.start())
        if f is None:
            return []
        from .cfg import build
        blocks = build(self.b, f.lo, f.hi, self.ex.name)
        heads = sorted({s for bl in blocks for s in bl.succs if s <= bl.start})
        deltas: list[tuple[int, int]] = []
        for h in heads:
            for p in self.ex.run(h, f.lo, f.hi, stop=lambda pc, n, h=h: pc == h):
                if p.end != "stop":
                    continue
                m_ = {S(r + "0"): p.regs[r] for r in sx.GPR64}
                for at, a, nb, kind in p.derefs:
                    if kind != "r" or not a.syms() or any(n.startswith(("fs:", "gs:")) for n in a.syms()):
                        continue
                    d = sx.sub(sx.subst(a, m_), a)
                    if d.const is not None and d.const:
                        deltas.append((at, sx.signed(d.const, d.w)))
        if not deltas:
            return []
        fwd = [d for d in deltas if d[1] > 0]
        back = [d for d in deltas if d[1] < 0]
        if back:
            return [Fact("direction", "held", m.group(0), "a loop reads memory at decreasing addresses",
                         [a for a, _ in back][:3], m.span())]
        return [Fact("direction", "refuted", m.group(0),
                     "every loop reads memory at increasing addresses: "
                     + "; ".join(f"{a:#x} moves by +{d} per iteration" for a, d in dict.fromkeys(fwd)),
                     [a for a, _ in fwd][:3], m.span())]

    # ------------------------------------------------------------------ a call's result copied to a register
    def _moved(self, text: str, task: dict) -> list[Fact]:
        out = []
        for m in re.finditer(r"\b(?:(?:moved|copied)\s+(?:in|into|to)|(?:stored|saved|placed)\s+into)\s+(?:the\s+)?"
                             r"(?:register\s+)?" + _REG + r"\b", text, re.I):
            reg = m.group(1)
            fm = fam(reg)
            before = text[:m.start()]
            names = [n for n in re.findall(r"\b(sub_[0-9a-fA-F]+|\w+)(?:@plt)?\b", before)
                     if n.startswith("sub_") or n in self._imports]
            if not names or fm is None:
                continue
            callee = names[-1]
            tgt = int(callee[4:], 16) if callee.startswith("sub_") else None
            for f in self.scope(task, text):
                facts = []
                for p in self.paths(f):
                    for c in p.calls:
                        if not ((tgt is not None and c.target == tgt) or (tgt is None and c.name == callee)):
                            continue
                        wr = next(((at, v) for at, ff, v, n in p.writes if ff == fm and n > c.n), None)
                        if wr is None:
                            continue
                        at, v = wr
                        rv = sx.trunc(c.ret, v.w)
                        if not v.has(c.ret) and not v.has(rv):
                            continue
                        same, _, _ = sx.same(v, rv)
                        if same is None:
                            continue
                        ins = next((i for i in self.b.decode(at, at + 15)[:1]), None)
                        facts.append(Fact("moved", "held" if same else "refuted", m.group(0),
                                          f"{at:#x}: {ins.text if ins else ''} sets {reg} to {sx.show(v)}",
                                          [c.site, at], m.span()))
                if facts:
                    out.append(facts[0])
                    break
        return out

    # ------------------------------------------------------------------ which argument holds the caller's input
    SWAP_RE = re.compile(r"\bcompar\w+\b[^.;]{0,120}?\b(?:input|argument|parameter)s?\b[^.;()]{0,30}?"
                         r"(?:\bin\s+|\(\s*(?:passed\s+in\s+)?)" + _REG + r"\b", re.I)

    def _swapped(self, text: str, task: dict) -> list[Fact]:
        """ "compares each against the input string in rsi": at the compare call, is that register the
        function's own input? Refuted only when it is not (a table entry, a constant) while the
        compare's other argument is: the claim put the input in the wrong register. An input that
        reaches neither argument directly (through a global, a callee's result) gives no verdict."""
        out = []
        for m in self.SWAP_RE.finditer(text):
            fm = fam(m.group(1))
            if fm not in ARGREGS[:2] or self.b.bitness != 64 or sx.win64(self.b):
                continue
            if width(m.group(1)) != 64:  # "compares the input (edi) with 1" is about a number, not the strings
                continue
            f = self.clause_func(task, text, m.start())
            if f is None:
                continue
            calls = [c for c in self.calls([f]) if c.name in CMP_FUNCS and len(c.args) >= 2]
            if not calls:
                continue
            j = ARGREGS.index(fm)
            mine = [_from_entry(c.args[j]) for c in calls]
            other = [_from_entry(c.args[1 - j]) for c in calls]
            if None in mine or None in other:
                continue
            sites = [c.site for c in calls]
            if all(mine):
                out.append(Fact("swapped", "held", m.group(0), f"{fm} at {calls[0].name} holds a value from the "
                                f"function's own arguments: {sx.show(calls[0].args[j])}", sites, m.span()))
            elif not any(mine) and all(other):
                out.append(Fact("swapped", "refuted", m.group(0),
                                f"at {calls[0].name} ({', '.join(f'{a:#x}' for a in sites[:3])}) {fm} holds "
                                f"{sx.show(calls[0].args[j])}, which does not come from the function's arguments; "
                                f"{ARGREGS[1 - j]} does: {sx.show(calls[0].args[1 - j])}", sites, m.span()))
        return out

    # ------------------------------------------------------------------ "into the same buffer"
    SAME_RE = re.compile(r"\b(?:in|into|to)\s+the\s+same\s+(?:stack\s+)?buffer\b", re.I)
    COPIERS = {"strcpy": 0, "strncpy": 0, "memcpy": 0, "memmove": 0, "strcat": 0, "strncat": 0, "stpcpy": 0,
               "sprintf": 0, "snprintf": 0, "lstrcpyA": 0, "lstrcpyW": 0}
    FILLERS = {"read": 1, "fgets": 0, "gets": 0, "recv": 1, "fread": 0, "memset": 0, "getline": 0, "scanf": 1,
               "__isoc99_scanf": 1, **COPIERS}

    def _same_buffer(self, text: str, task: dict) -> list[Fact]:
        """ "copies it into the same stack buffer": the copy's destination against the stack buffers the
        earlier calls on the path wrote. Two stack buffers are the same only at the same offset."""
        m = self.SAME_RE.search(text)
        if not m:
            return []
        funcs = self.scope(task, text)
        for h in HEX.findall(text):  # a flow or module claim names the call site, not the function
            f = function_at(self.b, int(h, 16)) if self.b.in_code(int(h, 16)) else None
            if f is not None and f not in funcs:
                funcs.append(f)
        named = {int(h, 16) for h in HEX.findall(text)}
        rsp = S("rsp0")
        for f in funcs:
            verdicts, sites, shown = set(), [], ""
            for p in self.paths(f):
                copies = [c for c in p.calls if (c.name or "").lstrip("_").replace("chk", "").strip("_") in self.COPIERS
                          or c.name in self.COPIERS]
                copies = [c for c in copies if c.site in named] or copies
                if len({c.site for c in copies}) != 1:
                    continue
                cp = copies[0]
                dst = cp.args[0]
                if not _stack(dst, rsp):
                    continue
                before = [(c, c.args[self.FILLERS[c.name]]) for c in p.calls
                          if c.n < cp.n and c.name in self.FILLERS and len(c.args) > self.FILLERS[c.name]]
                before = [(c, a) for c, a in before if _stack(a, rsp)]
                if not before:
                    continue
                same = [c for c, a in before if a is dst]
                verdicts.add(bool(same))
                sites = [cp.site] + [c.site for c, _ in before]
                shown = (f"{cp.name} at {cp.site:#x} writes to {sx.show(dst)}; "
                         + "; ".join(f"{c.name} at {c.site:#x} wrote {sx.show(a)}" for c, a in before[:3]))
            if verdicts == {True}:
                return [Fact("same buffer", "held", m.group(0), shown, sites, m.span())]
            if verdicts == {False}:
                return [Fact("same buffer", "refuted", m.group(0), shown + ": another buffer", sites, m.span())]
        return []

    # ------------------------------------------------------------------ the range a switch index may take
    CASES_RE = re.compile(r"\b(\d+|" + "|".join(("two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
                                                    "eleven", "twelve")) + r")\s+(?:distinct\s+|different\s+|"
                          r"switch\s+)?cases\b", re.I)
    _WORDS = {w: k for k, w in enumerate(("two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
                                          "eleven", "twelve"), 2)}

    def _case_count(self, text: str, task: dict) -> list[Fact]:
        """ "a switch with 9 cases" against the function's one jump table. The table's size, or one more
        for a claim that counts the default, holds; any other number is refuted."""
        out = []
        for m in self.CASES_RE.finditer(text):
            f = self.clause_func(task, text, m.start())
            if f is None:
                continue
            jt = [(a, t) for a, t in self.ex.tables.items() if f.lo <= a < f.hi]
            if len(jt) != 1:
                continue
            disp, (_, targets) = jt[0]
            said = self._WORDS.get(m.group(1).lower()) or int(m.group(1))
            n = len(targets)
            out.append(Fact("cases", "held" if said in (n, n + 1) else "refuted", m.group(0),
                            f"the jump table at {disp:#x} has {n} entries", [disp], m.span()))
        return out

    RANGE_RE = re.compile(r"\b(?:range|index|indices|inputs?|values?|cases?|selector)\b[^.;\[]{0,40}?"
                          r"\[\s*(\d+)\s*,\s*(\d+)\s*([\)\]])", re.I)

    def _index_range(self, text: str, task: dict) -> list[Fact]:
        """ "within the range [0, 6)" for a switch whose bound check is `cmp edi, 6; ja`: the table has
        seven entries, so 6 is a valid index. Read only for a function with one jump table that an
        argument register indexes from 0."""
        out = []
        for m in self.RANGE_RE.finditer(text):
            lo, hi = int(m.group(1)), int(m.group(2))
            last = hi - 1 if m.group(3) == ")" else hi
            f = self.clause_func(task, text, m.start())
            if f is None or lo != 0:
                continue
            jt = [(a, t) for a, t in self.ex.tables.items() if f.lo <= a < f.hi]
            if len(jt) != 1:
                continue
            disp, (_, targets) = jt[0]
            paths = [p for p in self.ex.run(f.lo, f.lo, f.hi, case={disp: 0}) if disp in p.trace]
            if not paths or any(not _index_is_arg(p, 0) for p in paths):
                continue
            n = len(targets)
            out.append(Fact("range", "held" if last == n - 1 else "refuted", m.group(0),
                            f"the jump table at {disp:#x} has {n} entries: the index runs 0 to {n - 1} inclusive",
                            [disp], m.span()))
        return out

    # ------------------------------------------------------------------ which side of a threshold returns K
    THRESH_RE = re.compile(r"\breturn(?:s|ing)?\s+(0x[0-9a-fA-F]+|\d+)\s+(?:if|when)\b([^.;]{0,80})", re.I)
    _ABOVE = re.compile(r"(?i)\b(?:greater|exceeds?|exceeded|above|more than|larger|over)\b")
    _BELOW = re.compile(r"(?i)\b(?:less|below|under|within|smaller|fewer|shorter)\b")

    def _threshold(self, text: str, task: dict) -> list[Fact]:
        """ "compares the gap against 0x5f5e100 and returns 1 if it is within the limit": on which side
        of the constant does the function return that value? Decided on sampled inputs, and only when
        the return value follows the comparison on every sample (a second way to return it gives no
        verdict)."""
        out = []
        for m in self.THRESH_RE.finditer(text):
            clause = m.group(2).split(",")[0]
            above, below = bool(self._ABOVE.search(clause)), bool(self._BELOW.search(clause))
            if above == below:
                continue
            f = self.clause_func(task, text, m.start())
            rets = self._rets(f) if f is not None else None
            if not rets:
                continue
            k = num(m.group(1)) & 0xffffffff
            nums = {num(h) for h in re.findall(NUM, text)} - {k}
            cmps = {}
            for p, r in rets:
                for x in [r, *p.cond]:
                    for node in sx._walk(x):
                        if node.op in ("ult", "ule", "slt", "sle"):
                            for side, c in ((node.a[0], node.a[1]), (node.a[1], node.a[0])):
                                if c.op == "c" and c.a[0] > 255 and c.a[0] in nums and not side.opaque:
                                    cmps[(side, c.a[0], node.op[0] == "s")] = 1
            if len(cmps) != 1:
                continue
            (x, limit, is_signed), = cmps
            hi_k = lo_k = hi_other = lo_other = 0
            for p, r in rets:
                for e in sx.envs(48, p.cond):
                    v = sx.ev(x, e)
                    v = sx.signed(v, x.w) if is_signed else v
                    if v == limit:
                        continue
                    is_k = (sx.ev(r, e) & 0xffffffff) == k
                    if v > limit:
                        hi_k += is_k
                        hi_other += not is_k
                    else:
                        lo_k += is_k
                        lo_other += not is_k
            if min(hi_k + hi_other, lo_k + lo_other) < 4:
                continue
            if hi_k and not lo_k and not hi_other:
                side = "above"
            elif lo_k and not hi_k and not lo_other:
                side = "below"
            else:
                continue
            ok = (side == "above") == above
            out.append(Fact("threshold", "held" if ok else "refuted", m.group(0).strip(),
                            f"{f.name} returns {k} only when {sx.show(x)} is {side} {limit:#x} ({limit})",
                            [p.addr for p, _ in rets][:3], m.span()))
        return out

    # ------------------------------------------------------------------ shift amounts
    def _shift(self, text: str, task: dict) -> list[Fact]:
        out = []
        for m in re.finditer(r"\bshift(?:s|ing)?\s+" + _REG + r"\s+(left|right)\s+by\s+" + NUM
                             + r"(?:\s*bits?)?(?:\s+at\s+(0x[0-9a-fA-F]+))?", text, re.I):
            reg, side, n, at = m.group(1), m.group(2).lower(), num(m.group(3)), m.group(4)
            f = self.clause_func(task, text, m.start())
            if f is None:
                continue
            mns = ("shl", "sal") if side == "left" else ("shr", "sar")
            fm = fam(reg)
            cand = [i for i in self.b.decode(f.lo, f.hi) if i.mnemonic in mns and fam(i.text.split()[1].rstrip(","))
                    == fm]
            if at:
                cand = [i for i in cand if i.addr == int(at, 16)] or \
                       [i for i in self.b.decode(int(at, 16), int(at, 16) + 15)[:1]
                        if self.func(int(at, 16)) == f]
            if not cand:
                continue
            amounts = set()
            for i in cand:
                mm = re.search(r",\s*(0x[0-9a-f]+|\d+)$", i.text)
                amounts.add(num(mm.group(1)) if mm and i.mnemonic in mns else None)
            if None in amounts:
                continue
            ok = n in amounts
            out.append(Fact("shift", "held" if ok else "refuted", m.group(0),
                            "; ".join(f"{i.addr:#x}: {i.text}" for i in cand[:3]), [i.addr for i in cand[:3]],
                            m.span()))
        return out


# ---------------------------------------------------------------------- helpers
def _loads(x: X) -> list[X]:
    """The memory loads inside x."""
    out, stack = [], [x]
    while stack:
        y = stack.pop()
        if y.op == "ld":
            out.append(y)
            continue
        stack.extend(sx._kids(y))
    return out


def _names_of(fm: str) -> list[str]:
    if fm.startswith("r") and fm[1:].isdigit():
        return [fm, fm + "d", fm + "w", fm + "b"]
    b = fm[1:]
    return [fm, "e" + b, b] + ({"si": ["sil"], "di": ["dil"]}.get(b, []))


def _base(a: X, r0: X) -> bool:
    """r0 (a 64-bit entry register) is the base of address a: a term with coefficient 1."""
    c, terms = sx._lin_parts(a)
    if terms.get(r0) == 1:
        return True
    return any(_base(t, r0) for t in terms if t.op == "ld")


def _from_entry(v: X) -> bool | None:
    """Does the value come from the function's own argument registers (directly or through memory
    they point to)? None when it holds a value the executor does not know."""
    if v.opaque:
        return None
    return any(n in {r + "0" for r in ARGREGS} for n in v.syms())


def _stack(a: X, rsp: X) -> bool:
    """a is an address in the function's own frame: the entry stack pointer plus a constant."""
    c, terms = sx._lin_parts(a)
    return terms == {rsp: 1}


def _points(arg: X, addr: int) -> bool:
    """The argument is the address, or the pointer stored at it."""
    if arg.const == addr:
        return True
    return arg.op == "ld" and arg.a[0].const == addr


def _index_is_arg(p: sx.Path, k: int) -> bool:
    for c in p.cond:
        for r in ARGREGS:
            for w in (32, 64):
                if c == sx.cmp("eq", sx.ext("zext", sx.trunc(S(r + "0"), w), 64), C(k, 64)) or \
                        c == sx.cmp("eq", sx.trunc(S(r + "0"), w), C(k, w)):
                    return True
    return False


def _classify(new: X, old: X, cond) -> set[str]:
    out = set()
    w = new.w
    if sx.same(new, sx.neg(old), cond)[0]:
        out.add("neg")
    for k in range(2, 17):
        if sx.same(new, sx.mul(old, C(k, w)), cond)[0]:
            out.add("mul")
            if k & (k - 1) == 0:
                out.add("shift")
        for op in ("sdiv", "udiv"):
            if sx.same(new, X(op, (old, C(k, w)), w), cond)[0]:
                out.add("div")
        if sx.same(new, sx.shift("ashr", old, C(k - 1, w)), cond)[0] or \
                sx.same(new, sx.shift("lshr", old, C(k - 1, w)), cond)[0]:
            out.add("shift")
    if new.op == "mul" or (new.op == "lin" and any(t == old and sx.signed(c, w) not in (1, -1) for t, c in new.a[1])):
        out.add("mul")
    if new.op == "xor" and (old in new.a):
        out.add("xor")
    if new.op in ("lshr", "ashr", "shl"):
        out.add("shift")
    d = sx.sub(new, old)
    if not d.has(old) and d.const != 0:
        c, terms = sx._lin_parts(d)
        if d.const is not None:
            out.add("add" if 0 < sx.signed(d.const, w) else "sub")
        elif all(sx.signed(v, w) < 0 for v in terms.values()):
            out.add("sub")
        else:
            out.add("add")
    return out


def _op_phrase(clause: str):
    """The first arithmetic operation named in clause: (name, function of the old value, span)."""
    pats = [
        (r"\bdoubles?\b|\bdoubling\b", "doubles", lambda x: sx.mul(x, C(2, x.w))),
        (r"\btriples?\b|\btripling\b", "triples", lambda x: sx.mul(x, C(3, x.w))),
        (r"\bquadruples?\b", "quadruples", lambda x: sx.mul(x, C(4, x.w))),
        (r"\bhalves\b|\bhalving\b", "halves", lambda x: X("sdiv", (x, C(2, x.w)), x.w)),
        (r"\bnegates?\b|\bnegation\b", "negates", lambda x: sx.neg(x)),
        (r"\bmultipl(?:ies|y|ication)\b[^.;]{0,25}?\bby\s+" + NUM, "multiplies", None),
        (r"\bdivi(?:des?|sion)\b[^.;]{0,25}?\bby\s+" + NUM, "divides", None),
        (r"\bdivision-by-(\d+)", "divides", None),
        (r"\bincrements?\b(?![^.;]{0,30}\bby\b)", "increments", lambda x: sx.add(x, C(1, x.w))),
        (r"\bdecrements?\b(?![^.;]{0,30}\bby\b)", "decrements", lambda x: sx.add(x, C(-1, x.w))),
    ]
    best = None
    for pat, name, fn in pats:
        m = re.search(pat, clause, re.I)
        if m and (best is None or m.start() < best[2][0]):
            if fn is None:
                k = num(m.group(1))
                if name == "multiplies":
                    fn = (lambda k: lambda x: sx.mul(x, C(k, x.w)))(k)
                else:
                    fn = (lambda k: lambda x: X("sdiv", (x, C(k, x.w)), x.w))(k)
                name = f"{name} by {k}"
            best = (name, fn, m.span())
    return best


def _polarity(text: str, targets: list[int]) -> dict[int, str]:
    """Which compare outcome the claim puts each address on: after a 'match' phrase -> match,
    after 'otherwise'/'else'/'differ' -> the other one. Unplaced addresses are left out."""
    out = {}
    low = text.lower()
    marks = []
    for m in re.finditer(r"\b(match(?:es)?|equal|are the same|eax\s*==\s*0|== ?0|returns 0|succeeds?)\b", low):
        marks.append((m.start(), "match"))
    for m in re.finditer(r"\b(differ|do not match|does not match|don't match|mismatch|non-?zero|!= ?0|fails?)\b", low):
        marks.append((m.start(), "differ"))
    for m in re.finditer(r"\b(otherwise|else)\b", low):
        marks.append((m.start(), "flip"))
    marks.sort()
    if not marks or re.search(r"\beither\b|depending on", low):
        return out
    for t in targets:
        pos = _span_of(text, t)[0]
        cur = None
        for p, kind in marks:
            if p > pos:
                break
            cur = ({"match": "differ", "differ": "match"}.get(cur) if kind == "flip" else kind)
        if cur:
            out[t] = cur
    return out


def _span_of(text: str, v: int) -> tuple[int, int]:
    for m in HEX.finditer(text):
        if int(m.group(0), 16) == v:
            return m.span()
    return (0, 0)


NEGATION = re.compile(r"(?i)\b(?:not|never|no|none|without|cannot|neither|nor|unable|unless|except|instead of|"
                      r"rather than|fails? to|lacks?)\b|n't\b")
_CLAUSE_END = re.compile(r"[.;:](?:\s|$)|,\s+(?:and|but|then|while|whereas)\b|\b(?:but|whereas)\b")


def _negated(text: str, span: tuple[int, int]) -> bool:
    """Is the statement at span inside a negated clause? The clause runs from the last sentence or
    clause break before the statement to its end; a statement with no span is the whole claim."""
    a, b = span
    if b <= a:
        return bool(NEGATION.search(text))
    start = 0
    for m in _CLAUSE_END.finditer(text, 0, a):
        start = m.end()
    return bool(NEGATION.search(text, start, b))


def _covered(text: str, spans: list[tuple[int, int]]) -> bool:
    """Whether the checked spans leave at most a few content words of the claim unchecked."""
    keep = list(text)
    for a, b in spans:
        for i in range(a, min(b, len(keep))):
            keep[i] = " "
    rest = "".join(keep)
    # a number left unchecked is content ("9 in esi"); a hex address is a citation, not a statement
    nums = [n for n in re.findall(r"(?<!opcode )(?<!Opcode )\b(0x[0-9a-fA-F]+|\d+)\b", FUNC.sub(" ", rest))
            if not (n.lower().startswith("0x") and int(n, 16) >= 0x1000)]
    rest = FUNC.sub(" ", HEX.sub(" ", rest))
    words = [w for w in re.findall(r"[A-Za-z][A-Za-z'-]+", rest) if w.lower() not in STOP and not fam(w)]
    return len(words) + len(nums) <= 1


def check_claims(binary, task: dict, claims: list[dict], checker: Checker | None = None) -> list[Check]:
    ck = checker or Checker(binary)
    return [ck.check(c, task) for c in claims]

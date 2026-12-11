"""Check claims against what the program did when it ran (trace.py): the `by: "trace"` checks.

A run is ground truth for what it covered and silent about the rest, so the shapes here only use
what a run can show without guessing about the paths it did not take:

- returns:  "sub_X returns 0", "returns 0 or 1", "returns a boolean", said with no condition. Refuted
            when a run saw the function return a value the claim does not allow (compared as 32- and
            64-bit, booleans also as 8-bit). Never proved: a run does not see every path.
- given:    "sub_X(5) returns 120", "given 5, it returns 120". Proved when every recorded call with
            that argument returned that value, refuted when one returned something else (if the
            input could be any of several arguments, only when no reading of it fits).
- noreturn: "sub_X does not return" / "never returns": refuted when a run saw it return.
- calls:    "sub_X calls puts" proved when a run saw that call made from sub_X's own call
            instruction (the return address is checked against the code); "does not call / never
            calls puts" refuted the same way.
- effects:  network, files, running commands, console output and input. "sub_X connects to the
            network" proved, and "does not use the network" refuted, by a socket, connect or file
            open made while sub_X was on the stack (so a helper's effect counts as its caller's).
            Loader and C-library housekeeping (opening /etc, /usr, /proc ...; Unix sockets) does
            not count. An address or port in the claim must match the one the run connected to.

Facts use claimcheck's Fact and Check, so a claim's verdict is combined with the symbolic checks'
(Combined) and review treats both alike: refuted is struck, proved skips the judge.
"""

from __future__ import annotations

import re

from .claimcheck import Check, Fact, _covered
from .inventory import function_at, function_starting
from .trace import Trace

VERSION = "tracecheck-1"
FUNC = re.compile(r"\bsub_([0-9a-fA-F]+)\b")
VAL = r"(-?0x[0-9a-fA-F]+|-?\d+|true|false|zero|one|null|NULL)"
COND = re.compile(r"\b(if|when|whenever|unless|otherwise|else|on (?:success|failure|error)|depending|whether|"
                  r"once|until|after|before|while|provided|only if|except|in case|success|fail\w*|error)\b", re.I)
CALLISH = re.compile(r"\b(calls?|whose|result of|checks?|tests?|compares?|whether|if|from|of the call|"
                     r"value of|given|with|for)\b|@plt|\w\(", re.I)
NEG_NORET = re.compile(r"\b(?:does not|doesn't|never|will not|won't)\s+returns?\b|\bnoreturn\b|\bnon-returning\b", re.I)
CALL_POS = re.compile(r"\b(?:calls?|invokes?|calling|invoking)\s+(?:the\s+)?(?:function\s+|import\s+)?"
                      r"(sub_[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]*)(?:@plt)?\b")
CALL_NEG = re.compile(r"\b(?:does not|doesn't|never|not)\s+(?:directly\s+)?(?:call|invoke)\s+(?:the\s+)?"
                      r"(?:function\s+|import\s+)?(sub_[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]*)(?:@plt)?\b", re.I)
GIVEN = [
    re.compile(r"\b(sub_[0-9a-fA-F]+)\(\s*(-?0x[0-9a-fA-F]+|-?\d+)\s*\)\s*(?:returns|=|==|is|gives|yields)\s*"
               r"(-?0x[0-9a-fA-F]+|-?\d+)\b"),
    re.compile(r"\b(?:given|for|with|when (?:called|passed|invoked) with)\s+(?:an?\s+|the\s+)?(?:input|argument|"
               r"value|n|x)?\s*(?:of\s+)?(-?0x[0-9a-fA-F]+|-?\d+)\s*,?\s*(?:it\s+|the function\s+|(sub_[0-9a-fA-F]+)\s+)?"
               r"returns\s+(-?0x[0-9a-fA-F]+|-?\d+)\b", re.I),
]
# (pattern, effect tags that make it true)
EFFECT_POS = [
    (re.compile(r"\b(?:connects?|connecting)\s+(?:to\s+)?(?:a\s+|the\s+)?(?:remote\s+)?(?:server|host|address|"
                r"network|c2|socket|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", re.I), {"net-connect"}),
    (re.compile(r"\b(?:creates?|opens?)\s+(?:a\s+|an\s+)?(?:tcp\s+|udp\s+|network\s+|inet\s+)?socket\b", re.I),
     {"net-socket"}),
    (re.compile(r"\bopens?\s+(?:a\s+|the\s+|an\s+)?(?:input\s+|output\s+|named\s+|given\s+)?file\b", re.I),
     {"file-open", "file-write"}),
    (re.compile(r"\b(?:executes?|runs?|spawns?|launch(?:es)?)\s+(?:a\s+|the\s+|an\s+)?(?:shell\s+|system\s+|external\s+)?"
                r"(?:command|shell|process|program)\b", re.I), {"exec"}),
    (re.compile(r"\b(?:prints?|writes?|outputs?)\s+(?:\S+\s+){0,5}?(?:to\s+)(?:stdout|standard output|the console|"
                r"the terminal|the screen)\b", re.I), {"output"}),
    (re.compile(r"\breads?\s+(?:\S+\s+){0,4}?from\s+(?:stdin|standard input)\b", re.I), {"input"}),
]
EFFECT_NEG = [
    (re.compile(r"\b(?:does not|doesn't|never|not|no|without)\s+(?:\w+\s+){0,2}?(?:network|internet|socket|"
                r"connections?|connect\w*)\b", re.I), {"net-connect", "net-socket", "net-sendto", "net-listen"}),
    (re.compile(r"\b(?:does not|doesn't|never)\s+(?:open|access|touch|read|use)\s+(?:any\s+)?(?:files?|the file ?system)\b",
                re.I), {"file-open", "file-write"}),
    (re.compile(r"\b(?:does not|doesn't|never)\s+(?:create|write)\s+(?:any\s+|to\s+)?(?:files?|disk)\b", re.I),
     {"file-write"}),
    (re.compile(r"\b(?:does not|doesn't|never)\s+(?:execute|run|spawn|launch|start)\s+(?:any\s+)?(?:external\s+|shell\s+)?"
                r"(?:commands?|process(?:es)?|programs?|shell)\b", re.I), {"exec"}),
]
IP = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::(\d{1,5}))?\b")
PORT = re.compile(r"\bport\s+(\d{1,5})\b", re.I)


def _num(s: str) -> int | None:
    t = s.lower()
    words = {"true": 1, "false": 0, "zero": 0, "one": 1, "null": 0}
    if t in words:
        return words[t]
    try:
        return int(t, 16) if t.lstrip("-").startswith("0x") else int(t)
    except ValueError:
        return None


def _matches(v: int, r: int, widths=(32, 64)) -> bool:
    return any((r - v) % (1 << w) == 0 for w in widths)


def _show(r: int) -> str:
    s32 = r & 0xFFFFFFFF
    return f"{s32 - (1 << 32) if s32 >> 31 else s32}" if r >> 32 in (0, 0xFFFFFFFF) else f"{r:#x}"


class TraceChecker:
    def __init__(self, binary, trace: Trace):
        self.b = binary
        self.t = trace
        self.plt = {n.split("@")[0]: a for a, n in (binary.plt_names() or {}).items()}

    # ------------------------------------------------------------------ plumbing
    def func_named(self, h: str):
        try:
            a = int(h, 16)
        except ValueError:
            return None
        return function_starting(self.b, a) or function_at(self.b, a)

    def subject(self, task: dict, text: str, pos: int):
        """The function a phrase at pos is about. In "sub_A calls sub_B, which opens a file" it is sub_B
        (a relative clause names its own subject); in "sub_A calls sub_B, then calls sub_C" it is sub_A,
        the sentence's subject; with no function named first, the task's function."""
        start = max(text.rfind(". ", 0, pos), text.rfind("; ", 0, pos), -1) + 1
        named = list(FUNC.finditer(text, start, pos))
        if named:
            last = named[-1]
            rel = re.search(r"\b(?:which|that|who|whose|where it|, it)\b", text[last.end():pos])
            first = named[0]
            lead = text[start:first.start()].strip().lower()
            if not rel and lead in ("", "function", "the function", "in", "here,", "finally,", "then"):
                return self.func_named(first.group(1))
            return self.func_named(last.group(1))
        if task.get("kind") == "func" and task.get("lo") is not None:
            return function_starting(self.b, task["lo"]) or function_at(self.b, task["lo"])
        return None

    def program_level(self, task: dict, text: str, pos: int) -> bool:
        start = max(text.rfind(". ", 0, pos), text.rfind("; ", 0, pos), -1) + 1
        return task.get("kind") not in ("func", "region", "chunk") and not FUNC.search(text, start, pos)

    def direct(self, ft, name: str):
        """Return addresses of calls to name that a run saw made by this function's own call instruction."""
        out = []
        for callee, ra in ft.calls_out:
            if callee != name or not isinstance(ra, int) or ra <= 0:
                continue
            ins = self._call_before(ra)
            if ins is None:
                continue
            want = self.plt.get(name) if not name.startswith("sub_") else int(name[4:], 16)
            if ins.flow == "icall" or ins.target == want:
                out.append(ins.addr)
        return out

    def _call_before(self, ra: int):
        for k in (5, 6, 2, 3, 7, 4):
            try:
                ins = self.b.decode(ra - k, ra, limit=1)
            except Exception:  # noqa: BLE001  outside the image
                continue
            if ins and ins[0].addr + ins[0].length == ra and ins[0].flow in ("call", "icall"):
                return ins[0]
        return None

    # ------------------------------------------------------------------ the claim
    def check(self, claim: dict, task: dict) -> Check:
        text = claim.get("claim", "")
        facts: list[Fact] = []
        for fn in (self._returns, self._given, self._noreturn, self._calls, self._effects):
            try:
                facts += fn(text, task)
            except (ValueError, KeyError, IndexError, TypeError):
                continue
        for f in facts:
            f.source = "trace"
        if not facts:
            return Check("unknown", [], by="trace")
        if any(f.result == "refuted" for f in facts):
            return Check("refuted", facts, by="trace")
        if all(f.result == "held" for f in facts) and _covered(text, [f.span for f in facts]):
            return Check("proved", facts, by="trace")
        return Check("unknown", facts, by="trace")

    def _ft(self, f):
        ft = self.t.funcs.get(f.lo) if f is not None else None
        return ft if ft is not None and ft.calls else None

    def _returns(self, text: str, task: dict) -> list[Fact]:
        out = []
        for m in re.finditer(r"\breturns?\s+", text):
            sent_end = min([i for i in (text.find(". ", m.end()), text.find(";", m.end())) if i >= 0] or [len(text)])
            sent_start = max(text.rfind(". ", 0, m.start()), text.rfind("; ", 0, m.start()), -1) + 1
            if COND.search(text, sent_start, sent_end) or re.search(r"float|double|xmm|st\(0\)|pointer|address|"
                                                                   r"handle|length|count|size|number of", text[m.end():sent_end], re.I):
                continue
            clause_start = max(text.rfind(",", sent_start, m.start()) + 1, sent_start)
            if CALLISH.search(text, clause_start, m.start()) or re.search(r"\b(?!sub_)[a-z_]+@", text[clause_start:m.start()]):
                continue
            rest = text[m.end():sent_end]
            boolean = re.match(r"(?:a\s+)?bool(?:ean)?(?:\s+value)?\s*(?:$|[,.)])|true or false\s*(?:$|[,.)])", rest, re.I)
            vm = re.match(r"(?:the\s+(?:value|constant|integer)\s+)?(?:either\s+|always\s+|only\s+)?" + VAL
                          + r"((?:\s*(?:,|or|/)\s*(?:either\s+)?" + VAL + r")*)\s*(?:$|[,.)]|to (?:the|its) caller\b)", rest)
            if boolean:
                vals, widths, says = {0, 1}, (8, 32, 64), m.group(0) + boolean.group(0)
            elif vm:
                vals = {_num(x) for x in re.findall(VAL, vm.group(0))}
                if None in vals:
                    continue
                widths, says = (32, 64), m.group(0) + vm.group(0)
            else:
                continue
            f = self.subject(task, text, m.start())
            ft = self._ft(f)
            if ft is None or not ft.returns:
                continue
            bad = [r for r in ft.returns if not any(_matches(v, r, widths) for v in vals)]
            seen = ", ".join(f"{_show(r)} x{n}" for r, n in ft.returns.most_common(6))
            if bad:
                out.append(Fact("returns", "refuted", says.strip(), f"when the program ran, {f.name} returned {seen}",
                                [f.lo], m.span()))
            else:
                out.append(Fact("returns", "unknown", says.strip(), f"when the program ran, {f.name} returned only "
                                f"{seen}; a run does not see every path", [f.lo], m.span()))
        return out

    def _given(self, text: str, task: dict) -> list[Fact]:
        out = []
        for k, pat in enumerate(GIVEN):
            for m in pat.finditer(text):
                if k == 0:
                    f, x, y = self.func_named(m.group(1)[4:]), _num(m.group(2)), _num(m.group(3))
                    positions = [0]
                else:
                    x, y = _num(m.group(1)), _num(m.group(3))
                    f = self.func_named(m.group(2)[4:]) if m.group(2) else self.subject(task, text, m.start())
                    positions = list(range(6))
                ft = self._ft(f)
                if ft is None or x is None or y is None:
                    continue
                fits, seen_any = [], []
                for p in positions:
                    rets = [r for a, r in ft.args if r is not None and _matches(x, a[p])]
                    if rets:
                        seen_any.append((p, rets))
                        fits.append(all(_matches(y, r) for r in rets))
                if not seen_any:
                    continue
                p0 = dict(seen_any).get(0)
                shown = "; ".join(f"argument {p + 1} = {x}: returned " + ", ".join(_show(r) for r in sorted(set(rs))[:4])
                                  for p, rs in seen_any[:3])
                if not any(fits):
                    out.append(Fact("given", "refuted", m.group(0), f"when the program ran, {f.name} was called with "
                                    f"{shown}", [f.lo], m.span()))
                elif p0 is not None and all(_matches(y, r) for r in p0):
                    out.append(Fact("given", "held", m.group(0), f"when the program ran, {f.name} was called with "
                                    f"{shown}", [f.lo], m.span()))
                else:
                    out.append(Fact("given", "unknown", m.group(0), f"runs saw {shown}", [f.lo], m.span()))
        return out

    def _noreturn(self, text: str, task: dict) -> list[Fact]:
        out = []
        for m in NEG_NORET.finditer(text):
            sent_start = max(text.rfind(". ", 0, m.start()), -1) + 1
            sent_end = text.find(". ", m.end())
            if COND.search(text, sent_start, sent_end if sent_end >= 0 else len(text)):
                continue
            f = self.subject(task, text, m.start())
            ft = self._ft(f)
            if ft is None:
                continue
            n = sum(ft.returns.values())
            if n:
                out.append(Fact("noreturn", "refuted", m.group(0), f"when the program ran, {f.name} returned {n} time(s)",
                                [f.lo], m.span()))
        return out

    def _calls(self, text: str, task: dict) -> list[Fact]:
        out = []
        negs = [(m, False) for m in CALL_NEG.finditer(text)]
        neg_spans = [m.span() for m, _ in negs]
        poss = [(m, True) for m in CALL_POS.finditer(text)
                if not any(a <= m.start() < b for a, b in neg_spans) and not re.search(
                    r"\b(?:not|never|n't)\s+(?:directly\s+)?$", text[max(0, m.start() - 14):m.start()])]
        items = []
        for m, positive in negs + poss:  # "calls A, B and C": each name is its own statement
            items.append((m.group(1), m.span(), m.start(), positive))
            end = m.end()
            while True:
                more = re.match(r"(?:@plt)?(?:\s*,\s*(?:and\s+|then\s+)?|\s+(?:and|then)\s+)(sub_[0-9a-fA-F]+|[A-Za-z_]\w*)"
                                r"(?:@plt)?\b", text[end:])
                if not more or (not more.group(1).startswith("sub_") and more.group(1) not in self.plt):
                    break
                items.append((more.group(1), (end + more.start(1), end + more.end()), m.start(), positive))
                end += more.end()
        for name, span, at, positive in items:
            if not name.startswith("sub_") and name not in self.plt:
                continue
            f = self.subject(task, text, at)
            ft = self._ft(f)
            if ft is None:
                continue
            if name.startswith("sub_"):
                g = self.func_named(name[4:])
                if g is None:
                    continue
                name = f"sub_{g.lo:x}"
            sites = self.direct(ft, name)
            says = text[span[0]:span[1]]
            if sites:
                out.append(Fact("calls", "held" if positive else "refuted", says, f"a run saw {f.name} call {name} from "
                                + ", ".join(f"{a:#x}" for a in sites[:4]), [f.lo] + sites[:4], span))
            elif positive:
                out.append(Fact("calls", "unknown", says, f"no run saw {f.name} call {name}", [f.lo], span))
        return out

    def _effects(self, text: str, task: dict) -> list[Fact]:
        out = []
        for pats, positive in ((EFFECT_NEG, False), (EFFECT_POS, True)):
            for pat, tags in pats:
                for m in pat.finditer(text):
                    if positive and re.search(r"\b(?:not|never|n't|no|without)\s+(?:\w+\s+)?$",
                                              text[max(0, m.start() - 20):m.start()]):
                        continue
                    if positive and any(f.span[0] <= m.start() < f.span[1] for f in out):
                        continue
                    if self.program_level(task, text, m.start()):
                        who, effs = "the program", [e for e in self.t.effects if e["tag"] in tags]
                        lo = []
                    else:
                        f = self.subject(task, text, m.start())
                        ft = self._ft(f)
                        if ft is None:
                            continue
                        who, lo = f.name, [f.lo]
                        effs = [e for e in self.t.effects if e["tag"] in tags and f.lo in e["stack"]]
                        if not effs and ft.effects & tags:
                            effs = [{"tag": t, "detail": ""} for t in ft.effects & tags]
                    shown = "; ".join(f"{e['tag']} {e.get('detail', '')}".strip() for e in effs[:4])
                    if not positive:
                        if effs:
                            out.append(Fact("effect", "refuted", m.group(0), f"when the program ran, {who} did: {shown}",
                                            lo, m.span()))
                        continue
                    if not effs:
                        continue
                    ips = IP.findall(text[m.start():m.start() + 80]) if "net-connect" in tags else []
                    port = PORT.search(text[m.start():m.start() + 80]) if "net-connect" in tags else None
                    if ips or port:
                        want_ip = ips[0][0] if ips else None
                        want_port = (ips[0][1] if ips and ips[0][1] else None) or (port.group(1) if port else None)
                        hit = [e for e in effs if (not want_ip or e["detail"].startswith(want_ip + ":"))
                               and (not want_port or e["detail"].endswith(":" + want_port))]
                        if not hit:
                            out.append(Fact("effect", "unknown", m.group(0), f"runs saw {who} {shown}, not that address",
                                            lo, m.span()))
                            continue
                    out.append(Fact("effect", "held", m.group(0), f"when the program ran, {who} did: {shown}", lo,
                                    m.span()))
        return out


class Combined:
    """The symbolic checker and the trace checker on one claim. A refutation from either strikes it; a
    claim is proved when no fact failed and the held facts of both together cover it."""

    def __init__(self, symbolic, traced: TraceChecker | None):
        self.symbolic, self.traced = symbolic, traced

    def check(self, claim: dict, task: dict) -> Check:
        parts = []
        if self.symbolic is not None:
            parts.append(self.symbolic.check(claim, task))
        if self.traced is not None:
            try:
                parts.append(self.traced.check(claim, task))
            except Exception:  # noqa: BLE001  a trace-check bug leaves the claim to the other checks
                pass
        facts = [f for p in parts for f in p.facts]
        if not parts:
            return Check("unknown", [])
        for p in parts:
            if p.result == "refuted":
                return Check("refuted", facts, by=p.by)
        by = "trace" if any(getattr(f, "source", "") == "trace" and f.result == "held" for f in facts) else (
            parts[0].by if facts else "symbolic")
        for p in parts:
            if p.result == "proved":
                return Check("proved", facts, by=p.by)
        if facts and all(f.result == "held" for f in facts) and _covered(claim.get("claim", ""), [f.span for f in facts]):
            return Check("proved", facts, by=by)
        return Check("unknown", facts, by=by)

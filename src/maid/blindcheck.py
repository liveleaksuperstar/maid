"""Blind verification questions for role claims (chain-of-verification, factored).

A role claim ("prints the result", "encrypts the buffer", "detects a debugger") is turned into one
yes/no question per role it asserts, and the question is answered by the tools from the binary
alone. The answer never sees the claim's wording, its citations or its reasoning: only which role
is in question and which functions the claim is about. That is the point of the factored variant
of CoVe (Dhuliawala et al., arXiv 2309.11495): a checker shown the claim copies its mistake, one
asked the question cold does not. maid's judge sees the claim; this does not.

The question for each role is "does the code reachable from these functions do X at all?": the
functions the claim names (sub_X or a symbol), else the task's function, and every function they
call, to CALL_DEPTH levels. X is a call to an import that does the job, an instruction that does
it, or a signature match:

    prints    a print or write import (puts, printf, write, WriteFile, ...)
    network   a socket or HTTP import
    crypto    a crypto import, a cipher signature, or xor/rotate work on two different operands
    debugger  a debugger-check import, rdtsc, int3, or a read of the PEB's BeingDebugged flag
    compare   a string or memory compare import, cmps, or a loop that compares bytes
    command   an import that runs a program or a shell command

Answers: "yes" (with the addresses that show it), "no" (nothing in the whole reach does it and the
reach has no call the tools cannot follow), or "unknown" (an indirect call, a syscall or an import
resolved at run time could hide it). Only "no" contradicts a claim, and only because the reach is
closed. A contradicted claim is struck in review; "yes" and "no" are also inputs to the calibrated
keep score (calibrate.py).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

VERSION = "blindcheck-1"
CALL_DEPTH = 3
MAX_FUNCS = 64  # reach larger than this is "unknown": a claim about half the program is not checkable here

# role -> (the claim words that assert it, the question asked, import names that do it)
ROLES: dict[str, tuple[re.Pattern, str, re.Pattern]] = {
    "prints": (
        re.compile(r"\b(?:log(?:s|ging|ger)?|prints?|printing|printed|displays?|outputs? (?:a |the )?(?:message|string|"
                   r"text|result)|writes? (?:it |them |a message )?to (?:stdout|stderr|the console|the terminal))\b", re.I),
        "Does this code, or a function it calls, print or write output?",
        re.compile(r"^(?:_?_?(?:v|f|d|s)?printf(?:_chk)?|puts|fputs|putchar|fputc|putc|fwrite|write|writev|perror|syslog|"
                   r"WriteFile|WriteConsole\w*|OutputDebugString\w*|wprintf|fwprintf|_putws|__printf_chk|"
                   r"__fprintf_chk|__vfprintf_chk|__vprintf_chk|MessageBox\w*|wsprintf\w*)$")),
    "network": (
        re.compile(r"\b(?:exfiltrat\w*|beacon\w*|C2|command[- ]and[- ]control|network(?:ing)?|sockets?|"
                   r"connects? to (?:a |the )?(?:server|host|remote)|send(?:s|ing)? (?:it |data |them )?(?:to|over) "
                   r"(?:a|the) (?:server|network|socket|remote host)|downloads?|uploads?|https? requests?)\b", re.I),
        "Does this code, or a function it calls, use the network?",
        re.compile(r"^(?:socket|connect|send|sendto|sendmsg|recv|recvfrom|recvmsg|bind|listen|accept|getaddrinfo|"
                   r"gethostbyname|inet_\w+|WSA\w+|closesocket|Internet\w+|WinHttp\w+|HttpSendRequest\w*|"
                   r"HttpOpenRequest\w*|URLDownload\w+|curl_\w+|SSL_\w+)$")),
    "crypto": (
        re.compile(r"\b(?:encrypt\w*|decrypt\w*|cipher\w*|ciphertext|obfuscat\w*|deobfuscat\w*)\b", re.I),
        "Does this code, or a function it calls, do cipher work (a crypto import, a cipher signature, "
        "xor or rotate of data)?",
        re.compile(r"^(?:Crypt\w+|BCrypt\w+|NCrypt\w+|EVP_\w+|AES_\w+|RC4\w*|DES_\w+|mbedtls_\w+|"
                   r"crypto_\w+|gcry_\w+|SystemFunction03[23])$")),
    "debugger": (
        re.compile(r"\b(?:anti-?debug\w*|debugger (?:check|detection)|detects? (?:a |the |an attached )?debugger|"
                   r"checks? (?:for |whether )(?:a |the )?debugger)\b", re.I),
        "Does this code, or a function it calls, look for a debugger (ptrace, IsDebuggerPresent, timing, "
        "breakpoints, the PEB flag)?",
        re.compile(r"^(?:ptrace|IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|"
                   r"ZwQueryInformationProcess|NtSetInformationThread|OutputDebugString\w*|GetTickCount\w*|"
                   r"QueryPerformanceCounter|clock_gettime|gettimeofday|NtQuerySystemInformation|"
                   r"FindWindow\w*|BlockInput)$")),
    "compare": (
        re.compile(r"\b(?:password|passphrase|credential\w*|authenticat\w*|log ?in check|licen[cs]e (?:check|key))\b",
                   re.I),
        "Does this code, or a function it calls, compare a string or buffer (a compare import, cmps, or a "
        "loop that compares bytes)?",
        re.compile(r"^(?:strcmp|strncmp|strcasecmp|strncasecmp|memcmp|bcmp|wcscmp|wcsncmp|lstrcmp\w*|"
                   r"CompareString\w*|_stricmp|_strcmpi|_wcsicmp|strstr|timingsafe_bcmp|CRYPTO_memcmp)$")),
    "command": (
        re.compile(r"\b(?:shell commands?|command execution|executes? (?:a |the )?(?:shell |system )?commands?|"
                   r"runs? (?:a |the )?(?:shell |system )?commands?|launch(?:es|er)|spawns?|"
                   r"starts? (?:a |another |the )?(?:process|program))\b", re.I),
        "Does this code, or a function it calls, run another program or a shell command?",
        re.compile(r"^(?:system|popen|_popen|exec\w*|posix_spawn\w*|fork|vfork|clone|CreateProcess\w*|WinExec|"
                   r"ShellExecute\w*|_wsystem|_spawn\w*|spawn\w*)$")),
}
# words before a role that say it is absent ("without logging", "does not print")
_NEGATED = re.compile(r"(?i)\b(?:not|no|never|without|nor|instead of|rather than|neither)\b(?:\W+\w+){0,3}\W*$")
_FUNC = re.compile(r"\b(?:sub|fcn|loc|FUN)_([0-9a-fA-F]{3,16})\b")
_NAME = re.compile(r"`([A-Za-z_][\w:.$@]*)`|\b([A-Za-z_][A-Za-z0-9_]{2,})\b")
_ROT = re.compile(r"^(?:rol|ror|rcl|rcr)$")
_XOR = re.compile(r"^p?xor\w*$")
_BYTE_CMP = re.compile(r"^(?:cmp|test) (?:byte |(?:[abcd]l|[sd]il|r\d+b)\b)|^cmp \S+, (?:byte |(?:[abcd]l|[sd]il|r\d+b)\b)")
_CMPS = re.compile(r"^(?:repe? |repne? )?cmps[bwdq]?\b")
_PEB_FLAG = re.compile(r"(?:fs:\[0x30\]|gs:\[0x60\])")  # PEB pointer: BeingDebugged / NtGlobalFlag reads
_SYSCALL = frozenset({"syscall", "sysenter"})


def asserted_roles(text: str) -> list[str]:
    """The roles a claim gives code, in ROLES order: a role word not negated just before it and not
    inside a quoted string ("prints \\"no debugger\\"" asserts printing, not a debugger check)."""
    bare = re.sub(r'"[^"]*"|\'[^\']*\'', '""', text or "")
    out = []
    for role, (words, _, _) in ROLES.items():
        for m in words.finditer(bare):
            if _NEGATED.search(bare[:m.start()]) or re.match(r"\s*nothing\b", bare[m.end():]):
                continue
            out.append(role)
            break
    return out


@dataclass
class Answer:
    role: str
    question: str
    answer: str  # yes, no, unknown
    shown_by: list[str] = field(default_factory=list)  # "0x401136: call puts@plt", ...
    reach: list[str] = field(default_factory=list)  # the functions looked at
    why: str = ""

    def line(self) -> str:
        what = "; ".join(self.shown_by[:4]) or self.why
        return f"{self.question} {self.answer.upper()}" + (f": {what}" if what else "")


@dataclass
class Result:
    answers: list[Answer] = field(default_factory=list)

    @property
    def result(self) -> str:
        """contradicted when any asserted role is answered no; supported when every one is yes;
        otherwise unknown. No roles: empty string (the claim gives code no role)."""
        if not self.answers:
            return ""
        if any(a.answer == "no" for a in self.answers):
            return "contradicted"
        if all(a.answer == "yes" for a in self.answers):
            return "supported"
        return "unknown"

    def text(self) -> str:
        return "\n".join(a.line() for a in self.answers)


class BlindChecker:
    """Answers the role questions for one binary. Function reach is cached per start address."""

    def __init__(self, binary):
        self.b = binary
        self._reach: dict[tuple[int, ...], tuple[list, bool, list[str]]] = {}
        self._crypto_sigs: list[int] | None = None

    # ------------------------------------------------------------------ which code
    def subjects(self, text: str, task: dict | None) -> list:
        """The functions a claim is about: those it names, else the task's own (or a module's span)."""
        from .inventory import function_at, function_starting

        out = []
        for h in _FUNC.findall(text or ""):
            f = function_starting(self.b, int(h, 16)) or function_at(self.b, int(h, 16))
            if f is not None:
                out.append(f)
        by_name = {n: a for a, (n, _) in self.b.symbols.items()}
        for tick, word in _NAME.findall(re.sub(r'"[^"]*"', '""', text or "")):
            a = by_name.get(tick or word)
            if a is not None and self.b.in_code(a):
                f = function_starting(self.b, a)
                if f is not None and f.kind == "func":
                    out.append(f)
        task = task or {}
        if not out and task.get("lo") is not None:
            if task.get("kind") in ("module", "region") and task.get("hi") is not None:
                a = task["lo"]
                while a < task["hi"] and len(out) < MAX_FUNCS:
                    f = function_at(self.b, a)
                    if f is None:
                        a += 1
                        continue
                    out.append(f)
                    a = f.hi
            else:
                f = function_starting(self.b, task["lo"]) or function_at(self.b, task["lo"])
                if f is not None:
                    out.append(f)
        seen, res = set(), []
        for f in out:
            if f.lo not in seen:
                seen.add(f.lo)
                res.append(f)
        return res

    def reach(self, funcs: list) -> tuple[list, bool, list[str]]:
        """(instructions of every function reachable by direct calls and tail jumps, to CALL_DEPTH; whether
        the reach is closed (no call the tools cannot follow); the reached function names). An import
        call shows as a call to its stub, named by plt_names / got_names."""
        from .inventory import function_starting

        key = tuple(sorted(f.lo for f in funcs))
        if key in self._reach:
            return self._reach[key]
        stubs = self.b.plt_names()
        insns, closed, names = [], True, []
        seen: set[int] = set()
        frontier = [(f, 0) for f in funcs]
        while frontier:
            f, depth = frontier.pop(0)
            if f.lo in seen:
                continue
            if len(seen) >= MAX_FUNCS:
                closed = False
                break
            seen.add(f.lo)
            names.append(f.name or f"sub_{f.lo:x}")
            body = self.b.decode(f.lo, f.hi)
            insns += body
            for ins in body:
                if ins.mnemonic in _SYSCALL or ins.text.startswith("int 0x80") or ins.text.startswith("int 0x2e"):
                    closed = False  # a raw system call can print, connect or exec with no import
                if ins.flow in ("icall", "ijump"):
                    if not any(r in self.b.got_names for r in ins.refs) and ins.flow == "icall":
                        closed = False  # through a register or a table: the target is not known here
                    continue
                if ins.flow not in ("call", "jump") or ins.target is None or ins.target in stubs:
                    continue
                if f.lo <= ins.target < f.hi:
                    continue
                g = function_starting(self.b, ins.target)
                if g is None:
                    if ins.flow == "call":
                        closed = False
                    continue
                if depth + 1 > CALL_DEPTH:
                    closed = False
                    continue
                frontier.append((g, depth + 1))
        self._reach[key] = (insns, closed, names)
        return self._reach[key]

    def imports_called(self, insns: list) -> list[tuple[int, str]]:
        """(address, import) for each call or jump to an import stub or through an import slot."""
        stubs = self.b.plt_names()
        out = []
        for ins in insns:
            if ins.flow in ("call", "jump") and ins.target in stubs:
                out.append((ins.addr, stubs[ins.target]))
            elif ins.flow in ("icall", "ijump", "call", "jump"):
                slot = next((r for r in ins.refs if r in self.b.got_names), None)
                if slot is not None:
                    out.append((ins.addr, self.b.got_names[slot]))
        return out

    def _sig_crypto(self) -> list[int]:
        if self._crypto_sigs is None:
            try:
                self._crypto_sigs = sorted(a for r, a, _ in self.b.sig_hits()
                                           if getattr(r, "category", "") == "crypto")
            except Exception:  # signature scanning is an aid here, never a reason to fail review
                self._crypto_sigs = []
        return self._crypto_sigs

    # ------------------------------------------------------------------ answers
    def answer(self, role: str, funcs: list) -> Answer:
        _, question, imports = ROLES[role]
        if not funcs:
            return Answer(role, question, "unknown", why="no function to look at")
        insns, closed, names = self.reach(funcs)
        resolvers = {"dlsym", "GetProcAddress", "LdrGetProcedureAddress", "LoadLibraryA", "LoadLibraryW",
                     "LoadLibraryExA", "LoadLibraryExW"}
        shown = []
        called = self.imports_called(insns)
        base = lambda n: re.sub(r"(?:@\w+|_chk)$", "", n.split("@")[0])  # noqa: E731
        for a, name in called:
            if imports.match(name) or imports.match(base(name)):
                shown.append(f"{a:#x}: call {name}")
            if name in resolvers or base(name) in resolvers:
                closed = False  # an import looked up at run time can be anything
        shown += self._instructions(role, insns, funcs)
        ans = Answer(role, question, "yes" if shown else ("no" if closed else "unknown"), shown, names)
        if not shown:
            ans.why = (f"nothing in {len(names)} function(s) does it" if closed
                       else f"not shown in {len(names)} function(s), but the reach has calls the tools cannot follow")
        return ans

    def _instructions(self, role: str, insns: list, funcs: list) -> list[str]:
        out = []
        if role == "crypto":
            for ins in insns:
                ops = ins.text.split(" ", 1)[1].split(", ") if " " in ins.text else []
                if _ROT.match(ins.mnemonic):
                    out.append(f"{ins.addr:#x}: {ins.text}")
                elif _XOR.match(ins.mnemonic) and len(ops) == 2 and ops[0] != ops[1] and "fs:" not in ins.text and "gs:" not in ins.text:
                    out.append(f"{ins.addr:#x}: {ins.text}")
                if len(out) >= 4:
                    break
            if not out:
                lo_hi = [(i.addr, i.end) for i in insns]
                for a in self._sig_crypto():
                    if any(lo <= a < hi for lo, hi in lo_hi[:4000]):
                        out.append(f"{a:#x}: crypto signature")
                        break
        elif role == "debugger":
            for ins in insns:
                if ins.mnemonic in ("rdtsc", "rdtscp", "int3") or (ins.mnemonic == "int" and ins.text.endswith("0x3")) \
                        or (ins.mnemonic == "mov" and _PEB_FLAG.search(ins.text)):
                    out.append(f"{ins.addr:#x}: {ins.text}")
                    break
        elif role == "compare":
            for k, ins in enumerate(insns):
                if _CMPS.match(ins.text):
                    out.append(f"{ins.addr:#x}: {ins.text}")
                    break
            if not out:
                out += _byte_compare_loop(insns)
        return out


def _byte_compare_loop(insns: list) -> list[str]:
    """A backward branch whose body compares a byte: an inlined string or buffer compare."""
    at = {ins.addr: k for k, ins in enumerate(insns)}
    for k, ins in enumerate(insns):
        if ins.flow in ("cjump", "jump") and ins.target is not None and ins.target < ins.addr and ins.target in at:
            for body in insns[at[ins.target]:k + 1]:
                if _BYTE_CMP.match(body.text):
                    return [f"{body.addr:#x}: {body.text} (in the loop back from {ins.addr:#x})"]
    return []


def check(checker: BlindChecker, claim: dict, task: dict | None) -> Result:
    """Answer the questions for each role the claim asserts. The claim's text picks the roles and the
    functions; nothing else of it (cites, quotes, kind) reaches the answer."""
    roles = asserted_roles(claim.get("claim", ""))
    if not roles:
        return Result()
    funcs = checker.subjects(claim.get("claim", ""), task)
    return Result([checker.answer(r, funcs) for r in roles])


def record(store, task: dict | None, claim: dict, res: Result) -> str | None:
    """The answers as a citable evidence record (blind.check), lo/hi over the addresses that show them."""
    if not res.answers:
        return None
    addrs = [int(s.split(":", 1)[0], 16) for a in res.answers for s in a.shown_by if s.startswith("0x")]
    return store.put("blind.check", VERSION, {"task": (task or {}).get("id"), "claim": claim.get("claim", "")},
                     "blind questions (answered without the claim):\n" + res.text(),
                     {"result": res.result, "answers": [vars(a) for a in res.answers]},
                     min(addrs) if addrs else None, max(addrs) + 1 if addrs else None)

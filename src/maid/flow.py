"""Source-to-sink flows: where input read by the program goes, followed call by call.

For each call site of an input source (recv, read, fread, ReadFile, getenv, GetCommandLine ...),
a `flow` task follows the buffer (or the returned pointer) forward through the function, by
register and stack slot, and into callees that receive it as an argument, until it reaches a
sink (system, execve, CreateProcess, strcpy, memcpy, send ...), is dropped, or a cap is hit.
Each hop is cited by the instructions that carry it; the chain is a sequence of such hops
(FORGE: decomposing by source and pruning dead ends is where the gain is).

The tracking is deliberately simple and says so: straight-line order within a function, no
alias analysis beyond stack slots and register copies, calls clobber the caller-saved registers.
That makes each hop a hypothesis backed by its lines, not a proof that every path carries it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .inventory import function_at, function_starting
from .names import lookup, strip_decoration

SYSV = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
WIN64 = ("rcx", "rdx", "r8", "r9")
CALLER_SAVED = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}

# source: which argument (0-based) receives the input buffer, or "ret" for a returned pointer
SOURCES: dict[str, int | str] = {
    "recv": 1, "recvfrom": 1, "read": 1, "pread": 1, "fread": 0, "fgets": 0, "gets": 0, "getline": 0,
    "ReadFile": 1, "InternetReadFile": 1, "WinHttpReadData": 1, "WSARecv": 1, "ReadConsoleA": 1,
    "ReadConsoleW": 1, "RegQueryValueExA": 4, "RegQueryValueExW": 4, "GetEnvironmentVariableA": 1,
    "GetEnvironmentVariableW": 1, "getenv": "ret", "secure_getenv": "ret",
    "getenv_s": 1,  # getenv_s(&len, buf, size, name) fills buf; without this entry it would read as getenv "GetCommandLineA": "ret",
    "GetCommandLineW": "ret", "CommandLineToArgvW": "ret",
}
# sink: what it means when input reaches it
SINKS: dict[str, str] = {
    "system": "runs a shell command", "popen": "runs a shell command", "execve": "runs a program",
    "execl": "runs a program", "execlp": "runs a program", "execvp": "runs a program", "execv": "runs a program",
    "WinExec": "runs a program", "CreateProcessA": "runs a program", "CreateProcessW": "runs a program",
    "ShellExecuteA": "runs a program", "ShellExecuteW": "runs a program", "ShellExecuteExW": "runs a program",
    "strcpy": "copies it without a bound", "strcat": "appends it without a bound", "sprintf": "formats it "
    "without a bound", "vsprintf": "formats it without a bound", "memcpy": "copies it", "memmove": "copies it",
    "printf": "uses it in a format", "fprintf": "uses it in a format", "syslog": "uses it in a format",
    "send": "sends it over the network", "sendto": "sends it over the network", "WriteFile": "writes it out",
    "fwrite": "writes it out", "fopen": "opens a file by it", "open": "opens a file by it",
    "CreateFileA": "opens a file by it", "CreateFileW": "opens a file by it", "LoadLibraryA": "loads a library by it",
    "LoadLibraryW": "loads a library by it", "dlopen": "loads a library by it", "connect": "connects with it",
    "URLDownloadToFileA": "downloads by it", "URLDownloadToFileW": "downloads by it",
    "VirtualProtect": "changes memory protection with it", "CreateThread": "starts a thread with it",
    "RegSetValueExA": "writes it to the registry", "RegSetValueExW": "writes it to the registry",
}
MAX_DEPTH = 6
MAX_FUNCS = 40
MAX_SITES = 64

_R32 = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi", "edi": "rdi", "ebp": "rbp",
        "esp": "rsp", "ax": "rax", "bx": "rbx", "cx": "rcx", "dx": "rdx", "si": "rsi", "di": "rdi", "al": "rax",
        "bl": "rbx", "cl": "rcx", "dl": "rdx", "sil": "rsi", "dil": "rdi"}


def reg(r: str) -> str:
    r = r.strip()
    if re.fullmatch(r"r\d+[dwb]", r):
        return r[:-1]
    return _R32.get(r, r)


def _meaning(name: str | None, key: str) -> str:
    """What reaching this sink means. A fortified `__X_chk` call checks the copy against the size
    of the destination the compiler knew, so it is not "without a bound" in the same sense."""
    m = SINKS[key]
    if name and "_chk" in name and "without a bound" in m:
        return m.replace("without a bound", "with a fortified size check")
    if name and re.search(r"_s$", strip_decoration(name)) and "without a bound" in m:
        return m.replace("without a bound", "with the destination size it is given")  # the secure CRT form
    return m


def base(name: str | None) -> str:
    if not name:
        return ""
    n = re.sub(r"@\w+$", "", name).lstrip("_")
    return n


def _mem(op: str) -> str | None:
    m = re.search(r"\[([^\]]+)\]", op)
    return re.sub(r"\s+", "", m[1]) if m else None


def callee_name(b, ins) -> str | None:
    for t in ([ins.target] if ins.target is not None else []) + list(getattr(ins, "refs", []) or []):
        n = b.name_of(t)
        if n:
            return n
        f = function_starting(b, t)  # an import stub named by the inventory (gettimeofday@got)
        if f is not None and "@" in f.name:
            return f.name
    return None


@dataclass
class Hop:
    func: str  # function name
    func_lo: int  # its start
    addr: int  # the instruction that carries the value on
    kind: str  # "source", "pass", "sink", "end"
    text: str  # what happens
    reg: str | None = None
    target: str | None = None
    lines: list[int] = field(default_factory=list)  # instruction addresses to cite


def arg_regs(b) -> tuple[str, ...] | None:
    """Argument registers, or None where arguments go on the stack (32-bit), which flows do not follow."""
    if getattr(b, "bitness", 64) != 64:
        return None
    return WIN64 if b.format in ("PE32+", "COFF") else SYSV


def sites(b) -> list[tuple[int, str]]:
    """(call address, source name) for every call to an input source, capped."""
    out = []
    for insns in b.sweep().values():
        for ins in insns:
            if ins.flow not in ("call", "icall"):
                continue
            n = callee_name(b, ins)
            if lookup(n, SOURCES):
                out.append((ins.addr, n))
                if len(out) >= MAX_SITES:
                    return out
    return out


class Tracer:
    def __init__(self, b, args: tuple[str, ...]):
        self.b, self.args = b, args
        self.hops: list[Hop] = []
        self.visited: set[int] = set()

    def _insns(self, f):
        return list(self.b.decode(f.lo, f.hi))

    def from_site(self, site: int) -> list[Hop]:
        f = function_at(self.b, site)
        if f is None:
            return []
        insns = self._insns(f)
        k = next((i for i, x in enumerate(insns) if x.addr == site), None)
        if k is None:
            return []
        src = callee_name(self.b, insns[k])
        how = SOURCES.get(lookup(src, SOURCES) or "")
        regs: set[str] = set()
        ptr: set[str] = set()  # memory expressions whose address is the buffer
        val: set[str] = set()  # stack slots that hold the buffer pointer
        lines = [site]
        if how == "ret":
            regs.add("rax")
            text = f"{src} at {site:#x} returns a pointer to input in rax"
        else:
            arg = self.args[how] if isinstance(how, int) and how < len(self.args) else None
            setter = next((x for x in reversed(insns[max(0, k - 12):k])
                           if re.match(rf"(?:lea|mov) {arg}\b|(?:lea|mov) e{arg[1:] if arg else '?'}\b", x.text)), None)
            if arg is None or setter is None:
                self.hops.append(Hop(f.name, f.lo, site, "source", f"{src} at {site:#x} reads input; its buffer "
                                     "argument is not set nearby", lines=lines))
                return self.hops
            lines.append(setter.addr)
            op = setter.text.split(", ", 1)[1]
            mem = _mem(op)
            if setter.text.startswith("lea") and mem:
                ptr.add(mem)
            elif mem:
                val.add(mem)
            elif reg(op) not in CALLER_SAVED:
                regs.add(reg(op))
            text = f"{src} at {site:#x} reads input into the buffer {arg} points to, set at {setter.addr:#x}"
        self.hops.append(Hop(f.name, f.lo, site, "source", text, lines=lines))
        self._forward(f, insns, k + 1, regs, ptr, val, 0, src)
        return self.hops

    def _forward(self, f, insns, k, regs, ptr, val, depth, src) -> None:
        self.visited.add(f.lo)
        for ins in insns[k:]:
            t = ins.text
            op = t.split(" ", 1)[0]
            # a tail call (jmp to another function or an import stub, clang -O1) hands its arguments on
            # exactly as a call does, and ends this function's part of the path
            tail = ins.flow in ("jump", "ijump") and not (ins.target is not None and f.lo <= ins.target < f.hi) \
                and (ins.target is not None or callee_name(self.b, ins) is not None)
            if ins.flow in ("call", "icall") or tail:
                n = callee_name(self.b, ins)
                hit = [r for r in self.args if r in regs]
                if hit and (sk := lookup(n, SINKS)):
                    self.hops.append(Hop(f.name, f.lo, ins.addr, "sink", f"input from {src} reaches {n} at {ins.addr:#x} "
                                         f"as {hit[0]}: it {_meaning(n, sk)}", hit[0], n, [ins.addr]))
                elif hit and ins.target is not None:
                    g = function_starting(self.b, ins.target)
                    if g is not None and depth < MAX_DEPTH and g.lo not in self.visited and len(self.visited) < MAX_FUNCS:
                        self.hops.append(Hop(f.name, f.lo, ins.addr, "pass", f"passes the input to {g.name} at "
                                             f"{ins.addr:#x} as {hit[0]}", hit[0], g.name, [ins.addr]))
                        gi = self._insns(g)
                        self._forward(g, gi, 0, {hit[0]}, set(), set(), depth + 1, src)
                if tail:
                    break
                regs -= CALLER_SAVED
                continue
            if op in ("ret", "retn"):
                break
            if op in ("jmp",) and ins.target is not None and not (f.lo <= ins.target < f.hi):
                break  # tail call out of the function
            parts = t.split(" ", 1)
            if len(parts) < 2 or "," not in parts[1]:
                continue
            dst, srcop = [x.strip() for x in parts[1].split(",", 1)]
            dmem, smem = _mem(dst), _mem(srcop)
            if op == "lea" and smem is not None:
                d = reg(dst)
                (regs.add if smem in ptr or any(r in regs for r in re.findall(r"[a-z]\w+", smem)) else regs.discard)(d)
            elif op in ("mov", "movzx", "movsx", "movsxd") and dmem is None:
                d = reg(dst)
                tainted = (smem is not None and (smem in val or any(reg(r) in regs for r in re.findall(r"[a-z]\w+", smem))))\
                    or (smem is None and reg(srcop) in regs)
                (regs.add if tainted else regs.discard)(d)
            elif op == "mov" and dmem is not None:
                (val.add if reg(srcop) in regs else val.discard)(dmem)
            elif dmem is None and op in ("xor", "sub") and reg(dst) == reg(srcop):
                regs.discard(reg(dst))
            elif dmem is None and reg(srcop) in regs:
                regs.add(reg(dst))
            if not regs and not ptr and not val:
                break


def trace(b, site: int) -> list[Hop]:
    args = arg_regs(b)
    return Tracer(b, args).from_site(site) if args else []

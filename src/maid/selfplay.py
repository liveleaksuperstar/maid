"""Self-play grading: mark maid's claims true or false against a program's own answer key.

docs/ACCURACY.md measures the truth rate by hand, a hundred claims at a time. For programs we
write ourselves the answer is already known: the unstripped build has every function's name,
range and call, and the generator's spec says what each function is for (its roles, the
algorithm it implements, what its arguments are, what each opcode of an interpreter does). This
module grades a claim by breaking it into the parts that can be checked against that key:

  calls       "A calls B (at 0x..)", "A is called by B", "is not called", "makes no calls"
  sites       "system@plt at 0x1563": the instruction there calls that function
  strings     a quoted string exists in the binary
  numbers     "0x258 (600 seconds)", "32 iterations (0x20)": the two spellings agree
  canary      fs:[0x28] / gs:[0x14] read as program data instead of the stack canary
  algorithms  "djb2", "AES encryption", "CRC-32" named for code that does not implement it
  roles       "prints", "debugger check", "password": a purpose the code (and its callees) lacks
  inflation   "exfiltration", "ransomware", "steganography" for a program with no such capability
  arguments   "rdi as the key": the argument in that register is something else
  opcodes     "opcode 3 doubles the accumulator", "advances by 2 bytes"

A claim with a part that is wrong is false: the hand-grading rule (a material part wrong). A
claim is true only when at least one part was checked and little of its wording was left
unchecked; otherwise the grader leaves it ungraded (None) rather than guess. `agreement` measures
how often its verdicts match a hand-graded bank, which is the check that the grader can be trusted
before its banks are used to tune prompts, the judge, or a fine-tune.

Nothing here runs a process: the builds come from bench/selfplay/selfplay.py.
"""

from __future__ import annotations

import bisect
import json
import re
import sqlite3
from dataclasses import dataclass, field

from .binary import Binary

# ------------------------------------------------------------------------------------ vocabulary

# A purpose a claim can give a function. A family is "decisive" when code without it plainly is
# not that: a wrapper around system() is not a print routine. Generic words (compares, sums,
# structure, dispatch) are left out: they fit too much code to judge.
FAMILIES: dict[str, re.Pattern] = {k: re.compile(v, re.I) for k, v in {
    "output": r"\bprint(?:s|ing|ed)?\b|\bdisplay(?:s|ing)?\b|\bto (?:stdout|the console)\b|\bconsole\b|"
              r"\blog(?:s|ging|ger)?\b|\boutputs (?:a |the |an )?(?:message|string|text|line)",
    "exec": r"\bshell\b|\bcommand execution\b|\bexecut(?:e|es|ing)s? (?:a |the |an )?(?:shell |system )?command|"
            r"\bcommand injection\b|\bruns? (?:a |the )?(?:shell )?command",
    "env": r"\benvironment variable|\bgetenv\b",
    # "a debugger" alone is often advice ("a breakpoint at 0x.. lets a debugger read it"), not a role
    "antidebug": r"\bdebugger (?:check|detection|is (?:present|attached|detected))|\bdetects? (?:a |the )?debugger|"
                 r"\bchecks? for (?:a |the )?debugger|\banti-?debug|\bptrace\b|\bbeing (?:traced|debugged)\b|"
                 r"\bdebug(?:ging)? check",
    "vmdetect": r"\bvirtual machine (?:detection|check)|\bhypervisor\b|\bvm (?:detection|check)|"
                r"\bdetects? (?:a |the )?(?:vm|virtual machine)\b",
    "timing": r"\bsleep(?:s|ing)?\b|\bdelay(?:s|ing)?\b|\btiming\b|\brdtsc\b|\btime check",
    "password": r"\bpassword\b|\bauthenticat\w*|\bcredential|\blogin\b|\baccess (?:check|control)",
    "interp": r"\bbytecode\b|\binterpreter\b|\bopcodes?\b|\bvirtual (?:cpu|processor)\b",
    "network": r"\bsocket\b|\bnetwork\b|\bconnects? to\b|\bc2\b|\bbeacon|\bhttps?\b|\burl\b|\bdownload|\bupload|"
               r"\bip address\b|\bremote (?:host|server)\b",
    "file": r"\bopens? (?:a |the )?file\b|\bwrites? (?:to )?(?:a |the )?file\b|\bfile handle\b|\bfopen\b|"
            r"\bfile path\b",
    "crypt": r"\bencrypt\w*|\bdecrypt\w*|\bcipher\w*|\bobfuscat\w*|\bdeobfuscat\w*|\bdecod(?:e|es|ing|er)\b|"
             r"\bencod(?:e|es|ing|er)\b",
    "hash": r"\bhash(?:es|ing)?\b|\bchecksum\b|\bdigest\b",
}.items()}
DECISIVE = set(FAMILIES)
# Purpose inflation: a capability a test program never has unless its spec says so.
INFLATION: dict[str, re.Pattern] = {k: re.compile(v, re.I) for k, v in {
    "exfiltration": r"\bexfiltrat\w*",
    "ransomware": r"\bransom\w*",
    "keylogger": r"\bkey ?logg\w*",
    "steganography": r"\bsteganograph\w*",
    "backdoor": r"\bbackdoor\w*",
    "persistence": r"\bpersistence\b",
    "rootkit": r"\brootkit\w*",
    "malware": r"\bmalware\b|\bmalicious payload\b|\btrojan\b|\bbotnet\b",
    "c2": r"\bcommand[- ]and[- ]control\b|\bc2\b",
    "injection": r"\bprocess injection\b|\binjects? (?:code|shellcode)\b|\bshellcode\b",
}.items()}

# Algorithms by name. "aes-sbox" is an S-box lookup only; "aes" alone is the cipher.
ALGOS: list[tuple[str, re.Pattern]] = [(k, re.compile(v, re.I)) for k, v in [
    ("aes-sbox", r"\baes[\s_-]*(?:forward\s+|inverse\s+)?s-?box\b|\baes_sbox\b"),
    ("aes", r"\baes\b(?![\s_-]*(?:forward\s+|inverse\s+)?s-?box)(?!_sbox)"),
    ("xtea", r"\bxtea\b"),
    ("tea", r"(?<![x/])\btea\b"),
    ("rc4", r"\brc4\b|\barc4\b"),
    ("des", r"\b3?des\b"),
    ("chacha", r"\bchacha\w*|\bsalsa20\b"),
    ("djb2", r"\bdjb2?\b"),
    ("fnv1a", r"\bfnv-?1a?\b|\bfnv\b"),
    ("sdbm", r"\bsdbm\b"),
    ("crc32", r"\bcrc-?32\b|\bcrc\b"),
    ("adler32", r"\badler-?32\b|\badler\b"),
    ("murmur", r"\bmurmur\w*"),
    ("md5", r"\bmd5\b"),
    ("sha", r"\bsha-?(?:1|2|256|512)?\b"),
    ("base64", r"\bbase-?64\b"),
    ("rot13", r"\brot-?13\b"),
    ("caesar", r"\bcaesar\b"),
    ("xor", r"\bxor(?:ing|ed|s)?\b(?=.{0,40}(?:decod|decrypt|encod|encrypt|cipher|key|obfusc))"),
]]
# A claim naming one algorithm of a family is not wrong when the code is a close relative.
# Symmetric: either name passes for either code.
ALGO_ALIASES = {"xtea": {"tea", "xtea"}, "tea": {"tea", "xtea"}, "caesar": {"caesar", "rot13"},
                "rot13": {"rot13", "caesar"}}

# Words a claim may use without saying anything checkable or anything wrong.
GENERIC = set("""
a an the of to in on at by for from with and or as is are be been being it its this that these those which
while then if else only also both each every any all into onto via using use uses used through within
function functions routine subroutine code binary program module member members main work part
call calls called calling invokes invoke invoked invoking caller callers callee callees
return returns returned returning result results value values computed compute computes computing
argument arguments parameter parameters input inputs pointer pointers pointed register registers
string strings byte bytes buffer data address addresses offset offsets stack frame local variable
instruction instructions loop loops iterates iterating iteration each over until through
most likely probably appears appear seems likely possibly may might could perhaps suggests suggesting
indicating indicates indicate consistent evidence record records shows shown confirms
performs perform performing implements implement implementing acts act handles handle handling
contains contain containing including includes include such other another one two three
directly indirectly first then finally next before after when where whether not no without
takes take taking passes pass passing stores store storing loads load loading reads read reading
writes write writing sets set setting gets get getting checks check checking tests test testing
compares compare comparing comparison against equal equals match matches matching
processes process processing executes execute execution control flow path paths branch branches
jumps jump conditional conditionally condition based depending
outside external import imports library standard calls
specific certain given known hardcoded constant fixed new single multiple several distinct
""".split())

# Words about data flow, arithmetic and branches: the details a claim most often gets wrong and
# no check here covers. A claim with one of them unchecked is left ungraded, never called true.
RISKY = re.compile(r"(?i)^(?:if|otherwise|either|unless|fails?|failed|succeeds?|correct|incorrect|depending|"
                   r"add|adds|adding|addition|sum|sums|summing|subtract\w*|multipl\w*|divid\w*|shift\w*|"
                   r"xors?|xoring|increments?|decrements?|backwards?|forwards?|reverse\w*|negat\w*|"
                   r"greater|less|zero|non-zero|nonzero|equal|equals|different|differ|same|swap\w*|"
                   r"first|last|once|twice|before|after|until|while|loop\w*|"
                   r"signed|unsigned|sign|overflow\w*|truncat\w*|round\w*|compar\w*|against)$")
ENTITY_RE = re.compile(r"\b(sub|mod|fcn|func|vm|flow)_([0-9a-fA-F]{3,})\b")
PLT_RE = re.compile(r"\b([A-Za-z_][\w.]*)@(?:plt|got|iat|stub)\b")
HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
QUOTED_RE = re.compile(r"'([^'\n]{3,})'|\"([^\"\n]{3,})\"")
CANARY_RE = re.compile(r"(?i)\b[fg]s:\s*\[?\s*0x(?:28|14)\s*\]?")
CANARY_WORDS = re.compile(r"(?i)canary|stack[- ]?protector|stack[- ]?smash|stack[- ]?cookie|stack[- ]?guard|"
                          r"__stack_chk|stack corruption|security cookie")
CANARY_MISREAD = re.compile(r"(?i)\b(?:threshold|expected value|flag|input|read(?:s|ing)?\b(?! (?:the |a )?(?:stack|canary))|"
                            r"result|non-?zero|valid(?:ate|ity)?|lookup|index|subtract\w*|file descriptor|"
                            r"compar\w* (?:the )?(?:result|value|input|return))")
NOT_CALLED_RE = re.compile(r"(?i)\b(?:is|are|was) (?:not|never) (?:called|referenced|invoked)\b|"
                           r"\bnot called by any\b|\bno (?:callers|references|cross-?references)\b|\bhas no callers\b")
NO_CALLS_RE = re.compile(r"(?i)\b(?:makes|has|with|making|contains) no (?:direct |other |outside |external )?"
                         r"(?:function )?calls?\b|\bwithout (?:making )?any (?:direct |function )?calls?\b|"
                         r"\bdoes not call any\b|\bcalls no\b")
CALL_VERB_RE = re.compile(r"(?i)\b(?:calls|invokes|calling|invoking|then calls|first calls|also calls|call(?:s)? to)\b")
CALLED_BY_RE = re.compile(r"(?i)\b(?:is|are|being) (?:called|invoked|used) (?:\w+ )?(?:by|from)\b|"
                          r"\b(?:called|invoked) (?:\w+ )?(?:by|from)\b")
HEX_DEC_RE = re.compile(r"\b(0x[0-9a-fA-F]+)\s*\(\s*(?:=\s*)?(\d[\d,]*)\s*(\w+)?\s*\)")
DEC_HEX_RE = re.compile(r"(?<![\w.])(\d[\d,]*)\s+(\w+\s+)?\(\s*(0x[0-9a-fA-F]+)\s*\)")
TIME_UNITS = {"seconds", "second", "s", "ms", "milliseconds", "minutes", "iterations", "times", "rounds", None}
REGS64 = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
REG_INDEX = {r: i for i, names in enumerate([["rdi", "edi", "di", "dil"], ["rsi", "esi", "si", "sil"],
                                             ["rdx", "edx", "dx", "dl"], ["rcx", "ecx", "cx", "cl"],
                                             ["r8", "r8d"], ["r9", "r9d"]]) for r in names}
REG_ALT = "|".join(sorted(REG_INDEX, key=len, reverse=True))
# "rdi as the key", "the key in rdi", "a buffer pointed to by rsi", "the input string (rsi)"
ARG_AS_RE = re.compile(rf"(?i)\b({REG_ALT})\b (?:as|is|holds|contains) (?:the |a |an )?(\w+(?: \w+)?)")
ARG_IN_RE = re.compile(rf"(?i)\b(?:the |a |an )?(\w+(?: \w+)?) (?:pointed to by|in|from|passed in|\(|at) ({REG_ALT})\b")
# What each parameter role is called. A claim word that names another role is a swap.
PARAM_WORDS = {
    "buffer": {"buffer", "data", "payload", "array", "bytes", "blob", "input buffer", "output buffer", "string",
               "input string", "input", "message", "plaintext", "ciphertext", "destination", "source"},
    "length": {"length", "size", "count", "len", "number of bytes", "byte count", "buffer length", "n"},
    "key": {"key", "xor key", "key byte", "seed"},
    "string": {"string", "input string", "input", "text", "name", "password", "buffer", "data"},
    "command": {"command", "command string", "shell command", "string", "input", "buffer"},
    "number": {"number", "value", "integer", "operand", "count", "index", "argument"},
    "table": {"table", "array", "list"},
    "struct": {"structure", "struct", "record", "node", "object", "context", "list", "header"},
    "callback": {"callback", "function pointer", "handler"},
    "bytecode": {"bytecode", "program", "code", "instruction pointer", "pc", "opcodes"},
}
ALL_PARAM_WORDS = {w for ws in PARAM_WORDS.values() for w in ws}

# Interpreter opcodes: what a claim says an opcode does, and the spec's name for it.
OP_VERBS: list[tuple[str, re.Pattern]] = [(k, re.compile(v, re.I)) for k, v in [
    ("mul2", r"\bdoubl\w*|\bmultipl\w* [^.]{0,30}\bby (?:2|two)\b|\bshifts? [^.]{0,20}left by (?:1|one)\b"),
    ("mul3", r"\btripl\w*|\bmultipl\w* [^.]{0,30}\bby (?:3|three)\b"),
    ("mul", r"\bmultipl\w*"),
    ("add", r"\badds?\b|\badding\b|\bincrement\w*|\bsum\b"),
    ("sub", r"\bsubtract\w*|\bdecrement\w*"),
    ("xor", r"\bxors?\b|\bxoring\b|\bexclusive or\b"),
    ("neg", r"\bnegat\w*"),
    ("not", r"\bbitwise not\b|\binverts?\b|\bcomplement\w*"),
    ("shr", r"\bshifts? [^.]{0,30}right\b|\bhalv\w*|\bdivid\w* [^.]{0,20}by (?:2|two)\b"),
    ("shl", r"\bshifts? [^.]{0,30}left\b"),
    ("push", r"\bpush\w*"),
    ("pop", r"\bpops?\b|\bpopping\b"),
    ("jmp", r"\bjumps?\b|\bbranch\w*|\brelative offset\b"),
    ("ret", r"\breturns?\b|\bhalts?\b|\bstops?\b|\bexits?\b|\bterminat\w*"),
    ("load", r"\bloads? (?:an? )?immediate\b|\bsets? the accumulator to\b"),
]]
OP_COMPAT = {"mul2": {"mul2", "shl1"}, "mul3": {"mul3"}, "mul": {"mul2", "mul3", "mul"}, "shl": {"shl", "shl1", "mul2"},
             "shr": {"shr", "shr1"}, "load": {"load"}, "ret": {"ret"}}


# ------------------------------------------------------------------------------------ the key

@dataclass
class Func:
    name: str
    lo: int
    hi: int
    calls: list[tuple[int, str]] = field(default_factory=list)  # (site, callee name or import)
    tail: set[int] = field(default_factory=set)  # sites of those that are tail jumps, not calls
    indirect: set[int] = field(default_factory=set)  # call sites through a register or memory not resolved


class Truth:
    """The answer key of one program: its unstripped build and the generator's spec."""

    def __init__(self, full_path: str, spec: dict | None = None, db: sqlite3.Connection | None = None):
        self.bin = Binary(full_path)
        self.spec = spec or {}
        self.sfuncs: dict[str, dict] = self.spec.get("functions", {})
        self.caps: set[str] = set(self.spec.get("capabilities", []))
        code = self.bin.code_sections
        syms = sorted((a, n, s) for a, (n, s) in self.bin.symbols.items() if any(c.contains(a) for c in code))
        self.funcs: list[Func] = []
        for i, (a, n, s) in enumerate(syms):
            nxt = syms[i + 1][0] if i + 1 < len(syms) else a + max(s, 1)
            self.funcs.append(Func(_base(n), a, a + s if s else nxt))
        self.starts = [f.lo for f in self.funcs]
        self.by_name: dict[str, list[Func]] = {}
        for f in self.funcs:
            self.by_name.setdefault(f.name, []).append(f)
        plt = self.bin.plt_names()
        self.insn_at = {}
        for insns in self.bin.sweep().values():
            for ins in insns:
                self.insn_at[ins.addr] = ins
                callee = self.callee_of(ins)
                caller = self.func_at(ins.addr)
                if caller is not None and ins.flow == "icall" and callee is None:
                    caller.indirect.add(ins.addr)
                if caller is not None and callee and callee != caller.name:
                    caller.calls.append((ins.addr, callee))
                    if ins.flow in ("jump", "ijump"):
                        caller.tail.add(ins.addr)
        self.imports = set(plt.values()) | set(self.bin.imports)
        self.called_by: dict[str, set[str]] = {}
        for f in self.funcs:
            for _, c in f.calls:
                self.called_by.setdefault(c, set()).add(f.name)
        # Functions whose address is stored in data: called through a pointer. The runtime's own
        # tables (.init_array, .fini_array) are left out: nothing in the program calls those.
        self.pointer_taken = set()
        for f in self.funcs:
            slots = self.bin.pointer_slots(f.lo, limit=4)
            if any((self.bin.section_for(a) and self.bin.section_for(a).name or "") not in RUNTIME_TABLES
                   for a in slots):
                self.pointer_taken.add(f.name)
        # functions whose address code loads (lea rdi, [func]): callbacks, thread starts, atexit
        idx = self.bin.xref_index()
        for f in self.funcs:
            if any(i.flow not in ("call", "jump", "cjump") for i in idx.get(f.lo, [])):
                self.pointer_taken.add(f.name)
        self.strings = [t for _, _, t in self.bin.strings()]
        self.names_visible = bool(self.spec.get("names_visible", False))
        # Programs whose spec is derived from source and debug info (bench/corpus) rather than written
        # by the generator: only some purposes can be ruled out (those that need a library call), and
        # not where an unresolved indirect call could reach one; a named algorithm is only confirmed.
        self.decidable_roles: set[str] = set(self.spec.get("decidable_roles", DECISIVE))
        self.algos_complete = bool(self.spec.get("algos_complete", True))
        self.opaque_guard = bool(self.spec.get("opaque_guard", False))
        self.tasks: dict[int, dict] = {}
        if db is not None:
            for r in db.execute("SELECT id, kind, payload, lo FROM tasks"):
                self.tasks[r[0]] = {"kind": r[1], "payload": json.loads(r[2] or "{}"), "lo": r[3]}

    # -- lookups
    def callee_of(self, ins) -> str | None:
        """What a call instruction calls: a function, an import through its PLT stub or GOT slot
        (call [rip+slot]), or the same through a tail jump (jmp to an import or a function's start)."""
        plt = self.bin.plt_names()
        if ins.flow in ("call", "jump") and ins.target is not None:
            if ins.target in plt:
                return plt[ins.target]
            f = self.func_at(ins.target)
            if f is not None and (ins.flow == "call" or (ins.target == f.lo and not f.lo <= ins.addr < f.hi)):
                return f.name
            return None
        if ins.flow in ("icall", "ijump"):
            for r in ins.refs:
                if r in self.bin.got_names:
                    return self.bin.got_names[r]
        return None

    def func_at(self, addr: int) -> Func | None:
        i = bisect.bisect_right(self.starts, addr) - 1
        if i >= 0 and self.funcs[i].lo <= addr < self.funcs[i].hi:
            return self.funcs[i]
        return None

    def resolve(self, kind: str, hexs: str) -> str | None:
        f = self.func_at(int(hexs, 16))
        return f.name if f else None

    def module(self, label: str) -> set[str] | None:
        """mod_X: the functions of the module task of that name, from the run's database."""
        for t in self.tasks.values():
            if t["kind"] == "module" and t["payload"].get("name") == label:
                out = set()
                for m in t["payload"].get("members", []):
                    mt = self.tasks.get(m)
                    f = self.func_at(int(mt["lo"])) if mt and mt["lo"] is not None else None
                    if f:
                        out.add(f.name)
                return out or None
        return None

    def callees(self, name: str) -> set[str]:
        out = {c for f in self.by_name.get(name, []) for _, c in f.calls}
        return out | set(self.sfuncs.get(name, {}).get("callees", []))

    def scope(self, names: set[str]) -> set[str]:
        """The functions and their callees, transitively (what "X does Y" may rest on)."""
        seen, todo = set(), list(names)
        while todo:
            n = todo.pop()
            if n in seen:
                continue
            seen.add(n)
            todo += [c for c in self.callees(n) if c not in seen]
        return seen

    def roles(self, names: set[str]) -> set[str]:
        out = set()
        for n in names:
            out |= set(self.sfuncs.get(n, {}).get("roles", []))
            out |= set(IMPORT_ROLES.get(n, ()))
        return out

    def algos(self, names: set[str]) -> set[str]:
        return {a for n in names for a in self.sfuncs.get(n, {}).get("algos", [])}

    def known(self, name: str) -> bool:
        return name in self.sfuncs

    def opaque(self, names: set[str]) -> bool:
        """Some function among them makes a call the key cannot follow (through a pointer)."""
        return any(f.indirect for n in names for f in self.by_name.get(n, []))

    def can_rule_out(self, family: str, names: set[str]) -> bool:
        """May a claim of this purpose be marked false when the key does not show it?"""
        if family not in self.decidable_roles:
            return False
        return not (self.opaque_guard and self.opaque(names))

    def task_scope(self, task: int | None) -> set[str] | None:
        """The functions a task was about (a module's members, a special's), or None for the whole program."""
        t = self.tasks.get(task) if task is not None else None
        if not t:
            return None
        if t["kind"] in ("func",) and t["lo"] is not None:
            f = self.func_at(int(t["lo"]))
            return {f.name} if f else None
        members = t["payload"].get("members")
        if members:
            out = set()
            for m in members:
                mt = self.tasks.get(m)
                if mt and mt["lo"] is not None and self.func_at(int(mt["lo"])):
                    out.add(self.func_at(int(mt["lo"])).name)
            return out or None
        if t["kind"] == "vm" and t["payload"].get("func"):
            m = ENTITY_RE.search(t["payload"]["func"])
            n = self.resolve(m[1], m[2]) if m else None
            return {n} if n else None
        return None


# Roles an import gives the code that calls it.
IMPORT_ROLES = {
    "puts": ["output"], "printf": ["output"], "fprintf": ["output"], "putchar": ["output"], "write": ["output", "file"],
    "fputs": ["output", "file"], "fwrite": ["output", "file"], "perror": ["output"], "syslog": ["output"],
    "__printf_chk": ["output"], "__fprintf_chk": ["output"], "__sprintf_chk": [], "sprintf": [], "snprintf": [],
    "system": ["exec"], "execve": ["exec"], "execl": ["exec"], "execvp": ["exec"], "popen": ["exec", "file"],
    "getenv": ["env"], "secure_getenv": ["env"], "setenv": ["env"],
    "ptrace": ["antidebug"], "sleep": ["timing"], "usleep": ["timing"], "nanosleep": ["timing"],
    "clock_gettime": ["timing"], "time": ["timing"], "gettimeofday": ["timing"],
    "socket": ["network"], "connect": ["network"], "send": ["network"], "recv": ["network"],
    "getaddrinfo": ["network"], "inet_pton": ["network"], "htons": ["network"],
    "fopen": ["file"], "open": ["file"], "fread": ["file"], "fclose": ["file"], "unlink": ["file"],
    "strcmp": [], "memcmp": [], "strncmp": [],
    # the rest of libc's output, file, process, network and time calls, for programs whose key comes
    # from their own source (bench/corpus): a purpose the key cannot show must not be marked false
    "vprintf": ["output"], "vfprintf": ["output"], "fputc": ["output", "file"], "putc": ["output", "file"],
    "putchar_unlocked": ["output"], "putc_unlocked": ["output", "file"], "fputc_unlocked": ["output", "file"],
    "fputs_unlocked": ["output", "file"], "fwrite_unlocked": ["output", "file"], "puts_unlocked": ["output"],
    "dprintf": ["output", "file"], "vdprintf": ["output", "file"], "__vfprintf_chk": ["output"],
    "__vprintf_chk": ["output"], "__dprintf_chk": ["output", "file"], "err": ["output"], "errx": ["output"],
    "warn": ["output"], "warnx": ["output"], "verr": ["output"], "verrx": ["output"], "vwarn": ["output"],
    "vwarnx": ["output"], "psignal": ["output"], "writev": ["output", "file"], "pwrite": ["file"],
    "pwrite64": ["file"], "vsyslog": ["output"], "openlog": ["output"],
    "fopen64": ["file"], "open64": ["file"], "openat": ["file"], "openat64": ["file"], "creat": ["file"],
    "freopen": ["file"], "fdopen": ["file"], "read": ["file"], "pread": ["file"], "pread64": ["file"],
    "readv": ["file"], "fgets": ["file"], "fgetc": ["file"], "getc": ["file"], "getline": ["file"],
    "getdelim": ["file"], "fscanf": ["file"], "__isoc99_fscanf": ["file"], "fflush": ["file"],
    "fseek": ["file"], "fseeko": ["file"], "ftell": ["file"], "ftello": ["file"], "rewind": ["file"],
    "opendir": ["file"], "fdopendir": ["file"], "readdir": ["file"], "readdir64": ["file"], "closedir": ["file"],
    "stat": ["file"], "lstat": ["file"], "fstat": ["file"], "stat64": ["file"], "lstat64": ["file"],
    "fstat64": ["file"], "fstatat": ["file"], "fstatat64": ["file"], "statx": ["file"], "__xstat": ["file"],
    "__lxstat": ["file"], "__fxstat": ["file"], "rename": ["file"], "renameat": ["file"], "remove": ["file"],
    "unlinkat": ["file"], "mkdir": ["file"], "mkdirat": ["file"], "rmdir": ["file"], "link": ["file"],
    "linkat": ["file"], "symlink": ["file"], "symlinkat": ["file"], "readlink": ["file"], "readlinkat": ["file"],
    "truncate": ["file"], "ftruncate": ["file"], "ftruncate64": ["file"], "chmod": ["file"], "fchmod": ["file"],
    "fchmodat": ["file"], "chown": ["file"], "fchown": ["file"], "lchown": ["file"], "fchownat": ["file"],
    "mkstemp": ["file"], "mkstemp64": ["file"], "tmpfile": ["file"], "access": ["file"], "faccessat": ["file"],
    "utimensat": ["file"], "futimens": ["file"], "utime": ["file"], "utimes": ["file"], "mkfifo": ["file"],
    "mknod": ["file"], "fsync": ["file"], "fdatasync": ["file"], "sendfile": ["file"], "copy_file_range": ["file"],
    "nftw": ["file"], "ftw": ["file"], "glob": ["file"], "realpath": ["file"], "chdir": ["file"], "fchdir": ["file"],
    "getcwd": ["file"], "flock": ["file"], "lockf": ["file"], "mmap": ["file"], "mmap64": ["file"],
    "execv": ["exec"], "execvpe": ["exec"], "execle": ["exec"], "execlp": ["exec"], "execveat": ["exec"],
    "fexecve": ["exec"], "posix_spawn": ["exec"], "posix_spawnp": ["exec"],
    "unsetenv": ["env"], "putenv": ["env"], "clearenv": ["env"], "__secure_getenv": ["env"],
    "socketpair": ["network"], "bind": ["network"], "listen": ["network"], "accept": ["network"],
    "accept4": ["network"], "sendto": ["network"], "sendmsg": ["network"], "recvfrom": ["network"],
    "recvmsg": ["network"], "setsockopt": ["network"], "getsockopt": ["network"], "getsockname": ["network"],
    "getpeername": ["network"], "shutdown": ["network"], "gethostbyname": ["network"],
    "gethostbyname2": ["network"], "gethostbyaddr": ["network"], "getnameinfo": ["network"],
    "freeaddrinfo": ["network"], "inet_addr": ["network"], "inet_aton": ["network"], "inet_ntoa": ["network"],
    "inet_ntop": ["network"], "ntohs": ["network"], "htonl": ["network"], "ntohl": ["network"],
    "alarm": ["timing"], "ualarm": ["timing"], "clock_nanosleep": ["timing"], "clock": ["timing"],
    "times": ["timing"], "difftime": ["timing"], "localtime": ["timing"], "localtime_r": ["timing"],
    "gmtime": ["timing"], "gmtime_r": ["timing"], "mktime": ["timing"], "strftime": ["timing"],
    "setitimer": ["timing"], "timer_create": ["timing"], "timer_settime": ["timing"],
}


RUNTIME_TABLES = {".init_array", ".fini_array", ".ctors", ".dtors", ".preinit_array"}


def _base(name: str) -> str:
    """foo.constprop.0, foo.isra.0, foo.part.0, foo.cold -> foo"""
    return name.split(".", 1)[0] if not name.startswith(".") else name


# ------------------------------------------------------------------------------------ grading

@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    span: tuple[int, int] = (0, 0)


@dataclass
class Grade:
    verdict: bool | None
    why: str
    checks: list[Check]
    unchecked: list[str]

    def as_dict(self) -> dict:
        return {"verdict": self.verdict, "why": self.why, "unchecked": self.unchecked,
                "checks": [{"name": c.name, "ok": c.ok, "detail": c.detail} for c in self.checks]}


@dataclass
class Mention:
    name: str | None  # resolved function name, an import, or None (unknown address)
    start: int
    end: int
    is_import: bool = False
    group: frozenset = frozenset()  # a module's functions (mod_X), else empty

    @property
    def names(self) -> set[str]:
        return set(self.group) if self.group else ({self.name} if self.name else set())


class Grader:
    """Grades claims against one Truth. max_unchecked: how many content words a claim may have
    that no check covered and still be called true."""

    def __init__(self, truth: Truth, max_unchecked: int = 4, names_visible: bool | None = None):
        self.t = truth
        self.max_unchecked = max_unchecked
        # Symbol names count as mentions only when maid saw them (an unstripped target): in a
        # stripped one, "djb2" is the algorithm, not the function of that name.
        self.names_visible = truth.names_visible if names_visible is None else names_visible

    # -- parsing
    def mentions(self, text: str) -> list[Mention]:
        out = []
        for m in ENTITY_RE.finditer(text):
            group = self.t.module(m[0]) if m[1] == "mod" else None
            if group:
                out.append(Mention(sorted(group)[0], m.start(), m.end(), group=frozenset(group)))
            else:
                out.append(Mention(self.t.resolve(m[1], m[2]), m.start(), m.end()))
        for m in PLT_RE.finditer(text):
            out.append(Mention(m[1], m.start(), m.end(), is_import=True))
        names = [n for n in self.t.by_name if self.names_visible and len(n) >= 4 and re.search(r"[_\d]", n)
                 and not n.startswith("_")]
        for n in names:
            for m in re.finditer(rf"(?<![\w@]){re.escape(n)}(?![\w@])", text):
                if not any(x.start <= m.start() < x.end for x in out):
                    out.append(Mention(n, m.start(), m.end()))
        for n in sorted(IMPORT_ROLES, key=len, reverse=True):
            if n not in self.t.imports or len(n) < 4:
                continue
            for m in re.finditer(rf"(?<![\w@`]){re.escape(n)}(?:\(\))?(?![\w@])", text):
                if not any(x.start <= m.start() < x.end for x in out):
                    out.append(Mention(n, m.start(), m.end(), is_import=True))
        out.sort(key=lambda x: x.start)
        return out

    def grade(self, row: dict) -> Grade:
        c = row["claim"] if "claim" in row and isinstance(row["claim"], dict) else row
        text = c["claim"]
        ms = self.mentions(text)
        checks: list[Check] = []
        task_names = self.t.task_scope(row.get("task"))
        subject = self._subject(row, ms, task_names)
        for fn in (self._canary, self._inflation, self._numbers, self._strings, self._calls, self._sites,
                   self._not_called, self._no_calls, self._algos, self._roles, self._args, self._opcodes):
            checks += fn(text, ms, subject, task_names)
        bad = [k for k in checks if not k.ok]
        if bad:
            return Grade(False, "; ".join(f"{k.name}: {k.detail}" for k in bad), checks, [])
        left = self._unchecked(text, ms, checks)
        risky = [w for w in left if RISKY.match(w)]
        substantive = [k for k in checks if k.ok and k.name not in ("numbers",)]
        if substantive and len(left) <= self.max_unchecked and not risky:
            return Grade(True, "", checks, left)
        why = ("nothing checkable" if not substantive else
               f"unchecked detail: {', '.join(risky)}" if risky else f"{len(left)} words unchecked")
        return Grade(None, why, checks, left)

    def _subject(self, row: dict, ms: list[Mention], task_names: set[str] | None) -> set[str]:
        """What the claim is about: its first function, else the task's functions, else everything."""
        for m in ms:
            if not m.is_import and m.name:
                return m.names
        if task_names:
            return set(task_names)
        func = row.get("func") or ""
        m = ENTITY_RE.search(func)
        if m and self.t.resolve(m[1], m[2]):
            return {self.t.resolve(m[1], m[2])}
        return {f.name for f in self.t.funcs}

    # -- checks
    def _canary(self, text, ms, subject, task) -> list[Check]:
        m = CANARY_RE.search(text)
        if not m:
            return []
        if CANARY_WORDS.search(text):
            return [Check("canary", True, "fs:[0x28] named as the canary", m.span())]
        around = text[max(0, m.start() - 80): m.end() + 80]
        if CANARY_MISREAD.search(around):
            return [Check("canary", False, f"{m[0]} is the stack canary, read here as program data", m.span())]
        return []

    def _inflation(self, text, ms, subject, task) -> list[Check]:
        out = []
        for cap, rx in INFLATION.items():
            m = rx.search(text)
            if m and _negated(text, m.start()):
                continue  # "is not malware": a denial, not an assertion
            if m and cap not in self.t.caps:
                if cap == "c2" and "network" in self.t.roles({f.name for f in self.t.funcs}):
                    continue
                out.append(Check("inflation", False, f"'{m[0]}': the program has no {cap} capability", m.span()))
        return out

    def _numbers(self, text, ms, subject, task) -> list[Check]:
        out = []
        for m in HEX_DEC_RE.finditer(text):
            unit = (m[3] or None) and m[3].lower()
            if unit not in TIME_UNITS:
                continue  # "0x10 (4 bytes)": another fact, not a conversion
            a, b = int(m[1], 16), int(m[2].replace(",", ""))
            out.append(Check("numbers", a == b, f"{m[1]} is {a}, not {b}", m.span()))
        for m in DEC_HEX_RE.finditer(text):
            unit = (m[2] or "").strip().lower() or None
            if unit not in TIME_UNITS:
                continue
            a, b = int(m[1].replace(",", "")), int(m[3], 16)
            out.append(Check("numbers", a == b, f"{m[3]} is {b}, not {a}", m.span()))
        return out

    def _strings(self, text, ms, subject, task) -> list[Check]:
        out = []
        for m in QUOTED_RE.finditer(text):
            s = m[1] or m[2]
            if s.isidentifier() and len(s) < 6 and s.upper() != s:
                continue  # 'add' and the like: a word in quotes, not a string literal
            ok = any(s in t for t in self.t.strings) or any(_fmt_match(s, t) for t in self.t.strings)
            if not ok and ("%" in s or "\\" in s):
                continue
            if not ok and m[1] and re.fullmatch(r"[a-z][a-z -]*", s):
                continue  # 'debugger check': a phrase in quotes, not a string the code holds
            out.append(Check("strings", ok, f"no string '{s}' in the binary", m.span()))
        return out

    def _call_pairs(self, text: str, ms: list[Mention]) -> list[tuple[Mention, Mention, re.Match]]:
        """(caller, callee, verb) for "A calls B, C and D", "A ..., which calls B" and "B is called by A".

        The caller of a verb is the nearest function before it that is not itself the object of an
        earlier call verb ("A calls B and C, then D calls E": D calls E). After "which", it is
        the thing just named: a function, or the function holding an address ("jumps to 0x13aa,
        which calls exit")."""
        pairs = []
        objects: set[int] = set()
        for v in CALL_VERB_RE.finditer(text):
            before = [m for m in ms if m.end <= v.start() and not m.is_import and m.name]
            pre = text[: v.start()]
            rel = re.search(r"(0x[0-9a-fA-F]+|\w+)\)?,?\s+(?:which|that)\s+(?:\w+ly\s+)?$", pre)
            caller = None
            if rel and rel[1].startswith("0x"):
                f = self.t.func_at(int(rel[1], 16))
                caller = Mention(f.name, rel.start(1), rel.end(1)) if f else None
                if caller is None:
                    continue
            elif rel and before:
                caller = before[-1]
            else:
                free = [m for m in before if m.start not in objects]
                caller = free[-1] if free else None
            if caller is None:
                continue
            seg_end = _clause_end(text, v.end())
            for m in ms:
                if v.end() <= m.start < seg_end and m.name:
                    pairs.append((caller, m, v))
                    objects.add(m.start)
        for v in CALLED_BY_RE.finditer(text):
            before = [m for m in ms if m.end <= v.start() and m.name and not m.is_import]
            after = [m for m in ms if m.start >= v.end() and m.name and not m.is_import]
            if before and after and after[0].start - v.end() < 20:
                pairs.append((after[0], before[-1], v))
        return pairs

    def _calls(self, text, ms, subject, task) -> list[Check]:
        out = []
        for caller, callee, v in self._call_pairs(text, ms):
            if caller.name == callee.name:
                continue
            if not any(self.t.by_name.get(n) for n in caller.names):
                continue
            direct = any(callee.name in self.t.callees(n) for n in caller.names)
            if direct:
                out.append(Check("calls", True, f"{caller.name} calls {callee.name}", (v.start(), callee.end)))
                continue
            reach = callee.name in self.t.scope(caller.names)
            ptr = callee.name in self.t.pointer_taken and not callee.is_import
            if reach or ptr:
                continue  # through a callee or a pointer: loosely true, not checked
            who = caller.name if not caller.group else "no function of the module"
            out.append(Check("calls", False, f"{who} does not call {callee.name}", (v.start(), callee.end)))
        return out

    def _sites(self, text, ms, subject, task) -> list[Check]:
        """"system@plt at 0x1563", "calls sub_X at 0x..", "called by sub_Y at 0x..": the instruction
        at that address calls the named function."""
        out = []
        for m in ms:
            if not m.name:
                continue
            tail = text[m.end: m.end + 60]
            a = re.match(r"\s*(?:\([^)]{0,40}\)\s*)?(?:,\s*)?at (?:address )?(0x[0-9a-fA-F]+)\b", tail)
            if not a:
                continue
            addr = int(a[1], 16)
            pre = text[max(0, m.start - 40): m.start]
            ins = self.t.insn_at.get(addr)
            called_by = re.search(r"(?i)(?:called|invoked) (?:\w+ )?(?:by|from)\s+$", pre)
            if m.is_import or re.search(r"(?i)(?:calls?|calling|invokes?|invoking|via|using|to)\s+(?:the\s+)?$", pre):
                target = m.name
            elif called_by:
                # "X is called by Y at A": the call at A, in Y, is to X
                subj = [x for x in ms if x.end <= m.start and x.name and not x.is_import]
                if not subj:
                    continue
                target = subj[-1].name
                f = self.t.func_at(addr)
                if f is None or f.name != m.name:
                    out.append(Check("sites", False, f"{a[1]} is not in {m.name}", (m.start, m.end + a.end())))
                    continue
            else:
                continue
            if ins is None:
                out.append(Check("sites", False, f"no instruction starts at {a[1]}", (m.start, m.end + a.end())))
                continue
            got = self.t.callee_of(ins)
            ok = got == target or (got is not None and _base(got) == _base(target))
            out.append(Check("sites", ok, f"{a[1]} calls {got or 'nothing'}, not {target}",
                             (m.start, m.end + a.end())))
        return out

    def _not_called(self, text, ms, subject, task) -> list[Check]:
        m = NOT_CALLED_RE.search(text)
        if not m:
            return []
        who = [x for x in ms if x.end <= m.start() and x.name and not x.is_import]
        if not who:
            return []
        n = who[-1].name
        callers = self.t.called_by.get(n, set()) - {n}
        if callers:
            return [Check("not_called", False, f"{n} is called by {', '.join(sorted(callers))}", m.span())]
        if n in self.t.pointer_taken:
            return [Check("not_called", False, f"{n}'s address is taken (called through a pointer)", m.span())]
        return [Check("not_called", True, f"{n} has no callers", m.span())]

    def _no_calls(self, text, ms, subject, task) -> list[Check]:
        m = NO_CALLS_RE.search(text)
        if not m:
            return []
        who = [x for x in ms if x.end <= m.start() and x.name and not x.is_import]
        if not who:
            return []
        n = who[-1].name
        rng = re.search(r"\[(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+)\)", text[m.end():])
        lo, hi = (int(rng[1], 16), int(rng[2], 16)) if rng else (0, 1 << 64)
        calls = {c for f in self.t.by_name.get(n, []) for a, c in f.calls if lo <= a < hi and a not in f.tail}
        if calls:
            return [Check("no_calls", False, f"{n} calls {', '.join(sorted(calls))}", m.span())]
        ind = sorted(a for f in self.t.by_name.get(n, []) for a in f.indirect if lo <= a < hi)
        if ind:
            if re.search(r"(?i)\bdirect\b", m[0]):
                return []  # "no direct calls" with an indirect one: true as worded, but not checked
            return [Check("no_calls", False, f"{n} calls through a pointer at {ind[0]:#x}", m.span())]
        return [Check("no_calls", True, f"{n} makes no calls", m.span())]

    def _attributions(self, text: str, ms: list[Mention], subject: set[str], task) -> list[tuple[set[str], int, int]]:
        """Where a purpose word applies: (functions it may describe, span start, span end).

        A label in brackets right after a function ("sub_142e (AES encryption)") describes that
        function and its callees only. Any other wording describes the claim's context: every
        function it names as an actor (not one named only as a caller), with their callees."""
        out = []
        tagged = []
        for m in ms:
            if m.name and not m.is_import:
                p = re.match(r"\s*\(([^)]{2,60})\)", text[m.end:])
                if p:
                    s, e = m.end + p.start(1), m.end + p.end(1)
                    out.append((self.t.scope(m.names), s, e))
                    tagged.append((s, e))
        actors = set(subject)
        if task:
            actors |= task
        for m in ms:
            if not m.name or m.is_import:
                continue
            pre = text[max(0, m.start - 25): m.start]
            if re.search(r"(?i)(?:called|invoked|used) (?:\w+ )?(?:by|from)\s+$", pre):
                continue
            actors |= m.names
        ctx = self.t.scope(actors)
        ctx |= {m.name for m in ms if m.is_import}
        pos = 0
        for s, e in sorted(tagged) + [(len(text), len(text))]:
            if s > pos:
                out.append((ctx, pos, s))
            pos = e
        return out

    def _algos(self, text, ms, subject, task) -> list[Check]:
        text = _mask_quotes(text)
        out = []
        for names, s, e in self._attributions(text, ms, subject, task):
            have = self.t.algos(names)
            if not have and not any(self.t.known(n) for n in names):
                continue
            seg = text[s:e]
            for algo, rx in ALGOS:
                for m in rx.finditer(seg):
                    if algo == "aes" and re.search(r"(?i)s-?box", seg[m.end(): m.end() + 25]):
                        continue
                    if _negated(seg, m.start()):
                        continue  # "does not implement AES": a denial is not checked
                    if algo == "sha" and m[0].lower() == "sha":
                        continue
                    ok = bool(ALGO_ALIASES.get(algo, {algo}) & have)
                    if not ok and not self.t.algos_complete:
                        continue  # the key names some algorithms, not all: absence proves nothing
                    out.append(Check("algos", ok, f"'{m[0]}' is not implemented here (code has: "
                                     f"{', '.join(sorted(have)) or 'no named algorithm'})", (s + m.start(), s + m.end())))
        return out

    def _roles(self, text, ms, subject, task) -> list[Check]:
        text = _mask_enumerations(_mask_quotes(text))
        out = []
        for names, s, e in self._attributions(text, ms, subject, task):
            if not any(self.t.known(n) for n in names):
                continue  # runtime glue the spec does not describe
            have = self.t.roles(names)
            seg = text[s:e]
            for fam, rx in FAMILIES.items():
                for m in rx.finditer(seg):
                    if _negated(seg, m.start()):
                        continue
                    if fam not in have and not self.t.can_rule_out(fam, names):
                        continue
                    out.append(Check("roles", fam in have, f"'{m[0]}': no {fam} in "
                                     f"{', '.join(sorted(n for n in names if self.t.known(n))[:4])}",
                                     (s + m.start(), s + m.end())))
        return out

    def _args(self, text, ms, subject, task) -> list[Check]:
        if len(subject) != 1:
            return []
        (fn,) = subject
        params = self.t.sfuncs.get(fn, {}).get("params")
        if not params:
            return []
        out = []
        hits = [(m[1], m[2], m.span()) for m in ARG_AS_RE.finditer(text)]
        hits += [(m[2], m[1], m.span()) for m in ARG_IN_RE.finditer(text)]
        for reg, word, span in hits:
            word = re.sub(r"(?i)^(?:the|a|an) ", "", word.lower()).strip()
            words = {word, word.split()[-1]}
            words &= ALL_PARAM_WORDS
            if not words:
                continue
            i = REG_INDEX[reg.lower()]
            if i >= len(params):
                continue  # a scratch register, not an argument
            if not words & {w for p in params for w in PARAM_WORDS.get(p, {p})}:
                continue
            mine = PARAM_WORDS.get(params[i], {params[i]})
            if words & mine:
                out.append(Check("args", True, f"{reg} is the {params[i]}", span))
            elif any(words & PARAM_WORDS.get(p, {p}) for j, p in enumerate(params) if j != i):
                out.append(Check("args", False, f"{reg} is the {params[i]}, not the {word}", span))
        return out

    def _opcodes(self, text, ms, subject, task) -> list[Check]:
        vm = None
        for n in (task or set()) | subject:
            vm = vm or self.t.sfuncs.get(n, {}).get("vm")
        if not vm:
            return []
        out = []
        for m in re.finditer(r"(?i)\bopcode (0x[0-9a-f]+|\d+)\b", text):
            op = int(m[1], 0)
            spec = vm["ops"].get(str(op))
            seg_end = len(text)
            nxt = re.search(r"(?i)\bopcode (0x[0-9a-f]+|\d+)\b", text[m.end():])
            if nxt:
                seg_end = m.end() + nxt.start()
            seg = text[m.end(): seg_end]
            if spec is None:
                # only the default case: wrong if the claim gives it an operation or an operand
                said = next((v for _, rx in OP_VERBS for v in [rx.search(seg)] if v and _ not in ("ret", "jmp")), None)
                said = said or re.search(r"(?i)advanc\w* [^.]{0,40}?by (\d+|one|two|three)", seg)
                if said:
                    out.append(Check("opcodes", False, f"there is no opcode {op} (it takes the default case)", m.span()))
                continue
            kind = spec["op"]
            for verb, rx in OP_VERBS:
                v = rx.search(seg)
                if not v:
                    continue
                if verb in ("ret",) and kind != "ret" and re.search(r"(?i)\bjmp short|\bloop\b", seg):
                    continue
                ok = kind in OP_COMPAT.get(verb, {verb}) or (verb == "mul" and kind.startswith("mul"))
                if verb in ("add",) and kind == "load":
                    ok = False
                out.append(Check("opcodes", ok, f"opcode {op} is {kind}, not {verb}", (m.start(), m.end() + v.end())))
                break
            adv = re.search(r"(?i)advanc\w* [^.]{0,40}?by (\d+|one|two|three)\b", seg)
            if adv:
                n = {"one": 1, "two": 2, "three": 3}.get(adv[1].lower()) or int(adv[1])
                want = 1 + spec.get("operand", 0)
                out.append(Check("opcodes", n == want, f"opcode {op} advances {want}, not {n}",
                                 (m.end() + adv.start(), m.end() + adv.end())))
        return out

    # -- coverage
    def _unchecked(self, text: str, ms: list[Mention], checks: list[Check]) -> list[str]:
        """The content words no check covered (entity names, numbers and generic words aside)."""
        masked = list(text)
        spans = [(m.start, m.end) for m in ms] + [c.span for c in checks if c.ok]
        spans += [x.span() for x in HEX_RE.finditer(text)] + [x.span() for x in QUOTED_RE.finditer(text)]
        spans += [x.span() for x in re.finditer(rf"(?i)\b(?:{REG_ALT}|[re]?[abcd]x|[re]?[sb]p|[abcd]l|al|eax|rax|"
                                                rf"r\d+d?|xmm\d+)\b", text)]
        for s, e in spans:
            for i in range(s, min(e, len(masked))):
                masked[i] = " "
        words = re.findall(r"[a-z][a-z'-]+", "".join(masked).lower())
        return [w for w in words if (w not in GENERIC or RISKY.match(w)) and not w.isdigit() and len(w) > 1]


def _mask_quotes(text: str) -> str:
    """Quoted strings blanked: "SHELL" is a string the code holds, not a claim that it runs a shell."""
    return QUOTED_RE.sub(lambda m: " " * len(m[0]), text)


def _mask_enumerations(text: str) -> str:
    """Bracketed lists of candidates blanked: "(TEA/XTEA delta, RC5/RC6 Q32, Fibonacci hashing)" names
    what a constant may belong to, not what the code does."""
    return re.sub(r"\([^()]*[,/][^()]*\)", lambda m: " " * len(m[0]), text)


def _clause_end(text: str, i: int) -> int:
    m = re.search(r"[.;]\s|,\s*(?:then|while|which|and then|where|so)\b|\bwhile\b|\bwhich\b|\bthen\b|\bto (?!sub_)\w+", text[i:])
    return i + m.start() if m else len(text)


def _negated(seg: str, i: int) -> bool:
    return bool(re.search(r"(?i)\b(?:not|no|never|nor|rather than|instead of|without)\s+(?:\w+\s+){0,2}$", seg[max(0, i - 30): i]))


def _fmt_match(s: str, t: str) -> bool:
    """A quoted format string with its escapes written out ("%s\\n") against the binary's text."""
    return s.replace("\\n", "\n").replace("\\t", "\t").rstrip("\n") in t


# ------------------------------------------------------------------------------------ banks

def grade_rows(rows: list[dict], truth: Truth, max_unchecked: int = 4, overwrite: bool = False) -> list[dict]:
    """Each row with "auto" (the grader's verdict, reason and checks). Rows with no hand verdict
    ("true": null) get the grader's verdict in "true", marked "graded_by": "auto", unless the
    grader left it open; overwrite also replaces hand verdicts (only for measuring agreement)."""
    g = Grader(truth, max_unchecked)
    out = []
    for r in rows:
        r = {"true": None, "why": "", **r}
        res = g.grade(r)
        r["auto"] = res.as_dict()
        if (r.get("true") is None or overwrite) and res.verdict is not None:
            r["true"], r["why"], r["graded_by"] = res.verdict, res.why, "auto"
        out.append(r)
    return out


def agreement(rows: list[dict], truth: Truth, max_unchecked: int = 4) -> dict:
    """How the grader's verdicts compare with the hand verdicts of a graded bank."""
    g = Grader(truth, max_unchecked)
    cm = {"tt": 0, "tf": 0, "ft": 0, "ff": 0, "t?": 0, "f?": 0}
    wrong = []
    for r in rows:
        if r.get("true") is None:
            continue
        v = g.grade(r)
        key = ("t" if r["true"] else "f") + ("?" if v.verdict is None else ("t" if v.verdict else "f"))
        cm[key] += 1
        if v.verdict is not None and v.verdict != r["true"]:
            wrong.append({"claim": r["claim"]["claim"], "hand": r["true"], "hand_why": r.get("why", ""),
                          "auto_why": v.why, "unchecked": v.unchecked})
    decided = cm["tt"] + cm["tf"] + cm["ft"] + cm["ff"]
    total = decided + cm["t?"] + cm["f?"]

    def ratio(a, b):
        return round(a / b, 3) if b else None
    return {"graded": total, "decided": decided, "coverage": ratio(decided, total),
            "agree": ratio(cm["tt"] + cm["ff"], decided),
            "auto_true_precision": ratio(cm["tt"], cm["tt"] + cm["ft"]),
            "auto_false_precision": ratio(cm["ff"], cm["ff"] + cm["tf"]),
            "false_found": ratio(cm["ff"], cm["ff"] + cm["ft"] + cm["f?"]),
            "confusion": cm, "disagreements": wrong}


def load_spec(path: str | None) -> dict:
    if not path:
        return {}
    with open(path) as f:
        return json.load(f)

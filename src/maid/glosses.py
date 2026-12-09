"""Short notes the disassembly carries so a small model does not misread common code (docs/ACCURACY.md).

A hand-graded sample of a 4B model's accepted claims (2026-12-08) found three kinds of error that
code can head off, because the right reading is mechanical:

- the stack-protector canary (`mov rax, fs:[0x28]` ... `sub rax, fs:[0x28]; jne` to
  `__stack_chk_fail`) read as program logic: "compares the result against a threshold in
  fs:[0x28]", "reads a byte from fs:[0x28]" (10 of 40 false claims);
- a callee's purpose guessed from its neighbours ("a wrapper that prints a string" for a function
  that calls `system`), where the import's meaning was one lookup away;
- arithmetic idioms read wrongly: `shr eax, 0x1f` (the sign bit, not "non-zero"),
  `lea ecx, [rcx+rcx*2]` (times 3, not "doubles"), a multiply by 0x55555556 (division by 3).

Each note is a fact about the instruction, never about the program, so it cannot be wrong for a
particular binary: it says what the CPU or the C library does.
"""

from __future__ import annotations

import re

# Thread-local stack-protector canary slots: x86-64 Linux/BSD (fs:0x28), i386 Linux (gs:0x14).
CANARY_RE = re.compile(r"\b(?:fs:\[0x28\]|fs:0x28|gs:\[0x14\]|gs:0x14)")
CANARY_NOTE = "{stack-protector canary: compiler-inserted, not program data}"

# What a C library or Windows API call does, with its arguments in System V x86-64 order
# (Windows x64 passes rcx, rdx, r8, r9; the names say which argument is which).
IMPORTS: dict[str, str] = {
    "system": "runs a shell command: system(command)",
    "popen": "runs a shell command and opens a pipe to it: popen(command, mode)",
    "execve": "replaces the process with a program: execve(path, argv, envp)",
    "execl": "replaces the process with a program: execl(path, arg0, ...)",
    "execvp": "replaces the process with a program found on PATH: execvp(file, argv)",
    "fork": "creates a child process",
    "read": "reads up to n bytes from a file descriptor: read(fd, buf, n), returns the count",
    "write": "writes n bytes to a file descriptor: write(fd, buf, n)",
    "recv": "reads from a socket: recv(fd, buf, n, flags)",
    "send": "writes to a socket: send(fd, buf, n, flags)",
    "fgets": "reads one line: fgets(buf, n, stream)",
    "fread": "reads items from a stream: fread(buf, size, count, stream)",
    "fopen": "opens a file: fopen(path, mode)",
    "open": "opens a file: open(path, flags, mode)",
    "getenv": "returns an environment variable's value: getenv(name)",
    "strcpy": "copies a string with no length limit: strcpy(dst, src)",
    "strncpy": "copies at most n bytes of a string: strncpy(dst, src, n)",
    "strcat": "appends a string with no length limit: strcat(dst, src)",
    "memcpy": "copies n bytes: memcpy(dst, src, n)",
    "memset": "fills n bytes with a value: memset(dst, value, n)",
    "strcmp": "compares two strings, returns 0 when equal: strcmp(a, b)",
    "strncmp": "compares at most n bytes of two strings, 0 when equal: strncmp(a, b, n)",
    "memcmp": "compares n bytes, returns 0 when equal: memcmp(a, b, n)",
    "strlen": "returns a string's length: strlen(s)",
    "printf": "prints formatted text to stdout: printf(format, ...)",
    "fprintf": "prints formatted text to a stream: fprintf(stream, format, ...)",
    "sprintf": "formats text into a buffer with no length limit: sprintf(buf, format, ...)",
    "snprintf": "formats at most n bytes into a buffer: snprintf(buf, n, format, ...)",
    "puts": "prints a string and a newline to stdout: puts(s)",
    "putchar": "prints one character: putchar(c)",
    "malloc": "allocates n bytes on the heap: malloc(n)",
    "calloc": "allocates zeroed memory: calloc(count, size)",
    "free": "frees heap memory: free(p)",
    "exit": "ends the process: exit(status)",
    "abort": "ends the process abnormally",
    "sleep": "waits a number of seconds: sleep(seconds)",
    "usleep": "waits a number of microseconds: usleep(us)",
    "ptrace": "process tracing; ptrace(PTRACE_TRACEME=0, ...) fails (-1) under a debugger",
    "clock_gettime": "reads a clock: clock_gettime(clock_id, timespec*)",
    "time": "returns the current time in seconds",
    "socket": "creates a socket: socket(domain, type, protocol)",
    "connect": "connects a socket to an address: connect(fd, addr, len)",
    "dlopen": "loads a shared library: dlopen(path, flags)",
    "dlsym": "looks up a symbol in a loaded library: dlsym(handle, name)",
    "mprotect": "changes memory protection: mprotect(addr, len, prot)",
    "mmap": "maps memory: mmap(addr, len, prot, flags, fd, offset)",
    "__stack_chk_fail": "stack-protector failure: the canary changed; aborts, never returns",
    "__libc_start_main": "C runtime start-up: calls main(argc, argv, envp)",
    "__cxa_finalize": "C++ runtime: runs destructors when a shared object unloads",
    "CreateProcessA": "starts a program: CreateProcessA(app, cmdline, ...)",
    "CreateProcessW": "starts a program: CreateProcessW(app, cmdline, ...)",
    "WinExec": "runs a command line: WinExec(cmdline, show)",
    "ShellExecuteA": "opens or runs a file: ShellExecuteA(hwnd, verb, file, params, dir, show)",
    "ShellExecuteW": "opens or runs a file: ShellExecuteW(hwnd, verb, file, params, dir, show)",
    "VirtualAlloc": "allocates memory: VirtualAlloc(addr, size, type, protect)",
    "VirtualProtect": "changes memory protection: VirtualProtect(addr, size, protect, old*)",
    "LoadLibraryA": "loads a DLL: LoadLibraryA(name)",
    "LoadLibraryW": "loads a DLL: LoadLibraryW(name)",
    "GetProcAddress": "looks up an exported function: GetProcAddress(module, name)",
    "IsDebuggerPresent": "returns non-zero under a debugger",
    "CheckRemoteDebuggerPresent": "sets *flag non-zero under a debugger: (process, flag*)",
    "CreateRemoteThread": "starts a thread in another process: (process, ..., start, param, ...)",
    "WriteProcessMemory": "writes into another process: (process, addr, buf, size, written*)",
    "ReadFile": "reads from a file or pipe: ReadFile(handle, buf, n, read*, overlapped)",
    "WriteFile": "writes to a file or pipe: WriteFile(handle, buf, n, written*, overlapped)",
    "CreateFileA": "opens or creates a file: CreateFileA(path, access, share, sa, disposition, ...)",
    "CreateFileW": "opens or creates a file: CreateFileW(path, access, share, sa, disposition, ...)",
    "Sleep": "waits a number of milliseconds: Sleep(ms)",
    "ExitProcess": "ends the process: ExitProcess(code)",
}

_SUFFIX_RE = re.compile(r"@(?:plt|got|iat|stub|reloc)$")

# Multiply-by-reciprocal constants compilers use for division by a small constant.
MAGIC_DIV = {0x55555556: "signed division by 3", 0xAAAAAAAB: "unsigned division by 3",
             0x66666667: "signed division by 5 (with a shift)", 0xCCCCCCCD: "unsigned division by 5 (with a shift)",
             0x92492493: "signed division by 7 (with a shift)", 0x38E38E39: "division by 9 (with a shift)",
             0x2AAAAAAB: "signed division by 6", 0x51EB851F: "division by 100 (with a shift)",
             0x10624DD3: "division by 1000 (with a shift)"}

_SHR_SIGN = re.compile(r"^shr (\w+), (0x1f|0x3f|31|63)$")
_SAR_SIGN = re.compile(r"^sar (\w+), (0x1f|0x3f|31|63)$")
_REG32 = re.compile(r"^(?:e[a-z]{2}|r\d+d)$")  # eax, esi, r8d
_REG64 = re.compile(r"^(?:r[a-z]{2}|r\d+)$")  # rax, rsi, r8
_LEA_MUL = re.compile(r"^lea (\w+), \[(\w+)\+(\w+)\*([248])\]$")
_LEA_SUM = re.compile(r"^lea (\w+), \[(\w+)\+(\w+)(?:\*([248]))?\]$")
_SETCC = {"sete": "1 if equal (or zero), else 0", "setz": "1 if zero (or equal), else 0",
          "setne": "1 if not equal (non-zero), else 0", "setnz": "1 if non-zero (not equal), else 0",
          "setg": "1 if greater (signed), else 0", "setge": "1 if greater or equal (signed), else 0",
          "setl": "1 if less (signed), else 0", "setle": "1 if less or equal (signed), else 0",
          "seta": "1 if above (unsigned), else 0", "setae": "1 if above or equal (unsigned), else 0",
          "setb": "1 if below (unsigned), else 0", "setbe": "1 if below or equal (unsigned), else 0"}
_SETCC_RE = re.compile(r"^(set[a-z]+) (\w+)$")
# an immediate written to an argument register or compared: its decimal value, so "0x258" is not read
# as 400 (the graded 4B run kept "sleep(0x258) (400 seconds)")
_IMM_RE = re.compile(r"^(?:mov (?:[re]?(?:di|si|dx|cx)|r[89]d?|e?ax|ax)|cmp \S+|push), (0x[0-9a-f]+)$|^push (0x[0-9a-f]+)$")


def import_note(name: str) -> str | None:
    """What an import does, for a call line: {runs a shell command: system(command)}. Only for a name
    the loader resolved to an import (system@plt, CreateFileW@iat): a function of the binary that is
    merely called `system` may do anything."""
    if not _SUFFIX_RE.search(name):
        return None
    bare = _SUFFIX_RE.sub("", name)
    text = IMPORTS.get(bare) or IMPORTS.get(bare.lstrip("_"))
    return f"{{{text}}}" if text else None


def idiom_note(text: str, imms: tuple[int, ...] = ()) -> str | None:
    """What an arithmetic idiom computes, or None."""
    if CANARY_RE.search(text):
        return CANARY_NOTE
    for rx, what in ((_SHR_SIGN, "its sign bit: 1 if it was negative, else 0"),
                     (_SAR_SIGN, "-1 if it was negative, else 0")):
        m = rx.match(text)
        # the shift must be the operand's width minus one: shr rax, 31 leaves 33 bits, not the sign
        if m and ((_REG32.match(m[1]) and int(m[2], 0) == 31) or (_REG64.match(m[1]) and int(m[2], 0) == 63)):
            return f"{{{m[1]} = {what}}}"
    m = _LEA_MUL.match(text)
    if m and m[2] == m[3]:
        return f"{{{m[1]} = {m[2]} * {int(m[4]) + 1}}}"
    m = _LEA_SUM.match(text)  # lea computes a sum; it reads no memory (the 4B judge said it loads an address)
    if m and m[2] != m[3] and m[2] not in ("rip", "eip") and m[3][0].isalpha():
        return f"{{{m[1]} = {m[2]} + {m[3]}{' * ' + m[4] if m[4] else ''}, no memory read}}"
    m = _SETCC_RE.match(text)
    if m and m[1] in _SETCC:
        return f"{{{m[2]} = {_SETCC[m[1]]}}}"
    m = _IMM_RE.match(text)
    if m:
        v = int(m[1] or m[2], 16)
        if 10 <= v < 1_000_000_000:
            return f"{{{v:#x} = {v}}}"
    if text.startswith(("imul", "mov")):
        for v in imms:  # the exact 32-bit constant, never the low half of a wider one
            hit = MAGIC_DIV.get(v) if 0 <= v <= 0xFFFFFFFF else None
            if hit:  # the constant, not a proven division: the multiply-high and shift must follow
                return f"{{{v:#x} is the multiplier compilers use for {hit}, if a multiply-high follows}}"
    return None


# Argument registers, in order: System V x86-64 (ELF, Mach-O) and Windows x64 (PE32+).
_ARGS_SYSV = (("rdi", "edi", "di", "dil"), ("rsi", "esi", "si", "sil"), ("rdx", "edx", "dx", "dl"),
              ("rcx", "ecx", "cx", "cl"), ("r8", "r8d", "r8w", "r8b"), ("r9", "r9d", "r9w", "r9b"))
_ARGS_WIN64 = (_ARGS_SYSV[3], _ARGS_SYSV[2], _ARGS_SYSV[4], _ARGS_SYSV[5])
_ORDINALS = ("1st", "2nd", "3rd", "4th", "5th", "6th")
_DEST_RE = re.compile(r"^(\w+) (\w+)(?:, (.+))?$")
_KEEPS_DEST = {"cmp", "test", "push", "bt"}  # read their first operand, never write it
_BACK = 12  # instructions to look back from a call


def call_args(insns: list, k: int, win64: bool = False) -> str | None:
    """Which value each argument register gets before the call at insns[k], read back to the previous
    call or jump: {args: 1st edi = 3, 2nd rsi = rdi}. The graded 4B run swapped argument order
    ("passes the pointer as the first argument (rsi)") and read an int as a pointer; System V passes
    rdi, rsi, rdx, rcx, r8, r9 and Windows x64 rcx, rdx, r8, r9, which a small model does not keep
    straight. Only registers set in that window are named: one not listed is passed through unchanged
    or set before an earlier branch, and the note says nothing about it."""
    if insns[k].flow != "call":
        return None
    order = _ARGS_WIN64 if win64 else _ARGS_SYSV
    found: dict[int, str] = {}
    for j in range(k - 1, max(-1, k - 1 - _BACK), -1):
        ins = insns[j]
        if ins.flow in ("call", "icall", "jump", "ijump", "cjump", "ret"):
            break
        m = _DEST_RE.match(ins.text)
        if not m or m[1] in _KEEPS_DEST:
            continue
        mn, dest, src = m[1], m[2], m[3] or ""
        slot = next((n for n, regs in enumerate(order) if dest in regs), None)
        if slot is None or slot in found:
            continue
        if mn == "xor" and src == dest:
            found[slot] = f"{dest} = 0"
        elif mn == "lea" and ("rip" in src or re.fullmatch(r"\[0x[0-9a-f]+\]", src)):
            found[slot] = f"{dest} = address {ins.refs[0]:#x}" if ins.refs else f"{dest} = address {src.strip('[]')}"
        elif mn == "lea" and re.match(r"\[(?:rsp|rbp|esp|ebp)\b", src):
            found[slot] = f"{dest} = address of stack {src.strip('[]')}"
        elif mn == "lea":  # arithmetic on registers, no memory read: [rdi+1] is rdi + 1
            found[slot] = f"{dest} = {src.strip('[]')}"
        elif mn in ("mov", "movzx", "movsx", "movsxd") and src.startswith(("[", "qword", "dword", "word", "byte")):
            found[slot] = f"{dest} = value at {src[src.index('['):] if '[' in src else src}"
        elif mn == "mov" and src in ("rsp", "esp"):
            found[slot] = f"{dest} = address of stack {src}"
        elif mn in ("mov", "movzx", "movsx", "movsxd"):
            found[slot] = f"{dest} = {src}"
        else:
            found[slot] = f"{dest} computed at {ins.addr:#x}"
    if not found:
        return None
    return "{args: " + ", ".join(f"{_ORDINALS[n]} {found[n]}" for n in sorted(found)) + "}"

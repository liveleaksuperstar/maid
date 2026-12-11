"""gdb-side tracer for `maid trace` (trace.py). Runs INSIDE gdb's embedded Python, never imported by maid.

gdb starts the program (already confined by procs.run_trace: no network, temp directory, limits) and
this script records, as JSON lines in the spec's "out" file:

  enter   a call of one of the program's functions: its arguments (rdi..r9), the return address, the
          program functions on the stack (the shadow stack, per thread)
  ret     the value in rax when that call returned (at the function's own ret instruction)
  import  a call through the PLT: the import's name, arguments, the strings its string arguments point at
  sys     a system call of interest (files, sockets, processes) and its result, with a sockaddr decoded
  signal  a signal the program received
  exit    the exit status

Every function's events stop after spec["cap"] calls, the whole file after spec["max_events"], so a
hot loop cannot fill the disk. Only maid's own spec is read; nothing is evaluated from the program.
"""

import json
import os
import struct

import gdb  # noqa: F401  (provided by gdb)

SPEC = json.load(open(os.environ["MAID_TRACE_SPEC"]))
OUT = open(SPEC["out"], "w")
CAP = int(SPEC.get("cap", 200))
MAX_EVENTS = int(SPEC.get("max_events", 50000))
ARGREGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
STATE = {"events": 0, "base": 0, "exited": False, "stop": None, "pending": {}}
STACKS = {}  # thread number -> [(func lo, entry rsp)]
SYSCALLS = {int(k): v for k, v in SPEC.get("syscalls", {}).items()}


def emit(ev):
    if STATE["events"] >= MAX_EVENTS:
        return
    STATE["events"] += 1
    OUT.write(json.dumps(ev) + "\n")
    if STATE["events"] == MAX_EVENTS:
        OUT.write(json.dumps({"e": "cut", "why": "event cap"}) + "\n")
    OUT.flush()


def reg(name):
    return int(gdb.parse_and_eval("$" + name)) & 0xFFFFFFFFFFFFFFFF


def cstr(addr, limit=160):
    if not addr:
        return None
    raw = b""
    while len(raw) < limit:  # a page at a time: a string near the top of the stack ends at its mapping
        n = min(limit - len(raw), 0x1000 - ((addr + len(raw)) & 0xFFF))
        try:
            raw += bytes(gdb.selected_inferior().read_memory(addr + len(raw), n))
        except gdb.MemoryError:
            break
        if b"\0" in raw:
            break
    if not raw:
        return None
    end = raw.find(b"\0")
    return raw[: end if end >= 0 else limit].decode("utf-8", "replace")


def u64(addr):
    return struct.unpack("<Q", bytes(gdb.selected_inferior().read_memory(addr, 8)))[0]


def stack():
    return STACKS.setdefault(gdb.selected_thread().num, [])


def unbase(a):
    return a - STATE["base"]


class Entry(gdb.Breakpoint):
    def __init__(self, lo):
        super().__init__("*%#x" % (lo + STATE["base"]), internal=True)
        self.lo, self.n = lo, 0
        self.silent = True

    def stop(self):
        self.n += 1
        if self.n > CAP:
            self.enabled = False
            emit({"e": "capped", "f": self.lo})
            return False
        rsp = reg("rsp")
        st = stack()
        while st and st[-1][1] <= rsp:  # frames a longjmp or a tail call left without a ret
            st.pop()
        try:
            ra = unbase(u64(rsp))
        except gdb.MemoryError:
            ra = None
        emit({"e": "enter", "f": self.lo, "a": [reg(r) for r in ARGREGS], "from": ra,
              "stack": [f for f, _ in st]})
        st.append((self.lo, rsp))
        return False


class Ret(gdb.Breakpoint):
    def __init__(self, at, lo):
        super().__init__("*%#x" % (at + STATE["base"]), internal=True)
        self.lo = lo
        self.silent = True

    def stop(self):
        rsp = reg("rsp")
        st = stack()
        v = reg("rax")
        done = []
        while st and st[-1][1] <= rsp:
            f, e = st.pop()
            if e == rsp:
                done.append(f)
        for f in done:  # a tail-called function returns for its caller too
            emit({"e": "ret", "f": f, "v": v, "at": unbase(self.location_addr)})
        return False

    @property
    def location_addr(self):
        return int(self.location.lstrip("*"), 16)


class Import(gdb.Breakpoint):
    def __init__(self, at, name, strs):
        super().__init__("*%#x" % (at + STATE["base"]), internal=True)
        self.name, self.strs, self.n = name, strs, 0
        self.silent = True

    def stop(self):
        self.n += 1
        if self.n > CAP:
            self.enabled = False
            emit({"e": "capped", "import": self.name})
            return False
        args = [reg(r) for r in ARGREGS]
        rsp = reg("rsp")
        try:
            ra = unbase(u64(rsp))
        except gdb.MemoryError:
            ra = None
        st = stack()
        while st and st[-1][1] <= rsp:
            st.pop()
        emit({"e": "import", "n": self.name, "a": args, "from": ra, "stack": [f for f, _ in st],
              "s": {str(i): cstr(args[i]) for i in self.strs}})
        return False


def sockaddr(addr, size):
    if not addr or size < 2:
        return None
    try:
        raw = bytes(gdb.selected_inferior().read_memory(addr, min(size, 28)))
    except gdb.MemoryError:
        return None
    fam = struct.unpack("<H", raw[:2])[0]
    if fam == 2 and len(raw) >= 8:
        port = struct.unpack(">H", raw[2:4])[0]
        return {"family": "inet", "ip": ".".join(str(b) for b in raw[4:8]), "port": port}
    if fam == 10 and len(raw) >= 24:
        port = struct.unpack(">H", raw[2:4])[0]
        return {"family": "inet6", "ip": raw[8:24].hex(), "port": port}
    if fam == 1:
        return {"family": "unix", "path": raw[2:].split(b"\0")[0].decode("utf-8", "replace")}
    return {"family": fam}


def on_syscall():
    nr = reg("orig_rax")
    rax = reg("rax")
    name = SYSCALLS.get(nr)
    if name is None:
        return
    tnum = gdb.selected_thread().num
    entering = rax == (-38 & 0xFFFFFFFFFFFFFFFF)  # -ENOSYS: the kernel has not run it yet
    if entering:
        a = [reg(r) for r in ("rdi", "rsi", "rdx", "r10", "r8", "r9")]
        ev = {"e": "sys", "n": name, "a": a, "stack": [f for f, _ in stack()]}
        if name in ("open", "creat", "execve", "unlink", "mkdir", "rmdir", "chdir"):
            ev["path"] = cstr(a[0], 256)
        elif name in ("openat", "unlinkat", "mkdirat", "renameat", "renameat2"):
            ev["path"] = cstr(a[1], 256)
        elif name == "rename":
            ev["path"] = cstr(a[0], 256)
        elif name in ("connect", "bind", "sendto"):
            ev["sockaddr"] = sockaddr(a[1] if name != "sendto" else a[4], a[2] if name != "sendto" else a[5])
        STATE["pending"][tnum] = ev
    else:
        ev = STATE["pending"].pop(tnum, None)
        if ev is not None:
            r = rax - (1 << 64) if rax >> 63 else rax
            ev["r"] = r
            emit(ev)


def on_stop(event):
    STATE["stop"] = event


def on_exit(event):
    STATE["exited"] = True
    code = getattr(event, "exit_code", None)
    emit({"e": "exit", "code": code})


def main():
    import socket
    if [n for _, n in socket.if_nameindex()] != ["lo"]:  # the confinement must hold before anything runs
        emit({"e": "error", "what": "no confinement"})
        return
    for cmd in ("set pagination off", "set confirm off", "set width 0", "set print thread-events off",
                "set startup-with-shell off", "set disable-randomization on", "set auto-load off",
                "set debuginfod enabled off", "unset environment"):
        try:
            gdb.execute(cmd, to_string=True)
        except gdb.error:
            pass
    for k, v in SPEC.get("env", {}).items():
        gdb.execute("set environment %s=%s" % (k, v), to_string=True)
    gdb.events.stop.connect(on_stop)
    gdb.events.exited.connect(on_exit)
    gdb.execute("starti", to_string=True)
    if SPEC.get("pie"):
        path = os.path.realpath(SPEC["binary"])
        maps = gdb.execute("info proc mappings", to_string=True)
        lows = [int(ln.split()[0], 16) for ln in maps.splitlines()
                if ln.strip().startswith("0x") and ln.split()[-1] == path]
        if not lows:
            emit({"e": "error", "what": "the program's load address was not found"})
            return
        STATE["base"] = min(lows)
    emit({"e": "start", "base": STATE["base"]})
    for lo, rets in SPEC["funcs"]:
        Entry(lo)
        for r in rets:
            Ret(r, lo)
    for at, name, strs in SPEC.get("imports", []):
        Import(at, name, strs)
    if SYSCALLS:
        gdb.execute("catch syscall " + " ".join(str(n) for n in sorted(SYSCALLS)), to_string=True)
        for bp in gdb.breakpoints() or ():
            if bp.type == getattr(gdb, "BP_CATCHPOINT", -1) or "syscall" in str(getattr(bp, "location", "") or ""):
                bp.silent = True
    while not STATE["exited"]:
        STATE["stop"] = None
        try:
            gdb.execute("continue", to_string=True)
        except gdb.error as e:
            emit({"e": "error", "what": str(e)[:200]})
            break
        ev = STATE["stop"]
        if STATE["exited"]:
            break
        if isinstance(ev, gdb.SignalEvent):
            emit({"e": "signal", "sig": ev.stop_signal, "stack": [f for f, _ in stack()]})
            if ev.stop_signal in ("SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGABRT"):
                gdb.execute("kill", to_string=True)
                emit({"e": "exit", "code": None, "signal": ev.stop_signal})
                break
        else:
            on_syscall()
    OUT.close()


try:
    main()
except Exception as e:  # noqa: BLE001  the trace says why it ended; maid treats a short trace as partial
    try:
        emit({"e": "error", "what": ("%s: %s" % (type(e).__name__, e))[:300]})
        OUT.close()
    except Exception:  # noqa: BLE001
        pass
gdb.execute("kill", to_string=True) if not STATE["exited"] else None

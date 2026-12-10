"""Which functions of a native binary are toolchain library code, not the program's own (U4).

golib.py does this for Go from the pclntab's names. A stripped Rust, C++ or statically linked C
program carries the same weight of library code (a Rust hello world has some 570 functions, a
static C++ one 4,700) with no names at all, so a function task each would spend the model's
time on `std`, libstdc++ and glibc instead of on the handful of functions the author wrote.

Four sources, each recorded as the reason in `Binary.library` (address -> why), so lib.view can
show it and a claim about the group can cite it:

- name     a symbol says so: Rust `std`/`core`/`alloc` and their dependencies (legacy and v0
           mangling), libstdc++/libc++ (`_ZNSt`, `__cxa_`, `__gnu_cxx`), glibc internals
           (`__libc_`, `_IO_`, `_dl_`), and the C runtime's start-up code.
- kb       a knowledge-base entry from a library pack (`maid kb pack`, `maid kb add --library`)
           matches: both views at kb.THRESHOLD, or, for a function with no profile, the code view
           at CODE_ONLY. Packs are built from maid's own source with the local toolchain, so they
           match binaries of that toolchain version best.
- path     the function cites a Rust standard-library source path (`/rustc/<commit>/library/...`),
           directly or through a panic Location record.
- callers  every direct caller is already library code, and nothing else takes its address
           (closed under repetition). The program's own `main` is never one: the C runtime
           takes its address, it does not call it.

What this never does: decide anything with a model, or move the entry point, an export or a
function whose address the program's own code takes. Only when at least MIN_GROUP functions are
found does the coordinator group them (a small C program keeps its `frame_dummy` task).
"""

from __future__ import annotations

import bisect
import re

from .binary import _META_SECTIONS

MIN_GROUP = 16
CODE_ONLY = 0.9

RUST_CRATES = frozenset(
    "std core alloc hashbrown gimli addr2line miniz_oxide rustc_demangle object memchr adler adler2 std_detect "
    "panic_unwind panic_abort unwind compiler_builtins rustc_std_workspace_core rustc_std_workspace_alloc "
    "backtrace cfg_if libc".split())
_LEGACY = re.compile(r"_ZN(\d+)([A-Za-z_][\w$]*)")
_RUST_HASH = re.compile(r"17h[0-9a-f]{16}E(?:\.llvm\.\d+)?$")
_V0_CRATE = re.compile(r"C(?:s[0-9A-Za-z]*_)?(\d+)([A-Za-z_]\w*)")
CXX_PREFIXES = ("_ZNSt", "_ZNKSt", "_ZSt", "_ZNSo", "_ZNKSo", "_ZNSi", "_ZNKSi", "_ZNSs", "_ZNKSs", "_ZNSa",
                "_ZNSd", "_ZN9__gnu_cxx", "_ZNK9__gnu_cxx", "_ZN10__cxxabiv1", "_ZNK10__cxxabiv1", "_ZGTt",
                "__cxa_", "__gxx_", "__dynamic_cast", "_ZdlPv", "_ZdaPv", "_Znwm", "_Znam", "_Znwj", "_Znaj")
LIBC_PREFIXES = ("__libc_", "_IO_", "_dl_", "__GI_", "_nl_", "__nss_", "__pthread_", "_Unwind_", "__gcc_",
                 "__memcpy_", "__memset_", "__memmove_", "__strlen_", "__strchr_", "__memchr_", "__strcmp_",
                 "__wmem", "__wcs", "__mpn_", "__printf_fp", "__vfprintf", "__tunable", "__init_cpu_features")
CRT = frozenset("_start _init _fini deregister_tm_clones register_tm_clones __do_global_dtors_aux frame_dummy "
                "__libc_csu_init __libc_csu_fini _dl_relocate_static_pie __x86.get_pc_thunk.bx "
                "__x86.get_pc_thunk.ax __x86.get_pc_thunk.cx __x86.get_pc_thunk.dx".split())
RUST_PATH = ("/rustc/", "/rust/deps/", "library/std/src/", "library/core/src/", "library/alloc/src/")


def by_name(name: str) -> str | None:
    """The library a symbol name belongs to, or None for the program's own code or an unknown name."""
    if not name or name.startswith("sub_"):
        return None
    if name in CRT:
        return "C runtime start-up"
    if "___rustc" in name or name.startswith(("__rust_", "__rdl_", "__rg_")):
        return "Rust std"
    if name.startswith("_R"):
        m = _V0_CRATE.search(name)
        if m and m[2][:int(m[1])] in RUST_CRATES:
            return "Rust std"
        return None
    if name.startswith("_ZN"):
        m = _LEGACY.match(name)
        if m and m[2][:int(m[1])] in RUST_CRATES and _RUST_HASH.search(name):
            return "Rust std"
    if name.startswith(CXX_PREFIXES):
        return "C++ standard library"
    if name.startswith(LIBC_PREFIXES):
        return "C library"
    return None


_RS = re.compile(r"[\w./-]{1,200}?\.rs")


def _rust_path(b, addr: int) -> str | None:
    """"std" when addr is (or is a panic Location record pointing at) a Rust standard-library
    source path, "own" for any other Rust source path (the program's own panics), else None."""
    s = b.string_at(addr)
    if not s:  # a panic Location record: a pointer to the file name, its length, line and column
        p = b.pointer_at(addr)
        s = b.string_at(p) if p else None
    if not s:
        return None
    if s.startswith(RUST_PATH):
        return "std"
    m = _RS.match(s)  # file names are not NUL-terminated: "src/main.rs" runs into the next string
    return "own" if m and "/" in m[0] or m and m[0].count(".") == 1 else None


# work a library group must not hide: decoding, hashing and the like stay function tasks
_WORK = re.compile(r"^(?:xor (\w+), (?!\1\b)|ro[lr] |sh[lr]d |syscall|int 0x80|cpuid|rdtsc|aes|pclmul|sha)")


def _slots(b, starts: set[int]) -> dict[int, list[int]]:
    """function start -> the aligned data slots that hold it (vtables, callback tables, init arrays)."""
    out: dict[int, list[int]] = {}
    for a, v in b.relative_slots.items():
        if v in starts:
            out.setdefault(v, []).append(a)
    width = b.bitness // 8
    for s in b.sections:
        if s.exec or s.nobits or s.size > 64 << 20 or s.name.startswith(_META_SECTIONS):
            continue  # relocation addends and unwind tables hold function addresses too: not tables
        buf = b.read(s.addr, s.size)
        for off in range((-s.addr) % width, len(buf) - width + 1, width):
            v = int.from_bytes(buf[off:off + width], "little")
            if v in starts:
                out.setdefault(v, []).append(s.addr + off)
    return out


TABLE = 512  # how far a slot may sit past the address code refers to its table by


def find(b, funcs: list[tuple[int, int, str]], kb_con=None, trace: dict | None = None) -> dict[int, str]:
    """address -> why, for the functions [(lo, hi, name)] that are library code. trace, when
    given, receives who refers to each function (-1: a referrer not known to be code)."""
    out: dict[int, str] = {}
    for lo, _hi, name in funcs:
        lib = by_name(name)
        if lib:
            out[lo] = f"name: {lib}"
    if kb_con is not None:
        from . import kb
        for lo, hi, name in funcs:
            if lo not in out and name.startswith("sub_"):
                m = kb.library_match(kb_con, b, lo, hi)
                if m:
                    out[lo] = f"kb: {m}"
    starts = sorted(lo for lo, _, _ in funcs)
    start_set = set(starts)
    ends = {lo: hi for lo, hi, _ in funcs}
    entry_fn = None
    k = bisect.bisect_right(starts, b.entry) - 1
    if k >= 0 and b.entry < ends[starts[k]]:
        entry_fn = starts[k]
    # who refers to each function: a direct call or jump, an address taken in code, or a data
    # table that code refers to. NOBODY stands for a referrer that is not known to be library code.
    NOBODY = -1
    refs_to: dict[int, set[int]] = {}
    data_users: dict[int, set[int]] = {}  # a data address code refers to -> the functions that do
    cites_std: set[int] = set()
    cites_own: set[int] = set()
    works: set[int] = set()
    rust = b"/rustc/" in b.data or any(why.endswith("Rust std") for why in out.values())
    for lo, hi, _name in funcs:
        for ins in b.decode(lo, hi):
            for t in {ins.target, *ins.refs}:
                if t is None or t == lo:
                    continue
                if t in start_set:
                    # the C runtime's entry takes main's address: main is the program's, never library
                    # (in any form: i386 start-up code loads it through the GOT), so whatever the
                    # entry function refers to is never grouped by its referrers
                    refs_to.setdefault(t, set()).add(NOBODY if lo == entry_fn else lo)
                elif t not in ends and not b.in_code(t):
                    data_users.setdefault(t, set()).add(lo)
                    if rust and lo not in out:
                        kind = _rust_path(b, t)
                        if kind:
                            (cites_std if kind == "std" else cites_own).add(lo)
            if lo not in out and _WORK.match(ins.text):
                works.add(lo)
    bases = sorted(data_users)
    for f, slots in _slots(b, start_set).items():
        for slot in slots:
            k = bisect.bisect_right(bases, slot) - 1
            users = data_users[bases[k]] if k >= 0 and slot - bases[k] <= TABLE else {NOBODY}
            users = {NOBODY if u == entry_fn else u for u in users}  # i386 _start loads main from the GOT
            refs_to.setdefault(f, set()).update(users)
    if trace is not None:
        trace.update(refs_to)
    keep = {b.entry} | {a for a, (n, _) in b.symbols.items() if n in b.exports and by_name(n) is None}
    for lo in cites_std - cites_own - keep - works:
        out[lo] = "path: cites Rust standard-library source paths, and no other source file"
    for _ in range(4):
        before = len(out)
        _closure(starts, out, refs_to, keep | works | cites_own, NOBODY)
        _between(starts, out, refs_to, keep | works | cites_own)
        if len(out) == before:
            break
    return out


def _closure(starts, out, refs_to, exclude, nobody) -> None:
    """The largest set whose every referrer is library code or in the set: a library function
    that calls itself, or a group that call each other (a demangler's printer), counts as well. A
    group the program's own code refers to is never one, since that referrer is outside it."""
    cand = {lo for lo in starts if lo not in out and lo not in exclude and refs_to.get(lo)
            and nobody not in refs_to[lo]}
    changed = True
    while changed:
        changed = False
        for lo in list(cand):
            if any(r not in out and r not in cand for r in refs_to[lo]):
                cand.discard(lo)
                changed = True
    for lo in cand:
        out[lo] = "callers: referred to only by library code"


def _between(starts, out, refs_to, exclude) -> None:
    """Functions nothing refers to, in a run whose neighbours on both sides are library code: a
    static link copies whole library objects, so the unused functions of an object sit among the
    used ones. Nothing calls them, so no model time is lost if one was the program's own dead code."""
    k = 0
    while k < len(starts):
        if starts[k] in out or refs_to.get(starts[k]):
            k += 1
            continue
        j = k
        while j < len(starts) and starts[j] not in out and not refs_to.get(starts[j]):
            j += 1
        run = starts[k:j]
        if k > 0 and j < len(starts) and starts[k - 1] in out and starts[j] in out:
            for lo in run:
                if lo not in exclude:
                    out[lo] = "between: nothing refers to it, and library code lies on both sides"
        k = j

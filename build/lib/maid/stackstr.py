"""Stack strings: text a function builds byte by byte (or word by word) in its own stack frame.

`char s[] = {'c','m','d',0}` and hand-written obfuscation both compile to a run of immediate
stores into adjacent stack slots, so the text never appears in the file's strings. This rule
replays those stores (including an immediate loaded into a register and then stored) into a
byte map per frame register, and reports the printable runs, ASCII or UTF-16. It reads the
instructions only; nothing is executed (docs/REVIEW.md Q3).
"""

from __future__ import annotations

import re

MIN_LEN = 4
_STORE = re.compile(r"^mov (?:(byte|word|dword|qword) ptr )?\[(rsp|rbp|esp|ebp)(?:([+-])(0x[0-9a-f]+|\d+))?\], "
                    r"(\S+)$")
_LOAD_IMM = re.compile(r"^(?:mov|movabs) (\w+), (0x[0-9a-f]+|\d+)$")
_SIZES = {"byte": 1, "word": 2, "dword": 4, "qword": 8}
_REG64 = {}
for _q, _d, _w, _b in [("rax", "eax", "ax", "al"), ("rbx", "ebx", "bx", "bl"), ("rcx", "ecx", "cx", "cl"),
                       ("rdx", "edx", "dx", "dl"), ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil")]:
    _REG64.update({_q: (_q, 8), _d: (_q, 4), _w: (_q, 2), _b: (_q, 1)})
for _k in range(8, 16):
    _REG64.update({f"r{_k}": (f"r{_k}", 8), f"r{_k}d": (f"r{_k}", 4), f"r{_k}w": (f"r{_k}", 2),
                   f"r{_k}b": (f"r{_k}", 1)})
_FRAME = {"esp": "rsp", "ebp": "rbp"}
_FRAME_REGS = {"rsp", "rbp", "esp", "ebp", "sp", "bp", "spl", "bpl"}
_MOVES_FRAME = {"push", "pop", "leave", "enter", "pushfq", "popfq", "pushfd", "popfd", "pushal", "popal"}
_READS_ONLY = {"cmp", "test", "bt", "comiss", "comisd", "ucomiss", "ucomisd", "vcomiss", "vcomisd", "vucomiss",
               "vucomisd", "ptest", "vptest", "nop", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta"}
_FRAME_MEM = re.compile(r"\[(?:rsp|rbp|esp|ebp)\b")


def _num(s: str) -> int | None:
    try:
        return int(s, 16) if s.startswith("0x") else int(s)
    except ValueError:
        return None


def _texts(mem: dict[int, tuple[int, int]]) -> list[tuple[int, str, int]]:
    """(lowest offset, text, address of the last store that wrote it) for each printable run."""
    out = []
    offs = sorted(mem)
    k = 0
    while k < len(offs):
        j = k
        while j + 1 < len(offs) and offs[j + 1] == offs[j] + 1:
            j += 1
        run = offs[k:j + 1]
        data = bytes(mem[o][0] for o in run)
        out += _printable(data, run, mem)
        k = j + 1
    return out


def _printable(data: bytes, run: list[int], mem) -> list[tuple[int, str, int]]:
    out = []
    i = 0
    while i < len(data):
        # UTF-16LE: char, 0, char, 0 ...
        j = i
        while j + 1 < len(data) and 0x20 <= data[j] < 0x7F and data[j + 1] == 0:
            j += 2
        if (j - i) // 2 >= MIN_LEN:
            out.append(_hit(data[i:j:2].decode("ascii"), run[i:j], mem, wide=True))
            i = j
            continue
        j = i
        while j < len(data) and 0x20 <= data[j] < 0x7F:
            j += 1
        if j - i >= MIN_LEN:
            out.append(_hit(data[i:j].decode("ascii"), run[i:j], mem))
            i = j
        else:
            i += 1
    return [h for h in out if sum(c.isalpha() for c in h[1]) >= 3]


def _hit(text: str, offs: list[int], mem, wide: bool = False) -> tuple[int, str, int]:
    return (offs[0], ("L" if wide else "") + text, max(mem[o][1] for o in offs))


def find(insns) -> dict[int, list[str]]:
    """Instruction address (the last store of each string) -> the stack strings finished there."""
    out: dict[int, list[str]] = {}
    regs: dict[str, int] = {}
    mem: dict[str, dict[int, tuple[int, int]]] = {}
    stores = 0

    def flush():
        nonlocal stores
        if stores >= 1:
            for frame in mem.values():
                for _, text, last in _texts(frame):
                    out.setdefault(last, []).append(text)
        mem.clear()
        stores = 0

    for ins in insns:
        if ins.flow in ("call", "jump", "cjump", "ijump", "icall", "ret", "invalid"):
            flush()
            regs.clear()
            continue
        t = ins.text
        m = _LOAD_IMM.match(t)
        if m and m[1] in _REG64:
            v = _num(m[2])
            if v is not None:
                regs[_REG64[m[1]][0]] = v
            continue
        mnem = t.split(" ", 1)[0]
        if mnem in _READS_ONLY:  # compares and tests write no operand: the frame and registers stand
            continue
        m = _STORE.match(t)
        dst = t.split(" ", 1)[1].split(",", 1)[0] if " " in t else ""
        if mnem in _MOVES_FRAME or dst in _FRAME_REGS or (not m and _FRAME_MEM.search(dst)):
            # the frame register moved (offsets no longer line up), or the frame was written some
            # other way (rep stos, movaps, add byte ptr...): what was built so far is reported, then
            # forgotten, so a later store cannot finish a string with stale bytes
            flush()
            regs.pop(_REG64.get(dst, ("",))[0], None)
            continue
        if not m:
            if dst in _REG64:  # anything else written to a register: its value is no longer known
                regs.pop(_REG64[dst][0], None)
            continue
        size_kw, base, sign, off, src = m.groups()
        off_v = ((_num(off) or 0) if off else 0) * (-1 if sign == "-" else 1)
        frame = mem.setdefault(_FRAME.get(base, base), {})
        if src in _REG64:
            reg, size = _REG64[src]
            if reg not in regs:  # an unknown value overwrites these bytes
                for b in range(size):
                    frame.pop(off_v + b, None)
                continue
            v = regs[reg]
        else:
            v = _num(src)
            size = _SIZES.get(size_kw or "", 0)
            if v is None or not size:
                frame.clear()  # a store of unknown size: nothing in this frame can be trusted
                continue
        for b in range(size):
            frame[off_v + b] = ((v >> (8 * b)) & 0xFF, ins.addr)
        stores += 1
    flush()
    return out

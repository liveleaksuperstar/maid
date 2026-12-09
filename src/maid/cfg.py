"""Control-flow view of one function: basic blocks, and every branch written as a condition.

Small models misread conditional jumps (which way `jne` goes after `cmp edi, 2`). This view does
that reading in code: each conditional branch is printed as `if (edi != 0x2) goto B3 ... else B1`,
each call with the strings loaded before it, so a claim about branch logic can quote one line.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .binary import Binary, Insn
from .glosses import CANARY_RE

# jcc mnemonic -> (operator used when the jump is taken after `cmp a, b`, signedness note)
JCC = {
    "je": "==", "jz": "==", "jne": "!=", "jnz": "!=",
    "jl": "<", "jnge": "<", "jge": ">=", "jnl": ">=", "jle": "<=", "jng": "<=", "jg": ">", "jnle": ">",
    "jb": "<u", "jnae": "<u", "jc": "<u", "jae": ">=u", "jnb": ">=u", "jnc": ">=u",
    "jbe": "<=u", "jna": "<=u", "ja": ">u", "jnbe": ">u",
    "js": "<0", "jns": ">=0",
}
FLAG_SETTERS = {"cmp", "test", "sub", "and", "or", "xor", "add", "inc", "dec", "neg", "bt"}
NORETURN = {"exit", "_exit", "abort", "__stack_chk_fail", "_Exit", "ExitProcess", "__assert_fail", "err",
            "errx", "quick_exit", "longjmp", "__cxa_throw", "__fortify_fail", "pthread_exit", "ExitThread"}
MAX_BLOCKS = 200


@dataclass
class Block:
    start: int
    insns: list[Insn]
    succs: list[int] = field(default_factory=list)
    preds: list[int] = field(default_factory=list)

    @property
    def end(self) -> int:
        return self.insns[-1].end

    pad: bool = False  # alignment filler that nothing jumps to: no edges, not shown


def _split_operands(text: str) -> list[str]:
    ops = text.split(None, 1)[1] if " " in text else ""
    out, depth, cur = [], 0, ""
    for ch in ops:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _strip_size(op: str) -> str:
    for p in ("xmmword ptr ", "qword ptr ", "dword ptr ", "word ptr ", "byte ptr "):
        op = op.replace(p, "")
    return op


def condition(setter: Insn | None, jcc: Insn) -> str:
    """The condition under which `jcc` is taken, in terms of the flag-setting instruction before it."""
    op = JCC.get(jcc.mnemonic)
    if op is None:
        return f"{jcc.mnemonic} taken"
    if setter is None:
        return f"flags ({jcc.mnemonic}) taken"
    ops = [_strip_size(o) for o in _split_operands(setter.text)]
    m = setter.mnemonic
    if CANARY_RE.search(setter.text) and op in ("==", "!="):  # the stack protector's epilogue check
        return "stack canary unchanged" if op == "==" else "stack canary changed (stack-protector check)"
    if m == "cmp" and len(ops) == 2:
        a, b = ops
        if op in ("<0", ">=0"):
            return f"({a} - {b}) {op[:-1]} 0"
        return f"{a} {op} {b}"
    if m == "test" and len(ops) == 2:
        a, b = ops
        expr = a if a == b else f"({a} & {b})"
        return {"==": f"{expr} == 0", "!=": f"{expr} != 0", "<0": f"{expr} < 0", ">=0": f"{expr} >= 0"}.get(
            op, f"{expr} {op} 0")
    if len(ops) >= 1 and op in ("==", "!=", "<0", ">=0"):
        word = {"==": "== 0", "!=": "!= 0", "<0": "< 0", ">=0": ">= 0"}[op]
        return f"result of {setter.text} {word}"
    return f"{jcc.mnemonic} after {setter.text}"


def _switches(b: Binary) -> dict[int, tuple[int, list[int]]]:
    """Switch tables for the CFG: resolved ones, and candidates (no bound proven) so that the blocks
    they reach, and the calls there, are not hidden; flow_text says which is which."""
    out = getattr(b, "_cfg_switches", None)
    if out is None:
        out = {a: (t.table, list(t.targets)) for a, t in b.jump_table_details().items() if t.kind == "switch"}
        out.update(b.jump_tables())
        b._cfg_switches = out
    return out


def build(b: Binary, lo: int, hi: int, names=None) -> list[Block]:
    names = names or (lambda a: None)
    insns = b.decode(lo, hi)
    if not insns:
        return []
    at = {i.addr for i in insns}
    leaders = {insns[0].addr}
    tables = _switches(b)
    for i, ins in enumerate(insns):
        if ins.flow in ("jump", "cjump") and ins.target is not None and ins.target in at:
            leaders.add(ins.target)
        if ins.flow == "ijump" and ins.addr in tables:
            leaders.update(t for t in tables[ins.addr][1] if t in at)
        if ins.flow in ("jump", "cjump", "ijump", "ret") or _noreturn_call(ins, names):
            if i + 1 < len(insns):
                leaders.add(insns[i + 1].addr)
    blocks: list[Block] = []
    for ins in insns:
        if ins.addr in leaders or not blocks:
            if len(blocks) >= MAX_BLOCKS:
                break
            blocks.append(Block(ins.addr, []))
        blocks[-1].insns.append(ins)
    jumped_to = {i.target for i in insns if i.flow in ("jump", "cjump")}
    jumped_to |= {t for i in insns if i.flow == "ijump" and i.addr in tables for t in tables[i.addr][1]}
    for bl in blocks:
        bl.pad = all(i.pad for i in bl.insns) and bl.start not in jumped_to and bl.start != insns[0].addr
    starts = {bl.start for bl in blocks}
    for n, bl in enumerate(blocks):
        if bl.pad:  # alignment filler between blocks: no edges, not shown
            continue
        last = bl.insns[-1]
        nxt = blocks[n + 1].start if n + 1 < len(blocks) else None
        if last.flow in ("jump", "cjump") and last.target in starts:
            bl.succs.append(last.target)
        if last.flow == "ijump" and last.addr in tables:
            bl.succs += [t for t in dict.fromkeys(tables[last.addr][1]) if t in starts]
        if last.flow not in ("jump", "ijump", "ret") and not _noreturn_call(last, names) and nxt is not None:
            if last.flow != "jump":
                bl.succs.append(nxt)
    index = {bl.start: bl for bl in blocks}
    for bl in blocks:
        bl.succs = list(dict.fromkeys(r for r in (_skip_pad(x, blocks, index) for x in bl.succs) if r))
        for x in bl.succs:
            index[x].preds.append(bl.start)
    return blocks


def _skip_pad(start: int, blocks: list[Block], index: dict[int, Block]) -> int | None:
    """Falling into alignment filler continues at the next real block (loop heads are aligned)."""
    k = next(i for i, b in enumerate(blocks) if b.start == start)
    while k < len(blocks) and blocks[k].pad:
        k += 1
    return blocks[k].start if k < len(blocks) else None


def _chk_fail_block(blocks: list[Block], start: int, names) -> Block | None:
    """The block at start, if all it does is call __stack_chk_fail."""
    bl = next((x for x in blocks if x.start == start), None)
    if bl is None:
        return None
    calls = [i for i in bl.insns if i.flow == "call"]
    if len(calls) == 1 and calls[0].target is not None and \
            (names(calls[0].target) or "").split("@")[0].lstrip("_") == "stack_chk_fail":
        return bl
    return None


def _noreturn_call(ins: Insn, names) -> bool:
    if ins.flow != "call" or ins.target is None:
        return False
    n = names(ins.target) or ""
    return n.split("@")[0].lstrip("_") in {x.lstrip("_") for x in NORETURN}


def render(b: Binary, lo: int, hi: int, label: str, names, strings, render_ins) -> list[str]:
    """names(addr) -> name or None; strings(ins) -> string literals the instruction references;
    render_ins(ins) -> the disassembly line (for calls)."""
    blocks = build(b, lo, hi, names)
    if not blocks:
        return []
    num = {bl.start: f"B{k}" for k, bl in enumerate(x for x in blocks if not x.pad)}
    out = [f"; cfg {label} [{lo:#x}, {hi:#x}): {len(num)} blocks"
           + (" (truncated)" if blocks[-1].end < hi and len(blocks) >= MAX_BLOCKS else "")]
    for bl in blocks:
        if bl.pad:
            continue
        src = ", ".join(num[p] for p in bl.preds)
        head = f"; {num[bl.start]} at {bl.start:#x}" + (" (entry)" if bl.start == lo else "")
        out.append(head + (f" from {src}" if src else ("" if bl.start == lo else " (no direct predecessor)")))
        pending: list[tuple[int, str]] = []
        setter = None
        for ins in bl.insns:
            pending += [(ins.addr, f'"{s}"') for s in strings(ins)]
            if ins.mnemonic in FLAG_SETTERS:
                setter = ins
            if ins.flow in ("call", "icall"):
                callee = names(ins.target) if ins.target is not None else None
                what = callee or (f"{ins.target:#x}" if ins.target is not None else ins.text.split(None, 1)[-1])
                line = f"{ins.addr:#x}: call {what}"
                if pending:
                    line += " after loading " + ", ".join(dict.fromkeys(lit for _, lit in pending))
                if _noreturn_call(ins, names):
                    line += " (does not return)"
                out.append(line)
                pending, setter = [], None
            elif ins.flow == "cjump":
                t = ins.target
                taken = f"{num[t]} at {t:#x}" if t in num else f"{t:#x} (outside the function)"
                fall = [x for x in bl.succs if x != t]
                other = f"{num[fall[0]]} at {fall[0]:#x}" if fall else "fall through"
                cond = condition(setter, ins)
                fail = _chk_fail_block(blocks, t, names)
                if fail is not None or (fall and _chk_fail_block(blocks, fall[0], names) is not None):
                    # whatever the compiler compares (clang: cmp rcx, [rsp+X]), a branch to
                    # __stack_chk_fail is the stack protector's check, not program logic
                    cond = "stack canary changed (stack-protector check)" if fail is not None else \
                        "stack canary unchanged (stack-protector check)"
                out.append(f"{ins.addr:#x}: if ({cond}) goto {taken} else {other}")
            elif ins.flow == "jump":
                t = ins.target
                tgt = f"{num[t]} at {t:#x}" if t in num else (names(t) or f"{t:#x}") + " (tail jump)"
                out.append(f"{ins.addr:#x}: goto {tgt}")
            elif ins.flow == "ijump" and ins.addr in b.jump_table_details() and \
                    b.jump_table_details()[ins.addr].kind == "calls":
                t = b.jump_table_details()[ins.addr]
                fs = list(dict.fromkeys(t.targets))
                shown = ", ".join(names(x) or f"{x:#x}" for x in fs[:8]) + (f" and {len(fs) - 8} more" if len(fs) > 8 else "")
                out.append(f"{ins.addr:#x}: tail call through the function-pointer table at {t.table:#x} "
                           f"({len(t.targets)} entries): {shown}")
            elif ins.flow == "ijump" and ins.addr in _switches(b):
                table, targets = _switches(b)[ins.addr]
                proven = ins.addr in b.jump_tables()
                cases: dict[int, list[int]] = {}
                for k, t in enumerate(targets):
                    cases.setdefault(t, []).append(k)
                parts = [f"case{'s' if len(ks) > 1 else ''} {','.join(map(str, ks[:8]))}"
                         f"{'...' if len(ks) > 8 else ''} -> {num.get(t, hex(t))} at {t:#x}"
                         for t, ks in list(cases.items())[:16]]
                more = f"; {len(cases) - 16} more targets" if len(cases) > 16 else ""
                size = f"{len(targets)} cases" if proven else \
                    f"{len(targets)} entries read; no bound found, so the cases may be fewer or more"
                out.append(f"{ins.addr:#x}: switch through the table at {table:#x} ({size}): "
                           + "; ".join(parts) + more)
            elif ins.flow == "ijump":
                out.append(f"{ins.addr:#x}: indirect jump ({ins.text})")
            elif ins.flow == "ret":
                out.append(f"{ins.addr:#x}: return")
        for addr, lit in pending:  # strings loaded but not passed to a call in this block
            out.append(f"{addr:#x}: loads {lit}")
        if bl.succs and bl.insns[-1].flow not in ("jump", "cjump") and len(bl.succs) == 1:
            out.append(f"; falls through to {num[bl.succs[0]]}")
    return out

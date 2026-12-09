"""What the call graph cannot see: every call and branch site classified by how well its target is known.

A static call graph is complete only for direct calls. maid also names targets that sit in tables
it can read (imports, switch tables, function-pointer tables, C++ vtables), but a target computed
at run time is out of reach: a call through a register, through a structure field, through a slot
filled by GetProcAddress or dlsym, or into code generated at run time. Each site is one of:

  resolved     the target is known: a direct call or tail jump, an import slot, a switch table
               whose size a bounds check or the index's width proves, a bounded table of function
               pointers a tail call reads, a GOT slot holding local code;
  candidates   static analysis offers a set of possible targets that is not proven to be
               complete or exact: a vtable slot, a table of function pointers the code loads,
               a jump table with no bound maid could find (entries read while they stay in the
               function);
  unresolved   the target is decided at run time and maid does not know it.

Only candidate and unresolved sites are stored (table `callsites`), with a summary in meta
`callgraph`. The report lists them under the function they sit in and never calls the graph full.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import asdict, dataclass

from .binary import Binary
from .db import set_meta, to_db, tx
from .inventory import function_at

# imports that hand back the address of a function chosen at run time
RESOLVERS = frozenset({"GetProcAddress", "GetProcAddressForCaller", "LdrGetProcedureAddress",
                       "LdrGetProcedureAddressEx", "LdrGetProcedureAddressForCaller", "dlsym", "dlvsym",
                       "NSAddressOfSymbol", "NSLookupAndBindSymbol"})
MAX_STORED = 20000  # rows kept per run; the summary still counts every site
_REG_OPERAND = re.compile(r"^(?:notrack )?(?:call|jmp) (?:[re]?[a-z0-9]{2,3}[dwb]?)$")


@dataclass
class Site:
    addr: int
    func: int | None  # start of the containing function, None in a region
    kind: str  # direct, import, jump table, call table, got, vtable, pointer table, register, memory, dynamic api
    status: str  # resolved, candidates, unresolved
    text: str
    detail: str = ""


def _base(name: str) -> str:
    n = name.split("@")[0]
    for p in ("__imp_", "__imp__", "_"):
        if n.startswith(p) and n[len(p):] in RESOLVERS:
            return n[len(p):]
    return n


def _resolver_callers(b: Binary, sweep: dict) -> set[int]:
    """Starts of the functions that call a run-time symbol resolver, directly or through a slot."""
    out: set[int] = set()
    for insns in sweep.values():
        for ins in insns:
            if ins.flow not in ("call", "icall", "jump", "ijump"):
                continue
            for t in ([ins.target] if ins.target is not None else []) + list(ins.refs):
                n = b.name_of(t) or b.reloc_in(ins)
                if n and _base(n) in RESOLVERS:
                    f = function_at(b, ins.addr)
                    if f is not None:
                        out.add(f.lo)
    return out


def classify(b: Binary, tools=None) -> list[Site]:
    """Every call site, and every jump that leaves its function or whose target is computed."""
    if tools is None:
        from .tools import Tools
        tools = Tools(b, None)  # only the table readers are used: no evidence is written
    sweep = b.sweep()
    tables = b.jump_table_details()  # switches and call tables, resolved or candidates (jumptables.py)
    resolving = _resolver_callers(b, sweep)
    stub = {s.name for s in b.exec_sections if b.is_stub_section(s)}
    out: list[Site] = []
    for sec, insns in sweep.items():
        if sec in stub:  # import thunks: `jmp [slot]` is the import itself
            continue
        for k, ins in enumerate(insns):
            if ins.flow not in ("call", "jump", "icall", "ijump"):
                continue
            f = function_at(b, ins.addr)
            lo = f.lo if f else None
            if ins.flow in ("call", "jump"):
                if ins.target is None:
                    continue
                if ins.flow == "jump" and (f is None or f.lo <= ins.target < f.hi):
                    continue  # a branch inside the function: control flow, not a call
                out.append(Site(ins.addr, lo, "direct", "resolved", ins.text))
                continue
            out.append(_indirect(b, tools, insns, k, ins, lo, tables, resolving))
    return out


def _indirect(b: Binary, tools, insns, k, ins, lo, tables, resolving) -> Site:
    def site(kind, status, detail=""):
        return Site(ins.addr, lo, kind, status, ins.text, detail)

    t = tables.get(ins.addr) if ins.flow == "ijump" else None
    if t is not None and t.kind == "switch":
        n = len(set(t.targets))
        if t.status == "resolved":
            return site("jump table", "resolved", f"switch table at {t.table:#x}, {n} targets ({t.how})")
        return site("jump table", "candidates", f"table at {t.table:#x}: {n} targets read while they stayed in the "
                    "function; no bound found, so the cases may be fewer or more")
    if t is not None:  # return handlers[i](x): a tail call through a table of function pointers
        names = [b.name_of(x) or f"{x:#x}" for x in dict.fromkeys(t.targets)]
        status = "resolved" if t.status == "resolved" else "candidates"
        return site("call table", status, f"table at {t.table:#x} ({t.how}): {', '.join(names[:8])}"
                    + (f" and {len(names) - 8} more" if len(names) > 8 else ""))
    rel = b.reloc_in(ins)
    if rel:
        return site("import", "resolved", rel)
    for r in ins.refs:
        if r in b.got_names:
            return site("import", "resolved", b.got_names[r] + b.slot_suffix)
        p = b.got_pointer(r)
        if p is not None:
            return site("got", "resolved", f"slot {r:#x} holds {p:#x}")
    slot = tools.virtual_slot(insns, k) if ins.flow == "icall" else None
    if slot is not None:
        targets = tools.virtual_targets(slot)
        if targets:
            return site("vtable", "candidates", f"vtable slot {slot}: {', '.join(targets[:8])}"
                        + (f" and {len(targets) - 8} more" if len(targets) > 8 else ""))
    for r in ins.refs:
        table = tools.fptr_table(r)
        if table:
            return site("pointer table", "candidates", f"table at {r:#x}: {', '.join(table)}")
    loaded = _table_base(tools, insns, k)
    if loaded is not None:
        r, table = loaded
        return site("pointer table", "candidates", f"table at {r:#x} loaded just before: {', '.join(table)}")
    if lo is not None and lo in resolving:
        return site("dynamic api", "unresolved", "the function calls a run-time symbol resolver "
                    "(GetProcAddress, dlsym or similar); the target is probably an API it looked up")
    if _REG_OPERAND.match(ins.text):
        return site("register", "unresolved", "target computed in a register")
    for r in ins.refs:
        sec = b.section_for(r)
        if sec is not None and not sec.exec:
            how = "zero-filled at load, so written at run time" if sec.nobits else "may be written at run time"
            return site("memory", "unresolved", f"pointer read from {r:#x} in {sec.name}, {how}")
    return site("memory", "unresolved", "target read from memory through a register")


_MEM_BASE = re.compile(r"\[([a-z0-9]+)(?:[+\]])")


def _table_base(tools, insns, k):
    """`lea R, [table]` a few instructions before `call [R+idx*8]`: the call indexes a table of code
    pointers maid can read. Candidates only: the index is not checked against the table's length."""
    m = _MEM_BASE.search(insns[k].text)
    if not m:
        return None
    reg = m[1]
    for prev in reversed(insns[max(0, k - 6):k]):
        if prev.flow != "other":
            return None
        if re.match(rf"(?:lea|mov) {reg}, ", prev.text):
            for r in prev.refs:
                table = tools.fptr_table(r)
                if table:
                    return r, table
            return None
    return None


@dataclass
class Summary:
    sites: int = 0
    resolved: int = 0
    candidates: int = 0
    unresolved: int = 0
    by_kind: dict | None = None
    funcs_with_unresolved: int = 0
    regions_with_unresolved: int = 0
    in_library: int = 0  # candidate or unresolved sites inside Go runtime or junk code, not stored

    def as_dict(self) -> dict:
        return asdict(self)


def summarize(sites: list[Site], skip=lambda addr: False) -> tuple[Summary, list[Site]]:
    s = Summary(by_kind={})
    kept: list[Site] = []
    funcs: set[int] = set()
    regions = 0
    for x in sites:
        if x.status != "resolved" and skip(x.addr):
            s.in_library += 1
            continue
        s.sites += 1
        setattr(s, x.status, getattr(s, x.status) + 1)
        s.by_kind[x.kind] = s.by_kind.get(x.kind, 0) + 1
        if x.status != "resolved":
            kept.append(x)
            if x.status == "unresolved":
                if x.func is not None:
                    funcs.add(x.func)
                else:
                    regions += 1
    s.funcs_with_unresolved, s.regions_with_unresolved = len(funcs), regions
    return s, kept


# Made by the run that fills it, not by db.connect: opening an older board (a committed accuracy
# bank) must not write to it.
SCHEMA = """CREATE TABLE IF NOT EXISTS callsites(
    addr INTEGER PRIMARY KEY,
    func INTEGER,
    kind TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('resolved', 'candidates', 'unresolved')),
    text TEXT NOT NULL,
    detail TEXT NOT NULL
)"""


def store(con: sqlite3.Connection, summary: Summary, kept: list[Site]) -> None:
    with tx(con):
        con.execute(SCHEMA)
        con.execute("CREATE INDEX IF NOT EXISTS callsites_func ON callsites(func)")
        con.execute("DELETE FROM callsites")
        con.executemany("INSERT OR REPLACE INTO callsites(addr, func, kind, status, text, detail) VALUES(?,?,?,?,?,?)",
                        [(to_db(x.addr), to_db(x.func), x.kind, x.status, x.text, x.detail)
                         for x in kept[:MAX_STORED]])
        set_meta(con, "callgraph", json.dumps(summary.as_dict() | {"stored": min(len(kept), MAX_STORED)}))


def load(con: sqlite3.Connection) -> tuple[dict | None, dict[int | None, list[dict]]]:
    """The summary (None when the run predates this table) and the stored sites by function start."""
    from .db import from_db, get_meta
    raw = get_meta(con, "callgraph")
    by_func: dict[int | None, list[dict]] = {}
    if raw is None or con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='callsites'").fetchone() is None:
        return None, by_func
    for r in con.execute("SELECT * FROM callsites ORDER BY addr"):
        d = dict(r)
        d["addr"], d["func"] = from_db(d["addr"]), from_db(d["func"])
        by_func.setdefault(d["func"], []).append(d)
    return json.loads(raw), by_func

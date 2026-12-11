"""Worker roles. Each role owns some task kinds, gathers evidence deterministically ("tools
think"), then lets the model add tool calls and write claims ("the model routes and summarises").

    triage    : triage, rollup
    disasm    : sweep, region, junk, library
    strings   : strings, imports
    function  : func, flow, vm, module, special
    verify    : every task in Review (see verify.py)
    solo      : every kind above but review: the single-agent baseline (`--agents single`)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from . import bottomup, specialists
from .agent import MAX_CLAIMS, PROMPT_BUDGET_CHARS, TaskContext
from .authority import fence
from .demangle import demangle
from .tools import USER_GATED, ToolError, Tools


@dataclass(frozen=True)
class KindSpec:
    card: Callable[[dict], str]
    gather: Callable[[Tools, dict], list[str]]
    allowed_tools: tuple[str, ...]


def _hx(v: int | None) -> str:
    return f"{v:#x}" if v is not None else "?"


def _sigs(tools: Tools, t: dict) -> list[str]:
    ev = tools.sig_match(t["lo"], t["hi"])
    rec = tools.store.get(ev)
    return [ev] if rec and rec["result"] else []


def _kb(tools: Tools, t: dict) -> list[str]:
    ev = tools.kb_match(t["lo"], t["hi"])
    return [ev] if ev else []


def _keys(tools: Tools, t: dict) -> list[str]:
    """Key and ciphertext candidates, for a function that uses a cipher's constants."""
    from .payload import rc4_like
    rec = tools.store.get(tools.sig_match(t["lo"], t["hi"]))
    names = {h.get("rule", "") for h in (rec or {}).get("result") or [] if h.get("category") == "crypto"}
    if rc4_like(tools.b.decode(t["lo"], t["hi"])):  # RC4 has no constants to match: its shape names it
        names.add("RC4")
    if not names:
        return []
    rc4 = "RC4" in names
    ev = tools.crypto_keys(t["lo"], t["hi"], rc4)
    cands = tools.store.get(ev)["result"]
    evs = [ev]
    if not cands:  # key and data passed in: what each direct caller loads while setting up the call
        from .emulate import setup_start
        for ins in [i for i in tools.b.xref_index().get(t["lo"], []) if i.flow == "call"][:3]:
            e = tools.crypto_keys(setup_start(tools.b, ins), ins.end, rc4)
            got = tools.store.get(e)["result"]
            if got:
                evs.append(e)
                cands += got
    if not cands:
        return []
    return evs + tools.auto_decrypt(names, cands)  # the rules try the obvious decryptions (Q4)


def _emulate(tools: Tools, t: dict, before: list[str]) -> list[str]:
    """When the user turned emulation on: what the function's decode loop writes (decode.emulate)."""
    if not tools.emulate:
        return []
    from .anti import decrypt_loops
    recs = [r for r in (tools.store.get(e) for e in before) if r and r["tool"] == "disasm.range"]
    if not decrypt_loops(recs):
        return []
    try:
        return [tools.decode_emulate(t["lo"])]
    except ToolError:
        return []


def _func_gather(tools: Tools, t: dict) -> list[str]:
    read = [c for c in t["payload"].get("chunks") or [] if c not in (t["payload"].get("missing") or [])]
    if read:  # read in parts (chunks.py): the parts' notes, not the whole listing
        notes = bottomup.ranked(tools.store, _notes_of(tools, read), 2 * MODULE_NOTES)
        return notes + [tools.xrefs_to(t["lo"])] + _sigs(tools, t) + _kb(tools, t) + _cfg(tools, t)
    ev = tools.disasm_range(t["lo"], t["hi"])
    # the pseudo-C, when imported, comes first: the prompt shows records in this order (agent.PIN_TOOLS)
    return (_decompiled(tools, t) + ev + _values(tools, t) + _traced(tools, t) + [tools.xrefs_to(t["lo"])] + _sigs(tools, t)
            + _kb(tools, t) + _keys(tools, t) + _cfg(tools, t) + _emulate(tools, t, ev))


def _values(tools: Tools, t: dict) -> list[str]:
    """Computed values (values.py), when the run turned them on (`--values on`)."""
    if not getattr(tools, "values", False):
        return []
    ev = tools.values_view(t["lo"])
    return [ev] if ev else []


def _traced(tools: Tools, t: dict) -> list[str]:
    """What runs of the user's trusted program showed (`--no-risky --trace-evidence on`, trace.py)."""
    if not getattr(tools, "trace_evidence", False):
        return []
    ev = tools.trace_view(t["lo"])
    return [ev] if ev else []


def _chunk_gather(tools: Tools, t: dict) -> list[str]:
    """One part of a long function, whole, with who calls the function for its first part."""
    p = t["payload"]
    ev = tools.disasm_range(t["lo"], t["hi"], label=f"function sub_{int(p['func'], 16):x} part {p['part']}/{p['parts']}")
    first = [tools.xrefs_to(int(p["func"], 16))] if p.get("part") == 1 else []
    return ev + first + _sigs(tools, t) + _keys(tools, t) + _emulate(tools, t, ev)


def _flow(tools: Tools, t: dict) -> list[str]:
    """The trace, then the disassembly of every function on it, so each hop's lines can be cited."""
    ev = tools.flow_trace(int(t["payload"]["site"], 16))
    out = [ev]
    from .inventory import function_starting
    for lo in dict.fromkeys(r["func_lo"] for r in tools.store.get(ev)["result"] or []):
        f = function_starting(tools.b, lo)
        if f is not None:
            out += tools.disasm_range(f.lo, f.hi)
    return out


def _cfg(tools: Tools, t: dict) -> list[str]:
    """The control-flow view, when the function branches: conditions read by code, not the model."""
    if not any(i.flow == "cjump" for i in tools.b.decode(t["lo"], t["hi"])):
        return []
    try:
        return [tools.cfg_view(t["lo"])]
    except ToolError:
        return []


def _decompiled(tools: Tools, t: dict) -> list[str]:
    from .decompiled import find
    from .vm import is_interpreter
    if is_interpreter(tools.b, t["lo"]):  # pseudo-C hides a dispatcher's state: the vm task reads handlers
        return []

    ev = find(tools.store, t["lo"])
    return [ev] if ev else []



def _parts(t) -> str:
    """The card's note for a function read in parts (chunks.py)."""
    parts = t["payload"].get("chunks") or []
    read = [c for c in parts if c not in (t["payload"].get("missing") or [])]
    if not parts:
        return ""
    if not read:
        return " It is too long for one prompt and its parts could not be read: the listing below is shown in part."
    return (f" It is too long for one prompt: its {len(parts)} parts were read one at a time, and their verified "
            "notes are below. Say what the function does as a whole, citing the notes." + _missing(t))


def _by_addr(t) -> str:
    """Cards name code by address. A symbol name is the sample's text, so it appears only inside
    fenced evidence (the disassembly header shows it), never on the trusted TASK line (S3)."""
    return f"sub_{t['lo']:x}"


def _demangled(t) -> str:
    d = demangle(t["payload"].get("name") or "")
    return (" (its C++ name is in the fence below; cite it by its mangled name)\n" + fence("demangled name", d)
            + "\n") if d else ""


def _data_gather(tools, t):
    """xrefs always; the bytes only where the file holds them (.bss has none)."""
    sec = tools.b.section_for(t["lo"])
    out = []
    if sec is not None and not sec.nobits:
        out.append(tools.data_read(t["lo"], max(1, min(t["hi"] - t["lo"], 64))))
    out.append(tools.xrefs_to(t["lo"]))
    return out

KINDS: dict[str, KindSpec] = {
    "triage": KindSpec(
        lambda t: ("State the file format, architecture and entry point (kind data), and any signature "
                   "matches. Judge packing from section entropy: ordinary code is about 5.0-6.8; above 7.2 "
                   "suggests packed or encrypted code. Say not packed when entropy is ordinary."),
        lambda tools, t: [tools.bin_info(), tools.file_layout(), tools.sig_match(), tools.payload_scan(),
                          tools.config_extract()],
        ("sig.match", "payload.scan", "config.extract"),
    ),
    "sweep": KindSpec(
        lambda t: "Report how the executable sections were partitioned into functions and regions.",
        lambda tools, t: [tools.func_list()],
        (),
    ),
    "strings": KindSpec(
        lambda t: "Catalogue the notable strings (messages, paths, formats, keys) with their addresses.",
        lambda tools, t: tools.strings_find(),
        ("strings.find",),
    ),
    "imports": KindSpec(
        lambda t: "List what the binary imports and exports.",
        lambda tools, t: [tools.imports_list()],
        (),
    ),
    "func": KindSpec(
        lambda t: (f"Explain function {_by_addr(t)}{_demangled(t)} at [{_hx(t['lo'])}, {_hx(t['hi'])}): what it "
                   "calls, which strings and data it uses, who calls it, and what it most likely does. If the "
                   "evidence suggests a purpose from the ROLES list, propose a short descriptive name as a hypothesis claim. For branch logic, quote the cfg.view "
                   "line: it already states each condition." + _parts(t)),
        _func_gather,
        ("disasm.range", "cfg.view", "xrefs.to", "data.read", "strings.find", "sig.match", "crypto.keys",
         "crypto.try", "decode.emulate"),
    ),
    "chunk": KindSpec(
        lambda t: (f"Explain part {t['payload']['part']} of {t['payload']['parts']} of function sub_{int(t['payload']['func'], 16):x}, "
                   f"the code at [{_hx(t['lo'])}, {_hx(t['hi'])}): what this part computes, calls and decides, and "
                   "which strings and data it uses. The function is too long for one prompt, so each part is read "
                   "on its own and the function is explained later from the parts' notes: claim only what this part "
                   "shows."),
        _chunk_gather,
        ("disasm.range", "xrefs.to", "data.read", "strings.find", "sig.match", "crypto.keys", "crypto.try"),
    ),
    "region": KindSpec(
        lambda t: (f"Classify the non-function region at [{_hx(t['lo'])}, "
                   f"{_hx(t['hi'])}): padding, import stubs, data, or unreached code."),
        lambda tools, t: tools.disasm_range(t["lo"], t["hi"]),
        ("disasm.range", "data.read"),
    ),
    "flow": KindSpec(
        lambda t: (f"Follow the input that the call at {t['payload'].get('site')} reads: where it "
                   "goes, which functions receive it, and whether it reaches a dangerous call. The flow.trace record "
                   "lists the hops found by code; say what the chain means (command injection, overflow, "
                   "exfiltration, configuration), citing the hop lines."),
        lambda tools, t: _flow(tools, t),
        ("flow.trace", "disasm.range", "cfg.view", "data.read"),
    ),
    "vm": KindSpec(
        lambda t: (f"The function containing {t['payload'].get('dispatch')} looks like a bytecode interpreter dispatching at "
                   f"{t['payload'].get('dispatch')}. Label what each opcode's handler does to the machine state "
                   "(bytecode pointer, stack, registers, memory), citing the vm.handlers lines; name the opcodes."),
        lambda tools, t: [tools.vm_handlers(int(t["payload"]["dispatch"], 16))],
        ("vm.handlers", "disasm.range", "cfg.view", "data.read"),
    ),
    "junk": KindSpec(
        lambda t: (f"Describe the cluster of {t['payload'].get('count')} generated-looking functions at "
                   f"[{_hx(t['lo'])}, {_hx(t['hi'])})."),
        lambda tools, t: [tools.junk_view(t["lo"], t["hi"])],
        ("junk.view", "disasm.range", "xrefs.to"),
    ),
    "library": KindSpec(
        lambda t: (f"Describe the {t['payload'].get('count')} Go runtime and standard-library functions at "
                   f"[{_hx(t['lo'])}, {_hx(t['hi'])}), named by the binary's pclntab." if "what" not in t["payload"]
                   else f"Describe the {t['payload'].get('count')} toolchain library functions ({t['payload']['what']}) "
                        f"at [{_hx(t['lo'])}, {_hx(t['hi'])}), found by maid's library recognition."),
        lambda tools, t: [tools.lib_view(t["lo"], t["hi"])],
        ("lib.view", "xrefs.to"),
    ),
    "data": KindSpec(
        lambda t: (f"Describe the data object data_{t['lo']:x} at [{_hx(t['lo'])}, {_hx(t['hi'])}): which functions "
                   "read, write or take its address, and what "
                   "it holds (pointers to functions or strings, constants)."),
        lambda tools, t: _data_gather(tools, t),
        ("data.read", "xrefs.to"),
    ),
    "module": KindSpec(
        lambda t: (f"Summarise {t['payload'].get('name')}, the code at [{_hx(t['lo'])}, {_hx(t['hi'])}), from the "
                   "verified notes of its members: what this part of the program does as a whole, which members "
                   "do the main work, and what it calls outside itself. Cite the notes." + _missing(t)),
        lambda tools, t: _module_gather(tools, t),
        (),
    ),
    "special": KindSpec(
        lambda t: (f"{specialists.DOMAINS[t['payload']['domain']].label} review of {len(t['payload'].get('members') or [])} "
                   f"functions. {specialists.DOMAINS[t['payload']['domain']].card} Build on the verified notes; "
                   "cite them or the code."),
        lambda tools, t: _special_gather(tools, t),
        ("disasm.range", "cfg.view", "data.read", "xrefs.to", "strings.find", "crypto.keys", "crypto.try"),
    ),
    "rollup": KindSpec(
        lambda t: "Summarise the whole binary from the validated notes: main behaviours and the call graph.",
        lambda tools, t: _rollup_gather(tools, t),
        (),
    ),
}


MODULE_NOTES = 30
SPECIAL_NOTES = 32
ROLLUP_NOTES = 48


def _missing(t: dict) -> str:
    """The card's note on members whose analysis was blocked (docs/REVIEW.md R1)."""
    gone = t["payload"].get("missing") or []
    return (f" {len(gone)} member task(s) ({', '.join(map(str, gone))}) were blocked and have no notes: say "
            "the summary does not cover them." if gone else "")


def _notes_of(tools: Tools, ids) -> list[list[str]]:
    """Each task's notes, one list per task."""
    return [tools.store.notes_for_task(tid) for tid in ids]


def _special_gather(tools: Tools, t: dict) -> list[str]:
    """The members' notes on this domain first (members taking turns), then their other notes."""
    domain = t["payload"]["domain"]
    groups = _notes_of(tools, t["payload"].get("members") or [])
    on = [[e for e in g if specialists.matches(domain, tools.store.get(e)["text"])] for g in groups]
    first = bottomup.ranked(tools.store, on, SPECIAL_NOTES)
    if domain == "vuln":  # where input reaches a dangerous call: the flow tasks' findings
        flows = [r["id"] for r in tools.store.con.execute("SELECT id FROM tasks WHERE kind='flow' ORDER BY id")]
        first += bottomup.ranked(tools.store, _notes_of(tools, flows), 8)
    rest = bottomup.ranked(tools.store, [[e for e in g if e not in first] for g in groups],
                           max(0, SPECIAL_NOTES - len(first)) // 2)
    return first + rest


def _module_gather(tools: Tools, t: dict) -> list[str]:
    """The members' notes, what they say before how they are wired, within the prompt budget."""
    return bottomup.ranked(tools.store, _notes_of(tools, t["payload"].get("members") or []), MODULE_NOTES)


def _rollup_gather(tools: Tools, t: dict) -> list[str]:
    """Every note when the binary is small. With modules: the top modules' summaries, plus the
    whole-binary tasks' notes (triage, strings, imports, flows, interpreters), ranked."""
    con = tools.store.con
    top = [r["id"] for r in con.execute(
        "SELECT id FROM tasks WHERE kind='module' AND id NOT IN"
        " (SELECT d.dep_id FROM task_deps d JOIN tasks p ON p.id=d.task_id WHERE p.kind='module') ORDER BY lo")]
    if not top:
        return [r["ev_id"] for r in tools.store.by_tool("note.write")]
    whole = [r["id"] for r in con.execute(
        "SELECT id FROM tasks WHERE kind IN ('triage', 'strings', 'imports', 'flow', 'vm', 'special') ORDER BY id")]
    mods = bottomup.ranked(tools.store, _notes_of(tools, top), ROLLUP_NOTES // 2)
    return mods + bottomup.ranked(tools.store, _notes_of(tools, whole), ROLLUP_NOTES - len(mods))

ROLES: dict[str, tuple[str, ...]] = {
    "triage": ("triage", "rollup"),
    "disasm": ("sweep", "region", "junk", "library"),
    "strings": ("strings", "imports", "data"),
    "function": ("chunk", "func", "flow", "vm", "module", "special"),
    "verify": (),
}
# One agent that does every task kind itself, for `--agents single` (the comparison baseline):
# the same model and tools, no parallel roles, no judge or critic; review is code alone.
ROLES["solo"] = tuple(k for r in ("triage", "disasm", "strings", "function") for k in ROLES[r])
SINGLE_AGENT = {"triage": 0, "disasm": 0, "strings": 0, "function": 0, "solo": 1, "verify": 1}

DEFAULT_WORKERS = {"triage": 1, "disasm": 1, "strings": 1, "function": 3, "verify": 2}


def make_context(tools: Tools, task: dict, feedback: str = "") -> TaskContext:
    spec = KINDS[task["kind"]]
    lim = getattr(tools, "limits", None)  # the run's size limits (limits.py); a test double has none
    return TaskContext(
        task=task,
        card=spec.card(task),
        store=tools.store,
        tools=tools,
        evidence=list(spec.gather(tools, task)),
        allowed_tools=[n for n in (specialists.DOMAINS[task["payload"]["domain"]].tools if task["kind"] == "special"
                                   else spec.allowed_tools)
                       if n not in USER_GATED or getattr(tools, USER_GATED[n], False)],  # the user's switch
        feedback=feedback,
        budget=getattr(lim, "prompt_chars", PROMPT_BUDGET_CHARS),
        max_claims=max(MAX_CLAIMS, getattr(lim, "claims", 0)),
    )

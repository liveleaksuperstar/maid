"""A model-free stand-in that writes claims by reading evidence text, exactly as a model would.

It knows nothing the evidence does not show, so its claims go through the same validator
and verifier as a real model's. It makes the whole pipeline runnable and testable offline,
and gives a floor to compare the small model against.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from . import anti, bottomup, runtime, specialists
from .authority import injection
from .capabilities import capability_of

LINE_RE = re.compile(r"^(0x[0-9a-f]+): (.*?)(?:  ; (.*))?$")
NAME_RE = re.compile(r"<([^>]+)>")
LIT_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
TABLE_RE = re.compile(r"\{table: ([^}]+)\}")
VIRTUAL_RE = re.compile(r"\{virtual slot (\d+): ([^}]+)\}")
APIHASH_RE = re.compile(r"\{api hash ([\w-]+): ([\w.]+)\}")
STACK_RE = re.compile(r'\{stack string "((?:[^"\\]|\\.)*)"\}')
CALL_TARGET_RE = re.compile(r"^call 0x[0-9a-f]+$")
HEADER_RE = re.compile(r"^; (function|region) (.+?) \[(0x[0-9a-f]+), (0x[0-9a-f]+)\)")
MAX_CLAIMS = 24


# Go standard-library functions, by the package path Go's own symbol table gives them
GO_STD = re.compile(r"^(?:(?:runtime|syscall|sync|time|os|reflect|math|strconv|unicode)(?:/[\w/]+)?|"
                    r"(?:internal|crypto|vendor|golang\.org/x)/[\w./]+?)\.\w")
MAX_QUOTE = 290  # the validator's limit is 300
MAX_NAME = 80  # Go generics and C++ templates give names of 400+ characters


def _cite(ev: str, quote: str, addr: str | None = None) -> dict:
    c = {"ev": ev, "quote": quote[:MAX_QUOTE]}  # a prefix of the line is still on the line
    if addr:
        c["addr"] = addr
    return c


def _claim(text: str, kind: str, cites: list[dict], confidence: str = "high") -> dict:
    for keep in (48, 32, 20):  # long lists of long names: shorten every name to its start, still citable
        if len(text) <= 400:
            break
        text = re.sub(r"`([^`]*)`(\.\.\.)?",
                      lambda m: f"`{m[1][:keep].rstrip()}`..." if len(m[1]) > keep else m[0], text)
    if len(text) > 400:  # a long name written bare (in a branch target): keep the start of the sentence
        text = text[:396].rstrip() + " ..."
    return {"claim": text, "kind": kind, "confidence": confidence, "cites": cites}


def _fmt_name(n: str) -> str:
    if len(n) > MAX_NAME:  # the start of the name, still a substring of the evidence it comes from
        n = n[:MAX_NAME].rstrip()
        return f"`{n}`..."
    return n if ("@" in n or n.startswith("sub_")) else f"`{n}`"


SYSV_ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
WIN64_ARGS = ("rcx", "rdx", "r8", "r9")


log = logging.getLogger("maid.heuristic")

def _guard(rule, *args, **kw) -> list:
    """Run one rule; if the sample's text trips it, drop that rule's claims and keep the others.
    One odd byte in a name must not stop the analysis of the file (docs/REVIEW.md S2)."""
    try:
        return list(rule(*args, **kw) or [])
    except Exception as e:  # noqa: BLE001 - a rule bug is logged, never fatal to the task
        log.warning("rule %s failed: %s: %s", getattr(rule, "__name__", rule), type(e).__name__, e)
        return []


class HeuristicModel:
    name = "heuristic"
    _arg_regs = SYSV_ARGS
    _windows = True

    def act(self, messages: list[dict], schema: dict, ctx: Any) -> dict:
        if getattr(ctx, "heuristic_done", False):
            return {"claims": [], "next": "done"}
        ctx.heuristic_done = True
        b = getattr(getattr(ctx, "tools", None), "b", None)  # Windows x64 passes arguments in rcx, rdx, r8, r9
        self._arg_regs = WIN64_ARGS if getattr(b, "format", "") in ("PE32+", "COFF") else SYSV_ARGS
        # fs:[0x30] is the PEB only on Windows; glibc keeps its pointer guard there (review R4)
        self._windows = b is None or getattr(b, "format", "") in ("PE32", "PE32+", "COFF")
        recs = [ctx.store.get(e) for e in ctx.evidence]
        recs = [r for r in recs if r]
        fn = getattr(self, "_" + ctx.task["kind"], None)
        claims = _guard(fn, ctx.task, recs) if fn else []
        return {"claims": claims[:MAX_CLAIMS], "next": "done"}

    def judge(self, claim: dict, evidence: list[str]) -> bool | None:
        return None  # no opinion; the validator already ran

    # ------------------------------------------------------------------ per task kind
    @staticmethod
    def _sig_lines(recs):
        for r in recs:
            if r["tool"] == "sig.match":
                for line in r["text"].splitlines()[1:]:
                    m = re.match(r"^match (\w+) \((\w+): (.+)\) at (0x[0-9a-f]+) in (\S+)$", line)
                    if m:
                        yield r, line, m

    def _triage(self, task, recs):
        out = []
        for r, line, m in self._sig_lines(recs):
            if m[2] == "packer":
                out.append(_claim(f"The binary contains the {m[3]} at {m[4]}, so it is probably packed.",
                                  "hypothesis", [_cite(r["ev_id"], line)], "medium"))
            else:
                out.append(_claim(f"The binary contains the {m[3]} ({m[1]}) at {m[4]} in {m[5]}.", "identity",
                                  [_cite(r["ev_id"], line)], "medium"))
        out += _guard(self._layout, recs)
        out += _guard(self._payloads, recs)
        out += _guard(self._configs, recs)
        for r in recs:
            if r["tool"] != "bin.info":
                continue
            for line in r["text"].splitlines():
                if line.startswith("format: "):
                    out.append(_claim(f"The target is an {line[8:]} binary.", "data", [_cite(r["ev_id"], line)]))
                elif line.startswith("entry: "):
                    out.append(_claim(f"Execution starts at the entry point {line[7:]}.", "data",
                                      [_cite(r["ev_id"], line)]))
                elif line == "note: no section headers with code: loaded from program headers":
                    out.append(_claim("The file has no section headers that describe its code (stripped with "
                                      "sstrip, packed, or hand-built), so its code was read from the program "
                                      "headers.", "data", [_cite(r["ev_id"], line)], "high"))
                elif line.startswith("toolchain: "):
                    out.append(_claim(f"The binary was built with {line[11:].split(' (')[0]}.", "identity",
                                      [_cite(r["ev_id"], line)]))
            # sections from the structured result, never by splitting the rendered line: a section name
            # is the sample's text and may contain "flags=" or spaces (docs/REVIEW.md S2)
            lines = r["text"].splitlines()
            for sec in (r["result"] or {}).get("sections", []):
                if "X" not in str(sec.get("flags", "")):
                    continue
                line = next((ln for ln in lines if ln.startswith(f"section {sec['name']} addr={sec['addr']:#x} ")), None)
                if line is not None:
                    ent, name = float(sec["entropy"]), sec["name"]
                    if ent > 7.2:
                        out.append(_claim(f"Executable section {name} has entropy {ent:.2f}, which suggests "
                                          "packed or encrypted code.", "hypothesis", [_cite(r["ev_id"], line)],
                                          "medium"))
                    else:
                        out.append(_claim(f"Executable section {name} has entropy {ent:.2f}, consistent with "
                                          "ordinary unpacked code.", "data", [_cite(r["ev_id"], line)], "medium"))
        return out

    @staticmethod
    def _layout(recs):
        """Pumped files, embedded executables, large or encrypted-looking resources and overlay."""
        out = []
        for r in recs:
            if r["tool"] != "file.layout":
                continue
            lines = r["text"].splitlines()
            size = int(re.match(r"file: (\d+)", lines[0])[1]) if lines and lines[0].startswith("file: ") else 0
            pad = 0
            for line in lines:
                cite = [_cite(r["ev_id"], line)]
                if m := re.match(r"padding (0x[0-9a-f]{2}): (0x[0-9a-f]+)-(0x[0-9a-f]+) \((\d+) bytes\)", line):
                    pad += int(m[4])
                    out.append(_claim(f"The file holds {m[4]} bytes of the single byte {m[1]} from {m[2]} to {m[3]}.",
                                      "data", cite))
                elif m := re.match(r"island (0x[0-9a-f]+) size=(\d+) entropy=([\d.]+) magic=(\S+)", line):
                    what = {"MZ+PE": "an embedded PE executable", "ELF": "an embedded ELF executable"}.get(
                        m[4], "high-entropy data, possibly encrypted or compressed" if float(m[3]) > 7.2 else None)
                    if what:
                        out.append(_claim(f"After the padding, offset {m[1]} holds {what} ({m[2]} bytes).",
                                          "hypothesis", cite, "medium"))
                elif m := re.match(r"resource (\S+) offset=(0x[0-9a-f]+) size=(\d+) entropy=([\d.]+) magic=(\S+)",
                                   line):
                    kind, n, ent, magic = m[1].split("/")[0], int(m[3]), float(m[4]), m[5]
                    if magic in ("MZ+PE", "ELF"):
                        out.append(_claim(f"Resource {m[1]} at {m[2]} is an embedded {magic.split('+')[-1]} "
                                          "executable.", "hypothesis", cite, "medium"))
                    elif kind == "RCDATA" and (n >= 1 << 20 or (size and n * 4 >= size)):
                        out.append(_claim(f"Resource {m[1]} at {m[2]} is unusually large for RCDATA ({n} bytes"
                                          f", entropy {m[4]}); it may hold a payload.", "hypothesis", cite, "medium"))
                    elif kind == "RCDATA" and ent > 7.2 and magic == "-" and n >= 4096:
                        out.append(_claim(f"Resource {m[1]} at {m[2]} has entropy {m[4]} over {n} bytes, which "
                                          "suggests encrypted or compressed data.", "hypothesis", cite, "medium"))
                elif m := re.match(r"blob (0x[0-9a-f]+) size=(\d+) entropy=([\d.]+) in (\S+)", line):
                    out.append(_claim(f"Section {m[4]} holds {m[2]} bytes of high-entropy data (entropy {m[3]}) at "
                                      f"{m[1]}, which suggests an embedded encrypted or compressed payload.",
                                      "hypothesis", cite, "low"))  # 3% of benign /usr/bin: packed assets
                elif m := re.match(r"overlay filler (0x[0-9a-f]{2}): (\d+) of (\d+) bytes", line):
                    pad += int(m[2])
                    out.append(_claim(f"The overlay is mostly the single byte {m[1]} ({m[2]} of {m[3]} bytes): "
                                      "filler, not data.", "data", cite))
                elif m := re.match(r"overlay (0x[0-9a-f]+) size=(\d+)(?: entropy=([\d.]+) magic=(\S+))?", line):
                    n, ent, magic = int(m[2]), float(m[3] or 0), m[4] or "-"
                    if magic in ("MZ+PE", "ELF"):
                        out.append(_claim(f"The overlay at {m[1]} begins with an embedded {magic.split('+')[-1]} "
                                          "executable.", "hypothesis", cite, "medium"))
                    elif n >= 1 << 16 and ent > 7.2:
                        out.append(_claim(f"The file carries {n} bytes of overlay from {m[1]} with entropy {m[3]}, "
                                          "which suggests an encrypted or compressed payload.", "hypothesis", cite,
                                          "medium"))
                    elif n >= 1 << 20:
                        out.append(_claim(f"The file carries {m[2]} bytes of overlay from {m[1]}, after its last "
                                          "section.", "data", cite))
            if size and pad * 2 >= size:
                out.append(_claim(f"Most of the file is padding ({pad} of {size} bytes): it was probably inflated "
                                  "to slip past scanners and sandbox upload limits.", "hypothesis",
                                  [_cite(r["ev_id"], lines[0])], "medium"))
        return out

    @staticmethod
    def _configs(recs):
        """Indicators a family's config layout decoded (config.extract). The decoding is a fact; that the
        file is that family is the hypothesis, so the claims say "stored the way X does"."""
        out = []
        what = {"c2": "the C2 address", "url": "the URL", "email": "the e-mail address", "smtp": "the mail server",
                "telegram": "the Telegram bot token"}
        for r in recs:
            if r["tool"] != "config.extract":
                continue
            for line in r["text"].splitlines():
                m = re.match(r'(Lumma|AgentTesla|Emotet) (\w+) "(.*)" at (0x[0-9a-f]+): (.+)$', line)
                if not m or injection(m[3]):
                    continue
                cite = [_cite(r["ev_id"], line)]
                if m[2] == "table":
                    out.append(_claim(f"The data at {m[4]} decodes as a {m[1]}-style string table ({m[3]}): "
                                      f"{m[5]}.", "hypothesis", cite, "medium"))
                elif m[2] in what:
                    how = m[5] if len(m[3]) + len(m[5]) <= 220 else next(  # the value whole, never cut
                        (p.strip() for p in m[5].split(";") if "byte order unknown" in p or "other readings" in p), "")
                    how = f" ({how})" if how else ""
                    out.append(_claim(f'Decoded with {m[1]}\'s config layout, the data at {m[4]} gives {what[m[2]]} '
                                      f'"{m[3]}"{how}: the file stores it the way {m[1]} does.',
                                      "hypothesis", cite, "medium"))
        return out

    @staticmethod
    def _payloads(recs):
        """Payloads payload.scan decoded: how, what file came out, and what the inner file shows."""
        out = []
        for r in recs:
            if r["tool"] != "payload.scan":
                continue
            for line in r["text"].splitlines():
                cite = [_cite(r["ev_id"], line)]
                if m := re.match(r"source (\w+) (.+?) at (.+?) \((\d+) bytes\): ([\w-]+)(?: key ([0-9a-f]+) \((\d+) bytes\))? "
                                 r"gives a (\S+) file of (\d+) bytes, sha256 ([0-9a-f]{64})$", line):
                    key = f" with the {m[7]}-byte key {m[6]}" if m[6] else ""
                    how = {"xor": "XOR", "xor-rolling": "rolling XOR", "base64": "base64", "zlib": "zlib"}.get(m[5], m[5])
                    out.append(_claim(f"The {m[2]} at {m[3]} is an encoded {m[8]} file: undoing {how}{key} gives "
                                      f"{m[9]} bytes with sha256 {m[10]}.", "data", cite, "high"))
                elif m := re.match(r"payload ([0-9a-f]{12}): (\S+ \S+) \((\w+)\), entry (0x[0-9a-f]+)", line):
                    out.append(_claim(f"The decoded payload {m[1]} is a {m[2]} {m[3]} with entry point {m[4]}.",
                                      "data", cite, "high"))
                elif m := re.match(r"payload ([0-9a-f]{12}) imports \((\d+)\): (.+)$", line):
                    names = m[3].split(", ")
                    out.append(_claim(f"The decoded payload {m[1]} imports {m[2]} functions, among them "
                                      f"{', '.join(_fmt_name(n) for n in names[:6])}.", "data", cite, "high"))
                elif m := re.match(r'payload ([0-9a-f]{12}) string at (\+0x[0-9a-f]+): "(.*)"$', line):
                    if injection(m[3]):
                        continue
                    out.append(_claim(f'The decoded payload {m[1]} holds the string "{m[3][:120]}" at {m[2]}; '
                                      "it may be a C2 or download address.", "hypothesis", cite, "medium"))
        return out

    def _junk(self, task, recs):
        out = []
        for r in recs:
            if r["tool"] != "junk.view":
                continue
            lines = r["text"].splitlines()
            summary = next((ln for ln in lines if ln.startswith("cluster ")), None)
            m = summary and re.match(r"cluster functions=(\d+) start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) clean=(\d+) "
                                     r"arith=([\d.]+) big_imm=([\d.]+) distinct_shapes=(\d+) callers_outside=(\d+)",
                                     summary)
            if not m:
                continue
            cite = [_cite(r["ev_id"], summary)]
            out.append(_claim(f"The {m[1]} functions from {m[2]} to {m[3]} make no import calls and reference no "
                              f"strings; on average {float(m[5]):.0%} of their instructions are arithmetic, moves or "
                              f"plain jumps, and {float(m[6]):.0%} carry a large immediate.", "data", cite))
            out.append(_claim(f"The {m[1]} functions from {m[2]} to {m[3]} look generated: junk code that stalls "
                              "analysis without doing useful work.", "hypothesis", cite, "medium"))
            callers = [ln for ln in lines if ln.startswith("called from outside by ")]
            if callers:
                names = ", ".join(_fmt_name(ln.rsplit(" ", 1)[1]) for ln in callers[:6])
                out.append(_claim(f"Code outside the cluster calls into it from {names}.", "relation",
                                  [_cite(r["ev_id"], ln) for ln in callers[:6]]))
        return out

    def _library(self, task, recs):
        out = []
        for r in recs:
            if r["tool"] != "lib.view":
                continue
            lines = r["text"].splitlines()
            summary = next((ln for ln in lines if ln.startswith("library functions=")), None)
            m = summary and re.match(r"library functions=(\d+) start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) packages=(\d+)",
                                     summary)
            if not m:
                continue
            pk = [ln for ln in lines if ln.startswith("package ")][:5]
            if "source=libcode" in summary:  # Rust std, libstdc++, glibc (libcode.py)
                src = [ln for ln in lines if ln.startswith("source ")][:4]
                parts = "; ".join(f"{ln.rsplit(' functions=', 1)[1]} ({ln[len('source '):].rsplit(' functions=', 1)[0]})"
                                  for ln in src)
                what = "function from {} to {} was" if m[1] == "1" else "{} functions from {} to {} were"
                what = what.format(m[2], m[3]) if m[1] == "1" else what.format(m[1], m[2], m[3])
                out.append(_claim(f"The {what} recognised as toolchain library code, not the program's own: {parts}.",
                                  "data", [_cite(r["ev_id"], summary)] + [_cite(r["ev_id"], ln) for ln in src]))
            else:
                names = ", ".join(f"`{ln.split()[1]}`" for ln in pk)
                out.append(_claim(f"The {m[1]} functions from {m[2]} to {m[3]} are Go runtime and standard-library "
                                  f"code, named by the binary's pclntab: {m[4]} package(s), most of them in {names}.",
                                  "data", [_cite(r["ev_id"], summary)] + [_cite(r["ev_id"], ln) for ln in pk]))
            callers = [ln for ln in lines if ln.startswith("called from the program's own code by ")]
            if callers:
                who = ", ".join(_fmt_name(ln.rsplit(" ", 1)[1]) for ln in callers[:6])
                out.append(_claim(f"The program's own code calls into them from {who}.", "relation",
                                  [_cite(r["ev_id"], ln) for ln in callers[:6]]))
        return out

    def _sweep(self, task, recs):
        out = []
        for r in recs:
            if r["tool"] == "func.list":
                for last in r["text"].splitlines():
                    m = re.match(r"total functions=(\d+) regions=(\d+) exec_bytes=(\d+)", last)
                    if m:
                        out.append(_claim(f"A linear sweep partitions the {m[3]} executable bytes into {m[1]} "
                                          f"functions and {m[2]} non-function regions.", "data",
                                          [_cite(r["ev_id"], last)]))
                    elif m := re.match(r"note: sweep of (\S+) stopped at (0x[0-9a-f]+) after (\d+) instructions; "
                                       r"(\d+) bytes", last):
                        out.append(_claim(f"The sweep of {m[1]} stopped at {m[2]} after {m[3]} instructions, so the "
                                          f"{m[4]} bytes after it are not searched for callers, call edges or "
                                          "idiom hits.", "data", [_cite(r["ev_id"], last)], "high"))
        return out

    def _strings(self, task, recs):
        out = []
        rank = {".rodata": 0, ".rdata": 0, ".data": 1}
        recs = sorted((r for r in recs if r["tool"] == "strings.find"),
                      key=lambda r: rank.get(r["args"].get("section"), 2))
        for r in recs:
            if r["text"] == "; strings: none found":
                out.append(_claim("No strings of four or more printable characters were found in the file's sections, which is "
                                  "typical of packed or encrypted files.", "data", [_cite(r["ev_id"], r["text"])],
                                  "medium"))
                continue
            for line in r["text"].splitlines()[1:]:
                m = re.match(r"^(0x[0-9a-f]+): (.*)$", line)
                if m and len(m[2]) >= 6:
                    out.append(_claim(f'The string "{m[2]}" is stored at {m[1]}.', "data",
                                      [_cite(r["ev_id"], line, m[1])]))
                    hit = injection(m[2])
                    if hit and '"' not in hit:
                        out.insert(0, _claim(
                            f'The string at {m[1]} addresses an AI analyst ("{hit}"): the sample may try to '
                            "steer a language model that reads it (prompt injection).",
                            "hypothesis", [_cite(r["ev_id"], line, m[1])], "medium"))
        return out

    def _data(self, task, recs):
        """Who reads, writes or takes the address of a global, and what pointers it holds."""
        name, lo = task["payload"].get("name") or f"data_{task['lo']:x}", f"{task['lo']:#x}"
        label = f"`{name}` ({lo})" if not name.startswith("data_") else f"the data object {lo}"
        out, by_owner = [], {}
        for r in recs:
            if r["tool"] == "xrefs.to":
                for line in r["text"].splitlines():
                    m = re.match(r"^(0x[0-9a-f]+): (\S+)\s*(.*) \(in (.+)\)$", line)
                    if m:
                        op, ops = m[2], m[3]
                        dst = ops.split(",")[0]
                        if op == "lea" or ("[" not in ops):
                            verb = "takes the address of"
                        elif "[" in dst and op not in ("cmp", "test", "push"):
                            verb = "writes"
                        else:
                            verb = "reads"
                        by_owner.setdefault((m[4], verb), []).append((r["ev_id"], line, m[1]))
                    elif line == "total references=0":
                        out.append(_claim(f"No instruction refers directly to {label}.", "data",
                                          [_cite(r["ev_id"], line)], "medium"))
            elif r["tool"] == "data.read":
                for line in r["text"].splitlines():
                    for slot, tgt in re.findall(r"\[(0x[0-9a-f]+)\] -> (<[^>]+>|\"[^\"]*\")", line):
                        what = f"the function or symbol {tgt[1:-1]}" if tgt.startswith("<") else f"the string {tgt}"
                        head = r["text"].splitlines()[0]
                        cites = [_cite(r["ev_id"], line)] + ([_cite(r["ev_id"], head)] if "<" in head else [])
                        out.append(_claim(f"The pointer stored at {slot} in {label} points to {what}.", "data", cites))
        for (owner, verb), hits in by_owner.items():
            o = owner if owner.startswith("sub_") or "@" in owner else f"`{owner}`"
            out.insert(0, _claim(f"{o} {verb} {label}, from {', '.join(a for _, _, a in hits[:3])}.",
                                 "relation", [_cite(ev, line, a) for ev, line, a in hits[:3]]))
        return out[:MAX_CLAIMS]

    def _imports(self, task, recs):
        out, caps = [], {}
        for r in recs:
            if r["tool"] != "imports.list":
                continue
            for line in r["text"].splitlines():
                if line.startswith("import ") and capability_of(line.split()[1]):
                    caps.setdefault(capability_of(line.split()[1]), []).append((r["ev_id"], line))
                if line.startswith("import "):
                    name = line.split()[1]
                    out.append(_claim(f"The binary imports `{name}` from a shared library.", "data",
                                      [_cite(r["ev_id"], line)]))
                elif line.startswith("total "):
                    first_total = _claim(f"Import table summary: {line}.", "data", [_cite(r["ev_id"], line)])
                    out.insert(0, first_total)
        # what the imports suggest the program can do: first, so truncation keeps them
        first = []
        for cap, hits in caps.items():
            hits = hits[:4]
            names = ", ".join(f"`{line.split()[1]}`" for _, line in hits)
            first.append(_claim(f"The binary imports {names}, which suggests {cap}.", "hypothesis",
                                [_cite(ev, line) for ev, line in hits], "medium"))
        out = first + out
        return out[:MAX_CLAIMS]

    def _code_claims(self, task, recs):
        """Shared by func and region tasks: read disassembly pages and xrefs."""
        out, calls, lits, mnemonics, stacks, hashes = [], {}, {}, [], {}, {}
        tables, indirect, virtual, unnamed = {}, [], [], {}
        header = None
        for r in recs:
            if r["tool"] != "disasm.range":
                continue
            for line in r["text"].splitlines():
                h = HEADER_RE.match(line)
                if h and header is None:
                    header = (r["ev_id"], line, h[1], h[2], h[3], h[4])
                m = LINE_RE.match(line)
                if not m:
                    continue
                addr, insn, note = m[1], m[2], m[3] or ""
                mnemonics.append("nop" if "(padding)" in note else (insn.split()[0] if insn else ""))
                quote = f"{addr}: {insn}"
                tm = TABLE_RE.search(note)
                through_table = bool(tm) and insn.startswith("call") and "[" in insn
                for n in NAME_RE.findall(note):
                    if insn.startswith("call") and not through_table:
                        calls.setdefault(n, (r["ev_id"], quote, addr))
                if re.match(r"^call (?:0x[0-9a-f]+|\d+)$", insn) and not NAME_RE.search(note):
                    unnamed.setdefault(insn.split()[-1], (r["ev_id"], quote, addr))  # a stub, an ifunc PLT slot
                for alg, api in APIHASH_RE.findall(note):
                    hashes.setdefault(api, (r["ev_id"], quote, addr, alg))
                for st in STACK_RE.findall(note):  # built in the frame, not referenced from data (Q3)
                    stacks.setdefault(st, (r["ev_id"], quote, addr))
                for lit in LIT_RE.findall(STACK_RE.sub("", note)):
                    lits.setdefault(lit, (r["ev_id"], quote, addr))
                if tm:
                    tables.setdefault(addr, (r["ev_id"], quote, tm[1].split(", ")))
                vm = VIRTUAL_RE.search(note)
                if vm:
                    virtual.append((r["ev_id"], quote, addr, vm[1], vm[2].split(", ")))
                    continue
                # an indirect tail call (`jmp [rcx+rax*8]`, clang -O1) dispatches like a call
                ijmp = bool(re.match(r"(?:notrack )?jmp (?:(?:qword|dword) ptr )?(?:\[|[a-z]\w*$)", insn))
                if through_table or ((insn.startswith("call") or ijmp) and not NAME_RE.search(note)
                                     and not CALL_TARGET_RE.match(insn)):
                    indirect.append((r["ev_id"], quote, addr))
        if header is None:
            return out, header, mnemonics
        ev, hline, what, name, lo, hi = header
        disp = _fmt_name(name) if what == "function" else name
        if what == "function":
            out.append(_claim(f"Function {disp} occupies [{lo}, {hi}).", "data", [_cite(ev, hline)]))
            items = list(calls.items())
            per = 1 if len(items) <= 6 else 3  # many callees: group them so the whole call graph fits
            for k in range(0, len(items), per):
                group = items[k:k + per]
                parts = [f"{_fmt_name(c)} at {a}" for c, (_, _, a) in group]
                text = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]
                cites = [x for c, (cev, q, a) in group for x in (_cite(cev, q, a), _cite(cev, f"<{c}>"))]
                out.append(_claim(f"{disp} calls {text}.", "relation", cites))
            pairs = []  # each table with the first indirect call at or after the load
            for ta, (tev, tq, names) in tables.items():
                nxt = next((c for c in indirect if int(c[2], 16) >= int(ta, 16)), None)
                if nxt and all(p[1] is not nxt for p in pairs):
                    pairs.append(((ta, tev, tq, names), nxt))
            for (ta, tev, tq, names), (iev, iq, ia) in pairs[:2]:
                listed = ", ".join(_fmt_name(n) for n in names)
                how = "calls through it" if ta == ia else f"makes an indirect call at {ia}"
                out.append(_claim(f"{disp} uses a table of function pointers ({listed}) at {ta} and {how}, "
                                  "so it probably calls one of them.",
                                  "hypothesis", [_cite(tev, tq, ta)] + ([] if ta == ia else [_cite(iev, iq, ia)]),
                                  "medium"))
            by_slot = {}
            for v in virtual:
                by_slot.setdefault(v[3], v)
            for vev, vq, va, slot, names in list(by_slot.values())[:3]:
                listed = ", ".join(_fmt_name(n) for n in names)
                out.append(_claim(f"{disp} makes a virtual call through vtable slot {slot} at {va}; the vtables "
                                  f"in this binary put {listed} in that slot, so it probably calls one of them.",
                                  "hypothesis", [_cite(vev, vq, va)], "medium"))
            for target, (uev, uq, ua) in list(unnamed.items())[:4]:
                out.append(_claim(f"{disp} calls code at {target} at {ua}.", "relation", [_cite(uev, uq, ua)]))
            if not calls and not unnamed:  # "no direct calls" must agree with rule 7 (review R4)
                out.append(_claim(f"{disp} makes no direct calls in [{lo}, {hi}).", "behavior",
                                  [_cite(ev, hline)], "medium"))
            for api, (hev, q, a, alg) in list(hashes.items())[:8]:
                out.append(_claim(f"{disp} uses the {alg} hash of {api} as a constant at {a}, so it probably "
                                  f"looks {api} up by hash at run time instead of importing it.", "hypothesis",
                                  [_cite(hev, q, a), _cite(hev, f"{{api hash {alg}: {api}}}")], "medium"))
            for st, (sev, q, a) in list(stacks.items())[:6]:
                out.append(_claim(f'{disp} builds the string "{st}" in its stack frame, one store at a time '
                                  f"(the last store is at {a}), so the text is not in the file's strings.", "data",
                                  [_cite(sev, q, a), _cite(sev, f'{{stack string "{st}"}}')]))
            for lit, (lev, q, a) in list(lits.items())[:6]:
                # a short or blank string is too short a quote to find its line: the line cite shows it (R4)
                out.append(_claim(f'{disp} references the string "{lit}" at {a}.', "data",
                                  [_cite(lev, q, a)] + ([_cite(lev, f'"{lit}"')] if len(lit.strip()) >= 10 else [])))
            for r in recs:
                if r["tool"] == "xrefs.to":
                    for line in r["text"].splitlines()[1:4]:  # callers state their own calls; a few suffice
                        m = re.match(r"^(0x[0-9a-f]+): (.*) \(in (.+)\)$", line)
                        if m:
                            out.append(_claim(f"{disp} is referenced from {m[1]} in {_fmt_name(m[3])}.",
                                              "relation", [_cite(r["ev_id"], line)]))
                    for line in r["text"].splitlines():  # its address stored in data: called through a pointer
                        m = re.match(r"^\[(0x[0-9a-f]+)\] holds a pointer to (0x[0-9a-f]+) \(in (\S+)\)", line)
                        if m:
                            out.append(_claim(f"The address of {disp} is stored at {m[1]} in {m[3]}, so it can be "
                                              f"called through a pointer.", "relation", [_cite(r["ev_id"], line)]))
                            break
        return out, header, mnemonics

    def _chunk(self, task, recs):
        """One part of a long function (chunks.py): the same rules as for a whole function."""
        return self._func(task, recs)

    def _func(self, task, recs):
        out, header, _ = self._code_claims(task, recs)
        if header is None and task["payload"].get("chunks"):  # read in parts: carry the parts' notes up
            return out + self._from_parts(task, recs)
        if header is None:
            return out
        disp = _fmt_name(header[3])
        for r, line, m in self._sig_lines(recs):
            cites = [_cite(r["ev_id"], line)]
            for d in recs:  # the instruction that references the table, if any
                if d["tool"] == "disasm.range":
                    ref = next((ln for ln in d["text"].splitlines() if f"<sig:{m[1]}>" in ln), None)
                    if ref:
                        cites.append(_cite(d["ev_id"], ref.split("  ;")[0], ref.split(":")[0]))
                        break
            else:  # the constant sits inside the function's own code: cite the function header
                cites.append(_cite(header[0], header[1]))
            out.insert(1, _claim(f"{disp} uses the {m[3]} ({m[1]}) at {m[4]}.", "identity", cites, "medium"))
        out[1:1] = _guard(self._runtime, header, disp, recs)
        for r in recs:  # a function the knowledge base knows, both views agreeing (kb.py)
            if r["tool"] == "kb.match":
                line = r["text"].splitlines()[1]
                m = re.match(r"match (.+?)(?: from (.+?))? code=([\d.]+) profile=([\d.]+) source=(\w+)$", line)
                if m:
                    what = f"`{m[1]}`" + (f" from {m[2]}" if m[2] else "") if m[5] == "symbols" else m[1]
                    if m[5] == "analyst":  # a name the analyst gave a matching function (feedback.py)
                        what = f"`{m[1]}`, the name the analyst gave a matching function,"
                    out.insert(1, _claim(f"{disp} matches {what} in the knowledge base (code {m[3]}, profile "
                                         f"{m[4]}).", "identity", [_cite(r["ev_id"], line)], "medium"))
        out += _guard(self._branches, disp, recs)  # after calls and strings, so a cap never drops the call graph
        out += _guard(self._fields, disp, recs, arg_regs=self._arg_regs)
        out += _guard(self._anti, disp, recs, GO_STD.match(header[3] or "") is not None, self._windows)
        out += _guard(self._keys, disp, recs)
        out += _guard(self._decrypted, disp, recs)
        return out

    @staticmethod
    def _decrypted(disp, recs):
        """A decryption the rules tried that came out as text (crypto.try, Q4)."""
        out = []
        page = next((d for d in recs if d["tool"] == "disasm.range"), None)  # names the function
        own = [_cite(page["ev_id"], page["text"].splitlines()[0])] if page else []
        for r in recs:
            if r["tool"] != "crypto.try":
                continue
            lines = r["text"].splitlines()
            head = lines[0]
            m = re.match(r"^; ([\w-]+) key (0x[0-9a-f]+) \((\d+) bytes, (\w+)\) data (0x[0-9a-f]+) \((\d+) bytes\)", head)
            text = next((ln for ln in lines if ln.startswith("output text: ")), None)
            if not m or text is None:
                continue
            shown = LIT_RE.search(text)
            snippet = shown[1][:60].rstrip("\\") if shown else ""
            out.append(_claim(f"Decrypting the {m[6]} bytes at {m[5]} with {m[1]}, using the {m[3]} bytes at {m[2]}, "
                              f'gives readable text ("{snippet}"), so {disp} probably decrypts data stored at {m[5]}.',
                              "hypothesis", [_cite(r["ev_id"], head), _cite(r["ev_id"], text[:200])] + own, "medium"))
        return out

    @staticmethod
    def _keys(disp, recs):
        """Key-material candidates: cite the bytes and the instruction that loads them."""
        out = []
        sig = next(((d["ev_id"], ln) for d in recs if d["tool"] == "sig.match"
                    for ln in d["text"].splitlines()[1:] if "crypto" in ln.lower() or "<sig:" in ln), None)
        for r in recs:
            if r["tool"] != "crypto.keys":
                continue
            for line in r["text"].splitlines()[1:-1][:4]:
                m = re.match(r"^(0x[0-9a-f]+) in (\S+): loaded at (0x[0-9a-f]+) .*entropy ([\d.]+) bits/byte", line)
                if not m:
                    continue
                load = next(((d["ev_id"], ln) for d in recs if d["tool"] == "disasm.range"
                             for ln in d["text"].splitlines() if ln.startswith(m[3] + ":")), None)
                if load is None:
                    continue
                cites = [_cite(r["ev_id"], line), _cite(load[0], load[1].split("  ;")[0], m[3])]
                if sig:  # the constants that make it a cipher are cited, not only named (rule 8, review A3)
                    out.append(_claim(f"{disp} loads data at {m[1]} in {m[2]} at {m[3]} (entropy {m[4]} bits per byte "
                                      "over 32 bytes); next to the cipher constants it uses, this is a key material "
                                      "candidate or ciphertext, in file byte order.", "hypothesis",
                                      cites + [_cite(*sig)], "low"))
                else:  # gathered for an RC4-like loop shape, which no record states: no cipher word
                    out.append(_claim(f"{disp} loads data at {m[1]} in {m[2]} at {m[3]} (entropy {m[4]} bits per byte "
                                      "over 32 bytes); this is a key material candidate, in file byte order.",
                                      "hypothesis", cites, "low"))
        return out

    @staticmethod
    def _anti(disp, recs, toolchain: bool = False, windows: bool = True):
        """Environment checks (timing, locale, VM, debugger) and decode loops with a breakpoint suggestion.
        In the Go runtime and standard library, two clock reads are the runtime keeping time: still
        stated (a name can be forged), but not called a timing check."""
        out = []
        for cat, text, cites in anti.checks(recs, windows=windows):
            if toolchain and cat in ("timing", "timing_api"):
                out.append(_claim(f"{disp} {text}; in the Go standard library this is ordinary timekeeping.",
                                  "hypothesis", [_cite(ev, q, a) for ev, q, a in cites], "low"))
                continue
            out.append(_claim(f"{disp} {text}; this looks like {anti.HEADLINE[cat]}.", "hypothesis",
                              [_cite(ev, q, a) for ev, q, a in cites], anti.CONFIDENCE.get(cat, "medium")))
        for text, cites, _after in anti.decrypt_loops(recs):
            out.append(_claim(f"{disp} {text}.", "hypothesis", [_cite(ev, q, a) for ev, q, a in cites], "low"))
        head = next(([_cite(d["ev_id"], d["text"].splitlines()[0])] for d in recs
                     if d["tool"] == "disasm.range" and HEADER_RE.match(d["text"])), [])  # names the function
        for r in recs:  # what the decode loop wrote, when the user let maid emulate it
            if r["tool"] != "decode.emulate":
                continue
            runs = {}
            for line in r["text"].splitlines():
                if m := re.match(r"run (\d+): (.+?), from (0x[0-9a-f]+) to (0x[0-9a-f]+): reached ", line):
                    runs[m[1]] = (line, m[2])
                elif (m := re.match(r'run (\d+) wrote (0x[0-9a-f]+)-0x[0-9a-f]+ \((\d+) bytes\) (.+?): (?:UTF-8 )?"(.*)"$',
                                    line)) \
                        and m[1] in runs and not injection(m[5]):
                    run_line, why = runs[m[1]]
                    out.append(_claim(f'Emulated from the {why}, {disp} writes the text "{m[5][:120]}" ({m[3]} bytes) '
                                      f"to {m[2]} {m[4]}: this is what its decode loop produces.", "data",
                                      [_cite(r["ev_id"], run_line), _cite(r["ev_id"], line)] + head, "medium"))
        return out

    @staticmethod
    def _fields(disp, recs, limit: int = 2, arg_regs=SYSV_ARGS):
        """Structure fields: offsets read and written through a pointer argument.

        x86-64 argument registers, and i386 stack arguments once loaded into a register, are
        followed through plain copies along the straight-line start of the function, up to the
        first unconditional jump or return, and forgotten when written or after a call.
        """
        clobbered = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
        alias = {r: r for r in arg_regs}
        seen: dict[str, dict[int, tuple[set, str, str, str]]] = {}
        delta, frame = 0, None  # bytes pushed since entry; delta when ebp was set from esp
        prev = ""
        slots: dict[str, str] = {}  # -O0 spills: [rbp-0x18] -> what the argument register held
        passes: list[tuple[str, str, str, str, str, str]] = []  # (arg, callee reg, callee, ev, line, addr)
        wide = any(re.search(r"\br(?:[abcd]x|[sd]i|[sb]p|\d+)\b", r["text"]) for r in recs
                   if r["tool"] == "disasm.range")  # x86-64: arguments travel in registers
        for r in recs:
            if r["tool"] != "disasm.range":
                continue
            for line in r["text"].splitlines():
                m = LINE_RE.match(line)
                if not m:
                    continue
                addr, insn = m[1], m[2]
                op, _, rest = insn.partition(" ")
                if op in ("ret", "jmp", "ud2", "hlt") or op.startswith("int"):
                    return _fields_out(disp, seen, limit, passes)
                ops = [x.strip() for x in rest.split(",")] if rest else []
                for k, o in enumerate(ops):
                    fm = re.search(r"\[(r[a-z0-9]+|e[a-z]{2})(?:\+(0x[0-9a-f]+|\d+))?\]", o)
                    base = _REG32.get(fm[1], fm[1]) if fm else None
                    if fm and base in alias and "*" not in o and op not in ("lea", "nop"):
                        off = int(fm[2], 0) if fm[2] else 0
                        write = k == 0 and op not in ("cmp", "test", "push", "ucomisd", "comisd", "bt")
                        rw = seen.setdefault(alias[base], {}).setdefault(off, (set(), r["ev_id"], f"{addr}: {insn}", addr))
                        rw[0].add("writes" if write else "reads")
                        if write and op not in ("mov", "movss", "movsd", "movaps", "movups", "movdqa", "movdqu",
                                                "stosb", "stosd", "stosq") and not op.startswith("set"):
                            rw[0].add("reads")  # add [m], 1 reads the field first
                after_call, prev = prev == "call", op
                if op == "call":
                    cm = re.match(r"<([^<>]+)>", m[3] or "")  # the callee's name leads the notes
                    callee = cm[1] if cm else ""
                    if wide and callee and "@" not in callee and " " not in callee and "+" not in callee:
                        for reg in arg_regs:  # an argument handed on unchanged: caller and callee share its type
                            a = alias.get(reg)  # skip a register merely left alone and never used
                            if a in arg_regs and (a != reg or a in seen) and len(passes) < 4:
                                passes.append((alias[reg], reg, callee, r["ev_id"], f"{addr}: {insn}", addr))
                    for c in clobbered:
                        alias.pop(c, None)
                    continue
                dst = ops[0] if ops else ""
                if op == "pop" and after_call:
                    pass  # call next; pop R: the pop takes back what the call pushed
                elif op in ("push", "pop") and ops:  # i386 stack bookkeeping, so [esp+X] can be read
                    delta += (4 if dst in _REG32 or dst.startswith(("dword", "0x")) or dst.isdigit() else 8) * \
                        (1 if op == "push" else -1)
                elif op in ("sub", "add") and dst == "esp" and len(ops) > 1 and re.fullmatch(r"0x[0-9a-f]+|\d+", ops[1]):
                    delta += int(ops[1], 0) * (1 if op == "sub" else -1)
                    continue
                elif op == "lea" and dst == "esp" and len(ops) > 1:
                    lm = re.fullmatch(r"\[esp([+-])(0x[0-9a-f]+|\d+)\]", ops[1])
                    if lm:
                        delta += int(lm[2], 0) * (1 if lm[1] == "-" else -1)
                        continue
                if op == "mov" and len(ops) > 1 and re.fullmatch(r"(?:qword ptr )?\[rbp-(0x[0-9a-f]+|\d+)\]", dst):
                    key = dst.split("[")[1]
                    if ops[1] in alias and ops[1] in _REG64:
                        slots[key] = alias[ops[1]]
                    else:
                        slots.pop(key, None)
                    continue
                lm = re.fullmatch(r"(?:qword ptr )?\[(rbp-(?:0x[0-9a-f]+|\d+))\]", ops[1]) \
                    if op == "mov" and dst in _REG64 and len(ops) > 1 else None
                if lm and lm[1] + "]" in slots:
                    alias[dst] = slots[lm[1] + "]"]
                    continue
                elif op == "mov" and ops == ["ebp", "esp"]:
                    frame = delta
                    continue
                sm = re.fullmatch(r"(?:dword ptr )?\[(esp|ebp)\+(0x[0-9a-f]+|\d+)\]", ops[1]) \
                    if op == "mov" and dst in _REG32 and len(ops) > 1 else None
                if sm and (sm[1] == "esp" or frame is not None):
                    rel = int(sm[2], 0) - (delta if sm[1] == "esp" else frame) - 4
                    if rel >= 0 and rel % 4 == 0:
                        alias[_REG32[dst]] = f"stack argument {rel // 4 + 1}"
                        continue
                if dst in _REG64 or dst in _REG32:
                    full = _REG32.get(dst, dst)
                    if op in ("cmp", "test", "push"):
                        continue
                    src = ops[1] if len(ops) > 1 else ""
                    if op == "mov" and _REG32.get(src, src) in alias and (dst in _REG64) == (src in _REG64):
                        alias[full] = alias[_REG32.get(src, src)]
                    else:
                        alias.pop(full, None)
        return _fields_out(disp, seen, limit, passes)

    @staticmethod
    def _branches(disp, recs, limit: int = 4):
        """Branch logic read from cfg.view: which condition leads to which call or return."""
        out = []
        for r in recs:
            if r["tool"] != "cfg.view":
                continue
            first: dict[str, str] = {}  # block -> first call / return line in it
            block = None
            for line in r["text"].splitlines():
                h = re.match(r"^; (B\d+) at ", line)
                if h:
                    block = h[1]
                elif block and block not in first and re.match(r"^0x[0-9a-f]+: (call |return)", line):
                    first[block] = line
            for line in r["text"].splitlines():
                sw = re.match(r"^(0x[0-9a-f]+): switch through the table at (0x[0-9a-f]+) \((\d+) cases\)", line)
                if sw and len(out) < limit:
                    targets = len(set(re.findall(r"-> \S+ at (0x[0-9a-f]+)", line)))
                    out.append(_claim(f"{disp} dispatches a switch at {sw[1]} through the table at {sw[2]}: "
                                      f"{sw[3]} cases, {targets} distinct targets.", "behavior",
                                      [_cite(r["ev_id"], line.split(":", 1)[0] + ": switch through the table at "
                                             + sw[2], sw[1])]))
                    continue
                m = re.match(r"^(0x[0-9a-f]+): if \((.+)\) goto (B\d+) at (0x[0-9a-f]+) else (B\d+) at (0x[0-9a-f]+)$",
                             line)
                if not m or len(out) >= limit:
                    continue
                parts, cites = [], [_cite(r["ev_id"], line, m[1])]
                for b, a, lead in ((m[3], m[4], f"when {m[2]} it goes to {m[4]}"),
                                   (m[5], m[6], f"otherwise to {m[6]}" if first.get(m[3])
                                    else f"when not ({m[2]}) it goes to {m[6]}")):
                    ev = first.get(b)
                    if ev:
                        what = ev.split(": ", 1)[1]
                        what = "returns" if what == "return" else what.replace("call ", "calls ", 1)
                        parts.append(f"{lead}, which {what}")
                        cites.append(_cite(r["ev_id"], ev, ev.split(":")[0]))
                if parts:
                    out.append(_claim(f"In {disp}, " + "; ".join(parts) + ".", "behavior", cites))
        return out

    @staticmethod
    def _runtime(header, disp, recs):
        """Start-up stubs named by what they reference; _start also tells us which function is main."""
        size = int(header[5], 16) - int(header[4], 16)
        pages = [d for d in recs if d["tool"] == "disasm.range" and header[1] in d["text"]]
        text = "\n".join(d["text"] for d in pages)
        hit = runtime.match(text, size)
        if not hit:
            return []
        name, desc, line = hit
        if name == "frame_dummy" and not any(".init_array" in r["text"] for r in recs if r["tool"] == "xrefs.to"):
            return []  # one jump is also any tail-call thunk; frame_dummy is the one .init_array points to
        ev = next(d["ev_id"] for d in pages if line in d["text"])
        addr = line.split(":")[0]
        note = line.split("  ; ", 1)[1:]  # a stub known by its shape (_fini, frame_dummy) has a line with no note:
        out = [_claim(f"{disp} is probably the runtime stub {name}: {desc}.", "hypothesis",  # indexing it raised,
                      [_cite(ev, line.split("  ;")[0], addr)] + [_cite(ev, n) for n in note], "medium")]  # and the stub was unnamed
        main = runtime.main_from_start(text) if name == "_start" else None
        if main:
            fn, mline = main
            mev = next(d["ev_id"] for d in pages if mline in d["text"])
            out.append(_claim(f"{_fmt_name(fn)} is probably main: {disp} passes it to __libc_start_main.",
                              "hypothesis", [_cite(mev, mline.split("  ;")[0], mline.split(":")[0]),
                                             _cite(ev, line.split("  ;")[0], addr)], "medium"))
        return out

    def _flow(self, task, recs):
        """Each hop of a traced flow, cited by its own lines, then the chain when it ends in a sink."""
        tr = next((r for r in recs if r["tool"] == "flow.trace"), None)
        if tr is None:
            return []
        pages = [r for r in recs if r["tool"] == "disasm.range"]

        def cite(a):
            for d in pages:
                for ln in d["text"].splitlines():
                    if ln.startswith(f"{a:#x}:"):
                        return _cite(d["ev_id"], ln.split("  ;")[0] if "<" not in ln else ln, f"{a:#x}")
            return None

        out, chain = [], []
        src_cite, src = None, None
        for h in tr["result"] or []:
            cites = [c for c in (cite(a) for a in h["lines"]) if c]
            if not cites:
                continue
            f = _fmt_name(h["func"])
            if h["kind"] == "source":
                src_cite = cites[0]
                src = next((t for t in [h["text"].split(" at ")[0]]), "the source")
                out.append(_claim(f"In {f}, {h['text']}.", "relation", cites, "medium"))
            elif h["kind"] == "pass":
                g = _fmt_name(h["target"])
                chain.append(g)
                out.append(_claim(f"In {f}, the input from {src} is handed to {g} at {h['addr']:#x} as {h['reg']}.",
                                  "hypothesis", cites + ([src_cite] if src_cite else []), "medium"))
            elif h["kind"] == "sink":
                what = h["text"].split(": it ", 1)[-1]
                out.append(_claim(f"In {f}, input from {src} reaches {h['target']} at {h['addr']:#x} as {h['reg']}: "
                                  f"it {what}.", "hypothesis", cites + ([src_cite] if src_cite else []), "medium"))
        return out

    def _vm(self, task, recs):
        """The interpreter's shape, then which opcodes each handler serves and how it moves the bytecode pointer."""
        r = next((x for x in recs if x["tool"] == "vm.handlers"), None)
        if r is None:
            return []
        lines = r["text"].splitlines()
        res = r["result"]
        head = lines[0]
        m = re.match(r"^; interpreter in (\S+): fetch (0x[0-9a-f]+): (.*?); dispatch (0x[0-9a-f]+) through the table "
                     r"at (0x[0-9a-f]+), (\d+) cases", head)
        if not m:
            return []
        f = _fmt_name(m[1])
        out = [_claim(f"{f} looks like a bytecode interpreter or a byte-driven parser: at {m[2]} it fetches a byte through {res['pc']}, "
                      f"dispatches on it at {m[4]} through the table at {m[5]} ({m[6]} cases), and loops back.",
                      "hypothesis", [_cite(r["ev_id"], head)], "medium")]
        for line in lines[1:8]:
            h = re.match(r"^opcode (.+?) -> (0x[0-9a-f]+): (.*)$", line)
            if not h:
                continue
            step = re.search(rf"\b(?:add|lea) {res['pc']}, (?:\[{res['pc']}\+)?(0x[0-9a-f]+|\d+)", h[3])
            what = f"; it advances {res['pc']} by {step[1]}" if step else ""
            out.append(_claim(f"Opcode {h[1].split(',')[0]} of {f} is handled at {h[2]}{what}.", "relation",
                              [_cite(r["ev_id"], line), _cite(r["ev_id"], head)], "high"))
        return out

    def _region(self, task, recs):
        out, header, mnemonics = self._code_claims(task, recs)
        if header is None:
            return out
        ev, hline, _, name, lo, hi = header
        pad = {"nop", "int3"}
        zero = all(m == "add" for m in mnemonics) and mnemonics  # 00 00 decodes as add [rax], al
        if mnemonics and all(m in pad for m in mnemonics):
            out.append(_claim(f"Region [{lo}, {hi}) is alignment padding (nop/int3 only).", "data",
                              [_cite(ev, hline)]))
        elif zero:
            out.append(_claim(f"Region [{lo}, {hi}) is zero-filled.", "data", [_cite(ev, hline)], "medium"))
        else:
            stubs = []
            for r in recs:
                if r["tool"] != "disasm.range":
                    continue
                for line in r["text"].splitlines():
                    m = LINE_RE.match(line)
                    if m and m[2].split()[0] in ("jmp", "bnd") and m[3] and any(k in m[3] for k in ("@got>", "@iat>")):
                        got = NAME_RE.findall(m[3])[0]
                        stubs.append(_claim(f"The jump at {m[1]} is an import stub through {got}.", "relation",
                                            [_cite(r["ev_id"], f"{m[1]}: {m[2]}", m[1]),
                                             _cite(r["ev_id"], f"<{got}>")]))
            if stubs:
                out += stubs
            else:
                out.append(_claim(f"Region [{lo}, {hi}) holds {len(mnemonics)} instructions that no discovered "
                                  "call or pointer reaches.", "hypothesis", [_cite(ev, hline)], "low"))
        return out

    def _special(self, task, recs):
        """Each domain note restated under the domain's label, citing the note: the specialist's
        inventory. Putting the pieces together is the model's part."""
        domain = task["payload"]["domain"]
        label = specialists.DOMAINS[domain].label
        out = []
        for r in recs:
            if r["tool"] != "note.write" or not specialists.matches(domain, r["text"]):
                continue
            text = r["text"].split(" [kind=")[0]
            kind = r["text"].rsplit("[kind=", 1)[-1].split(";")[0] if "[kind=" in r["text"] else "relation"
            out.append(_claim(f"{label}: {text}", kind if kind in ("identity", "behavior", "relation", "data")
                              else "hypothesis", [_cite(r["ev_id"], text)], "medium"))
            if len(out) >= MAX_CLAIMS:
                break
        return out

    def _from_parts(self, task, recs):
        """A function read in parts (chunks.py): what its parts call, and their notable notes, each
        claim quoting the part's note it restates."""
        name = f"sub_{task['lo']:x}"  # as the parts' notes name it
        notes = [r for r in recs if r["tool"] == "note.write"]
        out = []
        calls = [(r, m) for r in notes if (m := re.match(r"^\S+ part \d+/\d+ calls (\S+) at", r["text"]))]
        if calls:
            first: dict[str, tuple] = {}
            for r, m in calls:  # one note per callee, so the claim names each distinct callee it cites
                first.setdefault(m[1], (r, m))
            picked = list(first.values())[:4]
            callees = ", ".join(dict.fromkeys(m[1] for _, m in picked))
            out.append(_claim(f"{name} calls {callees}.", "relation",
                              [_cite(r["ev_id"], r["text"].split(" [kind=")[0]) for r, _ in picked]))
        for r in notes:
            if len(out) >= MAX_CLAIMS or not bottomup.salient(r["text"]) or any(r is c for c, _ in calls):
                continue
            text = r["text"].split(" [kind=")[0]
            out.append(_claim(f"In {name}: {text}", "behavior", [_cite(r["ev_id"], text)], "medium"))
        if not out and notes:
            text = notes[0]["text"].split(" [kind=")[0]
            out.append(_claim(f"{name} holds code summarised as: {text}", "data", [_cite(notes[0]["ev_id"], text)],
                              "low"))
        return out

    def _module(self, task, recs):
        """Carry the members' findings upward, and say how the module is wired: which member calls
        what. Each claim quotes the note it restates, so the chain back to the code stays intact."""
        name = task["payload"].get("name") or "module"
        notes = [r for r in recs if r["tool"] == "note.write"]
        out = []
        by_fn: dict[str, list[dict]] = {}
        for r in notes:
            m = re.match(r"^(\S+) calls (\S+) at", r["text"])
            if m:
                by_fn.setdefault(m[1], []).append(r)
        for fn, ns in sorted(by_fn.items(), key=lambda kv: -len(kv[1]))[:4]:
            ns = ns[:4]
            callees = list(dict.fromkeys(re.match(r"^\S+ calls (\S+) at", n["text"])[1] for n in ns))
            out.append(_claim(f"In {name}, {fn} calls {', '.join(callees)}.", "relation",
                              [_cite(n["ev_id"], n["text"].split(" [kind=")[0]) for n in ns]))
        for r in notes:
            if len(out) >= MAX_CLAIMS or not bottomup.salient(r["text"]):
                continue
            text = r["text"].split(" [kind=")[0]
            said = text if text.startswith("In mod") else f"In {name}: {text}"
            kind = "identity" if "[kind=identity" in r["text"] else "behavior"
            out.append(_claim(said, kind, [_cite(r["ev_id"], text)], "medium"))
        if not out and notes:  # nothing notable: one traceable line, so the module is accounted for
            text = notes[0]["text"].split(" [kind=")[0]
            out.append(_claim(f"{name} holds code summarised as: {text}", "data", [_cite(notes[0]["ev_id"], text)],
                              "low"))
        return out

    def _rollup(self, task, recs):
        by_fn: dict[str, list[dict]] = {}
        for r in recs:
            if r["tool"] != "note.write":
                continue
            m = re.match(r"^(\S+) calls (\S+) at", r["text"])
            if m:
                by_fn.setdefault(m[1], []).append(r)
        out = []
        for fn, notes in list(by_fn.items())[:MAX_CLAIMS]:
            notes = notes[:4]
            callees = [re.match(r"^\S+ calls (\S+) at", n["text"])[1] for n in notes]
            out.append(_claim(f"Call graph: {fn} calls {', '.join(callees)}.", "relation",
                              [_cite(n["ev_id"], n["text"].split(" [kind=")[0]) for n in notes]))
        # Identities and behaviours are the headline findings; keep them even with no call graph.
        notes = [r for r in recs if r["tool"] == "note.write"]
        ranked = [r for r in notes if "[kind=identity" in r["text"]] + [
            r for r in notes if "[kind=behavior" in r["text"] and "makes no direct calls" not in r["text"]]
        for r in ranked[: max(0, MAX_CLAIMS - len(out))]:
            text = r["text"].split(" [kind=")[0]
            out.append(_claim(f"Finding: {text}", "behavior", [_cite(r["ev_id"], text)], "medium"))
        if not out and notes:  # nothing notable: still leave one traceable summary line
            text = notes[0]["text"].split(" [kind=")[0]
            out.append(_claim(f"Finding: {text}", "data", [_cite(notes[0]["ev_id"], text)], "low"))
        return out


_REG64 = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
          "r15"}
_REG32 = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi", "edi": "rdi", "ebp": "rbp",
          **{f"r{i}d": f"r{i}" for i in range(8, 16)}}


def _off(o: int) -> str:
    """The offset as the disassembler writes it ([rdi], [rdi+8], [rdi+0x10]), so it can be cited."""
    return f"{o:#x}" if o >= 10 else str(o)


def _fields_out(disp, seen, limit, passes=()):
    out = []
    for arg, reg, callee, ev, line, addr in passes:
        out.append(_claim(f"{disp} calls {_fmt_name(callee)} at {addr} with its {arg} in {reg}.",
                          "hypothesis", [_cite(ev, line, addr)], "medium"))
    for reg, offs in list(seen.items())[:limit]:
        if len(offs) < 2:
            continue  # one access says little about a layout
        offs = dict(sorted(offs.items())[:8])  # every offset named is cited
        reads = sorted(o for o, v in offs.items() if "reads" in v[0])
        writes = sorted(o for o, v in offs.items() if "writes" in v[0])
        parts = []
        if reads:
            parts.append("reads offsets " + ", ".join(_off(o) for o in reads))
        if writes:
            parts.append("writes offsets " + ", ".join(_off(o) for o in writes))
        cites = [_cite(v[1], v[2], v[3]) for v in offs.values()]
        who = f"its {reg}" if reg.startswith("stack") else reg
        out.append(_claim(f"{disp} treats {who} as a pointer to a structure or array: it "
                          f"{' and '.join(parts)}.", "hypothesis", cites, "medium"))
    return out

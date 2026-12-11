"""Tool adapters. Each call writes evidence records and returns their IDs.

The model never gets a shell: it can only name one of TOOL_SPECS with arguments that
match the spec, and every argument is checked here before anything runs.
"""

from __future__ import annotations

import json
import re
import time

from . import __version__, apihash, cfg, cipherref, configx, emulate, flow, glosses, golib, payload, stackstr, vm
from . import binary as _binary
from .binary import Binary, entropy, escape
from .evidence import EvidenceStore
from .inventory import exec_bytes, function_at, function_starting, inventory

VERSION = f"maid-{__version__}"
EMULATE_BUDGET = 20.0  # seconds of decode.emulate runs per call: each run has its own caps besides


def _utf8_text(b: bytes) -> bool:
    """Text in a script beyond Latin-1 (a Go string in Cyrillic, say): valid UTF-8, mostly letters."""
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return any(ord(c) > 0x7F for c in t) and sum(c.isprintable() or c in "\n\t" for c in t) >= 0.9 * len(t)
PAGE_INSNS = 64
PAGE_STRINGS = 200
MAX_DATA = 256
MAX_SPAN = 64 * 1024  # bytes one disasm.range or junk.view call may cover (docs/REVIEW.md S5)
MAX_LIB = 400  # functions one lib.view lists (the coordinator makes library tasks no larger)

HEX = {"type": "string", "pattern": "^0x[0-9a-f]{1,16}$"}
TOOL_SPECS: dict[str, dict] = {
    "bin.info": {"type": "object", "properties": {}, "additionalProperties": False},
    "file.layout": {"type": "object", "properties": {}, "additionalProperties": False},
    "imports.list": {"type": "object", "properties": {}, "additionalProperties": False},
    "func.list": {"type": "object", "properties": {}, "additionalProperties": False},
    "junk.view": {
        "type": "object",
        "properties": {"start": HEX, "end": HEX},
        "required": ["start", "end"],
        "additionalProperties": False,
    },
    "lib.view": {
        "type": "object",
        "properties": {"start": HEX, "end": HEX},
        "required": ["start", "end"],
        "additionalProperties": False,
    },
    "strings.find": {
        "type": "object",
        "properties": {"section": {"type": "string", "maxLength": 64}, "page": {"type": "integer", "minimum": 0}},
        "additionalProperties": False,
    },
    "disasm.range": {
        "type": "object",
        "properties": {"start": HEX, "end": HEX},
        "required": ["start", "end"],
        "additionalProperties": False,
    },
    "sig.match": {
        "type": "object",
        "properties": {"start": HEX, "end": HEX},
        "additionalProperties": False,
    },
    "cfg.view": {"type": "object", "properties": {"addr": HEX}, "required": ["addr"], "additionalProperties": False},
    "xrefs.to": {"type": "object", "properties": {"addr": HEX}, "required": ["addr"], "additionalProperties": False},
    "data.read": {
        "type": "object",
        "properties": {"addr": HEX, "size": {"type": "integer", "minimum": 1, "maximum": MAX_DATA}},
        "required": ["addr", "size"],
        "additionalProperties": False,
    },
    "vm.handlers": {"type": "object", "properties": {"addr": HEX}, "required": ["addr"], "additionalProperties": False},
    "flow.trace": {"type": "object", "properties": {"addr": HEX}, "required": ["addr"], "additionalProperties": False},
    "crypto.keys": {
        "type": "object",
        "properties": {"start": HEX, "end": HEX},
        "required": ["start", "end"],
        "additionalProperties": False,
    },
    "crypto.try": {
        "type": "object",
        "properties": {"alg": {"enum": ["xor", "rc4", "tea", "xtea", "aes-ecb", "aes-cbc", "chacha20"]},
                       "key": HEX, "key_len": {"type": "integer", "minimum": 1, "maximum": 64},
                       "data": HEX, "data_len": {"type": "integer", "minimum": 1, "maximum": 4096},
                       "iv": HEX, "order": {"enum": ["le", "be"]}},
        "required": ["alg", "key", "key_len", "data", "data_len"],
        "additionalProperties": False,
    },
    "payload.scan": {"type": "object", "properties": {}, "additionalProperties": False},
    "config.extract": {"type": "object", "properties": {}, "additionalProperties": False},
    # offered only when the user turned emulation on for the run (maid run --emulate)
    "decode.emulate": {"type": "object", "properties": {"addr": HEX}, "required": ["addr"],
                       "additionalProperties": False},
}
USER_GATED = {"decode.emulate": "emulate"}  # tool -> the run setting the user must have turned on


class ToolError(Exception):
    pass


def _hex_arg(args: dict, k: str) -> int:
    v = args.get(k)
    if not isinstance(v, str) or not v.startswith("0x"):
        raise ToolError(f"argument {k!r} must be a hex string like 0x401000")
    try:
        return int(v, 16)
    except ValueError as e:
        raise ToolError(f"argument {k!r} is not valid hex") from e


_LEA_REG = re.compile(r"^lea (\w+), \[")
_VCALL = re.compile(r"^call (?:qword |dword )?(?:ptr )?\[(r[a-z0-9]+|e[a-z]{2})(?: ?\+ ?(0x[0-9a-f]+|\d+))?\]$")

class Tools:
    def __init__(self, binary: Binary, store: EvidenceStore):
        self.b = binary
        self.store = store
        from .db import get_meta
        try:  # set by `maid run --emulate` after the user confirmed it on the terminal, per invocation
            self.emulate = get_meta(store.con, "emulate") == "on"
        except Exception:  # noqa: BLE001 - a store without the meta table (tests, MCP): off
            self.emulate = False
        try:  # `maid run --values on`: computed values as evidence for function tasks (values.py)
            self.values = get_meta(store.con, "values") == "on"
        except Exception:  # noqa: BLE001
            self.values = False
        try:  # `maid run --no-risky --trace-evidence on`: what the trusted program's runs showed (trace.py)
            self.trace_evidence = get_meta(store.con, "trace_evidence") == "on"
        except Exception:  # noqa: BLE001
            self.trace_evidence = False
        self._trace = None
        from .limits import Limits, load
        try:  # the run's size limits (`maid run --limits`, limits.py)
            self.limits = load(store.con)
        except Exception:  # noqa: BLE001 - tools without a store (a call-graph pass): the defaults
            self.limits = Limits()
        self._symex = None

    # ------------------------------------------------------------------ dispatch
    def call(self, name: str, args: dict) -> list[str]:
        if name not in TOOL_SPECS:
            raise ToolError(f"unknown tool {name!r}")
        if not isinstance(args, dict):
            raise ToolError("args must be an object")
        allowed = set(TOOL_SPECS[name].get("properties", {}))
        extra = set(args) - allowed
        if extra:
            raise ToolError(f"unexpected arguments {sorted(extra)}")
        if name == "bin.info":
            return [self.bin_info()]
        if name == "file.layout":
            return [self.file_layout()]
        if name == "imports.list":
            return [self.imports_list()]
        if name == "func.list":
            return [self.func_list()]
        if name in ("junk.view", "disasm.range"):
            start, end = _hex_arg(args, "start"), _hex_arg(args, "end")
            if end - start > MAX_SPAN:  # one call over a 50 MB section would write ~100,000 evidence pages
                raise ToolError(f"span {end - start:#x} is over {MAX_SPAN:#x} bytes: narrow the range")
        if name == "junk.view":
            return [self.junk_view(_hex_arg(args, "start"), _hex_arg(args, "end"))]
        if name == "lib.view":
            return [self.lib_view(_hex_arg(args, "start"), _hex_arg(args, "end"))]
        if name == "strings.find":
            sec = args.get("section")
            page = args.get("page", 0)
            if not isinstance(page, int) or page < 0:
                raise ToolError("page must be a non-negative integer")
            return self.strings_find(sec, page)
        if name == "disasm.range":
            return self.disasm_range(_hex_arg(args, "start"), _hex_arg(args, "end"))
        if name == "cfg.view":
            return [self.cfg_view(_hex_arg(args, "addr"))]
        if name == "sig.match":
            if "start" in args or "end" in args:
                return [self.sig_match(_hex_arg(args, "start"), _hex_arg(args, "end"))]
            return [self.sig_match()]
        if name == "xrefs.to":
            return [self.xrefs_to(_hex_arg(args, "addr"))]
        if name == "data.read":
            size = args.get("size")
            if not isinstance(size, int) or not 1 <= size <= MAX_DATA:
                raise ToolError(f"size must be 1..{MAX_DATA}")
            return [self.data_read(_hex_arg(args, "addr"), size)]
        if name == "vm.handlers":
            return [self.vm_handlers(_hex_arg(args, "addr"))]
        if name == "flow.trace":
            return [self.flow_trace(_hex_arg(args, "addr"))]
        if name == "crypto.keys":
            return [self.crypto_keys(_hex_arg(args, "start"), _hex_arg(args, "end"))]
        if name == "crypto.try":
            for k, hi in (("key_len", 64), ("data_len", 4096)):
                if not isinstance(args.get(k), int) or not 1 <= args[k] <= hi:
                    raise ToolError(f"{k} must be 1..{hi}")
            iv = _hex_arg(args, "iv") if "iv" in args else None
            return [self.crypto_try(str(args.get("alg")), _hex_arg(args, "key"), args["key_len"],
                                    _hex_arg(args, "data"), args["data_len"], iv, args.get("order", "le"))]
        if name == "payload.scan":
            return [self.payload_scan()]
        if name == "config.extract":
            return [self.config_extract()]
        if name == "decode.emulate":
            return [self.decode_emulate(_hex_arg(args, "addr"))]
        raise ToolError(name)  # unreachable

    # ------------------------------------------------------------------ adapters
    def bin_info(self) -> str:
        b = self.b
        lines = [
            f"format: {b.format} {b.arch} ({b.file_type})",
            f"sha256: {b.sha256}",
            f"entry: {b.entry:#x}",
            f"size: {len(b.data)} bytes",
        ]
        secs = []
        for s in b.sections:
            ent = entropy(b.read(s.addr, s.size)) if not s.nobits else 0.0
            lines.append(f"section {s.name} addr={s.addr:#x} size={s.size:#x} flags={s.flags} entropy={ent:.2f}")
            secs.append({"name": s.name, "addr": s.addr, "size": s.size, "flags": s.flags, "entropy": round(ent, 2)})
        result = {"format": b.format, "arch": b.arch, "type": b.file_type, "entry": b.entry,
                  "sections": secs, "notes": list(b.notes)}
        lines += [f"note: {n}" for n in b.notes]  # how the file was read, when that is itself a finding
        go = _go_version(b.data)
        if go:  # Go writes its version into every binary: names the toolchain even when stripped
            lines.append(f"toolchain: Go {go[1]} (build info at file offset {go[0]:#x})")
            result["toolchain"] = f"Go {go[1]}"
        if getattr(b, "go_functions", 0):  # pclntab names: Go runtime and standard library vs the program's own
            lines.append(f"go functions: {b.go_functions} named by the pclntab, {len(b.go_library)} of them "
                         "Go runtime or standard library")
            result["go_functions"], result["go_library"] = b.go_functions, len(b.go_library)
        for m in b.go_modules:
            lines.append(f"go module: {m}")
        return self.store.put("bin.info", VERSION, {}, "\n".join(lines), result)

    def file_layout(self) -> str:
        """Padding runs, content after the padding, the PE overlay and resources, embedded files."""
        b, lay = self.b, self.b.layout
        lines = [f"file: {lay.size} bytes on disk, {len(b.data)} loaded"
                 + (f" (cut at {lay.cut:#x}: the rest is padding and {len(lay.islands)} island(s))"
                    if lay.trimmed else "")]
        result: dict = {"size": lay.size, "loaded": len(b.data), "padding": [], "islands": [], "resources": [],
                        "overlay": None}
        for r in lay.runs[:32]:
            lines.append(f"padding 0x{r.byte:02x}: {r.start:#x}-{r.end:#x} ({r.size} bytes)")
            result["padding"].append({"start": r.start, "end": r.end, "byte": r.byte})
        for off, blob in lay.islands[:32]:
            lines.append(f"island {off:#x} size={len(blob)} entropy={entropy(blob[:1 << 20]):.2f}"
                         f" magic={_magic(blob)}")
            result["islands"].append({"offset": off, "size": len(blob), "magic": _magic(blob)})
        for sec, lo, n, ent in _dense_blobs(b):
            lines.append(f"blob {lo:#x} size={n} entropy={ent:.2f} in {sec}")
            result.setdefault("blobs", []).append({"section": sec, "addr": lo, "size": n})
        for name, n in b.clipped.items():
            lines.append(f"section {name}: {n} bytes past the cut (padding)")
        if b.format.startswith("PE"):
            from .inflate import image_end

            end = image_end(b.data[:1 << 16])
            if end and lay.size > end:
                blob = b.data[end:end + (1 << 20)]
                lines.append(f"overlay {end:#x} size={lay.size - end} entropy={entropy(blob):.2f} magic={_magic(blob)}"
                             " (after the last section's data)")
                if blob and len(b.data) > end:  # one byte value filling most of it: inflated, not data
                    v = max(set(blob[:1 << 16]), key=blob[:1 << 16].count)
                    n = b.data.count(bytes([v]), end)
                    if n * 4 >= (len(b.data) - end) * 3 and n >= 1 << 20:
                        lines.append(f"overlay filler 0x{v:02x}: {n} of {len(b.data) - end} bytes")
                result["overlay"] = {"offset": end, "size": lay.size - end}
            for res in _pe_resources(b.data)[:200]:
                blob = b.data[res["offset"]:res["offset"] + min(res["size"], 1 << 20)]
                cut = " clipped" if res["offset"] + res["size"] > len(b.data) else ""
                res["magic"] = _magic(blob)
                lines.append(f"resource {res['type']}/{res['name']}/{res['lang']} offset={res['offset']:#x} "
                             f"size={res['size']} entropy={entropy(blob):.2f} magic={res['magic']}{cut}")
                result["resources"].append(res)
        return self.store.put("file.layout", VERSION, {}, "\n".join(lines), result)

    def junk_view(self, start: int, end: int) -> str:
        """The functions in [start, end): one line each with its shape, then a summary line."""
        from .junk import shape

        plt = self.b.plt_names()
        funcs = [f for f in inventory(self.b) if f.kind == "func" and start <= f.lo and f.hi <= end]
        if not funcs:
            raise ToolError(f"no functions in [{start:#x}, {end:#x})")
        shapes = [shape(self.b, f, plt) for f in funcs]
        lines = [f"; {len(funcs)} functions in [{start:#x}, {end:#x})"]
        for f, sh in list(zip(funcs, shapes))[:400]:
            lines.append(f"func {f.name} start={f.lo:#x} size={f.hi - f.lo} insns={sh.insns} arith={sh.arith:.2f} "
                         f"big_imm={sh.big_imm:.2f} clean={'yes' if sh.clean else 'no'}")
        if len(funcs) > 400:
            lines.append(f"... {len(funcs) - 400} more")
        inside = {f.lo for f in funcs}
        callers = sorted({owner for f in funcs for owner in self._callers_outside(f.lo, start, end)})
        n = len(funcs)
        lines.append(f"cluster functions={n} start={start:#x} end={end:#x} "
                     f"clean={sum(sh.clean for sh in shapes)} arith={sum(sh.arith for sh in shapes) / n:.2f} "
                     f"big_imm={sum(sh.big_imm for sh in shapes) / n:.2f} "
                     f"distinct_shapes={len({sh.shape for sh in shapes})} callers_outside={len(callers)}")
        for c in callers[:12]:
            lines.append(f"called from outside by {c}")
        result = {"functions": sorted(inside), "callers_outside": callers}
        return self.store.put("junk.view", VERSION, {"start": f"{start:#x}", "end": f"{end:#x}"}, "\n".join(lines),
                              result, start, end)

    def _native_library(self) -> dict[int, str]:
        """The non-Go library functions the coordinator found (libcode.py), from the run's meta."""
        lib = getattr(self, "_native", None)
        if lib is None:
            from .db import get_meta
            try:
                raw = json.loads(get_meta(self.store.con, "library") or "{}")
            except Exception:  # noqa: BLE001 - a store without the meta table (tests, MCP)
                raw = {}
            lib = self._native = {int(a, 16): w for a, w in raw.items()} or dict(getattr(self.b, "library", {}))
        return lib

    def lib_view(self, start: int, end: int) -> str:
        """The toolchain library functions in [start, end). For Go, by the names the pclntab gives
        them: one line per package. Otherwise, by why libcode.py found each one: one line per
        reason (a knowledge-base pack match, a name, the callers). Then one line per function and
        a summary line. Nothing is decoded; at most MAX_LIB functions are listed."""
        if not self.b.go_library:
            return self._native_view(start, end)
        funcs = [f for f in inventory(self.b) if f.kind == "func" and start <= f.lo and f.hi <= end
                 and f.lo in self.b.go_library]
        if not funcs:
            raise ToolError(f"no Go library functions in [{start:#x}, {end:#x})")
        pkgs: dict[str, int] = {}
        for f in funcs:
            p = ("(compiler-generated)" if f.name.startswith(golib.GENERATED)
                 else golib.package(f.name) or "(runtime assembly)")
            pkgs[p] = pkgs.get(p, 0) + 1
        lines = [f"; {len(funcs)} Go runtime and standard-library functions in [{start:#x}, {end:#x}), "
                 "named by the pclntab"]
        for p, n in sorted(pkgs.items(), key=lambda kv: -kv[1]):
            lines.append(f"package {p} functions={n}")
        for f in funcs[:MAX_LIB]:
            lines.append(f"func {f.name} start={f.lo:#x} size={f.hi - f.lo}")
        if len(funcs) > MAX_LIB:
            lines.append(f"... {len(funcs) - MAX_LIB} more")
        callers = sorted({owner for f in funcs for owner in self._callers_outside(f.lo, start, end)
                          if not golib.is_library(owner, self.b.go_modules, bare=True)})
        lines.append(f"library functions={len(funcs)} start={start:#x} end={end:#x} packages={len(pkgs)} "
                     f"source=pclntab callers_outside={len(callers)}")
        for c in callers[:12]:
            lines.append(f"called from the program's own code by {c}")
        result = {"functions": [f.lo for f in funcs], "packages": pkgs, "callers_outside": callers}
        return self.store.put("lib.view", VERSION, {"start": f"{start:#x}", "end": f"{end:#x}"}, "\n".join(lines),
                              result, start, end)

    def _native_view(self, start: int, end: int) -> str:
        lib = self._native_library()
        funcs = [f for f in inventory(self.b) if f.kind == "func" and start <= f.lo and f.hi <= end and f.lo in lib]
        if not funcs:
            raise ToolError(f"no library functions in [{start:#x}, {end:#x})")
        why: dict[str, int] = {}
        for f in funcs:
            why[lib[f.lo]] = why.get(lib[f.lo], 0) + 1
        lines = [f"; {len(funcs)} toolchain library functions in [{start:#x}, {end:#x}), found by maid's library "
                 "recognition (knowledge-base packs, names, callers), not the program's own code"]
        for w, n in sorted(why.items(), key=lambda kv: -kv[1]):
            lines.append(f"source {w} functions={n}")
        for f in funcs[:MAX_LIB]:
            lines.append(f"func {f.name} start={f.lo:#x} size={f.hi - f.lo} why={lib[f.lo].split(':')[0]}")
        if len(funcs) > MAX_LIB:
            lines.append(f"... {len(funcs) - MAX_LIB} more")
        callers = sorted({owner for f in funcs for owner, at in self._callers_outside_at(f.lo, start, end)
                          if at is None or at not in lib})
        lines.append(f"library functions={len(funcs)} start={start:#x} end={end:#x} packages={len(why)} "
                     f"source=libcode callers_outside={len(callers)}")
        for c in callers[:12]:
            lines.append(f"called from the program's own code by {c}")
        result = {"functions": [f.lo for f in funcs], "sources": why, "callers_outside": callers}
        return self.store.put("lib.view", VERSION, {"start": f"{start:#x}", "end": f"{end:#x}"}, "\n".join(lines),
                              result, start, end)

    def _callers_outside_at(self, addr: int, start: int, end: int) -> list[tuple[str, int | None]]:
        out = []
        for ins in self.b.xref_index().get(addr, []):
            if not start <= ins.addr < end:
                f = function_at(self.b, ins.addr)
                out.append((f.name, f.lo) if f else (f"{ins.addr:#x}", None))
        return out

    def _callers_outside(self, addr: int, start: int, end: int) -> list[str]:
        out = []
        for ins in self.b.xref_index().get(addr, []):
            if not start <= ins.addr < end:
                f = function_at(self.b, ins.addr)
                out.append(f.name if f else f"{ins.addr:#x}")
        return out

    def imports_list(self) -> str:
        b = self.b
        plt_by_name = {v: k for k, v in b.plt_names().items()}
        got_by_name: dict[str, int] = {}
        for k, v in b.got_names.items():
            got_by_name.setdefault(v, k)
        rows, lines = [], []
        for name in sorted(b.imports):
            got, plt = got_by_name.get(name), plt_by_name.get(name)
            line = f"import {name}"
            if got is not None:
                line += f" slot={got:#x}"
            if plt is not None:
                line += f" plt={plt:#x}"
            dll = b.import_dlls.get(name)
            if dll:
                line += f" dll={dll}"
            if name in b.delay_imports:
                line += " delay-load"
            lines.append(line)
            rows.append({"name": name, "got": got, "plt": plt, "dll": dll, "delay": name in b.delay_imports})
        for name in sorted(b.exports):
            lines.append(f"export {name}")
        lines.append(f"total imports={len(b.imports)} exports={len(b.exports)}"
                     + (f" imphash={b.imphash}" if b.imphash else ""))
        return self.store.put("imports.list", VERSION, {}, "\n".join(lines),
                              {"imports": rows, "exports": sorted(b.exports)})

    def func_list(self) -> str:
        items = inventory(self.b)
        lines = []
        for it in items:
            if it.kind == "func":
                lines.append(f"func {it.name} start={it.lo:#x} end={it.hi:#x} size={it.hi - it.lo} "
                             f"section={it.section} source={it.source}")
            else:
                lines.append(f"region start={it.lo:#x} end={it.hi:#x} size={it.hi - it.lo} section={it.section} "
                             f"kind={it.source}")
        nf = sum(1 for i in items if i.kind == "func")
        lines.append(f"total functions={nf} regions={len(items) - nf} exec_bytes={exec_bytes(self.b)}")
        for sec, (cut, end) in sorted(self.b.sweep_cut.items()):
            lines.append(f"note: sweep of {sec} stopped at {cut:#x} after {_binary.MAX_SWEEP_INSNS} instructions; "
                         f"{end - cut} bytes to {end:#x} have no callers, call edges or idiom hits")
        lo = min((s.addr for s in self.b.exec_sections), default=None)
        hi = max((s.end for s in self.b.exec_sections), default=None)
        return self.store.put("func.list", VERSION, {}, "\n".join(lines),
                              {"items": [i.as_dict() for i in items], "exec_bytes": exec_bytes(self.b),
                               "sweep_cut": {k: list(v) for k, v in self.b.sweep_cut.items()}}, lo, hi)

    def strings_find(self, section: str | None = None, page: int = 0) -> list[str]:
        strs = [s for s in self.b.strings() if section is None or s[1] == section]
        sections = sorted({s[1] for s in strs})
        ids = []
        for sec in sections:
            rows = [s for s in strs if s[1] == sec]
            chunk = rows[page * PAGE_STRINGS : (page + 1) * PAGE_STRINGS]
            if not chunk:
                continue
            npages = (len(rows) + PAGE_STRINGS - 1) // PAGE_STRINGS
            text = [f"; strings in {sec} page {page + 1}/{npages}"]
            text += [f"{a:#x}: {escape(t)}" for a, _, t in chunk]
            lo, hi = chunk[0][0], chunk[-1][0] + len(chunk[-1][2])
            ids.append(self.store.put("strings.find", VERSION, {"section": sec, "page": page}, "\n".join(text),
                                      [{"addr": a, "text": t} for a, _, t in chunk], lo, hi))
        if not strs and section is None and page == 0:  # no strings at all is itself a finding (packed, encrypted)
            ids.append(self.store.put("strings.find", VERSION, {"section": None, "page": 0},
                                      "; strings: none found", [], None, None))
        return ids

    def disasm_range(self, start: int, end: int, label: str | None = None) -> list[str]:
        if end <= start:
            raise ToolError("end must be greater than start")
        sec = self.b.section_for(start)
        if sec is None or not sec.exec:
            raise ToolError(f"{start:#x} is not in an executable section")
        insns = self.b.decode(start, end)
        if not insns:
            raise ToolError("nothing to disassemble")
        label = label or self._label(start, end)
        pages = [insns[i : i + PAGE_INSNS] for i in range(0, len(insns), PAGE_INSNS)]
        built = stackstr.find(insns)  # text assembled by stores into the stack frame (Q3)
        ids = []

        def extra(k: int) -> str | None:
            notes = [self._virtual_note(insns, k)] + [f'{{stack string "{escape(t)}"}}'
                                                       for t in built.get(insns[k].addr, [])]
            return " ".join(n for n in notes if n) or None

        def args(k: int) -> str | None:  # 32-bit code passes arguments on the stack
            return glosses.call_args(insns, k, self.b.format == "PE32+") if self.b.bitness == 64 else None
        for n, page in enumerate(pages):
            lines = [f"; {label} [{start:#x}, {end:#x}) page {n + 1}/{len(pages)}"]
            lines += [self.render(i, extra(n * PAGE_INSNS + j), args(n * PAGE_INSNS + j)) for j, i in enumerate(page)]
            ids.append(self.store.put(
                "disasm.range", VERSION, {"start": f"{start:#x}", "end": f"{end:#x}", "page": n},
                "\n".join(lines),
                [{"addr": i.addr, "len": i.length, "text": i.text, "flow": i.flow, "target": i.target,
                  "refs": i.refs} for i in page],
                page[0].addr, page[-1].end,
            ))
        return ids

    def cfg_view(self, addr: int) -> str:
        """Basic blocks of the function containing addr, branches written as conditions."""
        f = function_at(self.b, addr)
        if f is None or f.kind != "func":
            raise ToolError(f"{addr:#x} is not inside a known function")

        def strings(ins):
            out = []
            for t in ins.refs:
                s = self.b.string_at(t)
                if s:
                    out.append(escape(s[:80]))
            return out

        lines = cfg.render(self.b, f.lo, f.hi, f"function {f.name}", self.name, strings, self.render)
        if not lines:
            raise ToolError("nothing to analyse")
        return self.store.put("cfg.view", VERSION, {"addr": f"{f.lo:#x}"}, "\n".join(lines),
                              {"blocks": sum(1 for ln in lines if ln.startswith("; B"))}, f.lo, f.hi)

    def values_view(self, addr: int) -> str | None:
        """What symbolic execution computes in the function at addr (values.py): the values its calls
        receive and where they come from, the stack buffers its calls write, what it returns. None
        when nothing was computed (a path-less function, 32-bit code, an executor error)."""
        from . import symex, values
        f = function_at(self.b, addr)
        if f is None or f.kind != "func":
            return None
        try:
            if self._symex is None:
                self._symex = symex.Executor(self.b)
            lines, result = values.render(self.b, f, self._symex)
        except Exception:  # noqa: BLE001 - optional evidence: a bug here costs this record, not the task
            return None
        if not lines:
            return None
        return self.store.put("values.view", VERSION, {"addr": f"{f.lo:#x}"}, "\n".join(lines), result, f.lo, f.hi)

    def trace_view(self, addr: int) -> str | None:
        """What the runs of the user's trusted program showed for the function at addr: calls with their
        arguments and return values, what it called, its effects. None without a trace or a call."""
        import json as _json

        from .db import get_meta
        from .trace import Trace, VERSION as TRACE_VERSION
        f = function_at(self.b, addr)
        if f is None or f.kind != "func":
            return None
        try:
            if self._trace is None:
                raw = get_meta(self.store.con, "trace") or ""
                self._trace = Trace.of(_json.loads(raw)) if raw else False
        except Exception:  # noqa: BLE001 - optional evidence
            self._trace = False
        ft = self._trace.funcs.get(f.lo) if self._trace else None
        if ft is None or not ft.calls:
            return None
        lines = [f"; trace of {f.name} in runs of the program (it was run, confined, because you trusted it): "
                 f"{ft.calls} call(s)" + (" (only the first ones recorded)" if ft.capped else "")]
        shown = 0
        for a, r in ft.args:
            if shown >= 12:
                break
            ret = "did not return" if r is None else f"returned {_u32(r)}"
            lines.append(f"call: rdi={a[0]:#x} rsi={a[1]:#x} rdx={a[2]:#x} -> {ret}")
            shown += 1
        if ft.returns:
            lines.append("return values seen: " + ", ".join(f"{_u32(v)} x{n}" for v, n in ft.returns.most_common(8)))
        outs = sorted({n for n, _ in ft.calls_out})
        if outs:
            lines.append("called while it ran: " + ", ".join(outs[:20]))
        if ft.effects:
            lines.append("effects while it was on the stack: " + ", ".join(sorted(ft.effects)))
        return self.store.put("trace.view", TRACE_VERSION, {"addr": f"{f.lo:#x}"}, "\n".join(lines),
                              {"calls": ft.calls}, f.lo, f.hi)

    def xrefs_to(self, addr: int) -> str:
        lines = [f"; references to {addr:#x}" + (f" <{self.name(addr)}>" if self.name(addr) else "")]
        rows = []
        for ins in sorted(self.b.xref_index().get(addr, []), key=lambda i: i.addr):
            f = function_at(self.b, ins.addr)
            owner = f.name if f else (self.b.section_for(ins.addr).name if self.b.section_for(ins.addr) else "?")
            lines.append(f"{ins.addr:#x}: {ins.text} (in {owner})")
            rows.append({"from": ins.addr, "kind": ins.flow, "in": owner})
        if self.b.in_code(addr):  # a function whose address sits in data can be called through a pointer
            for slot in self.b.pointer_slots(addr):
                sec = self.b.section_for(slot)
                lines.append(f"[{slot:#x}] holds a pointer to {addr:#x} (in {sec.name if sec else '?'}): "
                             f"it can be called or used through that pointer")
                rows.append({"from": slot, "kind": "data pointer", "in": sec.name if sec else "?"})
        lines.append(f"total references={len(rows)}")
        return self.store.put("xrefs.to", VERSION, {"addr": f"{addr:#x}"}, "\n".join(lines), rows)

    def sig_match(self, start: int | None = None, end: int | None = None) -> str:
        """Known-algorithm constants in the whole binary, or those inside / referenced from a range."""
        hits = self.b.sig_hits()
        if start is not None and end is not None:
            referenced = set()
            for ins in self.b.decode(start, end):
                referenced.update(ins.refs)
            hits = [h for h in hits if start <= h[1] < end or h[1] in referenced]
        lines = [f"; signature scan ({len(hits)} matches)"]
        lines += [f"match {r.name} ({r.category}: {r.description}) at {a:#x} in {sec}" for r, a, sec in hits]
        args = {} if start is None else {"start": f"{start:#x}", "end": f"{end:#x}"}
        return self.store.put("sig.match", VERSION, args, "\n".join(lines),
                              [{"rule": r.name, "category": r.category, "addr": a, "section": sec}
                               for r, a, sec in hits])

    def kb_match(self, lo: int, hi: int) -> str | None:
        """Knowledge-base matches for the function at [lo, hi): only those where both views agree
        (kb.py). An abstention returns None, so the model never sees a weak match."""
        from . import kb
        con = getattr(self, "_kb", None)
        if con is None:
            con = self._kb = kb.connect() or False
        if not con:
            return None
        desc = kb.describe(self.b, lo, hi)
        if desc is None:
            return None
        found, _best = kb.lookup(con, desc)
        notes = kb.verdicts(con, desc)  # what the analyst said about a matching function (feedback.py)
        if not found and not notes:
            return None
        n = con.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
        lines = [f"; knowledge base: {len(found)} match(es) for [{lo:#x}, {hi:#x}), both views >= {kb.THRESHOLD}"]
        for m in found:
            lib = " ".join(x for x in (m["library"], m["version"]) if x)
            lines.append(f"match {m['label']}" + (f" from {lib}" if lib else "")
                         + f" code={m['code']:.2f} profile={m['profile']:.2f} source={m['source']}")
        for v in notes:
            why = f" (why: {v['why']})" if v["why"] else ""
            sha = str(v["provenance"].get("sha256", ""))[:12]
            where = f"a matching function in {sha or 'another binary'}"
            lines.append(f"analyst wrote, about {where}: {v['text']}" if v["verdict"] == "note" else
                         f"analyst marked {v['verdict'].upper()} on {where}: {v['text']}{why}")
        return self.store.put("kb.match", VERSION, {"start": f"{lo:#x}", "end": f"{hi:#x}", "kb_entries": n},
                              "\n".join(lines), found + [{"analyst": v["verdict"], "text": v["text"]} for v in notes],
                              lo, hi)

    def data_read(self, addr: int, size: int) -> str:
        buf = self.b.read(addr, min(size, MAX_DATA))
        if not buf:
            raise ToolError(f"{addr:#x} is not in a file-backed section")
        n = self.name(addr)
        lines = [f"; {len(buf)} bytes at {addr:#x}" + (f" <{n}>" if n else "")]
        width = self.b.bitness // 8
        for off in range(0, len(buf), 16):
            chunk = buf[off : off + 16]
            asc = "".join(chr(c) if 0x20 <= c < 0x7F else "." for c in chunk)
            line = f"{addr + off:#x}: {chunk.hex(' ')}  |{asc}|"
            notes = []  # aligned words that point at something known: function tables, string tables
            for w in range(0, len(chunk) - width + 1, width):
                slot = addr + off + w
                if slot % width:
                    continue
                p = self.b.pointer_at(slot)
                if not p:
                    continue
                n = self.name(p)
                s = None if n else self.b.string_at(p)
                if n:
                    notes.append(f"[{slot:#x}] -> <{n}>")
                elif s:
                    notes.append(f'[{slot:#x}] -> "{escape(s[:60])}"')
            if notes:
                line += "  ; " + " ".join(notes)
            lines.append(line)
        if not any("] -> " in ln for ln in lines[1:]):
            lines += self._relative_table(addr, buf)
        return self.store.put("data.read", VERSION, {"addr": f"{addr:#x}", "size": size}, "\n".join(lines),
                              {"hex": buf.hex()}, addr, addr + len(buf))

    def _relative_table(self, addr: int, buf: bytes) -> list[str]:
        """A table of int32 offsets from its own start (clang -O1 turns `const char *names[]` into one,
        `reltable.*`): entries that land exactly on the start of a string. Two or more must, or none
        is reported, so ordinary integers are not read as offsets."""
        starts = set(self.b._string_starts) if self.b.strings() is not None else set()
        out = []
        for off in range(0, len(buf) - 3, 4):
            v = int.from_bytes(buf[off:off + 4], "little", signed=True)
            t = addr + v
            if v and t in starts:
                s = self.b.string_at(t)
                out.append(f'[{addr + off:#x}] -> "{escape(s[:60])}"  ; offset {v:#x} from the table at {addr:#x}')
        return out if len(out) >= 2 else []

    def vm_handlers(self, dispatch: int) -> str:
        """An interpreter's dispatch, and each opcode's handler up to its first jump or return."""
        it = next((i for i in vm.interpreters(self.b) if i.dispatch == dispatch), None)
        if it is None:
            raise ToolError(f"{dispatch:#x} is not the dispatch jump of an interpreter maid recognised")
        fetch = self.b.decode(it.fetch, it.fetch + 16)[0]
        lines = [f"; interpreter in {it.func}: fetch {it.fetch:#x}: {fetch.text}; dispatch {dispatch:#x} through the "
                 f"table at {it.table:#x}, {len(it.targets)} cases, bytecode pointer {it.pc}"
                 + (f"; the opcode is the table index + {it.bias} (the code subtracts {it.bias} before indexing; "
                    f"opcodes below {it.bias:#04x} take the default case)" if it.bias else "")]
        seen: dict[int, list[int]] = {}
        for i, t in enumerate(it.targets):
            seen.setdefault(t, []).append(i + it.bias)
        rows = []
        for t, ops in list(seen.items())[:vm.MAX_HANDLERS]:
            f = function_at(self.b, t)
            end = f.hi if f else t + 0x100
            body = []
            for ins in self.b.decode(t, end):
                note = glosses.idiom_note(ins.text, ins.imms)
                body.append(ins.text + (f" {note}" if note else ""))
                if ins.flow in ("jump", "ijump", "ret") or len(body) >= vm.HANDLER_INSNS:
                    break
            opnames = ", ".join(f"{o:#04x}" for o in ops[:8]) + (" ..." if len(ops) > 8 else "")
            lines.append(f"opcode {opnames} -> {t:#x}: {'; '.join(body)}")
            rows.append({"opcodes": ops, "addr": t, "insns": body})
        if len(seen) > vm.MAX_HANDLERS:
            lines.append(f"... {len(seen) - vm.MAX_HANDLERS} more handlers")
        return self.store.put("vm.handlers", VERSION, {"addr": f"{dispatch:#x}"}, "\n".join(lines),
                              {"func": it.func, "pc": it.pc, "table": it.table, "fetch": it.fetch, "handlers": rows},
                              None, None)

    def flow_trace(self, site: int) -> str:
        """Follow input read at a source call site forward to sinks (see flow.py)."""
        hops = flow.trace(self.b, site)
        lines = [f"; flow of input read at {site:#x} ({len(hops)} hops; straight-line order, register and stack-slot "
                 "tracking)"]
        for k, h in enumerate(hops, 1):
            lines.append(f"hop {k} {h.kind} in {h.func}: {h.text} (lines {', '.join(f'{a:#x}' for a in h.lines)})")
        if not any(h.kind == "sink" for h in hops):
            lines.append("no sink reached")
        rows = [{"kind": h.kind, "func": h.func, "func_lo": h.func_lo, "addr": h.addr, "text": h.text, "reg": h.reg,
                 "target": h.target, "lines": h.lines} for h in hops]
        return self.store.put("flow.trace", VERSION, {"addr": f"{site:#x}"}, "\n".join(lines), rows)

    def crypto_keys(self, start: int, end: int, strings: bool = False) -> str:
        """Data a function loads that could be key material or ciphertext: not code, not a string, not a
        known constant table. Read 32 bytes each, with entropy; byte order is the file's. strings: keep
        text too (RC4 keys are often a passphrase)."""
        lines = [f"; key and ciphertext candidates loaded in [{start:#x}, {end:#x})"]
        rows, seen = [], set()
        for ins in self.b.decode(start, end):
            for t in ins.refs:
                sec = self.b.section_for(t)
                if t in seen or sec is None or sec.exec or (self.b.string_at(t) and not strings) or self.b.sig_at(t):
                    continue
                if self.b.pointer_at(t) and self.name(self.b.pointer_at(t)):
                    continue  # a pointer table, not key bytes
                buf = self.b.read(t, 32)
                if len(buf) < 8 or not any(buf):
                    continue
                seen.add(t)
                e = entropy(buf)
                lines.append(f"{t:#x} in {sec.name}: loaded at {ins.addr:#x} ({ins.text}); 32 bytes, entropy "
                             f"{e:.2f} bits/byte: {buf.hex()}")
                rows.append({"addr": t, "at": ins.addr, "entropy": round(e, 2), "hex": buf.hex()})
                if len(rows) >= 12:
                    break
        lines.append(f"total candidates={len(rows)}")
        args = {"start": f"{start:#x}", "end": f"{end:#x}"} | ({"strings": True} if strings else {})
        return self.store.put("crypto.keys", VERSION, args, "\n".join(lines), rows, start, end)

    def crypto_try(self, alg: str, key: int, key_len: int, data: int, data_len: int, iv: int | None,
                   order: str = "le") -> str:
        """Decrypt bytes of the file with a reference cipher, in this process. The sample is never run."""
        k, d = self.b.read(key, key_len), self.b.read(data, data_len)
        v = self.b.read(iv, 16 if alg == "aes-cbc" else 12) if iv is not None else b""
        if len(k) != key_len or len(d) != data_len:
            raise ToolError("key or data is not all in file-backed sections")
        try:
            out = cipherref.decrypt(alg, k, d, v, "<" if order == "le" else ">")
        except ValueError as e:
            raise ToolError(str(e)) from e
        p = cipherref.printable(out)
        lines = [f"; {alg} key {key:#x} ({key_len} bytes, {order}) data {data:#x} ({data_len} bytes)"
                 + (f" iv {iv:#x}" if iv is not None else ""),
                 f"key: {k.hex()}", f"output printable ratio {p:.2f}", f"output hex: {out[:64].hex()}"]
        if p >= 0.85:
            lines.append(f'output text: "{escape(out.rstrip(bytes(1)).decode("latin-1")[:200])}"')
        args = {"alg": alg, "key": f"{key:#x}", "key_len": key_len, "data": f"{data:#x}", "data_len": data_len,
                "order": order} | ({"iv": f"{iv:#x}"} if iv is not None else {})
        return self.store.put("crypto.try", VERSION, args, "\n".join(lines),
                              {"printable": round(p, 3), "hex": out.hex()}, data, data + data_len)

    def auto_decrypt(self, sig_names: set[str], candidates: list[dict], data_len: int = 256,
                     limit: int = 3) -> list[str]:
        """Try the cipher a function's constants name, with each key candidate it loads, on each
        other candidate it loads: at most a few hundred small decryptions, in this process. Only
        results that read as text or start with MZ are stored (as crypto.try records), so a
        loader's C2 list or second stage is shown without anyone asking (docs/REVIEW.md Q4)."""
        algs = []
        if any(n.startswith("TEA") for n in sig_names):
            algs += [("xtea", 16), ("tea", 16)]
        if any(n.startswith("AES") for n in sig_names):
            algs += [("aes-ecb", 16), ("aes-ecb", 32)]
        out: list[str] = []
        addrs = [c["addr"] for c in candidates][:12]
        if "RC4" in sig_names:  # a stream cipher: any prefix of the output is the output of a prefix
            for k in addrs:
                raw = self.b.read(k, 64)
                lens = [n for n in (raw.find(b"\0"),) if 4 <= n <= 64] + [16, 32, 8, 5]
                for klen in dict.fromkeys(lens):
                    key = raw[:klen]
                    if len(key) != klen:
                        continue
                    for d in addrs:
                        sec = self.b.section_for(d)
                        n = min(data_len, (sec.end - d) if sec else 0)
                        if d == k or n < 8:
                            continue
                        plain = cipherref.rc4(key, self.b.read(d, n))
                        m = _readable_prefix(plain, 4)
                        z = plain.find(b"\0")
                        if 8 <= z and cipherref.printable(plain[:z]) >= 0.95:
                            m = z + 1  # a C string: stop at its end, not in the bytes after it
                        if m >= 8:
                            out.append(self.crypto_try("rc4", k, klen, d, m, None))
                            if len(out) >= limit:
                                return out
        for alg, klen in algs:
            for k in addrs:
                key = self.b.read(k, klen)
                if len(key) != klen:
                    continue
                for d in addrs:
                    if d == k:
                        continue
                    sec = self.b.section_for(d)
                    n = min(data_len, (sec.end - d) if sec else 0) // 16 * 16
                    if n < 16:
                        continue
                    for order in ("le", "be") if alg in ("tea", "xtea") else ("le",):
                        try:
                            plain = cipherref.decrypt(alg, key, self.b.read(d, n), b"", "<" if order == "le" else ">")
                        except ValueError:
                            continue
                        m = _readable_prefix(plain)  # the blob may end before the section does
                        if m:
                            out.append(self.crypto_try(alg, k, klen, d, m, None, order))
                            if len(out) >= limit:
                                return out
        return out

    def payload_scan(self) -> str:
        """Try the static decodings of payload.py on every place file.layout says a payload may sit.
        Only outputs that are a file (a PE whose header checks out, ELF, ZIP, ...) are reported as decoded."""
        lay = self.store.get(self.file_layout())["result"] or {}
        lines = ["; payload scan: resources, overlay, islands and high-entropy blobs, tried with repeating-key "
                 "XOR (key read off the standard PE header), rolling XOR, base64 and zlib, in this process; "
                 "the sample is never run"]
        rows: list[dict] = []
        done: set[str] = set()  # sources (by label and size) already decoded or reported
        shas: set[str] = set()
        for src in payload.sources(self.b, lay):
            tag = f"{src['label']}:{src.get('offset') if 'addr' not in src else src['size'] // 65536}"
            blob = self.b.data[src["offset"]:src["offset"] + min(src["size"], payload.MAX_SOURCE)]
            where = f"{src['addr']:#x}" if "addr" in src else f"offset {src['offset']:#x}"
            if src["kind"] in ("overlay", "island") and payload.entropy_of(blob[:1 << 16]) < 1.0:
                continue  # filler that pumps the file up (file.layout says so), not an encoded payload
            hit = payload.try_decode(blob) if blob else None
            if hit is None:
                if tag not in done:
                    lines.append(f"source {src['kind']} {src['label']} at {where} ({len(blob)} bytes): "
                                 "no method gives a file")
                    done.add(tag)
                continue
            method, key, plain = hit
            sha = payload.sha256(plain)
            if sha in shas:
                continue
            shas.add(sha)
            done.add(tag)
            lines = [ln for ln in lines if not (ln.startswith(f"source {src['kind']} {src['label']} at ")
                                                and ln.endswith("no method gives a file"))]
            kind = payload.magic(plain)
            keytxt = f" key {key.hex()} ({len(key)} bytes)" if key else ""
            lines.append(f"source {src['kind']} {src['label']} at {where} ({len(blob)} bytes): {method}{keytxt} "
                         f"gives a {kind} file of {len(plain)} bytes, sha256 {sha}")
            if kind in ("PE", "ELF", "Mach-O"):
                lines += payload.describe_pe(plain, sha)
            for off, text in payload.notable(plain):
                lines.append(f'payload {sha[:12]} string at +{off:#x}: "{escape(text)}"')
            rows.append({"kind": src["kind"], "label": src["label"], "offset": src["offset"], "size": len(blob),
                         "addr": src.get("addr"), "method": method, "key": key.hex(), "sha256": sha,
                         "magic": kind, "out_size": len(plain)})
        lines.append(f"decoded={len(rows)}")
        return self.store.put("payload.scan", VERSION, {}, "\n".join(lines), rows)

    def config_extract(self) -> str:
        """The config layouts of configx.py (Lumma, AgentTesla, Emotet), decoded in this process. Emotet's
        C2 functions are emulated, so they are tried only when the user turned emulation on."""
        found = configx.extract(self.b, emulate=self.emulate)
        lines = ["; config extractors: Lumma (base64 + XOR strings, ChaCha20 slot table), AgentTesla (.NET "
                 "string table), Emotet (XOR block" + ("; C2 functions, emulated)" if self.emulate else
                                                       "; C2 functions only with emulation on)")
                 + ", decoded in this process; the sample is never run"]
        rows = []
        for f in found:
            lines.append(f'{f.family} {f.kind} "{escape(f.value)}" at {f.addr:#x}: {f.how}')
            rows.append({"family": f.family, "kind": f.kind, "value": f.value, "addr": f.addr, "how": f.how})
        lines.append(f"found={len(found)}")
        return self.store.put("config.extract", VERSION, {"emulate": self.emulate}, "\n".join(lines), rows)

    def decode_emulate(self, addr: int) -> str:
        """Run the function holding addr in maid's confined interpreter (emulate.py): from each direct
        caller's argument set-up to the return, or from its entry to each loop's exit, and report the
        bytes it wrote. Refused unless the user turned emulation on for this run."""
        if not self.emulate:
            raise ToolError("emulation is off for this run: only the user can turn it on (maid run --emulate)")
        f = function_at(self.b, addr)
        if f is None:
            raise ToolError(f"{addr:#x} is not inside a known function")
        lines = [f"; confined emulation of sub_{f.lo:x} [{f.lo:#x}, {f.hi:#x}): maid's Python interpreter of x86, "
                 "on a copy of the file's bytes; no system calls, imports or host memory; registers the run "
                 "did not set start at 0"]
        rows = []
        if getattr(self.b, "go_functions", 0):
            lines[0] += ("; Go: a stand-in goroutine (g) passes each stack check, and runtime.mallocgc, memmove "
                         "and the float conversions are computed by maid, giving memory the run allocated")
        budget = time.monotonic() + EMULATE_BUDGET
        results: list[tuple[int, str, int, int, emulate.Result, bool]] = []
        for k, (why, start, stop) in enumerate(emulate.plan(self.b, f), 1):
            if time.monotonic() > budget:
                lines.append(f"run {k} and later: not started, the runs took longer than {EMULATE_BUDGET:g} s in all")
                break
            results.append((k, why, start, stop, emulate.run_from(self.b, start, stop), False))
        # one run whose set-up filled a large buffer and that stopped on the ordinary caps: a whole
        # embedded file being decoded. It runs again, once, with the long caps
        big = [x for x in results if not x[4].reached and x[4].written >= emulate.BIG_SETUP
               and x[4].reason.startswith(("ran ", "took longer", "wrote more than"))]
        if big:
            k, why, start, stop, _, _ = max(big, key=lambda x: x[4].written)
            again = (k, why, start, stop, emulate.run_from(self.b, start, stop, emulate.LONG), True)
            results = [again if x[0] == k else x for x in results]
        for k, why, start, stop, r, long in results:
            caps = (f" (again, with the long caps: {emulate.LONG.insns} instructions, {emulate.LONG.seconds:g} s)"
                    if long else "")
            lines.append(f"run {k}: {why}, from {start:#x} to {stop:#x}{caps}: {r.reason} after {r.executed} "
                         "instructions")
            out, found = [], []
            picked = ([(a, d, None) for a, d in r.writes[:8]]
                      + [(a, d, "on the emulated stack") for a, d in r.stack if len(d) >= 4][:4]
                      + [(a, d, "in memory the run allocated") for a, d in r.heap if len(d) >= 2][:4])
            for a, data, where in picked:
                if where is None:
                    sec = self.b.section_for(a)
                    where = f"in {sec.name}" if sec else "outside the file's sections"
                kind = payload.magic(data) if len(data) >= 0x400 else None
                text = data.rstrip(b"\0")
                if kind:
                    sha = payload.sha256(data)
                    lines.append(f"run {k} wrote {a:#x}-{a + len(data):#x} ({len(data)} bytes) {where}: a {kind} file, "
                                 f"sha256 {sha}")
                    lines += [f"run {k} {x}" for x in payload.describe_pe(data, sha)] if kind == "PE" else []
                    found.append({"addr": a, "size": len(data), "magic": kind, "sha256": sha, "long": long})
                    continue
                if text and cipherref.printable(text) >= 0.85:
                    shown = f'"{escape(text.decode("latin-1")[:200])}"'
                elif text and _utf8_text(text):
                    shown = f'UTF-8 "{escape(text.decode("utf-8")[:200])}"'
                else:
                    shown = f"hex {data[:64].hex()}" + ("..." if len(data) > 64 else "")
                lines.append(f"run {k} wrote {a:#x}-{a + len(data):#x} ({len(data)} bytes) {where}: {shown}")
                out.append({"addr": a, "size": len(data), "where": where, "hex": data[:4096].hex()})
            rows.append({"start": start, "stop": stop, "why": why, "reached": r.reached, "reason": r.reason,
                         "executed": r.executed, "writes": out, "payloads": found, "long": long})
        if not rows:
            lines.append("no run: the function has no direct caller and no loop")
        return self.store.put("decode.emulate", VERSION, {"addr": f"{f.lo:#x}"}, "\n".join(lines), rows,
                              f.lo, f.hi)

    # ------------------------------------------------------------------ helpers
    def name(self, addr: int) -> str | None:
        n = self.b.name_of(addr)
        if n:
            return n
        f = function_starting(self.b, addr)
        return f.name if f else None

    def _virtual_note(self, insns: list, k: int) -> str | None:
        slot = self.virtual_slot(insns, k)
        if slot is None:
            return None
        targets = self.virtual_targets(slot)
        if not targets or len(targets) > 8:
            return None
        return f"{{virtual slot {slot}: {', '.join(targets)}}}"

    def render(self, ins, extra: str | None = None, tail: str | None = None) -> str:
        """The disassembly line and its notes: extra first, then names, strings and notes on the
        instruction, then tail (the {args: ...} of a call), so a callee's <name> still leads."""
        line = f"{ins.addr:#x}: {ins.text}"
        notes = [extra] if extra else []
        rel = self.b.reloc_in(ins)
        own = self.b.sig_at(ins.addr)  # a code idiom starts at this instruction
        if own and not own.pattern:
            notes.append(f"<sig:{own.name}>")
        if rel:
            notes.append(f"<{rel}@reloc>")
        for t in ([ins.target] if ins.target is not None and not rel else []) + ins.refs:
            n = self.name(t)
            table = self.fptr_table(t)
            if table:  # a table of code pointers: callbacks, dispatch tables, vtables
                notes.append(f"{{table: {', '.join(table)}}}")
            else:
                strs = self.str_table(t)
                if strs:  # a table of string pointers: names, commands, messages
                    notes.append("{table of string pointers: " + ", ".join(f'"{escape(x[:40])}"' for x in strs) + "}")
            if n:
                notes.append(f"<{n}>")
                gloss = glosses.import_note(n) if ins.flow in ("call", "jump", "icall", "ijump") else None
                if gloss:
                    notes.append(gloss)
                continue
            sig = self.b.sig_at(t)
            if sig:
                notes.append(f"<sig:{sig.name}>")
                continue
            s = self.b.string_at(t)
            if s:
                notes.append(f'"{escape(s[:120])}"')
                continue
            p = self.b.got_pointer(t)  # an unnamed GOT slot holding the address of local code (PIE)
            if p is not None and self.name(p):
                notes.append(f"<{self.name(p)}>")
        for imm in ins.imms:  # an API name's hash, compared or stored as a constant (Q2)
            v = imm & 0xFFFFFFFF if (imm >> 32) in (0, 0xFFFFFFFF, -1) else None
            hit = apihash.lookup(v) if v is not None and v not in ins.refs else None
            if hit:
                notes.append(f"{{api hash {hit[0]}: {hit[1]}}}")
        idiom = glosses.idiom_note(ins.text, ins.imms)
        if idiom:
            notes.append(idiom)
        if ins.pad and ins.mnemonic not in ("nop", "int3"):
            notes.append("(padding)")
        if tail:
            notes.append(tail)
        if notes:
            line += "  ; " + " ".join(dict.fromkeys(notes))
        return line

    def fptr_table(self, addr: int, limit: int = 8) -> list[str]:
        """Names of the functions a run of pointer words at addr points to (at least two), else []."""
        cache = self.__dict__.setdefault("_fptr_cache", {})
        if addr not in cache:
            cache[addr] = [] if self.b.in_code(addr) else self._fptr_table(addr, limit)
        return cache[addr]

    def str_table(self, addr: int, limit: int = 6) -> list[str]:
        """The strings a run of at least two pointer words at addr points to, else []."""
        cache = self.__dict__.setdefault("_str_cache", {})
        if addr not in cache:
            out: list[str] = []
            if not self.b.in_code(addr) and self.b.string_at(addr) is None:
                width = self.b.bitness // 8
                for k in range(limit):
                    p = self.b.pointer_at(addr + k * width)
                    s = self.b.string_at(p) if p else None
                    if not s:
                        break
                    out.append(s)
            cache[addr] = out if len(out) >= 2 else []
        return cache[addr]

    def vtables(self) -> dict[int, list[str]]:
        """Tables of code pointers whose address code stores into memory: C++ vtables being installed."""
        if "_vtables" not in self.__dict__:
            out: dict[int, list[str]] = {}
            for insns in self.b.sweep().values():
                for k, ins in enumerate(insns):
                    m = _LEA_REG.match(ins.text)
                    if not m or not ins.refs:
                        continue
                    t = ins.refs[0]
                    if any(re.match(rf"mov (?:qword |dword )?(?:ptr )?\[[^\]]+\], {m[1]}$", n.text)
                           for n in insns[k + 1:k + 5]):
                        table = self._fptr_table(t, 32) if not self.b.in_code(t) else []
                        if table:
                            out[t] = table
            self.__dict__["_vtables"] = out
        return self.__dict__["_vtables"]

    def virtual_slot(self, insns: list, k: int) -> int | None:
        """Slot index of `call [R + K]` when R was just loaded from memory (an object's vtable pointer)."""
        m = _VCALL.match(insns[k].text)
        if not m:
            return None
        reg, off = m[1], int(m[2], 0) if m[2] else 0
        width = self.b.bitness // 8
        for prev in reversed(insns[max(0, k - 4):k]):
            if re.match(rf"mov {reg}, (?:qword |dword )?(?:ptr )?\[(?!rip|0x)[^\]]+\]$", prev.text):
                return off // width if off % width == 0 else None
            if prev.text.startswith(("mov " + reg + ",", "lea " + reg + ",", "call")):
                return None
        return None

    def virtual_targets(self, slot: int) -> list[str]:
        return list(dict.fromkeys(t[slot] for t in self.vtables().values() if len(t) > slot))

    def _fptr_table(self, addr: int, limit: int) -> list[str]:
        width = self.b.bitness // 8
        out = []
        local = 0
        for k in range(limit):
            slot = addr + k * width
            if slot in self.b.got_names:  # an entry the loader fills with an imported function
                if k == 0:
                    break
                out.append(self.b.got_names[slot] + self.b.slot_suffix)
                continue
            p = self.b.pointer_at(slot)
            if not p or not self.b.in_code(p) or function_starting(self.b, p) is None:
                break
            out.append(self.name(p))
            local += 1
        return out if len(out) >= 2 and local >= 1 else []

    def _label(self, start: int, end: int) -> str:
        for it in inventory(self.b):
            if it.lo == start and it.hi == end:
                return f"{'function' if it.kind == 'func' else 'region'} {it.name}"
        return "range"


_MAGICS = ((b"MZ", "MZ"), (b"\x7fELF", "ELF"), (b"PK\x03\x04", "ZIP"), (b"\x1f\x8b", "GZIP"),
           (b"7z\xbc\xaf\x27\x1c", "7Z"), (b"Rar!", "RAR"), (b"MSCF", "CAB"), (b"\x89PNG", "PNG"))


def _magic(blob: bytes) -> str:
    for sig, name in _MAGICS:
        if blob.startswith(sig):
            if name == "MZ" and len(blob) >= 0x40:  # a real PE has its signature where e_lfanew says
                k = int.from_bytes(blob[0x3C:0x40], "little")
                return "MZ+PE" if blob[k:k + 4] == b"PE\0\0" else "MZ"
            return name
    return "-"


def _pe_resources(data: bytes) -> list[dict]:
    """Leaf resources of a PE: type, name, language, file offset and size (pefile, bounded)."""
    import pefile

    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    except Exception:  # noqa: BLE001 - malformed resources: report none rather than fail the tool
        return []
    names = {k: v[3:] for k, v in pefile.RESOURCE_TYPE.items() if isinstance(k, int)}
    out = []
    for t in getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", [])[:64]:
        tname = str(t.name) if t.name is not None else names.get(t.id, str(t.id))
        for n in getattr(getattr(t, "directory", None), "entries", [])[:512]:
            nname = str(n.name) if n.name is not None else str(n.id)
            for lang in getattr(getattr(n, "directory", None), "entries", [])[:16]:
                d = getattr(lang, "data", None)
                if d is None:
                    continue
                try:
                    off = pe.get_offset_from_rva(d.struct.OffsetToData)
                except Exception:  # noqa: BLE001
                    continue
                out.append({"type": tname, "name": nname, "lang": lang.id, "offset": off, "size": d.struct.Size})
    return out


_GO_INFO = __import__("re").compile(rb"\xff Go buildinf:[\s\S]{0,48}?(go1\.\d+(?:\.\d+)?(?:rc\d+|beta\d+)?)")


def _go_version(data: bytes) -> tuple[int, str] | None:
    m = _GO_INFO.search(data)
    return (m.start(), m[1].decode()) if m else None


BLOB_WINDOW = 1 << 16
BLOB_MIN = 1 << 18


def _dense_blobs(b) -> list[tuple[str, int, int, float]]:
    """Runs of high-entropy 64 KiB windows (at least 256 KiB) inside non-code sections: where a
    loader keeps its encrypted payload. Resources are reported on their own, so .rsrc is skipped."""
    out = []
    for s in b.sections:
        if s.nobits or "X" in s.flags or s.name.lower() in (".rsrc", "__const") or s.size < BLOB_MIN:
            continue
        data = b.read(s.addr, s.size)
        hot = [entropy(data[i:i + BLOB_WINDOW]) > 7.8 for i in range(0, len(data) - BLOB_WINDOW + 1, BLOB_WINDOW)]
        i = 0
        while i < len(hot):
            if not hot[i]:
                i += 1
                continue
            j = i
            while j < len(hot) and hot[j]:
                j += 1
            lo, hi = i * BLOB_WINDOW, j * BLOB_WINDOW
            if hi - lo >= BLOB_MIN:
                out.append((s.name, s.addr + lo, hi - lo, entropy(data[lo:hi][:1 << 20])))
            i = j
    return out[:8]


def _readable_prefix(plain: bytes, block: int = 16) -> int:
    """The longest whole-block prefix that reads as text (or a PE header), 0 if none. These ciphers
    run block by block, so a prefix of the plaintext is the plaintext of a prefix of the data, and
    a 32-byte config followed by other bytes in its section is still recognised."""
    if plain.startswith(b"MZ"):
        return len(plain)
    for m in range(len(plain) // block * block, block - 1, -block):
        head = plain[:m]
        if cipherref.printable(head) >= 0.85 and sum(chr(c).isalpha() for c in head if c < 128) >= 4:
            return m
    return 0


def _u32(v: int) -> str:
    """A register value as a reader writes it: small values in decimal (signed 32-bit), others in hex."""
    lo = v & 0xFFFFFFFF
    if v >> 32 in (0, 0xFFFFFFFF) and (lo < 0x10000 or lo >= 0xFFFF0000):
        return str(lo - (1 << 32) if lo >> 31 else lo)
    return f"{v:#x}"

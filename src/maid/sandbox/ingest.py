"""Turn a results bundle into dyn.* evidence (SANDBOX.md, "How maid ingests traces as evidence").

Two processes. The child (`python -I -m maid.sandbox.ingest BUNDLE`, started only by
procs.start_ingester) confines itself before it reads a byte of the bundle: a new user and network
namespace where the kernel allows one (no network at all), resource limits on memory, CPU time,
open files, new processes and file writes; then it parses the bundle with bundle.py and prints one
JSON document of normalised events. The parent never parses the archive. It reads the child's
output under a size and time cap, checks its shape again, and only then writes evidence records.

Every string in a trace was chosen by the sample's author. Each one goes through names.safe_name
(control characters, maid's delimiters and line breaks escaped, length capped) before it becomes
record text, and every record carries its source (guest, sinkhole, host, ...) so the validator and
the report can weigh it.
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass, field

from ..names import safe_name
from . import bundle as bdl

MAX_API_CALLS = 200_000
MAX_EVENTS = 100_000  # per kind (fs, reg, proc, net, tripwire)
SEGMENT = 64  # API calls per dyn.api record
MAX_OUTPUT = 512 * 1024 * 1024
CHILD_SECONDS = 600
CHILD_MEMORY = 2 * 1024 ** 3
VERSION = "1"
EVENT_FILES = {"events/fs.jsonl": "fs", "events/reg.jsonl": "reg", "events/proc.jsonl": "proc",
               "net/flows.jsonl": "net", "host/tripwire.jsonl": "tripwire"}


# ------------------------------------------------------------------ child side
def confine() -> list[str]:
    """Drop what the child could misuse, before it reads the bundle. Returns what took effect."""
    import resource
    done = []
    try:
        os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
        done.append("no network (own network namespace)")
    except (AttributeError, OSError):
        pass  # unprivileged user namespaces may be off; the limits below still hold
    for lim, val, what in ((resource.RLIMIT_AS, CHILD_MEMORY, "memory"),
                           (resource.RLIMIT_CPU, CHILD_SECONDS, "cpu"),
                           (resource.RLIMIT_FSIZE, 0, "no file writes"),
                           (resource.RLIMIT_NOFILE, 16, "16 files"),
                           (resource.RLIMIT_NPROC, 0, "no new processes"),
                           (resource.RLIMIT_CORE, 0, "no core dumps")):
        try:
            resource.setrlimit(lim, (val, val))
            done.append(what)
        except (ValueError, OSError):
            pass
    return done


def _s(v, n: int = 512) -> str:
    if v is None:
        return ""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return str(v)
    if not isinstance(v, str):
        raise bdl.BundleError("expected a string")
    return safe_name(v[:n * 4])[:n]


def _t(v) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 86400:
        raise bdl.BundleError("time offset must be a number of seconds in [0, 86400]")
    return round(float(v), 3)


def _opt_addr(v) -> int | None:
    if v is None:
        return None
    return bdl._int(v, "address")


def _api(obj: dict) -> dict:
    if set(obj) - {"t", "tid", "caller", "api", "args", "ret"} or not {"t", "tid", "api"} <= set(obj):
        raise bdl.BundleError("an API call has t, tid, api and optionally caller, args, ret")
    args = obj.get("args", [])
    if not isinstance(args, list) or len(args) > 16:
        raise bdl.BundleError("API args: a list of at most 16")
    return {"t": _t(obj["t"]), "tid": bdl._int(obj["tid"], "tid", 2 ** 32), "caller": _opt_addr(obj.get("caller")),
            "api": _s(obj["api"], 128), "args": [_s(a, 128) for a in args], "ret": _s(obj.get("ret"), 64)}


_EVENT_FIELDS = {
    "fs": ({"t", "op", "path"}, {"caller", "pid"}),
    "reg": ({"t", "op", "key"}, {"caller", "pid", "value"}),
    "proc": ({"t", "op", "name"}, {"caller", "pid", "cmdline"}),
    "net": ({"t", "proto", "dst", "dport"}, {"src", "sport", "host", "sni", "bytes"}),
    "tripwire": ({"t", "wire", "detail"}, set()),
}


def _event(kind: str, obj: dict) -> dict:
    need, opt = _EVENT_FIELDS[kind]
    if not need <= set(obj) or set(obj) - need - opt:
        raise bdl.BundleError(f"a {kind} event has {sorted(need)} and optionally {sorted(opt)}")
    out = {}
    for k, v in obj.items():
        if k == "t":
            out[k] = _t(v)
        elif k in ("caller",):
            out[k] = _opt_addr(v)
        elif k in ("pid", "dport", "sport", "bytes"):
            out[k] = bdl._int(v, k, 2 ** 40)
        else:
            out[k] = _s(v, 300)
    return out


def parse(path: str) -> dict:
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        ms = bdl.members(f, size)
        man = bdl.manifest(f, ms)
        bdl.check_members(f, ms, man)
        by = {m.name: m for m in ms}
        api: list[dict] = []
        cut = {"api": 0}
        events: dict[str, list[dict]] = {k: [] for k in _EVENT_FIELDS}
        for m in ms:
            if m.name.startswith("api/") and m.name.endswith(".jsonl"):
                src = man["files"][m.name]["source"]
                for obj in bdl.jsonl(f, m):
                    if len(api) >= MAX_API_CALLS:
                        cut["api"] += 1
                        continue
                    api.append(dict(_api(obj), source=src))
            elif m.name in EVENT_FILES:
                kind = EVENT_FILES[m.name]
                src = man["files"][m.name]["source"]
                for obj in bdl.jsonl(f, m):
                    if len(events[kind]) >= MAX_EVENTS:
                        cut[kind] = cut.get(kind, 0) + 1
                        continue
                    events[kind].append(dict(_event(kind, obj), source=src))
        dumps = []
        for name, m in by.items():
            if not (name.startswith("dumps/") and name.endswith(".json")):
                continue
            binname = name[:-5] + ".bin"
            if binname not in by:
                raise bdl.BundleError(f"{name} has no {binname}")
            f.seek(m.offset)
            try:
                side = json.loads(f.read(min(m.size, 4096)).decode())
            except (UnicodeDecodeError, ValueError) as e:
                raise bdl.BundleError(f"{name} is not JSON") from e
            if not isinstance(side, dict) or set(side) != {"bp", "hit", "base", "prot"}:
                raise bdl.BundleError(f"{name} has bp, hit, base, prot")
            bm = by[binname]
            dumps.append({"name": binname, "bp": bdl._int(side["bp"], "bp"), "hit": bdl._int(side["hit"], "hit", 64),
                          "base": bdl._int(side["base"], "base"), "prot": _s(side["prot"], 16), "size": bm.size,
                          "offset": bm.offset, "sha256": man["files"][binname]["sha256"],
                          "source": man["files"][binname]["source"]})
        for name in by:
            if name.startswith("dumps/") and name.endswith(".bin") and name[:-4] + ".json" not in by:
                raise bdl.BundleError(f"{name} has no sidecar")
    api.sort(key=lambda c: (c["t"], c["tid"]))
    man = dict(man, modules=[dict(mo, name=_s(mo["name"], 260)) for mo in man["modules"]])
    return {"manifest": man, "api": api, "events": events, "dumps": dumps, "cut": cut,
            "pcap": [n for n in by if n.endswith(".pcap")]}


def child_main(argv: list[str]) -> int:
    done = confine()
    try:
        out = parse(argv[1])
        out["confinement"] = done
        sys.stdout.write(json.dumps({"ok": out}))
        return 0
    except (bdl.BundleError, OSError, MemoryError, RecursionError) as e:
        sys.stdout.write(json.dumps({"error": f"{type(e).__name__}: {str(e)[:300]}", "confinement": done}))
        return 1


# ------------------------------------------------------------------ parent side
class IngestError(RuntimeError):
    pass


def run_child(bundle: str, timeout: float = CHILD_SECONDS + 30) -> dict:
    from .. import procs
    p = procs.start_ingester(os.path.abspath(bundle))
    try:
        out, err = p.communicate(timeout=timeout)
    except Exception:
        p.kill()
        p.wait()
        raise IngestError("the bundle parser ran out of time and was killed")
    if len(out) > MAX_OUTPUT:
        raise IngestError("the bundle parser's output is over its cap")
    try:
        doc = json.loads(out.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise IngestError(f"the bundle parser died (exit {p.returncode}): {err.decode('utf-8', 'replace')[-300:]}")
    if not isinstance(doc, dict) or ("ok" not in doc and "error" not in doc):
        raise IngestError("the bundle parser's output has the wrong shape")
    if "error" in doc:
        raise IngestError(f"bundle refused: {doc['error']}")
    return doc["ok"]


@dataclass
class Rebase:
    """Runtime addresses inside the sample's module, mapped into the static image."""
    image_base: int
    ranges: list[tuple[int, int]] = field(default_factory=list)  # (runtime base, size)

    def static(self, a: int | None) -> int | None:
        if a is None:
            return None
        for base, size in self.ranges:
            if base <= a < base + size:
                return a - base + self.image_base
        return None


def _hx(a: int) -> str:
    return f"{a:#010x}"


def store(ev, parsed: dict, image_base: int, sample_sha256: str) -> dict[str, list[str]]:
    """Write dyn.* records into an EvidenceStore. Returns ev IDs by tool."""
    man = parsed["manifest"]
    if man["sample_sha256"] != sample_sha256:
        raise IngestError("the bundle is for another sample")
    rb = Rebase(image_base, [(m["base"], m["size"]) for m in man["modules"] if m["sample"]])
    sources = sorted({v["source"] for v in man["files"].values()})
    run_args = {"run": man["run_id"], "job": man["job_id"]}
    run_text = (f"run {man['run_id'][:12]} job {man['job_id'][:12]}: {man['tier']}/{_s(man['env'], 32)}, "
                f"{_s(man['mode'], 16)} mode, result {man['result']} after {man['ended'] - man['started']} s, "
                f"{'PATCHED (a check was forced)' if man['patched'] else 'not patched'}; sources: {', '.join(sources)}")
    if any(parsed["cut"].values()):
        run_text += "; cut at caps: " + ", ".join(f"{k} {v}" for k, v in parsed["cut"].items() if v)
    run_id = ev.put("dyn.run", VERSION, run_args, run_text, {k: man[k] for k in (
        "run_id", "job_id", "tier", "env", "mode", "result", "patched", "started", "ended")} | {"sources": sources})
    ids: dict[str, list[str]] = {"dyn.run": [run_id]}

    def put(tool: str, args: dict, text: str, result, addrs: list[int]) -> None:
        lo = min(addrs) if addrs else None
        hi = max(addrs) + 1 if addrs else None
        ids.setdefault(tool, []).append(ev.put(tool, VERSION, dict(run_args, **args), text, result, lo, hi,
                                               derived_from=[run_id]))

    by_thread: dict[tuple[int, str], list[dict]] = {}
    for c in parsed["api"]:
        by_thread.setdefault((c["tid"], c["source"]), []).append(c)
    for (tid, src), calls in sorted(by_thread.items()):
        for n in range(0, len(calls), SEGMENT):
            seg = calls[n:n + SEGMENT]
            lines, addrs = [], []
            for c in seg:
                st = rb.static(c["caller"])
                where = _hx(st) if st is not None else (f"outside-sample:{_hx(c['caller'])}" if c["caller"] is not None
                                                        else "caller-unknown")
                if st is not None:
                    addrs.append(st)
                ret = f" = {c['ret']}" if c["ret"] else ""
                lines.append(f"t=+{c['t']:.3f}s tid={tid} {where} -> {c['api']}({', '.join(c['args'])}){ret}")
            put("dyn.api", {"tid": tid, "seg": n // SEGMENT, "source": src},
                f"[observed, source: {src}]\n" + "\n".join(lines), {"calls": len(seg), "source": src}, addrs)
    for kind, evs in parsed["events"].items():
        if not evs:
            continue
        tool = {"fs": "dyn.fs", "reg": "dyn.reg", "proc": "dyn.proc", "net": "dyn.net",
                "tripwire": "dyn.tripwire"}[kind]
        by_src: dict[str, list[dict]] = {}
        for e in evs:
            by_src.setdefault(e["source"], []).append(e)
        for src, group in sorted(by_src.items()):
            for n in range(0, len(group), SEGMENT):
                seg = group[n:n + SEGMENT]
                lines, addrs = [], []
                for e in seg:
                    st = rb.static(e.get("caller"))
                    if st is not None:
                        addrs.append(st)
                    at = f" {_hx(st)}" if st is not None else ""
                    if kind == "net":
                        extra = "".join(f" {k}={e[k]}" for k in ("host", "sni", "bytes") if e.get(k) not in (None, ""))
                        body = f"{e['proto']} -> {e['dst']}:{e['dport']}{extra}"
                    elif kind == "tripwire":
                        body = f"TRIPWIRE {e['wire']}: {e['detail']}"
                    else:
                        what = e.get("path") or e.get("key") or e.get("name")
                        body = f"{e['op']} {what}" + (f" = {e['value']}" if e.get("value") else "") + \
                            (f" cmdline={e['cmdline']}" if e.get("cmdline") else "")
                    lines.append(f"t=+{e['t']:.3f}s{at} {body}")
                put(tool, {"seg": n // SEGMENT, "source": src}, f"[observed, source: {src}]\n" + "\n".join(lines),
                    {"events": len(seg), "source": src}, addrs)
    for d in parsed["dumps"]:
        text = (f"[observed, source: {d['source']}] memory dump at breakpoint {_hx(d['bp'])} hit {d['hit']}: "
                f"region {_hx(d['base'])} size {d['size']:#x} {d['prot']} sha256 {d['sha256']}")
        put("dyn.memdump", {"dump": d["name"], "source": d["source"]}, text,
            {k: d[k] for k in ("bp", "hit", "base", "size", "prot", "sha256", "source")}, [d["bp"]])
    return ids


def extract_dump(bundle: str, dump: dict, dest: str) -> str:
    """Copy one dump out of the bundle by the offset the child reported, re-checking its hash here.
    The dump is live malware memory: maid only ever opens it as a binary to read."""
    import hashlib
    h = hashlib.sha256()
    with open(bundle, "rb") as f, os.fdopen(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), "wb") as o:
        f.seek(dump["offset"])
        left = dump["size"]
        while left:
            b = f.read(min(left, 1 << 20))
            if not b:
                break
            h.update(b)
            o.write(b)
            left -= len(b)
    if h.hexdigest() != dump["sha256"]:
        os.unlink(dest)
        raise IngestError("dump does not match its sha256")
    return dest


def ingest(ev, bundle: str, image_base: int, sample_sha256: str) -> dict[str, list[str]]:
    started = time.time()
    parsed = run_child(bundle)
    ids = store(ev, parsed, image_base, sample_sha256)
    from .. import authority
    authority.audit("ingested", "execute-sample", f"{sample_sha256[:16]} run {parsed['manifest']['run_id'][:12]}: "
                    f"{sum(len(v) for v in ids.values())} records in {time.time() - started:.1f}s, child confined: "
                    f"{', '.join(parsed.get('confinement', []))}", authority.CODE)
    return ids


if __name__ == "__main__":
    sys.exit(child_main(sys.argv))

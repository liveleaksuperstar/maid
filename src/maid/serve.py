"""Start a local llama-server only when it fits in memory, and cap it so it is the one killed.

On 8 December a 9B author on the GPU and a 4B judge on the CPU ran together on a 16 GB machine.
The GPU server's host-side prompt cache (llama-server's --cache-ram, 8 GiB by default) grew to
8.5 GB of RAM, the kernel ran out of memory, and the OOM killer took the user's desktop apps
along with both servers. `maid serve` prevents that in three ways:

1. A budget: the server's expected RAM (model weights when they live in RAM, KV cache, prompt
   cache, a fixed overhead) plus headroom must fit in MemAvailable, or it refuses to start.
2. A cap: on Linux with systemd the server runs in its own scope with MemoryMax and no swap,
   so if it ever grows past its budget the kernel kills it alone.
3. One model in system RAM: a CPU-resident model is refused while another llama-server is
   already holding its weights in RAM, unless --allow-second is given and the budget still fits.

The prompt cache is set small (--cache-ram) by default; that cache is what grew.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass

from .authority import Refused, require_user

GiB = 1 << 30
MiB = 1 << 20
OVERHEAD = 1 * GiB  # runtime, buffers, compute graph on the host
CACHE_RAM_MIB = 512  # llama-server's own default is 8192


@dataclass
class Plan:
    need: int  # bytes of RAM the server is expected to use
    available: int  # MemAvailable
    headroom: int
    cap: int  # MemoryMax for the scope
    ok: bool
    reason: str
    argv: list[str]


def meminfo(path: str = "/proc/meminfo") -> dict[str, int]:
    """Bytes for each /proc/meminfo field; on systems without it, total memory and a guess."""
    out: dict[str, int] = {}
    try:
        with open(path) as f:
            for line in f:
                k, _, v = line.partition(":")
                parts = v.split()
                if parts and parts[0].isdigit():
                    out[k] = int(parts[0]) * (1024 if len(parts) > 1 and parts[1] == "kB" else 1)
    except OSError:
        total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
        out = {"MemTotal": total, "MemAvailable": total // 2}  # macOS: no MemAvailable; assume half
    return out


def kv_bytes(ctx: int, gguf_bytes: int) -> int:
    """KV cache estimate: about 64 KiB per token for a 9B at f16, scaled by model size."""
    per_token = max(16 * 1024, int(64 * 1024 * gguf_bytes / (5.5 * GiB)))
    return ctx * per_token


def ram_models(proc: str = "/proc") -> list[str]:
    """Command lines of running llama-servers that keep their weights in system RAM."""
    found = []
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return found
    for pid in pids:
        try:
            with open(os.path.join(proc, pid, "cmdline"), "rb") as f:
                argv = f.read().decode(errors="replace").split("\0")
        except OSError:
            continue
        if not argv or os.path.basename(argv[0]) != "llama-server":
            continue
        ngl = None
        for k, a in enumerate(argv[:-1]):
            if a in ("-ngl", "--n-gpu-layers", "--gpu-layers"):
                ngl = argv[k + 1]
        if ngl in (None, "0"):
            found.append(" ".join(argv))
    return found


def plan(model: str, port: int, gpu: bool, ctx: int = 16384, cache_ram_mib: int = CACHE_RAM_MIB,
         server: str = "llama-server", allow_second: bool = False, extra: list[str] | None = None,
         mem: dict[str, int] | None = None, others: list[str] | None = None) -> Plan:
    size = os.path.getsize(model)
    mem = mem if mem is not None else meminfo()
    others = others if others is not None else ram_models()
    total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
    need = OVERHEAD + cache_ram_mib * MiB + (0 if gpu else size + kv_bytes(ctx, size))
    headroom = max(2 * GiB, total * 15 // 100)  # the desktop and its apps keep this much
    cap = need + need // 4
    argv = [server, "-m", model, "--host", "127.0.0.1", "--port", str(port), "-c", str(ctx), "-np", "1",
            "--cache-ram", str(cache_ram_mib), "-ngl", "99" if gpu else "0", *(extra or [])]
    if not gpu and others and not allow_second:
        return Plan(need, avail, headroom, cap, False,
                    "another llama-server already holds its model in system RAM; run the two one after "
                    "the other, put this one on the GPU, or pass --allow-second", argv)
    if need + headroom > avail:
        return Plan(need, avail, headroom, cap, False,
                    f"needs {need / GiB:.1f} GiB plus {headroom / GiB:.1f} GiB headroom, only "
                    f"{avail / GiB:.1f} GiB available; use the GPU, a smaller context or a smaller model",
                    argv)
    return Plan(need, avail, headroom, cap, True, "fits", argv)


def capped(argv: list[str], cap: int, name: str) -> list[str]:
    """Wrap in a systemd user scope with a hard memory cap and no swap, where systemd exists."""
    if shutil.which("systemd-run") is None:
        return argv
    return ["systemd-run", "--user", "--scope", "--quiet", f"--unit={name}", "-p", f"MemoryMax={cap}",
            "-p", "MemorySwapMax=0", "--", *argv]


def serve(model: str, port: int, gpu: bool, ctx: int = 16384, cache_ram_mib: int = CACHE_RAM_MIB,
          server: str | None = None, allow_second: bool = False, dry_run: bool = False,
          extra: list[str] | None = None) -> int:
    server = server or os.environ.get("MAID_LLAMA_SERVER") or shutil.which("llama-server") or "llama-server"
    p = plan(model, port, gpu, ctx, cache_ram_mib, server, allow_second, extra)
    print(f"memory: need {p.need / GiB:.1f} GiB, available {p.available / GiB:.1f} GiB, "
          f"headroom {p.headroom / GiB:.1f} GiB, cap {p.cap / GiB:.1f} GiB", flush=True)
    if not p.ok:
        print(f"refused: {p.reason}", flush=True)
        return 2
    cmd = capped(p.argv, p.cap, f"maid-llama-{port}")
    print(" ".join(cmd), flush=True)
    if dry_run:
        return 0
    beyond = [why for cond, why in (
        (allow_second, "a second model in RAM"), (cache_ram_mib > CACHE_RAM_MIB, f"cache {cache_ram_mib} MiB"),
        (bool(extra), f"extra arguments {' '.join(extra or [])}"),
        (server != (shutil.which("llama-server") or "llama-server"), f"server binary {server}")) if cond]
    if beyond:  # outside the default plan: the user decides, not a model or a script
        try:
            require_user("memory-limits", f"maid serve {model} on port {port}: {'; '.join(beyond)}")
        except Refused as e:
            print(f"refused: {e}", flush=True)
            return 3
    return subprocess.call(cmd)

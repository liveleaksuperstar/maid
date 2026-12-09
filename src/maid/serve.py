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

Apple Silicon has unified memory: Metal's "GPU" weights and KV cache are system RAM, so on
Darwin they are counted in both modes, available memory comes from vm_stat, other servers are
found with ps, and the cap is enforced by polling the server's resident size (no systemd). On
Linux with an amdgpu card, free VRAM is read from sysfs and a GPU plan that does not fit in it
is refused (docs/REVIEW.md P1).
"""

from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

from .authority import Refused, require_user

GiB = 1 << 30
MiB = 1 << 20
OVERHEAD = 1 * GiB  # runtime, buffers, compute graph on the host
CACHE_RAM_MIB = 512  # llama-server's own default is 8192


VRAM_OVERHEAD = 512 * MiB  # compute buffers on the card
DESKTOP_VRAM = 768 * MiB  # what a compositor and browser keep on the card


@dataclass
class Plan:
    need: int  # bytes of RAM the server is expected to use
    available: int  # MemAvailable
    headroom: int
    cap: int  # MemoryMax for the scope
    ok: bool
    reason: str
    argv: list[str]


def darwin_meminfo(vm_stat: str, memsize: int) -> dict[str, int]:
    """MemTotal and MemAvailable from `vm_stat` text and `sysctl -n hw.memsize`: free, inactive and
    speculative pages can be handed to a new process without swapping."""
    m = re.search(r"page size of (\d+) bytes", vm_stat)
    page = int(m[1]) if m else 16384
    pages = {k.strip().lower(): int(v) for k, v in re.findall(r'^"?([A-Za-z -]+)"?:\s+(\d+)\.', vm_stat, re.M)}
    avail = sum(pages.get(k, 0) for k in ("pages free", "pages inactive", "pages speculative"))
    return {"MemTotal": memsize, "MemAvailable": avail * page}


def _darwin_meminfo() -> dict[str, int]:
    try:  # both ship with macOS; calling them from the launcher is within its exception
        vm = subprocess.run(["vm_stat"], capture_output=True, text=True, timeout=5).stdout
        size = int(subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=5).stdout)
        return darwin_meminfo(vm, size)
    except (OSError, ValueError, subprocess.SubprocessError):
        total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
        return {"MemTotal": total, "MemAvailable": total // 2}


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
        if sys.platform == "darwin":
            return _darwin_meminfo()
        total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
        out = {"MemTotal": total, "MemAvailable": total // 2}  # no /proc/meminfo: assume half
    return out


def vram(root: str = "/sys/class/drm") -> dict[str, int] | None:
    """Total and used VRAM of the largest amdgpu card, from sysfs; None when there is none."""
    best = None
    for dev in glob.glob(os.path.join(root, "card*", "device")):
        try:
            with open(os.path.join(dev, "mem_info_vram_total")) as f:
                total = int(f.read())
            with open(os.path.join(dev, "mem_info_vram_used")) as f:
                used = int(f.read())
        except (OSError, ValueError):
            continue
        if best is None or total > best["total"]:
            best = {"total": total, "used": used}
    return best


def kv_bytes(ctx: int, gguf_bytes: int, per_token: int | None = None) -> int:
    """KV cache size. From the GGUF header when it says (per_token, gguf.kv_per_token); otherwise
    about 64 KiB per token for a 9B at f16, scaled by model size."""
    if per_token is None:
        per_token = max(16 * 1024, int(64 * 1024 * gguf_bytes / (5.5 * GiB)))
    return ctx * per_token


def model_bytes(model: str, ctx: int) -> tuple[int, int, int]:
    """(file size, weights on the card, KV cache) for a GPU plan. The header gives the attention
    layout and the tensor sizes; a file it cannot read is sized from its length, as before."""
    from . import gguf

    size = os.path.getsize(model)
    parsed = gguf.read(model)
    if parsed is None:
        return size, size, kv_bytes(ctx, size)
    meta, sizes = parsed
    return size, gguf.gpu_weights(sizes) or size, kv_bytes(ctx, size, gguf.kv_per_token(meta))


def _ps_llama() -> list[str]:
    try:
        out = subprocess.run(["ps", "-axo", "command="], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    return [ln.strip() for ln in out.splitlines() if ln.strip() and os.path.basename(ln.split()[0]) == "llama-server"]


def ram_models(proc: str = "/proc", platform: str | None = None) -> list[str]:
    """Command lines of running llama-servers that keep their weights in system RAM. On Apple
    Silicon every llama-server does (unified memory)."""
    if (platform or sys.platform) == "darwin":
        return _ps_llama()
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


# Arguments that change neither memory nor where the server listens: no confirmation needed (D1.2).
# --jinja uses the model's own chat template (needed for Qwen's tool and JSON formats); -fa picks
# flash attention, which only lowers memory.
PLAIN_EXTRA = (("--jinja",), ("-fa", "on"), ("-fa", "auto"), ("-fa", "off"), ("--flash-attn", "on"),
               ("--flash-attn", "auto"), ("--flash-attn", "off"))


def plain_extra(extra: list[str] | None) -> bool:
    """True when every extra argument is one of PLAIN_EXTRA (or there are none)."""
    rest = list(extra or [])
    while rest:
        hit = next((p for p in PLAIN_EXTRA if tuple(rest[:len(p)]) == p), None)
        if hit is None:
            return False
        rest = rest[len(hit):]
    return True


def plan(model: str, port: int, gpu: bool, ctx: int = 16384, cache_ram_mib: int = CACHE_RAM_MIB,
         server: str = "llama-server", allow_second: bool = False, extra: list[str] | None = None,
         mem: dict[str, int] | None = None, others: list[str] | None = None, platform: str | None = None,
         gpu_mem: dict[str, int] | None | bool = False) -> Plan:
    """gpu_mem: VRAM {"total", "used"} for tests; False means read it (Linux), None means unknown."""
    platform = platform or sys.platform
    unified = platform == "darwin"  # Metal: weights and KV cache on the "GPU" are system RAM
    size, card_weights, kv = model_bytes(model, ctx)
    mem = mem if mem is not None else meminfo()
    others = others if others is not None else ram_models(platform=platform)
    total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
    weights = size + kv  # in system RAM (CPU, or Metal's unified memory) every tensor counts
    need = OVERHEAD + cache_ram_mib * MiB + (weights if unified or not gpu else 0)
    headroom = max(2 * GiB, total * 15 // 100)  # the desktop and its apps keep this much
    cap = need + need // 4
    argv = [server, "-m", model, "--host", "127.0.0.1", "--port", str(port), "-c", str(ctx), "-np", "1",
            "--cache-ram", str(cache_ram_mib), "-ngl", "99" if gpu else "0", *(extra or [])]
    if gpu and not unified:  # a discrete card: the weights, KV cache and compute buffers must fit in VRAM
        card = vram() if gpu_mem is False else gpu_mem
        if card:
            vneed, vfree = card_weights + kv + VRAM_OVERHEAD, card["total"] - card["used"] - DESKTOP_VRAM
            if vneed > vfree:
                return Plan(need, avail, max(2 * GiB, total * 15 // 100), need + need // 4, False,
                            f"needs {vneed / GiB:.1f} GiB of VRAM (weights, KV cache, buffers), only "
                            f"{max(vfree, 0) / GiB:.1f} GiB free after {DESKTOP_VRAM / GiB:.2f} GiB for the "
                            "desktop; use a smaller context or model, or the CPU", argv)
    if (not gpu or unified) and others and not allow_second:
        return Plan(need, avail, headroom, cap, False,
                    "another llama-server already holds its model in system RAM; run the two one after "
                    "the other, put this one on the GPU, or pass --allow-second", argv)
    if need + headroom > avail:
        return Plan(need, avail, headroom, cap, False,
                    f"needs {need / GiB:.1f} GiB plus {headroom / GiB:.1f} GiB headroom, only "
                    f"{avail / GiB:.1f} GiB available; use the GPU, a smaller context or a smaller model",
                    argv)
    return Plan(need, avail, headroom, cap, True, "fits", argv)


def rss(pid: int) -> int | None:
    """Resident size of a process in bytes (ps works on macOS and Linux)."""
    try:
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, timeout=5).stdout
        return int(out.split()[0]) * 1024 if out.split() else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def supervise(proc: subprocess.Popen, cap: int, poll: float = 1.0, measure=rss) -> threading.Thread:
    """Where no scope can cap the server (macOS), poll its resident size and stop it at the cap,
    so the server, not the desktop, is what goes."""
    def watch():
        while proc.poll() is None:
            n = measure(proc.pid)
            if n is not None and n > cap:
                print(f"maid serve: server uses {n / GiB:.1f} GiB, over its cap of {cap / GiB:.1f} GiB: "
                      "stopping it", flush=True)
                proc.terminate()
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                return
            time.sleep(poll)
    t = threading.Thread(target=watch, name="maid-serve-cap", daemon=True)
    t.start()
    return t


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
        (not plain_extra(extra), f"extra arguments {' '.join(extra or [])}"),
        (server != (shutil.which("llama-server") or "llama-server"), f"server binary {server}")) if cond]
    if beyond:  # outside the default plan: the user decides, not a model or a script
        try:
            require_user("memory-limits", f"maid serve {model} on port {port}: {'; '.join(beyond)}")
        except Refused as e:
            print(f"refused: {e}", flush=True)
            return 3
    if cmd is p.argv:  # no systemd scope: cap by supervision instead
        proc = subprocess.Popen(cmd)
        supervise(proc, p.cap)
        try:
            return proc.wait()
        except KeyboardInterrupt:
            proc.terminate()
            return proc.wait()
    return subprocess.call(cmd)

"""System RAM accounting and a guard for the fine-tune scripts (docs/FINETUNE.md, "System RAM").

The PC that trains has 16 GB, a desktop, and a disk that cannot be unlocked without its owner, so a
job that runs the machine out of memory is the one failure that is not recoverable from afar. The
queue runs each job in a cgroup capped at 6 GB with no swap; this module keeps the scripts well
under that and says what they used.

Two numbers matter and /proc reports both:
  - anonymous memory (RssAnon + RssShmem): what the process allocated itself. The kernel cannot
    drop it, so it is what a memory cap kills for. The guard watches this.
  - VmHWM (peak resident set): adds file pages mapped in, here mostly the safetensors and GGUF
    files the scripts read through mmap. Those are clean and the kernel drops them under
    pressure, so VmHWM overstates what the job needs; it is reported because it is the usual
    yardstick.
The cgroup's own memory.peak (page cache included) is reported too when the job runs in one.

RamGuard samples every 50 ms in a thread and ends the process (exit code 3, with a JSON line on
stderr) when anonymous memory passes the limit, before the cap's OOM kill would. A spike shorter
than the sampling interval can slip past it; the cap is the backstop for that.
"""

from __future__ import annotations

import json
import os
import sys
import threading

GIB = 2 ** 30
EXIT_RAM = 3


def status() -> dict[str, int]:
    """Memory fields of /proc/self/status, in bytes (Linux; empty elsewhere)."""
    out = {}
    try:
        with open("/proc/self/status") as f:
            for line in f:
                k, _, v = line.partition(":")
                if k.startswith(("Vm", "Rss")):
                    parts = v.split()
                    if parts and parts[0].isdigit():
                        out[k] = int(parts[0]) * 1024
    except OSError:
        pass
    return out


def anon(st: dict[str, int] | None = None) -> int:
    st = st if st is not None else status()
    return st.get("RssAnon", 0) + st.get("RssShmem", 0)


def cgroup_file(name: str) -> str | None:
    try:
        with open("/proc/self/cgroup") as f:
            for line in f:
                if line.startswith("0::"):
                    p = os.path.join("/sys/fs/cgroup", line.strip()[3:].lstrip("/"), name)
                    return p if os.path.exists(p) else None
    except OSError:
        pass
    return None


def cgroup_value(name: str) -> int | None:
    p = cgroup_file(name)
    if not p:
        return None
    try:
        with open(p) as f:
            v = f.read().strip()
        return None if v == "max" else int(v)
    except (OSError, ValueError):
        return None


def cgroup_stat() -> dict[str, int]:
    """anon, shmem and file bytes the job's cgroup is charged (memory.stat), or {} outside one."""
    p = cgroup_file("memory.stat")
    out = {}
    if p:
        try:
            with open(p) as f:
                for line in f:
                    k, _, v = line.partition(" ")
                    if k in ("anon", "shmem", "file", "kernel", "unevictable"):
                        out[k] = int(v)
        except (OSError, ValueError):
            pass
    return out


def amdgpu() -> dict[str, int]:
    """VRAM and GTT (system RAM the GPU driver pins; not charged to the cgroup) in use, from sysfs."""
    import glob
    out = {}
    for name in ("vram", "gtt"):
        vals = []
        for p in glob.glob(f"/sys/class/drm/card*/device/mem_info_{name}_used"):
            try:
                with open(p) as f:
                    vals.append(int(f.read()))
            except (OSError, ValueError):
                pass
        if vals:
            out[name] = max(vals)
    return out


def breakdown() -> dict[str, float]:
    """Every number that could explain a RAM rise, in GiB: the process's own (anonymous, shared
    memory, file pages), what the cgroup is charged, and the GPU driver's VRAM and GTT."""
    st = status()
    out = {"rss_anon": st.get("RssAnon", 0), "rss_shmem": st.get("RssShmem", 0), "rss_file": st.get("RssFile", 0)}
    out.update({f"cg_{k}": v for k, v in cgroup_stat().items()})
    out.update(amdgpu())
    return {k: round(v / GIB, 3) for k, v in out.items()}


class RamGuard:
    def __init__(self, limit_gib: float, every: float = 0.05, label: str = ""):
        self.limit = int(limit_gib * GIB) if limit_gib > 0 else 0
        cap = cgroup_value("memory.max")
        if cap and self.limit and self.limit > cap - GIB // 2:
            # stay half a GiB under the job's own cap, whatever was asked
            self.limit = cap - GIB // 2
        self.every, self.label = every, label
        self.peak = anon()
        self.marks: dict[str, float] = {}
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True, name="ram-guard")
        self._t.start()

    def _run(self):
        while not self._stop.wait(self.every):
            a = anon()
            self.peak = max(self.peak, a)
            if self.limit and a > self.limit:
                sys.stderr.write(json.dumps({"ram_limit": True, "label": self.label,
                                             "anon_gib": round(a / GIB, 2),
                                             "limit_gib": round(self.limit / GIB, 2), "marks": self.marks,
                                             "breakdown_gib": breakdown()}) + "\n")
                sys.stderr.flush()
                os._exit(EXIT_RAM)

    def now(self) -> int:
        a = anon()
        self.peak = max(self.peak, a)
        return a

    def mark(self, name: str) -> float:
        """Record anonymous memory now (GiB) under a name, for the report."""
        v = round(self.now() / GIB, 2)
        self.marks[name] = v
        return v

    def headroom(self) -> int:
        """Bytes left under the limit (a large number when there is no limit)."""
        return (self.limit - self.now()) if self.limit else 1 << 50

    def report(self) -> dict:
        st = status()
        out = {"ram_anon_peak_gib": round(max(self.peak, anon(st)) / GIB, 2),
               "ram_vmhwm_gib": round(st.get("VmHWM", 0) / GIB, 2),
               "ram_limit_gib": round(self.limit / GIB, 2) if self.limit else None,
               "ram_marks_gib": dict(self.marks)}
        peak = cgroup_value("memory.peak")
        if peak is not None:
            out["cgroup_peak_gib"] = round(peak / GIB, 2)
            out["cgroup_max_gib"] = (round(cgroup_value("memory.max") / GIB, 2)
                                     if cgroup_value("memory.max") else None)
        return out

    def stop(self):
        self._stop.set()


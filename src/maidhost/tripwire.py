"""Host tripwires and the kill levels they pull (SANDBOX.md, layers 6 and 7).

Tripwires look for things that must never happen, whatever exploit caused them. Each check turns
an observation into a level:

- K1, run kill: destroy this run's VM. For things the sample may do without escaping (probing the
  host's address from the guest, hitting its memory cap).
- K2, host kill: power the host off now. For anything that means code is running where it should
  not: a process under the VMM's user that is not the VMM, a shell, a canary read, a write to the
  host's system files, the host itself sending a packet, a VMM crash, or a check that failed.

Fail closed: a check that raises, or a source that stops answering, is K2.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Callable

K1, K2 = "K1", "K2"
VMM_NAMES = {"firecracker", "jailer", "qemu-system-x86", "qemu-system-x86_64", "qemu-kvm"}
SHELLS = {"sh", "bash", "dash", "zsh", "ash", "busybox", "ksh", "csh", "tcsh", "fish", "python3", "python", "perl",
          "ruby", "nc", "ncat", "socat", "curl", "wget"}


@dataclass
class Alarm:
    level: str
    wire: str
    detail: str
    t: float = field(default_factory=time.time)

    def as_json(self) -> dict:
        return {"t": self.t, "level": self.level, "wire": self.wire, "detail": self.detail[:300]}


def _status(root: str, pid: str) -> dict[str, str]:
    out = {}
    with open(os.path.join(root, "proc", pid, "status"), "rb") as f:
        for line in f.read(8192).decode("utf-8", "replace").splitlines():
            k, _, v = line.partition(":")
            out[k] = v.strip()
    return out


def processes(root: str = "/") -> dict[int, tuple[str, int, int]]:
    """pid -> (name, real uid, parent pid), read from /proc."""
    out = {}
    for pid in os.listdir(os.path.join(root, "proc")):
        if not pid.isdigit():
            continue
        try:
            st = _status(root, pid)
            out[int(pid)] = (st.get("Name", "?"), int(st.get("Uid", "0").split()[0]), int(st.get("PPid", "0")))
        except (OSError, ValueError):
            continue  # it exited while we looked
    return out


def check_processes(procs: dict[int, tuple[str, int, int]], vmm_uids: set[int], baseline: set[str],
                    allowed_new: set[str]) -> list[Alarm]:
    alarms = []
    for pid, (name, uid, _ppid) in sorted(procs.items()):
        if uid in vmm_uids and name not in VMM_NAMES:
            alarms.append(Alarm(K2, "vmm-user-process", f"pid {pid} {name!r} runs as the VMM's user {uid}"))
        elif name in SHELLS and name not in baseline and name not in allowed_new:
            alarms.append(Alarm(K2, "unexpected-shell", f"pid {pid} {name!r} (uid {uid}) started during a run"))
        elif name not in baseline and name not in allowed_new and name not in VMM_NAMES:
            alarms.append(Alarm(K2, "unexpected-process", f"pid {pid} {name!r} (uid {uid}) is not on the allowlist"))
    return alarms


AUDIT_KEYS = {"maid_canary": "canary-read", "maid_exec": "unexpected-exec", "maid_sysfile": "system-file-write",
              "maid_module": "kernel-module", "maid_ptrace": "ptrace"}


def audit_rules(canaries: list[str], vmm_uid: int) -> str:
    """auditd rules whose hits this module watches for (key=maid_*)."""
    lines = ["-D", "-b 8192", "-f 2"]  # -f 2: panic if auditd cannot record (fail closed)
    for c in canaries:
        lines.append(f"-w {c} -p r -k maid_canary")
    for d in ("/etc", "/usr", "/boot", "/root/.ssh"):
        lines.append(f"-w {d} -p wa -k maid_sysfile")
    lines += [f"-a always,exit -F arch=b64 -S execve -F uid={vmm_uid} -k maid_exec",
              "-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,kexec_load,kexec_file_load -k maid_module",
              "-a always,exit -F arch=b64 -S ptrace -k maid_ptrace",
              "-e 2"]  # immutable until reboot
    return "\n".join(lines) + "\n"


def check_audit_lines(lines: list[str], allowed_exec_comms: set[str] = frozenset()) -> list[Alarm]:
    alarms = []
    for line in lines:
        for key, wire in AUDIT_KEYS.items():
            if f'key="{key}"' in line:
                if key == "maid_exec" and any(f'comm="{c}"' in line for c in allowed_exec_comms):
                    continue
                alarms.append(Alarm(K2, wire, line[:300]))
    return alarms


def check_counters(nft_json: str) -> list[Alarm]:
    """`nft -j list counters`: dropped_out or dropped_fwd above zero means the host itself tried to
    send or route (K2); dropped_in means the guest probed the host (K1, the run is ended and flagged)."""
    try:
        doc = json.loads(nft_json)
        items = [x["counter"] for x in doc["nftables"] if "counter" in x]
    except (ValueError, KeyError, TypeError) as e:
        return [Alarm(K2, "counters-unreadable", str(e))]
    seen = {c.get("name"): c.get("packets", 0) for c in items}
    alarms = []
    for name in ("dropped_in", "dropped_out", "dropped_fwd"):
        if name not in seen:
            alarms.append(Alarm(K2, "counter-missing", f"{name} is gone from the ruleset"))
        elif seen[name]:
            lvl = K1 if name == "dropped_in" else K2
            alarms.append(Alarm(lvl, f"egress-{name}", f"{seen[name]} packet(s) {name}"))
    return alarms


def check_vmm_exit(returncode: int | None, timed_out: bool) -> list[Alarm]:
    """A VMM that exits other than by our own kill at the time cap is treated as a possible escape
    attempt: a seccomp kill, an abort and a crash all look like this."""
    if returncode is None or timed_out:
        return []
    if returncode != 0:
        return [Alarm(K2, "vmm-crash", f"VMM exited with {returncode}")]
    return []


class Watch:
    """Runs every check once per tick; on an alarm, logs it and pulls the level's lever. A check that
    raises is itself an alarm (K2)."""

    def __init__(self, checks: list[Callable[[], list[Alarm]]], kill_run: Callable[[], None],
                 kill_host: Callable[[], None], log: Callable[[dict], None]):
        self.checks, self.kill_run, self.kill_host, self.log = checks, kill_run, kill_host, log
        self.fired: list[Alarm] = []

    def tick(self) -> list[Alarm]:
        alarms: list[Alarm] = []
        for c in self.checks:
            try:
                alarms += c()
            except Exception as e:  # noqa: BLE001 - fail closed on anything
                alarms.append(Alarm(K2, "check-failed", f"{getattr(c, '__name__', c)}: {type(e).__name__}: {e}"))
        for a in alarms:
            self.log(a.as_json())
        self.fired += alarms
        if any(a.level == K2 for a in alarms):
            self.kill_host()
        elif alarms:
            self.kill_run()
        return alarms

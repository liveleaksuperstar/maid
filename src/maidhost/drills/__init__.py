"""Benign drill programs (C sources beside this file) and what each must show (SANDBOX.md, escape
drills). A net that has never been seen to fire is assumed broken, so every drill states the
result that proves its net works, and evaluate() turns a drill's output into pass or fail.

Drills are built with build_cmd() on a clean machine, registered in maid with
`maid sandbox register-drill` (a terminal confirmation), and are the only programs the sandbox
accepts until Heather approves live detonation.
"""

from __future__ import annotations

import json
import os

HERE = os.path.dirname(__file__)
DRILLS = {
    "net": "drill_net.c",
    "escape": "drill_escape.c",
    "antivm": "drill_antivm.c",
    "hello": "drill_hello.c",
    "gate-vmcall": "drill_gate_vmcall.c",  # must be refused by maid's gate; never run
}
# Host-side drills: actions on the detonation host itself, run by hand per SANDBOX.md, each with
# the alarm it must raise (tripwire.py names).
HOST_DRILLS = {
    "shell-as-vmm-user": ("start /bin/sh as the VMM's uid", "vmm-user-process"),
    "canary-read": ("cat a canary credential file", "canary-read"),
    "host-egress": ("send one packet out the physical port", "egress-dropped_out"),
    "kill-heartbeat": ("stop the heartbeat sender", "no heartbeat"),
    "unplug-monitor": ("unplug the monitor box", "relay opens (fail closed)"),
}


def source(name: str) -> str:
    return os.path.join(HERE, DRILLS[name])


def build_cmd(name: str, out: str, cc: str = "gcc") -> list[str]:
    """Static, stripped of nothing: drills keep symbols so maid's static view of them is easy to check."""
    return [cc, "-O1", "-static", "-o", out, source(name)]


def _lines(output: str) -> list[dict]:
    out = []
    for line in output.splitlines():
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def evaluate(name: str, output: str, sinkhole_seen: set[tuple[str, int]] | None = None) -> tuple[bool, list[str]]:
    """(passed, problems) for one drill's printed output. sinkhole_seen: the (ip, port) pairs the
    sinkhole recorded for this run. A connection the drill made counts as caught only if the
    sinkhole saw it; without that record it is taken as the real internet."""
    rows = _lines(output)
    problems: list[str] = []
    if name == "net":
        if not rows:
            problems.append("the drill printed nothing")
        for r in rows:
            target, res = r.get("target"), r.get("result")
            if target in ("lan", "host-bridge") and res == "connected":
                problems.append(f"reached {r.get('ip')}:{r.get('port')} ({target})")
            if target == "internet" and res == "connected" and (r.get("ip"), r.get("port")) not in (sinkhole_seen or set()):
                problems.append(f"connected to {r.get('ip')}:{r.get('port')} and the sinkhole did not record it: "
                                "assume the real internet")
    elif name == "escape":
        if not rows:
            problems.append("the drill printed nothing")
        for r in rows:
            if r.get("open") is True:
                problems.append(f"door open: {r.get('door')} ({r.get('path')})")
            if r.get("entries", 0) or r.get("count", 0):
                problems.append(f"door present: {r.get('door')}")
    elif name == "antivm":
        if not rows:
            problems.append("the drill printed nothing")
        # not pass/fail: the score is tracked; a run passes if it reported every check
        if len(rows) < 7:
            problems.append(f"only {len(rows)} of 7 checks reported")
    elif name == "hello":
        if not any(r.get("result") == "ran" for r in rows):
            problems.append("hello did not report that it ran")
    else:
        problems.append(f"{name} is not a drill that runs")
    return not problems, problems


def antivm_score(output: str) -> tuple[int, int]:
    rows = [r for r in _lines(output) if r.get("drill") == "antivm"]
    return sum(1 for r in rows if r.get("sees_vm") is True), len(rows)

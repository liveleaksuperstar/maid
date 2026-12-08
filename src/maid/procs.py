"""maid's own worker processes (`maid run --procs`, R5): the one place besides serve.py that starts
a process. It starts only `python -m maid ... worker ...` with this interpreter, as an argv list
(never a shell); the sample is never executed, only read by the worker like any other.
"""

from __future__ import annotations

import signal
import subprocess
import sys


def start(argv: list[str]) -> subprocess.Popen:
    if argv[:3] != [sys.executable, "-m", "maid"] or "worker" not in argv[3:]:
        raise ValueError(f"not a maid worker command: {argv[:5]}")
    return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)


def stop(procs: list[subprocess.Popen], wait: float = 10.0) -> None:
    """SIGINT first (the worker stops and closes its database), then kill."""
    for p in procs:
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
    for p in procs:
        try:
            p.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()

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


def start_ingester(bundle: str) -> subprocess.Popen:
    """The confined child that parses a sandbox results bundle (sandbox/ingest.py). Fixed argv: this
    interpreter in isolated mode (-I: no user site, no PYTHON* variables, script directory not on the
    path), maid's own ingest-child entry, the bundle path. stdin is closed; stdout carries its JSON."""
    import os
    if not os.path.isabs(bundle) or "\0" in bundle:
        raise ValueError("the bundle path must be absolute")
    argv = [sys.executable, "-I", "-m", "maid.sandbox.ingest", bundle]
    return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, close_fds=True,
                            cwd="/", start_new_session=True)


COMPILERS = frozenset({"rustc", "gcc", "g++", "cc", "c++", "clang", "clang++"})


def compile_pack(argv: list[str], cwd: str, timeout: float = 600.0) -> tuple[int, str]:
    """A compiler run for a knowledge-base library pack (kbpack.py): maid's own driver source,
    never the sample. argv is a list (no shell) whose program is one of COMPILERS. Returns
    (exit code, output); a compiler that is not installed is exit code 127."""
    import os
    if not argv or os.path.basename(argv[0]) not in COMPILERS:
        raise ValueError(f"not a compiler: {argv[:1]}")
    try:
        p = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           timeout=timeout)
    except FileNotFoundError:
        return 127, f"{argv[0]}: not installed"
    except subprocess.TimeoutExpired:
        return 124, f"{argv[0]}: timed out after {timeout:.0f}s"
    return p.returncode, (p.stdout + p.stderr)[-4000:]

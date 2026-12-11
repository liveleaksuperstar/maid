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


# ---------------------------------------------------------------------------------------------------
# Confined trusted runs (trace.py, docs/TRACE.md). The only place maid runs a program it analyses, and
# only after risk.decide() said yes: the user marked this exact file (by sha256) as trusted, the risky
# switch is off for this run, and no malware signal matched. The program runs under gdb, both inside:
#   - util-linux `unshare`: new user, network, PID and mount namespaces with a fresh /proc. No network
#     interface but a downed loopback (the tracer checks this before it starts the program and stops if
#     not), and gdb is PID 1's only child: when the run ends or is killed, everything it started dies;
#   - limits: address space, CPU seconds, file size, open files, no core dumps;
#   - an empty environment (the tracer resets the program's), a fresh temporary directory as working
#     directory and HOME, stdin from a file or /dev/null;
#   - a wall-clock timeout, after which the whole process group is killed.
# Fail closed: no unshare, or namespaces this host refuses, and nothing runs.

TRACE_EXIT_NO_CONFINEMENT = 125
CONFINE = ["--user", "--map-current-user", "--net", "--pid", "--fork", "--mount-proc", "--kill-child"]


def _limits(mem: int, cpu: int, fsize: int) -> None:  # runs in the child, between fork and exec
    import os
    import resource
    try:
        for lim, v in ((resource.RLIMIT_AS, mem), (resource.RLIMIT_CPU, cpu), (resource.RLIMIT_FSIZE, fsize),
                       (resource.RLIMIT_CORE, 0), (resource.RLIMIT_NOFILE, 256)):
            resource.setrlimit(lim, (v, v))
    except BaseException:  # noqa: BLE001  no limits, no run
        os._exit(TRACE_EXIT_NO_CONFINEMENT)


def run_trace(unshare: str, gdb: str, script: str, program: str, args: list[str], spec: str, workdir: str,
              stdin: str | None, timeout: float, mem: int, fsize: int = 64 << 20) -> tuple[int | None, str]:
    """gdb, confined as above, running maid's tracer script on `program` (a copy inside workdir).
    Returns (the exit code, None on timeout; the last 4 KB of gdb's and the program's output)."""
    import os
    from importlib.resources import files
    ours = os.path.realpath(str(files("maid") / "data" / "gdbtrace.py"))
    if os.path.basename(gdb) != "gdb" or not os.path.isabs(gdb):
        raise ValueError(f"not gdb: {gdb}")
    if os.path.basename(unshare) != "unshare" or not os.path.isabs(unshare):
        raise ValueError(f"not unshare: {unshare}")
    if os.path.realpath(script) != ours:
        raise ValueError("not maid's tracer script")
    wd = os.path.realpath(workdir)
    for p in (program, spec) + ((stdin,) if stdin else ()):
        if not os.path.realpath(p).startswith(wd + os.sep):
            raise ValueError(f"{p} is not inside the run's working directory")
    if any("\0" in a for a in args):
        raise ValueError("an argument holds a NUL byte")
    argv = [unshare, *CONFINE, "--", gdb, "-nx", "-nh", "-batch", "-q", "-iex", "set auto-load off",
            "-iex", "set debuginfod enabled off", "-x", ours, "--args", program, *args]
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": wd, "MAID_TRACE_SPEC": spec}
    log = os.path.join(wd, "gdb.out")
    cpu = int(timeout) + 10
    with open(stdin or os.devnull, "rb") as fin, open(log, "wb") as fout:
        p = subprocess.Popen(argv, stdin=fin, stdout=fout, stderr=subprocess.STDOUT, env=env, cwd=wd,
                             close_fds=True, start_new_session=True,
                             preexec_fn=lambda: _limits(mem, cpu, fsize))
        try:
            code = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            code = None
            try:
                os.killpg(p.pid, signal.SIGKILL)  # unshare dies; --kill-child and PID 1 take the rest
            except OSError:
                pass
            p.wait()
    with open(log, "rb") as f:
        f.seek(max(0, os.path.getsize(log) - 4096))
        return code, f.read().decode("utf-8", "replace")

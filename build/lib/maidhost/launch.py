"""The only module in maidhost that starts a process. Each launcher takes an argv list (never a
shell) and runs one fixed, absolute binary, which must be owned by root and writable by nobody
else, so a compromised data directory cannot swap the binary maidhost runs."""

from __future__ import annotations

import os
import stat
import subprocess

BINARIES = {
    "jailer": "/usr/bin/jailer",
    "firecracker": "/usr/bin/firecracker",
    "nft": "/usr/sbin/nft",
    "poweroff": "/usr/sbin/poweroff",
}


class LaunchRefused(RuntimeError):
    pass


def trusted_binary(path: str, require_root: bool = True) -> None:
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise LaunchRefused(f"{path} is not a regular file")
    if require_root and st.st_uid != 0:
        raise LaunchRefused(f"{path} is not owned by root")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise LaunchRefused(f"{path} is writable by group or others")


def run(name: str, args: list[str], timeout: float = 30, binaries: dict[str, str] | None = None,
        require_root: bool = True, input_: bytes | None = None) -> subprocess.CompletedProcess:
    path = (binaries or BINARIES).get(name)
    if path is None:
        raise LaunchRefused(f"{name} is not a binary maidhost may start")
    if any(not isinstance(a, str) or "\0" in a for a in args):
        raise LaunchRefused("arguments must be strings without NUL")
    trusted_binary(path, require_root)
    return subprocess.run([path, *args], input=input_, capture_output=True, timeout=timeout, check=False,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}, close_fds=True)


def start(name: str, args: list[str], binaries: dict[str, str] | None = None,
          require_root: bool = True) -> subprocess.Popen:
    path = (binaries or BINARIES).get(name)
    if path is None:
        raise LaunchRefused(f"{name} is not a binary maidhost may start")
    if any(not isinstance(a, str) or "\0" in a for a in args):
        raise LaunchRefused("arguments must be strings without NUL")
    trusted_binary(path, require_root)
    return subprocess.Popen([path, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env={"PATH": "/usr/sbin:/usr/bin", "LANG": "C"},
                            close_fds=True, start_new_session=True)


def poweroff_now() -> None:
    """K2: power the host off without a clean shutdown. If even this fails, the monitor box's relay
    (K3) cuts power when the heartbeat stops."""
    try:
        run("poweroff", ["-ff"], timeout=5)
    finally:
        try:
            with open("/proc/sysrq-trigger", "w") as f:  # needs kernel.sysrq to allow it
                f.write("o")
        except OSError:
            pass

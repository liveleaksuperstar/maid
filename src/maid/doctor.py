"""`maid doctor`: what this machine gives maid, and what is wrong with it.

It reads versions and file modes and checks the audit chain; it starts nothing, sends nothing and
changes nothing except creating the state folder if it is missing (P3).
"""

from __future__ import annotations

import os
import shutil
import stat
import sys
from importlib import metadata

DEPS = ("pyelftools", "pefile", "iced-x86", "requests")
TOOLS = (("llama-server", "local model server (maid serve)"), ("gcc", "compiler for tests and maid eval"),
         ("clang", "second compiler for tests"), ("upx", "packed-sample tests"))


MLX_DEPS = ("mlx", "mlx-lm", "llguidance")


def mlx_rows(platform: str | None = None, machine: str | None = None) -> list[tuple[str, str, str]]:
    """On Apple Silicon: whether maid serve --engine mlx can start (its packages are installed).
    Elsewhere nothing: MLX does not run there."""
    platform = platform or sys.platform
    machine = machine or os.uname().machine
    if platform != "darwin" or machine != "arm64":
        return []
    rows = []
    for d in MLX_DEPS:
        try:
            rows.append(("ok", d, metadata.version(d)))
        except metadata.PackageNotFoundError:
            rows.append(("warn", d, "not installed; needed only for maid serve --engine mlx "
                                    "(pip install 'maid[mlx]')"))
    return rows


def checks() -> list[tuple[str, str, str]]:
    """(status, what, detail) rows; status is ok, warn or fail."""
    from . import authority

    out: list[tuple[str, str, str]] = []
    v = sys.version_info
    out.append(("ok" if v >= (3, 11) else "fail", "python", f"{v.major}.{v.minor}.{v.micro} ({sys.executable})"))
    for d in DEPS:
        try:
            out.append(("ok", d, metadata.version(d)))
        except metadata.PackageNotFoundError:
            out.append(("fail", d, "not installed"))
    for exe, why in TOOLS:
        path = shutil.which(exe)
        out.append(("ok" if path else "warn", exe, path or f"not found; needed only for {why}"))
    out.extend(mlx_rows())

    state = authority._state_dir()
    st = os.stat(state)
    private = not st.st_mode & (stat.S_IRWXG | stat.S_IRWXO) and st.st_uid == os.getuid()
    out.append(("ok" if private else "fail", "state folder",
                f"{state} mode {stat.S_IMODE(st.st_mode):o}" + ("" if private else
                                                                ": other users can read or write it; chmod 700")))
    key = os.path.join(state, "grant.key")
    if os.path.exists(key):
        km = stat.S_IMODE(os.stat(key).st_mode)
        out.append(("ok" if not km & 0o077 else "fail", "grant key", f"mode {km:o}"
                    + ("" if not km & 0o077 else ": chmod 600")))
    n, problems = authority.verify_audit()
    out.append(("ok" if not problems else "fail", "audit log",
                f"{n} entries, chain intact" if not problems else "; ".join(problems[:3])))
    return out


def main() -> int:
    rows = checks()
    width = max(len(w) for _, w, _ in rows)
    for status, what, detail in rows:
        print(f"{status:4}  {what:{width}}  {detail}")
    return 1 if any(s == "fail" for s, _, _ in rows) else 0

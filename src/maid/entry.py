"""The `maid` command's entry point. `maid doctor` and `maid --version` run before anything that
imports the dependencies doctor checks, so a missing one is reported instead of crashing the
command."""

from __future__ import annotations

import os
import sys


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args[:1] in (["--version"], ["-V"]):
        from . import __version__
        print(f"maid {__version__}")
        return 0
    if args[:1] == ["doctor"]:
        from .doctor import main as doctor
        return doctor()
    from .cli import main as cli
    try:
        return cli(args)
    except BrokenPipeError:
        # the reader went away (`maid thread ... | head`): not an error. Point stdout at devnull so
        # the interpreter's own flush at exit does not raise again.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0

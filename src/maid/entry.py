"""The `maid` command's entry point. `maid doctor` runs before anything that imports the
dependencies it checks, so a missing one is reported instead of crashing the command."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args[:1] == ["doctor"]:
        from .doctor import main as doctor
        return doctor()
    from .cli import main as cli
    return cli(args)

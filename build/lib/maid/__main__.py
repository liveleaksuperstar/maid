"""`python -m maid ...`, the same as the `maid` command (used to start worker processes)."""

import sys

from .entry import main

sys.exit(main(sys.argv[1:]))

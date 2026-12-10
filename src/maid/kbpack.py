"""Library packs for the knowledge base (U4): `maid kb pack rust|cxx|c|all`.

A pack is the knowledge-base entries of a toolchain's library code: maid compiles its own small
driver program (packs/pack.rs, pack.cpp, pack.c, which touch much of the library) with the local
toolchain, keeping symbols, and adds every library function of the build (kb.add_binary with
code_only), labelled with the library and the toolchain's version. libcode.py then recognises that
code in a stripped sample and the coordinator gives it library tasks instead of function tasks.

Why build, not ship: library code differs between toolchain versions, and the user's toolchain is
the one most likely to match the samples they build to test with. For samples from elsewhere, add
a build with symbols of the right version with `maid kb add BUILD --library NAME`. A pack adds
code the user's own compiler produced from maid's own source; the sample is never compiled or run.

MSVC's static runtime has no pack here: there is no MSVC on Linux or macOS. Add an MSVC build with
symbols by `maid kb add` (a PE whose symbols maid reads), labelled e.g. "MSVCRT 19.40".
"""

from __future__ import annotations

import os
import tempfile
from importlib import resources

from . import kb, procs
from .binary import open_binary
from .libcode import by_name

# name: (library label; C first, so glibc code in the static C++ build keeps its C label, version argv, build argvs given (src, out))
PACKS = {
    "c": ("C library", ["gcc", "--version"], "pack.c",
          [["gcc", "-O2", "-static", "-pthread", "{src}", "-o", "{out}", "-lm"]]),
    "rust": ("Rust std", ["rustc", "--version"], "pack.rs",
             [["rustc", "-O", "--crate-name", "maidpack", "{src}", "-o", "{out}"],
              ["rustc", "-C", "opt-level=0", "--crate-name", "maidpack", "{src}", "-o", "{out}"]]),
    "cxx": ("C++ standard library", ["g++", "--version"], "pack.cpp",
            [["g++", "-O2", "-static", "-pthread", "{src}", "-o", "{out}"],
             ["g++", "-O0", "-pthread", "{src}", "-o", "{out}"]]),
}


def _keep(name: str) -> bool:
    """A library function of the pack's build: not the driver's own (main, maidpack_*), except
    library code the driver instantiated (a Rust drop_glue for the driver's Vec<String>)."""
    if by_name(name):
        return True
    return "maidpack" not in name and name != "main"


def build(con, which: str, log=print) -> int:
    """Build one pack into the open knowledge base: the number of functions added."""
    label, version_argv, source, builds = PACKS[which]
    with tempfile.TemporaryDirectory(prefix="maid-pack-") as tmp:
        rc, out = procs.compile_pack(version_argv, tmp, timeout=60)
        if rc != 0:
            log(f"{which}: skipped, {out.strip().splitlines()[-1] if out.strip() else version_argv[0] + ' failed'}")
            return 0
        version = out.strip().splitlines()[0][:80]
        src = os.path.join(tmp, source)
        with open(src, "w", encoding="utf-8") as fh:
            fh.write(resources.files("maid").joinpath("packs", source).read_text(encoding="utf-8"))
        total = 0
        for k, argv in enumerate(builds):
            exe = os.path.join(tmp, f"pack{k}")
            rc, out = procs.compile_pack([a.format(src=src, out=exe) for a in argv], tmp)
            if rc != 0:
                tail = out.strip().splitlines()[-1] if out.strip() else ""
                log(f"{which}: build {' '.join(argv[1:3])} failed ({tail[:160]})")
                continue
            added, skipped = kb.add_binary(con, open_binary(exe), label, version, code_only=True, keep=_keep)
            log(f"{which}: {' '.join(argv[:3])}: added {added} functions of {label} ({version}); {skipped} too "
                "small or known")
            total += added
        return total

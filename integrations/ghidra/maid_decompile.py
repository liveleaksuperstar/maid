#!/usr/bin/env python3
"""Run Ghidra headless on a binary and write the decompiled-C export maid reads (`--decompiled`).

    python3 integrations/ghidra/maid_decompile.py ./prog --out prog.decomp.json
    maid run ./prog --decompiled prog.decomp.json

maid never starts Ghidra itself (docs/DECISIONS.md 19: no subprocesses in maid), so this wrapper
lives here, outside the package, and you run it. It is optional: without Ghidra maid works as before
on disassembly alone. Everything that can go wrong ends with one line on stderr and a non-zero exit,
never a half-written export:

  exit 0  the export was written and lists at least one function
  exit 2  Ghidra or Java was not found (set GHIDRA_INSTALL_DIR, or put analyzeHeadless on PATH)
  exit 3  Ghidra ran but failed, timed out, or wrote no functions (its log tail is printed)

Ghidra imports the binary into a throwaway project in a temporary folder, which is removed
afterwards. The script uses only the standard library and starts one process, analyzeHeadless,
with an argument list (no shell).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
EXPORT = "maid_export_decompiled.py"


def find_headless(explicit: str | None = None) -> str | None:
    """analyzeHeadless from --ghidra, $GHIDRA_INSTALL_DIR, or PATH."""
    for root in filter(None, (explicit, os.environ.get("GHIDRA_INSTALL_DIR"))):
        for name in ("analyzeHeadless", "analyzeHeadless.bat"):
            p = os.path.join(root, "support", name)
            if os.path.isfile(p):
                return p
        if os.path.isfile(root) and os.path.basename(root).startswith("analyzeHeadless"):
            return root
    return shutil.which("analyzeHeadless")


def check_export(path: str) -> int:
    """Number of functions in a finished export; raises ValueError for a missing or empty one."""
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    funcs = doc.get("functions") if isinstance(doc, dict) else None
    if not isinstance(funcs, list) or not funcs:
        raise ValueError("the export lists no functions")
    return len(funcs)


def decompile(binary: str, out: str, ghidra: str | None = None, timeout: float = 1800,
              log=lambda m: print(m, file=sys.stderr)) -> int:
    """Run the export; returns the exit code above. The export is written to `out` only on success."""
    if not os.path.isfile(binary):
        log(f"maid_decompile: no such file: {binary}")
        return 2
    headless = find_headless(ghidra)
    if headless is None:
        log("maid_decompile: Ghidra not found: set GHIDRA_INSTALL_DIR to Ghidra's folder (or pass --ghidra), "
            "or put analyzeHeadless on PATH. maid runs without it, on disassembly alone.")
        return 2
    if shutil.which("java") is None and not os.environ.get("JAVA_HOME"):
        log("maid_decompile: Java not found: Ghidra needs a JDK (17 or newer); set JAVA_HOME.")
        return 2
    with tempfile.TemporaryDirectory(prefix="maid-ghidra-") as tmp:
        part = os.path.join(tmp, "export.json")
        argv = [headless, tmp, "p", "-import", os.path.abspath(binary), "-scriptPath", HERE,
                "-postScript", EXPORT, part, "-deleteProject", "-analysisTimeoutPerFile", str(int(timeout))]
        try:
            proc = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  timeout=timeout + 120, check=False)
        except subprocess.TimeoutExpired:
            log(f"maid_decompile: Ghidra did not finish in {int(timeout + 120)} s; no export written")
            return 3
        except OSError as e:
            log(f"maid_decompile: could not start {headless}: {e}")
            return 2
        tail = proc.stdout.decode("utf-8", "replace").strip().splitlines()[-15:]
        try:
            n = check_export(part)
        except (OSError, ValueError) as e:
            log(f"maid_decompile: Ghidra exited {proc.returncode} without a usable export ({e}). Last lines:")
            for ln in tail:
                log("  " + ln)
            return 3
        os.makedirs(os.path.dirname(os.path.abspath(out)) or ".", exist_ok=True)
        shutil.move(part, out)
    log(f"maid_decompile: {n} functions written to {out}")
    log(f"next: maid run {binary} --decompiled {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("binary")
    ap.add_argument("--out", help="export path (default: BINARY.decomp.json beside the binary)")
    ap.add_argument("--ghidra", help="Ghidra's install folder (default $GHIDRA_INSTALL_DIR, then PATH)")
    ap.add_argument("--timeout", type=float, default=1800, help="seconds for Ghidra's analysis (default 1800)")
    a = ap.parse_args(argv)
    return decompile(a.binary, a.out or a.binary + ".decomp.json", a.ghidra, a.timeout)


if __name__ == "__main__":
    sys.exit(main())

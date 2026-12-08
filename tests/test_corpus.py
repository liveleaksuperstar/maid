"""Linked executables in every supported format, scored against their own symbol tables.

PE images are linked with lld-link against a stand-in C runtime DLL (tests/fixtures/crt.c) and
Mach-O images with ld64.lld, so no Windows SDK or macOS is needed. Skipped when the tools are
missing.
"""

import os
import shutil
import subprocess

import pytest

from maid.binary import Binary
from maid.cli import main as cli

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def tool(name):
    return shutil.which(name) or next(
        (p for p in (f"/opt/rocm/llvm/bin/{name}", f"/usr/lib/llvm-18/bin/{name}") if os.path.exists(p)), None)


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        pytest.skip(f"toolchain cannot build this: {r.stderr[:200]}")


def score(tmp_path, stripped, full):
    from maid.db import connect
    from maid.evaluate import score as sc

    out = str(tmp_path / "ev")
    assert cli(["run", stripped, "--out", out, "--quiet"]) == 0
    return sc(connect(os.path.join(out, "maid.db")), full), open(os.path.join(out, "report.md")).read()


@pytest.mark.parametrize("arch,machine", [("x86_64", "x64"), ("i686", "x86")])
def test_pe_linked_with_lld(tmp_path, arch, machine):
    link, clang = tool("lld-link"), shutil.which("clang")
    if not link or not clang:
        pytest.skip("needs clang and lld-link")
    t = f"{arch}-pc-windows-msvc"
    d = str(tmp_path)
    run([clang, "-target", t, "-O1", "-fno-builtin", "-c", f"{FIX}/crt.c", "-o", f"{d}/crt.obj"])
    run([link, "/nologo", "/dll", "/noentry", f"/machine:{machine}", f"{d}/crt.obj", f"/out:{d}/msvcrt.dll",
         f"/implib:{d}/msvcrt.lib"])
    run([clang, "-target", t, "-O1", "-fno-inline", "-c", f"{FIX}/sample.c", "-o", f"{d}/s.obj"])
    base = ["/nologo", "/entry:main", "/subsystem:console", f"/machine:{machine}", f"{d}/s.obj", f"{d}/msvcrt.lib"]
    run([link, *base, f"/out:{d}/s.exe"])
    run([link, *base, "/debug:symtab", f"/out:{d}/s_sym.exe", f"/pdb:{d}/s.pdb"])
    assert not Binary(f"{d}/s.exe").symbols and Binary(f"{d}/s_sym.exe").symbols
    s, md = score(tmp_path, f"{d}/s.exe", f"{d}/s_sym.exe")
    assert s.boundary_recall == 1.0 and s.boundary_precision == 1.0 and s.call_graph_recall == 1.0
    assert "puts@stub" in md and '"Access denied"' in md and "DJB2_HASH" in md


def test_macho_linked_with_ld64_lld(tmp_path):
    ld, clang, strip = tool("ld64.lld"), shutil.which("clang"), tool("llvm-strip")
    if not ld or not clang or not strip:
        pytest.skip("needs clang, ld64.lld and llvm-strip")
    d = str(tmp_path)
    run([clang, "-target", "x86_64-apple-macos11", "-O1", "-fno-inline", "-c", f"{FIX}/sample.c", "-o", f"{d}/s.o"])
    run([ld, "-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", "-undefined", "dynamic_lookup",
         "-e", "_main", f"{d}/s.o", "-o", f"{d}/s_sym"])
    run([strip, "-o", f"{d}/s", f"{d}/s_sym"])
    s, md = score(tmp_path, f"{d}/s", f"{d}/s_sym")
    assert s.boundary_recall == 1.0 and s.boundary_precision == 1.0 and s.call_graph_recall == 1.0
    assert "puts@stub" in md and 'which calls puts@stub after loading "Access denied"' in md

""""Complete" must mean the file was read (docs/REVIEW.md C1 to C4)."""

import os
import shutil
import struct
import subprocess

import pytest
from conftest import CC, HERE

from maid.binary import Binary
from maid.coordinator import Coordinator
from maid.heuristic import HeuristicModel
from maid.inventory import inventory
from maid.report import collect, markdown


def _run(path, tmp_path, name="run.db"):
    b = Binary(path)
    c = Coordinator(str(tmp_path / name), b, HeuristicModel(), log=lambda *_: None, timeout=120)
    return b, c, c.run()


def _claims(c):
    return [r[0] for r in c.con.execute(
        "SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'") if r[0]]


def _no_section_headers(src: str, dst: str) -> None:
    d = bytearray(open(src, "rb").read())
    assert d[4] == 2  # ELFCLASS64
    d[0x28:0x30] = b"\0" * 8  # e_shoff
    d[0x3C:0x40] = b"\0" * 4  # e_shnum, e_shstrndx
    open(dst, "wb").write(d)


def test_elf_without_section_headers_is_read_from_segments(elf_pair, tmp_path):
    """C1: sstrip-style file. Same functions as the stripped build (PLT stubs aside), a triage claim."""
    path = str(tmp_path / "noshdr")
    _no_section_headers(elf_pair[1], path)
    b, c, res = _run(path, tmp_path)
    assert b.from_segments and b.func_range_source == "eh_frame_hdr"
    assert res.status == "complete", res
    stripped = Binary(elf_pair[1])
    want = {i.lo for i in inventory(stripped) if i.kind == "func" and i.section == ".text"}
    got = {i.lo for i in inventory(b) if i.kind == "func"}
    assert want <= got, sorted(map(hex, want - got))
    claims = _claims(c)
    assert any("read from the program headers" in x for x in claims)
    assert any("calls puts@plt" in x for x in claims), [x for x in claims if "calls" in x][:5]


def test_no_executable_bytes_is_unreadable_not_blocked(elf_pair, tmp_path):
    """C1: nothing executable at all ends the run 'unreadable', with no Blocked task."""
    path = str(tmp_path / "nox")
    _no_section_headers(elf_pair[1], path)
    d = bytearray(open(path, "rb").read())
    phoff, phentsize, phnum = struct.unpack_from("<Q", d, 0x20)[0], *struct.unpack_from("<HH", d, 0x36)
    for i in range(phnum):
        off = phoff + i * phentsize
        if struct.unpack_from("<I", d, off)[0] == 1:  # PT_LOAD: clear PF_X
            struct.pack_into("<I", d, off + 4, struct.unpack_from("<I", d, off + 4)[0] & ~1)
    open(path, "wb").write(d)
    b, c, res = _run(path, tmp_path)
    assert res.status == "unreadable", res
    assert not res.coverage.blocked
    assert "unreadable: no executable bytes found" in markdown(collect(c.con))


def test_upx_packed_elf_gives_a_packing_claim_and_functions(tmp_path):
    """C1: a UPX-packed ELF keeps no section headers for its code; maid still reads it."""
    if shutil.which("upx") is None or shutil.which(CC) is None:
        pytest.skip("upx or compiler not available")
    exe = str(tmp_path / "big")
    r = subprocess.run([CC, "-O1", "-static", "-o", exe, os.path.join(HERE, "fixtures", "sample.c")],
                       capture_output=True)
    if r.returncode:
        pytest.skip("cannot link statically here")
    if subprocess.run(["upx", "-q", "-o", exe + ".upx", exe], capture_output=True).returncode:
        pytest.skip("upx refused the file")
    b, c, res = _run(exe + ".upx", tmp_path)
    assert [i for i in inventory(b) if i.kind == "func"]
    claims = _claims(c)
    assert any("packed" in x for x in claims), claims[:10]


def test_capped_sweep_is_reported_and_not_complete(elf_pair, tmp_path, monkeypatch):
    """C2: when the instruction cap cuts a section's sweep, bin evidence and the report say so and
    the run cannot end 'complete'."""
    import maid.binary as mb

    monkeypatch.setattr(mb, "MAX_SWEEP_INSNS", 60)
    b, c, res = _run(elf_pair[0], tmp_path)
    assert ".text" in b.sweep_cut
    assert res.status != "complete" and res.coverage.sweep_cut > 0
    assert any("The sweep of .text stopped at" in x for x in _claims(c))


def test_insn_is_compact():
    """C2: instructions use slots (no per-instruction __dict__)."""
    from maid.binary import Insn

    assert not hasattr(Insn(0, 1, "nop", "nop", "other"), "__dict__")


def test_duplicate_section_names_are_all_swept(tmp_path):
    """C3: one .text per function (clang -ffunction-sections, MSVC /Gy): every one is swept."""
    if shutil.which("clang") is None:
        pytest.skip("clang not available")
    src = tmp_path / "three.c"
    src.write_text("__attribute__((noinline)) int alpha(int x) { return x * 3; }\n"
                   "__attribute__((noinline)) int beta(int x) { return x ^ 5; }\n"
                   "int gamma_(int x) { return alpha(x) + beta(x); }\n")
    obj = str(tmp_path / "three.obj")
    r = subprocess.run(["clang", "--target=x86_64-pc-windows-msvc", "-O1", "-ffunction-sections", "-c", str(src),
                        "-o", obj], capture_output=True)
    if r.returncode:
        pytest.skip("clang cannot target COFF here")
    b = Binary(obj)
    texts = [s.name for s in b.exec_sections]
    assert len(texts) == 3 and len(set(texts)) == 3, texts
    sw = b.sweep()
    assert all(sw[n] for n in texts)
    b2, c, res = _run(obj, tmp_path)
    claims = _claims(c)
    for callee in ("alpha", "beta"):
        assert any("gamma_" in x and f"calls `{callee}`" in x or f"calls {callee}" in x for x in claims), \
            [x for x in claims if "calls" in x]


def test_string_inside_code_section_is_found(tmp_path):
    """C4: a constant placed in .text (MSVC, Delphi, merged .rdata) is a string claim; ordinary code
    bytes do not turn into strings."""
    if shutil.which(CC) is None:
        pytest.skip("compiler not available")
    src = tmp_path / "hidden.c"
    src.write_text(
        '__asm__(".section .text\\n.globl hidden\\nhidden: .asciz \\"https://c2.example.invalid/gate.php\\"\\n'
        '.globl short_one\\nshort_one: .asciz \\"cmd.exe\\"\\n.previous");\n'
        "extern const char hidden[], short_one[];\n"
        "int puts(const char *);\n"
        "int main(void) { puts(short_one); return puts(hidden); }\n")
    exe = str(tmp_path / "hidden")
    subprocess.run([CC, "-O1", "-o", exe, str(src)], check=True)
    b, c, res = _run(exe, tmp_path)
    texts = {t for _, sec, t in b.strings() if sec == ".text"}
    assert "https://c2.example.invalid/gate.php" in texts and "cmd.exe" in texts, texts
    assert len(texts) <= 3, texts  # no flood of false strings from instruction bytes
    claims = _claims(c)
    assert any("https://c2.example.invalid/gate.php" in x for x in claims)


def test_segments_with_packed_relative_relocations_keep_import_names(tmp_path):
    """Codex on PR 25: a DT_RELR table has no symbol indexes; reading one for the symbol count
    raised KeyError and lost every import name."""
    if shutil.which(CC) is None:
        pytest.skip("compiler not available")
    exe = str(tmp_path / "relr")
    r = subprocess.run([CC, "-O1", "-fno-inline", "-Wl,-z,pack-relative-relocs", "-o", exe,
                        os.path.join(HERE, "fixtures", "globals.c")], capture_output=True)
    if r.returncode != 0:
        pytest.skip("linker without -z pack-relative-relocs")
    subprocess.run(["strip", exe], check=True)
    if b"RELR" not in subprocess.run(["readelf", "-d", exe], capture_output=True).stdout:
        pytest.skip("no DT_RELR emitted")
    path = str(tmp_path / "relr-noshdr")
    _no_section_headers(exe, path)
    b = Binary(path)
    # Ubuntu's gcc fortifies printf into __printf_chk (-D_FORTIFY_SOURCE is on by default there)
    assert b.from_segments and "strcmp" in b.imports and b.imports & {"printf", "__printf_chk"}, b.imports
    assert "strcmp" in set(b.plt_names().values()), b.plt_names()

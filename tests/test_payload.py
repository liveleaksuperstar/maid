"""Static payload decryption (payload.py), RC4 key tries, and the confined decode-loop interpreter
(emulate.py) with its user gate. Fixtures are built here and read statically; nothing is run."""

import base64
import hashlib
import os
import re
import sqlite3
import struct
import subprocess
import zlib

import pytest

from conftest import CC
from maid import authority, emulate, payload
from maid.binary import Section, open_binary
from maid.cli import main
from maid.db import connect, set_meta
from maid.evidence import EvidenceStore
from maid.tools import ToolError, Tools

HERE = os.path.dirname(__file__)


class User(authority.Terminal):
    def ask(self, prompt):
        return re.search(r"Type (\d{6})", prompt)[1]


def standard_pe() -> bytes:
    """The tiny test PE with the DOS header and stub every Windows linker writes."""
    import pe_builder

    raw = pe_builder.build()
    head = payload.STD_HEAD[:0x3C] + struct.pack("<I", 0x80) + payload.STD_STUB + raw[0x40:0x1C0]
    return head.ljust(0x200, b"\0") + raw[0x200:] + b"\0" * 0x200 + b"https://c2.example.test/gate\0"


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    exe = str(tmp_path_factory.mktemp("payloads") / "payloads")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", exe, os.path.join(HERE, "fixtures", "payloads.c")], check=True)
    return exe


# ---------------------------------------------------------------------------- payload.py

@pytest.mark.parametrize("key", [b"\x5a", b"k3y!!", bytes(range(1, 17)), os.urandom(37), os.urandom(64)])
def test_repeating_xor_key_is_read_off_the_pe_header(key):
    pe = standard_pe()
    method, got, plain = payload.try_decode(payload.xor_repeat(pe, key))
    assert method == "xor" and plain == pe
    assert payload.xor_repeat(pe[:64], got) == payload.xor_repeat(pe[:64], key)  # the same key, or its period


def test_rolling_xor_base64_and_zlib():
    pe = standard_pe()
    assert payload.try_decode(payload.xor_rolling(pe, 0x33))[:2] == ("xor-rolling", b"\x33")
    assert payload.try_decode(base64.b64encode(pe))[0] == "base64"
    assert payload.try_decode(zlib.compress(pe))[0] == "zlib"
    assert payload.try_decode(pe) is None  # already plain: file.layout reports it
    assert payload.try_decode(os.urandom(4096)) is None  # noise decodes to nothing


def test_a_header_without_pe_signature_is_not_a_pe():
    fake = bytearray(standard_pe())
    fake[0x80:0x84] = b"XX\0\0"
    assert payload.magic(bytes(fake)) is None
    assert payload.try_decode(payload.xor_repeat(bytes(fake), b"key")) is None


def test_overlay_payload_is_decoded_described_and_written(tmp_path):
    import pe_builder

    inner = standard_pe()
    outer = tmp_path / "loader.exe"
    outer.write_bytes(pe_builder.build() + payload.xor_repeat(inner, b"s3cr3t"))
    out = tmp_path / "out"
    assert main(["run", str(outer), "--out", str(out), "--quiet"]) in (0, 1)
    con = sqlite3.connect(out / "maid.db")
    text = con.execute("SELECT text FROM evidence WHERE tool='payload.scan'").fetchone()[0]
    sha = hashlib.sha256(inner).hexdigest()
    assert f"xor key {b's3cr3t'.hex()} (6 bytes) gives a PE file of {len(inner)} bytes, sha256 {sha}" in text
    assert "imports (2): ExitProcess, WriteConsoleA" in text
    assert 'string at +' in text and "https://c2.example.test/gate" in text
    report = (out / "report.md").read_text()
    assert f"undoing XOR with the 6-byte key {b's3cr3t'.hex()}" in report
    assert "The decoded payload" in report and "imports 2 functions" in report
    dest = tmp_path / "payloads"
    assert main(["payload", "--db", str(out / "maid.db"), "--out", str(dest)]) == 0
    written = dest / f"{sha}.bin"
    assert written.read_bytes() == inner
    assert not os.stat(written).st_mode & 0o111  # data, never marked executable


# ---------------------------------------------------------------------------- RC4

def test_rc4_key_and_ciphertext_from_the_caller(built, tmp_path):
    out = tmp_path / "out"
    assert main(["run", built, "--out", str(out), "--quiet"]) in (0, 1)
    report = (out / "report.md").read_text()
    assert "with rc4, using the 16 bytes at" in report
    assert 'gives readable text \\("http://c2.example.test/gate.php"\\)' in report


# ---------------------------------------------------------------------------- emulate.py

def _store(path, b, emulate_on):
    con = connect(str(path))
    if emulate_on:
        set_meta(con, "emulate", "on")
    return Tools(b, EvidenceStore(con, b.sha256))


def test_emulation_decodes_the_loop_from_its_call_site(built, tmp_path):
    b = open_binary(built)
    lo = next(a for a, (n, _) in b.symbols.items() if n == "xor_decode")
    t = _store(tmp_path / "e.db", b, True)
    text = t.store.get(t.decode_emulate(lo))["text"]
    assert re.search(r"run 1: set-up before the call at 0x[0-9a-f]+, from 0x[0-9a-f]+ to 0x[0-9a-f]+: reached", text)
    assert re.search(r'run 1 wrote 0x[0-9a-f]+-0x[0-9a-f]+ \(18 bytes\) in \.data: "update\.example\.net"', text), text


def test_emulation_is_off_unless_the_user_turned_it_on(built, tmp_path):
    from maid.roles import make_context

    b = open_binary(built)
    lo = next(a for a, (n, _) in b.symbols.items() if n == "xor_decode")
    t = _store(tmp_path / "off.db", b, False)
    with pytest.raises(ToolError, match="only the user can turn it on"):
        t.call("decode.emulate", {"addr": f"{lo:#x}"})
    task = {"kind": "func", "lo": lo, "hi": lo + 16, "payload": {"domain": None}}
    assert "decode.emulate" not in make_context(t, task).allowed_tools
    assert not any(t.store.get(e)["tool"] == "decode.emulate" for e in make_context(t, task).evidence)
    on = _store(tmp_path / "on.db", b, True)
    ctx = make_context(on, task | {"hi": b.symbols[lo][1] + lo})
    assert "decode.emulate" in ctx.allowed_tools
    assert any(on.store.get(e)["tool"] == "decode.emulate" for e in ctx.evidence)


def test_run_emulate_needs_the_users_code_or_grant(built, tmp_path, capsys):
    assert main(["run", built, "--out", str(tmp_path / "a"), "--quiet", "--emulate"]) == 2  # no terminal here
    assert "emulate-code needs your confirmation" in capsys.readouterr().err
    authority.grant("emulate-code", terminal=User())
    out = tmp_path / "b"
    assert main(["run", built, "--out", str(out), "--quiet", "--emulate"]) in (0, 1)
    report = (out / "report.md").read_text()
    assert re.search(r'writes the text "update\.example\.net" \(18 bytes\) to 0x[0-9a-f]+ in \.data', report)
    # a resumed run asks again: the setting is per invocation
    assert main(["run", built, "--out", str(out), "--quiet", "--resume"]) in (0, 1)
    con = sqlite3.connect(out / "maid.db")
    assert con.execute("SELECT v FROM meta WHERE k='emulate'").fetchone()[0] == "off"


class Flat:
    """A made-up 64-bit image: code at 0x1000, data at 0x2000. Enough for the interpreter."""

    bitness = 64

    def __init__(self, code: bytes):
        self.blob = code.ljust(0x1000, b"\xcc") + b"data".ljust(0x100, b"\0")
        self.sections = [Section(".text", 0x1000, 0x1000, 0, "AX", True, False),
                         Section(".data", 0x2000, 0x100, 0x1000, "WA", False, False)]

    def section_for(self, a):
        return next((s for s in self.sections if s.contains(a)), None)

    def read(self, a, n):
        s = self.section_for(a)
        return self.blob[s.offset + a - s.addr:s.offset + min(a + n, s.end) - s.addr] if s else b""

    def plt_names(self):
        return {}

    is_stub_section = staticmethod(lambda s: False)


@pytest.mark.parametrize("code, reason", [
    (bytes.fromhex("0f05"), "syscall at 0x1000 would reach the system"),
    (bytes.fromhex("cd80"), "at 0x1000 would reach the system"),
    (bytes.fromhex("0fa2"), "cpuid at 0x1000 would reach the system"),
    (bytes.fromhex("0f31"), "rdtsc at 0x1000 would reach the system"),
    (bytes.fromhex("ec"), "in at 0x1000 would reach the system"),
    (bytes.fromhex("6448a330000000000000"), "write through fs"),
    (bytes.fromhex("48b80000000000100000c60041"), "write outside the file's sections at 0x100000000000"),
    (bytes.fromhex("48b80000000000100000ffd0"), "indirect call at 0x100a: not followed"),
    (bytes.fromhex("e8fb0f0000"), "leaves the file's own code"),  # call 0x2000: data, not code
    (bytes.fromhex("ebfe"), "ran 1000 instructions"),
    (bytes.fromhex("0f58c0"), "addps at 0x1000 is not modelled"),  # not modelled: a stated stop, never a guess
])
def test_the_interpreter_stops_rather_than_reach_the_host(code, reason):
    r = emulate.Machine(Flat(code), emulate.Limits(insns=1000)).run(0x1000, 0x1FFF)
    assert not r.reached and reason in r.reason, r.reason


def test_write_cap_and_arithmetic():
    # mov rdi, 0x2010; mov ecx, 4; mov al, 0x41; rep stosb; xor byte [rdi-1], 0x20; nop
    code = bytes.fromhex("48c7c710200000" "b904000000" "b041" "f3aa" "8077ff20" "90")
    m = emulate.Machine(Flat(code))
    r = m.run(0x1000, 0x1000 + len(code) - 1)
    assert r.reached and r.writes == [(0x2010, b"AAAa")]
    capped = emulate.Machine(Flat(code), emulate.Limits(write_bytes=2)).run(0x1000, 0x1000 + len(code) - 1)
    assert "wrote more than 2 bytes" in capped.reason


def test_truncated_zlib_is_not_a_payload(monkeypatch):
    big = standard_pe() + bytes(4096)
    monkeypatch.setattr(payload, "MAX_SOURCE", len(big) // 2)
    assert payload._inflate(zlib.compress(big)) is None


def test_self_modifying_code_is_decoded_again():
    # mov word [rip+0], 0x9090 overwrites the `jmp $` after it with two nops
    code = bytes.fromhex("66c705000000009090" "ebfe" "90")
    m = emulate.Machine(Flat(code), emulate.Limits(insns=50))
    assert emulate.ix_mnemonic(m.fetch(0x1009)) == "jmp"  # cached before the write
    r = m.run(0x1000, 0x100B)
    assert r.reached, r.reason


@pytest.mark.parametrize("code, of", [
    (bytes.fromhex("b040" "d0e0"), 1),  # mov al, 0x40; shl al, 1 -> 0x80: sign changed
    (bytes.fromhex("b080" "d0e8"), 1),  # mov al, 0x80; shr al, 1: OF is the old top bit
    (bytes.fromhex("b0c0" "d0c0"), 0),  # mov al, 0xc0; rol al, 1 -> 0x81, CF 1: top bit 1 ^ CF 1
])
def test_overflow_flag_after_one_bit_shifts(code, of):
    m = emulate.Machine(Flat(code))
    m.flags["of"] = 1 - of
    assert m.run(0x1000, 0x1000 + len(code)).reached and m.flags["of"] == of

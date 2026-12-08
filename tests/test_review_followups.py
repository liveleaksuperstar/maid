"""Follow-ups to the automated review of the REVIEW.md fix PRs."""

import random

from maid.tools import _readable_prefix


def test_a_decrypted_config_is_kept_when_other_bytes_follow_it():
    """Codex on PR 20: a 32-byte URL followed by 224 other bytes fell below the text threshold."""
    # fixed bytes: about one os.urandom draw in eight starts with a printable run or a NUL and made
    # this test fail at random; the tail starts with a byte that is neither
    noise = random.Random(7).randbytes(256)
    tail = b"\xfe" + noise[:223]
    assert _readable_prefix(b"http://example.com/gate.php\0\0\0\0\0" + tail) == 32
    assert _readable_prefix(b"\xfe" + noise[:255]) == 0
    assert _readable_prefix(b"\0" * 64) == 0


def test_a_short_string_literal_is_not_a_weak_quote():
    """Codex on PR 9: `"hello"` was refused as too generic, though a string is specific evidence."""
    from maid.validator import Validator
    v = Validator(store=None)
    assert not v._weak('"hello"')
    assert v._weak("mov eax, 0x1")


def test_cited_lines_keep_every_quote_when_the_windows_are_long(tmp_path):
    """Codex on PR 15: cutting the joined windows at 3000 characters dropped the later quotes."""
    from maid.db import connect
    from maid.evidence import EvidenceStore
    from maid.verify import cited_lines
    store = EvidenceStore(connect(str(tmp_path / "c.db")), "0" * 64)
    text = "\n".join(f"{0x401000 + k:#x}: nop ; filler line number {k:04d} " + "x" * 60 for k in range(400))
    ev = store.put("func.disasm", "1", {"a": 1}, text, {})
    claim = {"cites": [{"ev": ev, "quote": f"filler line number {k:04d}"} for k in (5, 150, 390)]}
    out = "\n".join(cited_lines(store, [claim], limit=300))
    assert all(f"filler line number {k:04d}" in out for k in (5, 150, 390)), out


def test_secure_crt_variants_are_described_by_what_they_take():
    """Codex on PR 7: strcpy_s was "without a bound", and getenv_s read as getenv's returned pointer."""
    from maid.flow import SOURCES, _meaning
    from maid.names import lookup
    assert _meaning("strcpy_s", "strcpy") == "copies it with the destination size it is given"
    assert _meaning("strcpy", "strcpy") == "copies it without a bound"
    assert SOURCES[lookup("_getenv_s", SOURCES)] == 1 and SOURCES[lookup("getenv", SOURCES)] == "ret"
    assert SOURCES["GetCommandLineA"] == SOURCES["GetCommandLineW"] == "ret"  # Codex on PR 23


def test_a_shortened_line_keeps_its_quote(tmp_path):
    """Codex on PR 23: cutting long cited lines from their start dropped quotes at their end."""
    from maid.db import connect
    from maid.evidence import EvidenceStore
    from maid.verify import cited_lines
    store = EvidenceStore(connect(str(tmp_path / "q.db")), "0" * 64)
    text = "\n".join(f"{0x401000 + k:#x}: " + "f" * 1550 + f" quoted text {k}" for k in range(2))
    ev = store.put("func.disasm", "1", {"a": 2}, text, {})
    claim = {"cites": [{"ev": ev, "quote": f"quoted text {k}"} for k in range(2)]}
    out = "\n".join(cited_lines(store, [claim]))
    assert "quoted text 0" in out and "quoted text 1" in out, out[-400:]

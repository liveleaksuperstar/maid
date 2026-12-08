"""Signature tables: masked tables are found with their key; shared tables do not name one algorithm."""

import os

from maid import sigs


def test_masked_table_found_with_its_key():
    table = sigs.RULES[0].pattern  # AES forward S-box prefix
    for key in (b"\x5a", b"\x13\x37", b"\xde\xad\xbe\xef"):
        masked = bytes(b ^ key[i % len(key)] for i, b in enumerate(table))
        buf = os.urandom(300) + masked + os.urandom(300)
        hits = sigs.scan_masked([(".data", 0x1000, buf, False)])
        assert [(r.name, a) for r, a, _ in hits] == [("AES_SBOX_XOR", 0x1000 + 300)], key
        assert key.hex() in hits[0][0].description


def test_plain_table_is_not_reported_as_masked():
    buf = b"\0" * 64 + sigs.RULES[0].pattern + b"\0" * 64
    assert sigs.scan_masked([(".rodata", 0, buf, False)]) == []
    assert [r.name for r, _, _ in sigs.scan([(".rodata", 0, buf, False)])] == ["AES_SBOX"]


def test_shared_table_alone_does_not_name_the_algorithm():
    assert sigs.ambiguous("implements AES-128 encryption", {"AES_SBOX"}) == "AES"
    assert sigs.ambiguous("implements AES-128 encryption", {"AES_SBOX", "AES_RCON"}) is None
    assert sigs.ambiguous("an S-box-based block cipher", {"AES_SBOX"}) is None
    assert sigs.ambiguous("a TEA block cipher", {"TEA_DELTA"}) == "TEA"
    assert sigs.ambiguous("a TEA block cipher", {"TEA_DELTA", "TEA_ROUND"}) is None

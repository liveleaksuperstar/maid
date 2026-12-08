"""Byte signatures for well-known algorithms and encodings (pure Python, no YARA needed).

These back `identity` claims: the validator only accepts "this is AES" when a sig.match record
is cited. Each rule is a distinctive constant table or magic value; matches are reported with
their addresses so code that references them can be tied to the algorithm.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass


def _le32(*words: int) -> bytes:
    return struct.pack(f"<{len(words)}I", *words)


def _le64(*words: int) -> bytes:
    return struct.pack(f"<{len(words)}Q", *words)


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    description: str
    pattern: bytes
    code_ok: bool = False  # may also match inside code (immediates)


RULES: tuple[Rule, ...] = (
    Rule("AES_SBOX", "crypto", "AES forward S-box",
         bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
    Rule("AES_INV_SBOX", "crypto", "AES inverse S-box",
         bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")),
    Rule("AES_TE0", "crypto", "AES T-table Te0", _le32(0xA56363C6, 0x847C7CF8, 0x997777EE)),
    Rule("SHA256_K", "crypto", "SHA-256 round constants", _le32(0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)),
    Rule("SHA512_K", "crypto", "SHA-512 round constants", _le64(0x428A2F98D728AE22, 0x7137449123EF65CD)),
    Rule("SHA1_MD5_INIT", "crypto", "MD5 / SHA-1 initial state",
         _le32(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476), True),
    Rule("MD5_T", "crypto", "MD5 sine table", _le32(0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)),
    Rule("CRC32_TABLE", "checksum", "CRC-32 (IEEE) lookup table", _le32(0x00000000, 0x77073096, 0xEE0E612C)),
    Rule("BLOWFISH_P", "crypto", "Blowfish P-array (pi digits)", _le32(0x243F6A88, 0x85A308D3, 0x13198A2E)),
    Rule("CHACHA_SIGMA", "crypto", "ChaCha/Salsa20 constant \"expand 32-byte k\"", b"expand 32-byte k", True),
    Rule("TEA_DELTA", "crypto", "TEA/XTEA delta 0x9e3779b9", _le32(0x9E3779B9), True),
    Rule("TEA_DELTA_NEG", "crypto", "TEA/XTEA delta, negated form 0x61c88647", _le32(0x61C88647), True),
    Rule("BASE64_ALPHABET", "encoding", "standard Base64 alphabet",
         b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
    Rule("FNV1_32", "hash", "FNV-1 32-bit offset basis and prime", _le32(0x811C9DC5), True),
    Rule("UPX_MAGIC", "packer", "UPX packer marker", b"UPX!"),
)

MAX_HITS_PER_RULE = 16


def scan(sections: list[tuple[str, int, bytes, bool]]) -> list[tuple[Rule, int, str]]:
    """sections: (name, address, bytes, is_exec). Returns (rule, address, section) matches."""
    hits: list[tuple[Rule, int, str]] = []
    for rule in RULES:
        n = 0
        for name, addr, buf, is_exec in sections:
            if is_exec and not rule.code_ok:
                continue
            i = buf.find(rule.pattern)
            while i >= 0 and n < MAX_HITS_PER_RULE:
                hits.append((rule, addr + i, name))
                n += 1
                i = buf.find(rule.pattern, i + 1)
    hits.sort(key=lambda h: (h[1], h[0].name))
    return hits

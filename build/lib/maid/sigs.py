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
    Rule("TEA_DELTA", "crypto", "golden-ratio constant 0x9e3779b9 (TEA/XTEA delta, RC5/RC6 Q32, "
         "Fibonacci hashing)", _le32(0x9E3779B9), True),
    Rule("TEA_DELTA_NEG", "crypto", "golden-ratio constant, negated form 0x61c88647 (TEA/XTEA delta)",
         _le32(0x61C88647), True),
    Rule("AES_RCON", "crypto", "AES key-schedule round constants (bytes)", bytes.fromhex("01020408102040801b36")),
    Rule("AES_RCON32", "crypto", "AES key-schedule round constants (32-bit words)",
         _le32(0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000)),
    Rule("DES_SBOX1", "crypto", "DES S-box 1 (one byte per entry)",
         bytes([14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7])),
    Rule("DES_SBOX1_32", "crypto", "DES S-box 1 (one 32-bit word per entry)",
         _le32(14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12)),
    Rule("DES_IP", "crypto", "DES initial permutation table",
         bytes([58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4])),
    Rule("DES_PC1", "crypto", "DES key permutation PC-1",
         bytes([57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18])),
    Rule("SM4_SBOX", "crypto", "SM4 S-box", bytes.fromhex("d690e9fecce13db716b614c228fb2c05")),
    Rule("SM4_FK", "crypto", "SM4 system parameter FK", _le32(0xA3B1BAC6, 0x56AA3350, 0x677D9197), True),
    Rule("SM4_CK", "crypto", "SM4 fixed key-schedule parameter CK", _le32(0x00070E15, 0x1C232A31, 0x383F464D)),
    Rule("TWOFISH_Q0", "crypto", "Twofish permutation q0", bytes.fromhex("a967b3e804fda3769a928078e4ddd138")),
    Rule("TWOFISH_Q1", "crypto", "Twofish permutation q1", bytes.fromhex("75f3c6f4db7bfbc84ad3e66b457de84b")),
    Rule("CAMELLIA_SBOX1", "crypto", "Camellia S-box 1", bytes.fromhex("70822cecb327c0e5e4855735ea0cae41")),
    Rule("CAMELLIA_SIGMA", "crypto", "Camellia key-schedule constant sigma1", _le64(0xA09E667F3BCC908B), True),
    Rule("KECCAK_RC", "crypto", "SHA-3/Keccak round constants",
         _le64(0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000)),
    Rule("SHA256_INIT", "crypto", "SHA-256 initial state, also the BLAKE2s IV",
         _le32(0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A), True),
    Rule("BLAKE2_SIGMA", "crypto", "BLAKE2 message schedule sigma (row 1)",
         bytes([14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3])),
    Rule("RC5_P32", "crypto", "RC5/RC6 magic constant P32 0xb7e15163", _le32(0xB7E15163), True),
    Rule("SIPHASH_INIT", "hash", "SipHash initial state (\"somepseudorandomlygeneratedbytes\")",
         _le64(0x736F6D6570736575), True),
    Rule("XXH32_PRIMES", "hash", "xxHash32 primes", _le32(0x9E3779B1, 0x85EBCA77), True),
    Rule("XXH64_PRIME", "hash", "xxHash64 prime 1", _le64(0x9E3779B185EBCA87), True),
    Rule("MURMUR64A_M", "hash", "MurmurHash64A multiplier 0xc6a4a7935bd1e995", _le64(0xC6A4A7935BD1E995), True),
    Rule("CITYHASH_K0", "hash", "CityHash/FarmHash constant k0", _le64(0xC3A5C85C97CB3127), True),
    Rule("CRC64_ECMA", "checksum", "CRC-64/ECMA polynomial", _le64(0x42F0E1EBA9EA3693), True),
    Rule("CRC64_ECMA_REFL", "checksum", "CRC-64/ECMA reflected polynomial (CRC-64/XZ)",
         _le64(0xC96C5795D7870F42), True),
    Rule("BASE64_ALPHABET", "encoding", "standard Base64 alphabet",
         b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
    Rule("FNV1_32", "hash", "FNV-1 32-bit offset basis and prime", _le32(0x811C9DC5), True),
    Rule("CRC32_POLY", "checksum", "CRC-32 reflected polynomial 0xedb88320 (table-less CRC)",
         _le32(0xEDB88320), True),
    Rule("MURMUR3_C1", "hash", "MurmurHash3 x86_32 constant c1 0xcc9e2d51", _le32(0xCC9E2D51), True),
    Rule("UPX_MAGIC", "packer", "UPX packer marker", b"UPX!"),
)

MAX_HITS_PER_RULE = 16

# Code idioms: a small constant is not distinctive alone, but the constant next to the operation
# that uses it is. Each idiom lists alternative patterns; a pattern is a set of (mnemonic, immediate)
# operands, mnemonic None meaning any instruction, that must all appear within IDIOM_WINDOW
# instructions starting at the first one.
IDIOMS: tuple[tuple[Rule, tuple[tuple[tuple[str | None, int], ...], ...]], ...] = (
    (Rule("DJB2_HASH", "hash", "djb2 string hash (seed 5381, h * 33 + c)", b""),
     (((None, 5381), ("shl", 5)), ((None, 5381), ("imul", 33)))),
    (Rule("FNV1_PRIME_32", "hash", "FNV-1/FNV-1a 32-bit (offset basis, multiply by prime 0x01000193)", b""),
     (((None, 0x811C9DC5), ("imul", 0x01000193)),)),
    (Rule("SDBM_HASH", "hash", "sdbm string hash (h * 65599 + c)", b""),
     ((("shl", 6), ("shl", 16)), (("imul", 65599),),
      # gcc 13 at -O1 and above: h * 65599 = ((h << 10) + h) << 6 - h
      (("shl", 10), ("shl", 6)))),
    (Rule("AES_SBOX_GEN", "crypto", "AES S-box computed at run time (xtime reduction 0x1b and affine constant "
          "0x63)", b""),
     ((("xor", 0x1B), ("xor", 0x63)), (("xor", 0x63), ("xor", 0x1B)), (("xor", 0x11B), ("xor", 0x63)))),
    (Rule("TEA_ROUND", "crypto", "TEA/XTEA round (shifts by 4 and 5 around the golden-ratio delta)", b""),
     (((None, 0x9E3779B9), ("shl", 4), ("shr", 5)), (("shl", 4), ("shr", 5), (None, 0x9E3779B9)),
      (((None, 0x61C88647), ("shl", 4), ("shr", 5))))),
    (Rule("ADLER32", "checksum", "Adler-32 (modulus 65521)", b""),
     (((None, 0x80078071),), ((None, 65521), (None, 5552)))),
)

# Algorithms that share a table. Naming the algorithm needs a cue only it has; the shared table alone
# supports a family claim ("an AES-S-box-based cipher"). Prototype bias, naming every S-box cipher
# AES, is the commonest crypto error of language models on binaries.
SHARED: tuple[tuple[str, str, frozenset[str], frozenset[str]], ...] = (
    ("AES", r"\bAES(?:-?(?:128|192|256))?\b|\bRijndael\b", frozenset({"AES_SBOX", "AES_INV_SBOX"}),
     frozenset({"AES_TE0", "AES_RCON", "AES_RCON32", "AES_SBOX_GEN"})),
    ("TEA", r"\bX?X?TEA\b", frozenset({"TEA_DELTA", "TEA_DELTA_NEG"}), frozenset({"TEA_ROUND"})),
    ("RC5/RC6", r"\bRC[56]\b", frozenset({"TEA_DELTA"}), frozenset({"RC5_P32"})),
    ("SHA-256", r"\bSHA-?256\b", frozenset({"SHA256_INIT"}), frozenset({"SHA256_K"})),
    ("BLAKE2", r"\bBLAKE2s?\b", frozenset({"SHA256_INIT", "SHA512_K"}), frozenset({"BLAKE2_SIGMA"})),
)
DESCRIPTIONS = sorted({r.description for r in RULES} | {r.description for r, _ in IDIOMS}, key=len, reverse=True)
# Masked search only for high-entropy tables. A CRC table XORed with a key is another stretch of
# the same table (CRC is linear), and small-valued permutation tables (DES IP, PC-1) or word tables
# with many zero bytes (round constants) match unrelated data once any key is allowed: on 751
# system binaries those gave 270 masked "hits", none real.
MASKABLE = frozenset({"AES_SBOX", "AES_INV_SBOX", "AES_TE0", "SM4_SBOX", "TWOFISH_Q0", "TWOFISH_Q1",
                      "CAMELLIA_SBOX1", "MD5_T", "SHA256_K", "SHA512_K", "BLOWFISH_P", "BASE64_ALPHABET"})
IDIOM_WINDOW = 40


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


def _stride_diff(buf: bytes, s: int) -> bytes:
    """buf[i] ^ buf[i + s] for every i: unchanged by XOR with any key that repeats every s bytes."""
    if len(buf) <= s:
        return b""
    a = int.from_bytes(buf[:-s], "big")
    b = int.from_bytes(buf[s:], "big")
    return (a ^ b).to_bytes(len(buf) - s, "big")


def scan_masked(sections: list[tuple[str, int, bytes, bool]]) -> list[tuple[Rule, int, str]]:
    """Constant tables stored XOR-masked with a repeating 1-, 2- or 4-byte key and unmasked at run time.

    Exact matching finds 1 cipher in 48 once tables are masked (CRE); the XOR of bytes s apart cancels
    any key of period s, so the masked table is found by its stride difference and the key read back.
    """
    hits: list[tuple[Rule, int, str]] = []
    for name, addr, buf, is_exec in sections:
        if is_exec or len(buf) > 64 << 20:
            continue
        diffs = {s: _stride_diff(buf, s) for s in (1, 2, 4)}
        for rule in RULES:
            pat = rule.pattern
            if rule.name not in MASKABLE:
                continue
            n = 0
            for s in (1, 2, 4):
                needle = _stride_diff(pat, s)
                i = diffs[s].find(needle)
                while i >= 0 and n < 4:
                    key = bytes(buf[i + j] ^ pat[j] for j in range(s))
                    if any(key):  # key 0 is the plain table, which scan() reports
                        if all(buf[i + j] ^ key[j % s] == pat[j] for j in range(len(pat))):
                            hits.append((Rule(f"{rule.name}_XOR", rule.category,
                                              f"{rule.description}, stored XOR-masked with key 0x{key.hex()}",
                                              bytes(buf[i:i + len(pat)])), addr + i, name))
                            n += 1
                    i = diffs[s].find(needle, i + 1)
                if n:
                    break  # a 1-byte key also repeats every 2 and 4 bytes: report the shortest
    return hits


def ambiguous(text: str, rules: set[str]) -> str | None:
    """The algorithm a claim names on a shared table alone, if any (see SHARED)."""
    import re
    for name, pattern, shared, cues in SHARED:
        if re.search(pattern, text) and rules & shared and not rules & cues:
            return name
    return None


def _has(ins, op: tuple[str | None, int]) -> bool:
    return op[1] in ins.imms and (op[0] is None or ins.mnemonic == op[0])


def scan_code(insns, section: str) -> list[tuple[Rule, int, str]]:
    """insns: decoded instructions of one code section, in address order (each with .imms)."""
    hits: list[tuple[Rule, int, str]] = []
    for rule, patterns in IDIOMS:
        last = -IDIOM_WINDOW - 1
        for i, ins in enumerate(insns):
            if len(hits) >= MAX_HITS_PER_RULE * len(IDIOMS) or i - last <= IDIOM_WINDOW:
                continue
            for pat in patterns:
                if not _has(ins, pat[0]):
                    continue
                window = insns[i:i + IDIOM_WINDOW]
                if all(any(_has(w, op) for w in window) for op in pat[1:]):
                    hits.append((rule, ins.addr, section))
                    last = i
                    break
    return hits

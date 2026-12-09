"""Reference ciphers in pure Python, to test a key candidate on a ciphertext candidate offline.

These run on bytes read from the file, inside maid's own process; the sample is never run. They
are slow and only meant for a few kilobytes. Byte order is explicit wherever a cipher works on
words (TEA, XTEA), because little-endian mistakes are a common failure in key recovery.
"""

from __future__ import annotations

import struct

MAX_INPUT = 64 * 1024

# --------------------------------------------------------------------------- AES (FIPS-197)


def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) if a & 0x100 else a


def _gmul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a, b = _xtime(a), b >> 1
    return r


def _sbox() -> tuple[list[int], list[int]]:
    inv = [0] * 256
    for x in range(1, 256):  # multiplicative inverse by search; 64K steps, done once
        for y in range(1, 256):
            if _gmul(x, y) == 1:
                inv[x] = y
                break
    s = []
    for x in range(256):
        b = inv[x]
        r = b
        for k in range(1, 5):
            r ^= ((b << k) | (b >> (8 - k))) & 0xFF
        s.append(r ^ 0x63)
    si = [0] * 256
    for i, v in enumerate(s):
        si[v] = i
    return s, si


SBOX, INV_SBOX = _sbox()


def _expand(key: bytes) -> list[list[int]]:
    nk = len(key) // 4
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24 or 32 bytes")
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon) & 0xFF
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)]


def _add(s, k):
    return [a ^ b for a, b in zip(s, k)]


def aes_encrypt_block(key: bytes, block: bytes) -> bytes:
    rk = _expand(key)
    s = _add(list(block), rk[0])
    for r in range(1, len(rk)):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # shift rows (column-major state)
        if r != len(rk) - 1:
            out = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                out += [_gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3], a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3],
                        a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3), _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)]
            s = out
        s = _add(s, rk[r])
    return bytes(s)


def aes_decrypt_block(key: bytes, block: bytes) -> bytes:
    rk = _expand(key)
    s = _add(list(block), rk[-1])
    for r in range(len(rk) - 2, -1, -1):
        s = [s[(i - 4 * (i % 4)) % 16] for i in range(16)]  # inverse shift rows
        s = [INV_SBOX[b] for b in s]
        s = _add(s, rk[r])
        if r:
            out = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                out += [_gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9),
                        _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13),
                        _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11),
                        _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)]
            s = out
    return bytes(s)


def aes_ecb(key: bytes, data: bytes, iv: bytes = b"") -> bytes:
    data = data[:len(data) // 16 * 16]
    return b"".join(aes_decrypt_block(key, data[i:i + 16]) for i in range(0, len(data), 16))


def aes_cbc(key: bytes, data: bytes, iv: bytes = b"") -> bytes:
    if len(iv) != 16:
        raise ValueError("AES-CBC needs a 16-byte IV")
    data = data[:len(data) // 16 * 16]
    out, prev = [], iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        out.append(bytes(a ^ b for a, b in zip(aes_decrypt_block(key, blk), prev)))
        prev = blk
    return b"".join(out)

# --------------------------------------------------------------------------- ChaCha20 (RFC 8439)


def _rotl32(v: int, c: int) -> int:
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _chacha_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    st = list(struct.unpack("<4I", b"expand 32-byte k") + struct.unpack("<8I", key)
              + (counter,) + struct.unpack("<3I", nonce))
    x = list(st)

    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 16)  # noqa: E702
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 12)  # noqa: E702
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 8)  # noqa: E702
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 7)  # noqa: E702
    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)  # noqa: E702
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)  # noqa: E702
    return struct.pack("<16I", *[(a + b) & 0xFFFFFFFF for a, b in zip(x, st)])


def chacha20(key: bytes, data: bytes, iv: bytes = b"", counter: int = 0) -> bytes:
    if len(key) != 32 or len(iv) != 12:
        raise ValueError("ChaCha20 needs a 32-byte key and a 12-byte nonce")
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = _chacha_block(key, counter + i // 64, iv)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)

# --------------------------------------------------------------------------- RC4, TEA, XTEA, XOR


def rc4(key: bytes, data: bytes, iv: bytes = b"") -> bytes:
    if not key:
        raise ValueError("RC4 needs a key")
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out, i, j = bytearray(), 0, 0
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def _words(key: bytes, order: str) -> tuple[int, ...]:
    if len(key) != 16:
        raise ValueError("TEA and XTEA need a 16-byte key")
    return struct.unpack(f"{order}4I", key)


def tea_encrypt_block(key: bytes, block: bytes, order: str = "<") -> bytes:
    k = _words(key, order)
    v0, v1 = struct.unpack(f"{order}2I", block)
    s = 0
    for _ in range(32):
        s = (s + 0x9E3779B9) & 0xFFFFFFFF
        v0 = (v0 + ((((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1])) & 0xFFFFFFFF)) & 0xFFFFFFFF
        v1 = (v1 + ((((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3])) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return struct.pack(f"{order}2I", v0, v1)


def tea(key: bytes, data: bytes, iv: bytes = b"", order: str = "<") -> bytes:
    k = _words(key, order)
    out = []
    for i in range(0, len(data) // 8 * 8, 8):
        v0, v1 = struct.unpack(f"{order}2I", data[i:i + 8])
        s = (0x9E3779B9 * 32) & 0xFFFFFFFF
        for _ in range(32):
            v1 = (v1 - ((((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3])) & 0xFFFFFFFF)) & 0xFFFFFFFF
            v0 = (v0 - ((((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1])) & 0xFFFFFFFF)) & 0xFFFFFFFF
            s = (s - 0x9E3779B9) & 0xFFFFFFFF
        out.append(struct.pack(f"{order}2I", v0, v1))
    return b"".join(out)


def xtea_encrypt_block(key: bytes, block: bytes, order: str = "<") -> bytes:
    k = _words(key, order)
    v0, v1 = struct.unpack(f"{order}2I", block)
    s = 0
    for _ in range(32):
        v0 = (v0 + (((((v1 << 4) ^ (v1 >> 5)) + v1) & 0xFFFFFFFF) ^ ((s + k[s & 3]) & 0xFFFFFFFF))) & 0xFFFFFFFF
        s = (s + 0x9E3779B9) & 0xFFFFFFFF
        v1 = (v1 + (((((v0 << 4) ^ (v0 >> 5)) + v0) & 0xFFFFFFFF) ^ ((s + k[(s >> 11) & 3]) & 0xFFFFFFFF))) \
            & 0xFFFFFFFF
    return struct.pack(f"{order}2I", v0, v1)


def xtea(key: bytes, data: bytes, iv: bytes = b"", order: str = "<") -> bytes:
    k = _words(key, order)
    out = []
    for i in range(0, len(data) // 8 * 8, 8):
        v0, v1 = struct.unpack(f"{order}2I", data[i:i + 8])
        s = (0x9E3779B9 * 32) & 0xFFFFFFFF
        for _ in range(32):
            v1 = (v1 - (((((v0 << 4) ^ (v0 >> 5)) + v0) & 0xFFFFFFFF) ^ ((s + k[(s >> 11) & 3]) & 0xFFFFFFFF))) \
                & 0xFFFFFFFF
            s = (s - 0x9E3779B9) & 0xFFFFFFFF
            v0 = (v0 - (((((v1 << 4) ^ (v1 >> 5)) + v1) & 0xFFFFFFFF) ^ ((s + k[s & 3]) & 0xFFFFFFFF))) & 0xFFFFFFFF
        out.append(struct.pack(f"{order}2I", v0, v1))
    return b"".join(out)


def xor(key: bytes, data: bytes, iv: bytes = b"") -> bytes:
    if not key:
        raise ValueError("XOR needs a key")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


CIPHERS = {"xor": xor, "rc4": rc4, "tea": tea, "xtea": xtea, "aes-ecb": aes_ecb, "aes-cbc": aes_cbc,
           "chacha20": chacha20}


def printable(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13) or b == 0)
    return ok / len(data)


def decrypt(alg: str, key: bytes, data: bytes, iv: bytes = b"", order: str = "<") -> bytes:
    if alg not in CIPHERS:
        raise ValueError(f"unknown cipher {alg!r}; one of {', '.join(CIPHERS)}")
    data = data[:MAX_INPUT]
    if alg in ("tea", "xtea"):
        return CIPHERS[alg](key, data, iv, order)
    return CIPHERS[alg](key, data, iv)

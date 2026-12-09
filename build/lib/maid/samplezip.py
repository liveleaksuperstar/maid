"""Read a sample out of a password-protected ZIP into memory, never onto disk.

Malware repositories (MalwareBazaar, among others) hand samples out as ZIP files with the
password "infected", encrypted with WinZip AES (AE-1/AE-2), which Python's zipfile cannot open
(it only knows the old ZipCrypto). This module reads both: zipfile parses the directory and
handles ZipCrypto; WinZip AES is done here in pure Python:

    key material = PBKDF2-HMAC-SHA1(password, salt, 1000 iterations)
                 = AES key | HMAC key | 2-byte password verifier
    data         = AES-CTR (little-endian counter from 1) over the compressed bytes,
                   authenticated by HMAC-SHA1 (first 10 bytes) over the ciphertext.

The authentication code is checked before anything is decompressed, so a damaged or tampered
archive is refused rather than half-read. The sample's bytes go straight to Binary(data=...):
maid never writes them to a file, and never runs them.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import struct
import zlib
import zipfile

from .cipherref import SBOX, _expand

PASSWORD = b"infected"
AES_METHOD = 99
MAX_MEMBER = 256 << 20


class SampleZipError(Exception):
    pass


def _tables():
    def xt(a):
        return ((a << 1) ^ 0x11B) & 0xFF if a & 0x80 else a << 1

    t0 = []
    for x in range(256):
        s = SBOX[x]
        s2 = xt(s)
        s3 = s2 ^ s
        t0.append((s2 << 24) | (s << 16) | (s << 8) | s3)
    ror = lambda v, n: ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF  # noqa: E731
    return t0, [ror(v, 8) for v in t0], [ror(v, 16) for v in t0], [ror(v, 24) for v in t0]


T0, T1, T2, T3 = _tables()


def _round_keys(key: bytes) -> list[tuple[int, int, int, int]]:
    out = []
    for rk in _expand(key):
        out.append(tuple(int.from_bytes(bytes(rk[4 * i:4 * i + 4]), "big") for i in range(4)))
    return out


def _encrypt(rk, block: bytes) -> bytes:
    """One AES block with 32-bit tables: the same cipher as cipherref.aes_encrypt_block, ~30x faster."""
    s0, s1, s2, s3 = struct.unpack(">4I", block)
    k = rk[0]
    s0, s1, s2, s3 = s0 ^ k[0], s1 ^ k[1], s2 ^ k[2], s3 ^ k[3]
    for k in rk[1:-1]:
        s0, s1, s2, s3 = (
            T0[s0 >> 24] ^ T1[(s1 >> 16) & 255] ^ T2[(s2 >> 8) & 255] ^ T3[s3 & 255] ^ k[0],
            T0[s1 >> 24] ^ T1[(s2 >> 16) & 255] ^ T2[(s3 >> 8) & 255] ^ T3[s0 & 255] ^ k[1],
            T0[s2 >> 24] ^ T1[(s3 >> 16) & 255] ^ T2[(s0 >> 8) & 255] ^ T3[s1 & 255] ^ k[2],
            T0[s3 >> 24] ^ T1[(s0 >> 16) & 255] ^ T2[(s1 >> 8) & 255] ^ T3[s2 & 255] ^ k[3],
        )
    k = rk[-1]
    S = SBOX
    out = []
    for a, b, c, d, kk in ((s0, s1, s2, s3, k[0]), (s1, s2, s3, s0, k[1]), (s2, s3, s0, s1, k[2]),
                           (s3, s0, s1, s2, k[3])):
        out.append(((S[a >> 24] << 24) | (S[(b >> 16) & 255] << 16) | (S[(c >> 8) & 255] << 8) | S[d & 255]) ^ kk)
    return struct.pack(">4I", *out)


def aes_ctr_le(key: bytes, data: bytes) -> bytes:
    """WinZip's AES-CTR: a 16-byte little-endian counter starting at 1."""
    rk = _round_keys(key)
    out = bytearray(len(data))
    for i in range(0, len(data), 16):
        ks = _encrypt(rk, (i // 16 + 1).to_bytes(16, "little"))
        chunk = data[i:i + 16]
        out[i:i + len(chunk)] = (int.from_bytes(chunk, "big") ^ int.from_bytes(ks[:len(chunk)], "big")).to_bytes(
            len(chunk), "big")
    return bytes(out)


def _aes_extra(extra: bytes) -> tuple[int, int]:
    """(strength, real compression method) from the 0x9901 extra field."""
    i = 0
    while i + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, i)
        if tag == 0x9901 and size >= 7:
            _ver, _vendor, strength, method = struct.unpack_from("<H2sBH", extra, i + 4)
            return strength, method
        i += 4 + size
    raise SampleZipError("AES entry without its 0x9901 extra field")


def _decrypt_aes(raw: bytes, info: zipfile.ZipInfo, password: bytes) -> bytes:
    strength, method = _aes_extra(info.extra)
    if strength not in (1, 2, 3):
        raise SampleZipError(f"unknown AES strength {strength}")
    klen = 8 * (strength + 1)  # 16, 24, 32
    salt_len = klen // 2
    salt, verifier, body, mac = raw[:salt_len], raw[salt_len:salt_len + 2], raw[salt_len + 2:-10], raw[-10:]
    km = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 2 * klen + 2)
    if km[-2:] != verifier:
        raise SampleZipError("wrong password")
    if not hmac.compare_digest(hmac.new(km[klen:2 * klen], body, hashlib.sha1).digest()[:10], mac):
        raise SampleZipError("authentication failed: the archive is damaged or was altered")
    plain = aes_ctr_le(km[:klen], body)
    if method == zipfile.ZIP_STORED:
        out = plain
    elif method == zipfile.ZIP_DEFLATED:
        d = zlib.decompressobj(-15)
        out = d.decompress(plain, MAX_MEMBER + 1)
        if len(out) > MAX_MEMBER:
            raise SampleZipError("member too large")
    else:
        raise SampleZipError(f"unsupported compression method {method}")
    if _vendor_version(info.extra) == 1 and zlib.crc32(out) != info.CRC:
        raise SampleZipError("CRC mismatch")  # AE-1 keeps the CRC; AE-2 zeroes it (the HMAC covers it)
    return out


def _vendor_version(extra: bytes) -> int:
    i = 0
    while i + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, i)
        if tag == 0x9901:
            return struct.unpack_from("<H", extra, i + 4)[0]
        i += 4 + size
    return 0


def _raw(zf: zipfile.ZipFile, fh, info: zipfile.ZipInfo) -> bytes:
    fh.seek(info.header_offset)
    head = fh.read(30)
    if head[:4] != b"PK\x03\x04":
        raise SampleZipError("bad local header")
    name_len, extra_len = struct.unpack_from("<HH", head, 26)
    fh.seek(info.header_offset + 30 + name_len + extra_len)
    if info.compress_size > MAX_MEMBER:
        raise SampleZipError("member too large")
    return fh.read(info.compress_size)


def members(path: str) -> list[str]:
    with zipfile.ZipFile(path) as zf:
        return [i.filename for i in zf.infolist() if not i.is_dir()]


def read(path: str, name: str | None = None, password: bytes = PASSWORD) -> tuple[str, bytes]:
    """(member name, bytes) of one member (the only file in the archive when name is None)."""
    with open(path, "rb") as fh, zipfile.ZipFile(fh) as zf:
        files = [i for i in zf.infolist() if not i.is_dir()]
        if name is not None:
            files = [i for i in files if i.filename == name]
        if len(files) != 1:
            raise SampleZipError(f"expected one member, found {len(files)}: name one")
        info = files[0]
        if info.file_size > MAX_MEMBER:
            raise SampleZipError("member too large")
        if info.compress_type == AES_METHOD:
            return info.filename, _decrypt_aes(_raw(zf, fh, info), info, password)
        try:
            return info.filename, zf.read(info, pwd=password)
        except RuntimeError as e:  # zipfile reports a bad ZipCrypto password this way
            raise SampleZipError(str(e)) from e


def write_aes(members_: dict[str, bytes], password: bytes = PASSWORD, salt: bytes | None = None) -> bytes:
    """An AE-2, AES-256, deflated ZIP: for tests (the format MalwareBazaar serves)."""
    import os
    buf = io.BytesIO()
    central = []
    for name, data in members_.items():
        salt_ = salt or os.urandom(16)
        km = hashlib.pbkdf2_hmac("sha1", password, salt_, 1000, 66)
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        comp = c.compress(data) + c.flush()
        enc = aes_ctr_le(km[:32], comp)
        mac = hmac.new(km[32:64], enc, hashlib.sha1).digest()[:10]
        payload = salt_ + km[64:66] + enc + mac
        extra = struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", 3, zipfile.ZIP_DEFLATED)
        nb = name.encode()
        off = buf.tell()
        buf.write(struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 51, 1, AES_METHOD, 0, 0, 0, len(payload), len(data),
                              len(nb), len(extra)) + nb + extra + payload)
        central.append(struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 51, 51, 1, AES_METHOD, 0, 0, 0,
                                   len(payload), len(data), len(nb), len(extra), 0, 0, 0, 0, off) + nb + extra)
    cd = buf.tell()
    for c in central:
        buf.write(c)
    size = buf.tell() - cd
    buf.write(struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, len(central), len(central), size, cd, 0))
    return buf.getvalue()

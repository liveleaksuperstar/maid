"""API hashing: loaders resolve imports at run time by comparing a hash of each export name with
constants in their code, so the import table says little. This module precomputes the common
hashes of common API names; a matching constant in the disassembly is annotated
`{api hash ror13: LoadLibraryA}`. A pure lookup: nothing is run (docs/REVIEW.md Q2).

Hashes: ror13 (the classic additive rotate-right-13), ror13 over the UTF-16 name, djb2, sdbm,
FNV-1a 32, CRC-32 and the 32-bit Murmur2 with seed 0x20 (seen in Lumma); each over the exact
name and its lowercase form. Only values of 0x100000 or more are matched, so ordinary small
constants never are; a collision with an unrelated 32-bit constant is about one in a million
per constant.
"""

from __future__ import annotations

import zlib
from functools import lru_cache

from .capabilities import CAPABILITIES

LOADER_APIS = (
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "GetModuleHandleA",
    "GetModuleHandleW", "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualFree", "CreateThread",
    "CreateRemoteThread", "WriteProcessMemory", "ReadProcessMemory", "OpenProcess", "CreateProcessA",
    "CreateProcessW", "WinExec", "ExitProcess", "ExitThread", "Sleep", "CreateFileA", "CreateFileW",
    "WriteFile", "ReadFile", "CloseHandle", "GetTempPathA", "GetTempPathW", "InternetOpenA", "InternetOpenW",
    "InternetConnectA", "InternetConnectW", "HttpOpenRequestA", "HttpOpenRequestW", "HttpSendRequestA",
    "HttpSendRequestW", "InternetReadFile", "WSAStartup", "WSASocketA", "connect", "send", "recv", "socket",
    "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtCreateThreadEx",
    "NtQueryInformationProcess", "NtUnmapViewOfSection", "LdrLoadDll", "LdrGetProcedureAddress",
    "RtlMoveMemory", "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "GetTickCount", "QueryPerformanceCounter",
    "RegOpenKeyExA", "RegOpenKeyExW", "RegSetValueExA", "RegSetValueExW", "CryptDecrypt", "CryptEncrypt",
    "BCryptDecrypt", "ShellExecuteA", "ShellExecuteW", "URLDownloadToFileA", "URLDownloadToFileW",
    "kernel32.dll", "ntdll.dll", "user32.dll", "advapi32.dll", "wininet.dll", "ws2_32.dll", "KERNEL32.DLL",
)
MIN_VALUE = 0x100000
M32 = 0xFFFFFFFF


def ror13(s: bytes) -> int:
    h = 0
    for c in s:
        h = ((h >> 13) | (h << 19)) & M32
        h = (h + c) & M32
    return h


def djb2(s: bytes) -> int:
    h = 5381
    for c in s:
        h = (h * 33 + c) & M32
    return h


def sdbm(s: bytes) -> int:
    h = 0
    for c in s:
        h = (c + (h << 6) + (h << 16) - h) & M32
    return h


def fnv1a(s: bytes) -> int:
    h = 0x811C9DC5
    for c in s:
        h = ((h ^ c) * 0x01000193) & M32
    return h


def murmur2(s: bytes, seed: int = 0x20) -> int:
    m, r = 0x5BD1E995, 24
    h = (seed ^ len(s)) & M32
    n = len(s) // 4 * 4
    for i in range(0, n, 4):
        k = int.from_bytes(s[i:i + 4], "little")
        k = (k * m) & M32
        k ^= k >> r
        k = (k * m) & M32
        h = ((h * m) & M32) ^ k
    rest = s[n:]
    if len(rest) >= 3:
        h ^= rest[2] << 16
    if len(rest) >= 2:
        h ^= rest[1] << 8
    if rest:
        h ^= rest[0]
        h = (h * m) & M32
    h ^= h >> 13
    h = (h * m) & M32
    h ^= h >> 15
    return h


HASHES = {
    "ror13": ror13, "ror13-utf16": lambda s: ror13(s.decode().encode("utf-16-le")), "djb2": djb2, "sdbm": sdbm,
    "fnv1a": fnv1a, "crc32": lambda s: zlib.crc32(s) & M32, "murmur2": murmur2,
}


@lru_cache(maxsize=1)
def table() -> dict[int, tuple[str, str]]:
    """Hash value -> (algorithm, API name), first algorithm listed wins a collision."""
    names = set(LOADER_APIS) | {n for ns in CAPABILITIES.values() for n in ns}
    names |= {n + s for n in list(names) if n[:1].isupper() and not n.endswith((".dll", ".DLL")) for s in "AW"}
    out: dict[int, tuple[str, str]] = {}
    for name in sorted(names):
        for variant in dict.fromkeys((name, name.lower())):
            raw = variant.encode()
            for alg, fn in HASHES.items():
                v = fn(raw)
                if v >= MIN_VALUE:
                    out.setdefault(v, (alg, name))
    return out


def lookup(value: int) -> tuple[str, str] | None:
    """(algorithm, API name) for a 32-bit constant that is a known API-name hash, else None."""
    return table().get(value & M32) if value >= MIN_VALUE and value <= M32 else None

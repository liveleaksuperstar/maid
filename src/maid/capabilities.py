"""Import names that suggest a capability (for triage: what could this program do?).

Rule-based so the result is the same every run; claims built from it are hypotheses, because
importing a function is not the same as calling it on a live path.
"""

from __future__ import annotations

import re

from .names import lookup

CAPABILITIES: dict[str, tuple[str, ...]] = {
    "network communication": (
        "socket", "connect", "bind", "listen", "accept", "send", "recv", "sendto", "recvfrom", "getaddrinfo",
        "gethostbyname", "WSAStartup", "WSASocket", "InternetOpen", "InternetOpenUrl", "InternetConnect",
        "HttpOpenRequest", "HttpSendRequest", "URLDownloadToFile", "WinHttpOpen", "WinHttpConnect",
        "curl_easy_init", "curl_easy_perform"),
    "running other programs": (
        "system", "popen", "execve", "execv", "execvp", "execl", "execlp", "posix_spawn", "fork", "vfork",
        "CreateProcess", "ShellExecute", "ShellExecuteEx", "WinExec"),
    "writing into other processes": (
        "OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx",
        "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "process_vm_writev"),
    # ptrace alone is mostly ptrace(PTRACE_TRACEME): a debugger check. "Writing into other processes" for it
    # was graded false in 3 of 3 kept whole-program claims on the combo banks
    "process tracing (a debugger check, or reading and writing another process)": ("ptrace",),
    "debugger detection": (
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString"),
    "registry access": (
        "RegOpenKey", "RegOpenKeyEx", "RegSetValue", "RegSetValueEx", "RegCreateKey", "RegCreateKeyEx",
        "RegQueryValueEx", "RegDeleteKey"),
    "cryptography via a library": (
        "CryptEncrypt", "CryptDecrypt", "CryptAcquireContext", "CryptGenRandom", "BCryptEncrypt",
        "BCryptDecrypt", "BCryptGenRandom", "EVP_EncryptInit_ex", "EVP_DecryptInit_ex", "EVP_CipherInit_ex",
        "AES_set_encrypt_key", "RAND_bytes", "SHA256_Init", "MD5_Init", "getrandom"),
    "loading code at run time": (
        "dlopen", "dlsym", "LoadLibrary", "LoadLibraryEx", "GetProcAddress", "LdrLoadDll"),
    "changing memory protection": ("mprotect", "VirtualProtect", "VirtualProtectEx", "VirtualAlloc"),
    "keyboard or screen capture": (
        "GetAsyncKeyState", "GetKeyState", "SetWindowsHookEx", "GetForegroundWindow", "BitBlt",
        "GetDC", "XQueryKeymap"),
    "services and persistence": (
        "CreateService", "OpenSCManager", "StartService", "ChangeServiceConfig", "crontab"),
    "deleting files": ("unlink", "unlinkat", "remove", "rmdir", "DeleteFile", "SHFileOperation"),
    "walking directories": ("FindFirstFile", "FindNextFile", "opendir", "readdir", "nftw", "fts_open"),
}

_INDEX = {name.lower(): cap for cap, names in CAPABILITIES.items() for name in names}


def normalize(name: str) -> str:
    """socket@GLIBC_2.2.5 -> socket, _CreateProcessW@40 -> CreateProcess, __imp_X -> X."""
    n = name.split("@")[0]
    n = re.sub(r"^(__imp_|_imp__)", "", n).lstrip("_")
    if n not in _INDEX and n.lower() not in _INDEX and n[-1:] in ("A", "W") and n[:-1].lower() in _INDEX:
        n = n[:-1]
    return n


def capability_of(name: str) -> str | None:
    k = lookup(name, _INDEX, fold=True)
    return _INDEX[k] if k else None

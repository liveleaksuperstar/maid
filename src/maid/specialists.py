"""Specialist tasks: one reader per domain, over the functions that domain touches.

A func task explains one function; nobody reads "all the crypto" or "all the networking" as a
whole, so a key loaded in one function and used in another, or a URL built in one and sent in
another, is never put together. Once every function is explained, the coordinator picks each
domain's functions from their verified notes (code-written patterns over the note text, never
the model's say-so) and opens one `special` task per domain, in chunks of MAX_MEMBERS:

    crypto   cipher, hash and encoding constants and idioms, key candidates, decode loops
    net      sockets, HTTP and download APIs
    vuln     unbounded copies, format strings, command execution, and the input flows to them
    anti     timing, locale, VM and debugger checks, long sleeps, decode loops

The task reads the members' notes (the domain's first) with a card and tools for that domain.
The rules restate each domain note under the domain's label, citing it; the model then says
what the pieces do together (which function decrypts the C2 list with the key loaded where).
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass

from .sigs import RULES

MAX_MEMBERS = 24

_CRYPTO_SIGS = sorted({r.name for r in RULES if r.category == "crypto"}, key=len, reverse=True)


def _calls(*names: str) -> str:
    """A call to any of these imports, as the call notes write it (`name@plt`, name@iat, `name`),
    in every spelling names.py knows (__imp_, __isoc99_, _chk, _s, _unlocked, 64, A/W) (Q5)."""
    pre = r"(?:__imp_|_imp__|__isoc99_|__isoc23_)?_{0,2}"
    alt = pre + "(?:" + "|".join(names) + r")(?:_unlocked|_chk|_s|64)*(?:A|W)?"  # exact names; spelled variants
    return r"(?:`" + alt + r"(?:@\w+)?`|(?<![\w])" + alt + r"@\w+)"


@dataclass(frozen=True)
class Domain:
    label: str
    card: str
    pattern: re.Pattern
    tools: tuple[str, ...]


DOMAINS: dict[str, Domain] = {
    "crypto": Domain(
        "Crypto",
        "These functions use cipher, hash or encoding constants, key candidates or decode loops. Say which "
        "algorithm each one implements or calls, where keys and IVs come from (cite the loading instruction "
        "and the bytes), what data is encrypted or decrypted, and whether a reference decryption "
        "(crypto.try) recovers readable text.",
        re.compile(r"\((?:" + "|".join(map(re.escape, _CRYPTO_SIGS)) + r")(?:_XOR)?\)|key candidate|decode loop"
                   + "|" + _calls("Crypt\\w+", "BCrypt\\w+", "EVP_\\w+", "AES_\\w+", "RC4\\w*")),
        ("disasm.range", "data.read", "xrefs.to", "crypto.keys", "crypto.try", "strings.find"),
    ),
    "net": Domain(
        "Network",
        "These functions talk to the network. Say which protocol they speak, which hosts, ports, URLs or "
        "paths they use (cite the strings), what they send and what they do with replies, and whether "
        "anything looks like command-and-control (beaconing, commands parsed from a reply).",
        re.compile(_calls("socket", "connect", "send", "sendto", "recv", "recvfrom", "WSAStartup", "WSASocket",
                          "WSAConnect", "WSASend", "WSARecv", "getaddrinfo", "gethostbyname", "inet_addr",
                          "Internet\\w+", "HttpOpenRequest", "HttpSendRequest", "HttpQueryInfo", "WinHttp\\w+",
                          "URLDownloadTo\\w+", "curl_easy_\\w+", "SSL_connect", "SSL_write", "SSL_read",
                          "DnsQuery\\w*")),
        ("disasm.range", "data.read", "xrefs.to", "strings.find"),
    ),
    "vuln": Domain(
        # the label prefixes every claim of the review. It was "Vulnerability", which read as a finding:
        # "Vulnerability: main calls fgets and sscanf" for a bounded read (graded false, docs/ACCURACY.md)
        "Copy, format and command calls",
        "These functions call unbounded copies, format functions or command execution. For each call, say "
        "where the data and the size come from and whether the destination can overflow, the format "
        "string can be attacker-controlled, or the command can be injected. Cite the call and the "
        "instructions that set its arguments; say so when the evidence does not show the bound.",
        re.compile(_calls("strcpy", "strcat", "wcscpy", "wcscat", "lstrcpy\\w*", "lstrcat\\w*", "sprintf",
                          "vsprintf", "swprintf", "wsprintf\\w*", "gets", "scanf", "sscanf", "fscanf",
                          "system", "popen", "execl\\w*", "execv\\w*", "WinExec", "ShellExecute\\w*",
                          "CreateProcess\\w*")
                   + r"|reaches \S+ at|dangerous call"),
        ("disasm.range", "cfg.view", "data.read", "xrefs.to", "strings.find"),
    ),
    "anti": Domain(
        "Anti-analysis",
        "These functions check their environment (clock, locale, virtual machine, debugger) or decode "
        "data in place. Say what each check looks for, what the program does when it fires (exit, sleep, "
        "a different path), and where an analyst would patch or break to get past it.",
        re.compile(r"this looks like a|decode loop|anti-analysis"),
        ("disasm.range", "cfg.view", "xrefs.to", "data.read"),
    ),
}


def select(con: sqlite3.Connection, sha: str) -> dict[str, list[int]]:
    """Domain -> the done func tasks whose verified notes match it, in address order."""
    rows = con.execute(
        "SELECT t.id, t.lo, e.text FROM evidence e JOIN tasks t ON t.id = json_extract(e.args, '$.task')"
        " WHERE e.sha=? AND e.tool='note.write' AND t.kind='func' AND t.state='done' ORDER BY t.lo, t.id",
        (sha,)).fetchall()
    out: dict[str, list[int]] = {d: [] for d in DOMAINS}
    for r in rows:
        text = r["text"].split(" [kind=")[0]
        for d, spec in DOMAINS.items():
            if spec.pattern.search(text) and (not out[d] or out[d][-1] != r["id"]) and r["id"] not in out[d]:
                out[d].append(r["id"])
    return {d: ids for d, ids in out.items() if ids}


def matches(domain: str, text: str) -> bool:
    return bool(DOMAINS[domain].pattern.search(text.split(" [kind=")[0]))

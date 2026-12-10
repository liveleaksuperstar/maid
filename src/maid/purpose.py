"""Purpose claims: a fixed list of roles, each with the evidence it needs (validator rule 8).

A purpose claim gives code a role: "sub_155f prints a string", "sub_1339 decrypts the payload",
"sub_19cf is a dispatcher". In the graded 4B banks these were the largest group of false claims
that survived review: the role came from a function's neighbours, a string or a guess, not from
its code. Free text cannot be checked, so maid fixes the vocabulary:

- every role a claim may give code is in ROLES, with the words that name it and the evidence that
  shows it (a call to an import that does it, an instruction pattern, a signature, a string);
- the evidence must be in what the claim cites: on a line it quotes (or the line at an address it
  cites), or in a record that already states a verified conclusion (a signature match, a key or
  config record, a verified note, the rules' proven facts). A word somewhere else in a long
  disassembly record is not a ground: `xor eax, eax` is in nearly every function;
- a role that needs work done over a buffer (a cipher, a hash) also needs a loop in the cited code,
  unless a signature names the algorithm;
- a purpose phrase whose head is not in the list ("a status check mechanism", "a hardened
  launcher") is refused with the list, so the writer either picks a listed role or says what the
  code does. A few words name intent that code cannot show ("defensive programming", "malicious")
  and are refused outright unless a signature or config record states them.

A role said to be absent ("prints nothing", "without validation") needs nothing, and a role word
inside a quoted string is data. `check` returns the validator's errors; `prompt_list` is the same
list in words for the writer's prompt, so the prompt and the gate never disagree.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .glosses import CANARY_RE
from .names import ALGORITHMS

_I = re.I


def _rx(s: str) -> re.Pattern:
    return re.compile(s, _I)


# --- evidence patterns, read on the lines a claim quotes --------------------------------------------
_PRINT = (r"\b(?:printf|puts|putchar|fprintf|fputs|fputc|fwrite|write|WriteFile|WriteConsole\w*|OutputDebugString\w*|"
          r"syslog|vprintf|vfprintf|dprintf|__printf_chk|__fprintf_chk|__vfprintf_chk|perror|MessageBox\w*|wprintf)\b")
_NET = (r"\b(?:socket|connect|bind|listen|accept|send|sendto|recv|recvfrom|WSA\w+|Internet\w+|Http\w+|WinHttp\w+|"
        r"URLDownload\w+|getaddrinfo|gethostbyname|curl_\w+|https?)\b")
_EXEC = (r"\b(?:system|popen|exec[lv]\w*|execve|posix_spawn\w*|fork|vfork|CreateProcess\w*|WinExec|"
         r"ShellExecute\w*)\b")
_FILE = (r"\b(?:fopen\w*|open|openat|creat|read|pread\w*|fread|fgets|getline|fwrite|fputs|CreateFile\w*|ReadFile|"
         r"WriteFile|DeleteFile\w*|unlink\w*|remove|rename|mmap|stat|fstat|lstat|opendir|readdir|FindFirstFile\w*|"
         r"FindNextFile\w*)\b")
_STRCMP = r"\b(?:strcmp|strncmp|memcmp|strcasecmp|strncasecmp|lstrcmp\w*|CompareString\w*|wcscmp|wcsncmp|bcmp)\b"
_DEBUG = (r"\b(?:ptrace|IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString\w*|"
          r"BeingDebugged|NtGlobalFlag|DebugActiveProcess|rdtsc|int3)\b|\bgs:\[0x60\]|\bfs:\[0x30\]|"
          r"debugger check|\{[^}]*debugger[^}]*\}")
_VM = (r"\bcpuid\b|hypervisor|\bvirtuali[sz]\w*|\bVM\b|\{[^}]*virtual machine[^}]*\}|\bVBox\w*|VMware|QEMU|\bvmci\b|"
       r"\b(?:GetTickCount\w*|QueryPerformanceCounter|rdtsc|clock_gettime|gettimeofday|sleep|usleep|nanosleep|Sleep\w*)\b")
_TIME = (r"\b(?:rdtsc|clock_gettime|clock|time|gettimeofday|GetTickCount\w*|QueryPerformanceCounter|GetSystemTime\w*|"
         r"sleep|usleep|nanosleep|Sleep\w*|alarm|timer_\w+|SetTimer)\b")
_INJECT = (r"\b(?:OpenProcess|VirtualAllocEx|WriteProcessMemory|CreateRemoteThread\w*|NtCreateThreadEx|QueueUserAPC|"
           r"SetThreadContext|NtUnmapViewOfSection|ZwUnmapViewOfSection|NtWriteVirtualMemory|process_vm_writev|ptrace)\b")
_LOAD = (r"\b(?:VirtualAlloc\w*|VirtualProtect\w*|mprotect|mmap|dlopen|dlsym|LoadLibrary\w*|GetProcAddress|"
         r"LdrLoadDll|NtAllocateVirtualMemory)\b")
_KEYS = (r"\b(?:GetAsyncKeyState|GetKeyState|SetWindowsHookEx\w*|WH_KEYBOARD\w*|GetKeyboardState|XQueryKeymap|"
         r"RegisterRawInputDevices|GetRawInputData)\b|/dev/input")
_SCREEN = r"\b(?:BitBlt|GetDC|GetWindowDC|CreateCompatibleBitmap|XGetImage|PrintWindow|CGDisplayCreateImage\w*)\b"
_PERSIST = (r"\b(?:CreateService\w*|OpenSCManager\w*|StartService\w*|ChangeServiceConfig\w*|RegSetValue\w*|"
            r"RegCreateKey\w*|crontab|schtasks|CurrentVersion\\\\?Run|systemd|systemctl|\.bashrc|LaunchAgents|"
            r"LaunchDaemons|rc\.local)\b|\.service\b|/etc/init")
_CRED = (r"\b(?:CredEnumerate\w*|CryptUnprotectData|LsaRetrievePrivateData|SamIConnect|MiniDumpWriteDump|lsass|"
         r"sqlite3_\w+|Login Data|Web Data|Local State|Cookies|cookies\.sqlite|logins\.json|key[34]\.db|keychain|wallet)\b")
_ALLOC = r"\b(?:malloc|calloc|realloc|free|HeapAlloc|HeapFree|VirtualAlloc|operator new|_Znwm|_Znam|_ZdlPv)\b"
_COPY = r"\b(?:memcpy|memmove|strcpy|strncpy|strcat|strncat|stpcpy|wcscpy|lstrcpy\w*|rep movs\w*)\b"
_CMP = (r"\b(?:cmp|test|ucomis[sd]|comis[sd])\b|" + _STRCMP + r"|\bif \(|\bwhen [^,;]*(?:==|!=|<=?|>=?|\bis (?:zero|non-?zero|"
        r"null)|fails|succeeds)|\bdepends on\b")
_BRANCH = r"\bj(?!mp\b)[a-z]{1,3} (?:short )?0x|\bset[a-z]{1,3} |\bcmov[a-z]{1,3} |\bif \(|\bgoto\b|\bwhen\b.*\bgoes to\b"
_INDIRECT = (r"\b(?:jmp|call) (?:qword |dword )?(?:ptr )?(?:\[|[re]?[a-z]{2}\b|r\d+\b)|\bswitch\b|\bcase\b|"
             r"jump table|\btable of\b|\bjumptable\b|\bvm\.handlers\b|\(\*[\w.>-]+\)\s*\(|\bswitch\s*\(")
_CIPHER_OP = (r"\bxor (?!(\w+), \1\b)[^;]*|\b(?:rol|ror|rcl|rcr)\b|\bpshufb\b|\baes\w*\b|\bsbox\b|s-box|"
              r"<sig:|\b(?:RC4|AES|DES|TEA|XTEA|ChaCha\w*|Salsa\w*|Blowfish|Twofish|Serpent|Camellia|SM4|RC5|RC6)\b|"
              r"\b(?:Crypt|BCrypt|EVP_)\w*|\^=|\w\s*\^\s*[\w(]")  # the last two: xor in decompiled C
_HASH_OP = (r"\bimul\b|\bmul\b|\bshl\b|\bshr\b|\bxor (?!(\w+), \1\b)|\brol\b|\bror\b|\bcrc32\b|"
            r"\b0x1505\b|\b5381\b|\b0x811c9dc5\b|\b0x1000193\b|\b0x01000193\b|\b0xedb88320\b|\b65599\b|\b0x1003f\b|"
            r"<sig:|\b(?:CRC32|CRC-32|Adler-?32|djb2|sdbm|FNV\w*|MD5|SHA\w*|MurmurHash\w*|xxHash\w*|SipHash)\b|"
            r"\b(?:MD5|SHA\d*)_\w+|\*\s*(?:0x21|33|0x1f|31|65599|0x1003f)\b|<<\s*\d|\^=|\w\s*\^\s*[\w(]")
_LOOKUP = r"\bs-?box\b|\w\[\w+\]|\[[^\]]*\*\s*[1248][^\]]*\]|\[[^\]]*\+\s*r[a-z0-9]+\s*\]|\[rip[^\]]*\]|\btable\b|movs?x?d? \w+, (?:byte|word|dword) ptr \["
_PARSE = _CMP + r"|\bmovzx\b|\b(?:strtol|strtoul|atoi|atol|sscanf|strtok\w*|strchr|strstr|strrchr|isdigit|isspace|isalpha)\b"


@dataclass(frozen=True)
class Role:
    id: str
    words: re.Pattern          # words in a claim that give code this role
    ground: re.Pattern | None  # what a cited line must show (None: refused unless a verified record states it)
    needs: str                 # the ground in words, for the prompt and the error
    loop: bool = False         # also needs a loop in the cited code, unless a signature names it
    min_calls: int = 0         # needs at least this many quoted call lines (a driver)


ROLES: tuple[Role, ...] = (
    Role("printer", _rx(r"\b(?:log(?:s|ging|ger)?|prints?|printing|displays?|outputs? (?:a|the|an)\b|"
                        r"writes? (?:it |them |a message |the message )?to (?:stdout|stderr|the console|the screen)|"
                        r"reports? (?:an? |the )?(?:error|status|message))\b"),
         _rx(_PRINT), "a cited call to a print or write function (printf, puts, write, WriteFile)"),
    Role("network", _rx(r"\b(?:network(?:ing)?|C2|C&C|command[- ]and[- ]control|beacon\w*|downloads? (?:a |the |data|files?|it|them|payload)|uploads? (?:a |the |data|files?|it|them)|"
                        r"connects? to (?:a |the )?(?:server|host|remote)|send(?:s|ing)?\b[^.;]{0,40}?\b(?:to|over) "
                        r"(?:a |the )?(?:remote )?(?:server|network|socket|host|C2)|http request)\b"),
         _rx(_NET), "a cited call to a network function (socket, connect, send, InternetOpen)"),
    Role("exfiltration", _rx(r"\b(?:exfiltrat\w*|leaks?|leaking|steals?|stealing|harvest\w*)\b"),
         _rx(_NET + "|" + _CRED), "a cited network call (or credential-store access) that carries the data out"),
    Role("cipher", _rx(r"\b(?:encrypt\w*|decrypt\w*|cipher\w*|obfuscat\w*|deobfuscat\w*|scrambl\w*|unscrambl\w*)\b"),
         _rx(_CIPHER_OP), "a cipher signature, a crypto API call, or a cited xor of two different operands, "
                          "rotate or S-box line inside a loop", loop=True),
    Role("hash", _rx(r"\b(?:hash(?:es|ing)|(?:computes?|calculates?|implements?|performs?) (?:an? |the |its )?(?:[\w-]+ ){0,2}"
                     r"(?:hash|checksum|digest|CRC)|(?:hash|checksum|digest) (?:function|routine|algorithm|computation|"
                     r"calculation)|checksums?|fingerprint\w*|integrity check\w*)\b"),
         _rx(_HASH_OP), "a hash signature or constant, or a cited multiply, shift or xor line inside a loop",
         loop=True),
    Role("check", _rx(r"\b(?:validat\w*|verif(?:y|ies|ied|ying|ication|ier)|checker|gatekeeper|sanity[- ]check\w*|"
                      r"status check\w*)\b"),
         _rx(_CMP), "a cited compare (cmp, test, strcmp) in code whose result picks a branch or the return value"),
    Role("password", _rx(r"\b(?:password|passphrase|passcode|credential\w*|authenticat\w*|log ?in check|"
                         r"licen[cs]e (?:check|key|verification)|serial (?:check|key|number check)|access (?:check|control))\b"),
         _rx(_STRCMP + r'|"[^"]{3,}"|\bcmp\b'), "a cited string comparison (strcmp, memcmp) or the string compared"),
    Role("dispatcher", _rx(r"\b(?:dispatch\w*|(?:command |handler )?selector|selects? (?:which|between)|router|routes?|routing|jump[- ]table|handler table|command table|"
                           r"opcode handler\w*|state machine)\b"),
         _rx(_INDIRECT), "a cited indirect jump or call, or a switch or jump-table line"),
    Role("wrapper", _rx(r"\b(?:wrapper|thin wrapper|trampoline|thunk|forwards? (?:to|its)|"
                        r"passes? (?:it|them|its arguments?) (?:straight |directly )?(?:on )?to)\b"),
         _rx(r"\bcalls?\b|\bjmp\b"), "the function's own code: a single call or jump and little else"),
    Role("launcher", _rx(r"\b(?:shell command|command execution|execut(?:es|ing) (?:a |the |shell |external )*(?:commands?|programs?|"
                         r"process(?:es)?|payload|binary)|runs? (?:a |the |shell |external )*(?:commands?|programs?|"
                         r"process(?:es)?|payload)|launch\w*|spawns?|payload executor)\b"),
         _rx(_EXEC), "a cited call that runs a program (system, popen, execve, CreateProcess)"),
    Role("anti-debug", _rx(r"\b(?:anti-?debug\w*|debugger (?:check|detection)|detects? (?:a |the |an attached )?debugger|"
                           r"(?:being|is being) debugged)\b"),
         _rx(_DEBUG), "a cited debugger check (ptrace, IsDebuggerPresent, PEB BeingDebugged, rdtsc)"),
    Role("anti-vm", _rx(r"\b(?:anti-?vm|vm (?:check|detection)|virtual machine (?:check|detection)|detects? (?:a |the )?"
                        r"(?:vm|virtual machine|hypervisor|sandbox|emulator)|sandbox (?:evasion|detection|check)|anti-?(?:sandbox|emulation))\b"),
         _rx(_VM), "a cited cpuid, timing, sleep or VM-artifact line"),
    Role("anti-analysis", _rx(r"\b(?:anti-?analysis|evasion|evades?|hostile environment)\b"),
         _rx(_VM + "|" + _DEBUG), "a cited debugger, cpuid, timing or VM-artifact check"),
    Role("timing", _rx(r"\b(?:timeouts?|timing (?:check|loop|attack)|time check|delays? (?:execution|for|by)|sleeps?|waits? for \d)\b"),
         _rx(_TIME), "a cited clock, rdtsc or sleep call"),
    Role("file", _rx(r"\b(?:reads? (?:a |the |from (?:a |the )?)?(?:file|config(?:uration)? file)|writes? (?:a |the |to (?:a |the )?)?file|"
                     r"opens? (?:a |the )?file|file (?:access|i/o|io|handling|operations?)|drops? (?:a |the )?file|"
                     r"deletes? (?:a |the )?files?)\b"),
         _rx(_FILE), "a cited file call (open, read, fopen, CreateFile, WriteFile, unlink)"),
    Role("injection", _rx(r"(?<!command )(?<!sql )(?<!code )(?<!prompt )(?<!format string )\b(?:inject\w*|process hollowing|hollow\w*|writes? (?:code )?into (?:another|other|a remote|a target) process\w*|"
                          r"remote thread)\b"),
         _rx(_INJECT), "a cited cross-process call (WriteProcessMemory, CreateRemoteThread)"),
    Role("loader", _rx(r"\b(?:unpack\w*|loader|loads? (?:code|a payload|the payload|a library|a module|shellcode)|"
                       r"reflective\w*|shellcode|stager|dropper)\b"),
         _rx(_LOAD + "|" + _CIPHER_OP), "a cited allocation, protection change or library load, or a decode loop"),
    Role("keylogger", _rx(r"\b(?:key ?logg\w*|keystrokes?|keyboard (?:capture|hook\w*|logging|input)|captures? (?:the )?keyboard|"
                          r"records? (?:the )?keys)\b"),
         _rx(_KEYS), "a cited keyboard API call (GetAsyncKeyState, SetWindowsHookEx)"),
    Role("screen-capture", _rx(r"\b(?:screen ?shots?|screen[- ]captur\w*|captures? the screen|screen grab\w*)\b"),
         _rx(_SCREEN), "a cited screen API call (BitBlt, GetDC)"),
    Role("persistence", _rx(r"\b(?:persisten\w*|persists?|autostarts?|auto-start\w*|installs? (?:itself|a service|a startup)|"
                            r"survives? (?:a )?reboots?|run key|startup entry)\b"),
         _rx(_PERSIST), "a cited service, registry Run-key or cron line"),
    Role("credential-theft", _rx(r"\b(?:credential theft|steals? (?:credentials|passwords|cookies|tokens)|"
                                 r"(?<!stack )cookies?|credential (?:harvest\w*|dump\w*)|browser (?:data|cookies|passwords?|profiles?|credentials)|"
                                 r"password stealer|infostealer)\b"),
         _rx(_CRED), "a cited credential-store access (CryptUnprotectData, browser login database)"),
    Role("allocator", _rx(r"\b(?:allocat\w* (?:memory|a buffer|the buffer|heap)|memory allocator|frees? (?:the |a )?(?:memory|buffer))\b"),
         _rx(_ALLOC + r"|\bsub rsp\b|\bsub esp\b"), "a cited allocation call (malloc, HeapAlloc) or stack adjustment"),
    Role("copy", _rx(r"\b(?:copies|copying|copy routine|memcpy-like|duplicates? (?:a |the )?(?:string|buffer))\b"),
         _rx(_COPY + r"|\bmov\w* (?:byte|word|dword|qword) ptr \[|\bmov\w* \w+, (?:byte|word|dword|qword) ptr \["),
         "a cited copy call (memcpy, strcpy) or the load and store that copy"),
    Role("lookup", _rx(r"\b(?:look-?ups?|lookup table|table look-?up|translat\w* (?:table|through a table)|"
                       r"retrieves? (?:a |the )?(?:value|entry) from (?:a |the )?table)\b"),
         _rx(_LOOKUP), "a cited indexed table read ([base + index*scale])"),
    Role("parser", _rx(r"\b(?:pars\w*|tokeni[sz]\w*|lexer|lexes|scanner|deseriali[sz]\w*|decodes? (?:the |a )?"
                       r"(?:header|format|packet|message|request|command line|arguments?))\b"),
         _rx(_PARSE), "cited compares or byte reads over the input (cmp, movzx, strtol, strchr)", loop=True),
    Role("driver", _rx(r"\b(?:orchestrat\w*|driver|coordinat\w*|main loop|multi-stage|sequence of (?:calls|checks|stages)|"
                       r"top-level|entry logic|controller)\b"),
         _rx(r"\bcall\b|\bcalls\b"), "two or more cited calls", min_calls=2),
)
# Intent the code cannot show. Refused unless a signature, config or verified record states the same word.
INTENT = _rx(r"\b(?:defensive programming|defen[cs]e mechanism|security (?:feature|mechanism|measure)|"
             r"hardened|protects? against|malicious(?:ly)?|malware|ransomware|steganograph\w*|backdoor\w*|rootkit\w*|"
             r"spyware|trojan\w*|worm|botnet|benign|harmless|legitimate)\b")
INTENT_NEEDS = "a signature, config or verified record that states it: code shows what a program does, not its intent"

# A purpose phrase: "acts as a X Y routine", "likely implements a X mechanism", "is a X handler".
_PURPOSE_HEAD = (r"routine|mechanism|system|scheme|sequence|procedure|handler|manager|module|gatekeeper|launcher|"
                 r"executor|engine|service|framework|subsystem|component|logic|wrapper|stub|helper|function|utility|"
                 r"dispatcher|checker|validator|loader|loop|step|stage|check|operation|process|algorithm|implementation")
PURPOSE_RE = _rx(r"\b(?:acts? as|serves? as|functions? as|works? as|is responsible for|(?:is|are|be) (?:likely |probably |"
                 r"possibly )?(?:part of )?|implements?|performs?|represents?)\s+(?:an?|the|some (?:kind|sort) of(?: an?)?)\s+"
                 r"((?:[\w/-]+\s+){0,6}?(?:" + _PURPOSE_HEAD + r"))\b")
# heads and phrases that describe structure, not purpose: allowed without a role
NEUTRAL = _rx(r"\b(?:loop|switch|recursi\w*|linked[- ]list|sum\w*|count\w*|arithmetic|addition|subtraction|multiplication|"
              r"division|negation|comparison|string (?:length|operation)|leaf|tail call|"
              r"compiler[- ](?:generated|inserted)|runtime|CRT|constructor|destructor|initiali[sz]\w*|cleanup|"
              r"(?:stack[- ]protector|canary)|epilogue|prologue|getter|setter|accessor|increment\w*|decrement\w*|"
              r"(?:small|simple|short|minimal|leaf) function|helper function|library function|"
              r"function (?:that|which|with|of|taking|returning)|algorithm (?:that|which)|"
              r"main function|entry point|placeholder|no-?op|padding|plt stub|import stub)\b")
ALG_RE = re.compile(r"(?i)\b(?:" + "|".join(re.escape(a) for a in ALGORITHMS) + r"|S-box|SHA\w*|CRC\w*|FNV\w*|ROT13|Caesar|"
                    r"Base\d+|XOR)\b")
_NEGATED = re.compile(r"(?i)\b(?:not|no|never|without|nor|instead of|rather than|neither|isn't|doesn't|lacks?)\b(?:\W+\w+){0,3}\W*$")
_CALL_LINE = re.compile(r"(?:^|\s)0x[0-9a-fA-F]+: (?:call|jmp)\b|\bcall (?:0x|qword|dword|\w)")
_BACKJUMP = re.compile(r"^\s*(0x[0-9a-fA-F]+): (?:j[a-z]{1,4}|loop\w*) (?:short )?(0x[0-9a-fA-F]+)\b")
_CFG_LOOP = re.compile(r"(?i)\bloop\b|\bback ?edge\b|goto B(\d+)")
# records whose whole text is a verified conclusion: a ground anywhere in them counts
CONCLUSIONS = ("sig.match", "kb.match", "crypto.keys", "crypto.try", "config.extract", "rules.proven", "note.write",
               "payload.scan", "decode.emulate", "vm.handlers", "flow.trace")
CODE = ("disasm.range", "cfg.view", "func.decompile")


def _norm(s: str) -> str:
    return " ".join(s.replace("‹‹‹", "<<<").replace("›››", ">>>").split())


def plain(text: str) -> str:
    """The claim's own words: quoted strings, `names` and identifiers (parse_config, runtime.parsedebugvars,
    lookup@plt, CamelCase) blanked, so a role word inside a name is not a role."""
    t = re.sub(r'"[^"]*"|\'[^\']*\'|`[^`]*`', '""', text)
    return re.sub(r"\b[\w$]*(?:[_.@$][\w$.@]*|\d[\w$]*|[a-z][A-Z][\w$]*)\b",
                  lambda m: m[0] if re.fullmatch(r"sub_[0-9a-fA-F]+", m[0]) else "X", t)


def said(text: str) -> list[tuple[Role, str]]:
    """(role, the words) for each role the claim gives code, outside quoted strings, names and negations."""
    t = plain(text)
    out = []
    for role in ROLES:
        for m in role.words.finditer(t):
            if _NEGATED.search(t[:m.start()]) or re.match(r"\s*nothing\b", t[m.end():]):
                continue
            out.append((role, m[0]))
            break
    return out


def unlisted(text: str) -> str | None:
    """The first purpose phrase that names no listed role and no structure ("a status mechanism")."""
    t = plain(text)
    for m in PURPOSE_RE.finditer(t):
        phrase = m[1]
        if _NEGATED.search(t[:m.start()]):
            continue
        if NEUTRAL.search(phrase) or ALG_RE.search(phrase) or any(r.words.search(phrase) for r in ROLES):
            continue
        if re.fullmatch(r"(?i)(?:\w+\s+){0,1}(?:function|routine|operation|step|loop|process|check|implementation)", phrase):
            continue  # "a function", "a simple routine": no purpose given
        return phrase
    return None


def quoted_lines(claim: dict, recs_by_id: dict[str, dict]) -> list[str]:
    """The lines a claim's cites point at: each line holding a quote, and the line at a cited addr."""
    out = []
    for c in claim.get("cites") or []:
        rec = recs_by_id.get(c.get("ev"))
        if rec is None:
            continue
        q = _norm(c.get("quote") or "")
        lines = rec["text"].splitlines()
        hit = [ln for ln in lines if q and q in _norm(ln)]
        if not hit and q:  # a quote across lines: the lines it spans
            joined = _norm(rec["text"])
            if q in joined:
                hit = [ln for ln in lines if _norm(ln) and _norm(ln) in q]
        out += hit
        a = c.get("addr")
        if a:
            try:
                av = int(a, 16)
            except ValueError:
                continue
            out += [ln for ln in lines if ln.startswith(f"{av:#x}:")]
    return [ln for ln in out if not CANARY_RE.search(ln)]


def _has_loop(recs: list[dict]) -> bool:
    for r in recs:
        if r["tool"] == "cfg.view":
            if re.search(r"(?i)\bloop\b|back ?edge", r["text"]):
                return True
            for ln in r["text"].splitlines():  # a goto to a block at or before this line's address
                m = re.match(r"^(0x[0-9a-fA-F]+):.*\bat (0x[0-9a-fA-F]+)", ln)
                if m and int(m[2], 16) <= int(m[1], 16):
                    return True
        if r["tool"] in ("disasm.range",):
            for ln in r["text"].splitlines():
                m = _BACKJUMP.match(ln)
                if m and int(m[2], 16) <= int(m[1], 16) and not ln.split()[1] == "jmp":
                    return True
                if m and int(m[2], 16) <= int(m[1], 16):
                    return True
        if r["tool"] == "func.decompile" and re.search(r"\b(?:for|while|do)\s*[({]", r["text"]):
            return True
    return False


def _wrapper_ok(recs: list[dict]) -> bool:
    """A wrapper's own code: one call or tail jump and few other instructions, in some cited function."""
    for r in recs:
        if r["tool"] != "disasm.range":
            continue
        ins = [ln for ln in r["text"].splitlines() if re.match(r"^0x[0-9a-fA-F]+: ", ln)]
        calls = [ln for ln in ins if re.match(r"^0x[0-9a-fA-F]+: (?:call|jmp) ", ln)]
        if ins and 1 <= len(calls) <= 2 and len(ins) <= 24:
            return True
    return False


def _subject(text: str, at: int, code_recs: list[dict]) -> list[dict]:
    """The cited code of the function a role word is about: the last sub_X named before the word
    ("calls sub_1290 (VM check)" is about sub_1290), or, when the claim names none, the cited code if
    it is all one function. A role is grounded in its own function's code, not a neighbour's."""
    # a function named as the caller ("is called by sub_17a1") is not the subject
    subs = re.findall(r"(?<!called by )(?<!invoked by )(?<!called from )(?<!reached from )\bsub_([0-9a-fA-F]+)\b",
                      text[:at])
    if subs:
        want = {int(subs[0], 16), int(subs[-1], 16)}
        return [r for r in code_recs if r["lo"] is not None and r["hi"] is not None
                and any(r["lo"] <= a < r["hi"] for a in want)]
    funcs = {(r["lo"], r["hi"]) for r in code_recs}
    return code_recs if len(funcs) == 1 else []


def _calls(recs: list[dict]) -> int:
    return len({ln.split(":")[0] for r in recs for ln in r["text"].splitlines()
                if re.match(r"^0x[0-9a-fA-F]+: call\b", ln)})


def check(claim: dict, recs: list[dict]) -> list[str]:
    """Rule 8. Errors for each role the claim gives code without its evidence in what it cites."""
    text = claim.get("claim") or ""
    by_id = {r["ev_id"]: r for r in recs}
    lines = quoted_lines(claim, by_id)
    quoted = "\n".join(lines)
    concl = "\n".join(r["text"] for r in recs if r["tool"] in CONCLUSIONS)
    concl_words = re.sub(r"\[kind=\w+; cites [^\]]*\]", "", concl)
    code_recs = [r for r in recs if r["tool"] in CODE]
    t = plain(text)
    named = set(re.findall(r"\bcalls? (sub_\w+|[\w.]+@plt)|<(sub_\w+|[\w.]+@plt)>|\bthen (sub_\w+)", quoted + "\n" + concl))
    named |= set(re.findall(r"\bcalls? ((?:sub_\w+|[\w.]+@plt)(?:,? (?:and |then )?(?:sub_\w+|[\w.]+@plt))+)", t))
    named = {n for tup in named for x in (tup if isinstance(tup, tuple) else (tup,)) for n in re.findall(r"sub_\w+|[\w.]+@plt", x)}
    algs = {a.lower() for a in ALG_RE.findall(t)}
    alg_known = any(a in concl.lower() for a in algs)  # a signature or verified note names the algorithm
    errors = []
    for role, words in said(text):
        if alg_known and role.id in ("cipher", "hash", "lookup"):
            continue
        if role.id == "check" and re.match(r"\s+(?:\w+\s+){0,3}(?:stack )?(?:canary|stack[- ]protector|cookie)", t[t.find(words) + len(words):]):
            continue  # validating the stack canary is compiler-inserted, not the program's own check
        if role.id == "wrapper" and re.search(r"\bcalls? (?:a|an) (?:\w+ )?" + re.escape(words), t):
            continue  # an unnamed callee called a wrapper: its own code is not cited, and nothing rests on it
        if role.words.search(concl_words):
            continue  # a verified note, proven fact or signature record already gives this role
        subj = _subject(t, t.find(words), code_recs)
        own = "\n".join(ln for r in subj for ln in r["text"].splitlines() if not CANARY_RE.search(ln))
        ground = re.sub(r"\b__(\w+?)_chk\b", r"\1", "\n".join((quoted, concl, own)))  # __memcpy_chk is memcpy
        ok = bool(role.ground and role.ground.search(ground))
        if role.id == "dispatcher" and not ok:  # a branch that picks which function runs
            picks = re.search(r"\bgoes to\b[^;\n]*\bcalls\b", concl + "\n" + quoted)
            ok = bool(picks) or (bool(re.search(_BRANCH, own)) and _calls(subj) >= 2) or len(named) >= 2
        if ok and role.loop and not role.ground.search(concl):
            ok = bool(re.search(r"<sig:", quoted + own)) or _has_loop(subj or code_recs)
        if ok and role.min_calls:
            ok = max(_calls(subj), len({ln for ln in lines if _CALL_LINE.search(ln)}), len(named)) >= role.min_calls
        if ok and role.id == "wrapper":
            # its own code, or, with none cited, verified notes that name one callee
            ok = _wrapper_ok(subj or code_recs) if (subj or code_recs) else len(named) == 1
        if ok and role.id == "check":  # a compare whose result is used: a branch, setcc or cmov
            ok = bool(re.search(_BRANCH, own + "\n" + quoted + "\n" + concl))
        if not ok:
            errors.append(f"\"{words}\" gives code the role {role.id}, but nothing the claim cites for that code "
                          f"shows {role.needs}: cite it, or say what the code does instead")
    m = INTENT.search(t)
    if m and not _NEGATED.search(t[:m.start()]) and not re.search(re.escape(m[0]), concl, re.I):
        errors.append(f"\"{m[0]}\" states intent, which needs {INTENT_NEEDS}; say what the code does instead")
    phrase = unlisted(text)
    if phrase:
        errors.append(f"\"{phrase}\" names a purpose that is not a listed role ({', '.join(r.id for r in ROLES)}): "
                      f"use one of them with its evidence, or say what the code does")
    return errors


def prompt_list() -> str:
    """The roles and their evidence, for the writer's prompt (one line each)."""
    return "\n".join(f"- {r.id}: {r.needs}" + (" (in a loop)" if r.loop and "loop" not in r.needs else "")
                     for r in ROLES)

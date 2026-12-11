"""The risky-or-unknown switch: may maid run this program to check claims?

Every analysis carries the switch, and it is ON unless the user turns it off for this run
(`--no-risky` on the command line, "risky": false over MCP). On, maid never executes the target:
static analysis only (and, for malware, the hardened sandbox once it is built: docs/SANDBOX.md).

Turning it off is not enough on its own. maid runs a program only when all of these hold:
  1. the switch is off for this run;
  2. the user marked this exact file as trusted (`maid trust add FILE`): a record bound to its
     sha256, confirmed on the controlling terminal with a fresh code (authority.py), so a model, an
     MCP client or text inside the sample cannot do it, and a rebuilt or swapped file is not trusted;
  3. nothing marks it as malware (deny_reasons): its hash on a known-malware list, a file in a
     malware pool folder or named like a malware-repository download, a sample read out of an
     archive, or maid's own static triage finding anti-analysis checks or a hidden payload. These
     win over the trust record, which is checked again at every run;
  4. this host can confine the run (trace.unavailable, procs.run_trace).

Then the run is confined (no network, own PID namespace, temp directory, limits, timeout) and only
then traced (trace.py). Everything here is recorded in the audit log.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field

from . import authority
from .authority import Refused, Terminal

ACTION = "trust-target"
HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")
DEFAULT_POOLS = ("~/maid-samples",)
DENY_ANTI = {"debugger", "vm", "vmstr", "peb", "cis"}  # anti.py categories that block a run whatever the trust


@dataclass
class Decision:
    run: bool
    why: str
    sha256: str
    risky: bool = True
    blocks: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"run": self.run, "why": self.why, "risky": self.risky, "blocks": self.blocks}


# ------------------------------------------------------------------ the trusted list
def _path() -> str:
    return authority.state_path("trusted.json")


def _load() -> list[dict]:
    try:
        with open(_path()) as f:
            recs = json.load(f)
    except (OSError, ValueError):
        return []
    return [b for r in recs if isinstance(r, dict) and (b := authority.check_record(r)) is not None]


def _save(bodies: list[dict]) -> None:
    tmp = _path() + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump([authority.sign_record(b) for b in bodies], f, indent=1)
    os.replace(tmp, _path())


def trusted(sha256: str) -> dict | None:
    """The user's trust record for this file, if any (forged or edited records do not count)."""
    return next((b for b in _load() if b.get("sha256") == sha256), None)


def trusted_list() -> list[dict]:
    return _load()


def trust(binary, terminal: Terminal | None = None, note: str = "") -> dict:
    """Mark this file as trusted, after a code typed on the terminal. Refused if a malware signal matches."""
    blocks = deny_reasons(binary)
    if blocks:
        authority.audit("refused", ACTION, f"{binary.sha256[:16]}: {'; '.join(blocks)}", authority.CODE)
        raise Refused("maid will not trust this file: " + "; ".join(blocks))
    name = os.path.basename(binary.path or "?")
    if not authority.confirm_on_terminal(ACTION, f"{name} sha256 {binary.sha256}", terminal):
        authority.audit("refused", ACTION, f"{name} {binary.sha256[:16]}: not confirmed on the terminal",
                        authority.USER)
        raise Refused("not confirmed on the terminal")
    body = {"sha256": binary.sha256, "name": name, "path": os.path.abspath(binary.path or ""),
            "added": int(time.time()), "note": note[:200]}
    _save([b for b in _load() if b.get("sha256") != binary.sha256] + [body])
    authority.audit("granted", ACTION, f"{name} {binary.sha256[:16]}", authority.USER)
    return body


def untrust(sha_or_prefix: str) -> int:
    """Remove trust (no confirmation: this only makes maid more careful). Returns how many records went."""
    keep = [b for b in _load() if not b.get("sha256", "").startswith(sha_or_prefix.lower())]
    gone = len(_load()) - len(keep)
    if gone:
        _save(keep)
        authority.audit("revoked", ACTION, sha_or_prefix[:16], authority.USER)
    return gone


# ------------------------------------------------------------------ malware signals
def _pools() -> list[str]:
    env = os.environ.get("MAID_MALWARE_POOL")
    dirs = env.split(os.pathsep) if env else list(DEFAULT_POOLS)
    return [os.path.realpath(os.path.expanduser(d)) for d in dirs if d]


def _hash_lists() -> list[str]:
    env = os.environ.get("MAID_MALWARE_HASHES")
    files = env.split(os.pathsep) if env else []
    return files + [authority.state_path("malware-sha256.txt")]


def known_malware(sha256: str) -> str | None:
    """Where this hash is listed as malware, or None: the hash-list files, and file names in the pools
    (repositories such as MalwareBazaar name samples by their sha256)."""
    for p in _hash_lists():
        try:
            with open(p, errors="replace") as f:
                if sha256 in {h.lower() for h in HEX64.findall(f.read(64 << 20))}:
                    return f"its sha256 is on the malware list {p}"
        except OSError:
            continue
    for d in _pools():
        if not os.path.isdir(d):
            continue
        for _, _, names in os.walk(d):
            if any(sha256 in n.lower() for n in names):
                return f"a file named by its sha256 is in the malware pool {d}"
    return None


def static_flags(binary) -> list[str]:
    """maid's own static signs that a program fights analysis or hides code: reasons to never run it."""
    out = []
    try:
        from .anti import checks
        from .db import connect
        from .evidence import EvidenceStore
        from .inventory import inventory
        from .tools import Tools
        con = connect(":memory:")
        store = EvidenceStore(con, binary.sha256)
        tools = Tools(binary, store)
        recs = []
        for f in inventory(binary):
            if f.kind == "func" and f.hi - f.lo <= 0x10000:
                for ev in tools.call("disasm.range", {"start": f"{f.lo:#x}", "end": f"{f.hi:#x}"}):
                    rec = store.get(ev)
                    if rec:
                        recs.append(dict(rec, ev_id=ev))
        # the signs honest programs rarely show; a long sleep or a timed loop is ordinary in daemons and benchmarks
        kinds = sorted({k for k, _, _ in checks(recs, windows=binary.format.startswith("PE")) if k in DENY_ANTI})
        if kinds:
            out.append("maid's triage found anti-analysis checks (" + ", ".join(kinds) + ")")
        for ev in tools.call("payload.scan", {}):
            rec = store.get(ev)
            res = (rec or {}).get("result")
            if res:  # a list of what it decoded
                out.append("maid's triage found an embedded or encrypted payload")
                break
        con.close()
    except Exception as e:  # noqa: BLE001  a triage that cannot run is itself a reason not to run the program
        out.append(f"the anti-analysis triage could not run ({type(e).__name__}: {e})"[:200])
    return out


def deny_reasons(binary) -> list[str]:
    """Signals that override any trust: a program matching one is never run outside the sandbox."""
    out = []
    path = getattr(binary, "path", None)
    if not path or not os.path.isfile(path):
        out.append("it is not a file on disk (read from an archive or memory, as samples are)")
    else:
        real = os.path.realpath(path)
        for d in _pools():
            if real == d or real.startswith(d + os.sep):
                out.append(f"it is in the malware pool {d}")
        base = os.path.basename(real).lower()
        if HEX64.search(base) or base.endswith((".malware", ".mal", ".infected", ".vir")):
            out.append("it is named like a malware-repository download")
    hit = known_malware(binary.sha256)
    if hit:
        out.append(hit)
    out += static_flags(binary)
    return out


def decide(binary, risky: bool = True) -> Decision:
    """May this run execute the program? Default: no (the switch is on)."""
    sha = binary.sha256
    if risky:
        d = Decision(False, "treated as risky or unknown software (the default): static analysis only", sha)
    else:
        blocks = deny_reasons(binary)
        rec = trusted(sha)
        from .trace import unavailable
        cant = unavailable(binary)
        if blocks:
            d = Decision(False, "not run: " + "; ".join(blocks), sha, False, blocks)
        elif rec is None:
            d = Decision(False, f"not run: this file (sha256 {sha[:16]}...) is not on your trusted list; "
                                f"if you know it, run `maid trust add {binary.path}` in a terminal", sha, False)
        elif cant:
            d = Decision(False, f"not run: {cant}", sha, False)
        else:
            d = Decision(True, f"trusted by you on {time.strftime('%Y-%m-%d', time.localtime(rec['added']))}: "
                               "run confined to check claims", sha, False)
    authority.audit("allowed" if d.run else "refused", "trace-run", f"{sha[:16]}: {d.why}"[:300], authority.CODE)
    return d

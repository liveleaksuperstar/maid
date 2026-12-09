"""Whether a sample may leave for the sandbox, in which cage, and with whose permission.

Nothing reaches the detonation host unless every step below agrees, and every decision is written
to the audit log (authority.audit):

1. Format: ELF and PE only. Mach-O is never run (SANDBOX.md, risk tiers).
2. Kind: a *drill* (a benign test program maid's drill builder made and the user registered on the
   terminal) or a *sample* (anything else). Samples are refused until the user has approved live
   detonation on the terminal (`maid sandbox approve-live`); Heather's rule is that no real sample
   is run before she has reviewed the finished sandbox.
3. Escape indicators (indicators.py): any sign sends the sample to T3, the bare-metal tier, which
   is refused while no T3 machine is configured; in single-host mode it is refused outright and
   the sample stays static-only.
4. Single-host mode needs the user's standing opt-in (`maid sandbox enable-single-host`, user
   action sandbox-enable) and a per-batch flag; the job then carries a time-limited token the
   analysis OS checks.
5. The send itself needs execute-sample for this sample's sha256: a code typed on the terminal now,
   or `maid grant execute-sample --for <sha256>` earlier.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass, field

from .. import authority
from ..binary import Binary, UnsupportedBinary
from . import indicators, jobspec

DRILL_MARKER = b"MAID-DRILL-v1:"
DRILLS_FILE = "sandbox-drills.json"
LIVE_FILE = "sandbox-live.json"
CONFIG_FILE = "sandbox-config.json"
HOST_KEY_FILE = "sandbox-host.key"  # shared with the analysis OS to check single-host tokens
OPTIN_TTL = 24 * 3600
# Drills that probe the escape doors on purpose name /dev/kvm, /dev/mem and the like, so the scan
# rightly flags them. For these registered drills only, and only these kinds, the flag is expected
# and recorded rather than routing the drill to T3; every other drill and every sample is not excused.
EXPECTED_DRILL_INDICATORS = {"escape": {"kernel"}}
LIVE_TTL = 30 * 24 * 3600  # a live approval lapses after 30 days and must be given again


class GateRefused(Exception):
    """The sample may not be sent; the message says why and what would change it."""


@dataclass
class Plan:
    sha256: str
    fmt: str
    kind: str
    tier: str
    env: str
    mode: str
    indicators: list[indicators.Indicator] = field(default_factory=list)
    job: jobspec.Job | None = None


# ------------------------------------------------------------------ signed state
def _read(name: str) -> dict | None:
    try:
        with open(authority.state_path(name)) as f:
            return authority.check_record(json.load(f))
    except (OSError, ValueError):
        return None


def _write(name: str, body: dict) -> None:
    path = authority.state_path(name)
    tmp = path + ".tmp"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(authority.sign_record(body), f)
    os.replace(tmp, path)


def config() -> dict:
    """Sandbox settings; anything missing or unsigned means the safe default."""
    body = _read(CONFIG_FILE) or {}
    return {"single_host": body.get("single_host") is True, "t3_available": body.get("t3_available") is True}


def set_config(terminal: authority.Terminal | None = None, **changes) -> dict:
    """Change sandbox settings. Turning a risk on needs the user on the terminal; turning it off does not."""
    cur = config()
    riskier = any(v is True and not cur.get(k) for k, v in changes.items())
    for k in changes:
        if k not in cur:
            raise ValueError(f"unknown sandbox setting {k!r}")
    if riskier:
        what = ", ".join(f"{k}={v}" for k, v in changes.items())
        authority.require_user("sandbox-enable", f"change sandbox settings: {what}", terminal)
    cur.update({k: bool(v) for k, v in changes.items()})
    _write(CONFIG_FILE, cur)
    authority.audit("sandbox-config", "sandbox-enable", json.dumps(cur, sort_keys=True), authority.USER)
    return cur


def live_approved(now: float | None = None) -> bool:
    body = _read(LIVE_FILE)
    return bool(body and body.get("approved") is True and body.get("expires", 0) > (now or time.time()))


def approve_live(terminal: authority.Terminal | None = None, ttl: int = LIVE_TTL) -> dict:
    authority.require_user("live-detonation", "real samples may be sent to the sandbox from now on "
                           f"(for {ttl // 86400} days, each still needing execute-sample)", terminal)
    body = {"approved": True, "at": int(time.time()), "expires": int(time.time()) + ttl}
    _write(LIVE_FILE, body)
    return body


def revoke_live() -> None:
    _write(LIVE_FILE, {"approved": False, "at": int(time.time()), "expires": 0})
    authority.audit("revoked", "live-detonation", "live detonation turned off", authority.USER)


def drills() -> dict[str, str]:
    """sha256 -> drill name, for the drills the user registered."""
    body = _read(DRILLS_FILE) or {}
    d = body.get("drills")
    return {k: v for k, v in d.items() if isinstance(k, str) and isinstance(v, str)} if isinstance(d, dict) else {}


def drill_name(data: bytes) -> str | None:
    """The name a drill program declares (MAID-DRILL-v1:<name>), or None."""
    i = data.find(DRILL_MARKER)
    if i < 0:
        return None
    j = i + len(DRILL_MARKER)
    name = data[j:j + 40].split(b"\0")[0]
    return name.decode("ascii") if name and all(c in b"abcdefghijklmnopqrstuvwxyz0123456789-_" for c in name) \
        else None


def register_drill(path: str, terminal: authority.Terminal | None = None) -> tuple[str, str]:
    with open(path, "rb") as f:
        data = f.read(jobspec.MAX_SAMPLE + 1)
    name = drill_name(data)
    if name is None:
        raise GateRefused(f"{path} is not a maid drill program (no {DRILL_MARKER.decode()}<name> marker)")
    sha = hashlib.sha256(data).hexdigest()
    authority.require_user("register-drill", f"treat {os.path.basename(path)} ({sha[:16]}…, drill {name!r}) "
                           "as a benign test program", terminal)
    d = drills()
    d[sha] = name
    _write(DRILLS_FILE, {"drills": d})
    return sha, name


# ------------------------------------------------------------------ single-host token
def host_key() -> bytes:
    path = authority.state_path(HOST_KEY_FILE)
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        k = secrets.token_bytes(32)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(k)
        return k


def optin_token(batch: str, now: int | None = None, key: bytes | None = None) -> dict:
    expires = (now or int(time.time())) + OPTIN_TTL
    mac = hmac.new(key or host_key(), f"single-host|{batch}|{expires}".encode(), hashlib.sha256).hexdigest()
    return {"batch": batch, "expires": expires, "mac": mac}


# ------------------------------------------------------------------ the decision
def _refuse(sha: str, why: str) -> GateRefused:
    authority.audit("refused", "execute-sample", f"{sha[:16]}: {why}", authority.CODE)
    return GateRefused(why)


def plan(path: str, *, mode: str = "separate", env: str | None = None, run_seconds: int = jobspec.DEFAULT_RUN,
         breakpoints: tuple[jobspec.Breakpoint, ...] = (), single_host_batch: str | None = None,
         terminal: authority.Terminal | None = None) -> Plan:
    """Decide and, if everything agrees, ask the user; return the plan with its job. Raises
    GateRefused (a rule said no) or authority.Refused (the user did not confirm)."""
    with open(path, "rb") as f:
        data = f.read(jobspec.MAX_SAMPLE + 1)
    sha = hashlib.sha256(data).hexdigest()
    if len(data) > jobspec.MAX_SAMPLE:
        raise _refuse(sha, f"sample is over {jobspec.MAX_SAMPLE} bytes")
    if mode not in jobspec.MODES:
        raise _refuse(sha, f"unknown mode {mode!r}")
    if data.startswith(b"\x7fELF"):
        fmt = "elf"
    elif data.startswith(b"MZ"):
        fmt = "pe"
    else:
        raise _refuse(sha, "only ELF and PE are run; Mach-O and other formats stay static-only")
    kind = "drill" if sha in drills() else "sample"
    if kind == "sample" and not live_approved():
        raise _refuse(sha, "not a registered drill, and live detonation is not approved: until you review the "
                           "finished sandbox and run `maid sandbox approve-live`, only maid's benign drills run")
    try:
        b = Binary(path, data)
    except UnsupportedBinary as e:
        raise _refuse(sha, f"maid cannot read it statically ({e}); unknown is treated as dangerous") from e
    found = indicators.scan(b)
    tier = "T1" if fmt == "elf" else "T2"
    cfg = config()
    excused = EXPECTED_DRILL_INDICATORS.get(drills().get(sha, ""), set()) if kind == "drill" else set()
    if found and {i.kind for i in found} <= excused:
        authority.audit("noted", "execute-sample", f"{sha[:16]}: drill {drills()[sha]!r} shows its expected "
                        f"{indicators.summary(found)}", authority.CODE)
        found_blocking: list[indicators.Indicator] = []
    else:
        found_blocking = found
    if found_blocking:
        if mode == "single-host":
            raise _refuse(sha, f"{indicators.summary(found)}: refused in single-host mode, static analysis only")
        if not cfg["t3_available"]:
            raise _refuse(sha, f"{indicators.summary(found)}: needs T3 (bare metal), which is not built")
        tier = "T3"
    if tier == "T3" and fmt != "pe":
        raise _refuse(sha, "T3 has only a Windows image so far")
    optin = None
    if mode == "single-host":
        if not cfg["single_host"]:
            raise _refuse(sha, "single-host mode is off; `maid sandbox enable-single-host` turns it on")
        if not single_host_batch:
            raise _refuse(sha, "single-host mode needs --single-host-i-accept-the-risk for this batch")
        optin = optin_token(single_host_batch)
    env = env or jobspec.ENVIRONMENTS[tier][0]
    for bp in breakpoints:
        if not b.in_code(bp.addr):
            raise _refuse(sha, f"breakpoint {bp.addr:#x} is not in the sample's code")
        if b.section_for(bp.dump_addr) is None and not b.in_code(bp.dump_addr):
            raise _refuse(sha, f"dump address {bp.dump_addr:#x} is not in the sample's image")
    job = jobspec.Job(kind=kind, sample_sha256=sha, sample_size=len(data), fmt=fmt, tier=tier, env=env, mode=mode,
                      run_seconds=run_seconds, breakpoints=tuple(breakpoints), image_base=b.image_base or 0,
                      optin=optin)
    try:
        job.to_bytes()
    except jobspec.JobError as e:
        raise _refuse(sha, str(e)) from e
    detail = (f"{kind} {os.path.basename(path)} sha256 {sha} as {tier}/{env}, {mode} mode, "
              f"{run_seconds}s, {len(breakpoints)} breakpoint(s)")
    authority.require_user("execute-sample", detail, terminal, for_=sha)
    return Plan(sha, fmt, kind, tier, env, mode, found, job)

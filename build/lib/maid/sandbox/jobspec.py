"""The job that goes to the detonation host: a small, canonical JSON object with hard caps.

Every limit here is checked again by the host's receiver (maidhost/receiver.py), which is written
separately and trusts nothing from this side (SANDBOX.md, "Keeping the model on a leash").
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field

VERSION = 1
MAX_SAMPLE = 256 * 1024 * 1024  # bytes
MAX_BREAKPOINTS = 32
MAX_DUMP = 16 * 1024 * 1024  # bytes per breakpoint dump
MAX_HITS = 8  # dumps per breakpoint
DEFAULT_RUN = 300  # seconds
MAX_RUN = 1800
MAX_JOB_BYTES = 16 * 1024  # the canonical JSON of a whole job

KINDS = ("drill", "sample")  # drill: a benign test program maid built; sample: anything else
TIERS = ("T1", "T2", "T3")
MODES = ("separate", "single-host")
FORMATS = ("elf", "pe")
# A fixed list: the model can only pick one of these, never describe an environment (SANDBOX.md).
ENVIRONMENTS = {
    "T1": ("linux-min",),
    "T2": ("win10-en-us", "win10-de-de", "win11-en-gb", "win10-ru-ru"),
    "T3": ("baremetal-win10-en-us",),
}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class JobError(ValueError):
    """A job that breaks a cap or the schema. Nothing is sent."""


@dataclass(frozen=True)
class Breakpoint:
    addr: int  # in the static image's address space
    dump_addr: int  # start of the region to dump when it hits (static address)
    dump_len: int
    hits: int = 1

    def as_json(self) -> dict:
        return {"addr": self.addr, "dump_addr": self.dump_addr, "dump_len": self.dump_len, "hits": self.hits}


@dataclass(frozen=True)
class Job:
    kind: str
    sample_sha256: str
    sample_size: int
    fmt: str
    tier: str
    env: str
    mode: str = "separate"
    run_seconds: int = DEFAULT_RUN
    breakpoints: tuple[Breakpoint, ...] = ()
    image_base: int = 0
    optin: dict | None = None  # single-host opt-in token (gate.py)
    created: int = field(default_factory=lambda: int(time.time()))

    def body(self) -> dict:
        return {
            "v": VERSION, "kind": self.kind, "sample_sha256": self.sample_sha256, "sample_size": self.sample_size,
            "format": self.fmt, "tier": self.tier, "env": self.env, "mode": self.mode,
            "run_seconds": self.run_seconds, "breakpoints": [b.as_json() for b in self.breakpoints],
            "image_base": self.image_base, "optin": self.optin, "created": self.created,
        }

    def to_bytes(self) -> bytes:
        """Canonical JSON with job_id = sha256 of the body, checked before it is returned."""
        body = self.body()
        validate(body, with_id=False)
        raw = canon(body)
        out = dict(body, job_id=hashlib.sha256(raw).hexdigest())
        data = canon(out)
        if len(data) > MAX_JOB_BYTES:
            raise JobError(f"job is {len(data)} bytes; the cap is {MAX_JOB_BYTES}")
        return data


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _int(v, name: str, lo: int, hi: int) -> int:
    if type(v) is not int or not lo <= v <= hi:  # bool is not an int here
        raise JobError(f"{name} must be an integer in [{lo}, {hi}], got {v!r}")
    return v


def validate(job: dict, with_id: bool = True) -> dict:
    """Check every field and cap; return the job. Unknown keys are refused, not ignored."""
    keys = {"v", "kind", "sample_sha256", "sample_size", "format", "tier", "env", "mode", "run_seconds",
            "breakpoints", "image_base", "optin", "created"} | ({"job_id"} if with_id else set())
    if not isinstance(job, dict) or set(job) != keys:
        extra = set(job) - keys if isinstance(job, dict) else set()
        missing = keys - set(job) if isinstance(job, dict) else keys
        raise JobError(f"job fields wrong (unknown {sorted(extra)}, missing {sorted(missing)})")
    if job["v"] != VERSION:
        raise JobError(f"job version {job['v']!r}; this maid writes {VERSION}")
    for k, allowed in (("kind", KINDS), ("tier", TIERS), ("mode", MODES), ("format", FORMATS)):
        if job[k] not in allowed:
            raise JobError(f"{k} must be one of {allowed}, got {job[k]!r}")
    if not isinstance(job["sample_sha256"], str) or not _HEX64.match(job["sample_sha256"]):
        raise JobError("sample_sha256 must be 64 lowercase hex digits")
    _int(job["sample_size"], "sample_size", 1, MAX_SAMPLE)
    _int(job["run_seconds"], "run_seconds", 10, MAX_RUN)
    _int(job["image_base"], "image_base", 0, 2 ** 64 - 1)
    _int(job["created"], "created", 0, 2 ** 40)
    if job["env"] not in ENVIRONMENTS[job["tier"]]:
        raise JobError(f"env {job['env']!r} is not one of {job['tier']}'s: {ENVIRONMENTS[job['tier']]}")
    if job["tier"] == "T1" and job["format"] != "elf":
        raise JobError("T1 (Firecracker) runs Linux ELF only")
    if job["tier"] == "T3" and job["mode"] == "single-host":
        raise JobError("T3 needs the bare-metal machine; single-host mode has no T3")
    bps = job["breakpoints"]
    if not isinstance(bps, list) or len(bps) > MAX_BREAKPOINTS:
        raise JobError(f"at most {MAX_BREAKPOINTS} breakpoints")
    for b in bps:
        if not isinstance(b, dict) or set(b) != {"addr", "dump_addr", "dump_len", "hits"}:
            raise JobError("a breakpoint has exactly addr, dump_addr, dump_len, hits")
        _int(b["addr"], "breakpoint addr", 0, 2 ** 64 - 1)
        _int(b["dump_addr"], "dump_addr", 0, 2 ** 64 - 1)
        _int(b["dump_len"], "dump_len", 1, MAX_DUMP)
        _int(b["hits"], "hits", 1, MAX_HITS)
    optin = job["optin"]
    if job["mode"] == "single-host":
        if not isinstance(optin, dict) or set(optin) != {"batch", "expires", "mac"}:
            raise JobError("single-host mode needs an opt-in token (batch, expires, mac)")
    elif optin is not None:
        raise JobError("an opt-in token only belongs to a single-host job")
    if with_id:
        body = {k: v for k, v in job.items() if k != "job_id"}
        if job["job_id"] != hashlib.sha256(canon(body)).hexdigest():
            raise JobError("job_id does not match the job")
    return job


def parse(data: bytes) -> dict:
    if len(data) > MAX_JOB_BYTES:
        raise JobError("job too large")
    try:
        job = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as e:
        raise JobError(f"job is not ASCII JSON: {e}") from e
    return validate(job)

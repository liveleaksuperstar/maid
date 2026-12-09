"""Jobs arriving through diode IN, checked as if maid's PC were the attacker.

A parcel is b"MAIDJOB1" + u32 job length + job JSON + sample bytes. This code shares nothing with
maid's jobspec.py on purpose: it is a second, independent reading of the same rules.

Two controls exist only here, on the host, so a compromised maid PC cannot lift them:
- anything that is not one of the host's own drills is refused unless the host's config file says
  live runs are allowed (`live = true` in /etc/maidhost/host.conf, set by hand on this machine);
  the drill list (their sha256) is entered there by hand too, so the job's "drill" label alone
  never counts;
- a single-host job needs a fresh opt-in token, checked with the host key, and each batch id once.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import string
import struct
import time

PARCEL_MAGIC = b"MAIDJOB1"
LIMITS = {"job": 16384, "sample": 256 * 1024 * 1024, "run": (10, 1800), "bps": 32, "dump": 16 * 1024 * 1024,
          "hits": 8}
ENVS = {"T1": {"linux-min"}, "T2": {"win10-en-us", "win10-de-de", "win11-en-gb", "win10-ru-ru"},
        "T3": {"baremetal-win10-en-us"}}
FIELDS = ["breakpoints", "created", "env", "format", "image_base", "job_id", "kind", "mode", "optin", "run_seconds",
          "sample_sha256", "sample_size", "tier", "v"]


class Rejected(Exception):
    pass


def make_parcel(job_bytes: bytes, sample: bytes) -> bytes:
    return PARCEL_MAGIC + struct.pack("<I", len(job_bytes)) + job_bytes + sample


def _uint(x, top: int) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= top


def check(parcel: bytes, host_conf: dict, host_key: bytes | None = None, used_batches: set[str] | None = None,
          now: float | None = None) -> tuple[dict, bytes]:
    """Return (job, sample) or raise Rejected. host_conf: {"live": bool, "t3": bool, "single_host": bool,
    "drills": [sha256, ...]} (the drills this host accepts while live is off, entered on the host)."""
    now = time.time() if now is None else now
    if len(parcel) < 12 or parcel[:8] != PARCEL_MAGIC:
        raise Rejected("not a parcel")
    (n,) = struct.unpack_from("<I", parcel, 8)
    if n > LIMITS["job"] or 12 + n > len(parcel):
        raise Rejected("job length out of bounds")
    raw, sample = parcel[12:12 + n], parcel[12 + n:]
    if any(c > 0x7E or (c < 0x20) for c in raw):
        raise Rejected("job is not printable ASCII")
    try:
        job = json.loads(raw)
    except ValueError:
        raise Rejected("job is not JSON")
    if type(job) is not dict or sorted(job) != FIELDS:
        raise Rejected("job has the wrong fields")
    body = {k: v for k, v in job.items() if k != "job_id"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    if not isinstance(job["job_id"], str) or not hmac.compare_digest(job["job_id"], hashlib.sha256(canon).hexdigest()):
        raise Rejected("job id does not match")
    if job["v"] != 1:
        raise Rejected("job version")
    sha = job["sample_sha256"]
    if not isinstance(sha, str) or len(sha) != 64 or set(sha) - set(string.hexdigits.lower()):
        raise Rejected("bad sample hash")
    if not _uint(job["sample_size"], LIMITS["sample"]) or len(sample) != job["sample_size"]:
        raise Rejected("sample size wrong or over the cap")
    if hashlib.sha256(sample).hexdigest() != sha:
        raise Rejected("sample does not match its hash")
    if job["kind"] not in ("drill", "sample"):
        raise Rejected("kind")
    if host_conf.get("live") is not True:
        # the job's own "drill" label is the sender's word: a drill counts only if this host was told
        # its sha256 by hand (host.conf drills), so a compromised maid PC cannot relabel a sample
        if job["kind"] == "sample":
            raise Rejected("live samples are off on this host (host.conf live = false); only drills run")
        if sha not in set(host_conf.get("drills") or ()):
            raise Rejected("not one of this host's drills (host.conf drills), and live samples are off")
    tier, fmt = job["tier"], job["format"]
    if tier not in ENVS or job["env"] not in ENVS[tier]:
        raise Rejected("tier or environment unknown")
    if fmt not in ("elf", "pe") or (tier == "T1" and fmt != "elf"):
        raise Rejected("format does not fit the tier")
    if fmt == "elf" and not sample.startswith(b"\x7fELF") or fmt == "pe" and not sample.startswith(b"MZ"):
        raise Rejected("sample bytes are not the declared format")
    if tier == "T3" and host_conf.get("t3") is not True:
        raise Rejected("no T3 machine")
    lo, hi = LIMITS["run"]
    if not _uint(job["run_seconds"], hi) or job["run_seconds"] < lo:
        raise Rejected("run time out of bounds")
    if not _uint(job["image_base"], 2 ** 64 - 1) or not _uint(job["created"], 2 ** 40):
        raise Rejected("integers out of bounds")
    bps = job["breakpoints"]
    if type(bps) is not list or len(bps) > LIMITS["bps"]:
        raise Rejected("breakpoints")
    for b in bps:
        if type(b) is not dict or sorted(b) != ["addr", "dump_addr", "dump_len", "hits"]:
            raise Rejected("breakpoint fields")
        if not (_uint(b["addr"], 2 ** 64 - 1) and _uint(b["dump_addr"], 2 ** 64 - 1)
                and _uint(b["dump_len"], LIMITS["dump"]) and b["dump_len"] >= 1):
            raise Rejected("breakpoint values")
        if not _uint(b["hits"], LIMITS["hits"]) or b["hits"] < 1:
            raise Rejected("breakpoint hits")
    if job["mode"] == "single-host":
        if host_conf.get("single_host") is not True or host_key is None:
            raise Rejected("this host is not set up for single-host mode")
        tok = job["optin"]
        if type(tok) is not dict or sorted(tok) != ["batch", "expires", "mac"]:
            raise Rejected("opt-in token missing")
        if not isinstance(tok["batch"], str) or not 1 <= len(tok["batch"]) <= 64 or not _uint(tok["expires"], 2 ** 40):
            raise Rejected("opt-in token fields")
        good = hmac.new(host_key, f"single-host|{tok['batch']}|{tok['expires']}".encode(), hashlib.sha256).hexdigest()
        if not isinstance(tok["mac"], str) or not hmac.compare_digest(good, tok["mac"]):
            raise Rejected("opt-in token is forged")
        if tok["expires"] < now:
            raise Rejected("opt-in token expired")
        if used_batches is not None and tok["batch"] in used_batches:
            raise Rejected("opt-in token's batch was already run")
    elif job["mode"] == "separate":
        if job["optin"] is not None:
            raise Rejected("stray opt-in token")
    else:
        raise Rejected("mode")
    return job, sample

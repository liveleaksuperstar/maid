"""Build the results bundle that leaves through diode OUT (SANDBOX.md, layer 5): a plain ustar
archive with manifest.json and flat files under api/, events/, net/, dumps/ and host/.

Guest-written traces are re-serialised here (parsed, checked to be JSON objects within the caps,
dumped again), so the bundle never carries the guest's raw trace bytes. Memory dumps and the pcap
are carried as bytes, because they are evidence; maid only ever reads them as data.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import secrets
import tarfile

NAME = re.compile(r"^(?:api|events|net|dumps|host)/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SOURCES = {"tap", "sinkhole", "vmi", "host", "guest"}
MAX_BUNDLE = 2 * 1024 ** 3


def _jsonl(objs: list[dict]) -> bytes:
    return b"".join(json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"
                    for o in objs if isinstance(o, dict))


def build(job: dict, *, started: int, ended: int, result: str, files: dict[str, tuple[str, bytes | list[dict]]],
          modules: list[dict] | None = None, patched: bool = False, run_id: str | None = None) -> bytes:
    """files: name -> (source, bytes or JSON objects). Returns the bundle's bytes."""
    payloads: dict[str, tuple[str, bytes]] = {}
    for name, (source, content) in sorted(files.items()):
        if not NAME.match(name) or source not in SOURCES:
            raise ValueError(f"bad bundle member {name!r} / {source!r}")
        data = _jsonl(content) if isinstance(content, list) else bytes(content)
        payloads[name] = (source, data)
    manifest = {
        "v": 1, "run_id": run_id or secrets.token_hex(16), "job_id": job["job_id"],
        "sample_sha256": job["sample_sha256"], "tier": job["tier"], "env": job["env"], "mode": job["mode"],
        "started": started, "ended": ended, "result": result, "patched": patched,
        "files": {n: {"sha256": hashlib.sha256(d).hexdigest(), "source": s} for n, (s, d) in payloads.items()},
        "modules": modules or [],
    }
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in [("manifest.json", json.dumps(manifest, sort_keys=True).encode())] + \
                [(n, d) for n, (_, d) in payloads.items()]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o400
            info.mtime = ended
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    data = out.getvalue()
    if len(data) > MAX_BUNDLE:
        raise ValueError("bundle over its cap")
    return data

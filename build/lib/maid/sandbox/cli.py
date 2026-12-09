"""`maid sandbox ...`: the user's controls for the sandbox. Every command that raises a risk asks on
the terminal; nothing here can be reached from the model or the MCP server."""

from __future__ import annotations

import json
import os
import sys

from .. import authority
from . import diode, gate, jobspec


def add_parser(sub) -> None:
    sb = sub.add_parser("sandbox", help="the dynamic-analysis sandbox: status, approvals, drills, send, ingest "
                                        "(docs/SANDBOX.md)")
    ss = sb.add_subparsers(dest="sandbox_cmd", required=True)
    ss.add_parser("status", help="what the sandbox will and will not accept now")
    ss.add_parser("approve-live", help="allow real samples, not only drills (asks on the terminal; 30 days)")
    ss.add_parser("revoke-live", help="back to drills only")
    rd = ss.add_parser("register-drill", help="add a benign drill program you built to the allowlist")
    rd.add_argument("path")
    ss.add_parser("enable-single-host", help="allow single-host mode (asks on the terminal)")
    ss.add_parser("disable-single-host", help="turn single-host mode off")
    se = ss.add_parser("send", help="check a program against every gate and write its job for diode IN")
    se.add_argument("path")
    se.add_argument("--out", help="write the frames as a stream to this file (exchange partition, serial)")
    se.add_argument("--udp", help="send the frames as UDP datagrams to HOST:PORT (test benches)")
    se.add_argument("--env", choices=sorted({e for v in jobspec.ENVIRONMENTS.values() for e in v}))
    se.add_argument("--seconds", type=int, default=jobspec.DEFAULT_RUN)
    se.add_argument("--single-host-i-accept-the-risk", dest="batch", metavar="BATCH",
                    help="run this batch in single-host mode (needs enable-single-host first)")
    se.add_argument("--repeats", type=int, default=3, help="times each frame is sent (no acks on a diode)")
    ig = ss.add_parser("ingest", help="parse a results bundle (confined) and store it as dyn.* evidence")
    ig.add_argument("bundle")
    ig.add_argument("--db", required=True, help="the run's database (maid run --db)")
    sb.set_defaults(fn=main)


def _status() -> int:
    cfg = gate.config()
    d = gate.drills()
    print(f"live samples: {'approved' if gate.live_approved() else 'NOT approved (drills only)'}")
    print(f"single-host mode: {'on' if cfg['single_host'] else 'off'}")
    print(f"T3 bare-metal tier: {'configured' if cfg['t3_available'] else 'not built (escape-flagged samples stay static)'}")
    print(f"registered drills: {len(d)}" + "".join(f"\n  {n}  {s[:16]}…" for s, n in sorted(d.items(), key=lambda x: x[1])))
    return 0


def main(args) -> int:
    c = args.sandbox_cmd
    try:
        if c == "status":
            return _status()
        if c == "approve-live":
            body = gate.approve_live()
            print(f"live samples approved until {body['expires']}; each still needs `maid grant execute-sample`")
            return 0
        if c == "revoke-live":
            gate.revoke_live()
            print("live samples off: drills only")
            return 0
        if c == "register-drill":
            sha, name = gate.register_drill(args.path)
            print(f"registered drill {name} ({sha})")
            return 0
        if c in ("enable-single-host", "disable-single-host"):
            print(json.dumps(gate.set_config(single_host=c == "enable-single-host")))
            return 0
        if c == "send":
            plan = gate.plan(args.path, mode="single-host" if args.batch else "separate", env=args.env,
                             run_seconds=args.seconds, single_host_batch=args.batch)
            with open(args.path, "rb") as f:
                sample = f.read()
            parcel = b"MAIDJOB1" + len(job := plan.job.to_bytes()).to_bytes(4, "little") + job + sample
            frames = diode.frames(parcel, repeats=max(1, min(args.repeats, 10)))
            if args.udp:
                host, _, port = args.udp.rpartition(":")
                n = diode.send_udp(frames, (host, int(port)))
            elif args.out:
                with open(args.out, "ab") as out:
                    n = diode.write_stream(frames, out)
            else:
                print("give --out or --udp", file=sys.stderr)
                return 2
            authority.audit("sent", "execute-sample", f"{plan.sha256[:16]} {plan.kind} {plan.tier}: {n} frames",
                            authority.CODE)
            print(f"sent {plan.kind} {plan.sha256[:16]}… as {plan.tier}/{plan.env} ({n} frames)")
            for i in plan.indicators:
                print(f"  noted: {i.kind} {i.detail}")
            return 0
        if c == "ingest":
            from ..db import connect, get_meta
            from ..evidence import EvidenceStore
            from .ingest import IngestError, ingest
            con = connect(args.db)
            sha = get_meta(con, "sha256")
            if not sha:
                print("that database has no sample", file=sys.stderr)
                return 2
            base = int(get_meta(con, "image_base") or "0", 16)
            try:
                ids = ingest(EvidenceStore(con, sha), os.path.abspath(args.bundle), base, sha)
            except IngestError as e:
                print(f"maid: {e}", file=sys.stderr)
                return 2
            con.commit()
            for tool, evs in sorted(ids.items()):
                print(f"{tool}: {len(evs)} record(s)")
            return 0
    except gate.GateRefused as e:
        print(f"maid: refused: {e}", file=sys.stderr)
        return 3
    return 2

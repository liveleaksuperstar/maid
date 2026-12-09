"""`python -m maidhost ...` on the detonation host (or the analysis OS in single-host mode)."""

from __future__ import annotations

import argparse
import json
import sys

from . import drills, firecracker, netrules, preflight, tripwire


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="maidhost")
    sub = p.add_subparsers(dest="cmd", required=True)
    pf = sub.add_parser("preflight", help="check this host is in its safe state; exit 1 if not")
    pf.add_argument("--conf", help="JSON config (diode_nics, daily_luks_uuid, versions, ...)")
    r = sub.add_parser("rules", help="print the nftables ruleset for a run")
    r.add_argument("tier", choices=["T1", "T2", "T3"])
    r.add_argument("--guest-ip")
    r.add_argument("--host-ip")
    a = sub.add_parser("audit-rules", help="print the auditd rules the tripwires read")
    a.add_argument("--canary", action="append", default=[])
    a.add_argument("--vmm-uid", type=int, required=True)
    v = sub.add_parser("vm-config", help="print a T1 Firecracker config")
    v.add_argument("--seconds", type=int, default=300)
    d = sub.add_parser("drill-eval", help="judge a drill's output (read on stdin)")
    d.add_argument("name", choices=sorted(drills.DRILLS))
    args = p.parse_args(argv)
    if args.cmd == "preflight":
        conf = {}
        if args.conf:
            with open(args.conf) as f:
                conf = json.load(f)
        results = preflight.check_all("/", conf)
        for res in results:
            print(f"{'ok  ' if res.ok else 'FAIL'} {res.name}: {res.detail}")
        return 1 if preflight.failures(results) else 0
    if args.cmd == "rules":
        print(netrules.ruleset(args.tier, guest_ip=args.guest_ip, host_ip=args.host_ip), end="")
        return 0
    if args.cmd == "audit-rules":
        print(tripwire.audit_rules(args.canary, args.vmm_uid), end="")
        return 0
    if args.cmd == "vm-config":
        print(firecracker.config_bytes(firecracker.vm_config(run_seconds=args.seconds)).decode())
        return 0
    if args.cmd == "drill-eval":
        ok, problems = drills.evaluate(args.name, sys.stdin.read())
        print("PASS" if ok else "FAIL: " + "; ".join(problems))
        return 0 if ok else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())

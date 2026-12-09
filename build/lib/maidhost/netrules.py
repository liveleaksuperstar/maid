"""nftables rules for one run (SANDBOX.md, layer 4). Default drop in every chain; the only flows
are the ones CAPE needs between the host and this run's guest on the isolated bridge. T1 runs
(Firecracker) have no network device at all, so their ruleset allows nothing. Every drop is
counted; a non-zero counter is a tripwire (tripwire.py)."""

from __future__ import annotations

import ipaddress
import re

_IFNAME = re.compile(r"^[a-z][a-z0-9_-]{0,14}$")


def ruleset(tier: str, bridge: str = "virbr-detonate", guest_ip: str | None = None,
            host_ip: str | None = None, agent_port: int = 8000, result_port: int = 2042) -> str:
    """The diodes send raw Ethernet frames (AF_PACKET), which never pass these inet hooks; the host
    itself has no IP traffic to allow."""
    if not _IFNAME.match(bridge):
        raise ValueError("interface names must be short and plain")
    for p in (agent_port, result_port):
        if not 1 <= p <= 65535:
            raise ValueError("port out of range")
    allow_in, allow_out = [], []
    if tier in ("T2", "T3"):
        if guest_ip is None or host_ip is None:
            raise ValueError("T2 needs the guest and host addresses on the bridge")
        g, h = ipaddress.IPv4Address(guest_ip), ipaddress.IPv4Address(host_ip)
        if not (g.is_private and h.is_private):
            raise ValueError("bridge addresses must be private")
        allow_out.append(f'oifname "{bridge}" ip saddr {h} ip daddr {g} tcp dport {agent_port} ct state new accept')
        allow_in.append(f'iifname "{bridge}" ip saddr {g} ip daddr {h} tcp dport {result_port} ct state new accept')
    elif tier != "T1":
        raise ValueError("unknown tier")
    est = "ct state established,related accept" if allow_in or allow_out else ""
    lines = [
        "flush ruleset",
        "table inet maid {",
        "  counter dropped_in {}", "  counter dropped_out {}", "  counter dropped_fwd {}",
        "  chain input {", "    type filter hook input priority 0; policy drop;",
        '    iifname "lo" accept',
        *(f"    {r}" for r in ([est] if est else []) + allow_in),
        '    log prefix "maid-drop-in " counter name dropped_in drop', "  }",
        "  chain forward {", "    type filter hook forward priority 0; policy drop;",
        '    log prefix "maid-drop-fwd " counter name dropped_fwd drop', "  }",
        "  chain output {", "    type filter hook output priority 0; policy drop;",
        '    oifname "lo" accept',
        *(f"    {r}" for r in ([est] if est else []) + allow_out),
        '    log prefix "maid-drop-out " counter name dropped_out drop', "  }",
        "}",
    ]
    return "\n".join(lines) + "\n"

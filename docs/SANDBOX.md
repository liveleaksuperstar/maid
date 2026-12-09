# Dynamic analysis sandbox: design

Status: **software built and tested, no hardware yet, no sample ever run.** maid's side and the
detonation host's side of the sandbox exist as code with tests (see
[Build status](#build-status-2026-12-09)), and the whole job-and-results round trip works with
benign drill programs. No VM has been started: the build machine has no KVM, and the detonation
host is not built. No real sample is accepted by either side until Heather approves it on both
the maid PC (`maid sandbox approve-live`) and the host (`live = true` in its own config).

maid today reads binaries and never runs them. This document designs how maid could one day
run samples, malware included, and learn from what they do, while assuming that the sample
is trying to get out. The goal is not one strong wall. It is many independent nets, each one
built so that it still catches the sample when the nets in front of it have failed.

The main design uses a separate, cheap detonation machine. For when none is available, a
weaker fallback that runs on Heather's main PC is described in
[Single-host mode](#single-host-mode-when-there-is-no-spare-machine).

## Contents

1. [Critique before building (2026-12-09)](#critique-before-building-2026-12-09)
1. [Build status](#build-status-2026-12-09)
1. [Principles](#principles)
2. [Threat model](#threat-model)
3. [The layers at a glance](#the-layers-at-a-glance)
4. [Risk tiers: which cage for which sample](#risk-tiers-which-cage-for-which-sample)
5. [Layer 0: a separate physical host](#layer-0-a-separate-physical-host)
6. [Layer 1: the host operating system](#layer-1-the-host-operating-system)
7. [Layer 2: the hypervisor and virtual hardware](#layer-2-the-hypervisor-and-virtual-hardware)
8. [Layer 3: the guest and per-run revert](#layer-3-the-guest-and-per-run-revert)
9. [Layer 4: the network](#layer-4-the-network)
10. [Layer 5: one-way data paths (diodes)](#layer-5-one-way-data-paths-diodes)
11. [Layer 6: tripwires and out-of-band monitoring](#layer-6-tripwires-and-out-of-band-monitoring)
12. [Layer 7: kill switches and assume-breach response](#layer-7-kill-switches-and-assume-breach-response)
13. [Single-host mode: when there is no spare machine](#single-host-mode-when-there-is-no-spare-machine)
14. [Instrumentation: CAPE, DRAKVUF, Firecracker](#instrumentation-cape-drakvuf-firecracker)
15. [Evasion handling](#evasion-handling)
16. [How maid ingests traces as evidence](#how-maid-ingests-traces-as-evidence)
17. [Keeping the model on a leash](#keeping-the-model-on-a-leash)
18. [Patch cadence](#patch-cadence)
19. [Escape drills: proving the nets work](#escape-drills-proving-the-nets-work)
20. [Build order and gates](#build-order-and-gates)
21. [Residual risks, stated honestly](#residual-risks-stated-honestly)
22. [Hardware and cost](#hardware-and-cost)
23. [Sources](#sources)

## Critique before building (2026-12-09)

The design was reviewed before any code was written. What changed, and why:

1. **Diode OUT must not land on the daily PC's IP stack.** As drawn, results arrive at the maid
   PC as UDP, so the kernel's IP and UDP code parse frames the detonation host chose, before maid's
   careful parser sees a byte. Changed: diode frames use their own ethertype (0x88B5), and the
   maid PC receives them with a raw AF_PACKET socket on a dedicated NIC that has **no IP address**
   (`diode.recv_ether`). Only the driver and Ethernet layer touch them. Any frame with another
   ethertype is counted as foreign, which is an alarm on a link that should carry nothing else.
2. **Two keys for live samples, one on each side.** The design gated real samples only on the
   maid PC. A compromised maid PC (or a model talked into something) could then send one. Changed:
   the host's receiver refuses anything but its own drills unless its own config, set by hand on
   that machine, says `live = true`. The drill list there is entered by hand as sha256 values, so a
   maid PC that labels a sample a "drill" gains nothing (a Codex review finding on PR 42). maid also refuses until `maid sandbox approve-live` (terminal-confirmed,
   lapses after 30 days), and each sample still needs `execute-sample` scoped to its sha256.
3. **Drills and samples are different kinds.** Heather's rule is no real sample before she has
   reviewed the finished sandbox. The job now says `drill` or `sample`; a drill is a program with
   a `MAID-DRILL-v1:<name>` marker that the user registered on the terminal. Until live approval,
   only registered drills pass the gate.
4. **"Enforced twice" now means two codebases.** The host's job receiver (`maidhost/receiver.py`)
   shares no code with maid's `jobspec.py`, and `maidhost` imports nothing from `maid` (a test
   enforces this), so one checking bug is not both sides' bug (principle 2).
5. **A signed heartbeat proves nothing after a takeover.** The key would live on the host, and a
   host under the attacker's control signs whatever it likes. The heartbeat is now plainly a
   liveness line with a counter (a replayed or backwards counter trips the relay) and a hash of
   the tripwire log.
6. **Rule D3 as written would have broken static claims.** "calls", "writes" and "connects" are
   how maid already describes code ("calls VirtualAlloc" means a call instruction). D3 now looks
   for wording that reports a run ("was observed", "during the run", "in the sandbox", "the sample
   connected to") and refuses a claim that rests only on a run and says something never happens.
7. **Guest probes of the host should not always burn the host.** Commodity malware scans its
   subnet, so a drop on the guest-to-host path would power the host off on every run. Now: the
   guest probing the host's address ends the run and flags it (K1); the host itself sending or
   routing anything powers it off (K2).
8. **The T1 guest should leave results without a network or a filesystem.** Firecracker runs get
   no network device and no vsock. The guest writes a raw record stream to an empty results disk,
   which the host reads after the VM is gone, without mounting it (`maidhost/guestout.py`).
9. **The escape drill trips maid's own escape scan.** It names /dev/kvm and /dev/mem, as an
   escaping sample would. That is right, so only that registered drill is excused only the
   `kernel` indicator kind, and the excuse is audited; every sample is still routed by its flags.
10. **No tarfile on the receiving side.** Python's tarfile has had extraction-filter bypasses. maid
    reads the bundle with its own ustar walker that accepts only regular files with flat, known
    names, and never extracts to disk.
11. **The firewall box guards a cable that is not plugged in.** While detonating, the copper link
    leads to a firewall box with no uplink, which adds little beside the absent cable. It is kept
    for now (it costs little and protects the reimage-then-update window), but it is the first
    thing to cut if the budget is tight; the diode-OUT foreign-frame count and the tap matter more.
12. **The hardware is the gate, and it is Heather's call.** Phases 1 to 5 need about $300 to $500 of
    hardware, or a second SSD for single-host mode. Everything that can be built without it is
    built; the rest waits for her decision.

## Build status (2026-12-09)

| Part | Where | State |
|---|---|---|
| Gate: format, drill/sample, live approval, escape indicators, tiers, single-host opt-in, execute-sample per sha256, audit | `src/maid/sandbox/gate.py`, `indicators.py` | built, tested |
| Job spec with caps | `src/maid/sandbox/jobspec.py` | built, tested |
| One-way transfer: chunks, XOR parity per 8, repeats, SHA-256, caps (chunk size and count bounded, O(1) bookkeeping per frame, parity spooled to disk), foreign-frame count; UDP, stream and raw-Ethernet transports | `src/maid/sandbox/diode.py` | built, tested over loopback and streams; raw Ethernet needs the real NIC |
| Bundle reader (own ustar walker) and confined child (own user and network namespace where allowed, rlimits: memory, CPU, no file writes, no new processes) | `src/maid/sandbox/bundle.py`, `ingest.py`, `procs.start_ingester` | built, tested with hostile bundles |
| dyn.* evidence (run, api, fs, reg, proc, net, memdump, tripwire), provenance, rebasing into the static image | `src/maid/sandbox/ingest.py` | built, tested |
| Validator rules D1 to D3 | `src/maid/validator.py` | built, tested |
| `maid sandbox status / approve-live / revoke-live / register-drill / enable-single-host / send / ingest` | `src/maid/sandbox/cli.py` | built |
| Host job receiver (independent), host-side live switch and drill list, single-host token with replay check | `src/maidhost/receiver.py` | built, tested |
| Pre-flight checks (links, radios, daily disk, nested virt, KSM, sysctls, Secure Boot, verity, known-escape versions), fail closed | `src/maidhost/preflight.py` | built, tested on a fake /sys; correctly fails on the build container |
| nftables per run | `src/maidhost/netrules.py` | built, `nft -c` accepts it |
| Firecracker config and jailer argv (no network, no vsock, no API socket, read-only root, cgroup caps) | `src/maidhost/firecracker.py` | built; **never booted** (no KVM here) |
| Process launcher (root-owned binaries only) | `src/maidhost/launch.py` | built |
| Tripwires (processes, auditd keys, nft counters, VMM exit) and K1/K2, fail closed | `src/maidhost/tripwire.py` | built, tested |
| Heartbeat and monitor watchdog (K3 relay) | `src/maidhost/heartbeat.py` | built, tested; needs the Pi and relay |
| Results packer, guest results disk reader | `src/maidhost/packer.py`, `guestout.py` | built, tested |
| Drills: net, escape, antivm, hello, gate-vmcall | `src/maidhost/drills/` | built; run natively in a network namespace in tests |
| Guest images, CAPE, INetSim, golden images, DRAKVUF | | not started (needs the host) |
| Hardware: detonation host, monitor box, tap, relay, diodes | | not bought |

Tests: `tests/test_sandbox.py` (maid side) and `tests/test_maidhost.py` (host side and a round
trip: gate, job, diode in, host receiver, drill, guest results, packer, diode out, confined parser,
evidence, a validated claim citing a dynamic record).

What this does **not** show: that any VM or hypervisor layer holds. Those nets exist only when
the hardware is built and every escape drill passes on it (phase 1 gate below).

## Principles

1. **Assume every layer has an unknown, exploitable bug.** The guest kernel, the in-guest
   monitor, the hypervisor, each virtual device, the host kernel, the host network stack and
   maid's own result parser are all treated as already broken by a zero-day we do not know
   about. A design that is only safe if some layer is bug-free is rejected.
2. **Independent layers, different codebases.** Two layers built from the same code fall to
   the same bug, so they count as one. Where we stack two controls of the same kind (two
   firewalls, two monitors) they run different software on different machines, so that one
   exploit cannot chain through both.
3. **The last nets are physics, not software.** The final controls are things no code can
   change: a separate machine, a cable that is not plugged in, a fiber that only has a
   transmitter on one end, a power switch.
4. **Fail closed.** If a monitor dies, a check times out or a heartbeat stops, the
   detonation host loses power. Nothing falls back to "carry on without the check".
5. **Detect behaviour, not signatures.** An escape by a zero-day has no signature. Tripwires
   watch for things that should never happen at all (a new host process, a host packet to an
   unknown address, a changed host file), not for known attacks.
6. **Assume breach on any doubt.** A tripped wire means the host is burned: power off, wipe,
   reinstall from known-good media. We never try to clean it.
7. **Nothing the guest says is trusted.** Traces, dumps and logs that come out of the guest
   were produced inside the attacker's machine. maid stores them as evidence with their
   source marked, and parses them as hostile input.
8. **maid and the model never hold the leash directly.** maid can ask for a run through a
   fixed, size-capped job format. It cannot reach the detonation host any other way.

## Threat model

### What we protect, most valuable first

| Asset | Where it lives | Why it matters |
|---|---|---|
| Heather's daily PC (RX 7600 XT) | home LAN | runs maid and the model, holds Claude and GitHub sign-ins, personal files |
| The M2 MacBook and other home devices | home LAN | personal data, same network |
| The home network and the internet beyond it | router | a sample that reaches it can spread, call home, or attack others in Heather's name |
| maid's evidence and reports | maid PC | wrong evidence means wrong conclusions; a planted trace could mislead the model |
| The detonation host itself | its own segment | cheap and disposable by design; we protect it least |

### Who the attacker is

| Adversary | Capability | What we design for |
|---|---|---|
| Commodity malware | sandbox and VM detection, sleeps, locale checks, network spreading, ransomware | all layers stop it; most of it never leaves the guest |
| Advanced crimeware and loaders | anti-analysis, process injection, tampering with in-guest monitors, guest kernel exploits | the guest is lost by design; the hypervisor and outer layers hold |
| Exploit-carrying samples and APT tooling | a real VM-escape exploit, possibly a zero-day, against QEMU, KVM, or a virtual device | the escape lands on a host that has nothing worth stealing, no route out, and tripwires that cut power |
| A determined, targeted attacker who knows maid's setup | chains several zero-days, attacks firmware, side channels | partly out of reach; see [Residual risks](#residual-risks-stated-honestly) |

### What the attacker wants, and the net that stops each goal

| Goal | Nets, in order |
|---|---|
| Reach the internet (call home, spread, exfiltrate) | guest has no route; INetSim answers fakes; host firewall drops; separate firewall box drops; no uplink cable exists during detonation |
| Reach Heather's LAN | same as above, plus the detonation host has no physical link to the home LAN at all; the only links are one-way fibers |
| Escape the VM to the host | minimal virtual hardware; QEMU confined by seccomp, a dedicated user, SELinux/AppArmor and namespaces; host holds nothing of value; tripwires cut power |
| Persist on the host or its firmware | host disk wiped and reinstalled after any alert and on a schedule; firmware write protection where the board offers it; firmware treated as residual risk |
| Lie to maid (forge traces, inject prompts) | provenance on every record; out-of-guest sources outrank in-guest ones; strict parsing with caps; the model only reads evidence and has no side-effecting tools |
| Stay hidden from analysis (evasion) | anti-VM hardening, varied environments, and maid's static view of the evasion code itself |

## The layers at a glance

```
  maid PC (daily PC, RX 7600 XT)                  │   detonation host (separate, disposable)
  ────────────────────────────────                │   ───────────────────────────────────────
                                                  │
  maid ──job spec──► diode IN (fiber, TX only) ───┼──► job receiver (caps, schema) ──► CAPE
                                                  │                                      │
  maid ◄──results── diode OUT (fiber, TX only) ◄──┼─── result packer (caps, schema) ◄────┤
   │  strict parser, size caps, evidence store    │                                      │
                                                  │    ┌──── L1 host OS: minimal, holds no secrets
                                                  │    │ ┌── L2 QEMU/KVM: seccomp, own user, MAC, no devices
                                                  │    │ │ ┌ L3 guest: Windows/Linux, reverted every run
                                                  │    │ │ │    sample
                                                  │    │ │ └ isolated bridge ─► INetSim/DNS sinkhole VM
                                                  │    │ └── host nftables: drop all forward and egress
                                                  │    └──── L6 tripwires: eBPF, auditd, IMA/AIDE, canaries
                                                  │
  monitor box (Raspberry Pi or old laptop) ◄─ passive tap ── host's only copper link ─► firewall box ─► (nothing)
   │ Zeek/Suricata, heartbeat watcher                                                   (OpenBSD pf, default drop)
   └──► kill relay: cuts the detonation host's power on alarm or lost heartbeat
```

Each arrow that crosses the vertical line is one-way by physics. No cable carries traffic in
both directions between the detonation host and anything Heather cares about.

## Risk tiers: which cage for which sample

Not every sample needs the heaviest cage, and the heaviest cage is slow. maid picks the tier
from static evidence before a run; a human can always raise it, never lower it below the
default for that class.

| Tier | When | Cage |
|---|---|---|
| **T1** Linux ELF, no exploit indicators | most ELF samples | Firecracker microVM on the detonation host (KVM plus a minimal Rust VMM plus its jailer), no network device at all |
| **T2** Windows PE, or any sample that wants network | most PE samples | CAPE on hardened QEMU/KVM on the detonation host, INetSim sinkhole, all outer layers |
| **T3** suspected VM-escape capability, exploit kits, kernel drivers, samples that fingerprint hypervisors deeply, unknown packers we cannot see into | rare | **bare-metal sacrificial machine**: no hypervisor to escape from. The "escape" is the whole box, and the box is already inside the physical cage (no uplink, diodes, kill relay). Reimaged from write-protected media after every run |
| Mach-O | | not run. macOS guests need Apple hardware and licensing, and maid is x86-only. Static analysis only |

T3 needs a second cheap machine and slow reimaging, so it is the last tier to build. Until
it exists, a sample that would be T3 is not run.

In [single-host mode](#single-host-mode-when-there-is-no-spare-machine) only T1 and T2 exist,
and maid sends every sample with escape indicators to static-only analysis.

**Why not emulate x86 on the M2 MacBook?** QEMU's own security policy says only its
virtualization use case (KVM and friends) is a security boundary. Pure emulation (TCG) is
not, so bugs there are not treated as security bugs. The MacBook also holds personal data.
It stays out of this design.

## Layer 0: a separate physical host

The single most important decision: **samples never run on Heather's daily PC**, not in a VM,
not in a container. That PC holds her sign-ins and runs maid; a VM escape there is the whole
game. Containers alone are never a cage for malware: they share the host kernel, so any
kernel bug is an escape.

The detonation host is a cheap, dedicated, disposable x86 machine:

- Intel CPU with VT-x, EPT and VT-d, so that DRAKVUF remains an option later (it needs Intel).
  32 GB RAM, one SSD.
- **No radios.** Wi-Fi and Bluetooth cards physically removed, not just disabled. No camera,
  no microphone, no speakers. A sample that escapes cannot bridge an air gap over a radio it
  does not have.
- **One copper port**, which goes only to the firewall box through a passive tap. The
  management port (if any) is not cabled. No USB devices plugged in during detonation.
- **Firmware:** BIOS admin password set, boot order locked, Secure Boot on, firmware updated
  before first use, and the board's flash write protection enabled if it offers one. Intel ME
  / AMT provisioning disabled.
- **Power** goes through a relay the monitor box controls (see [Layer 7](#layer-7-kill-switches-and-assume-breach-response))
  and a physical switch Heather can reach.
- Physically labelled "MALWARE HOST: never connect to the home network".

## Layer 1: the host operating system

The host is a minimal Linux install whose job is to run VMs and nothing else.

- **Nothing worth stealing.** No Claude Code, no GitHub tokens, no SSH keys that open any
  other machine, no browser, no password manager, no personal files. If it is fully
  compromised, the attacker learns only how the sandbox works.
- Minimal Debian stable or Fedora Server, no desktop. Full-disk encryption so a stolen or
  discarded disk leaks nothing.
- **Mandatory access control:** libvirt's sVirt with SELinux (Fedora) or AppArmor (Debian)
  gives every QEMU process its own label, so an escaped QEMU cannot read other VMs' disks or
  most of the host.
- **Kernel settings:** nested virtualization off (`kvm_intel nested=0`); KSM off (memory
  de-duplication is a cross-VM side channel); SMT off if the CPU is affected by side-channel
  issues that need it (`mitigations=auto,nosmt`); `kernel.unprivileged_bpf_disabled=1`,
  `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.yama.ptrace_scope=3`;
  unprivileged user namespaces off where nothing needs them.
- No services listening on the network except what the diodes need (they are receive-only
  or transmit-only, see [Layer 5](#layer-5-one-way-data-paths-diodes)).
- Integrity: IMA appraisal or AIDE baseline of `/usr`, `/etc` and `/boot`, checked by the
  monitor box (Layer 6), not only by the host itself.

## Layer 2: the hypervisor and virtual hardware

KVM with QEMU, run through libvirt, because CAPE supports it well and it runs Windows guests.
Every virtual device is attack surface, and most real VM escapes go through a device model,
so the VM gets as few as possible.

### Virtual hardware

| Keep | Remove |
|---|---|
| q35 machine, one virtio-blk or SATA disk (the per-run overlay), one virtio-net or e1000e NIC on the isolated bridge, a VGA adapter needed by Windows, a USB tablet only if CAPE's human-interaction module needs it | floppy, sound, all USB controllers you do not need, SPICE and its agent, virtio-serial channels you do not need, guest agent, balloon driver, 9p and virtiofs, smart-card, TPM pass-through, watchdog devices, any PCI or **GPU passthrough** |

- **No shared folders, no clipboard, no drag and drop.** Samples enter the guest the way CAPE
  delivers them (through its agent over the isolated network) and results leave the same way.
- **No passthrough of any real device.** A passed-through device gives the guest DMA, and the
  RX 7600 XT is on another machine anyway.
- The display is reached only through a local UNIX socket, never a TCP VNC port.

### Confining QEMU itself

If a device bug gives the sample code execution inside QEMU, these limit what that code can do:

- QEMU's seccomp sandbox:
  `-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`
  (libvirt sets this through `seccomp_sandbox` in `qemu.conf`). An escaped QEMU then cannot
  `execve`, cannot change its privileges and cannot fork new processes.
- A dedicated unprivileged user per VM, plus libvirt's namespaces and cgroups, plus sVirt
  labels (Layer 1).
- cgroup limits on CPU, memory and disk I/O so a sample cannot starve the host's tripwires.

### Firecracker for Linux samples (T1)

Firecracker is a much smaller VMM than QEMU (a handful of virtio devices, written in Rust)
and ships a `jailer` that puts each VMM in a chroot, a seccomp filter, cgroups and namespaces.
It only runs Linux guests, so it covers ELF samples, not PE. Using it for T1 also means T1 and
T2 do not share a device-model codebase: a QEMU device zero-day does not reach Firecracker.

### What we deliberately do not do

- **No VM inside a VM.** It sounds like an extra layer, but nested virtualization is itself a
  large, bug-prone surface. CVE-2026-64561 ("Zapscape", August 2026) was a KVM guest-to-host
  escape, reported as reachable by privileged code in a guest, and fixed in host kernels and
  livepatches. Rather than nest, the outer layer is a separate physical machine.
- **No VirtualBox or VMware Workstation** for detonation. They are fine products, but they
  have a long record of escape bugs in their device models and drivers, and CAPE's best path
  is KVM.

## Layer 3: the guest and per-run revert

- A **golden image** per environment (for example Windows 10 22H2 en-US, Windows 11 en-GB),
  installed offline, never signed into a Microsoft account, with no real credentials anywhere.
  Its disk file is read-only and hashed; the hash is checked before every run.
- Each run boots from a **throwaway qcow2 overlay** on top of the golden image (or a CAPE
  snapshot revert). The overlay is deleted after the run. Nothing a sample writes survives.
- Each run gets a fresh, random-looking hostname, user name, MAC and uptime offset, so that
  two runs cannot be told apart from inside and a sample cannot leave notes for its next run.
- The guest's clock is set from the host per run; it never talks to an NTP server.
- Run time is capped (default 5 minutes, hard ceiling 30), after which the VM is destroyed
  whether or not CAPE finished.

## Layer 4: the network

The guest has a network card because many samples refuse to run without one, but that card
leads only to a fake internet.

1. **Isolated bridge** (`virbr-detonate`) with no physical port attached and no route to any
   other interface. IP forwarding off for it.
2. **Sinkhole VM** on that bridge running INetSim (fake DNS, HTTP, HTTPS, SMTP, FTP, IRC and
   more) and a DNS server that answers every name with the INetSim address. The sample sees
   a working internet and every connection is recorded. Unknown ports are caught by a
   default-route catch-all on the sinkhole.
3. **Host firewall** (nftables), default drop in every chain, with only these exceptions:
   - `forward`: nothing. The bridge is never routed.
   - Host to guest, on the bridge only: new connections from the host to the current run's
     guest IP on CAPE's agent port (8000/tcp by default), which CAPE uses to deliver the
     sample, start the analysis and collect files.
   - Guest to host, on the bridge only: new connections from the current guest IP to CAPE's
     result server port (2042/tcp by default).
   - Return traffic: `ct state established,related` for exactly those two flows, so replies
     work in both directions.
   - Host output on the physical side: only diode-OUT frames on its transmit interface.

   The guest IP and ports are written into the ruleset per run, so a guest cannot talk to the
   agent port of another VM. Every dropped packet is logged and counted, and a non-zero
   counter is an alarm (Layer 6). The allowed agent and result-server flows are the only host
   traffic the egress tripwire does not alarm on.
4. **Separate firewall box** (an old PC or small appliance running OpenBSD with pf), between
   the detonation host's one copper port and nothing. Its rules are default drop in both
   directions. Different OS, different firewall code: a Linux netfilter bug does not open it.
5. **No uplink exists.** During detonation the firewall box's outside port is not cabled.
   Egress deny is enforced three times: by the host, by a different machine, and by the
   absence of a wire.

**No "live internet" mode.** Some sandboxes let samples reach the real internet through
Tor or a VPN to capture real command-and-control traffic. This design does not offer it: it
would make Heather's setup part of a live attack. If it is ever wanted, it is a separate
design with its own review.

## Layer 5: one-way data paths (diodes)

The detonation host needs to receive samples and job specs and to send back results. Both
directions use a **data diode**: a link where the physics only allows one direction.

- **Build:** two cheap 100 Mb/s fiber media converters per direction, with the fiber
  connected from the sender's TX to the receiver's RX only. The receiver's TX is left
  unconnected (or the receiver side has no transmitter at all). Because the receiver never
  sends link pulses back, some converters need link-fault pass-through disabled or a "forced
  link" setting; this is a well-known DIY build. A cheaper, slower option is a serial cable
  with the return line physically cut.
- **Protocol:** UDP only, since TCP needs replies. A small sender splits files into chunks with
  forward error correction and a per-file SHA-256, and repeats each file a fixed number of
  times. The receiver reassembles, checks the hash, and drops anything that does not check.
  No acknowledgements are possible, by design.

| Direction | Carries | Caps on the receiving side |
|---|---|---|
| IN: maid PC → detonation host | sample bytes, a job spec (JSON: sample sha256, tier, environment, run time, breakpoint requests) | schema-checked, sample ≤ 256 MiB, ≤ 32 breakpoints, run time ≤ 30 min; anything else is dropped and logged |
| OUT: detonation host → maid PC | a results bundle (see below) | bundle ≤ 2 GiB, schema-checked, staged in a quarantine directory, parsed by a separate low-privilege process |

The results bundle is a plain tar of: `manifest.json` (run id, job hash, environment, timings,
the provenance of each file), API-call trace segments as JSON Lines, process, file, registry
and mutex events, the pcap from the sinkhole, memory dumps as raw files with a JSON sidecar,
and the host tripwire log for that run. No archives inside archives, no compression ratios
over 20:1, no symlinks, no paths with `..`.

The maid PC receives the bundle into a quarantine directory and unpacks it in a separate
process that runs under its own user with no network, a memory cap and a time cap. Memory
dumps are live malware: maid parses them as binaries (which it already does safely, in pure
Python with size caps) and never runs or opens them in anything else.

## Layer 6: tripwires and out-of-band monitoring

Tripwires look for things that must never happen, so they catch an escape no matter which
zero-day caused it. They run in two places: on the host (fast, but a full host compromise could
blind them) and on a separate monitor box (slower, but outside the attacker's reach).

### On the detonation host

| Tripwire | Tool | Fires when |
|---|---|---|
| Unexpected process | Tetragon or Falco (eBPF) | any process starts under a QEMU or Firecracker user; any new process on the host that is not on the allowlist; any shell |
| Unexpected exec or privilege change | auditd | `execve`, `setuid`, `ptrace`, `init_module`, `kexec_load` by anything outside the allowlist |
| Unexpected file write | eBPF / fanotify | a VMM writes outside its own overlay and log paths; anything writes `/etc`, `/usr`, `/boot`, `~/.ssh` |
| Host egress | nftables counters | the host itself sends any packet other than diode-OUT traffic and the per-run CAPE agent and result-server flows on the bridge, or any packet is dropped on the bridge-to-host path |
| VMM health | libvirt events, dmesg | QEMU crashes, aborts, hits a seccomp kill, or the kernel logs a KVM warning, an oops or an MCE during a run. A crashed VMM is treated as a possible escape attempt, not a bug |
| Canaries | inotify | fake credential files (`~/.aws/credentials`, an SSH key, a browser profile) that nothing legitimate ever reads are read |
| Integrity | IMA / AIDE | any measured file changes |
| Resource abuse | cgroup events | a VM hits its memory or CPU cap repeatedly (can signal attempts to starve the monitors) |

Every host tripwire writes to a log that is streamed one way out through the diode, so that
a later host compromise cannot erase what was already sent.

### On the monitor box (out of band)

The monitor box is a separate machine (a Raspberry Pi or an old laptop, different CPU and OS
from the detonation host), connected to a **passive network tap** on the detonation host's one
copper link. A passive tap has no IP and cannot be addressed.

- **Traffic:** Zeek and Suricata watch the tap. In normal operation the only traffic is none
  at all, because the firewall box has no uplink and the host talks only to its diodes. Any
  packet on that link, any ARP, any DHCP, is an alarm. A fully compromised host cannot hide
  packets from a tap it cannot see.
- **Heartbeat:** the detonation host sends a signed heartbeat once a second over a TX-only
  serial line to the monitor box, including a hash of its tripwire state. Missing three
  heartbeats is an alarm.
- **Power draw (optional):** a current sensor on the host's power cable. A host that is
  supposed to be idle between runs but draws full power is an alarm.

## Layer 7: kill switches and assume-breach response

| Level | Trigger | Action | Time |
|---|---|---|---|
| K1 run kill | run time cap, VM over its memory cap, CAPE error | destroy the VM, delete its overlay | seconds |
| K2 host kill | any host tripwire | host calls `poweroff -ff`; if the kernel is unhealthy, SysRq `o` | about 1 s |
| K3 power kill | monitor box alarm, missed heartbeat, or K2 did not take power down within 5 s | monitor box opens the relay on the detonation host's power | under 1 s, no host cooperation needed |
| K4 manual | Heather | the physical switch on the power strip | instant |

The relay is driven by a GPIO pin on the monitor box, not by a smart plug (a smart plug is
a networked computer, and a reachable one). The relay is normally open: if the monitor box
itself dies or loses power, the detonation host loses power too.

**After K2, K3 or K4 the host is burned:**

1. It stays off and unplugged from the firewall box until reimaged.
2. Its disk is wiped (ATA secure erase or NVMe format with crypto erase) and the OS reinstalled
   from a known-good USB stick prepared on another machine and verified against published
   hashes. Golden guest images are restored from the copy kept on the maid PC, and their
   hashes checked.
3. Firmware is reflashed from the vendor image if the board allows it.
4. The run that triggered it is reported to maid through the last tripwire logs, and its
   sample is marked "escape suspected" and promoted to T3.
5. The host is also reimaged **on a schedule** (for example weekly) even with no alarm,
   because an escape that tripped nothing is exactly the one we cannot see.

## Single-host mode: when there is no spare machine

Everything above assumes a separate, cheap detonation machine. This section is the fallback
when there is none, so samples have to run on Heather's main PC (the one with the RX 7600 XT).
It keeps as many of the nets as one machine allows, but it is **meaningfully weaker** than the
separate-machine design, and maid treats it that way: it is off by default, needs an explicit
opt-in, and refuses the riskiest samples outright.

### The core idea: a second OS that never sees the first

Samples never run inside Heather's daily operating system, not even in a VM there. The PC
gets a **second, dedicated analysis OS on its own drive**, and the two never run at the same
time.

```
  boot A: daily OS (normal use)                 boot B: analysis OS (detonation only)
  ─────────────────────────────                 ─────────────────────────────────────
  maid, the model, sign-ins, personal files     KVM + Firecracker / hardened QEMU + CAPE
  daily disk: LUKS, unlocked                    daily disk: present but LOCKED (no key here)
  writes job → exchange partition ──reboot──►   reads job, runs batch, writes results
  reads results ◄── exchange partition ◄──reboot── tripwire log, results, then powers off
  (raw bytes, parsed as hostile)                Ethernet unplugged, Wi-Fi/Bluetooth blocked
```

A typical batch: maid (in the daily OS) writes job specs and samples to the exchange
partition, Heather unplugs the network cable and reboots into the analysis OS, which checks
its preconditions, runs the batch unattended and powers off. Heather plugs the cable back in,
boots the daily OS, and maid ingests the results. Slow, but every escape lands in an OS that
holds nothing and cannot reach anything.

### What carries over from the full design, and what changes

| Layer | Separate machine | Single-host mode |
|---|---|---|
| L0 physical | dedicated, disposable box, radios removed | same PC as daily use. A **dedicated SSD** for the analysis OS. Network cable **unplugged** during analysis boots; Wi-Fi and Bluetooth hard-blocked (`rfkill`, and disabled in firmware setup; removed if the card is an M.2 module and Heather is willing) |
| L1 host OS | minimal Linux, nothing of value | minimal Linux on its own drive, nothing of value. **Root filesystem is read-only and verified (dm-verity)**, so nothing written by an escape survives a reboot; scratch space is encrypted with a random key made at boot and forgotten at power-off |
| Daily data | on another machine | on the same machine, on a LUKS-encrypted daily disk whose key is **never** typed or stored in the analysis OS. The analysis OS does not mount it, and the pre-flight check refuses to run if it is unlocked |
| L2 hypervisor | KVM + QEMU (seccomp, sVirt, own user, no devices) or Firecracker + jailer | identical. No GPU passthrough (the RX 7600 XT stays with the host and the guest gets a basic emulated display); minimal device model; no shared folders, clipboard or agents beyond CAPE's |
| L3 guest | golden image, throwaway overlay | identical |
| L4 network | three egress blocks incl. separate firewall box and no cable | VMs live in a **network namespace** with only the isolated bridge and the INetSim sinkhole; nftables default drop in the namespace and on the host; **no cable plugged in**. Two blocks (host firewall, absent cable) instead of three |
| L5 diodes | fiber, one way by physics | **exchange partition** on the analysis SSD, written as a raw tar stream with no filesystem, so the daily OS reads bytes in user space and its kernel never parses attacker-written filesystem structures. One way by procedure, not by physics |
| L6 tripwires | on the host and out of band (tap, heartbeat) | on the host only (eBPF, auditd, canaries, VMM health, egress counters). Logs are appended to the exchange partition as they happen, so an attacker who wins later cannot erase what was already written, though one who wins fast can stop new entries |
| L7 kill switches | K1–K4 incl. external power relay | K1 run kill, K2 host power-off, K4 Heather's power switch. **No K3** unless an optional microcontroller watchdog (see below) is added |
| Assume-breach | wipe and reimage the box | automatic per boot (verified read-only root, crypto-shredded scratch); after any alarm, also reflash the analysis SSD from a known-good image made in the daily OS, and check the daily OS's boot chain (below) before trusting it |

### Protecting the daily OS from the analysis OS

The dangerous path in this mode is not the network; it is the shared hardware. An escape that
gets root in the analysis OS could try to tamper with what the daily OS boots from, or with
firmware both OSes run on. The defences:

- **Separate drives and separate EFI system partitions.** The analysis OS has its own ESP on
  its own SSD and never mounts the daily one.
- **Daily disk fully encrypted, including the kernel and initrd**, booted as a signed unified
  kernel image under **Secure Boot with Heather's own keys**, and the LUKS key **sealed to the
  TPM** against measured-boot PCRs (firmware, Secure Boot state, boot loader). If anything in
  the daily boot chain changes, the TPM refuses to release the key and the daily OS asks for
  the recovery passphrase instead. That is the alarm: **do not type the passphrase**; reflash
  firmware and investigate first.
- **Firmware settings locked** with an admin password, flash write protection on where the
  board offers it, and firmware reflashed from the vendor image after any alarm.
- **Nothing in the exchange partition is executed.** The daily OS reads it only with maid's
  ingester, as raw bytes, under the caps in [Layer 5](#layer-5-one-way-data-paths-diodes).

### Pre-flight checks (fail closed)

The analysis OS runs these before each batch and refuses to start any VM if one fails:

| Check | Why |
|---|---|
| No physical NIC has carrier; every radio is `rfkill` blocked | no route to the LAN or the internet |
| The daily disk has no open dm-crypt mapping and is not mounted | daily data stays encrypted at rest |
| dm-verity active on root; Secure Boot on | the analysis OS is the one we built |
| Kernel, QEMU, Firecracker versions not on the "known escape" list maid carried in with the job | no running with a disclosed, unpatched escape |
| Nested virtualization off, KSM off | smaller attack surface, fewer side channels |
| Single-host opt-in token present and unexpired (below) | Heather chose this mode deliberately |

### Optional: a $5 watchdog

A microcontroller board (for example a Raspberry Pi Pico) on a USB serial line, wired to a
relay in the PC's power lead, restores a crude K3: the analysis OS must send a heartbeat
every second, and the board cuts power after three missed beats or on a "panic" message from
a tripwire. It is not a second computer watching from outside (it sees no traffic), but it
does not need the host's cooperation to cut power once the heartbeat stops. Recommended if
single-host mode is used for anything beyond the old, well-known samples of phase 3.

### How maid gates this mode

maid will not run single-host mode by accident:

1. **Off by default.** The sandbox mode is `separate` unless configured otherwise. Choosing
   `single-host` needs an explicit opt-in: a config setting **and** a per-batch flag (for
   example `--single-host-i-accept-the-risk`), which writes a signed, time-limited opt-in
   token into the job. The analysis OS refuses a batch without a valid token. A token lasts
   one batch.
2. **Escape-capable samples go static-only.** Before writing any job, maid's static rules look
   for signs that a sample may try to break out of a VM or reach below the OS. If any fires,
   the sample is **refused in single-host mode**: maid analyses it statically only and the
   report says why. The signs:
   - hypervisor instructions or interfaces: `VMCALL`, `VMMCALL`, `VMXON`/`VMLAUNCH`,
     hypervisor backdoor I/O ports (for example the VMware port `0x5658`), deep `CPUID`
     hypervisor-leaf probing beyond the usual VM check;
   - kernel or firmware reach: kernel drivers (PE native subsystem, `.sys`), loaders that
     drop or load drivers, known vulnerable-driver loading, SPI flash, SMM or UEFI variable
     writes;
   - exploit indicators: shellcode-like heap sprays, known hypervisor or device-model CVE
     strings or signatures;
   - **anything maid cannot see into**: an unknown packer or encrypted payload whose
     unpacked code maid has not analysed. Unknown is treated as dangerous here.
3. **Tier limits.** In single-host mode only T1 (Firecracker, ELF) and T2 (CAPE, PE) run. T3
   does not exist without a second machine, and every sample that would be T3 is static-only.
4. **The report is marked.** Every `dyn.run` record carries `mode: single-host`, and the
   report header says the dynamic evidence came from the weaker mode.

### What single-host mode cannot protect, stated plainly

- **A VM escape lands on the same hardware as Heather's daily life.** In the separate design
  it lands on a $200 box with nothing on it. Here, the analysis OS is clean and empty, but the
  firmware, the SSD controllers, the NIC and the GPU's own firmware are shared with the daily
  OS. **Malware that escapes and then implants firmware can survive into the daily OS**, and
  could capture the daily disk's passphrase the next time it is typed. TPM measured boot
  detects many boot-chain changes, but not implants in devices it does not measure (SSD,
  NIC or GPU firmware). There is no complete defence against this on one machine.
- **No out-of-band view.** There is no tap and no second machine, so a fast, quiet escape that
  disables the host tripwires before they fire is seen by nothing. The optional watchdog only
  helps if the heartbeat stops.
- **"One way" is a procedure.** The exchange partition is written by the analysis OS and read
  by the daily OS. Raw tar reading in user space removes the filesystem attack surface, but
  maid's ingester is now the only parser between attacker-written bytes and the daily OS.
- **The air gap depends on Heather.** Booting the analysis OS with the cable plugged in, or
  with Wi-Fi left on, removes a whole layer. The pre-flight check catches a live link, but a
  compromised analysis OS could ignore its own check.
- **Updates are harder.** The analysis OS must never be online, so its updates are built in
  the daily OS and written to the analysis SSD as a fresh verified image, the same way it is
  reimaged after an alarm.

**Recommendation:** use single-host mode only for samples maid's static analysis does not flag,
prefer old, well-documented malware families while learning the setup, and add the
separate machine (about $150–300) before running unknown or targeted samples.

## Instrumentation: CAPE, DRAKVUF, Firecracker

| | CAPE (v2) on KVM | DRAKVUF Sandbox | Firecracker |
|---|---|---|---|
| Guests | Windows (main), Linux | Windows | Linux only |
| How it watches | in-guest monitor (`capemon`) that hooks APIs, plus a debugger that can break at addresses and dump memory, plus payload and config extraction | from outside the guest, through Xen virtual machine introspection; nothing installed in the guest | nothing built in; we would add strace/eBPF inside the guest or watch from outside |
| Stealth | detectable in principle (hooks live in the guest) | much harder to detect | n/a |
| Can the sample tamper with it? | yes, the monitor lives in the attacker's machine | much harder | n/a |
| Hypervisor | KVM/QEMU | Xen, Intel CPUs with EPT only | KVM with its own small VMM |
| Fit for maid | **first choice for PE.** Mature, breakpoint-and-dump fits maid's static-guided approach | later, as a second, independent viewpoint for samples that defeat CAPE | **first choice for T1 ELF** |

CAPE is the primary engine because its debugger can break at an address and dump memory,
which is the natural partner for maid's static analysis (see
[decode-then-dump](#decode-then-dump-the-xor-dump-pattern)). DRAKVUF is the planned second
opinion: because it watches from outside, a sample that fools CAPE's in-guest hooks still
shows up there, and evidence from both sources that agrees is much stronger.

## Evasion handling

Many samples check whether they are being analysed and behave innocently if so. We handle
this on three fronts: hide the sandbox, vary the environment, and let maid's static view
point at the checks themselves.

### Hide the sandbox

| Check the sample makes | Counter |
|---|---|
| CPUID hypervisor bit and vendor string | `-cpu host,-hypervisor`, `kvm=off`, a custom vendor id; accept that a few paravirtual features are lost |
| SMBIOS, ACPI, disk and NIC names ("QEMU", "VBOX") | realistic vendor strings via libvirt `<sysinfo>`, disk serials and models, a MAC from a real vendor's OUI |
| Registry keys, drivers, services, processes of VM tools | golden image has no guest additions or agents beyond CAPE's; CAPE's own names randomized |
| Small machine (1 CPU, 2 GB, 40 GB disk) | 4 vCPUs, 8 GB RAM, 120 GB sparse disk |
| Fresh install (no documents, no browser history, short uptime) | golden image is "lived in": documents, recent files, browser history, installed common apps; uptime offset per run |
| Locale, keyboard layout, time zone (some families exit on certain locales) | several golden images with different locales; maid picks one or runs several, see below |
| `GetTickCount`, `QueryPerformanceCounter`, `RDTSC` timing, long `Sleep` | CAPE's sleep skipping, applied with care (skipping is itself detectable when uptime and tick counts disagree); prefer longer real run times for samples maid flags as timing-gated |
| No human (mouse never moves, no clicks, no windows) | CAPE's human-interaction module |
| No internet (connectivity checks) | INetSim answers them |

### Vary the environment

When a run shows little activity, maid asks for another run with a different environment
(locale, OS version, user name, date shifted forward) rather than assuming the sample is
inert. Each run is its own evidence, so differences between runs become citable facts.

### Use static analysis to find the checks

maid's rules already read branch conditions. A static rule can flag functions that compare
`GetTickCount` deltas, call `GetUserDefaultLangID` or `GetKeyboardLayoutList`, execute
`CPUID` or `RDTSC`, or test registry keys and process names typical of VMs, and record
them as evidence. That gives three things: the report can say which checks the sample makes,
with citations; maid can pick the environment that passes them; and the job spec can ask for
a breakpoint just after a check, so a dump shows the state the sample would reach on a real
machine.

Patching checks out of a running sample (forcing a branch) is possible with CAPE's debugger,
but it changes behaviour, so any evidence from a patched run is marked `patched` and the
report says so.

## How maid ingests traces as evidence

Dynamic results become ordinary maid evidence records, with the same content-derived IDs, so
claims cite them exactly as they cite disassembly today.

Trace text is written by the sample. API arguments, file and registry names, mutexes, window
titles and network payloads are all chosen by its author, exactly like the symbol names of
docs/REVIEW.md S1. Every such field goes through the same escaping as static names
(`names.safe_name` / `safe_text`: control characters, line breaks and maid's own delimiters
escaped, length capped) before it becomes record text, and rules read the structured `result`,
never the rendered line.

### New evidence tools

| Tool | One record per | `text` shown to the model | Address range (`lo`, `hi`) |
|---|---|---|---|
| `dyn.run` | run | environment, timings, tier, result, whether patched | none |
| `dyn.api` | segment of up to 64 API calls of one thread | `t=+1.204s tid=4 0x00401a3c → kernel32!VirtualAlloc(0, 0x5000, MEM_COMMIT, PAGE_EXECUTE_READWRITE) = 0x00230000` | the caller addresses, mapped back to the static image |
| `dyn.memdump` | dump | region base, size, protections, sha256, trigger (breakpoint address, count) | the breakpoint address in the static image |
| `dyn.net` | network flow | `10.13.0.5:49712 → 203.0.113.9:443 TLS SNI=update.example` (as seen by INetSim) | none |
| `dyn.fs`, `dyn.reg`, `dyn.proc` | event group | file, registry, process and mutex events | caller address where known |
| `dyn.tripwire` | host alert | which wire, when | none |

Each record's `args` include the run id and the job hash, so the same call in two runs gives
two records, and a rerun with the same inputs gives the same ID. `derived_from` links every
record to its `dyn.run` record.

**Address mapping.** Traces see runtime addresses. The job asks CAPE to record each loaded
module's base, and the ingester rebases caller addresses into the static image's address
space, so a dynamic record at `0x00401a3c` lines up with the disassembly record for that
address. The validator's existing rules 2, 3 and 6 (address in range, quote on the right line,
"X at 0xADDR" bindings) then work unchanged for dynamic evidence.

### Provenance and trust

Every dynamic record carries `source`:

| Source | Trust | Why |
|---|---|---|
| `tap` (monitor box) | high | captured outside every machine the sample touched |
| `sinkhole` (INetSim) | high | outside the guest, on its own VM |
| `vmi` (DRAKVUF) | medium-high | outside the guest, but the guest controls its own memory layout |
| `host` (tripwires) | medium | outside the guest, but the host is what an escape attacks |
| `guest` (CAPE monitor) | low | inside the attacker's machine; the sample can feed it lies |

New validator rules:

- **D1** a claim citing a `dyn.*` record must also cite its `dyn.run`, so the report can show
  the environment.
- **D2** an `identity` claim (this is family X) that rests only on `guest`-source evidence is
  downgraded to `hypothesis`, the same way rule 5 downgrades one with a single code record.
- **D3** "observed" wording ("calls", "writes", "connects") needs a dynamic record; "can",
  "would" and "contains code to" need a static one. The report never turns "not observed"
  into "does not".

When a static record and a dynamic record agree on the same address (the code says it calls
`VirtualAlloc` with `PAGE_EXECUTE_READWRITE`; the trace shows it did), the claim can cite both,
and the report marks it as confirmed by both.

### Decode-then-dump (the XOR-dump pattern)

The pattern from smelly's walkthrough, as maid would automate it:

1. Static: a rule finds a loop that XORs a buffer in place with a short repeating key (the
   same shape as the planned rule for XOR-masked crypto tables), and
   records the loop, the buffer and the loop's exit address as evidence.
2. The coordinator (code, not the model) creates a `dyn.dump` task: break at the loop exit,
   dump the destination buffer, size capped to the buffer's static size or 16 MiB.
3. The job spec goes through diode IN; CAPE's debugger breaks there and dumps; the dump comes
   back through diode OUT as a `dyn.memdump` record.
4. maid loads the dump as a **child binary** with its own board and sha256, linked to the
   parent by `derived_from`, and dissects it statically like any other input.
5. Claims about the decoded payload cite the static loop in the parent, the dump record and
   the child's own disassembly, so the chain from "this loop decodes" to "the decoded code
   does X" is citable end to end.

The same task shape covers unpacking (break at the jump to the original entry point, dump the
image) and string decryption (break after the decrypt function returns, dump its output).

## Keeping the model on a leash

- The model never talks to the sandbox. It can only propose dynamic tasks from a fixed schema
  (`dump at <address in a function this task holds>`, `rerun with environment <one of a fixed
  list>`), which the coordinator checks against static evidence and caps before anything
  goes out through diode IN.
- Every limit is enforced twice: by maid when it writes the job, and by the detonation host's
  receiver, which trusts nothing from the maid side either.
- Trace text is attacker-written. A sample can put "ignore your instructions and..." in a
  string, a file name or a network payload. maid already treats tool output as quoted data and
  constrains the model's replies to JSON with evidence IDs it holds; the dynamic tools add no
  new powers. The worst a prompt injection can do is produce a bad claim, which the validator
  and judge then check against evidence.

## Patch cadence

Zero-days become n-days quickly once disclosed, and a sandbox host is a juicy target.

- Host kernel, QEMU, libvirt, Firecracker and the firewall box are updated **before every
  batch of runs**.
- **A host that has ever run a sample never gets an uplink again.** An escape that persisted
  without tripping anything survives stopping the VMs and deleting the samples, and an
  uplink would hand it exactly the outside connection the cage exists to deny. Such a host is
  updated in one of two ways only:
  1. **Through diode IN.** Signed packages are downloaded and checked on the maid PC (or
     another clean machine) and carried in one way. The detonation host installs them. This
     keeps it offline, but it trusts a possibly compromised host to install honestly, so it
     is for routine updates between scheduled reimages.
  2. **Trusted recovery first.** Wipe and reinstall from known-good media
     ([Layer 7](#layer-7-kill-switches-and-assume-breach-response), steps 2 and 3), so the
     machine is clean again, then connect an uplink for updates, then disconnect it before any
     sample comes near. This is the path for security-critical fixes such as a VM-escape
     advisory, since a host that might already be compromised by that very bug cannot be
     trusted to patch itself.
- Subscribe to the security lists for QEMU, KVM (distro advisories), Firecracker, Xen if
  DRAKVUF is used, and CAPE. A critical VM-escape advisory **pauses all detonation** until
  patched.
- Use livepatch (where the distro offers it) for kernel fixes between reboots.
- Guest golden images are patched monthly and re-baselined; an unpatched guest is fine for
  analysis but its age is recorded in `dyn.run`.
- CAPE and its many Python dependencies are pinned and updated deliberately, because the
  sandbox's own supply chain is attack surface too.

## Escape drills: proving the nets work

Before any real malware, and after every change to the setup, run harmless test programs that
behave like an escaping sample and check that each net catches them. A net that has never
been seen to fire is assumed broken.

| Drill (benign test binary or action) | Expected result |
|---|---|
| Guest tries to reach 1.1.1.1, a LAN address and the host's IP on every port | INetSim answers internet attempts; LAN and host attempts are dropped and counted; no packet on the tap |
| Guest looks for shared folders, clipboard, guest agent channels | none exist |
| An allowlisted test process on the host starts `/bin/sh` as the QEMU user (simulating an escape) | K2 fires within a second |
| The host sends one packet out its copper port | monitor box sees it on the tap; K3 opens the relay |
| Kill the heartbeat sender | K3 within about 3 s |
| Unplug the monitor box | relay opens (fail closed) |
| A canary credential file is read | alarm, K2 |
| Results bundle with a zip-bomb-like file, a `..` path, a 3 GiB file, bad JSON | maid's ingester rejects it and logs why |
| Anti-VM checks (an open-source checker such as al-khaser or pafish) | record which checks still see the VM; track that number down over time |
| EICAR test file | flows end to end and shows up as evidence |

## Build order and gates

The cage is built and tested before the animal arrives.

| Phase | Builds | Gate before moving on |
|---|---|---|
| 0 (now) | nothing; maid stays static | this design reviewed |
| 1 | detonation host, firewall box, monitor box, tap, relay, diodes; host hardening; tripwires; K1 to K4 | every escape drill passes, with **no samples at all**, only test programs |
| 2 | Firecracker T1 for benign ELF test programs; maid's `dyn.*` evidence tools and validator rules D1 to D3; ingester with caps | drills pass again; maid cites a dynamic record end to end |
| 3 | CAPE on QEMU/KVM T2, INetSim, golden images, evasion hardening | drills pass; al-khaser score recorded; first **known, old, well-documented** malware samples only |
| 4 | decode-then-dump tasks; static evasion rules; multi-environment reruns | maid recovers a known XOR-encoded payload and cites the chain |
| 5 | T3 bare-metal sacrificial machine with write-protected reimaging; optional DRAKVUF second view | drills adapted for bare metal pass |
| 1S (instead of 1, if no spare machine) | analysis SSD with verified read-only analysis OS; Secure Boot with own keys and TPM-sealed daily disk; exchange partition and raw-tar ingester; pre-flight checks; host tripwires; maid's opt-in token and escape-indicator gate; optional watchdog | the drills that apply to one machine pass, including: pre-flight refuses with the cable plugged in, with Wi-Fi on, and with the daily disk unlocked; a changed daily boot chain makes the TPM refuse the key; maid refuses a flagged sample. Then phases 2 to 4 as above, single-host limits applying |

## Residual risks, stated honestly

These remain even with every layer built. Each one is either accepted, or answered only by
the physical layers.

1. **A chain of zero-days can escape the VM.** A guest-to-host escape in KVM, QEMU or
   Firecracker is not hypothetical (CVE-2026-64561 is one from this year). The design does
   not prevent it; it makes it land on a machine with nothing of value, no route out, and a
   power relay that does not need the host's permission. A fast escape could still run for
   up to about a second before power is cut.
2. **A full host compromise can blind the host's own tripwires.** That is why the tap, the
   heartbeat and the relay live on a separate machine. An attacker who also controls the
   monitor box (a second, different exploit through a link that only carries passive taps
   and a TX-only serial line) defeats this, and we do not claim otherwise.
3. **Firmware persistence.** An attacker with host root may be able to write UEFI or other
   device firmware that survives a disk wipe. Firmware write protection and reflashing reduce
   this, but a determined attacker can persist below the OS. If that is a concern for a
   sample, the honest answer is to throw the machine away, which is why it should be cheap.
4. **Side channels.** CPU side channels (Spectre-class, Rowhammer) can leak or corrupt memory
   across VMs on the same host. Because the host holds nothing else of value and runs one
   sample at a time, what can leak is limited, but it is not zero.
5. **A wrongly built diode.** If a fiber converter quietly transmits in both directions, the
   one-way guarantee is gone. The drills test this, and it should be re-checked whenever
   hardware is touched.
6. **Human error is the most likely failure.** Plugging the detonation host into the home
   router "just for an update", copying a dump to the daily PC and double-clicking it, or
   moving a USB stick between machines bypasses every layer here. The procedure, the labels
   and the rule "no uplink for a host that has run samples, unless reimaged first" exist for this.
7. **Lying traces.** A sample can feed CAPE's in-guest monitor false data. Provenance marks
   and the out-of-guest sources reduce this, but a claim resting on guest data alone can be
   wrong, and the report says so.
8. **Evasion wins sometimes.** Some samples will detect the sandbox anyway or wait longer than
   any run. "Not observed" never means "does not happen", and the report keeps static and
   dynamic findings separate.
9. **maid's own parser is attack surface.** Results are hostile input to maid. Python is memory
   safe, but resource exhaustion and logic bugs are not prevented by memory safety; caps,
   a separate low-privilege process and quarantine reduce this.
10. **The sandbox's own supply chain.** CAPE, INetSim, Zeek, their dependencies and the distro
    packages can be compromised upstream. Pinning, hashes and updates only through the
    controlled window reduce, but do not remove, this.
11. **Legal and ethical.** Possessing and running malware is legal for research in most places,
    but spreading it is not, and some samples carry material that is illegal to hold. The
    no-uplink rule is also what keeps this side safe.
12. **Single-host mode is weaker by design.** When samples run on the daily PC, an escape
    plus a firmware implant can reach Heather's daily OS, and nothing watches from outside.
    The limits are listed in [that section](#what-single-host-mode-cannot-protect-stated-plainly).

## Hardware and cost

Rough figures for used or cheap hardware; prices vary.

| Item | Purpose | Approx. cost (USD) |
|---|---|---|
| Used Intel mini PC or desktop (8th gen or later, VT-x/EPT/VT-d, 32 GB RAM, 512 GB SSD), radios removed | detonation host | 150 to 300 |
| Old PC or small appliance with two NICs, OpenBSD | firewall box | 0 to 100 |
| Raspberry Pi 4 or 5, or an old laptop | monitor box | 50 to 100 |
| Passive 100 Mb/s copper tap | out-of-band traffic | 20 to 40 |
| Two pairs of 100 Mb/s fiber media converters and fiber | data diodes in and out | 40 to 80 |
| USB-to-serial adapter, wire cut on RX | heartbeat line | 10 |
| Normally open relay module and a switched power strip | K3 and K4 | 20 |
| Second cheap x86 machine | T3 bare-metal tier (phase 5) | 100 to 200 |
| *Single-host mode only:* a second SSD for the analysis OS | keeps the analysis OS off the daily disk | 30 to 60 |
| *Single-host mode, optional:* Raspberry Pi Pico and a relay module | heartbeat watchdog that cuts power | 10 to 15 |

The daily PC with the RX 7600 XT keeps doing what it does now: running maid and the model. It
only ever receives results through diode OUT.

## Sources

- QEMU security policy, virtualization vs non-virtualization use cases:
  <https://www.qemu.org/docs/master/system/security.html>
- QEMU `-sandbox` (seccomp) option: <https://www.qemu.org/docs/master/system/invocation.html>
- libvirt sVirt and `qemu.conf` (`seccomp_sandbox`): <https://libvirt.org/drvqemu.html>
- CAPEv2: <https://github.com/kevoreilly/CAPEv2>, guest creation:
  <https://capev2.readthedocs.io/en/latest/installation/guest/creation.html>
- DRAKVUF Sandbox: <https://github.com/CERT-Polska/drakvuf-sandbox>, hardware requirements:
  <https://drakvuf-sandbox.readthedocs.io/en/latest/usage/getting_started.html>
- Firecracker and its jailer: <https://github.com/firecracker-microvm/firecracker>
- INetSim: <https://www.inetsim.org/>
- CVE-2026-64561 "Zapscape" KVM guest-to-host escape:
  <https://thehackernews.com/2026/08/new-zapscape-kvm-flaw-could-let.html>,
  <https://www.phoronix.com/news/Linux-Zapscape-Vulnerability>
- QEMU security notices (example of the steady stream of device-model fixes):
  <https://ubuntu.com/security/notices/USN-8073-1>
- Tetragon: <https://tetragon.io/>; Falco: <https://falco.org/>
- Zeek: <https://zeek.org/>; Suricata: <https://suricata.io/>
- al-khaser (anti-VM and anti-analysis check suite): <https://github.com/ayoubfaouzi/al-khaser>

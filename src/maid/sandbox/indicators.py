"""Static signs that a sample may try to leave a VM or reach below the OS (SANDBOX.md,
"How maid gates this mode"). Any sign sends the sample to T3 (bare metal) in separate-host mode
and to static-only analysis in single-host mode. Unknown counts as dangerous: a packed or
encrypted sample whose code maid cannot see is flagged too.

Rules only, read from the bytes; nothing here runs the sample.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ..binary import Binary, entropy

HYPERVISOR_INSNS = {"vmcall", "vmmcall", "vmlaunch", "vmresume", "vmxon", "vmxoff", "vmptrld", "vmptrst",
                    "vmclear", "vmread", "vmwrite", "vmfunc", "vmrun", "vmload", "vmsave", "vmgexit", "invept",
                    "invvpid", "getsec"}
VMWARE_PORT = 0x5658  # "VX"
VMWARE_MAGIC = 0x564D5868  # "VMXh"
HV_LEAF_BASE = 0x40000000  # the usual VM check reads this leaf; leaves above it are deeper probing
KERNEL_IMPORTS = {"NtLoadDriver", "ZwLoadDriver", "NtSetSystemInformation", "ZwSetSystemInformation",
                  "SetFirmwareEnvironmentVariableA", "SetFirmwareEnvironmentVariableW",
                  "SetFirmwareEnvironmentVariableExA", "SetFirmwareEnvironmentVariableExW",
                  "NtSetSystemEnvironmentValueEx", "init_module", "finit_module", "kexec_load", "kexec_file_load",
                  "iopl", "ioperm", "MmMapIoSpace", "MmGetPhysicalAddress", "IoCreateDevice"}
KERNEL_STRINGS = ("\\device\\physicalmemory", "\\\\.\\physicaldrive", "/dev/mem", "/dev/kmem", "/dev/port",
                  "/dev/kvm", "/dev/vhost", "/sys/firmware/efi/efivars", "\\systemroot\\system32\\drivers\\",
                  "seloaddriverprivilege", "rtcore64", "dbutil_2_3", "gdrv.sys", "iqvw64e", "capcom.sys",
                  "vboxdrv")
PACKED_ENTROPY = 7.2  # bits per byte over an executable section
NATIVE_SUBSYSTEM = 1  # IMAGE_SUBSYSTEM_NATIVE: a kernel driver


@dataclass(frozen=True)
class Indicator:
    kind: str  # hypervisor, backdoor-port, hv-probe, kernel, opaque
    addr: int | None
    detail: str


def _pe_subsystem(data: bytes) -> int | None:
    if not data.startswith(b"MZ") or len(data) < 0x40:
        return None
    off = struct.unpack_from("<I", data, 0x3C)[0]
    if off + 24 + 70 > len(data) or data[off:off + 4] != b"PE\0\0":
        return None
    return struct.unpack_from("<H", data, off + 24 + 68)[0]


def scan(b: Binary, max_hits: int = 64) -> list[Indicator]:
    found: list[Indicator] = []

    def add(kind: str, addr: int | None, detail: str) -> None:
        if len(found) < max_hits:
            found.append(Indicator(kind, addr, detail))

    if _pe_subsystem(b.data) == NATIVE_SUBSYSTEM:
        add("kernel", None, "PE subsystem is NATIVE (a kernel driver)")
    for name in sorted(b.imports):
        if name in KERNEL_IMPORTS:
            add("kernel", None, f"imports {name}")
    for addr, _sec, text in b.strings():
        low = text.lower()
        hit = next((s for s in KERNEL_STRINGS if s in low), None)
        if hit is None and low.endswith(".sys") and len(low) > 4:
            hit = ".sys (a driver file)"
        if hit:
            add("kernel", addr, f"string {text[:60]!r} names {hit!r}")
    for sec, insns in b.sweep().items():
        window: list = []
        for ins in insns:
            m = ins.mnemonic
            if m in HYPERVISOR_INSNS:
                add("hypervisor", ins.addr, f"{ins.text} (hypervisor instruction)")
            elif m == "in" and any(VMWARE_PORT == v or VMWARE_MAGIC == v for p in window for v in p.imms):
                add("backdoor-port", ins.addr, f"{ins.text} after loading the VMware backdoor port or magic")
            elif m == "cpuid":
                leaves = [v for p in window if p.mnemonic == "mov" and p.text.split(",")[0].endswith("eax")
                          for v in p.imms]
                if leaves and HV_LEAF_BASE < leaves[-1] <= HV_LEAF_BASE + 0xFFFF:
                    add("hv-probe", ins.addr, f"cpuid with leaf {leaves[-1]:#x} (beyond the usual VM check)")
            window = (window + [ins])[-4:]
    code = b.exec_sections
    sizes = sum(s.size for s in code if not s.nobits)
    if not code or sizes == 0:
        add("opaque", None, "no executable bytes on disk: the code is unpacked at run time")
    for s in code:
        if s.nobits or s.size < 4096:
            continue
        e = entropy(b.read(s.addr, min(s.size, 1 << 20)))
        if e >= PACKED_ENTROPY:
            add("opaque", s.addr, f"section {s.name} has entropy {e:.2f} bits/byte (packed or encrypted)")
    if b.data.startswith(b"MZ") and len(b.imports) <= 3 and sizes > 0:
        add("opaque", None, f"only {len(b.imports)} imports (typical of a packer stub)")
    return found


def summary(found: list[Indicator]) -> str:
    if not found:
        return "no escape indicators"
    kinds = sorted({i.kind for i in found})
    return f"{len(found)} escape indicator(s): {', '.join(kinds)}"

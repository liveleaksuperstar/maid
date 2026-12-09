"""Checks the host runs before any VM starts; every one fails closed (an unreadable file is a
failure). SANDBOX.md, layer 1 and "Pre-flight checks". `root` lets tests point at a fake /sys and
/proc tree."""

from __future__ import annotations

import os
from dataclasses import dataclass

SECURE_BOOT = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"


@dataclass
class Result:
    name: str
    ok: bool
    detail: str


def _read(root: str, rel: str) -> str | None:
    try:
        with open(os.path.join(root, rel), "rb") as f:
            return f.read(4096).decode("ascii", "replace").strip()
    except OSError:
        return None


def _ls(root: str, rel: str) -> list[str]:
    try:
        return sorted(os.listdir(os.path.join(root, rel)))
    except OSError:
        return []


def physical_nics(root: str) -> list[str]:
    """Interfaces backed by a device (a real NIC), not lo, bridges, taps or veths."""
    return [n for n in _ls(root, "sys/class/net") if os.path.exists(os.path.join(root, "sys/class/net", n, "device"))]


def check_all(root: str = "/", conf: dict | None = None) -> list[Result]:
    conf = conf or {}
    out: list[Result] = []

    def want(name: str, ok: bool, detail: str) -> None:
        out.append(Result(name, ok, detail))

    allowed_nics = set(conf.get("diode_nics", []))  # the diode interfaces may have link; nothing else
    for nic in physical_nics(root):
        if nic in allowed_nics:
            continue
        carrier = _read(root, f"sys/class/net/{nic}/carrier")
        oper = _read(root, f"sys/class/net/{nic}/operstate")
        down = carrier == "0" or (carrier is None and oper in ("down", "notpresent", "lowerlayerdown"))
        want(f"no link on {nic}", down and carrier != "1", f"carrier={carrier} operstate={oper}")
    for rf in _ls(root, "sys/class/rfkill"):
        soft, hard = _read(root, f"sys/class/rfkill/{rf}/soft"), _read(root, f"sys/class/rfkill/{rf}/hard")
        typ = _read(root, f"sys/class/rfkill/{rf}/type")
        want(f"radio {rf} ({typ}) blocked", soft == "1" or hard == "1", f"soft={soft} hard={hard}")
    wl = [n for n in physical_nics(root) if os.path.exists(os.path.join(root, "sys/class/net", n, "wireless"))]
    if wl and not _ls(root, "sys/class/rfkill"):
        want("wireless interfaces blocked", False, f"{wl} present with no rfkill switch to block them")
    for dm in _ls(root, "sys/block"):
        if not dm.startswith("dm-"):
            continue
        uuid = _read(root, f"sys/block/{dm}/dm/uuid") or ""
        if conf.get("daily_luks_uuid") and conf["daily_luks_uuid"].replace("-", "") in uuid.replace("-", ""):
            want("daily disk locked", False, f"{dm} is an open mapping of the daily disk")
    for mod in ("kvm_intel", "kvm_amd"):
        v = _read(root, f"sys/module/{mod}/parameters/nested")
        if v is not None:
            want(f"{mod} nested virtualization off", v in ("N", "0"), f"nested={v}")
    if not any(os.path.exists(os.path.join(root, f"sys/module/{m}")) for m in ("kvm_intel", "kvm_amd")):
        want("KVM module loaded", False, "neither kvm_intel nor kvm_amd")
    ksm = _read(root, "sys/kernel/mm/ksm/run")
    want("KSM off", ksm in ("0", None), f"ksm run={ksm}")
    for rel, need in (("proc/sys/kernel/unprivileged_bpf_disabled", {"1", "2"}),
                      ("proc/sys/kernel/kptr_restrict", {"2"}),
                      ("proc/sys/kernel/dmesg_restrict", {"1"}),
                      ("proc/sys/kernel/yama/ptrace_scope", {"3"}),
                      ("proc/sys/net/ipv4/ip_forward", {"0"}),
                      ("proc/sys/kernel/kexec_load_disabled", {"1"})):
        v = _read(root, rel)
        want(rel.removeprefix("proc/sys/").replace("/", "."), v in need, f"{v!r}, want {sorted(need)}")
    if conf.get("require_secure_boot", True):
        try:
            with open(os.path.join(root, SECURE_BOOT), "rb") as f:
                sb = f.read()
            want("Secure Boot on", len(sb) >= 5 and sb[4] == 1, f"efivar bytes {sb[:5].hex()}")
        except OSError:
            want("Secure Boot on", False, "SecureBoot efivar unreadable")
    if conf.get("require_verity", False):
        cmd = _read(root, "proc/cmdline") or ""
        want("root is dm-verity", "roothash=" in cmd or "usrhash=" in cmd, "no roothash= on the kernel command line")
    known_bad = conf.get("known_escape_versions", {})
    for comp, version in conf.get("versions", {}).items():
        bad = version in known_bad.get(comp, [])
        want(f"{comp} {version} has no known escape", not bad, "on the known-escape list" if bad else "ok")
    if conf.get("mode") == "single-host" and not conf.get("optin_present"):
        want("single-host opt-in token present", False, "no token for this batch")
    return out


def failures(results: list[Result]) -> list[Result]:
    return [r for r in results if not r.ok]

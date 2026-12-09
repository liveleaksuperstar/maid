"""T1 runs: a Firecracker microVM under its jailer (SANDBOX.md, layer 2).

The VM gets the fewest devices Firecracker can boot with: no network interface, no vsock, no
balloon, no MMDS; three block devices (read-only root, the read-only sample, and an empty results
disk the guest writes a raw record stream to, which the host parses as hostile after the VM is
gone). The jailer puts the VMM in a chroot, its own PID namespace, a cgroup with memory, CPU and
PID caps, as an unprivileged uid, and Firecracker applies its own seccomp filters. The API socket
is off (--no-api): the VM is configured from a file and nothing can talk to the VMM while it runs.
"""

from __future__ import annotations

import json
import re

_ID = re.compile(r"^[a-zA-Z0-9-]{1,64}$")
INIT = "/sbin/maid-guest-init"  # in the guest image: mounts nothing writable, runs the sample, writes results


def vm_config(vcpus: int = 2, mem_mib: int = 1024, kernel: str = "vmlinux", rootfs: str = "rootfs.ext4",
              sample_disk: str = "sample.img", results_disk: str = "results.img", run_seconds: int = 300) -> dict:
    if not 1 <= vcpus <= 4 or not 128 <= mem_mib <= 8192:
        raise ValueError("vcpus 1-4, memory 128-8192 MiB")
    for p in (kernel, rootfs, sample_disk, results_disk):
        if "/" in p or p.startswith("."):
            raise ValueError("files are named inside the jail, without a path")
    return {
        "boot-source": {
            "kernel_image_path": kernel,
            # no console: the guest's serial output would be one more channel the host must parse
            "boot_args": f"reboot=k panic=1 pci=off nomodules ro quiet init={INIT} maid.run_seconds={run_seconds}",
        },
        "drives": [
            {"drive_id": "rootfs", "path_on_host": rootfs, "is_root_device": True, "is_read_only": True},
            {"drive_id": "sample", "path_on_host": sample_disk, "is_root_device": False, "is_read_only": True},
            {"drive_id": "results", "path_on_host": results_disk, "is_root_device": False, "is_read_only": False},
        ],
        "machine-config": {"vcpu_count": vcpus, "mem_size_mib": mem_mib, "smt": False},
        "network-interfaces": [],
    }


def jailer_argv(run_id: str, uid: int, gid: int, chroot_base: str = "/srv/maid-jail",
                firecracker: str = "/usr/bin/firecracker", mem_mib: int = 1024, vcpus: int = 2,
                results_cap: int = 512 * 1024 * 1024) -> list[str]:
    if not _ID.match(run_id):
        raise ValueError("run id: letters, digits and dashes")
    if uid < 1000 or gid < 1000:
        raise ValueError("the VMM runs as a dedicated unprivileged user (uid and gid >= 1000)")
    if not chroot_base.startswith("/") or ".." in chroot_base:
        raise ValueError("chroot base must be an absolute path")
    overhead = 128
    return [
        "--id", run_id,
        "--exec-file", firecracker,
        "--uid", str(uid), "--gid", str(gid),
        "--chroot-base-dir", chroot_base,
        "--new-pid-ns",
        "--cgroup-version", "2",
        "--cgroup", f"memory.max={(mem_mib + overhead) * 1024 * 1024}",
        "--cgroup", "memory.swap.max=0",
        "--cgroup", f"cpu.max={vcpus * 100000} 100000",
        "--cgroup", "pids.max=64",
        "--resource-limit", f"fsize={results_cap}",
        "--resource-limit", "no-file=64",
        "--",
        "--config-file", "vm.json",
        "--no-api",
        "--level", "Warning",
    ]


def config_bytes(cfg: dict) -> bytes:
    return json.dumps(cfg, indent=1, sort_keys=True).encode()

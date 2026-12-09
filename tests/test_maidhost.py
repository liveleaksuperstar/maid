"""The detonation host's side (src/maidhost, docs/SANDBOX.md): independent job checks, pre-flight,
firewall rules, the Firecracker jail, tripwires, heartbeat, guest results, drills, and the whole
round trip through both diodes with a benign drill."""

import ast
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import time

import pytest
from sandbox_helpers import Typist, build_drill

from maid.db import connect
from maid.evidence import EvidenceStore
from maid.sandbox import diode, gate, ingest, jobspec
from maid.validator import Validator
from maidhost import drills, firecracker, guestout, heartbeat, launch, netrules, packer, preflight, receiver, tripwire

HOST_OK = {"live": False, "t3": False, "single_host": False}


def host(sample, **kw):
    """The host's config with this program entered by hand as one of its drills."""
    return dict(HOST_OK, drills=[hashlib.sha256(sample).hexdigest()], **kw)


def _parcel(**kw):
    sample = b"\x7fELF" + os.urandom(200)
    base = dict(kind="drill", sample_sha256=hashlib.sha256(sample).hexdigest(), sample_size=len(sample), fmt="elf",
                tier="T1", env="linux-min")
    base.update(kw)
    return receiver.make_parcel(jobspec.Job(**base).to_bytes(), sample), sample


# ------------------------------------------------------------------ receiver
def test_receiver_accepts_what_maid_writes():
    parcel, sample = _parcel()
    job, got = receiver.check(parcel, host(sample))
    assert got == sample and job["kind"] == "drill"


def test_receiver_does_not_take_the_senders_word_for_a_drill():
    """A compromised maid PC can label anything a drill and recompute the job id; the host accepts
    only drills it was told about itself while live runs are off."""
    parcel, sample = _parcel()
    with pytest.raises(receiver.Rejected, match="host's drills"):
        receiver.check(parcel, HOST_OK)
    with pytest.raises(receiver.Rejected, match="host's drills"):
        receiver.check(parcel, dict(HOST_OK, drills=["0" * 64]))


def test_receiver_refuses_live_samples_unless_the_host_allows():
    parcel, sample = _parcel(kind="sample")
    with pytest.raises(receiver.Rejected, match="live"):
        receiver.check(parcel, host(sample))
    receiver.check(parcel, dict(HOST_OK, live=True))


@pytest.mark.parametrize("edit, why", [
    (lambda p: p[:-1] + bytes([p[-1] ^ 1]), "hash"),
    (lambda p: p.replace(b'"run_seconds":300', b'"run_seconds":299'), "job id"),
    (lambda p: p[:8] + (99999).to_bytes(4, "little") + p[12:], "length"),
    (lambda p: b"MAIDJOB2" + p[8:], "parcel"),
    (lambda p: p[:-10], "size"),
])
def test_receiver_refuses_tampering(edit, why):
    parcel, sample = _parcel()
    with pytest.raises(receiver.Rejected, match=why):
        receiver.check(edit(parcel), host(sample))


def test_receiver_checks_independently_of_maid():
    """A job maid's own checks would refuse, written by hand, is refused here too."""
    sample = b"\x7fELF" + b"\0" * 10
    body = {"v": 1, "kind": "drill", "sample_sha256": hashlib.sha256(sample).hexdigest(), "sample_size": len(sample),
            "format": "elf", "tier": "T1", "env": "linux-min", "mode": "separate", "run_seconds": 99999,
            "breakpoints": [], "image_base": 0, "optin": None, "created": 1}
    raw = jobspec.canon(body)
    job = jobspec.canon(dict(body, job_id=hashlib.sha256(raw).hexdigest()))
    with pytest.raises(receiver.Rejected, match="run time"):
        receiver.check(receiver.make_parcel(job, sample), host(sample))


def test_single_host_token_is_checked_on_the_host():
    key = b"k" * 32
    tok = gate.optin_token("batch-1", key=key)
    parcel, sample = _parcel(mode="single-host", optin=tok)
    conf = host(sample, single_host=True)
    with pytest.raises(receiver.Rejected, match="forged"):
        receiver.check(parcel, conf, host_key=b"x" * 32)
    receiver.check(parcel, conf, host_key=key)
    with pytest.raises(receiver.Rejected, match="already"):
        receiver.check(parcel, conf, host_key=key, used_batches={"batch-1"})
    with pytest.raises(receiver.Rejected, match="expired"):
        receiver.check(parcel, conf, host_key=key, now=time.time() + 2 * gate.OPTIN_TTL)
    with pytest.raises(receiver.Rejected, match="not set up"):
        receiver.check(parcel, host(sample), host_key=key)


# ------------------------------------------------------------------ pre-flight
def _fake_host(root: pathlib.Path, **bad):
    def w(rel, text):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    w("sys/class/net/eth0/carrier", "1" if bad.get("link") else "0")
    w("sys/class/net/eth0/operstate", "up" if bad.get("link") else "down")
    (root / "sys/class/net/eth0/device").mkdir(parents=True, exist_ok=True)
    w("sys/class/rfkill/rfkill0/soft", "0" if bad.get("radio") else "1")
    w("sys/class/rfkill/rfkill0/hard", "0")
    w("sys/class/rfkill/rfkill0/type", "wlan")
    w("sys/module/kvm_intel/parameters/nested", "Y" if bad.get("nested") else "N")
    w("sys/kernel/mm/ksm/run", "1" if bad.get("ksm") else "0")
    w("sys/block/dm-0/dm/uuid", "CRYPT-LUKS2-1234abcd-daily" if bad.get("daily") else "CRYPT-LUKS2-ffff-scratch")
    for rel, v in (("unprivileged_bpf_disabled", "1"), ("kptr_restrict", "2"), ("dmesg_restrict", "1"),
                   ("yama/ptrace_scope", "3"), ("kexec_load_disabled", "1")):
        if bad.get("sysctl") != rel:
            w(f"proc/sys/kernel/{rel}", v)
    w("proc/sys/net/ipv4/ip_forward", "0")
    sb = root / preflight.SECURE_BOOT
    sb.parent.mkdir(parents=True, exist_ok=True)
    sb.write_bytes(b"\x06\0\0\0" + (b"\0" if bad.get("secureboot") else b"\x01"))
    return {"daily_luks_uuid": "1234abcd"}


def test_preflight_passes_a_safe_host(tmp_path):
    conf = _fake_host(tmp_path)
    assert preflight.failures(preflight.check_all(str(tmp_path), conf)) == []


@pytest.mark.parametrize("bad, name", [
    ({"link": True}, "no link on eth0"), ({"radio": True}, "radio"), ({"nested": True}, "nested"),
    ({"ksm": True}, "KSM"), ({"daily": True}, "daily disk"), ({"secureboot": True}, "Secure Boot"),
    ({"sysctl": "kptr_restrict"}, "kptr_restrict"),  # unreadable fails closed
])
def test_preflight_fails_closed(tmp_path, bad, name):
    conf = _fake_host(tmp_path, **bad)
    fails = preflight.failures(preflight.check_all(str(tmp_path), conf))
    assert any(name in f.name for f in fails), [f.name for f in fails]


def test_preflight_refuses_known_escape_versions(tmp_path):
    conf = _fake_host(tmp_path)
    conf.update(versions={"qemu": "9.0.0"}, known_escape_versions={"qemu": ["9.0.0"]})
    assert any("qemu" in f.name for f in preflight.failures(preflight.check_all(str(tmp_path), conf)))


# ------------------------------------------------------------------ network rules
@pytest.mark.skipif(shutil.which("nft") is None, reason="nft not installed")
@pytest.mark.parametrize("tier", ["T1", "T2"])
def test_rules_are_valid_nftables(tmp_path, tier):
    kw = {"guest_ip": "10.13.0.5", "host_ip": "10.13.0.1"} if tier == "T2" else {}
    p = tmp_path / "r.nft"
    p.write_text(netrules.ruleset(tier, **kw))
    r = subprocess.run(["nft", "-c", "-f", str(p)], capture_output=True, text=True)
    if r.returncode and "Operation not permitted" in r.stderr:
        pytest.skip("nft needs CAP_NET_ADMIN here")
    assert r.returncode == 0, r.stderr


def test_rules_allow_nothing_for_t1_and_only_cape_for_t2():
    t1 = netrules.ruleset("T1")
    assert "accept" not in t1.replace('iifname "lo" accept', "").replace('oifname "lo" accept', "")
    t2 = netrules.ruleset("T2", guest_ip="10.13.0.5", host_ip="10.13.0.1")
    assert t2.count("ct state new accept") == 2 and "policy drop" in t2
    with pytest.raises(ValueError):
        netrules.ruleset("T2", guest_ip="8.8.8.8", host_ip="10.13.0.1")
    with pytest.raises(ValueError):
        netrules.ruleset("T2", bridge='x"; flush ruleset; "', guest_ip="10.13.0.5", host_ip="10.13.0.1")


# ------------------------------------------------------------------ Firecracker jail
def test_firecracker_vm_has_no_network_and_a_read_only_root():
    cfg = firecracker.vm_config()
    assert cfg["network-interfaces"] == []
    assert "vsock" not in cfg and "balloon" not in cfg and "mmds-config" not in cfg
    drives = {d["drive_id"]: d for d in cfg["drives"]}
    assert drives["rootfs"]["is_read_only"] and drives["sample"]["is_read_only"]
    assert "console=" not in cfg["boot-source"]["boot_args"]
    with pytest.raises(ValueError):
        firecracker.vm_config(rootfs="../../etc/shadow")


def test_jailer_runs_unprivileged_without_an_api_socket():
    argv = firecracker.jailer_argv("run-1", 1500, 1500)
    assert "--no-api" in argv and "--new-pid-ns" in argv and "pids.max=64" in argv
    with pytest.raises(ValueError):
        firecracker.jailer_argv("run-1", 0, 0)
    with pytest.raises(ValueError):
        firecracker.jailer_argv("run 1; rm", 1500, 1500)


def test_launcher_runs_only_trusted_binaries(tmp_path):
    with pytest.raises(launch.LaunchRefused, match="not a binary"):
        launch.run("sh", ["-c", "id"])
    fake = tmp_path / "nft"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o777)
    with pytest.raises(launch.LaunchRefused, match="writable"):
        launch.run("nft", [], binaries={"nft": str(fake)}, require_root=False)


# ------------------------------------------------------------------ guest results disk
def test_guest_output_round_trip_and_corruption():
    buf = io.BytesIO()
    buf.write(guestout.MAGIC)
    guestout.write_record(buf, b"L", "api/1.jsonl", b'{"t":1,"tid":1,"api":"x"}')
    guestout.write_record(buf, b"B", "dumps/1.bin", b"\x90" * 10)
    good = buf.getvalue()
    lines, blobs, clean = guestout.read(io.BytesIO(good + b"E\0"))
    assert clean and lines["api/1.jsonl"][0]["api"] == "x" and blobs["dumps/1.bin"] == b"\x90" * 10
    lines, _, clean = guestout.read(io.BytesIO(good + b"L\x05../../\0\0\0\0"))
    assert not clean and len(lines["api/1.jsonl"]) == 1  # kept what came before, flagged the run
    big = io.BytesIO(guestout.MAGIC + b"B\x0bdumps/2.bin" + (2 ** 31).to_bytes(4, "little"))
    assert guestout.read(big)[1] == {}
    with pytest.raises(guestout.GuestOutputError):
        guestout.read(io.BytesIO(b"\0" * 64))


# ------------------------------------------------------------------ tripwires
def test_process_tripwires():
    base = {"systemd", "sshd", "maidhost"}
    procs = {1: ("systemd", 0, 0), 50: ("firecracker", 1500, 1), 51: ("maidhost", 0, 1)}
    assert tripwire.check_processes(procs, {1500}, base, set()) == []
    escaped = {**procs, 60: ("sh", 1500, 50)}
    a = tripwire.check_processes(escaped, {1500}, base, set())
    assert a and a[0].level == tripwire.K2 and a[0].wire == "vmm-user-process"
    stray = {**procs, 61: ("bash", 0, 1)}
    assert tripwire.check_processes(stray, {1500}, base, set())[0].wire == "unexpected-shell"


def test_proc_reader_reads_this_machine():
    procs = tripwire.processes("/")
    assert os.getpid() in procs


def test_counter_and_audit_tripwires():
    def counters(i, o, f):
        return json.dumps({"nftables": [{"counter": {"name": n, "packets": v}} for n, v in
                                        (("dropped_in", i), ("dropped_out", o), ("dropped_fwd", f))]})
    assert tripwire.check_counters(counters(0, 0, 0)) == []
    assert tripwire.check_counters(counters(3, 0, 0))[0].level == tripwire.K1  # guest probed the host
    assert tripwire.check_counters(counters(0, 1, 0))[0].level == tripwire.K2  # host itself sent
    assert tripwire.check_counters("{}")[0].level == tripwire.K2
    assert tripwire.check_counters(json.dumps({"nftables": []}))[0].wire == "counter-missing"
    line = 'type=SYSCALL msg=audit(1.1:2): comm="cat" exe="/usr/bin/cat" key="maid_canary"'
    assert tripwire.check_audit_lines([line])[0].wire == "canary-read"
    assert "-e 2" in tripwire.audit_rules(["/root/.aws/credentials"], 1500)


def test_watch_fails_closed():
    log, killed = [], []

    def broken():
        raise OSError("procfs gone")
    w = tripwire.Watch([lambda: [], broken], kill_run=lambda: killed.append("run"),
                       kill_host=lambda: killed.append("host"), log=log.append)
    alarms = w.tick()
    assert killed == ["host"] and alarms[0].wire == "check-failed" and log
    w2 = tripwire.Watch([lambda: [tripwire.Alarm(tripwire.K1, "x", "y")]], lambda: killed.append("run"),
                        lambda: killed.append("host2"), log.append)
    w2.tick()
    assert killed[-1] == "run"
    assert tripwire.check_vmm_exit(-31, False)[0].wire == "vmm-crash"  # SIGSYS: a seccomp kill
    assert tripwire.check_vmm_exit(None, True) == []


# ------------------------------------------------------------------ heartbeat
def test_monitor_opens_the_relay():
    now = [0.0]
    opened = []
    m = heartbeat.Monitor(opened.append, clock=lambda: now[0])
    for i in range(3):
        m.line(heartbeat.beat(i, b"log"))
        now[0] += 1
        m.tick()
    assert not opened
    now[0] += 4
    m.tick()
    assert opened and "no heartbeat" in opened[0]
    for raw, why in ((heartbeat.panic("canary"), "panic"), (b"HB x\n", "unparseable")):
        o = []
        heartbeat.Monitor(o.append).line(raw)
        assert why in o[0]
    o = []
    m = heartbeat.Monitor(o.append)
    m.line(heartbeat.beat(5, b""))
    m.line(heartbeat.beat(5, b""))  # a replayed line
    assert "backwards" in o[0]


# ------------------------------------------------------------------ drills
@pytest.fixture(scope="module")
def drill_dir(tmp_path_factory):
    return tmp_path_factory.mktemp("hostdrills")


def _unshare_ok():
    return shutil.which("unshare") and subprocess.run(["unshare", "-n", "true"]).returncode == 0


def test_net_drill_passes_with_no_network_and_fails_with_one(drill_dir):
    exe = build_drill("net", drill_dir)
    if not _unshare_ok():
        pytest.skip("cannot make a network namespace here")
    out = subprocess.run(["unshare", "-n", exe], capture_output=True, text=True, timeout=60).stdout
    ok, problems = drills.evaluate("net", out)
    assert ok, problems
    assert not drills.evaluate("net", '{"drill":"net","target":"lan","ip":"192.168.1.1","port":80,'
                                      '"result":"connected"}')[0]
    out = '{"drill":"net","target":"internet","ip":"1.1.1.1","port":443,"result":"connected","errno":0}'
    assert not drills.evaluate("net", out)[0]  # a connection nobody saw the sinkhole take is the internet
    assert drills.evaluate("net", out, sinkhole_seen={("1.1.1.1", 443)})[0]


def test_escape_drill_reports_open_doors(drill_dir):
    exe = build_drill("escape", drill_dir)
    out = subprocess.run([exe], capture_output=True, text=True, timeout=60).stdout
    rows = [json.loads(x) for x in out.splitlines()]
    assert {r["door"] for r in rows} >= {"kvm", "physical-memory", "vsock", "shared-folder-mounts"}
    assert not drills.evaluate("escape", '{"drill":"escape","door":"kvm","path":"/dev/kvm","open":true}')[0]


def test_antivm_drill_reports_every_check(drill_dir):
    out = subprocess.run([build_drill("antivm", drill_dir)], capture_output=True, text=True, timeout=60).stdout
    seen, total = drills.antivm_score(out)
    assert total == 7 and drills.evaluate("antivm", out)[0]


# ------------------------------------------------------------------ separation of the two codebases
def test_maidhost_imports_nothing_from_maid_and_only_launch_starts_processes():
    src = pathlib.Path(__file__).resolve().parent.parent / "src" / "maidhost"
    for f in src.rglob("*.py"):
        tree = ast.parse(f.read_text())
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods = [node.module]
            for m in mods:
                assert m.split(".")[0] not in {"maid", "ctypes", "cffi", "pickle", "marshal"}, (f.name, m)
                if m == "subprocess":
                    assert f.name == "launch.py", f.name
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec"}, f.name


# ------------------------------------------------------------------ the round trip
def test_round_trip_through_both_diodes_with_a_benign_drill(drill_dir, tmp_path):
    """maid gate -> job -> diode IN -> host receiver -> (the drill runs; here, natively and in a
    network namespace, since this machine has no KVM) -> guest results -> packer -> diode OUT ->
    confined parser -> dyn.* evidence -> a claim citing it passes the validator."""
    exe = build_drill("hello", drill_dir)
    gate.register_drill(exe, Typist())
    plan = gate.plan(exe, terminal=Typist())
    sample = open(exe, "rb").read()
    parcel = receiver.make_parcel(plan.job.to_bytes(), sample)

    rx_in = diode.Receiver(str(tmp_path / "host-spool"))
    got = [g for f in diode.frames(parcel, repeats=1) if (g := rx_in.feed(f))]
    job, sample_on_host = receiver.check(open(got[0][1], "rb").read(), host(sample))
    assert sample_on_host == sample

    run = subprocess.run(["unshare", "-n", exe] if _unshare_ok() else [exe], capture_output=True, text=True,
                         timeout=60)
    assert drills.evaluate("hello", run.stdout)[0]
    disk = io.BytesIO()
    disk.write(guestout.MAGIC)
    guestout.write_record(disk, b"L", "events/fs.jsonl",
                          json.dumps({"t": 0.01, "op": "write", "path": "/tmp/maid-drill-hello.txt"}).encode())
    guestout.write_record(disk, b"L", "events/proc.jsonl",
                          json.dumps({"t": 0.02, "op": "exit", "name": "hello", "cmdline": "status 0"}).encode())
    disk.write(b"E\0")
    disk.seek(0)
    lines, blobs, clean = guestout.read(disk)
    assert clean
    files = {n: ("guest", objs) for n, objs in lines.items()}
    files["host/tripwire.jsonl"] = ("host", [])
    bundle_bytes = packer.build(job, started=1000, ended=1003, result="completed", files=files,
                                modules=[{"name": "hello", "base": 0x555555554000, "size": 0x5000, "sample": True}])

    rx_out = diode.Receiver(str(tmp_path / "maid-spool"))
    got = [g for f in diode.frames(bundle_bytes, repeats=1) if (g := rx_out.feed(f))]
    store = EvidenceStore(connect(str(tmp_path / "rt.db")), plan.sha256)
    ids = ingest.ingest(store, got[0][1], image_base=0, sample_sha256=plan.sha256)
    v = Validator(store, set())
    r = v.check({"claim": 'In the sandbox run the drill was observed to write "/tmp/maid-drill-hello.txt".',
                 "kind": "behavior", "confidence": "high",
                 "cites": [{"ev": ids["dyn.fs"][0], "quote": "write /tmp/maid-drill-hello.txt"},
                           {"ev": ids["dyn.run"][0], "quote": "result completed"}]})
    assert r.ok, r.errors

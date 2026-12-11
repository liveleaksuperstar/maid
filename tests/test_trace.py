"""The risky-or-unknown switch and run-and-trace checks (risk.py, trace.py, tracecheck.py, docs/TRACE.md).

The switch is on by default and nothing runs then; turning it off runs only a file the user trusted on
the terminal, never one with a malware signal; a run is confined (no network) and bounded (timeout);
the trace checks refute only what a run contradicts."""

import json
import os
import re
import shutil
import subprocess
import time
from collections import Counter

import pytest

from maid import authority, procs, risk, trace
from maid.authority import Refused, Terminal
from maid.binary import open_binary
from maid.trace import FuncTrace, Trace
from maid.tracecheck import Combined, TraceChecker

HERE = os.path.dirname(__file__)
ROOT = os.path.dirname(HERE)
COMBO = os.path.join(ROOT, "bench", "accuracy", "combo.strip")


class User(Terminal):
    def __init__(self, answer=None):
        self.answer = answer

    def ask(self, prompt):
        return self.answer if self.answer is not None else re.search(r"Type (\d{6})", prompt)[1]


@pytest.fixture(autouse=True)
def _pool(tmp_path, monkeypatch):
    monkeypatch.setenv("MAID_MALWARE_POOL", str(tmp_path / "pool"))
    monkeypatch.delenv("MAID_MALWARE_HASHES", raising=False)


@pytest.fixture
def no_launch(monkeypatch):
    """Fail the test if anything tries to start the traced program."""
    def boom(*a, **k):
        raise AssertionError("a program was started")
    monkeypatch.setattr(procs, "run_trace", boom)


SRC = r"""
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
__attribute__((noinline)) int square(int x) { return x * x; }
__attribute__((noinline)) int sign(int x) { return x < 0 ? -1 : x > 0; }
__attribute__((noinline)) int phone(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(4444);
    inet_pton(AF_INET, "10.9.8.7", &a.sin_addr);
    int r = connect(fd, (struct sockaddr *)&a, sizeof a);
    close(fd);
    return r;
}
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "sleep") == 0) { sleep(100); return 9; }
    FILE *f = fopen("note.txt", "w");
    if (f) { fputs("hi\n", f); fclose(f); }
    printf("%d %d %d\n", square(argc + 4), sign(argc - 3), phone());
    return 0;
}
"""


@pytest.fixture(scope="module")
def prog(tmp_path_factory):
    """(stripped program path, {function name: address}) of SRC."""
    cc = os.environ.get("MAID_TEST_CC", "gcc")
    if not shutil.which(cc) or not shutil.which("nm"):
        pytest.skip("no C compiler")
    d = tmp_path_factory.mktemp("traced")
    (d / "p.c").write_text(SRC)
    full, strip = str(d / "p.full"), str(d / "prog")
    subprocess.run([cc, "-O1", "-fno-inline", "-o", full, str(d / "p.c")], check=True)
    shutil.copy(full, strip)
    subprocess.run(["strip", strip], check=True)
    syms = {}
    for line in subprocess.run(["nm", full], capture_output=True, text=True).stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in ("square", "sign", "phone", "main"):
            syms[parts[2]] = int(parts[0], 16)
    return strip, syms


def can_trace() -> str | None:
    if not (shutil.which("gdb") and shutil.which("unshare")):
        return "gdb and unshare are needed"
    r = subprocess.run(["unshare", *procs.CONFINE, "true"], capture_output=True)
    return None if r.returncode == 0 else "this host refuses the namespaces"


# ------------------------------------------------------------------ the switch
def test_the_switch_is_on_by_default_and_nothing_runs(prog, no_launch):
    b = open_binary(prog[0])
    d = risk.decide(b)
    assert d.risky and not d.run and "risky or unknown" in d.why
    status, t = trace.decide_and_trace(b)  # the default path of maid run and maid_dissect
    assert t is None and status["risky"] is True
    with pytest.raises(trace.NotAllowed):
        trace.run(b, [trace.Run()], d)


def test_switch_off_without_trust_does_not_run(prog, no_launch):
    b = open_binary(prog[0])
    d = risk.decide(b, risky=False)
    assert not d.run and "maid trust add" in d.why
    status, t = trace.decide_and_trace(b, risky=False)
    assert t is None and status["risky"] is False


def test_trust_needs_the_code_typed_on_the_terminal(prog):
    b = open_binary(prog[0])
    with pytest.raises(Refused):
        risk.trust(b, User(answer="000000"))
    with pytest.raises(Refused):
        risk.trust(b, authority.NoTerminal())
    assert risk.trusted(b.sha256) is None
    rec = risk.trust(b, User())
    assert rec["sha256"] == b.sha256 and risk.trusted(b.sha256)
    assert risk.untrust(b.sha256[:12]) == 1 and risk.trusted(b.sha256) is None


def test_trust_is_not_a_grant():
    with pytest.raises(ValueError):
        authority.grant("trust-target", User(), for_="x")


def test_an_edited_trust_record_does_not_count(prog):
    b = open_binary(prog[0])
    risk.trust(b, User())
    path = authority.state_path("trusted.json")
    recs = json.load(open(path))
    recs[0]["body"]["sha256"] = "0" * 64  # point the record at another file without the user's key
    json.dump(recs, open(path, "w"))
    assert risk.trusted(b.sha256) is None and risk.trusted("0" * 64) is None


def test_a_rebuilt_file_is_not_trusted(prog, tmp_path):
    b = open_binary(prog[0])
    risk.trust(b, User())
    other = tmp_path / "prog2"
    other.write_bytes(open(prog[0], "rb").read() + b"\0")
    assert not risk.decide(open_binary(str(other)), risky=False).run


@pytest.mark.parametrize("how", ["pool", "hashlist", "name", "pool-name"])
def test_malware_signals_win_over_trust(prog, tmp_path, monkeypatch, how, no_launch):
    b = open_binary(prog[0])
    risk.trust(b, User())
    path = prog[0]
    if how == "pool":
        pool = tmp_path / "pool"
        pool.mkdir()
        path = str(pool / "prog")
        shutil.copy(prog[0], path)
    elif how == "hashlist":
        lst = tmp_path / "bad.txt"
        lst.write_text(f"{b.sha256}  some-family\n")
        monkeypatch.setenv("MAID_MALWARE_HASHES", str(lst))
    elif how == "name":
        path = str(tmp_path / f"{b.sha256}.bin")
        shutil.copy(prog[0], path)
    else:
        (tmp_path / "pool").mkdir()
        (tmp_path / "pool" / f"{b.sha256}.zip").write_bytes(b"PK")
    d = risk.decide(open_binary(path), risky=False)
    assert not d.run and d.blocks
    with pytest.raises(Refused):
        risk.trust(open_binary(path), User())


def test_anti_analysis_code_is_never_run(no_launch):
    b = open_binary(COMBO)  # holds the anti.c fixture: cpuid, rdtsc pairs, ptrace(TRACEME), sleep(600)
    blocks = risk.deny_reasons(b)
    assert any("anti-analysis" in x for x in blocks)
    with pytest.raises(Refused):
        risk.trust(b, User())


def test_a_sample_read_from_memory_is_never_run(prog, no_launch):
    from maid.binary import Binary
    b = Binary(None, data=open(prog[0], "rb").read())
    assert any("not a file on disk" in x for x in risk.deny_reasons(b))


def test_run_needs_a_decision_for_this_file(prog, no_launch):
    b = open_binary(prog[0])
    with pytest.raises(trace.NotAllowed):
        trace.run(b, [trace.Run()], risk.Decision(True, "x", "f" * 64, False))
    with pytest.raises(trace.NotAllowed):
        trace.run(b, [trace.Run()], {"run": True})


def test_run_plans_are_checked(tmp_path):
    p = tmp_path / "runs.json"
    p.write_text(json.dumps([{"args": ["a"], "files": {"../x": "no"}}]))
    with pytest.raises(ValueError):
        trace.load_runs(str(p))
    p.write_text(json.dumps([{"args": "not a list"}]))
    with pytest.raises(ValueError):
        trace.load_runs(str(p))
    assert trace.load_runs(None)[0].args == []


def test_procs_refuses_anything_but_gdb_on_maids_script(tmp_path):
    for argv in (("/bin/sh", "/usr/bin/gdb"), ("/usr/bin/unshare", "/bin/sh")):
        with pytest.raises(ValueError):
            procs.run_trace(argv[0], argv[1], "/x/gdbtrace.py", str(tmp_path / "p"), [], str(tmp_path / "s"),
                            str(tmp_path), None, 1, 1 << 30)


# ------------------------------------------------------------------ the checks, on a recorded trace
def _combo_trace():
    t = Trace()
    t.funcs[0x135f] = FuncTrace(calls=2, returns=Counter({7: 1, 0: 1}), args=[((5, 0, 0, 0, 0, 0), 7)],
                                calls_out={("sub_1290", 0x1368), ("exit", 0x136a)}, effects={"output"})
    t.funcs[0x1290] = FuncTrace(calls=1, returns=Counter({1: 1}), args=[((0, 0, 0, 0, 0, 0), 1)])
    return TraceChecker(open_binary(COMBO), t)


def _r(ck, text, lo=0x135f):
    return ck.check({"claim": text}, {"kind": "func", "lo": lo})


def test_trace_refutes_a_return_value_the_run_contradicts():
    ck = _combo_trace()
    assert _r(ck, "sub_135f returns 0 or 1.").result == "refuted"
    assert _r(ck, "sub_135f returns 0 if the check fails.").result == "unknown"  # conditional: not checked
    assert _r(ck, "sub_1290 returns a boolean.", 0x1290).result == "unknown"  # held, but a run never proves it
    # a relative clause is about the function it follows: the run saw sub_1290 return 1
    assert _r(ck, "sub_135f calls sub_1290, which returns 0.").result == "refuted"
    assert _r(ck, "sub_135f calls sub_1290 and checks whether it returns 0.").result == "unknown"


def test_trace_checks_given_input_claims():
    ck = _combo_trace()
    assert _r(ck, "sub_135f(5) returns 7").result == "proved"
    assert _r(ck, "sub_135f(5) returns 8").result == "refuted"
    assert _r(ck, "sub_135f(6) returns 8").result == "unknown"  # never called with 6


def test_trace_checks_calls_by_their_call_instruction():
    ck = _combo_trace()
    res = _r(ck, "sub_135f calls sub_1290.")
    assert res.result == "proved" and res.by == "trace" and 0x1363 in res.facts[0].addrs
    assert _r(ck, "sub_135f does not call sub_1290.").result == "refuted"
    assert _r(ck, "sub_135f never returns.").result == "refuted"
    # exit's recorded return address 0x136a follows no call instruction: not counted as sub_135f's call
    assert _r(ck, "sub_135f does not call exit.").result == "unknown"


def test_combined_lets_either_checker_strike_and_says_which():
    class Sym:
        def check(self, claim, task):
            from maid.claimcheck import Check
            return Check("unknown", [])
    res = Combined(Sym(), _combo_trace()).check({"claim": "sub_135f(5) returns 8"}, {"kind": "func", "lo": 0x135f})
    assert res.result == "refuted" and res.by == "trace"


def test_review_strikes_a_trace_refuted_claim_with_its_reason():
    from maid.db import connect
    from maid.evidence import EvidenceStore
    from maid.verify import symbolic
    con = connect(":memory:")
    store = EvidenceStore(con, "x")
    claim = {"claim": "sub_135f(5) returns 8", "kind": "behavior", "cites": []}
    kept, refuted = symbolic({"id": 1, "kind": "func", "lo": 0x135f}, [claim], set(), store,
                             Combined(None, _combo_trace()))
    assert not kept and refuted[0]["check"]["by"] == "trace"
    assert "a run of the program" in refuted[0]["judge_reason"]
    assert store.get(refuted[0]["check"]["ev"])["tool"] == "trace.check"


def test_the_report_says_whether_the_program_ran():
    from maid.db import connect, set_meta
    from maid.report import _dynamic
    con = connect(":memory:")
    set_meta(con, "risk", json.dumps({"risky": True, "run": False}))
    assert "never run" in _dynamic(con)
    set_meta(con, "risk", json.dumps({"risky": False, "run": True, "traced": {"runs": 2, "complete": 2,
                                                                              "functions_called": 9}}))
    assert "confined" in _dynamic(con)


# ------------------------------------------------------------------ a real confined run
def test_a_trusted_program_runs_confined_and_its_trace_checks_claims(prog):
    why = can_trace()
    if why:
        pytest.skip(why)
    path, syms = prog
    b = open_binary(path)
    risk.trust(b, User())
    status, t = trace.decide_and_trace(b, risky=False, runs=[trace.Run()])
    assert t is not None and status["traced"]["complete"] == 1, (status, t and t.runs)
    sq, sg, ph = (f"sub_{syms[n]:x}" for n in ("square", "sign", "phone"))
    assert t.funcs[syms["square"]].returns == Counter({25: 1})
    # no network: the connect was made, and failed
    conn = [e for e in t.effects if e["tag"] == "net-connect"]
    assert conn and conn[0]["detail"] == "10.9.8.7:4444" and conn[0]["result"] < 0
    # the file it wrote went to its own temporary folder, gone after the run
    assert any(e["tag"] == "file-write" and e["detail"] == "note.txt" for e in t.effects)
    assert not os.path.exists(os.path.join(os.path.dirname(path), "note.txt"))
    ck = TraceChecker(b, t)

    def res(text, name):
        return ck.check({"claim": text}, {"kind": "func", "lo": syms[name]}).result
    assert res(f"{sq}(5) returns 25", "square") == "proved"
    assert res(f"{sq}(5) returns 24", "square") == "refuted"
    assert res(f"{sg} returns 0 or 1.", "sign") == "refuted"
    assert res(f"{ph} does not use the network.", "phone") == "refuted"
    assert res(f"{ph} connects to 10.9.8.7.", "phone") == "proved"
    assert res(f"{ph} connects to 10.1.1.1.", "phone") == "unknown"


def test_a_run_is_stopped_at_its_timeout(prog):
    why = can_trace()
    if why:
        pytest.skip(why)
    b = open_binary(prog[0])
    risk.trust(b, User())
    start = time.time()
    t = trace.run(b, [trace.Run(["sleep"])], risk.decide(b, risky=False), timeout=3)
    assert time.time() - start < 15
    assert not t.runs[0]["complete"] and "timed out" in t.runs[0]["why"]
    left = subprocess.run(["pgrep", "-f", "maid-trace-"], capture_output=True, text=True).stdout.split()
    assert not left

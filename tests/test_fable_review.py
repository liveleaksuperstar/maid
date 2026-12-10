"""Fixes from the second independent review (docs/DECISIONS.md, "Second review fixes"). Each test is
the review's probe for one item, turned into an assertion."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest
import requests

from conftest import CC, HERE
from maid import llm
from maid.binary import Binary
from maid.claimcheck import Checker, sleep_matches
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.inventory import inventory
from maid.tools import Tools
from maid.validator import Validator
from maid.verify import combine, review


@pytest.fixture(scope="module")
def probe_bin(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    out = str(tmp_path_factory.mktemp("probe") / "probe")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", out, os.path.join(HERE, "fixtures", "review_probe.c")],
                   check=True)
    return out


@pytest.fixture(scope="module")
def probe(probe_bin):
    b = Binary(probe_bin)
    con = connect(":memory:")
    store = EvidenceStore(con, b.sha256)
    tools = Tools(b, store)
    funcs = {i.name: i for i in inventory(b) if i.kind == "func"}
    return b, store, tools, Validator(store, b.known_names()), funcs


def _disasm(tools, f):
    return tools.call("disasm.range", {"start": hex(f.lo), "end": hex(f.hi)})[0]


def _lines(store, ev):
    return [ln for ln in store.get(ev)["text"].splitlines() if ln.startswith("0x")]


# ---------------------------------------------------------------- A2: the judge fails closed

class _Resp:
    is_redirect = False

    def __init__(self, status=200, content=None, finish="stop"):
        self.status_code, self.content, self.finish = status, content, finish

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} Bad Request: the request exceeds the available context size")

    def json(self):
        return {"choices": [{"finish_reason": self.finish, "message": {"content": self.content}}]}


def _judge_with(reply):
    m = llm.OpenAICompatModel("http://127.0.0.1:9/v1")
    m._n_ctx = None  # no server to ask for its context
    sent = []

    def post(url, json=None, **k):
        sent.append(json)
        return reply
    m.session.post = post
    return m, sent


@pytest.mark.parametrize("reply", [_Resp(400), _Resp(200, "I think the claim is fine."),
                                   _Resp(200, '{"verdicts": [', finish="length"),
                                   _Resp(200, '{"verdicts": []}')], ids=["http-400", "prose", "cut-off", "schema"])
def test_judge_without_a_verdict_never_approves_an_unmarked_claim(probe, reply):
    b, store, tools, V, funcs = probe
    f = funcs["tally"]
    ev = _disasm(tools, f)
    line = _lines(store, ev)[1]
    claim = {"claim": "tally adds up the integers of an array.", "kind": "behavior", "confidence": "high",
             "cites": [{"ev": ev, "addr": line.split(":")[0], "quote": line.split(":", 1)[1].split(";")[0].strip()}]}
    task = {"id": 7, "kind": "func", "lo": f.lo, "hi": f.hi, "attempts": 1, "payload": {}}
    thread = [{"kind": "evidence", "body": {"attempt": 1, "ev": [ev]}},
              {"kind": "claim", "body": {"attempt": 1, "claim": claim, "by": "model"}}]
    m, sent = _judge_with(reply)
    ok, reasons, kept, disputed = review(task, thread, store, V, m, "interpretive", None)
    assert all(c.get("judge") == "unjudged" and c["judge_reason"].startswith("no verdict") for c in kept)
    assert len(sent) >= 2  # asked again (with less evidence) before giving up
    from maid.status import of_task
    assert of_task({"state": "done", "claims": kept}) == "accounted for"


def test_judge_evidence_is_sized_from_the_server_context():
    m = llm.OpenAICompatModel("http://127.0.0.1:9/v1")
    m._n_ctx = 8192
    assert m.judge_chars(48 + 150 * 4, 400) < 16000
    m._n_ctx = 65536
    assert m.judge_chars(48, 100) == llm.JUDGE_EVIDENCE_CHARS
    m._n_ctx = 512
    assert m.judge_chars(48, 100) == llm.MIN_JUDGE_CHARS


def test_votes_no_answer_never_turns_a_dispute_into_support():
    assert combine(False, None) is False and combine(None, False) is False
    assert combine(None, None) is None
    assert combine(True, False) is True and combine(None, True) is True


# ---------------------------------------------------------------- A5: sleep units

def test_sleep_units_are_converted_not_matched_bare(probe):
    b, *_, funcs = probe
    ck = Checker(b)

    def res(name, text):
        g = funcs[name]
        return ck.check({"claim": text}, {"id": 1, "kind": "func", "lo": g.lo, "hi": g.hi,
                                          "payload": {"name": name}}).result
    assert res("nap", "nap sleeps for 5 seconds.") == "refuted"
    assert res("nap", "nap sleeps for 5 ms.") == "refuted"
    assert res("nap", "nap sleeps for 5 microseconds.") == "proved"
    assert res("doze", "doze sleeps for 5 seconds.") == "proved"
    assert res("doze", "doze sleeps for 5 ms.") == "refuted"
    assert res("doze", "doze sleeps for 5000 milliseconds.") == "proved"


@pytest.mark.parametrize("n,unit,arg,per,want", [
    (5, "seconds", 5, 1_000_000, False), (5, "us", 5, 1_000_000, True), (5, "", 5, 1_000_000, True),
    (5, "seconds", 5, 1000, False), (5, "ms", 5, 1000, True), (5, "seconds", 5000, 1000, True),
    (2, "minutes", 120, 1, True), (2, "minutes", 2, 1, False), (1, "hour", 3600000, 1000, True),
    (5, "s", 5, 1, True), (500, "milliseconds", 500000, 1_000_000, True)])
def test_sleep_matches_each_callee_and_unit(n, unit, arg, per, want):
    # sleep counts seconds, usleep microseconds, Sleep/SleepEx milliseconds
    assert sleep_matches(n, unit, arg, per) is want


# ---------------------------------------------------------------- R1, R2: recovery

def test_a_review_that_keeps_raising_blocks_its_task(probe_bin, tmp_path, monkeypatch):
    import maid.worker as W
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    from maid.report import collect, markdown
    real = W.review

    def bad(task, *a, **k):
        if task["kind"] == "strings":
            raise ValueError("bug in review for this task")
        return real(task, *a, **k)
    monkeypatch.setattr(W, "review", bad)
    db = str(tmp_path / "m.db")
    res = Coordinator(db, Binary(probe_bin), HeuristicModel(), lease=2.0, timeout=60, log=lambda *a: None).run()
    assert res.status == "stalled"
    con = connect(db)
    row = con.execute("SELECT id, state FROM tasks WHERE kind='strings'").fetchone()
    assert row["state"] == "blocked"
    errors = con.execute("SELECT COUNT(*) FROM thread WHERE task_id=? AND kind='error'", (row["id"],)).fetchone()[0]
    assert errors == W.REVIEW_FAILURES
    md = markdown(collect(con))
    assert "review failed 2 times" in md and "bug in review for this task" in md


def test_dead_verifiers_are_restarted_then_the_run_stops_stalled(probe_bin, tmp_path, monkeypatch):
    import sqlite3
    import time
    from maid.board import Board
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel

    def bad(self, reviewer, lease):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(Board, "claim_review", bad)
    db = str(tmp_path / "m.db")
    logs = []
    c = Coordinator(db, Binary(probe_bin), HeuristicModel(), lease=2.0, timeout=120, log=logs.append)
    t = time.time()
    res = c.run()
    assert res.status == "stalled" and time.time() - t < 60
    assert "no verify worker is alive" in c.stall_reason and "database is locked" in c.stall_reason
    assert any("restarted (1/" in m for m in logs)
    from maid.db import get_meta
    assert "no verify worker" in get_meta(connect(db), "stall_reason")


# ---------------------------------------------------------------- R3: a model that never answers

def test_run_stops_at_once_when_the_model_server_does_not_answer(probe_bin, tmp_path, capsys):
    from maid.cli import main
    rc = main(["run", probe_bin, "--model", "openai", "--endpoint", "http://127.0.0.1:9/v1",
               "--out", str(tmp_path / "o")])
    assert rc == 2 and "did not answer" in capsys.readouterr().err
    assert not (tmp_path / "o" / "maid.db").exists()


def test_report_header_says_when_tasks_ran_without_the_model(probe_bin, tmp_path):
    from maid.report import _model_lines
    data = {"tasks": [
        {"state": "done", "kind": "func", "claims": [], "degraded": ["model unavailable"]},
        {"state": "done", "kind": "func", "claims": [{"claim": "x", "judge": "unjudged"}], "degraded": []},
        {"state": "done", "kind": "strings", "claims": [], "degraded": []}]}
    lines = "\n".join(_model_lines(data))
    assert "1 of 2 tasks done without the model" in lines and "1 claim unjudged" in lines


def test_marks_from_review_reach_the_report_and_the_grades(probe_bin, tmp_path):
    """The symbolic check's "proved" and the unjudged mark are set in review, after the claim was
    posted; the approved review carries them, or no real run could ever grade a function verified."""
    import json
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    from maid.report import collect, markdown
    from maid.verify import marks
    db = str(tmp_path / "m.db")
    Coordinator(db, Binary(probe_bin), HeuristicModel(), timeout=120, log=lambda *a: None).run()
    con = connect(db)
    row = con.execute("SELECT id, attempts FROM tasks WHERE kind='func' AND state='done' LIMIT 1").fetchone()
    claim = {"claim": "It sleeps for 5 seconds.", "kind": "behavior", "confidence": "medium", "cites": []}
    con.execute("INSERT INTO thread(task_id, author, kind, body, ts) VALUES(?, 'model', 'claim', ?, 0)",
                (row["id"], json.dumps({"attempt": row["attempts"], "by": "model", "claim": claim})))
    review_body = {"attempt": row["attempts"], "approved": True, "notes": [], "judge": "off",
                   "marks": marks([dict(claim, check={"by": "symbolic", "result": "proved", "ev": "x"})])}
    con.execute("INSERT INTO thread(task_id, author, kind, body, ts) VALUES(?, 'verify-9', 'review', ?, 1)",
                (row["id"], json.dumps(review_body)))
    data = collect(con)
    assert data["knowledge"]["functions"]["verified"] == 1
    assert "verified by symbolic execution" in markdown(data)
    review_body["marks"] = marks([dict(claim, judge="unjudged", judge_reason="no verdict: 400")])
    con.execute("UPDATE thread SET body=? WHERE author='verify-9'", (json.dumps(review_body),))
    data = collect(con)
    assert data["knowledge"]["functions"]["verified"] == 0 and data["knowledge"]["functions"]["interpreted"] == 0
    assert "1 claim unjudged" in markdown(data)


# ---------------------------------------------------------------- R4: the rules pass their own validator

R4_FUNC = """; function sub_480f60 [0x480f60, 0x480fcb) page 1/1
0x480f60: endbr64
0x480f64: push rbp
0x480f65: mov rbp, rsp
0x480f68: mov rax, fs:[0x30]
0x480f71: lea rsi, [rip+0x100]  ; "                                "
0x480f78: lea rdi, [rip+0x120]  ; "."
0x480f9b: call 0x401090  ; {args: 2nd rsi = rax, 3rd rdx = rcx}
0x480fa0: call 0
0x480fb6: ret"""


def _rules_on(text, fmt):
    from maid.heuristic import HeuristicModel
    con = connect(":memory:")
    store = EvidenceStore(con, "sha")
    ev = store.put("disasm.range", "1", {"start": "0x480f60"}, text, None, 0x480f60, 0x480fcb)

    class B:
        format = fmt

    class T:
        b = B()

    class Ctx:
        task = {"id": 1, "kind": "func", "key": "0x480f60", "lo": 0x480f60, "hi": 0x480fcb, "payload": {}}
        evidence = [ev]
        tools = T()
        heuristic_done = False
    Ctx.store = store
    claims = HeuristicModel().act([], {}, Ctx())["claims"]
    V = Validator(store, set())
    return claims, [(c["claim"], V.check(c).errors) for c in claims if not V.check(c).ok]


def test_rules_claims_pass_the_validator_on_static_linux_code():
    claims, bad = _rules_on(R4_FUNC, "ELF64")
    assert not bad, bad
    texts = [c["claim"] for c in claims]
    assert not any("no direct calls" in t for t in texts)  # it calls 0x401090: rule 7 would reject it
    assert any("calls code at 0x401090" in t for t in texts)
    assert not any("environment block" in t for t in texts)  # fs:[0x30] is glibc's pointer guard on Linux


def test_peb_read_is_still_reported_on_windows():
    claims, _ = _rules_on(R4_FUNC.replace("fs:[0x30]", "gs:[0x60]"), "PE32+")
    assert any("environment block" in c["claim"] for c in claims)


def test_a_function_the_rules_can_only_place_passes_as_accounted_for(probe):
    b, store, tools, V, funcs = probe
    f = funcs["tally"]
    ev = _disasm(tools, f)
    head = store.get(ev)["text"].splitlines()[0]
    layout = {"claim": f"Function tally occupies [{f.lo:#x}, {f.hi:#x}).", "kind": "data", "confidence": "high",
              "cites": [{"ev": ev, "quote": head}]}
    task = {"id": 7, "kind": "func", "lo": f.lo, "hi": f.hi, "attempts": 1, "payload": {}}
    thread = [{"kind": "evidence", "body": {"attempt": 1, "ev": [ev]}},
              {"kind": "claim", "body": {"attempt": 1, "claim": layout, "by": "rules"}}]
    ok, reasons, kept, _ = review(task, thread, store, V)
    assert ok, reasons
    thread[1]["body"]["by"] = "model"  # the model must say what it does
    ok, reasons, *_ = review(task, thread, store, V)
    assert not ok and "layout facts" in reasons[0]


@pytest.mark.skipif(not os.environ.get("MAID_SLOW"), reason="a full rules-only run on static binaries (minutes); "
                                                           "set MAID_SLOW=1")
@pytest.mark.parametrize("lang", ["c++", "rust"])
def test_static_cpp_and_rust_runs_complete_with_no_rule_claim_rejected(tmp_path, lang):
    import json
    from maid.cli import main
    d = tmp_path
    if lang == "c++":
        if not shutil.which("g++"):
            pytest.skip("needs g++")
        src = d / "p.cpp"
        src.write_text('#include <iostream>\n#include <map>\n#include <string>\nint main(int c, char** v){'
                       'std::map<std::string,int> m; for(int i=0;i<c;i++) m[v[i]]++; for(auto& [k,n]: m) '
                       'std::cout << k << " " << n << "\\n"; return 0;}\n')
        r = subprocess.run(["g++", "-O2", "-static", "-s", "-o", str(d / "p"), str(src)], capture_output=True)
    else:
        if not shutil.which("rustc"):
            pytest.skip("needs rustc")
        src = d / "p.rs"
        src.write_text('use std::collections::HashMap;\nfn main(){ let mut m = HashMap::new(); for a in '
                       'std::env::args() { *m.entry(a).or_insert(0) += 1; } for (k, n) in &m { '
                       'println!("{} {}", k, n); } }\n')
        r = subprocess.run(["rustc", "-O", "-C", "strip=symbols", "-o", str(d / "p"), str(src)], capture_output=True)
    if r.returncode:
        pytest.skip(f"cannot build: {r.stderr[:200]!r}")
    assert main(["run", str(d / "p"), "--out", str(d / "o"), "--quiet"]) == 0
    con = connect(str(d / "o" / "maid.db"))
    bad = [json.loads(b) for (b,) in con.execute("SELECT body FROM thread WHERE kind='rejected'")]
    assert not [x for x in bad if x.get("by") == "rules"], bad[:3]


# ---------------------------------------------------------------- A3, A4: role and identity grounds

def _cite_line(store, ev, k):
    ln = _lines(store, ev)[k]
    return {"ev": ev, "addr": ln.split(":")[0], "quote": ln.split(";")[0].strip()}


@pytest.mark.parametrize("fn,text,kind", [
    ("count", "count decrypts the string in place with a rolling cipher.", "behavior"),
    ("tally", "tally encrypts the buffer with a rolling cipher before returning it.", "behavior"),
    ("tally", "tally is a password check that logs each attempt.", "identity"),
    ("tally", "tally is a keylogger that steals browser cookies and installs persistence.", "behavior"),
    ("tally", "tally injects shellcode into another process.", "behavior"),
    ("tally", "tally takes screenshots of the desktop.", "behavior"),
    ("tally", "tally loops exactly 4096 times and returns 7.", "behavior"),
])
def test_probe_claims_are_rejected(probe, fn, text, kind):
    b, store, tools, V, funcs = probe
    ev = _disasm(tools, funcs[fn])
    cf = tools.call("cfg.view", {"addr": hex(funcs[fn].lo)})[0]
    cites = [_cite_line(store, ev, 1)] + ([{"ev": cf, "quote": store.get(cf)["text"].splitlines()[1][:40]}]
                                          if kind == "identity" else [])
    v = V.check({"claim": text, "kind": kind, "confidence": "high", "cites": cites})
    assert not v.ok, text


def test_identity_on_two_views_of_one_function_is_a_hypothesis(probe):
    b, store, tools, V, funcs = probe
    f = funcs["tally"]
    ev = _disasm(tools, f)
    cf = tools.call("cfg.view", {"addr": hex(f.lo)})[0]
    # a name with no role in it: "the CRC32 checksum routine" would also need a hash ground (rule 8)
    v = V.check({"claim": "tally is the sum_array routine of zlib.", "kind": "identity", "confidence": "high",
                 "cites": [_cite_line(store, ev, 2), {"ev": cf, "quote": store.get(cf)["text"].splitlines()[1][:40]}]})
    assert v.ok and v.claim["kind"] == "hypothesis"


def test_true_numbers_and_roles_still_pass(probe):
    b, store, tools, V, funcs = probe
    ev = _disasm(tools, funcs["nap"])
    call = next(k for k, ln in enumerate(_lines(store, ev)) if "usleep" in ln)
    v = V.check({"claim": "nap calls usleep with 5.", "kind": "behavior", "confidence": "high",
                 "cites": [_cite_line(store, ev, call - 1), _cite_line(store, ev, call)]})
    assert v.ok, v.errors
    ev = _disasm(tools, funcs["main"])
    pr = next(k for k, ln in enumerate(_lines(store, ev)) if "printf" in ln)
    v = V.check({"claim": "main prints the two results with printf.", "kind": "behavior", "confidence": "high",
                 "cites": [_cite_line(store, ev, pr)]})
    assert v.ok, v.errors


def test_xor_zeroing_is_not_cipher_work_but_xor_in_a_loop_is():
    from maid import purpose  # rule 8 lives in purpose.py (the fixed role list)
    rec = lambda t: {"tool": "disasm.range", "text": t, "ev_id": "e", "lo": 0x10, "hi": 0x20}  # noqa: E731
    zero = "; function f\n0x10: xor eax, eax\n0x12: ret\n0x13: nop\n0x14: nop"
    loop = "; function f\n0x10: xor al, [rdi]\n0x12: inc rdi\n0x13: jne short 0x10\n0x15: ret"
    claim = lambda q: {"claim": "f decrypts the buffer.", "cites": [{"ev": "e", "quote": q}]}  # noqa: E731
    assert purpose.check(claim("xor eax, eax"), [rec(zero)])
    assert not purpose.check(claim("xor al, [rdi]"), [rec(loop)])


@pytest.mark.parametrize("src", ["sample.c", "anti.c", "crypto.c", "hashes.c", "inject.c", "payloads.c",
                                 "configs.c", "vm.c", "switch.c", "flow.c", "fields.c", "shared.c", "globals.c"])
def test_the_rules_pass_their_own_validator_on_every_fixture(tmp_path, src):
    """A validator rule written for the model must not reject the rules' own claims (review R4): a
    rules-only run on each fixture ends complete with none rejected."""
    import json
    from maid.cli import main
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    exe = str(tmp_path / "p")
    r = subprocess.run([CC, "-O1", "-fno-inline", "-o", exe, os.path.join(HERE, "fixtures", src)],
                       capture_output=True)
    if r.returncode:
        pytest.skip(f"cannot build {src}: {r.stderr[:200]!r}")
    subprocess.run(["strip", exe], check=True)
    assert main(["run", exe, "--out", str(tmp_path / "o"), "--quiet"]) == 0
    con = connect(str(tmp_path / "o" / "maid.db"))
    bad = [json.loads(b) for (b,) in con.execute("SELECT body FROM thread WHERE kind='rejected'")]
    bad = [(x["claim"].get("claim"), x["errors"]) for x in bad if x.get("by") == "rules"]
    assert not bad, bad[:3]


# ---------------------------------------------------------------- C1: how much of a function the model saw

def test_share_shown_is_recorded_and_caps_the_grade(probe_bin, tmp_path, monkeypatch):
    import json
    from maid import agent
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    from maid.report import collect, markdown

    class Reader(HeuristicModel):
        name = "reader"

        def act(self, messages, schema, ctx):
            out = super().act(messages, schema, ctx)
            if ctx.kinds != ("identity", "behavior", "data", "relation", "hypothesis") and ctx.task["kind"] == "func":
                src = [c for c in out["claims"] if c["cites"]][:1]
                out["claims"] = [dict(c, claim=f"{ctx.task['payload']['name']} does its work.", kind="behavior")
                                 for c in src]
            return out

        def judge(self, claim, evidence):
            return True

    db = str(tmp_path / "m.db")
    Coordinator(db, Binary(probe_bin), Reader(), timeout=120, critic="off", log=lambda *a: None).run()
    con = connect(db)
    shares = [json.loads(b)["shown"] for (b,) in con.execute("SELECT body FROM thread WHERE kind='comment'")
              if '"shown"' in b]
    assert shares and all(s == 1.0 for s in shares)  # small functions fit the prompt whole

    # a prompt too small for the functions: the grade says so, and the report lists the share
    monkeypatch.setattr(agent.shown_evidence, "__defaults__", (300,))
    db2 = str(tmp_path / "m2.db")
    Coordinator(db2, Binary(probe_bin), Reader(), timeout=120, critic="off", log=lambda *a: None).run()
    data = collect(connect(db2))
    part = [t for t in data["tasks"] if t.get("grade") == "partly interpreted"]
    assert part and all(t["shown"] < 0.8 for t in part)
    md = markdown(data)
    assert "Functions the model read in part" in md and "shown to the model)" in md


# ---------------------------------------------------------------- U1: the MCP report in pages

def test_mcp_client_reaches_every_section_and_nothing_is_cut_silently(tmp_path, monkeypatch, probe_bin):
    from maid import paging
    from maid.mcp_server import Server
    from maid.report import collect, markdown

    monkeypatch.setattr(paging, "PAGE", 1500)  # a small page, so the probe's report spans many
    monkeypatch.setenv("MAID_HOME", str(tmp_path / "home"))
    s = Server()

    def call(name, args):
        r = s.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
        return r["result"]["isError"], r["result"]["content"][0]["text"]
    call("maid_open", {"path": probe_bin})
    assert not call("maid_dissect", {"model": "heuristic", "wait": True})[0]
    err, first = call("maid_report", {})
    assert not err and "## Sections of this report" in first
    table = first.split("## Sections of this report", 1)[1]
    titles = [ln.split(" | ")[0][2:] for ln in table.splitlines() if ln.startswith("| ") and ln.endswith(" |")
              and not ln.startswith("| section") and "---" not in ln]
    full = paging.sections(markdown(collect(s.sessions[next(iter(s.sessions))].con)))
    assert titles == [t for t, _ in full if t]
    for t, want in full:
        if not t:
            continue
        got, page = [], 1
        while True:
            err, text = call("maid_report", {"section": t, "page": page})
            assert not err, text
            body, foot = text.rsplit("\n\n[", 1)
            got.append(body[body.index("\n") + 1:])  # inside the untrusted-data fence
            if "end of section" in foot:
                break
            assert f"page {page} of" in foot and "ask for page" in foot
            page += 1
        assert "\n".join(got).replace("\n", "") == want.replace("\n", ""), t
    err, text = call("maid_report", {"section": "no such section"})
    assert err and "no such section" in text


# ---------------------------------------------------------------- U2: a summary page, enumerations apart

def test_report_opens_with_a_summary_and_moves_enumerations_out(probe_bin, tmp_path):
    from maid.cli import main
    out = tmp_path / "o"
    assert main(["run", probe_bin, "--out", str(out), "--quiet"]) == 0
    md = (out / "report.md").read_text()
    assert md.index("## Summary") < md.index("## Coverage")
    for kind in ("imports", "strings"):
        side = out / f"report-{kind}.md"
        assert side.exists() and f"[report-{kind}.md](report-{kind}.md)" in md
        assert side.read_text().startswith(f"## {kind}")
    assert "## func" in md  # the functions stay in the main report
    model = (out / "report-model.md").read_text()
    assert "model claims only" in model and "no claim that passed review" in model

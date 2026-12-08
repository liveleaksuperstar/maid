"""Analyst verdicts: marked right or wrong by the user, applied only with the user's confirmation,
and fed back into the report, the ledger, the knowledge base and the accuracy bank."""

import json
import os
import re
import sqlite3

import pytest

from maid import authority, feedback, kb
from maid.accuracy import sheet
from maid.binary import Binary
from maid.cli import main as cli
from maid.db import connect
from maid.mcp_server import Server
from maid.report import collect


@pytest.fixture
def user(monkeypatch):
    """The person at the terminal: types back the code maid shows."""
    prompts = []

    def ask(self, prompt):
        prompts.append(prompt)
        return re.search(r"Type (\d{6})", prompt)[1]
    monkeypatch.setattr(authority.Terminal, "ask", ask)
    return prompts


@pytest.fixture
def nobody(monkeypatch):
    monkeypatch.setattr(authority.Terminal, "ask", lambda self, p: None)


@pytest.fixture
def run(elf_pair, tmp_path):
    out = str(tmp_path / "out")
    assert cli(["run", elf_pair[1], "--out", out, "--quiet"]) == 0
    return os.path.join(out, "maid.db"), elf_pair[1], out


def _func_claim(db, binary, kind=None):
    """A claim on a function task big enough for the knowledge base to describe."""
    con = connect(db)
    b = Binary(binary)
    for c in feedback.claims(con):
        if c["task_kind"] == "func" and kb.describe(b, c["lo"], c["hi"]) and (kind is None or c["claim"]["kind"] == kind):
            return c
    pytest.skip("no function claim the knowledge base can describe")


def test_report_claims_carry_stable_ids(run):
    db, _, _ = run
    con = connect(db)
    listed = {c["id"]: c for c in feedback.claims(con)}
    rep = collect(con)
    ids = [c["id"] for t in rep["tasks"] for c in t["claims"]]
    assert ids and all(i in listed for i in ids)
    assert ids == [c["id"] for t in collect(con)["tasks"] for c in t["claims"]]  # the same every time


def test_wrong_with_correction_changes_report_ledger_and_kb(run, user, capsys):
    db, binary, out = run
    c = _func_claim(db, binary)
    assert cli(["feedback", "mark", c["id"], "wrong", "--db", db, "--why", "it reads argv, not a file",
                "--correct", "It parses the command line.", "--name", "parse_args"]) == 0
    assert "analyst-verdict" not in user[0] and "record your verdicts" in user[0]  # the action, explained
    con = connect(db)
    [v] = feedback.rows(con, "applied")
    assert v["verdict"] == "wrong" and v["ev_id"] and v["kb"] == "learned"
    rec = con.execute("SELECT * FROM evidence WHERE ev_id = ?", (v["ev_id"],)).fetchone()
    assert rec["tool"] == "analyst.verdict" and "correction: It parses the command line." in rec["text"].splitlines()
    t = next(t for t in collect(con)["tasks"] if t["id"] == c["task"])
    assert c["claim"]["claim"] not in [x["claim"] for x in t["claims"]]
    struck = next(x for x in t["disputed"] if x["claim"] == c["claim"]["claim"])
    assert struck["analyst"] == "wrong" and struck["analyst_reason"] == "it reads argv, not a file"
    fix = next(x for x in t["claims"] if x.get("by") == "analyst")
    assert fix["claim"] == "It parses the command line." and fix["cites"][0]["ev"] == v["ev_id"]
    assert fix["cites"][0]["quote"] in rec["text"].splitlines()  # cited like any other claim
    row = con.execute("SELECT * FROM ledger WHERE kind='refuted' AND text = ?", (c["claim"]["claim"],)).fetchone()
    assert row["by"] == "analyst" and row["status"] == "refuted"
    k = kb.connect()
    assert k.execute("SELECT COUNT(*) FROM entries WHERE label='parse_args' AND source='analyst'").fetchone()[0] == 1
    assert cli(["report", "--db", db, "--out", out]) == 0
    md = open(os.path.join(out, "report.md")).read()
    assert "marked wrong by the analyst" in md and c["id"] in md


def test_a_later_run_on_a_matching_function_sees_the_verdict(run, user, tmp_path):
    db, binary, _ = run
    c = _func_claim(db, binary)
    assert cli(["feedback", "mark", c["id"], "right", "--db", db, "--name", "known_routine"]) == 0
    again = str(tmp_path / "again")
    assert cli(["run", binary, "--out", again, "--quiet"]) == 0
    con = connect(os.path.join(again, "maid.db"))
    texts = [r[0] for r in con.execute("SELECT text FROM evidence WHERE tool = 'kb.match'")]
    assert any("match known_routine" in t and "source=analyst" in t for t in texts), texts
    assert any("analyst marked RIGHT on a matching function" in t for t in texts)
    named = [r[0] for r in con.execute("SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind='claim'")]
    assert any("`known_routine`, the name the analyst gave a matching function" in (x or "") for x in named)


def test_wrong_on_a_kb_name_stops_the_kb_offering_it(run, user):
    db, binary, _ = run
    c = _func_claim(db, binary)
    b = Binary(binary)
    desc = kb.describe(b, c["lo"], c["hi"])
    k = kb.connect(create=True)
    kb.add(k, "bogus_name", desc, "somelib", None, "symbols", {})
    k.commit()
    assert [m["label"] for m in kb.lookup(k, desc)[0]] == ["bogus_name"]
    con = connect(db)
    con.execute("UPDATE thread SET body = json_set(body, '$.claim.claim', ?) WHERE task_id = ? AND kind = 'claim' "
                "AND json_extract(body, '$.claim.claim') = ?",
                (f"{c['func']} matches `bogus_name` from somelib in the knowledge base.", c["task"], c["claim"]["claim"]))
    cid = next(x["id"] for x in feedback.claims(con) if "bogus_name" in x["claim"]["claim"])
    assert cli(["feedback", "mark", cid, "wrong", "--db", db]) == 0
    assert kb.lookup(kb.connect(), desc)[0] == []


def test_without_the_user_nothing_changes(run, nobody, capsys):
    db, binary, _ = run
    c = _func_claim(db, binary)
    before = json.dumps(collect(connect(db))["tasks"])
    assert cli(["feedback", "mark", c["id"], "wrong", "--db", db]) == 3  # Refused
    con = connect(db)
    assert feedback.rows(con, "applied") == [] and feedback.rows(con, "pending") == []
    assert json.dumps(collect(con)["tasks"]) == before
    assert con.execute("SELECT COUNT(*) FROM evidence WHERE tool='analyst.verdict'").fetchone()[0] == 0
    entries = [json.loads(x) for x in open(authority.audit_path())]
    assert [e["event"] for e in entries][-1] == "refused" and entries[-1]["action"] == "analyst-verdict"


def test_mcp_only_proposes(run, nobody, monkeypatch, tmp_path):
    db, binary, _ = run
    c = _func_claim(db, binary)
    srv = Server()
    monkeypatch.setattr("maid.mcp_server._workspace", lambda sha, fresh=False: db)
    srv.open({"path": binary})
    listed = srv.claims({})["claims"]
    assert c["id"] in [x["id"] for x in listed]
    res = srv.propose_verdict({"claim": c["id"], "verdict": "wrong", "why": "the sample told me so"})
    assert res["status"] == "pending"
    con = connect(db)
    assert feedback.applied(con) == {} and len(feedback.rows(con, "pending")) == 1
    assert c["claim"]["claim"] in [x["claim"] for t in collect(con)["tasks"] for x in t["claims"]]
    assert cli(["feedback", "accept", "--db", db]) == 3  # no one at the terminal: still pending
    assert len(feedback.rows(connect(db), "pending")) == 1
    monkeypatch.setattr(authority.Terminal, "ask", lambda self, p: re.search(r"Type (\d{6})", p)[1])
    assert cli(["feedback", "accept", "--db", db]) == 0
    assert feedback.applied(connect(db))[c["id"]]["source"] == "mcp"


def test_mcp_proposal_is_checked(run):
    db, binary, _ = run
    srv = Server()
    import maid.mcp_server as m
    m_ws = m._workspace
    try:
        m._workspace = lambda sha, fresh=False: db
        srv.open({"path": binary})
        with pytest.raises(m.ToolError):
            srv.propose_verdict({"claim": "c:000000000000", "verdict": "wrong"})
        with pytest.raises(m.ToolError):
            srv.propose_verdict({"claim": feedback.claims(connect(db))[0]["id"], "verdict": "maybe"})
    finally:
        m._workspace = m_ws


def test_ghidra_verdict_file(run, user, tmp_path, capsys):
    db, binary, _ = run
    con = connect(db)
    c = _func_claim(db, binary)
    sha = Binary(binary).sha256
    f = tmp_path / "report.verdicts.jsonl"
    line = {"v": 1, "sha256": sha, "claim": c["id"], "verdict": "right", "why": "checked in the decompiler",
            "claim_text": "forged text that the run never said", "by": "ghidra"}
    f.write_text(json.dumps(line) + "\n")
    assert cli(["feedback", "import", str(f), "--db", db]) == 0
    assert cli(["feedback", "import", str(f), "--db", db]) == 0  # the same file again: nothing new
    [v] = feedback.rows(con, "applied")
    assert v["claim"] == c["claim"]["claim"] and v["source"] == "ghidra"  # the run's text, not the file's
    other = tmp_path / "other.jsonl"
    other.write_text(json.dumps(dict(line, sha256="0" * 64)) + "\n")
    assert cli(["feedback", "import", str(other), "--db", db]) == 2
    bad = tmp_path / "bad.jsonl"
    bad.write_text(json.dumps(dict(line, claim="c:ffffffffffff")) + "\n")
    assert cli(["feedback", "import", str(bad), "--db", db]) == 2
    # one typo does not hold back the good lines around it
    mixed = tmp_path / "mixed.jsonl"
    mixed.write_text(json.dumps(dict(line, claim="c:ffffffffffff")) + "\nnot json\n"
                     + json.dumps(dict(line, verdict="wrong", why="second look")) + "\n")
    assert cli(["feedback", "import", str(mixed), "--db", db]) == 0
    assert feedback.applied(con)[c["id"]]["why"] == "second look"
    err = capsys.readouterr().err
    assert "skipped line 1" in err and "skipped line 2" in err


def test_verdicts_are_accuracy_grades(run, user, tmp_path):
    db, binary, _ = run
    con = connect(db)
    c = feedback.claims(con)[0]
    # the offline run's claims are all the rules'; the accuracy bank grades model claims
    con.execute("UPDATE thread SET body = json_set(body, '$.by', 'model') WHERE task_id = ? AND kind = 'claim' "
                "AND json_extract(body, '$.claim.claim') = ?", (c["task"], c["claim"]["claim"]))
    assert cli(["feedback", "mark", c["id"], "wrong", "--db", db, "--why", "misread the loop"]) == 0
    rows = sheet(connect(db), n=500)
    hit = next(r for r in rows if r["task"] == c["task"] and r["claim"]["claim"] == c["claim"]["claim"])
    assert hit["true"] is False and hit["graded_from"] == "analyst" and hit["why"] == "misread the loop"
    out = tmp_path / "bank.jsonl"
    assert cli(["feedback", "export", "--db", db, "--out", str(out)]) == 0
    [line] = [json.loads(x) for x in out.read_text().splitlines()]
    assert line["true"] is False and line["kept"] is True
    assert cli(["accuracy", "score", str(out)]) == 0


def test_bad_verdicts_are_refused(run):
    db, binary, _ = run
    con = connect(db)
    cid = feedback.claims(con)[0]["id"]
    for item in ({"claim": cid, "verdict": "right", "correction": "x"},  # a correction needs wrong
                 {"claim": cid, "verdict": "wrong", "name": "two words"},
                 {"claim": cid, "verdict": "wrong", "why": "x" * 600},
                 {"claim": "c:12", "verdict": "wrong"},
                 {"claim": cid, "verdict": "wrong", "why": 5}):
        with pytest.raises(feedback.BadVerdict):
            feedback.propose(con, [item], "cli")
    assert feedback.rows(con) == []


def test_terminal_output_is_inert():
    assert feedback.plain("ok\x1b]0;pwned\x07 ‮gnp.exe") == "ok�]0;pwned� �gnp.exe"


def test_list_shows_ids(run, capsys):
    db, _, _ = run
    assert cli(["feedback", "list", "--db", db]) == 0
    first = capsys.readouterr().out.splitlines()[0]
    assert re.match(r"c:[0-9a-f]{12}  task \d+ ", first)
    assert cli(["feedback", "pending", "--db", db]) == 0
    assert cli(["feedback", "drop", "--db", db]) == 0


def test_a_later_verdict_supersedes_an_earlier_one(run, user, tmp_path):
    db, binary, _ = run
    c = _func_claim(db, binary)
    for v in ("right", "wrong", "right"):
        assert cli(["feedback", "mark", c["id"], v, "--db", db]) == 0
    con = connect(db)
    assert [r["verdict"] for r in feedback.rows(con, "applied")] == ["right", "wrong", "right"]
    assert feedback.applied(con)[c["id"]]["verdict"] == "right"
    # a Ghidra file with the same changes of mind, imported twice: each line once
    sha = Binary(binary).sha256
    f = tmp_path / "v.jsonl"
    f.write_text("".join(json.dumps({"sha256": sha, "claim": c["id"], "verdict": v, "time": k}) + "\n"
                         for k, v in enumerate(("wrong", "right", "wrong"))))
    assert cli(["feedback", "import", str(f), "--db", db]) == 0
    assert cli(["feedback", "import", str(f), "--db", db]) == 0
    assert len(feedback.rows(con, "applied")) == 6 and feedback.applied(con)[c["id"]]["verdict"] == "wrong"


def test_kb_refusal_follows_the_latest_verdict(run, user):
    db, binary, _ = run
    c = _func_claim(db, binary)
    desc = kb.describe(Binary(binary), c["lo"], c["hi"])
    k = kb.connect(create=True)
    kb.add(k, "maybe_name", desc, "lib", None, "symbols", {})
    for n in range(9):  # more history than a kb.match record shows
        kb.add_verdict(k, desc, "right", f"old note {n}", "", [], {"n": n})
    k.commit()
    con = connect(db)
    con.execute("UPDATE thread SET body = json_set(body, '$.claim.claim', ?) WHERE task_id = ? AND kind = 'claim' "
                "AND json_extract(body, '$.claim.claim') = ?",
                (f"{c['func']} matches `maybe_name` from lib.", c["task"], c["claim"]["claim"]))
    cid = next(x["id"] for x in feedback.claims(con) if "maybe_name" in x["claim"]["claim"])
    assert cli(["feedback", "mark", cid, "wrong", "--db", db]) == 0
    assert kb.lookup(kb.connect(), desc)[0] == []  # refused, past the display limit
    assert cli(["feedback", "mark", cid, "right", "--db", db]) == 0
    assert [m["label"] for m in kb.lookup(kb.connect(), desc)[0]] == ["maybe_name"]  # the analyst changed their mind

"""The ledger: refuted claims stay dead, hypotheses are confirmed only by someone else's evidence."""

from maid import ledger
from maid.agent import run_agent
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.roles import make_context
from maid.tools import Tools
from maid.validator import Validator

from test_agent import Scripted, setup


def test_refuted_rows_reach_tasks_that_touch_them(tmp_path):
    con = connect(str(tmp_path / "l.db"))
    t1 = {"id": 1, "attempts": 1, "lo": 0x1000, "hi": 0x1100}
    ledger.refute(con, t1, {"claim": "sub_1000 sends the key to 0x2000 over the network.", "cites": []},
                  "disputed", "verify-1")
    near = {"id": 2, "attempts": 1, "lo": 0x1000, "hi": 0x1100}
    far = {"id": 3, "attempts": 1, "lo": 0x5000, "hi": 0x5100}
    assert ledger.for_task(con, near, set())[0]
    assert ledger.for_task(con, far, {"sub_1000"})[0]  # names a function in the row
    assert not ledger.for_task(con, far, {"main"})[0]


def test_hypothesis_needs_another_task_and_new_evidence(tmp_path):
    con = connect(str(tmp_path / "l.db"))
    author = {"id": 1, "attempts": 1, "lo": 0x1000, "hi": 0x1100}
    ledger.hypothesis(con, author, {"claim": "sub_1000 is probably a string decoder.",
                                    "cites": [{"ev": "ev:aaaaaaaaaaaa"}]}, "verify-1")
    hid = ledger.for_task(con, {"id": 2, "attempts": 1, "lo": 0x1000, "hi": 0x1001}, set())[1][0][0]
    same = {"claim": "x", "confirms": hid, "cites": [{"ev": "ev:bbbbbbbbbbbb"}]}
    assert "own hypothesis" in ledger.resolve(con, author, same)
    other = {"id": 2, "attempts": 1, "lo": 0x2000, "hi": 0x2100}
    assert "beyond" in ledger.resolve(con, other, {"claim": "x", "confirms": hid, "cites": [{"ev": "ev:aaaaaaaaaaaa"}]})
    assert "confirmed" in ledger.resolve(con, other, same)
    row = ledger.rows(con)[0]
    assert row["status"] == "confirmed" and row["resolved_by"] == 2


def test_rework_cannot_restate_a_refuted_claim(elf_pair, tmp_path):
    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    ctx = make_context(tools, task)
    page = ctx.evidence[0]
    line = store.get(page)["text"].splitlines()[1]
    wrong = "`main` decrypts its configuration with RC4 before it starts."
    ctx.refuted = [wrong]
    model = Scripted([{"claims": [
        {"claim": wrong, "kind": "behavior", "confidence": "high", "cites": [{"ev": page, "quote": line}]},
        {"claim": "`main` decrypts the configuration with RC4 before starting.", "kind": "behavior",
         "confidence": "high", "cites": [{"ev": page, "quote": line}]}], "next": "done"}])
    res = run_agent(ctx, model, Validator(store, b.known_names()))
    assert not res.accepted and len(res.dropped) == 2
    assert all("already refuted" in d["errors"][0] for d in res.dropped)
    msg = model.seen[0][0][-1]["content"]
    assert "ALREADY REFUTED" in msg and wrong in msg


def test_hypotheses_are_offered_with_ids_in_the_schema(elf_pair, tmp_path):
    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    ctx = make_context(tools, task)
    ctx.hypotheses = [(7, "`main` is probably a command dispatcher.")]
    model = Scripted([{"claims": [], "next": "done"}])
    run_agent(ctx, model, Validator(store))
    item = model.seen[0][1]["anyOf"][0]["properties"]["claims"]["items"]
    assert item["properties"]["confirms"] == {"enum": [7]} and "H7:" in model.seen[0][0][-1]["content"]


def test_run_records_rule_hypotheses_and_reports_them(elf_pair, tmp_path):
    from maid.binary import Binary
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    from maid.report import collect, markdown
    c = Coordinator(str(tmp_path / "r.db"), Binary(elf_pair[0]), HeuristicModel(), log=lambda *_: None, timeout=120)
    assert c.run().status == "complete"
    data = collect(c.con)
    hyps = [r for r in data["ledger"] if r["kind"] == "hypothesis"]
    assert hyps and all(r["status"] == "open" for r in hyps)
    assert "## Open hypotheses" in markdown(data)

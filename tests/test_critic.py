import json

from maid import critic
from maid.binary import Binary
from maid.coordinator import Coordinator
from maid.heuristic import HeuristicModel


class Claimant(HeuristicModel):
    """Adds one behaviour claim per function on top of the rules, accepts everything as a judge,
    and as a critic proposes "a plain copy" with an xrefs check; the referee sides with the
    alternative whenever the claim says "hash"."""

    name = "claimant"

    def __init__(self):
        self.challenged, self.checks = [], []

    def act(self, messages, schema, ctx):
        out = super().act(messages, schema, ctx)
        if ctx.kinds != ("identity", "behavior", "data", "relation", "hypothesis") and ctx.task["kind"] == "func":
            src = [c for c in out["claims"] if c["cites"]][:1]
            word = "hash" if ctx.task["id"] % 2 == 0 else "parser"  # by task, not address: clang aligns every function to 16
            out["claims"] = [dict(c, claim=f"{ctx.task['payload']['name']} is a {word} routine.", kind="behavior",
                                  confidence="high") for c in src]
        return out

    def judge(self, claim, evidence):
        return True

    def judge_all(self, claims, evidence):
        return [True] * len(claims)

    def critique(self, messages, schema):
        text = messages[-1]["content"]
        if "alternative" in schema["properties"] and "check" in schema["properties"]:
            self.challenged.append(text)
            return {"alternative": "a plain memory copy", "check": {"tool": "xrefs.to", "args": {"addr": "0x0"}}}
        self.checks.append("xrefs.to" in text or "failed" in text)
        return {"verdict": "alternative" if "a hash routine" in text else "claim"}


def test_critic_refutes_what_the_check_contradicts(elf_pair, tmp_path):
    m = Claimant()
    c = Coordinator(str(tmp_path / "c.db"), Binary(elf_pair[1]), m, log=lambda *_: None, timeout=90,
                    strict="interpretive", critic="all")
    res = c.run()
    assert res.status == "complete", res
    assert m.challenged and all(m.checks)  # every verdict saw the check's result
    rows = [json.loads(r[0]) for r in c.con.execute("SELECT body FROM thread WHERE kind='disputed'")]
    by_critic = [r for r in rows if r.get("by") == "critic"]
    assert by_critic and all("hash routine" in r["claim"]["claim"] for r in by_critic)
    assert all(r["alternative"] == "a plain memory copy" for r in by_critic)
    notes = {r[0].split(" [kind=")[0] for r in c.con.execute("SELECT text FROM evidence WHERE tool='note.write'")}
    assert not any("hash routine" in n for n in notes)  # a refuted claim never becomes evidence
    assert any("parser routine" in n for n in notes)  # the claim that won stands
    refuted = [r[0] for r in c.con.execute("SELECT text FROM ledger WHERE kind='refuted'")]
    assert any("hash routine" in t for t in refuted)


def test_selection_skips_rules_low_confidence_and_caps():
    task = {"kind": "func"}
    cl = [{"claim": f"c{i}", "kind": k, "confidence": conf} for i, (k, conf) in enumerate(
        [("behavior", "high"), ("identity", "medium"), ("identity", "low"), ("identity", "high"), ("relation", "high")])]
    assert [c["claim"] for c in critic.selected(task, cl, {"c3"}, "headline")] == ["c1"]
    assert [c["claim"] for c in critic.selected(task, cl, set(), "all")] == ["c3", "c1"]
    assert critic.selected({"kind": "rollup"}, cl, {"c1", "c3"}, "headline")[0]["claim"] == "c0"
    assert critic.selected(task, cl, set(), "off") == []


def test_a_neither_verdict_lowers_the_claim_in_the_report(elf_pair, tmp_path):
    """P3: critic.run returns downgraded copies, and the downgrade is written to the thread so the
    report shows the claim as a low-confidence hypothesis."""
    from maid.report import collect

    class Unsure(Claimant):
        def critique(self, messages, schema):
            out = super().critique(messages, schema)
            if out.get("verdict") == "claim":
                out["verdict"] = "neither"
            return out

    c = Coordinator(str(tmp_path / "c.db"), Binary(elf_pair[1]), Unsure(), log=lambda *_: None, timeout=90,
                    strict="interpretive", critic="all")
    assert c.run().status == "complete"
    shown = [x for t in collect(c.con)["tasks"] for x in t["claims"] if "parser routine" in x["claim"]]
    assert shown and all(x["kind"] == "hypothesis" and x["confidence"] == "low" for x in shown)
    posted = [json.loads(r[0])["claim"] for r in c.con.execute("SELECT body FROM thread WHERE kind='claim'")]
    assert any("parser routine" in p["claim"] and p["confidence"] == "high" for p in posted)  # not mutated


def test_run_does_not_change_the_callers_claims():
    class Store:
        def preview(self, ev, n):
            return "text"

    class Tools:
        def call(self, tool, args):
            return []

    class Model:
        def critique(self, messages, schema):
            if "alternative" in schema["properties"]:
                return {"alternative": "something else", "check": {"tool": "xrefs.to", "args": {}}}
            return {"verdict": "neither"}

    claims = [{"claim": "f is a parser.", "kind": "identity", "confidence": "high", "cites": [{"ev": "ev:1"}]}]
    kept, refuted, lowered, log = critic.run({"kind": "func"}, claims, set(), Store(), Tools(), Model(), None, "all")
    assert lowered and lowered[0]["kind"] == "hypothesis"
    assert claims[0]["kind"] == "identity" and claims[0]["confidence"] == "high"

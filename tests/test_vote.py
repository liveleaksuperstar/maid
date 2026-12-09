"""Self-consistency voting (vote.py): an interpretive claim stays only if most samples make it."""

from maid import vote
from maid.llm import ModelError


def _c(text, kind="behavior"):
    return {"claim": text, "kind": kind, "confidence": "medium", "cites": [{"ev": "ev:1", "quote": "abc"}]}


class Sampler:
    """Answers extra samples from a fixed list; records the sampling options it was asked for."""

    name = "sampler"
    seed = 7

    def __init__(self, batches, fail=()):
        self.batches, self.fail, self.calls = list(batches), set(fail), []

    def act(self, messages, schema, ctx, seed=None, temperature=None):
        self.calls.append((seed, temperature))
        k = len(self.calls)
        if k in self.fail:
            raise ModelError("bad reply")
        return {"claims": self.batches[k - 1], "next": "done"}


def test_same_claim_in_other_words():
    assert vote.same(_c("sub_1339 decrypts the buffer with XOR."), _c("sub_1339 is a XOR decryption loop over rdi."))
    assert not vote.same(_c("sub_1339 decrypts the buffer."), _c("sub_1339 prints the buffer."))
    assert not vote.same(_c("sub_1339 decrypts the buffer."), _c("sub_1400 decrypts the buffer."))
    # no role: most words shared and no number changed
    assert vote.same(_c("sub_14ac sums the keys along the list at offset 0."),
                     _c("sub_14ac sums the keys at offset 0 along the linked list."))
    assert not vote.same(_c("sub_14ac sums the keys at offset 0x8 along the list."),
                         _c("sub_14ac sums the keys at offset 0x10 along the list."))


def test_majority_keeps_a_repeated_claim_and_drops_a_guess():
    first = [_c("sub_1339 decrypts the buffer with XOR."), _c("sub_1339 sends the result to a server."),
             _c("sub_1339 calls puts@plt at 0x1340.", "relation")]
    m = Sampler([[_c("sub_1339 runs an XOR decryption loop.")], [_c("sub_1339 decodes and decrypts its input.")]])
    kept, dropped, agreed = vote.consensus(m, [], {}, None, first, 3)
    texts = [c["claim"] for c in kept]
    assert "sub_1339 decrypts the buffer with XOR." in texts
    assert "sub_1339 calls puts@plt at 0x1340." in texts  # relations are not voted on
    assert [d["claim"]["claim"] for d in dropped] == ["sub_1339 sends the result to a server."]
    assert "self-consistency" in dropped[0]["errors"][0]
    assert agreed[id(first[0])] == "3 of 3 samples"
    assert m.calls == [(7 + 1000, vote.SAMPLE_TEMPERATURE), (7 + 2000, vote.SAMPLE_TEMPERATURE)]


def test_a_failed_sample_counts_as_no_claims():
    first = [_c("sub_1339 decrypts the buffer with XOR.")]
    m = Sampler([[], [_c("sub_1339 decrypts the buffer.")]], fail={1})
    kept, dropped, _ = vote.consensus(m, [], {}, None, first, 3)
    assert kept == first and not dropped  # 2 of 3
    m = Sampler([[], []], fail={1})
    kept, dropped, _ = vote.consensus(m, [], {}, None, first, 3)
    assert not kept and dropped  # 1 of 3


def test_a_claim_the_first_sample_missed_joins_when_most_agree():
    first = [_c("sub_1339 decrypts the buffer with XOR.")]
    extra = _c("sub_1339 is called by sub_1400 to check the license key.", "hypothesis")
    m = Sampler([[_c("sub_1339 decrypts with XOR."), extra], [extra]])
    kept, _, agreed = vote.consensus(m, [], {}, None, first, 3)
    assert extra in kept and agreed[id(extra)] == "2 of 3 samples"


def test_one_vote_changes_nothing():
    first = [_c("sub_1339 sends the result to a server.")]
    m = Sampler([])
    assert vote.consensus(m, [], {}, None, first, 1) == (first, [], {})
    assert not m.calls


def test_run_agent_votes_when_the_model_asks_for_it(tmp_path):
    from maid.agent import TaskContext, run_agent
    from maid.db import connect
    from maid.evidence import EvidenceStore
    from maid.validator import Validator

    store = EvidenceStore(connect(str(tmp_path / "v.db")), "sha")
    page = store.put("disasm.range", "t", {"x": 1}, "; function sub_1000 [0x1000, 0x1010)\n"
                                                    "0x1000: call 0x1080  ; <puts@plt>\n0x1005: ret", {}, 0x1000, 0x1010)
    good = {"claim": "sub_1000 prints a string with puts@plt at 0x1000.", "kind": "behavior", "confidence": "high",
            "cites": [{"ev": page, "addr": "0x1000", "quote": "0x1000: call 0x1080"}]}
    guess = {"claim": "sub_1000 is a small helper function the program calls once.", "kind": "hypothesis",
             "confidence": "low", "cites": [{"ev": page, "quote": "0x1000: call 0x1080"}]}

    class M(Sampler):
        author_votes = 3

        def act(self, messages, schema, ctx, seed=None, temperature=None):
            if seed is None:
                return {"claims": [good, guess], "next": "done"}
            return super().act(messages, schema, ctx, seed, temperature)

    m = M([[good], [dict(good, claim="sub_1000 prints a message through puts@plt at 0x1000.")]])
    ctx = TaskContext(task={"id": 1, "kind": "func", "lo": 0x1000, "hi": 0x1010, "payload": {}}, card="t",
                      store=store, tools=None, evidence=[page], allowed_tools=[])
    res = run_agent(ctx, m, Validator(store, {"puts@plt"}))
    assert [c["claim"] for c in res.accepted] == [good["claim"]]
    assert any("self-consistency" in n for n in res.accepted[0]["validator_notes"])
    assert [d["claim"]["claim"] for d in res.dropped] == [guess["claim"]]

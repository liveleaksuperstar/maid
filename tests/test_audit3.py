"""Third review (docs/REVIEW-3.md): one test per finding, each failing on main before its fix."""

import itertools
import json
import os
import random
import shutil
import subprocess
import threading

import pytest
from conftest import CC, HERE

from maid import accuracy, llm
from maid import symex as sx
from maid.binary import Binary
from maid.board import Board, Conflict
from maid.claimcheck import Checker
from maid.db import connect, tx
from maid.evidence import EvidenceStore
from maid.inventory import function_starting
from maid.symex import C, S
from maid.tools import Tools
from maid.validator import Validator
from maid.verify import _vote, judge_claims, review
from maid.worker import Worker

COMBO = os.path.join(HERE, "..", "bench", "accuracy", "combo.strip")


# ------------------------------------------------------------------ F1: pruning needs a proof
@pytest.fixture(scope="module", params=["-O0", "-O2"])
def branches(request, tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    exe = str(tmp_path_factory.mktemp("br") / "branches")
    subprocess.run([CC, request.param, "-fno-inline", "-w", "-o", exe, os.path.join(HERE, "fixtures", "branches.c")],
                   check=True)
    syms = {}
    for line in subprocess.run(["nm", "-S", "--defined-only", exe], capture_output=True, text=True,
                               check=True).stdout.splitlines():
        p = line.split()
        if len(p) == 4 and p[2] in "tT":
            syms[p[3]] = (int(p[0], 16), int(p[1], 16))
    return Binary(exe), syms


@pytest.mark.parametrize("name", ["high_bits", "grow"])
def test_a_real_branch_is_not_pruned_as_opaque(branches, name):
    b, syms = branches
    lo, size = syms[name]
    ex = sx.Executor(b)
    paths = ex.run(lo, lo, lo + size)
    assert not [a for a in ex.opaque if lo <= a < lo + size]
    assert "sleep" in {c.name for p in paths for c in p.calls}  # the side behind the compare is still there


def test_a_true_return_claim_behind_such_a_branch_is_not_refuted(branches):
    b, syms = branches
    lo, size = syms["high_bits"]
    r = Checker(b).check({"claim": f"sub_{lo:x} returns 1 after sleeping when the high bits match."},
                         {"id": 1, "kind": "func", "lo": lo, "hi": lo + size, "payload": {}})
    assert r.result != "refuted", r.text()  # it was: "every path returns 0"


def test_decide_proves_opaque_predicates_and_nothing_else():
    x, y = sx.Ld(C(0x4040, 64), 4), sx.Ld(C(0x4044, 64), 4)
    one = C(1, 32)
    even = sx.bitop("and", sx.mul(x, sx.add(x, one)), one)  # x*(x+1) & 1
    assert sx.decide(sx.cmp("ne", even, C(0, 32))) == frozenset({0})
    assert sx.Executor.never(sx.cmp("ne", even, C(0, 32)))
    # 7*y*y - 1 == x*x has no solution modulo 8
    assert sx.decide(sx.cmp("eq", sx.sub(sx.mul(C(7, 32), sx.mul(y, y)), one), sx.mul(x, x))) == frozenset({0})
    # the AND that instruction substitution writes as a subtraction: (~p | 1) - ~p is p & 1
    p = sx.bitop("xor", sx.mul(x, sx.add(x, one)), C(0xFFFFFFFF, 32))
    masked = sx.sub(sx.bitop("or", p, one), p)  # 1 & ~p: the low bit of x*(x+1), always 0
    assert sx.decide(sx.cmp("eq", masked, C(0, 32))) == frozenset({1})
    assert sx.decide(sx.cmp("ne", masked, C(0, 32))) == frozenset({0})
    # satisfiable, though no sample finds it: no proof, so no pruning
    a = S("rdi0")
    for c in (sx.cmp("eq", sx.shift("lshr", sx.trunc(a, 32), C(8, 32)), C(2, 32)),
              sx.cmp("eq", sx.add(sx.add(a, sx.shift("lshr", a, C(1, 64))), C(1, 64)), C(0, 64))):
        assert sx.decide(c) != frozenset({0}) and not sx.Executor.never(c)


def _random_condition(r, depth, syms, w):
    def val(d):
        if d == 0 or r.random() < 0.2:
            return r.choice(syms) if r.random() < 0.7 else C(r.choice([0, 1, 2, 3, 5, 7, 8, 16, 0x7F, 0x80, 0xFF]) & sx.mask(w), w)
        k, a, b = r.randrange(10), val(d - 1), val(d - 1)
        if k < 3:
            return (sx.add, sx.sub, sx.mul)[k](a, b)
        if k < 6:
            return sx.bitop(("and", "or", "xor")[k - 3], a, b)
        if k == 6:
            return sx.shift(r.choice(["shl", "lshr", "ashr"]), a, C(r.randrange(w), w))
        if k == 7:
            return sx.ext(r.choice(["zext", "sext"]), sx.trunc(a, r.choice([1, 2, 4])), w)
        if k == 8:
            return sx.X("urem", (a, C(r.choice([2, 3, 4, 5, 8, 16]), w)), w)
        return sx.X("udiv", (a, C(r.choice([2, 3, 4]), w)), w)
    k = r.randrange(8)
    if depth and k < 2:
        return (sx.land, sx.lor)[k](_random_condition(r, depth - 1, syms, w), _random_condition(r, depth - 1, syms, w))
    if depth and k == 2:
        return sx.lnot(_random_condition(r, depth - 1, syms, w))
    return sx.cmp(r.choice(["eq", "ne", "ult", "ule", "slt", "sle", "eq", "ne"]), val(3), val(2))


def test_decide_agrees_with_brute_force():
    """A proof must be one: on small widths every decided condition is checked against all inputs."""
    r, decided = random.Random(20261211), 0
    for _ in range(1500):
        w = r.choice([8, 8, 6])
        syms = [S("a", w), S("b", w)][:r.choice([1, 2])]
        c = _random_condition(r, 2, syms, w)
        d = sx.decide(c)
        if c.op == "c" or d is None:
            continue
        seen = set()
        for vals in itertools.product(range(1 << w), repeat=len(syms)):
            e = sx.Env(0)
            e.memo = dict(zip(syms, vals))
            seen.add(sx.ev(c, e))
        assert seen <= d, (sx.show(c), d, seen)
        decided += len(d) == 1
    assert decided > 50


# ------------------------------------------------------------------ F2: one object per expression, across threads
def test_interning_is_one_object_per_expression_across_threads(monkeypatch):
    key = ("s", ("audit3_race_probe",), 64)
    missed, go = threading.Event(), threading.Event()

    class Table(dict):
        """The interning table, pausing the first thread between its failed lookup and its insert."""
        slow = None

        def get(self, k, default=None):
            got = super().get(k, default)
            if k == key and got is None and Table.slow is None:
                Table.slow = threading.get_ident()
                missed.set()
                go.wait(5)
            return got

    monkeypatch.setattr(sx.X, "_interned", Table())
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("first", S("audit3_race_probe")))
    t.start()
    assert missed.wait(5)
    out["second"] = S("audit3_race_probe")  # built while the first thread sits between lookup and insert
    go.set()
    t.join(5)
    assert out["first"] is out["second"]  # equality is identity: two objects would be two different values


# ------------------------------------------------------------------ F3, F4: the symbolic checker's verdicts
@pytest.fixture(scope="module")
def combo():
    b = Binary(COMBO)
    return b, Checker(b)


def _task(b, lo):
    f = function_starting(b, lo)
    return {"id": 1, "kind": "func", "lo": f.lo, "hi": f.hi, "payload": {}}


def test_a_width_slip_is_not_a_refutation(combo):
    b, ck = combo
    vm = {"id": 65, "kind": "vm", "lo": None, "hi": None,
          "payload": {"dispatch": "0x1a08", "func": "sub_19cf", "name": "vm_1a08", "cases": 10}}
    # lea ecx, [rcx+rcx*2]: the counter is tripled; the claim says rcx for ecx (graded true on the 9B bank)
    r = ck.check({"claim": "Opcode 0x03 at 0x1a22 multiplies the counter (rcx) by 3."}, vm)
    assert r.result != "refuted", r.text()
    assert ck.check({"claim": "Opcode 0x03 doubles the value in ecx."}, vm).result == "refuted"
    assert ck.check({"claim": "Opcode 0x03 doubles the value in rcx."}, vm).result == "refuted"


@pytest.mark.parametrize("text", [
    "sub_135f never sleeps for 600 seconds.",          # false: it does; was "proved" by the very call it denies
    "sub_135f does not sleep for 700 seconds.",        # true: it sleeps 600; was "refuted"
    "sub_135f never exits with status 1.",
    "sub_135f makes no file calls, and does not exit with status 2.",
])
def test_a_negated_statement_gets_no_verdict(combo, text):
    b, ck = combo
    assert ck.check({"claim": text}, _task(b, 0x135f)).result == "unknown"


def test_plain_statements_keep_their_verdicts(combo):
    b, ck = combo
    t = _task(b, 0x135f)
    assert ck.check({"claim": "sub_135f sleeps for 600 seconds."}, t).result == "proved"
    assert ck.check({"claim": "sub_135f sleeps for 400 seconds."}, t).result == "refuted"
    # a negation in another clause does not shield a wrong number
    assert ck.check({"claim": "sub_135f is not a wrapper; it sleeps for 400 seconds."}, t).result == "refuted"


# ------------------------------------------------------------------ F5, F6: the validator
@pytest.fixture()
def store(tmp_path):
    return EvidenceStore(connect(str(tmp_path / "a.db")), "0" * 64)


def _claim(text, cites, kind="behavior"):
    return {"claim": text, "kind": kind, "confidence": "medium", "cites": cites}


def test_a_number_is_not_grounded_by_any_small_number_in_the_record(store):
    plain = store.put("disasm.range", "1", {"lo": 0x5000}, "; function sub_5000 [0x5000, 0x5010) page 1/1\n"
                      "0x5000: mov eax, 3\n0x5005: add rsp, 0xc\n0x5009: ret", {}, 0x5000, 0x5010)
    v = Validator(store)
    cite = [{"ev": plain, "quote": "0x5000: mov eax, 3"}]
    for text in ("sub_5000 returns 7.", "sub_5000 loops exactly 4097 times."):  # 2**3 - 1 and 2**0xc + 1
        r = v.check(_claim(text, cite))
        assert not r.ok and "is not in the cited evidence" in r.errors[0], (text, r.errors)
    shifted = store.put("disasm.range", "1", {"lo": 0x2000}, "; function sub_2000 [0x2000, 0x2010) page 1/1\n"
                        "0x2000: shl eax, 5  ; {eax * 32}\n0x2003: add eax, edi\n0x2005: ret", {}, 0x2000, 0x2010)
    r = v.check(_claim("sub_2000 computes with the constant 33.", [{"ev": shifted, "quote": "0x2000: shl eax, 5"}]))
    assert r.ok, r.errors  # h * 33 as shl 5 plus an add still reads


def test_an_identity_needs_its_algorithm_in_the_cited_match(store):
    sig = store.put("sig.match", "1", {}, "; signature scan (2 matches)\n"
                    "match DJB2_HASH (hash: djb2 string hash (seed 5381, h * 33 + c)) at 0x16eb in .text\n"
                    "match TEA_ROUND (crypto: TEA/XTEA round (shifts by 4 and 5)) at 0x1405 in .text", [])
    none = store.put("sig.match", "1", {"section": ".data"}, "; signature scan (0 matches)", [])
    v = Validator(store)
    cite = [{"ev": sig, "quote": "match DJB2_HASH (hash: djb2 string hash"}]
    ok = v.check(_claim("sub_16eb implements the djb2 string hash.", cite, "identity"))
    assert ok.ok and ok.claim["kind"] == "identity"
    assert v.check(_claim("The code at 0x1405 is an XTEA round.", [{"ev": sig, "quote": "match TEA_ROUND"}],
                          "identity")).claim["kind"] == "identity"
    for text in ("sub_16eb is the MD5 compression function.", "sub_16eb computes a CRC32 checksum of its input."):
        r = v.check(_claim(text, cite, "identity"))
        assert r.claim["kind"] == "hypothesis", (text, r.errors, r.notes)  # any signature vouched for any name
    r = v.check(_claim("The binary holds a string hash.", [{"ev": none, "quote": "; signature scan (0 matches)"}],
                       "identity"))
    assert r.ok and r.claim["kind"] == "hypothesis"  # a scan that found nothing is not a signature


# ------------------------------------------------------------------ F7: a lost lease posts nothing
def test_a_worker_that_lost_its_lease_leaves_nothing_in_the_thread(elf_pair, tmp_path, monkeypatch):
    db = str(tmp_path / "lease.db")
    con = connect(db)
    board = Board(con)
    tid = board.add("triage", "binary", priority=100)
    b = Binary(elf_pair[1])
    from maid import worker as worker_mod
    slow = Worker("triage-1", "triage", db, b, worker_mod.RULES, threading.Event())  # the rules' step only
    task = board.claim(["triage"], "triage-1", lease=600)
    real = worker_mod.run_agent

    def slow_step(*a, **k):
        """The work is done, and meanwhile the lease ran out: the coordinator took the task back from
        the live worker without counting the attempt, and another worker claimed it."""
        res = real(*a, **k)
        other = Board(connect(db))
        assert other.reap(now=task["lease_until"] + 1, alive={"triage-1"}) == 1
        again = other.claim(["triage"], "triage-2", lease=600)
        assert again["id"] == tid and again["attempts"] == task["attempts"]  # the same attempt number
        return res
    monkeypatch.setattr(worker_mod, "run_agent", slow_step)
    store = EvidenceStore(con, b.sha256)
    with pytest.raises(Conflict):
        slow._work(board, Tools(b, store), Validator(store, b.known_names()), task)
    stale = con.execute("SELECT kind FROM thread WHERE task_id=? AND author='triage-1' AND kind IN "
                        "('claim', 'evidence', 'rejected', 'dropped')", (tid,)).fetchall()
    assert stale == []  # they would be read as the new owner's: review takes every post of the attempt
    assert board.get(tid)["owner"] == "triage-2"


def test_a_transaction_inside_a_transaction_is_one(tmp_path):
    con = connect(str(tmp_path / "t.db"))
    board = Board(con)
    tid = board.add("triage", "binary")
    with pytest.raises(RuntimeError):
        with tx(con):
            board.post(tid, "w", "comment", {"text": "half"})
            with tx(con):
                board.post(tid, "w", "comment", {"text": "an attempt"})
            raise RuntimeError("killed between two posts")
    assert board.thread(tid) == []


# ------------------------------------------------------------------ F8: the judge sees every claim's record
class _Recorder(llm.OpenAICompatModel):
    """A judge with a small context that records the prompt it would send."""

    def __init__(self, n_ctx):
        super().__init__("http://127.0.0.1:9/v1")
        self._n_ctx, self.prompts = n_ctx, []

    def _chat(self, messages, schema, **kw):
        self.prompts.append(messages[-1]["content"])
        n = schema["properties"]["verdicts"]["minItems"]
        return {"verdicts": [{"reason": "", "line": "", "supported": True}] * n}


def test_every_claims_record_reaches_a_judge_with_a_small_context(store):
    claims = []
    for k in range(4):  # four claims, each quoting three far-apart lines of its own long record
        base = 0x10000 * (k + 1)
        lines = [f"{base + 4 * i:#x}: mov qword ptr [rsp+{8 * i:#x}], rax  ; " + f"filler {i} of record {k} " * 5
                 for i in range(240)]
        cites = []
        for j, at in enumerate((20, 120, 220)):
            lines[at] = f"{base + 4 * at:#x}: call 0x9000  ; <marker_{k}_{j}@plt> " + "padding " * 14
            cites.append({"ev": None, "quote": f"<marker_{k}_{j}@plt>"})
        ev = store.put("disasm.range", "1", {"k": k}, "\n".join(lines), {}, base, base + 0x1000)
        claims.append(_claim(f"sub_{base:x} calls three markers.", [dict(c, ev=ev) for c in cites]))
    judge = _Recorder(n_ctx=2048)
    verdicts, _ = judge_claims(store, judge, claims)
    assert verdicts == [True] * 4
    for k in range(4):  # cut at the end, the prompt lost the last claim's lines
        for j in range(3):
            assert f"<marker_{k}_{j}@plt>" in judge.prompts[0], (k, j)


def test_evidence_that_does_not_fit_is_cut_per_record_not_at_the_end():
    texts = [f"[ev:{k}] header {k}\n" + "x" * 900 for k in range(5)]
    out = llm.fit_evidence(texts, 1000)
    assert len(out) <= 1000 and all(f"header {k}" in out for k in range(5))
    assert llm.fit_evidence(texts[:1], 5000) == texts[0]


# ------------------------------------------------------------------ F9: small ones
def test_an_extra_judge_vote_does_not_move_the_shared_judges_seed():
    seen = []

    class Judge:
        seed = 5

        def judge_explained(self, claims, texts):
            seen.append((shared.seed, self.seed))
            return [(True, "", "")] * len(claims)

    shared = Judge()
    _vote(shared, [{"claim": "a"}, {"claim": "b"}], [], 1)
    assert seen == [(5, 6)]  # the vote used seed + 1; the object every verifier thread shares kept its own


def test_a_busy_server_is_asked_again_not_counted_as_a_bad_reply():
    class Reply:
        is_redirect = False

        def __init__(self, status):
            self.status_code = status

        def raise_for_status(self):
            if self.status_code >= 400:
                raise llm.requests.HTTPError(str(self.status_code))

    m = llm.OpenAICompatModel("http://127.0.0.1:9/v1")
    m.retry_delays = (0,)
    replies = [Reply(429), Reply(200)]
    m.session.post = lambda *a, **k: replies.pop(0)
    assert m._post({}).status_code == 200 and not replies
    m.session.post = lambda *a, **k: Reply(429)
    with pytest.raises(llm.ModelUnavailable):  # still busy: the task is given back, not failed
        m._post({})


def test_a_log_row_lands_in_the_table_not_under_its_footnote(tmp_path):
    p = tmp_path / "ACCURACY.md"
    p.write_text("# Log\n\n| date | kept true |\n|---|---|\n| 2026-12-08 | 37/52 |\n\n¹ Regraded after review.\n")
    accuracy.append_log(str(p), "| 2026-12-11 | 40/52 |")
    lines = p.read_text().splitlines()
    assert lines[lines.index("| 2026-12-08 | 37/52 |") + 1] == "| 2026-12-11 | 40/52 |"
    assert lines[-1] == "¹ Regraded after review."


def test_scope_needs_an_address_the_cited_record_confirms(store):
    page = store.put("disasm.range", "1", {"lo": 0x1000}, "; function sub_1000 [0x1000, 0x1010) page 1/1\n"
                     "0x1000: xor eax, eax\n0x1002: ret", {}, 0x1000, 0x1010)
    note = store.put("strings.list", "1", {}, '0x3000: "usage: tool FILE"', [])
    task = {"id": 7, "kind": "func", "key": "0x1000", "lo": 0x1000, "hi": 0x1010, "attempts": 1, "payload": {}}

    def thread(cite, text='The program holds the text "usage: tool FILE".'):
        c = _claim(text, [cite], "hypothesis")
        return [{"kind": "evidence", "body": {"attempt": 1, "ev": [page, note]}},
                {"kind": "claim", "body": {"attempt": 1, "claim": c, "by": "model"}}]

    v = Validator(store)
    # an address typed beside a quote from a record with no range and no such line used to count as "inside"
    ok, reasons, _, _ = review(task, thread({"ev": note, "addr": "0x1004", "quote": '"usage: tool FILE"'}), store, v)
    assert not ok and any("no claim cites evidence inside" in r for r in reasons), reasons
    ok, reasons, _, _ = review(task, thread({"ev": page, "addr": "0x1000", "quote": "0x1000: xor eax, eax"},
                                            "sub_1000 clears eax and returns."), store, v)
    assert ok and not any("no claim cites evidence inside" in r for r in reasons), reasons

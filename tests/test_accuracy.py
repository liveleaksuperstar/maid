"""Truth-rate work (docs/ACCURACY.md): disassembly notes, validator rule 7, the claim bank and replay."""

import os
import shutil
import subprocess

import pytest
from conftest import CC, HERE

from maid import accuracy, glosses
from maid.binary import Binary
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.inventory import inventory
from maid.tools import Tools
from maid.validator import Validator

BANK = os.path.join(HERE, "..", "bench", "accuracy")


def test_idiom_notes():
    assert "sign bit" in glosses.idiom_note("shr eax, 0x1f")
    assert "sign bit" in glosses.idiom_note("shr rax, 0x3f")
    assert "-1 if it was negative" in glosses.idiom_note("sar ecx, 0x1f")
    assert glosses.idiom_note("lea ecx, [rcx+rcx*2]") == "{ecx = rcx * 3}"
    assert glosses.idiom_note("lea eax, [rdi+rsi]") == "{eax = rdi + rsi, no memory read}"
    assert glosses.idiom_note("lea rax, [rip+0x10]") is None
    assert glosses.idiom_note("setne al") == "{al = 1 if not equal (non-zero), else 0}"
    assert glosses.idiom_note("mov edi, 0x258") == "{0x258 = 600}"
    assert glosses.idiom_note("mov edi, 1") is None and glosses.idiom_note("sub rsp, 0x20") is None
    assert glosses.idiom_note("shr rax, 0x1f") is None  # 33 bits left, not the sign
    assert glosses.idiom_note("sar eax, 0x3f") is None
    assert "division by 3" in glosses.idiom_note("imul rax, rax, 0x55555556", (0x55555556,))
    assert glosses.idiom_note("mov rax, 0x1aaaaaaab", (0x1AAAAAAAB,)) is None  # not a 32-bit magic
    assert glosses.idiom_note("mov rax, fs:[0x28]") == glosses.CANARY_NOTE
    assert glosses.idiom_note("sub rax, fs:[0x28]") == glosses.CANARY_NOTE
    assert glosses.idiom_note("mov eax, 1") is None


def test_import_notes():
    assert "shell command" in glosses.import_note("system@plt")
    assert glosses.import_note("system") is None  # a local function named system: unknown
    assert "canary" in glosses.import_note("__stack_chk_fail@plt")
    assert "read(fd, buf, n)" in glosses.import_note("read@plt")
    assert glosses.import_note("my_helper") is None


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """globals.c (a table of function pointers, a table of strings) and a function with a canary."""
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    d = tmp_path_factory.mktemp("acc")
    src = d / "canary.c"
    src.write_text("#include <stdio.h>\n#include <unistd.h>\n"
                   "int get(void){char b[64]; long n = read(0, b, sizeof b); return n > 0 ? b[0] : 0;}\n"
                   "int main(void){return get();}\n")
    out = {}
    for name, path, flags in (("globals", os.path.join(HERE, "fixtures", "globals.c"), []),
                              ("canary", str(src), ["-fstack-protector-all"])):
        exe = str(d / name)
        subprocess.run([CC, "-O1", "-fno-inline", *flags, "-o", exe, path], check=True)
        out[name] = exe
    return out


def _tools(path, tmp_path):
    b = Binary(path)
    return b, Tools(b, EvidenceStore(connect(str(tmp_path / "t.db")), b.sha256))


def test_a_function_called_through_a_table_has_a_reference(built, tmp_path):
    """sub_1630 'is not called by any other function' was kept on the graded run: xrefs.to showed
    no references, because the only one is a pointer in the ops[] table."""
    b, t = _tools(built["globals"], tmp_path)
    add = next(a for a, (n, _) in b.symbols.items() if n == "add")
    text = t.store.get(t.xrefs_to(add))["text"]
    assert "holds a pointer to" in text and "total references=0" not in text, text


def test_a_table_of_strings_is_shown(built, tmp_path):
    b, t = _tools(built["globals"], tmp_path)
    main = next(i for i in inventory(b) if i.name == "main")
    text = "\n".join(t.store.get(e)["text"] for e in t.disasm_range(main.lo, main.hi))
    if "reltable" in text:  # clang stores the table as 32-bit offsets, not pointers
        pytest.skip("relative string table")
    assert '"alpha-command"' in text, text


def test_canary_and_imports_are_annotated(built, tmp_path):
    b, t = _tools(built["canary"], tmp_path)
    get = next(i for i in inventory(b) if i.name == "get")
    text = "\n".join(t.store.get(e)["text"] for e in t.disasm_range(get.lo, get.hi))
    assert glosses.CANARY_NOTE in text, text
    assert "{reads up to n bytes" in text, text
    cfg = t.store.get(t.cfg_view(get.lo))["text"]
    assert "stack canary changed" in cfg, cfg


def _rec(store, tool, text, lo=0x1000, hi=0x1100):
    return store.put(tool, "test", {"t": text[:20]}, text, {}, lo, hi)


def test_rule_7_readings(tmp_path):
    store = EvidenceStore(connect(str(tmp_path / "r.db")), "sha")
    v = Validator(store)
    page = _rec(store, "disasm.range", "; function sub_1000\n0x1004: mov rax, fs:[0x28]\n0x1008: mov edi, 0x258\n"
                                       "0x1010: call 0x1080  ; <system@plt>\n0x1020: ret")
    xr = _rec(store, "xrefs.to", "; references to 0x1000 <sub_1000>\n"
                                 "[0x3da0] holds a pointer to 0x1000 (in .data.rel.ro): it can be called\n"
                                 "total references=1", None, None)
    none = _rec(store, "xrefs.to", "; references to 0x1000 <sub_1000>\ntotal references=0", None, None)

    def check(text, cites):
        return v.check({"claim": text, "kind": "behavior", "confidence": "high", "cites": cites})

    canary = [{"ev": page, "addr": "0x1004", "quote": "0x1004: mov rax, fs:[0x28]"}]
    assert not check("sub_1000 compares its input against a threshold in fs:[0x28].", canary).ok
    assert check("sub_1000 loads the stack canary from fs:[0x28].", canary).ok
    assert not check("sub_1000 is not called by any other function.",
                     [{"ev": xr, "quote": "total references=1"}]).ok
    assert check("sub_1000 is not called by any other function.",
                 [{"ev": none, "quote": "total references=0"}]).ok
    sleep = [{"ev": page, "addr": "0x1008", "quote": "0x1008: mov edi, 0x258"}]
    assert not check("sub_1000 sleeps 0x258 (400 seconds).", sleep).ok
    assert check("sub_1000 loads 0x258 (600 seconds) into edi.", sleep).ok
    assert not check("sub_1000 sleeps 0x258 (600 seconds).", sleep).ok  # rule 8: no sleep call is cited
    # another fact, not a conversion (rule 4c still asks that the 10 be in the evidence: review A3)
    assert not any("in decimal" in e for e in check("sub_1000 reads the table at 0x258 (10 cases).", sleep).errors)
    assert check("sub_1000 reads the field at offset 0x258 (4 bytes).", sleep).ok  # a size, not a conversion
    assert check("sub_1000 reads the field at offset 0x258 (600 bytes).", sleep).ok
    assert not check("sub_1000 sleeps for 0x258 (400) seconds.", sleep).ok
    assert not check("sub_1000 passes 400 (0x258) to sleep.", sleep).ok
    call = [{"ev": page, "addr": "0x1010", "quote": "0x1010: call 0x1080"}]
    assert not check("sub_1000 makes no calls and returns.", call).ok
    assert check("sub_1000 runs a shell command.", call).ok


def test_the_committed_bank_scores_as_graded():
    rows = accuracy.load(os.path.join(BANK, "combo-4b-20261208.jsonl"))
    s = accuracy.score(rows)
    assert (s["graded"], s["true"], s["kept"], s["kept_true"]) == (100, 60, 52, 37)
    assert (s["false_caught"], s["true_lost"]) == (25, 23)
    assert "| 37/52 (71%, 58-82%) | 15 |" in accuracy.log_row(s, "baseline", "qwen3.5-4b", "combo", "2026-12-08")
    assert s["kept_true_ci"] == (0.577, 0.817)  # the 95% Wilson interval (review A1)


class _DisputeAll:
    def judge_explained(self, claims, evidence):
        assert evidence and all(isinstance(e, str) for e in evidence)
        return [(False, "no", "") for _ in claims]


def test_replay_and_sheet_on_the_committed_run():
    con = connect(os.path.join(BANK, "combo-4b-20261208.db"))
    rows = accuracy.load(os.path.join(BANK, "combo-4b-20261208.jsonl"))
    names = Binary(os.path.join(BANK, "combo.strip")).known_names()
    same = accuracy.replay(rows, con, None, names)
    assert all(r["replay_kept"] in (True, False) for r in same)
    assert not any(r["replay_kept"] and not r["kept"] for r in same)  # without a judge, strikes stand
    harsh = accuracy.replay(rows, con, _DisputeAll(), names)
    kept = [r for r in harsh if r["replay_kept"]]
    assert all(r.get("replay_claim_kind") not in ("behavior", "identity", "hypothesis") for r in kept)
    sheet = accuracy.sheet(con, 100, 1, rows)
    assert len(sheet) == 100 and sum(r["true"] is not None for r in sheet) == 100  # seed 1 draws the bank again
    fresh = accuracy.sheet(con, 5, 2)
    assert all(r["true"] is None for r in fresh)


class _Votes:
    """Disputes claim 0 always, claim 1 only when it is listed first."""
    judge_votes = 2

    def __init__(self):
        self.seen = []

    def judge_explained(self, claims, evidence):
        self.seen.append(evidence)
        return [(False if c["claim"] == "a" or (c["claim"] == "b" and k == 0) else True, "", "")
                for k, c in enumerate(claims)]


def test_votes_strike_only_what_every_answer_disputes(tmp_path):
    from maid.verify import judge_claims
    store = EvidenceStore(connect(str(tmp_path / "v.db")), "sha")
    ev = _rec(store, "disasm.range", "0x1000: ret")
    proven = _rec(store, "rules.proven", "; claims proven by the rules for this task\nsub_1000 returns.")
    j = _Votes()
    claims = [{"claim": x, "kind": "behavior", "cites": [{"ev": ev, "quote": "0x1000: ret"}]} for x in "bac"]
    verdicts, _ = judge_claims(store, j, claims, [proven])
    assert verdicts == [True, False, True]  # "b" was disputed only when listed first
    assert len(j.seen) == 2 and "sub_1000 returns." in j.seen[0][-1]


def test_each_extra_vote_is_a_different_request(tmp_path):
    from maid.verify import judge_claims
    store = EvidenceStore(connect(str(tmp_path / "w.db")), "sha")
    ev = _rec(store, "disasm.range", "0x1000: ret")

    class J:
        judge_votes, seed = 4, 1

        def __init__(self):
            self.asked = []

        def judge_explained(self, claims, evidence):
            self.asked.append(([c["claim"] for c in claims], self.seed))
            return [(c["claim"] != "b", "", "") for c in claims]

    j = J()
    claims = [{"claim": x, "kind": "behavior", "cites": [{"ev": ev, "quote": "0x1000: ret"}]} for x in "abc"]
    verdicts, _ = judge_claims(store, j, claims)
    assert verdicts == [True, False, True]  # mapped back to the claims' own order every time
    assert len(set(map(tuple, (a for a, _ in j.asked)))) == 4 and [s for _, s in j.asked] == [1, 2, 3, 4]
    assert j.seed == 1
    one = J()
    judge_claims(store, one, claims[:1])
    assert len({s for _, s in one.asked}) == 4  # one claim has one order, so the seed tells the votes apart


def test_call_lines_say_which_value_goes_in_which_argument():
    from types import SimpleNamespace as I
    from maid.glosses import call_args

    def ins(text, flow="other", refs=()):
        return I(text=text, flow=flow, refs=list(refs), addr=0x1000)
    outer = [ins("mov rsi, rdi"), ins("mov edi, 0x3"), ins("call 0x18ea", "call")]
    assert call_args(outer, 2) == "{args: 1st edi = 0x3, 2nd rsi = rdi}"
    switch = [ins("lea esi, [rdi+0x1]"), ins("call 0x1974", "call")]
    assert call_args(switch, 1) == "{args: 2nd esi = rdi+0x1}"  # arithmetic, not an address
    flow = [ins("lea rsi, [rsp+0x40]"), ins("mov edx, 0xff"), ins("xor edi, edi"), ins("call 0x10a0", "call")]
    assert call_args(flow, 3) == "{args: 1st edi = 0, 2nd rsi = address of stack rsp+0x40, 3rd edx = 0xff}"
    # only what is set since the last call or jump, and Windows x64 puts the 1st argument in rcx
    win = [ins("mov ecx, 0x5"), ins("call 0x2000", "call"), ins("mov ecx, 0x7"), ins("call 0x3000", "call")]
    assert call_args(win, 3, win64=True) == "{args: 1st ecx = 0x7}"
    assert call_args(win, 2) is None


def test_argument_ordinals_must_fit_the_register(tmp_path):
    store = EvidenceStore(connect(str(tmp_path / "o.db")), "sha")
    ev = _rec(store, "disasm.range", "; function sub_18f7\n0x1005: mov edi, 0x3\n0x100a: call 0x18ea")
    check = lambda t: Validator(store).check({"claim": t, "kind": "behavior", "cites": [
        {"ev": ev, "addr": "0x100a", "quote": "0x100a: call 0x18ea"}]})
    assert not check("sub_18f7 calls sub_18ea at 0x100a, passing the pointer as the first argument (rsi).").ok
    assert check("sub_18f7 calls sub_18ea at 0x100a with 3 as the first argument (edi).").ok
    assert check("sub_18f7 calls sub_18ea at 0x100a with the pointer as the second argument (rsi).").ok
    assert check("On Windows the first argument (rcx) is the handle; sub_18f7 calls sub_18ea at 0x100a.").ok


def test_a_role_cites_what_shows_it(tmp_path):
    store = EvidenceStore(connect(str(tmp_path / "r.db")), "sha")
    run_it = _rec(store, "disasm.range", "; function sub_1000\n0x1000: sub rsp, 0x8\n"
                                         "0x1004: call 0x1050  ; <system@plt> {runs a shell command: system(command)}")
    check = lambda t: Validator(store).check({"claim": t, "kind": "behavior", "cites": [
        {"ev": run_it, "addr": "0x1004", "quote": "0x1004: call 0x1050"}]})
    # the graded run kept "a minimal wrapper around the system call interface for printing a string"
    assert not check("sub_1000 calls system@plt at 0x1004 as a wrapper for printing a string.").ok
    assert check("sub_1000 calls system@plt at 0x1004 to run a shell command.").ok
    assert check("sub_1000 runs a command through system@plt at 0x1004 and prints nothing.").ok
    assert check("sub_1000 calls system@plt at 0x1004 without logging the command.").ok
    assert not check("sub_1000 calls system@plt at 0x1004 to exfiltrate data.").ok


def test_the_vote_tally_counts_supports_without_changing_verdicts(tmp_path):
    from maid.verify import judge_claims
    store = EvidenceStore(connect(str(tmp_path / "w.db")), "sha")
    ev = _rec(store, "disasm.range", "0x1000: ret")

    class J:
        judge_votes, seed = 3, 1

        def judge_explained(self, claims, evidence):
            s = self.seed
            # "a" always supported, "b" never, "c" supported on the first vote only, "d" never answered
            return [({"a": True, "b": False, "c": s == 1, "d": None}[c["claim"]], "", "") for c in claims]

    claims = [{"claim": x, "kind": "behavior", "cites": [{"ev": ev, "quote": "0x1000: ret"}]} for x in "abcd"]
    tally: list = []
    verdicts, _ = judge_claims(store, J(), claims, None, tally)
    assert verdicts == [True, False, True, None]
    assert tally == [[3, 3], [0, 3], [1, 3], [0, 0]]
    assert judge_claims(store, J(), claims)[0] == verdicts

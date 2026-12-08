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
    assert glosses.idiom_note("lea eax, [rdi+rsi]") is None  # a plain sum: nothing to explain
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
    page = _rec(store, "disasm.range", "; function sub_1000\n0x1004: mov rax, fs:[0x28]\n"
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
    call = [{"ev": page, "addr": "0x1010", "quote": "0x1010: call 0x1080"}]
    assert not check("sub_1000 makes no calls and returns.", call).ok
    assert check("sub_1000 runs a shell command.", call).ok


def test_the_committed_bank_scores_as_graded():
    rows = accuracy.load(os.path.join(BANK, "combo-4b-20261208.jsonl"))
    s = accuracy.score(rows)
    assert (s["graded"], s["true"], s["kept"], s["kept_true"]) == (100, 60, 52, 37)
    assert (s["false_caught"], s["true_lost"]) == (25, 23)
    assert "| 37/52 (71%) | 15 |" in accuracy.log_row(s, "baseline", "qwen3.5-4b", "combo", "2026-12-08")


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

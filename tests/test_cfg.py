import json

from maid.binary import Binary, Insn
from maid.cfg import build, condition
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.inventory import inventory
from maid.tools import Tools


def ins(text, mnemonic, flow="other", target=None):
    return Insn(0x1000, 2, text, mnemonic, flow, target)


def test_conditions_read_the_way_the_jump_goes():
    jle = ins("jle short 0x10", "jle", "cjump", 0x10)
    assert condition(ins("cmp edi, 1", "cmp"), jle) == "edi <= 1"
    assert condition(ins("test eax, eax", "test"), ins("je 0x10", "je", "cjump", 0x10)) == "eax == 0"
    assert condition(ins("test al, 4", "test"), ins("jne 0x10", "jne", "cjump", 0x10)) == "(al & 4) != 0"
    assert condition(ins("cmp qword ptr [0x3fe0], 0", "cmp"), ins("ja 0x10", "ja", "cjump", 0x10)) == \
        "[0x3fe0] >u 0"
    assert condition(None, jle) == "flags (jle) taken"


def test_cfg_view_of_main_states_both_exits(elf_pair, tmp_path):
    b = Binary(elf_pair[0])
    store = EvidenceStore(connect(str(tmp_path / "c.db")), b.sha256)
    tools = Tools(b, store)
    main = next(i for i in inventory(b) if i.name == "main")
    text = store.get(tools.call("cfg.view", {"addr": f"{main.lo:#x}"})[0])["text"]
    assert 'call puts@plt after loading "usage: sample <password>"' in text
    assert 'call puts@plt after loading "Access denied"' in text
    assert "call exit@plt (does not return)" in text
    blocks = build(b, main.lo, main.hi)
    assert blocks[0].start == main.lo and all(bl.insns for bl in blocks)
    assert {s for bl in blocks for s in bl.succs} <= {bl.start for bl in blocks}


def test_branch_claims_reach_the_report(elf_pair, tmp_path):
    from maid.cli import main as cli

    out = str(tmp_path / "o")
    assert cli(["run", elf_pair[1], "--out", out, "--quiet"]) == 0
    data = json.load(open(f"{out}/report.json"))
    claims = [c["claim"] for t in data["tasks"] for c in t["claims"]]
    assert any('which calls puts@plt after loading "usage: sample <password>"' in c for c in claims)
    assert any('"Access denied"' in c and c.startswith("In sub_") for c in claims)


import shutil
import subprocess

import pytest


@pytest.mark.parametrize("cc,flags", [
    ("gcc", ["-O2"]), ("gcc", ["-O2", "-fno-pic", "-no-pie"]), ("gcc", ["-O2", "-m32"]),
    ("gcc", ["-O2", "-m32", "-fno-pic", "-no-pie"]), ("clang", ["-O2"]), ("clang", ["-O2", "-m32"]),
])
def test_switch_tables_resolve_to_their_cases(tmp_path, cc, flags):
    import os

    if shutil.which(cc) is None:
        pytest.skip(f"{cc} not available")
    exe = str(tmp_path / "sw")
    src = os.path.join(os.path.dirname(__file__), "fixtures", "switch.c")
    if subprocess.run([cc, *flags, "-o", exe, src], capture_output=True).returncode:
        pytest.skip("cannot build this target")
    b = Binary(exe)
    f = next(a for a, (n, _) in b.symbols.items() if n == "f")
    size = b.symbols[f][1]
    tables = {a: v for a, v in b.jump_tables().items() if f <= a < f + size}
    assert len(tables) == 1
    _, targets = next(iter(tables.values()))
    assert len(targets) == 7 and all(f <= t < f + size for t in targets)
    blocks = build(b, f, f + size)
    switch = next(bl for bl in blocks if bl.insns[-1].flow == "ijump")
    assert set(switch.succs) == set(targets)  # every case block is reachable in the CFG
    from maid.inventory import inventory
    assert not any(i.kind == "func" and i.lo in targets for i in inventory(Binary(exe)))

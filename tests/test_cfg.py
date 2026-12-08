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

"""Decompiled C as the first thing the writer reads (idea 4), and the optional Ghidra wrapper."""

import importlib.util
import json
import os
import pathlib

import pytest

from maid.binary import Binary
from maid.db import connect
from maid.evidence import EvidenceStore

ROOT = pathlib.Path(__file__).resolve().parent.parent
WRAPPER = ROOT / "integrations" / "ghidra" / "maid_decompile.py"


def _wrapper():
    spec = importlib.util.spec_from_file_location("maid_decompile", WRAPPER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_pseudo_c_is_pinned_first_with_its_reading_rules(elf_pair, tmp_path):
    from maid.agent import build_messages, shown_evidence
    from maid.decompiled import import_file
    from maid.inventory import inventory
    from maid.roles import make_context
    from maid.tools import Tools

    b = Binary(elf_pair[1])
    main_fn = next(i for i in inventory(Binary(elf_pair[0])) if i.name == "main")
    export = tmp_path / "d.json"
    c = 'int FUN_main(int argc, char **argv) {\n  if (argc < 2) { puts("usage"); return 1; }\n' + "  x++;\n" * 3000 + "}"
    export.write_text(json.dumps({"tool": "Ghidra 11.0.3", "sha256": b.sha256,
                                  "functions": [{"rva": f"{main_fn.lo - b.image_base:#x}", "name": "FUN_main", "c": c}]}))
    store = EvidenceStore(connect(str(tmp_path / "x.db")), b.sha256)
    assert import_file(store, b, str(export)) == 1
    task = {"id": 1, "kind": "func", "lo": main_fn.lo, "hi": main_fn.hi, "payload": {"name": "main"}, "attempts": 1}
    ctx = make_context(Tools(b, store), task)
    shown, _ = shown_evidence(ctx)
    tools = [store.get(ev)["tool"] for ev, _ in shown]
    assert tools[0] == "func.decompile" and "disasm.range" in tools  # C first, the disassembly still shown
    assert len(shown[0][1]) <= 5000 + 200  # a long function's C leaves room for its disassembly
    text = build_messages(ctx)[1]["content"]
    assert "decompiler's C for this function" in text and text.index("func.decompile") < text.index("disasm.range")


def test_no_pseudo_c_no_reading_rules(elf_pair, tmp_path):
    from maid.agent import build_messages
    from maid.inventory import inventory
    from maid.roles import make_context
    from maid.tools import Tools

    b = Binary(elf_pair[1])
    f = next(i for i in inventory(Binary(elf_pair[0])) if i.name == "main")
    store = EvidenceStore(connect(str(tmp_path / "y.db")), b.sha256)
    ctx = make_context(Tools(b, store), {"id": 1, "kind": "func", "lo": f.lo, "hi": f.hi, "payload": {}})
    assert "decompiler's C" not in build_messages(ctx)[1]["content"]


def test_wrapper_fails_cleanly_without_ghidra(tmp_path, monkeypatch, capsys):
    w = _wrapper()
    monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path))  # no analyzeHeadless anywhere
    prog = tmp_path / "prog"
    prog.write_bytes(b"\x7fELF")
    out = tmp_path / "out.json"
    assert w.main([str(prog), "--out", str(out)]) == 2
    assert "Ghidra not found" in capsys.readouterr().err and not out.exists()
    assert w.main([str(tmp_path / "missing"), "--out", str(out)]) == 2


def test_wrapper_reports_a_ghidra_that_writes_nothing(tmp_path, monkeypatch, capsys):
    """A failing analyzeHeadless (here a stand-in script) gives exit 3 and no export file."""
    w = _wrapper()
    fake = tmp_path / "ghidra" / "support" / "analyzeHeadless"
    fake.parent.mkdir(parents=True)
    fake.write_text("#!/bin/sh\necho 'ERROR something broke'\nexit 1\n")
    fake.chmod(0o755)
    prog = tmp_path / "prog"
    prog.write_bytes(b"\x7fELF")
    out = tmp_path / "out.json"
    monkeypatch.setenv("JAVA_HOME", str(tmp_path))
    assert w.main([str(prog), "--out", str(out), "--ghidra", str(tmp_path / "ghidra")]) == 3
    err = capsys.readouterr().err
    assert "without a usable export" in err and "something broke" in err and not out.exists()


@pytest.mark.skipif(not os.environ.get("GHIDRA_INSTALL_DIR"), reason="needs Ghidra (set GHIDRA_INSTALL_DIR)")
def test_wrapper_with_real_ghidra(elf_pair, tmp_path):
    from maid.decompiled import import_file

    out = tmp_path / "e.json"
    assert _wrapper().main([elf_pair[1], "--out", str(out), "--timeout", "600"]) == 0
    b = Binary(elf_pair[1])
    store = EvidenceStore(connect(str(tmp_path / "g.db")), b.sha256)
    assert import_file(store, b, str(out)) >= 3

import io
import json
import os
import shutil
import subprocess

import pytest

from macho_builder import build, build_fat
from maid.binary import Binary
from maid.coordinator import Coordinator
from maid.heuristic import HeuristicModel
from maid.mcp_server import Server, serve
from maid.report import collect, markdown


def dissect(path, tmp_path):
    c = Coordinator(str(tmp_path / "r.db"), Binary(path), HeuristicModel(), log=lambda *_: None, timeout=60)
    return c, c.run()


@pytest.mark.parametrize("fat", [False, True], ids=["thin", "fat"])
def test_macho_executable(tmp_path, fat):
    p = tmp_path / "tiny"
    p.write_bytes(build_fat() if fat else build())
    b = Binary(str(p))
    assert (b.format, b.arch, b.file_type) == ("Mach-O 64", "x86-64", "MH_EXECUTE")
    assert b.entry == 0x100000400 and {"puts", "exit"} <= b.imports
    assert b.plt_names() == {0x100000500: "puts", 0x100000506: "exit"}
    c, res = dissect(str(p), tmp_path)
    assert res.status == "complete" and res.coverage.functions_total == 2
    md = markdown(collect(c.con))
    assert "puts@stub" in md and '"hi from macho"' in md and "`helper`" in md


@pytest.mark.skipif(shutil.which("clang") is None, reason="clang not available")
def test_macho_object_from_clang(tmp_path):
    src = os.path.join(os.path.dirname(__file__), "fixtures", "sample.c")
    out = str(tmp_path / "s.o")
    r = subprocess.run(["clang", "-target", "x86_64-apple-macos11", "-O1", "-fno-inline", "-c", src, "-o", out],
                       capture_output=True)
    if r.returncode:
        pytest.skip("clang cannot target Mach-O here")
    b = Binary(out)
    assert b.file_type == "MH_OBJECT"
    names = {n for n, _ in b.symbols.values()}
    assert {"main", "check_password", "greet", "checksum"} <= names
    c, res = dissect(out, tmp_path)
    assert res.status == "complete"
    assert res.coverage.functions_total == 4  # relocated calls must not invent functions
    assert "strcmp@reloc" in markdown(collect(c.con))


def rpc(server, method, params=None, mid=1):
    return server.handle({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}})


def call(server, name, args):
    r = rpc(server, "tools/call", {"name": name, "arguments": args})["result"]
    return r, r["content"][0]["text"]


def test_mcp_end_to_end(tmp_path, monkeypatch, elf_pair):
    monkeypatch.setenv("MAID_HOME", str(tmp_path / "home"))
    s = Server()
    init = rpc(s, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})["result"]
    assert init["protocolVersion"] == "2025-06-18" and "tools" in init["capabilities"]
    names = {t["name"] for t in rpc(s, "tools/list")["result"]["tools"]}
    assert {"maid_open", "maid_tool", "maid_validate", "maid_dissect", "maid_board", "maid_report"} <= names

    r, text = call(s, "maid_tool", {"tool": "bin.info"})
    assert r["isError"] and "open a binary" in text
    r, text = call(s, "maid_open", {"path": elf_pair[1]})
    assert not r["isError"] and json.loads(text)["format"] == "ELF64"

    _, text = call(s, "maid_tool", {"tool": "bin.info"})
    ev = json.loads(text)["evidence"][0]
    line = next(ln for ln in ev["preview"].splitlines() if ln.startswith("entry: "))
    good = {"claim": f"Execution starts at {line[7:]}.", "kind": "data", "confidence": "high",
            "cites": [{"ev": ev["ev"], "quote": line}]}
    _, text = call(s, "maid_validate", {"claim": good})
    assert json.loads(text)["ok"]
    _, text = call(s, "maid_validate", {"claim": good | {"claim": "Execution starts at 0x41414141."}})
    assert not json.loads(text)["ok"]

    _, text = call(s, "maid_dissect", {"wait": True, "timeout": 120})
    assert json.loads(text)["status"] == "complete"
    _, text = call(s, "maid_report", {})
    assert "coverage complete" in text and "## What maid knows" in text
    assert rpc(s, "nope")["error"]["code"] == -32601


def test_mcp_stdio_framing(tmp_path, monkeypatch):
    monkeypatch.setenv("MAID_HOME", str(tmp_path))
    inp = io.StringIO("\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "x"}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        "not json",
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
    ]) + "\n")
    out = io.StringIO()
    serve(inp, out)
    replies = [json.loads(x) for x in out.getvalue().splitlines()]
    assert [r.get("id") for r in replies] == [1, None, 2]
    assert replies[0]["result"]["protocolVersion"] == "2025-06-18"
    assert replies[1]["error"]["code"] == -32700


def _cc(tmp_path, args, out):
    if shutil.which(args[0]) is None:
        pytest.skip(f"{args[0]} not available")
    src = os.path.join(os.path.dirname(__file__), "fixtures", "sample.c")
    r = subprocess.run(args + ["-O1", "-fno-inline", src, "-o", out], capture_output=True)
    if r.returncode:
        pytest.skip(f"cannot build with {' '.join(args)}")
    return out


@pytest.mark.parametrize("args", [["gcc", "-c"], ["gcc", "-m32", "-c"], ["clang", "-target", "i386-apple-macos10.10", "-c"]],
                         ids=["elf64-object", "elf32-object", "macho32-object"])
def test_object_files_get_unique_addresses_and_named_calls(tmp_path, args):
    out = _cc(tmp_path, args, str(tmp_path / "s.o"))
    b = Binary(out)
    names = {n for n, _ in b.symbols.values()}
    assert {"main", "check_password", "greet", "checksum"} <= names
    c, res = dissect(out, tmp_path)
    assert res.status == "complete"
    # the four C functions, plus the 32-bit PIC thunks (__x86.get_pc_thunk.*) gcc emits
    assert res.coverage.functions_total == len([a for a in b.symbols if b.in_code(a)])
    assert len(set(b.sections[i].addr for i in range(len(b.sections)))) == len(b.sections)
    # section-relative relocations resolve: the password string is referenced from check_password
    md = markdown(collect(c.con))
    assert '"hunter2-maid"' in md and ".LC0" not in md


def test_elf32_stripped_matches_answer_key(tmp_path):
    from maid.evaluate import score

    full = _cc(tmp_path, ["gcc", "-m32"], str(tmp_path / "s32"))
    stripped = str(tmp_path / "s32.stripped")
    shutil.copy(full, stripped)
    subprocess.run(["strip", stripped], check=True)
    c, res = dissect(stripped, tmp_path)
    assert res.status == "complete"
    s = score(c.con, full)
    assert s.boundary_recall == 1.0 and s.call_graph_recall == 1.0
    # i386 PIC: GOT-relative strings, PLT names via ebx, and main found through _start's GOT slot
    md = markdown(collect(c.con))
    main = next(a for a, (n, _) in Binary(full).symbols.items() if n == "main")
    assert '"hunter2-maid"' in md and "strcmp@plt" in md
    assert f"sub_{main:x} is probably main" in md
    assert "runtime stub register_tm_clones" in md


@pytest.mark.parametrize("triple", ["x86_64-pc-windows-msvc", "i686-pc-windows-msvc"])
def test_coff_objects_from_clang(tmp_path, triple):
    if shutil.which("clang") is None:
        pytest.skip("clang not available")
    src = os.path.join(os.path.dirname(__file__), "fixtures", "sample.c")
    out = str(tmp_path / "s.obj")
    r = subprocess.run(["clang", "-target", triple, "-O1", "-fno-inline", "-c", src, "-o", out], capture_output=True)
    if r.returncode:
        pytest.skip("clang cannot target COFF here")
    b = Binary(out)
    assert b.format == "COFF" and b.file_type == "COFF_OBJ"
    names = {n.lstrip("_") for n, _ in b.symbols.values()}
    assert {"main", "check_password", "greet", "checksum"} <= names
    c, res = dissect(out, tmp_path)
    assert res.status == "complete" and res.coverage.functions_total == 4
    md = markdown(collect(c.con))
    assert '"hunter2-maid"' in md and "strcmp@reloc" in md and "DJB2_HASH" in md


def test_coff_lookalike_garbage_is_rejected(tmp_path):
    import struct

    from maid.binary import UnsupportedBinary

    bad = tmp_path / "bad.obj"
    # plausible header, one section whose raw data points past the end of the file
    hdr = struct.pack("<HHIIIHH", 0x8664, 1, 0, 60, 0, 0, 0)
    sec = b".text\0\0\0" + struct.pack("<IIIIIIHHI", 0, 0, 0x1000, 0x7FFF0000, 0, 0, 0, 0, 0x60000020)
    bad.write_bytes(hdr + sec)
    with pytest.raises(UnsupportedBinary):
        Binary(str(bad))


def test_clang_i386_pie_strings_resolve(tmp_path):
    """clang's get-PC idiom is call next; pop R; add R, K (no thunk function)."""
    if shutil.which("clang") is None:
        pytest.skip("clang not available")
    exe = str(tmp_path / "c32")
    src = os.path.join(os.path.dirname(__file__), "fixtures", "sample.c")
    if subprocess.run(["clang", "-O1", "-fno-inline", "-m32", "-fPIE", "-pie", "-o", exe, src],
                      capture_output=True).returncode:
        pytest.skip("cannot build 32-bit PIE")
    c, res = dissect(exe, tmp_path)
    assert res.status == "complete"
    assert '"hunter2-maid"' in markdown(collect(c.con))


def _mcp(tmp_path, monkeypatch):
    from maid.mcp_server import Server

    monkeypatch.setenv("MAID_HOME", str(tmp_path / "home"))
    return Server()


def _call(s, name, args):
    r = s.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
    res = r["result"]
    return res["isError"], res["content"][0]["text"]


def test_mcp_second_dissect_keeps_the_first_run(elf_pair, tmp_path, monkeypatch):
    """S5.1: a dissect without resume starts a new workspace; it never deletes the finished one."""
    import time

    s = _mcp(tmp_path, monkeypatch)
    _call(s, "maid_open", {"path": elf_pair[0]})
    err, text = _call(s, "maid_dissect", {"wait": True, "timeout": 120})
    first = json.loads(text)["workspace"]
    assert not err and os.path.getsize(first) > 0
    err, text = _call(s, "maid_dissect", {})
    second = json.loads(text)["workspace"]
    assert second != first and os.path.exists(first)
    for _ in range(600):  # S5.4: the server answers maid_board while the run goes on
        err, text = _call(s, "maid_board", {})
        assert not err
        if json.loads(text)["dissection"] == "finished":
            break
        time.sleep(0.1)
    assert json.loads(text)["status"] == "complete"


def test_mcp_bounds_workers_timeouts_and_spans(elf_pair, tmp_path, monkeypatch):
    """S5.2, S5.3: resource requests from the client are bounded."""
    s = _mcp(tmp_path, monkeypatch)
    _call(s, "maid_open", {"path": elf_pair[0]})
    err, text = _call(s, "maid_dissect", {"workers": {"function": 100000}})
    assert err and "1 to 16" in text
    err, text = _call(s, "maid_dissect", {"timeout": 1e12})
    assert err and "timeout" in text
    err, text = _call(s, "maid_tool", {"tool": "disasm.range", "args": {"start": "0x1000", "end": "0x400000"}})
    assert err and "narrow the range" in text


def test_mcp_results_are_always_json(tmp_path):
    """S5.5: a large result is cut inside the JSON, never mid-string."""
    from maid.mcp_server import _fit

    big = {"tasks": [{"id": i, "name": "x" * 50} for i in range(5000)], "ok": True}
    text = _fit(big, 20_000)
    out = json.loads(text)
    assert len(text) <= 20_000 and out["ok"] and out["tasks"][-1] == {"truncated": out["tasks"][-1]["truncated"]}


def test_mcp_open_honours_roots_and_close_frees(elf_pair, tmp_path, monkeypatch):
    """S5.6: an optional MAID_ROOTS allowlist, maid_close, and a cap on open sessions."""
    from maid import mcp_server

    s = _mcp(tmp_path, monkeypatch)
    monkeypatch.setenv("MAID_ROOTS", str(tmp_path / "samples"))
    err, text = _call(s, "maid_open", {"path": elf_pair[0]})
    assert err and "MAID_ROOTS" in text
    monkeypatch.delenv("MAID_ROOTS")
    _call(s, "maid_open", {"path": elf_pair[0]})
    err, text = _call(s, "maid_close", {})
    assert not err and not s.sessions
    monkeypatch.setattr(mcp_server, "MAX_SESSIONS", 1)
    _call(s, "maid_open", {"path": elf_pair[0]})
    _call(s, "maid_open", {"path": elf_pair[1]})
    assert len(s.sessions) == 1
    # Codex on PR 10: a busy session is never closed, so the cap refuses the next binary instead
    busy = next(iter(s.sessions.values()))
    busy.run = {"thread": type("T", (), {"is_alive": lambda self: True})()}
    err, text = _call(s, "maid_open", {"path": elf_pair[0]})
    assert err and "running a dissection" in text and len(s.sessions) == 1
    busy.run = None


def test_mcp_reopen_finds_the_latest_numbered_workspace(tmp_path, monkeypatch):
    """Codex on PR 10: a run in `<sha>-2.db` was out of reach once the binary was reopened."""
    from maid import mcp_server

    monkeypatch.setenv("MAID_HOME", str(tmp_path / "home"))
    sha = "ab" * 32
    os.makedirs(mcp_server._home(), exist_ok=True)
    first = mcp_server._workspace(sha)
    assert first.endswith(".db") and mcp_server._workspace(sha, fresh=True).endswith("-2.db")
    open(first, "w").close()
    second = mcp_server._workspace(sha, fresh=True)
    open(second, "w").close()
    assert mcp_server._workspace(sha) == second
    assert mcp_server._workspace(sha, fresh=True).endswith("-3.db")


def test_pe_ordinal_and_delay_imports_keep_their_meaning(tmp_path):
    """Q1: WS2_32 ordinal 115 is WSAStartup; a delay-load import is an import; each keeps its DLL."""
    import pe_builder
    from maid.capabilities import capability_of
    from maid.db import connect
    from maid.evidence import EvidenceStore
    from maid.tools import Tools

    p = tmp_path / "ord.exe"
    p.write_bytes(pe_builder.build(ordinal=True, delay=True))
    b = Binary(str(p))
    assert {"WSAStartup", "RegOpenKeyExA", "ExitProcess"} <= b.imports
    assert b.import_dlls["WSAStartup"] == "ws2_32.dll" and b.import_dlls["ExitProcess"] == "kernel32.dll"
    assert b.delay_imports == {"RegOpenKeyExA"}
    assert capability_of("WSAStartup") == "network communication"
    assert b.imphash and len(b.imphash) == 32
    store = EvidenceStore(connect(str(tmp_path / "o.db")), b.sha256)
    text = store.get(Tools(b, store).imports_list())["text"]
    assert "import WSAStartup" in text and "dll=ws2_32.dll" in text and "delay-load" in text
    assert f"imphash={b.imphash}" in text
def test_mcp_open_reads_a_sample_zip_in_memory(pe_path, tmp_path, monkeypatch):
    """P3: maid_open, like maid run, reads a password-protected sample ZIP without writing it out."""
    import hashlib

    from maid import samplezip
    raw = open(pe_path, "rb").read()
    z = tmp_path / "sample.zip"
    z.write_bytes(samplezip.write_aes({"tiny.exe": raw}))
    s = _mcp(tmp_path, monkeypatch)
    err, text = _call(s, "maid_open", {"path": str(z)})
    assert not err, text
    assert hashlib.sha256(raw).hexdigest() in text
    written = [f for _, _, fs in os.walk(tmp_path) for f in fs]
    assert "tiny.exe" not in written


def test_fit_ends_when_a_two_element_list_is_still_too_big():
    """A long claim with two cites used to loop forever (the second cite became the same note)."""
    import signal

    from maid.mcp_server import _fit
    signal.alarm(10)
    try:
        out = json.loads(_fit({"claim": "x" * 70_000, "cites": [{"ev": "a"}, {"ev": "b"}]}, 60_000))
    finally:
        signal.alarm(0)
    assert out.get("error") == "result too large"
    out = json.loads(_fit({"rows": list(range(20_000))}, 20_000))
    assert out["rows"][-1]["truncated"] > 0 and len(json.dumps(out)) <= 20_000 + 2000

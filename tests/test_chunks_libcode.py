"""The last two items of the second review: long functions read in parts (C1, chunks.py) and
toolchain library code grouped into library tasks outside Go (U4, libcode.py, kbpack.py)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

from conftest import CC
from maid import chunks, kb, libcode
from maid.binary import Binary
from maid.db import connect
from maid.inventory import inventory

LONG_C = r"""
#include <stdio.h>
#include <string.h>
int handle(int argc, char **argv) {
    int total = 0;
""" + "".join(
    f'    if (argc > {k} && strcmp(argv[{k % 3}], "opt{k}") == 0) {{ total += {k}; printf("option {k}: %d\\n", total); }}\n'
    for k in range(60)) + r"""
    return total;
}
int main(int argc, char **argv) { return handle(argc, argv) > 5; }
"""


@pytest.fixture(scope="module")
def long_bin(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    d = tmp_path_factory.mktemp("long")
    src = d / "long.c"
    src.write_text(LONG_C)
    out = str(d / "long")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", out, str(src)], check=True)
    return out


def _handle(b):
    funcs = sorted((f for f in inventory(b) if f.kind == "func"), key=lambda f: f.hi - f.lo)
    return funcs[-1]


# ---------------------------------------------------------------- C1: chunked functions

def test_a_long_function_is_planned_in_parts_that_cover_it(long_bin):
    b = Binary(long_bin)
    f = _handle(b)
    parts = chunks.plan(b, f.lo, f.hi)
    assert len(parts) >= 3
    assert parts[0][0] == f.lo and parts[-1][1] == f.hi
    assert all(a[1] == b2[0] for a, b2 in zip(parts, parts[1:]))  # contiguous, no gaps or overlaps
    for lo, hi in parts:
        n = sum(1 for i in b.decode(lo, hi) if not i.pad)
        assert n <= chunks.PART + 16
    small = min((g for g in inventory(b) if g.kind == "func"), key=lambda g: g.hi - g.lo)
    assert chunks.plan(b, small.lo, small.hi) == []


def test_parts_are_read_whole_and_the_function_from_their_notes(long_bin, tmp_path):
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    from maid.report import collect, markdown

    class Reader(HeuristicModel):
        name = "reader"  # any model but the rules: chunking is for prompts

        def judge(self, claim, evidence):
            return True

    db = str(tmp_path / "c.db")
    b = Binary(long_bin)
    f = _handle(b)
    Coordinator(db, b, Reader(), timeout=300, critic="off", log=lambda *a: None).run()
    con = connect(db)
    rows = con.execute("SELECT id, kind, lo, hi, state, payload FROM tasks WHERE kind IN ('chunk', 'func')").fetchall()
    parts = [r for r in rows if r["kind"] == "chunk"]
    assert parts and all(r["state"] == "done" for r in parts)
    func = next(r for r in rows if r["kind"] == "func" and r["lo"] == f.lo)
    assert json.loads(func["payload"])["chunks"] == [r["id"] for r in parts]
    assert func["state"] == "done"
    # each part was shown whole
    for r in parts:
        shown = [json.loads(b)["shown"] for (b,) in con.execute(
            "SELECT body FROM thread WHERE task_id=? AND kind='comment'", (r["id"],)) if '"shown"' in b]
        assert shown and shown[-1] == 1.0, (r["id"], shown)
    # the function's task read the parts' notes, and its share is the parts'
    ev = [e for (b,) in con.execute("SELECT body FROM thread WHERE task_id=? AND kind='evidence'", (func["id"],))
          for e in json.loads(b)["ev"]]
    tools = {r["tool"] for r in (con.execute("SELECT tool FROM evidence WHERE ev_id=?", (e,)).fetchone() for e in ev) if r}
    assert "note.write" in tools and "disasm.range" not in tools
    data = collect(con)
    t = next(t for t in data["tasks"] if t["id"] == func["id"])
    assert t["shown"] == 1.0 and t["shown_insns"][0] == t["shown_insns"][1]
    assert "part 1 of" in markdown(data)


def test_rules_only_runs_are_not_chunked(long_bin, tmp_path):
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel

    db = str(tmp_path / "r.db")
    Coordinator(db, Binary(long_bin), HeuristicModel(), timeout=300, critic="off", log=lambda *a: None).run()
    assert connect(db).execute("SELECT COUNT(*) FROM tasks WHERE kind='chunk'").fetchone()[0] == 0


def test_a_function_whose_parts_are_blocked_still_runs(tmp_path):
    from maid.board import Board
    con = connect(str(tmp_path / "b.db"))
    board = Board(con)
    p1 = board.add("chunk", "0x10/1", 0x10, 0x20, 1, {"name": "sub_10 part 1 of 1", "func": "0x10", "part": 1, "parts": 1})
    f = board.add("func", "0x10", 0x10, 0x20, 1, {"name": "sub_10", "chunks": [p1]}, deps=[p1])
    con.execute("UPDATE tasks SET state='blocked' WHERE id=?", (p1,))
    con.commit()
    board.release_blocked_deps()
    row = con.execute("SELECT state, payload FROM tasks WHERE id=?", (f,)).fetchone()
    assert row["state"] == "backlog" and json.loads(row["payload"])["missing"] == [p1]


# ---------------------------------------------------------------- U4: library code outside Go

def test_library_names():
    assert libcode.by_name("_ZNSt6vectorIiSaIiEE17_M_realloc_insertEv") == "C++ standard library"
    assert libcode.by_name("__cxa_throw") == "C++ standard library"
    assert libcode.by_name("_ZN3std2io5stdio6_print17h0123456789abcdefE") == "Rust std"
    assert libcode.by_name("_RNvNtCsgczF5crJ4sT_3std3env4args") == "Rust std"
    assert libcode.by_name("_RNvCs7dYTvsOKYCs_1r4main") is None  # the program's own crate
    assert libcode.by_name("_ZN6myprog6decode17h0123456789abcdefE") is None
    assert libcode.by_name("__libc_start_main") == "C library"
    assert libcode.by_name("main") is None and libcode.by_name("decode_config") is None
    assert libcode.by_name("frame_dummy") == "C runtime start-up"


def _static_cxx(tmp_path, src: str, name: str) -> str | None:
    if shutil.which("g++") is None:
        return None
    p = tmp_path / f"{name}.cpp"
    p.write_text(src)
    out = str(tmp_path / name)
    r = subprocess.run(["g++", "-O2", "-static", str(p), "-o", out], capture_output=True)
    if r.returncode != 0:
        return None
    subprocess.run(["strip", "-o", out + ".strip", out], check=True)
    return out


CXX = r"""
#include <iostream>
#include <map>
#include <string>
#include <vector>
static unsigned mix(const std::string &s) { unsigned h = 2166136261u; for (char c : s) { h ^= (unsigned char)c; h *= 16777619u; } return h; }
int main(int argc, char **argv) {
    std::map<std::string, unsigned> m; std::vector<std::string> v(argv, argv + argc);
    for (auto &s : v) m[s] = mix(s);
    for (auto &kv : m) std::cout << kv.first << " " << std::hex << kv.second << "\n";
    return 0;
}
"""


@pytest.mark.skipif(not os.environ.get("MAID_SLOW"), reason="builds library packs and a static C++ program: MAID_SLOW=1")
def test_library_pack_groups_static_cxx_and_never_the_programs_own(tmp_path, monkeypatch):
    from maid import kbpack
    out = _static_cxx(tmp_path, CXX, "prog")
    if out is None:
        pytest.skip("no static g++")
    monkeypatch.setenv("MAID_KB", str(tmp_path / "kb.sqlite"))
    con = kb.connect(create=True)
    assert kbpack.build(con, "c", log=lambda *a: None) + kbpack.build(con, "cxx", log=lambda *a: None) > 1000
    b, named = Binary(out + ".strip"), Binary(out)
    funcs = [(f.lo, f.hi, f.name) for f in inventory(b) if f.kind == "func"]
    found = libcode.find(b, funcs, con)
    names = {f.lo: f.name for f in inventory(named) if f.kind == "func"}
    own = [lo for lo, _, _ in funcs if names.get(lo, "").startswith(("main", "_ZL3mix"))]
    assert own and not set(own) & set(found)
    assert len(found) > 0.9 * len(funcs)


def test_library_tasks_take_the_place_of_function_tasks(tmp_path, monkeypatch):
    """Without a knowledge base, a binary whose symbols name its library code: the coordinator
    groups those functions into library tasks, and lib.view lists why each one is library code."""
    out = _static_cxx(tmp_path, CXX, "named")
    if out is None:
        pytest.skip("no static g++")
    monkeypatch.setenv("MAID_KB", str(tmp_path / "none.sqlite"))
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    db = str(tmp_path / "l.db")
    b = Binary(out)
    Coordinator(db, b, HeuristicModel(), timeout=600, critic="off", log=lambda *a: None).run()
    con = connect(db)
    kinds = dict(con.execute("SELECT kind, COUNT(*) FROM tasks GROUP BY kind").fetchall())
    nfuncs = sum(1 for f in inventory(b) if f.kind == "func")
    assert kinds.get("library", 0) >= 1 and kinds.get("func", 0) < nfuncs / 2
    assert con.execute("SELECT COUNT(*) FROM tasks WHERE kind='func' AND json_extract(payload, '$.name')='main'"
                       ).fetchone()[0] == 1
    lib = json.loads(con.execute("SELECT v FROM meta WHERE k='library'").fetchone()[0])
    assert all(w.split(":")[0] in ("name", "kb", "path", "callers", "between") for w in lib.values())
    text = con.execute("SELECT text FROM evidence WHERE tool='lib.view' LIMIT 1").fetchone()[0]
    assert "source=libcode" in text and "why=" in text
    claims = [json.loads(b)["claim"]["claim"] for (b,) in con.execute(
        "SELECT th.body FROM thread th JOIN tasks t ON t.id=th.task_id WHERE t.kind='library' AND th.kind='claim'")]
    assert any("recognised as toolchain library code" in c for c in claims)
    assert con.execute("SELECT COUNT(*) FROM tasks WHERE state='blocked'").fetchone()[0] == 0


def test_main_loaded_through_the_got_is_never_library(tmp_path):
    """i386 PIE start-up code pushes main's address from a GOT slot: that slot's only reader is
    the entry function, which must not make main (and all it calls) library code."""
    if shutil.which("g++") is None:
        pytest.skip("g++ not available")
    from conftest import HERE
    exe = str(tmp_path / "shapes32")
    r = subprocess.run(["g++", "-m32", "-O1", "-o", exe, os.path.join(HERE, "fixtures", "shapes.cpp")],
                       capture_output=True)
    if r.returncode:
        pytest.skip("no 32-bit g++")
    b = Binary(exe)
    funcs = [(f.lo, f.hi, f.name) for f in inventory(b) if f.kind == "func"]
    found = libcode.find(b, funcs, None)
    assert not [n for lo, _, n in funcs if lo in found and libcode.by_name(n) is None]

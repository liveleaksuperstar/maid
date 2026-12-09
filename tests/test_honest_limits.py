"""Coverage is not understanding: the four statuses (status.py) and the call graph's limits (callgraph.py)."""

import json
import os
import shutil
import subprocess

import pytest
from conftest import CC

from maid import callgraph
from maid import status as grades
from maid.binary import Binary
from maid.coordinator import Coordinator
from maid.db import connect
from maid.heuristic import HeuristicModel
from maid.report import markdown, collect, write

HERE = os.path.dirname(__file__)

DLSYM_C = r"""
#include <dlfcn.h>
#include <stdio.h>
typedef int (*fn)(const char *);
__attribute__((noinline)) int via_dlsym(const char *s) {
    void *h = dlopen("libc.so.6", RTLD_NOW);
    fn f = (fn)dlsym(h, "puts");
    return f ? f(s) : -1;
}
static int one(int x) { return x + 1; }
static int two(int x) { return x * 2; }
int (*handlers[2])(int) = {one, two};
__attribute__((noinline)) int dispatch(int k, int x) { return handlers[k & 1](x); }
int main(int argc, char **argv) { return via_dlsym(argv[0]) + dispatch(argc, 3); }
"""


def _build(tmp_path, src, name, cc=CC, lang="c", extra=()):
    if shutil.which(cc) is None:
        pytest.skip(f"{cc} not available")
    path = tmp_path / f"{name}.{lang}"
    path.write_text(src)
    exe = str(tmp_path / name)
    subprocess.run([cc, "-O1", "-fno-inline", "-o", exe, str(path), *extra], check=True)
    return exe


def _sites(exe):
    b = Binary(exe)
    return b, callgraph.classify(b)


def test_dynamic_api_and_register_calls_are_unresolved(tmp_path):
    exe = _build(tmp_path, DLSYM_C, "dyn", extra=("-ldl",))
    b, sites = _sites(exe)
    via = next(a for a, (n, _) in b.symbols.items() if n == "via_dlsym")
    in_via = [s for s in sites if s.func == via and s.status != "resolved"]
    assert in_via and all(s.kind == "dynamic api" and s.status == "unresolved" for s in in_via), in_via
    disp = next(a for a, (n, _) in b.symbols.items() if n == "dispatch")
    d = [s for s in sites if s.func == disp and s.status != "resolved"]
    # handlers[k](x): a table of code pointers maid can read, so candidates, never "resolved"
    assert d and d[0].status == "candidates" and d[0].kind == "pointer table", d
    assert "one" in d[0].detail and "two" in d[0].detail
    direct = [s for s in sites if s.kind == "direct"]
    assert direct and all(s.status == "resolved" for s in direct)


def test_switch_tables_resolve_and_virtual_calls_are_candidates(tmp_path):
    if shutil.which("g++") is None:
        pytest.skip("g++ not available")
    exe = str(tmp_path / "shapes")
    subprocess.run(["g++", "-O1", "-o", exe, os.path.join(HERE, "fixtures", "shapes.cpp")], check=True)
    _, sites = _sites(exe)
    v = [s for s in sites if s.kind == "vtable"]
    assert v and all(s.status == "candidates" and "vtable slot" in s.detail for s in v)
    exe2 = str(tmp_path / "vm")
    subprocess.run([CC, "-O2", "-o", exe2, os.path.join(HERE, "fixtures", "vm.c")], check=True)
    b2, sites2 = _sites(exe2)
    if b2.jump_tables():
        assert any(s.kind == "jump table" and s.status == "resolved" for s in sites2)
    summary, kept = callgraph.summarize(sites2)
    assert summary.sites == summary.resolved + summary.candidates + summary.unresolved
    assert all(s.status != "resolved" for s in kept)


def _task(claims, state="done", kind="func"):
    return {"state": state, "kind": kind, "claims": claims}


def test_status_grades():
    rules = {"claim": "f occupies [0x1, 0x2).", "kind": "data", "by": "rules"}
    rules_hyp = {"claim": "f probably calls g.", "kind": "hypothesis", "by": "rules"}
    model = {"claim": "f decodes the key.", "kind": "behavior", "by": "model"}
    proved = dict(model, check={"by": "symbolic", "result": "proved", "ev": "e"})
    unknown = dict(model, claim="f returns 0.", check={"by": "symbolic", "result": "unknown", "ev": "e"})
    assert grades.of_task(_task([rules], state="blocked")) == "unresolved"
    assert grades.of_task(_task([], state="backlog")) == "unresolved"
    assert grades.of_task(_task([rules, rules_hyp])) == "accounted for"
    assert grades.of_task(_task([rules, model])) == "interpreted"
    assert grades.of_task(_task([rules, proved])) == "verified"
    assert grades.of_task(_task([proved, unknown])) == "interpreted"  # one reading not proved: not verified
    assert grades.of_task(_task([proved, {"claim": "x", "kind": "relation", "by": "model"}])) == "verified"


def test_report_grades_and_never_calls_coverage_understanding(elf_pair, tmp_path):
    db = str(tmp_path / "maid.db")
    res = Coordinator(db, Binary(elf_pair[1]), HeuristicModel(), timeout=120, log=lambda *a: None).run()
    assert res.status == "complete"
    con = connect(db)
    data = collect(con)
    k = data["knowledge"]
    # the rules alone interpret nothing: every function is accounted for, none interpreted
    assert k["functions"]["accounted for"] == res.coverage.functions_total
    assert k["functions"]["interpreted"] == k["functions"]["verified"] == k["functions"]["unresolved"] == 0
    assert sum(k["bytes"].values()) == res.coverage.exec_bytes
    assert data["callgraph"] is not None and data["callgraph"]["sites"] > 0
    md = markdown(data)
    assert "fully dissected" not in md
    assert "coverage complete" in md and "## What maid knows" in md and "## Call graph limits" in md
    assert "· accounted for" in md

    # a model claim that passed review makes the function interpreted; a proved one makes it verified
    row = con.execute("SELECT t.id, t.attempts FROM tasks t WHERE kind='func' AND state='done' LIMIT 1").fetchone()
    body = {"attempt": row["attempts"], "by": "model",
            "claim": {"claim": "It returns the sum of its arguments.", "kind": "behavior", "confidence": "medium",
                      "cites": []}}
    con.execute("INSERT INTO thread(task_id, author, kind, body, ts) VALUES(?, 'test', 'claim', ?, 0)",
                (row["id"], json.dumps(body)))
    k2 = collect(con)["knowledge"]["functions"]
    assert k2["interpreted"] == 1
    body["claim"]["check"] = {"by": "symbolic", "result": "proved", "ev": "x"}
    con.execute("UPDATE thread SET body=? WHERE author='test'", (json.dumps(body),))
    k3 = collect(con)["knowledge"]["functions"]
    assert k3["verified"] == 1 and k3["interpreted"] == 0
    mp, jp = write(con, str(tmp_path / "out"))
    rep = json.load(open(jp))
    assert rep["knowledge"]["functions"]["verified"] == 1 and "callgraph" in rep


def test_old_runs_still_report(elf_pair, tmp_path):
    """A board from before the call-site table: the report leaves the section out, nothing breaks."""
    db = str(tmp_path / "maid.db")
    Coordinator(db, Binary(elf_pair[1]), HeuristicModel(), timeout=120, log=lambda *a: None).run()
    con = connect(db)
    con.execute("DELETE FROM meta WHERE k='callgraph'")
    md = markdown(collect(con))
    assert "## Call graph limits" not in md and "## What maid knows" in md
    assert callgraph.load(con) == (None, {})


def test_jump_and_call_tables_in_the_call_graph(tmp_path):
    """A switch with a bounds check is resolved; a tail call through a bounded table of function pointers
    names its targets (jumptables.py)."""
    import shutil
    import subprocess

    from maid import callgraph
    from maid.binary import Binary

    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    src = tmp_path / "t.c"
    src.write_text("""
#define N __attribute__((noinline))
N int a0(int x){return x+1;} N int a1(int x){return x*7;} N int a2(int x){return x-3;} N int a3(int x){return x^9;}
N int a4(int x){return x<<1;}
static int (*const tbl[])(int) = {a0,a1,a2,a3,a4};
N int disp(unsigned i, int x) { if (i > 4) return 0; return tbl[i](x); }
volatile int s;
N int sw(int x) { switch (x) { case 0: s=a0(x); break; case 1: s=a1(x); break; case 2: s=a2(x); break;
  case 3: s=a3(x); break; case 4: s=a4(x); break; case 5: s=7; break; } return s; }
int main(int c, char **v){ return disp(c, c) + sw(c); }
""")
    exe = str(tmp_path / "t")
    subprocess.run(["gcc", "-O2", "-o", exe, str(src)], check=True)
    sites = [x for x in callgraph.classify(Binary(exe)) if x.kind in ("jump table", "call table")]
    kinds = {(x.kind, x.status) for x in sites}
    assert kinds == {("jump table", "resolved"), ("call table", "resolved")}, sites
    call = next(x for x in sites if x.kind == "call table")
    assert all(f"a{k}" in call.detail for k in range(5))

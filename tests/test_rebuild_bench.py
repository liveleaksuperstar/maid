"""Rebuild-and-compare bench (bench/rebuild): cases, scoring, sandbox, coverage, blind sheets."""

import base64
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import CC, HERE

BENCH = os.path.join(HERE, "..", "bench", "rebuild")
sys.path.insert(0, BENCH)
sys.path.insert(0, os.path.join(HERE, "..", "bench", "finetune"))
import baseline
import blind
import calib
import cases as casegen
import h2h
import heldout
import heldout_guard
import rebuild


def test_every_program_is_keyed_and_has_cases():
    for p in rebuild.PROGRAMS:
        key = rebuild.parse_key(p)
        assert any(k["fn"] == "main" for k in key), p
        assert all(k["out"] or k["fx"] for k in key), p
        a, b = casegen.generate(p), casegen.generate(p)
        assert a == b and len(a) == casegen.N, p
        assert {"normal", "edge", "error"} >= {c["kind"] for c in a}


def test_programs_are_never_trained_on():
    shas = heldout.source_shas()
    assert all(rebuild.sha256(rebuild.src_of(p)) in shas for p in rebuild.PROGRAMS)
    assert "rebuild" in heldout.BENCHES
    for p, r in rebuild.REAL.items():        # real tools: refused by project name or git URL
        assert heldout.project_hit(r["git"]), p


def test_real_tools_have_cases_and_no_key():
    for p in rebuild.REAL:
        assert rebuild.parse_key(p) == []
        cs = casegen.generate(p)
        assert len(cs) == casegen.N and any(c["kind"] == "error" for c in cs), p


def test_purpose_claims_are_told_apart():
    assert rebuild.is_purpose("sub_1289 is the main loop of the interpreter")
    assert not rebuild.is_purpose("sub_1289 compares rdi with 0x10 at 0x12a0")


def test_extract_and_endpoint_guard():
    assert rebuild.extract("x\n```c\nint main(){}\n```\n") == ("c", "int main(){}\n")
    assert rebuild.extract("```python\nprint(1)\n```")[0] == "python"
    assert rebuild.extract("no code") is None
    assert rebuild._local("http://127.0.0.1:8081/v1") and not rebuild._local("https://api.example.com/v1")


def test_blind_names_hide_the_arm():
    assert blind.neutral("FUN_00101289 calls sub_12e1") == "f_1289 calls f_12e1"


@pytest.fixture(scope="module")
def lru(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    d = tmp_path_factory.mktemp("rb")
    full = str(d / "lru.full")
    subprocess.run([CC, "-O1", "-w", "-o", full, rebuild.src_of("lru")], check=True)
    cs = []
    for c in casegen.generate("lru")[:12]:
        data = rebuild._stdin_bytes(c)
        r = rebuild.sandboxed([full, *c["args"]], data, mem=None)
        cs.append({**c, "stdin_b64": base64.b64encode(data).decode(), "rc": r["rc"],
                   "out_b64": base64.b64encode(r["out"]).decode()})
    return d, full, cs


def _rewrite(d, name, fname, code):
    w = d / name
    w.mkdir()
    (w / fname).write_text(code)
    return str(w)


def test_source_passes_stub_and_mutant_fail(lru):
    d, _, cs = lru
    src = Path(rebuild.src_of("lru")).read_text()
    assert rebuild.compare_one(_rewrite(d, "src", "main.c", src), cs)["rate"] == 1.0
    assert rebuild.compare_one(_rewrite(d, "stub", "main.c", "int main(void){return 0;}\n"), cs)["rate"] < 0.25
    rates = [rebuild.compare_one(_rewrite(d, f"m{i}", "main.c", m), cs).get("rate", 0)
             for i, m in enumerate(rebuild.mutants(src, 4))]
    assert any(r < 1.0 for r in rates)
    bad = rebuild.compare_one(_rewrite(d, "broken", "main.c", "int main( {\n"), cs)
    assert not bad["compiled"] and "compile_error" in bad


def test_rewrite_has_no_network_and_limits(lru):
    if not rebuild.can_unshare():
        pytest.skip("unshare -rn not available here")
    d, _, cs = lru
    code = ("import socket, sys\ntry:\n    socket.create_connection(('1.1.1.1', 53), timeout=2); print('net')\n"
            "except OSError:\n    print('isolated')\n")
    w = _rewrite(d, "net", "main.py", code)
    r = rebuild.run_rebuilt(w, cs[0])
    assert r["out"].strip() == b"isolated"
    loop = _rewrite(d, "loop", "main.py", "while True: pass\n")
    assert rebuild.run_rebuilt(loop, cs[0])["rc"] != 0


def test_coverage_counts_model_claims_only(lru, tmp_path):
    _, full, _ = lru
    addr = rebuild.locate("find", rebuild.symbols(full))
    assert addr is not None
    rep = {"tasks": [{"lo": addr, "claims": [
        {"claim": f"sub_{addr:x} makes no direct calls", "by": "rules"},
        {"claim": f"sub_{addr:x} takes the key in rdi and returns the matching entry or 0", "by": "model"}]}]}
    (tmp_path / "report.json").write_text(json.dumps(rep))
    cov = rebuild.coverage(str(tmp_path), "lru", full)
    row = next(r for r in cov["functions"] if r["fn"] == "find")
    assert row["claims"] == 1 and row["in"] and row["out"] and not row["purpose"]
    main = next(r for r in cov["functions"] if r["fn"] == "main")
    assert main["claims"] == 0


def test_dwarf_signature_check(tmp_path):
    src = tmp_path / "s.c"
    src.write_text("int add(int a, int b) { return a + b; }\nvoid say(const char *s) { (void)s; }\n"
                   "int main(void) { say(\"x\"); return add(1, 2) - 3; }\n")
    dbg = str(tmp_path / "s.dbg")
    subprocess.run([CC, "-O0", "-g", "-o", dbg, str(src)], check=True)
    fns = {f["name"]: f for f in calib.dwarf_functions(dbg).values()}
    assert fns["add"]["params"] == 2 and fns["add"]["returns"]
    assert fns["say"]["params"] == 1 and not fns["say"]["returns"]
    assert calib.dwarf_check("add takes three arguments", fns["add"])
    assert calib.dwarf_check("add takes two arguments and returns their sum", fns["add"]) is None
    assert calib.dwarf_check("say returns a status code", fns["say"])
    assert calib.dwarf_check("say uses its second argument as a length", fns["say"])
    assert calib.dwarf_check("say prints its first argument", fns["say"]) is None


def test_reliability_numbers():
    r = calib.reliability([(0.9, 1), (0.9, 1), (0.1, 0), (0.1, 1)], bins=10)
    assert r["n"] == 4 and abs(r["auroc"] - 2.5 / 3) < 1e-9
    assert abs(r["ece"] - 0.25) < 1e-9          # bin 0.1: 0.5 vs 0.1 (x0.5); bin 0.9: 1.0 vs 0.9 (x0.5)


def test_calibration_never_fits_on_held_out(tmp_path):
    p = tmp_path / "rows.jsonl"
    p.write_text(json.dumps({"program": "lru", "claim": "x"}) + "\n")
    with pytest.raises(SystemExit):
        heldout_guard.refuse(str(p))
    p.write_text(json.dumps({"program": "some-training-program", "claim": "x"}) + "\n")
    heldout_guard.refuse(str(p))


def test_baseline_parses_orders_and_checks_quotes():
    s, cl = baseline.parse_claims('noise {"summary": "adds", "claims": [{"claim": "returns a+b", "kind": "out", '
                                  '"quote": "return a + b"}, {"claim": ""}]} tail')
    assert s == "adds" and len(cl) == 1 and cl[0]["kind"] == "out"
    assert baseline.quote_found("return  a + b", "int f(){\n  return a +   b;\n}")
    assert not baseline.quote_found("return a - b", "return a + b;")
    fns = [{"name": "main", "c": "x = helper(1); leaf();"}, {"name": "helper", "c": "leaf();"},
           {"name": "leaf", "c": "return 0;"}, {"name": "orphan", "c": ""}]
    names = [f["name"] for f in baseline.order(fns)]
    assert names.index("leaf") < names.index("helper") < names.index("main") and names[-1] == "orphan"


def test_h2h_reads_cost_from_maid_and_baseline(tmp_path):
    (tmp_path / "report.json").write_text(json.dumps({"usage": {
        "purpose": {"calls": 2, "prompt_tokens": 100, "completion_tokens": 20, "seconds": 1.5},
        "judge": {"calls": 1, "prompt_tokens": 30, "completion_tokens": 5, "seconds": 0.5}}}))
    u = h2h.usage(str(tmp_path))
    assert (u["prompt"], u["completion"], u["model_seconds"]) == (130, 25, 2.0)
    m = tmp_path / "b"
    m.mkdir()
    (m / "meta.json").write_text(json.dumps({"prompt_tokens": 40, "completion_tokens": 10, "seconds": 2}))
    assert h2h.usage(str(m))["prompt"] + h2h.usage(str(m))["completion"] == 50

"""Rebuild-and-compare bench (bench/rebuild): cases, scoring, sandbox, coverage, blind sheets."""

import base64
import json
import os
import shutil
import subprocess
import sys

import pytest
from conftest import CC, HERE

BENCH = os.path.join(HERE, "..", "bench", "rebuild")
sys.path.insert(0, BENCH)
sys.path.insert(0, os.path.join(HERE, "..", "bench", "finetune"))
import blind  # noqa: E402
import cases as casegen  # noqa: E402
import heldout  # noqa: E402
import rebuild  # noqa: E402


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
    src = open(rebuild.src_of("lru")).read()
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

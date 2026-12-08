import os
import shutil
import subprocess

import pytest

from maid import kb
from maid.binary import Binary
from maid.cli import main as cli
from maid.coordinator import Coordinator
from maid.heuristic import HeuristicModel

LIB = r"""
#include <stdio.h>
#include <string.h>
unsigned lib_checksum(const unsigned char *p, unsigned n) {
    unsigned a = 1, b = 0;
    for (unsigned i = 0; i < n; i++) { a = (a + p[i]) % 65521; b = (b + a) % 65521; }
    if (b > 0x4000) printf("big checksum %u\n", b);
    return (b << 16) | a;
}
int lib_parse(const char *s) {
    if (strncmp(s, "magic-header:", 13) != 0) { puts("lib: bad header"); return -1; }
    int v = 0;
    for (s += 13; *s >= '0' && *s <= '9'; s++) v = v * 10 + (*s - '0');
    return v * 0x1234;
}
"""
APP = r"""
#include <stdio.h>
unsigned lib_checksum(const unsigned char *p, unsigned n);
int lib_parse(const char *s);
static int other(int x) { for (int i = 0; i < x; i++) x ^= i * 7; return x; }
int main(int argc, char **argv) {
    printf("%d %u\n", other(argc), lib_checksum((const unsigned char *)argv[0], 4));
    return lib_parse(argc > 1 ? argv[1] : "");
}
"""


@pytest.fixture
def builds(tmp_path):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    (tmp_path / "lib.c").write_text(LIB)
    (tmp_path / "app.c").write_text(APP)
    subprocess.run(["gcc", "-O1", "-c", "-o", tmp_path / "lib.o", tmp_path / "lib.c"], check=True)
    # the library build with symbols, and an unrelated app that links the same object elsewhere
    (tmp_path / "libmain.c").write_text("int main(void){return 0;}\n")
    subprocess.run(["gcc", "-O1", "-o", tmp_path / "libbuild", tmp_path / "libmain.c", tmp_path / "lib.o"], check=True)
    subprocess.run(["gcc", "-O1", "-o", tmp_path / "app", tmp_path / "app.c", tmp_path / "lib.o"], check=True)
    subprocess.run(["strip", tmp_path / "app"], check=True)
    return tmp_path


def test_kb_names_library_functions_in_a_stripped_app(builds, tmp_path):
    assert cli(["kb", "add", str(builds / "libbuild"), "--library", "testlib", "--lib-version", "1.0"]) == 0
    con = kb.connect()
    assert con.execute("SELECT COUNT(*) FROM entries WHERE label IN ('lib_checksum', 'lib_parse')").fetchone()[0] == 2
    c = Coordinator(str(tmp_path / "r.db"), Binary(str(builds / "app")), HeuristicModel(), log=lambda *_: None,
                    timeout=60)
    assert c.run().status == "complete"
    claims = [r[0] for r in c.con.execute("SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind='claim'"
                                          " AND json_extract(body, '$.claim.kind') = 'identity'") if r[0]]
    named = [x for x in claims if "in the knowledge base" in x]
    assert any("`lib_checksum` from testlib 1.0" in x for x in named), claims
    assert any("`lib_parse` from testlib 1.0" in x for x in named), claims
    assert not any("main" in x.split(" matches ")[1] for x in named)  # main/other are not in the KB


def test_kb_abstains_below_threshold(builds):
    b = Binary(str(builds / "libbuild"))
    con = kb.connect(create=True)
    kb.add_binary(con, b, "testlib")
    f = next(i for i in __import__("maid.inventory", fromlist=["inventory"]).inventory(b) if i.name == "lib_parse")
    code, prof, n, k = kb.describe(b, f.lo, f.hi)
    other = kb.minhash(["nothing", "alike"])
    assert kb.lookup(con, (code, prof, n, k))[0]
    found, best = kb.lookup(con, (code, other, n, k))  # code agrees, profile does not: abstain
    assert found == [] and best["profile"] < kb.THRESHOLD


def test_no_kb_means_no_record(builds, tmp_path):
    from maid.db import connect
    from maid.evidence import EvidenceStore
    from maid.tools import Tools
    b = Binary(str(builds / "app"))
    t = Tools(b, EvidenceStore(connect(str(tmp_path / "x.db")), b.sha256))
    assert not os.path.exists(kb.path())
    assert t.kb_match(b.entry, b.entry + 64) is None


def test_kb_learns_verified_identities_from_a_run(tmp_path):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    here = os.path.dirname(__file__)
    exe = str(tmp_path / "crypto")
    subprocess.run(["gcc", "-O1", "-o", exe, os.path.join(here, "fixtures", "crypto.c")], check=True)
    out = tmp_path / "out"
    assert cli(["run", exe, "--out", str(out), "--quiet"]) == 0
    assert cli(["kb", "learn", exe, "--run", str(out / "maid.db")]) == 0
    con = kb.connect()
    rows = con.execute("SELECT label, source FROM entries").fetchall()
    assert rows and all(r["source"] == "analysis" and r["label"].startswith("as ") for r in rows)
    assert cli(["kb", "learn", str(builds_dummy(tmp_path)), "--run", str(out / "maid.db")]) == 2  # wrong binary


def builds_dummy(tmp_path):
    p = tmp_path / "other"
    (tmp_path / "o.c").write_text("int main(void){return 3;}\n")
    subprocess.run(["gcc", "-o", p, tmp_path / "o.c"], check=True)
    return p

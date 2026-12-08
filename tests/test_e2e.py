import json
import shutil
import subprocess
import os

import pytest
from conftest import CC

from maid.binary import Binary, UnsupportedBinary
from maid.cli import main as cli
from maid.coordinator import Coordinator
from maid.heuristic import HeuristicModel
from maid.inventory import exec_bytes, inventory
from maid.report import write

HERE = os.path.dirname(__file__)


def run(path, tmp_path, model=None, **kw):
    b = Binary(path)
    c = Coordinator(str(tmp_path / "run.db"), b, model or HeuristicModel(), log=lambda *_: None, **kw)
    return b, c, c.run()


@pytest.mark.parametrize("which", [0, 1], ids=["unstripped", "stripped"])
def test_elf_fully_dissected(elf_pair, tmp_path, which):
    b, c, res = run(elf_pair[which], tmp_path, timeout=120)
    assert res.status == "complete", res
    cov = res.coverage
    assert cov.functions_done == cov.functions_total > 0
    assert cov.bytes_done == cov.exec_bytes == exec_bytes(b)
    for t in c.board.tasks():
        assert t["state"] == "done"
        th = c.board.thread(t["id"])
        assert any(m["kind"] == "claim" for m in th), t
        assert any(m["kind"] == "review" and m["body"]["approved"] for m in th)
    md, js = write(c.con, str(tmp_path / "out"))
    data = json.load(open(js))
    assert data["coverage"]["complete"]
    assert "puts@plt" in open(md).read()
    ev_files = os.listdir(os.path.join(str(tmp_path / "out"), "evidence"))
    assert ev_files and all(f.startswith("ev_") for f in ev_files)


def test_stripped_recovers_every_real_function(elf_pair):
    truth = {a for a, _ in Binary(elf_pair[0]).symbols.items() if Binary(elf_pair[0]).in_code(a)}
    found = {i.lo for i in inventory(Binary(elf_pair[1])) if i.kind == "func"}
    assert truth <= found


def test_partition_has_no_overlaps_or_holes(elf_pair):
    b = Binary(elf_pair[1])
    items = sorted(inventory(b), key=lambda i: i.lo)
    for s in b.exec_sections:
        mine = [i for i in items if i.section == s.name]
        assert mine[0].lo == s.addr and mine[-1].hi == s.end
        for x, y in zip(mine, mine[1:]):
            assert x.hi == y.lo


def test_pe_fully_dissected(pe_path, tmp_path):
    b, c, res = run(pe_path, tmp_path, timeout=60)
    assert b.format == "PE32+" and b.arch == "x86-64"
    assert {"ExitProcess", "WriteConsoleA"} <= b.imports
    assert res.status == "complete"
    assert res.coverage.functions_total == 2
    md, _ = write(c.con, str(tmp_path / "out"))
    text = open(md).read()
    assert "ExitProcess@iat" in text and '"Hello from PE"' in text


class LiarModel:
    """Always invents evidence. Nothing it says may reach the report."""

    name = "liar"

    def act(self, messages, schema, ctx):
        ev = ctx.evidence[0]
        return {"claims": [{"claim": "This function decrypts the config with RC4 key 0xdeadbeef.",
                            "kind": "identity", "confidence": "high",
                            "cites": [{"ev": ev, "quote": "rc4_init(key)"}]}], "next": "done"}

    def judge(self, claim, evidence):
        return True


def test_lying_model_never_reaches_report(elf_pair, tmp_path):
    _, c, res = run(elf_pair[1], tmp_path, model=LiarModel(), timeout=60)
    # the rules still carry coverage; every one of the model's inventions is rejected
    assert res.status == "complete"
    md, _ = write(c.con, str(tmp_path / "out"))
    assert "RC4" not in open(md).read()
    rejected = c.con.execute("SELECT COUNT(*) n FROM thread WHERE kind='rejected'").fetchone()["n"]
    assert rejected > 0
    notes = c.con.execute("SELECT COUNT(*) n FROM evidence WHERE tool='note.write' AND text LIKE '%RC4%'")
    assert notes.fetchone()["n"] == 0


class CrashOnceModel(HeuristicModel):
    """The first function task blows up mid-run; the board must recover and still finish."""

    def __init__(self):
        self.crashed = False

    def act(self, messages, schema, ctx):
        if ctx.task["kind"] == "func" and not self.crashed:
            self.crashed = True
            raise RuntimeError("simulated worker crash")
        return super().act(messages, schema, ctx)


def test_worker_crash_is_retried(elf_pair, tmp_path):
    _, c, res = run(elf_pair[1], tmp_path, model=CrashOnceModel(), timeout=60)
    assert res.status == "complete"
    errs = c.con.execute("SELECT COUNT(*) n FROM thread WHERE kind='error'").fetchone()["n"]
    assert errs == 1


def test_rejects_unsupported(tmp_path):
    p = tmp_path / "x.bin"
    p.write_bytes(b"\xca\xfe\xba\xbe" + b"\0" * 64)
    with pytest.raises(UnsupportedBinary):
        Binary(str(p))
    p.write_bytes(b"\x7fELF" + b"\xff" * 60)
    with pytest.raises(UnsupportedBinary):
        Binary(str(p))


def test_cli_run_and_board(elf_pair, tmp_path, capsys):
    out = str(tmp_path / "cli")
    assert cli(["run", elf_pair[1], "--out", out, "--quiet"]) == 0
    assert os.path.exists(os.path.join(out, "report.md"))
    assert cli(["board", "--db", os.path.join(out, "maid.db")]) == 0
    assert '"complete": true' in capsys.readouterr().out
    ev = os.listdir(os.path.join(out, "evidence"))[0][:-4].replace("_", ":", 1)
    assert cli(["evidence", "--db", os.path.join(out, "maid.db"), ev]) == 0
    assert ev in capsys.readouterr().out


def test_signatures_back_identity_claims(tmp_path):
    import shutil
    import subprocess

    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    exe = str(tmp_path / "crypto")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", exe,
                    os.path.join(os.path.dirname(__file__), "fixtures", "crypto.c")], check=True)
    subprocess.run(["strip", exe], check=True)
    b, c, res = run(exe, tmp_path, timeout=60)
    assert res.status == "complete"
    names = {r.name for r, _, _ in b.sig_hits()}
    assert "AES_SBOX" in names and names & {"TEA_DELTA", "TEA_DELTA_NEG"}
    data = json.load(open(write(c.con, str(tmp_path / "o"))[1]))
    identity = [cl for t in data["tasks"] if t["kind"] == "func" for cl in t["claims"] if cl["kind"] == "identity"]
    assert any("AES_SBOX" in cl["claim"] for cl in identity)
    assert any("TEA_DELTA" in cl["claim"] for cl in identity)


def test_eval_against_answer_key(elf_pair, tmp_path, capsys):
    out = str(tmp_path / "ev")
    assert cli(["eval", elf_pair[1], elf_pair[0], "--out", out]) == 0
    assert '"boundary_recall"' in capsys.readouterr().out
    from maid.db import connect
    from maid.evaluate import score

    s = score(connect(os.path.join(out, "maid.db")), elf_pair[0]).as_dict()
    assert s["boundary_recall"] == 1.0
    assert s["boundary_precision"] >= 0.9
    assert s["call_graph_recall"] == 1.0  # main->check_password, main->greet, greet->checksum, ...
    assert s["citation_validity"] == 1.0
    assert s["model_claims_accepted"] == 0 and s["model_quote_validity"] is None  # rules only (B1.1)
    from maid.evaluate import claim_sample
    assert "0 of 0" in claim_sample(connect(os.path.join(out, "maid.db")))


@pytest.mark.parametrize("flags", [["-O0"], ["-O2", "-fno-inline"], ["-O2", "-fno-inline", "-m32"]])
def test_hash_idioms_found_in_their_functions(tmp_path, flags):
    """Small hash constants count only next to the operation that uses them."""
    import shutil
    import subprocess

    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    exe = str(tmp_path / "hashes")
    r = subprocess.run([CC, *flags, "-o", exe, os.path.join(os.path.dirname(__file__), "fixtures", "hashes.c")],
                       capture_output=True)
    if r.returncode:
        pytest.skip("compiler cannot build this target")
    b = Binary(exe)
    where = {}
    for rule, addr, _ in b.sig_hits():
        for lo, (name, size) in b.symbols.items():
            if lo <= addr < lo + size:
                where.setdefault(rule.name, set()).add(name)
    assert where.get("DJB2_HASH") == {"djb2"}
    assert where.get("FNV1_PRIME_32") == {"fnv1a"}
    assert where.get("SDBM_HASH") == {"sdbm"}


def test_decompiler_export_becomes_evidence(elf_pair, tmp_path):
    """maid reads a decompiler's JSON export; quotes of the C are validated like any evidence."""
    import json as js

    from maid.db import connect
    from maid.decompiled import DecompiledError, find, import_file
    from maid.evidence import EvidenceStore
    from maid.inventory import inventory

    b = Binary(elf_pair[1])
    main_fn = next(i for i in inventory(Binary(elf_pair[0])) if i.name == "main")
    export = tmp_path / "d.json"
    c = 'int FUN_main(int argc, char **argv) {\n  if (argc < 2) { puts("usage: sample <password>"); return 1; }\n}'
    export.write_text(js.dumps({"tool": "Ghidra 11.0.3", "sha256": b.sha256,
                                "functions": [{"rva": f"{main_fn.lo - b.image_base:#x}", "name": "FUN_main", "c": c},
                                              {"rva": "0x7", "c": "junk"}, {"rva": "zz", "c": "bad"}, 5]}))
    store = EvidenceStore(connect(str(tmp_path / "x.db")), b.sha256)
    assert import_file(store, b, str(export)) == 1
    ev = find(store, main_fn.lo)
    assert ev and "if (argc < 2)" in store.get(ev)["text"]
    other = tmp_path / "o.json"
    other.write_text(js.dumps({"sha256": "00" * 32, "functions": []}))
    with pytest.raises(DecompiledError):
        import_file(store, b, str(other))
    out = str(tmp_path / "run")
    assert cli(["run", elf_pair[1], "--out", out, "--quiet", "--decompiled", str(export)]) == 0
    con = connect(f"{out}/maid.db")
    used = con.execute("SELECT body FROM thread WHERE kind='evidence'").fetchall()
    assert any(ev in r["body"] for r in used)


@pytest.mark.parametrize("strip", [False, True], ids=["unstripped", "stripped"])
def test_globals_are_dissected(tmp_path, strip):
    """Globals code refers to become data tasks: who writes the counter, what the tables point to."""
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    exe = str(tmp_path / "globals")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", exe, os.path.join(HERE, "fixtures", "globals.c")], check=True)
    if strip:
        subprocess.run(["strip", exe], check=True)
    b, c, res = run(exe, tmp_path, timeout=120)
    assert res.status == "complete", res
    assert res.coverage.data_total > 0 and res.coverage.data_done == res.coverage.data_total
    claims = [r["claim"] for r in c.con.execute(
        "SELECT json_extract(body, '$.claim.claim') claim FROM thread th JOIN tasks t ON t.id = th.task_id "
        "WHERE t.kind = 'data' AND th.kind = 'claim'")]
    text = "\n".join(claims)
    assert " writes " in text, text
    assert "points to the function or symbol" in text, text   # ops[] -> add / sub
    assert 'points to the string "alpha-command"' in text, text
    if not strip:
        assert "`calls`" in text and "`ops`" in text, text


def test_function_pointer_table_dispatch(tmp_path):
    """ops[i](a, b): the rules name the table's targets as the indirect call's likely callees."""
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    for bits in ("-m64", "-m32"):
        exe = str(tmp_path / f"globals{bits}")
        r = subprocess.run([CC, bits, "-O1", "-fno-inline", "-o", exe,
                            os.path.join(HERE, "fixtures", "globals.c")], capture_output=True)
        if r.returncode:
            continue  # no multilib
        sub = tmp_path / bits
        sub.mkdir()
        b, c, res = run(exe, sub, timeout=120)
        assert res.status == "complete", res
        claims = [r[0] for r in c.con.execute(
            "SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'") if r[0]]
        hit = [x for x in claims if "table of function pointers (`add`, `sub`)" in x]
        assert hit and hit[0].startswith("`dispatch`"), (bits, [x for x in claims if "table" in x])


def test_virtual_calls_name_vtable_slots(tmp_path):
    """x.name() through the vtable: the rules list what each vtable puts in that slot."""
    if shutil.which("g++") is None:
        pytest.skip("g++ not available")
    seen = 0
    for bits in ("-m64", "-m32"):
        exe = str(tmp_path / f"shapes{bits}")
        r = subprocess.run(["g++", bits, "-O1", "-o", exe, os.path.join(HERE, "fixtures", "shapes.cpp")],
                           capture_output=True)
        if r.returncode:
            continue
        sub = tmp_path / bits
        sub.mkdir()
        b, c, res = run(exe, sub, timeout=120)
        assert res.status == "complete", res
        claims = [r[0] for r in c.con.execute(
            "SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'") if r[0]]
        text = "\n".join(x for x in claims if "virtual call" in x)
        assert "`_ZNK2Sq4areaEv`, `_ZNK2Ci4areaEv`" in text, (bits, text)
        assert "`_ZNK2Sq4nameEv`, `_ZNK2Ci4nameEv`" in text, (bits, text)
        seen += 1
    assert seen


def test_structure_fields_through_pointer_argument(tmp_path):
    """bump(n, k): n->count++, n->key = k, n->tag = 'x' -> offsets read and written through rdi."""
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    exe = str(tmp_path / "fields")
    subprocess.run([CC, "-O1", "-o", exe, os.path.join(HERE, "fixtures", "fields.c")], check=True)
    b, c, res = run(exe, tmp_path, timeout=120)
    assert res.status == "complete", res
    claims = [r[0] for r in c.con.execute(
        "SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'") if r[0]]
    hit = [x for x in claims if x.startswith("`bump` treats rdi as a pointer to a structure")]
    assert hit, [x for x in claims if "structure" in x]
    assert "writes offsets 0, 0x10, 0x14" in hit[0] and "reads offsets 0x10" in hit[0], hit[0]
    rejected = [r[0] for r in c.con.execute(
        "SELECT body FROM thread WHERE kind = 'rejected' AND body LIKE '%pointer to a structure%'")]
    assert not rejected, rejected



def test_structure_fields_through_i386_stack_argument(tmp_path):
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    exe = str(tmp_path / "fields32")
    r = subprocess.run([CC, "-m32", "-O1", "-o", exe, os.path.join(HERE, "fixtures", "fields.c")],
                       capture_output=True)
    if r.returncode:
        pytest.skip("no 32-bit multilib")
    b, c, res = run(exe, tmp_path, timeout=120)
    assert res.status == "complete", res
    claims = [r[0] for r in c.con.execute(
        "SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'") if r[0]]
    hit = [x for x in claims if x.startswith("`bump` treats its stack argument 1 as a pointer to a structure")]
    assert hit, [x for x in claims if "structure" in x]
    assert "0x10" not in hit[0] and "writes offsets 0, 8, 0xc" in hit[0], hit[0]  # i386 layout: 4-byte long


@pytest.mark.parametrize("bits", ["64", "32"])
def test_structure_fields_match_dwarf(tmp_path, bits):
    """Score the field claims against the -g build's own DWARF layout."""
    from maid.fieldcheck import score_fields
    from maid.report import collect

    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    exe = str(tmp_path / "fields")
    r = subprocess.run([CC, f"-m{bits}", "-O0", "-g", "-o", exe, os.path.join(HERE, "fixtures", "fields.c")],
                       capture_output=True)
    if r.returncode:
        pytest.skip("no multilib")
    b, c, res = run(exe, tmp_path, timeout=120)
    sc = score_fields(exe, collect(c.con)["tasks"], int(bits))
    assert sc.scored >= 1 and sc.offsets >= 3, sc
    assert sc.precision == 1.0, sc.wrong


def test_structure_shared_by_caller_and_callee(tmp_path):
    """outer(r) hands r to inner(scale, r) in rsi: one structure, fields pooled from both."""
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    from maid.report import collect, structures
    exe = str(tmp_path / "shared")
    subprocess.run([CC, "-O1", "-o", exe, os.path.join(HERE, "fixtures", "shared.c")], check=True)
    b, c, res = run(exe, tmp_path, timeout=120)
    assert res.status == "complete", res
    claims = [r[0] for r in c.con.execute(
        "SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'") if r[0]]
    assert any(x.startswith("`outer` calls `inner` at ") and x.endswith("with its rdi in rsi.") for x in claims), \
        [x for x in claims if "with its" in x]
    groups = structures(collect(c.con))
    g = next(g for g in groups if ("`outer`", "rdi") in g["members"])
    assert ("`inner`", "rsi") in g["members"]
    assert "0x8" in g["reads"] and "0x14" in g["reads"] and "0x10" in g["writes"] and "0x0" in g["writes"], g


def _junk_source(n: int) -> str:
    import random
    rnd = random.Random(7)
    out = ["#include <stdio.h>", "volatile unsigned sink;"]
    out += [f"unsigned j{k}(unsigned x);" for k in range(n)]
    for k in range(n):
        a, b, c = (rnd.randrange(0x1000, 0xFFFFFFF) for _ in range(3))
        ret = f"j{k + 1}(x ^ {c}u)" if k + 1 < n and k % 3 == 0 else f"x + {c}u"
        out.append(f"__attribute__((noinline)) unsigned j{k}(unsigned x) "
                   f"{{ x = x * {a}u + {b}u; x ^= x >> 7; return {ret}; }}")
    calls = " + ".join(f"j{k}(argc)" for k in range(0, n, 10))
    out.append(f"int main(int argc, char **argv) {{ sink = {calls}; printf(\"%u\\n\", sink); return 0; }}")
    return "\n".join(out)


def test_generated_junk_functions_become_one_task(tmp_path):
    """120 generated stalling functions: one junk task covers them; main is still its own task."""
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    src, exe = tmp_path / "junk.c", str(tmp_path / "junk")
    src.write_text(_junk_source(120))
    subprocess.run([CC, "-O1", "-fno-inline", "-o", exe, str(src)], check=True)
    subprocess.run(["strip", exe], check=True)
    b, c, res = run(exe, tmp_path, timeout=120)
    assert res.status == "complete", res
    junk = c.board.tasks(state="done")
    junk = [t for t in junk if t["kind"] == "junk"]
    assert len(junk) == 1 and junk[0]["payload"]["count"] >= 100, [t["payload"] for t in junk]
    funcs = c.con.execute("SELECT COUNT(*) FROM tasks WHERE kind='func'").fetchone()[0]
    assert funcs < 30  # main, the runtime and the few non-junk functions
    assert res.coverage.functions_done == res.coverage.functions_total
    claims = [r[0] for r in c.con.execute(
        "SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'") if r[0]]
    assert any("look generated" in x for x in claims)


def test_real_arithmetic_code_is_not_collapsed(elf_pair, tmp_path):
    b, c, res = run(elf_pair[1], tmp_path, timeout=120)
    assert not c.con.execute("SELECT COUNT(*) FROM tasks WHERE kind='junk'").fetchone()[0]


def test_anti_analysis_checks_and_decode_loop(tmp_path):
    """cpuid, rdtsc, ptrace and a xor loop each become a cited hypothesis; nothing is executed."""
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    exe = str(tmp_path / "anti")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", exe, os.path.join(HERE, "fixtures", "anti.c")], check=True)
    b, c, res = run(exe, tmp_path, timeout=120)
    assert res.status == "complete", res
    claims = [r[0] for r in c.con.execute(
        "SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'") if r[0]]
    def has(prefix, *words):
        return [x for x in claims if x.startswith(prefix) and all(w in x for w in words)]
    assert has("`in_vm` executes cpuid", "virtual-machine check"), [x for x in claims if "in_vm" in x]
    assert has("`too_slow` reads the timestamp counter with rdtsc", "timing check")
    assert has("`traced` calls ptrace", "debugger check")
    assert has("`main` calls sleep", "delay")
    hit = has("`decode` has a loop", "XORs a buffer", "breakpoint at 0x")
    assert hit, [x for x in claims if "decode" in x]
    rejected = [r[0] for r in c.con.execute(
        "SELECT body FROM thread WHERE kind = 'rejected' AND (body LIKE '%check%' OR body LIKE '%loop%')")]
    assert not rejected, rejected


def test_report_ranks_calls_and_finds_checks_that_exit(tmp_path):
    """main runs three checks and exits on each: the report lists them with their depth and branch."""
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    from maid.report import behaviour, collect, markdown
    exe = str(tmp_path / "anti")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", exe, os.path.join(HERE, "fixtures", "anti.c")], check=True)
    b, c, res = run(exe, tmp_path, timeout=120)
    assert res.status == "complete", res
    data = collect(c.con)
    beh = behaviour(data)
    assert "main" in beh["roots"] or "_start" in beh["roots"], beh["roots"]
    gated = [g for g in beh["gated_exits"] if g["function"] == "main"]
    assert gated and {"in_vm", "too_slow", "traced"} <= set(gated[0]["checks"]) | {
        x for g in gated for x in g["checks"]}, beh["gated_exits"]
    assert gated[0]["exit"].startswith("exit@"), gated
    depths = {x["function"]: x["depth"] for x in beh["checks"]}
    assert depths["in_vm"] == depths["main"] + 1 if depths.get("main") is not None else depths["in_vm"] >= 1
    assert [x for x in beh["loops"] if x["function"] == "decode"], beh["loops"]
    assert any(g == "in_vm" for g, _, _ in beh["most_called"]), beh["most_called"]
    md = markdown(data)
    for head in ("## Anti-analysis checks", "### Checks that end the program", "## Possible decode loops",
                 "## Most-called functions"):
        assert head in md, head


def test_flow_tasks_follow_input_to_sinks(tmp_path):
    """read() -> handle -> run_it -> system, and getenv -> strcpy: each hop cited, the chain reported."""
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    exe = str(tmp_path / "flow")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", exe, os.path.join(HERE, "fixtures", "flow.c")], check=True)
    b, c, res = run(exe, tmp_path, timeout=120)
    assert res.status == "complete", res
    flows = [r[0] for r in c.con.execute("SELECT key FROM tasks WHERE kind = 'flow' AND state = 'done'")]
    assert len(flows) == 2, flows
    claims = [r[0] for r in c.con.execute(
        "SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'") if r[0]]
    hit = lambda *w: [x for x in claims if all(s in x for s in w)]  # noqa: E731
    assert hit("read@plt at", "reads input into the buffer"), [x for x in claims if "input" in x]
    assert hit("is handed to `handle`"), [x for x in claims if "input" in x]
    assert hit("In `handle`", "handed to `run_it`")
    assert hit("In `run_it`", "reaches system@plt", "runs a shell command")
    # glibc fortified builds (Ubuntu, Fedora default) call __strcpy_chk instead of strcpy
    assert (hit("getenv@plt", "reaches strcpy@plt", "without a bound")
            or hit("getenv@plt", "reaches __strcpy_chk@plt", "fortified size check")), [x for x in claims if "input" in x]
    rejected = [r[0] for r in c.con.execute("SELECT body FROM thread WHERE kind = 'rejected'")]
    assert not rejected, rejected


@pytest.mark.parametrize("opt", ["-O1", "-O2"])
def test_bytecode_interpreter_gets_a_vm_task(tmp_path, opt):
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    exe = str(tmp_path / "vm")
    subprocess.run([CC, opt, "-o", exe, os.path.join(HERE, "fixtures", "vm.c")], check=True)
    b, c, res = run(exe, tmp_path, timeout=120)
    assert res.status == "complete", res
    vms = [r[0] for r in c.con.execute("SELECT state FROM tasks WHERE kind = 'vm'")]
    assert vms == ["done"], vms
    claims = [r[0] for r in c.con.execute(
        "SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'") if r[0]]
    assert [x for x in claims if x.startswith("`run` looks like a bytecode interpreter or a byte-driven parser")], claims[:20]
    handlers = [x for x in claims if x.startswith("Opcode ") and "of `run` is handled at" in x]
    assert len(handlers) >= 5, handlers
    assert any("advances" in x for x in handlers), handlers
    assert not [r[0] for r in c.con.execute("SELECT body FROM thread WHERE kind = 'rejected'")]


def test_bottom_up_modules_and_leaves_first(elf_pair, tmp_path, monkeypatch):
    """Modules summarise their members, modules of modules summarise those, and the rollup
    reads the top modules; func tasks are ranked so callees come before callers."""
    from maid import bottomup
    monkeypatch.setattr(bottomup, "MIN_FUNCS", 1)
    monkeypatch.setattr(bottomup, "FAN", 2)
    monkeypatch.setattr(bottomup, "MAX_MODULE", 3)
    b, c, res = run(elf_pair[1], tmp_path, timeout=120)
    assert res.status == "complete", res
    tasks = c.board.tasks()
    mods = [t for t in tasks if t["kind"] == "module"]
    assert mods and all(t["state"] == "done" for t in mods)
    assert max(t["payload"]["level"] for t in mods) >= 2
    for t in mods:
        assert any(m["kind"] == "claim" for m in c.board.thread(t["id"])), t
    funcs = {t["lo"]: t for t in tasks if t["kind"] == "func"}
    edges = bottomup.call_edges(b.sweep(), [(t["lo"], t["hi"]) for t in funcs.values()])
    h = bottomup.heights(edges)
    pairs = [(a, b) for a, bs in edges.items() for b in bs if h[b] < h[a]]
    assert pairs
    for caller, callee in pairs:  # a callee never ranks below its caller
        assert funcs[callee]["priority"] >= funcs[caller]["priority"]


def test_specialists_read_their_domain(tmp_path):
    """After every function is explained: an anti-analysis review over the checking functions and a
    vulnerability review over the system/strcpy callers, each restating cited domain notes."""
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    for src, domain, names in (("anti.c", "anti", ("in_vm", "too_slow", "traced")),
                               ("flow.c", "vuln", ("run_it",))):
        exe = str(tmp_path / f"{domain}.bin")
        subprocess.run([CC, "-O1", "-fno-inline", "-o", exe, os.path.join(HERE, "fixtures", src)], check=True)
        (tmp_path / domain).mkdir()
        b, c, res = run(exe, tmp_path / domain, timeout=120)
        assert res.status == "complete", res
        sp = [t for t in c.board.tasks() if t["kind"] == "special" and t["payload"]["domain"] == domain]
        assert sp and all(t["state"] == "done" for t in sp)
        claims = [m["body"]["claim"]["claim"] for t in sp for m in c.board.thread(t["id"]) if m["kind"] == "claim"]
        for n in names:
            assert any(n in x for x in claims), (n, claims)
        assert c.con.execute("SELECT COUNT(*) FROM thread WHERE kind='rejected' AND task_id IN (%s)"
                             % ",".join(str(t["id"]) for t in sp)).fetchone()[0] == 0


def test_report_carries_the_image_base_for_rebasing_tools(elf_pair, tmp_path):
    from maid.report import collect
    b, c, res = run(elf_pair[1], tmp_path, timeout=60)
    assert collect(c.con)["binary"]["image_base"] == f"{b.image_base:#x}"


def test_fortified_build_still_finds_flow_to_copy(tmp_path):
    """-D_FORTIFY_SOURCE=2 turns strcpy into __strcpy_chk; the flow task must still see the sink (T1)."""
    if shutil.which(CC) is None:
        pytest.skip("compiler not available")
    exe = str(tmp_path / "flow_fortified")
    subprocess.run([CC, "-O2", "-D_FORTIFY_SOURCE=2", "-fno-inline", "-o", exe,
                    os.path.join(HERE, "fixtures", "flow.c")], check=True)
    b, c, res = run(exe, tmp_path, timeout=120)
    claims = [r[0] for r in c.con.execute(
        "SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'") if r[0]]
    assert [x for x in claims if "getenv" in x and "reaches" in x and "strcpy" in x], \
        [x for x in claims if "input" in x]


@pytest.mark.parametrize("opt", ["-O0", "-O2"])
def test_stack_strings_are_found(tmp_path, opt):
    """Q3: text built by stores into the stack frame is shown in the disassembly and claimed."""
    from conftest import CC
    src = tmp_path / "s.c"
    # Byte stores into arrays whose address escapes: an initialised array may be copied from
    # .rodata instead (clang does), and a non-escaping one may be laid out in any order.
    src.write_text("#include <stdio.h>\n"
                   "__attribute__((noinline)) void run(void) { volatile char s[8], w[12];\n"
                   + "".join(f"s[{i}] = {ord(ch)}; " for i, ch in enumerate("cmd.exe\0"))
                   + "".join(f"w[{i}] = {b}; " for i, b in enumerate("ntdll\0".encode("utf-16-le")))
                   + "\nputs((const char *)s); puts((const char *)w); }\n"
                   "int main(void) { run(); return 0; }\n")
    exe = tmp_path / "s"
    subprocess.run([CC, opt, "-o", str(exe), str(src)], check=True)
    out = tmp_path / "out"
    assert cli(["run", str(exe), "--out", str(out), "--quiet"]) == 0
    md = open(out / "report.md").read()
    assert 'builds the string \\"cmd.exe\\" in its stack frame' in md or 'builds the string "cmd.exe"' in md
    assert "ntdll" in md


def test_apis_resolved_by_hash_are_named(tmp_path):
    """Q2: a function that compares export-name hashes with ror13 constants gets the API names."""
    from maid import apihash
    src = tmp_path / "h.c"
    consts = {n: apihash.ror13(n.encode()) for n in ("LoadLibraryA", "GetProcAddress", "VirtualAlloc")}
    src.write_text(
        "#include <stdio.h>\n#include <stdint.h>\n"
        "__attribute__((noinline)) uint32_t ror13(const char *s) { uint32_t h = 0; "
        "while (*s) { h = (h >> 13) | (h << 19); h += (unsigned char)*s++; } return h; }\n"
        "__attribute__((noinline)) int find(const char *name) { uint32_t h = ror13(name);\n"
        + "".join(f"  if (h == 0x{v:x}u) return {k};\n" for k, v in enumerate(consts.values()))
        + "  return -1; }\nint main(int c, char **v) { return find(v[c - 1]); }\n")
    exe = tmp_path / "h"
    subprocess.run([CC, "-O1", "-o", str(exe), str(src)], check=True)
    out = tmp_path / "out"
    assert cli(["run", str(exe), "--out", str(out), "--quiet"]) == 0
    md = open(out / "report.md").read()
    for name in consts:
        assert f"uses the ror13 hash of {name}" in md, name


def test_rules_decrypt_a_config_with_the_key_the_function_loads(tmp_path):
    """Q4: XTEA constants, a key and a blob loaded in one function: the rules try the decryption
    and claim the readable result, without anyone asking for crypto.try."""
    from maid.cipherref import xtea_encrypt_block
    key = bytes(range(1, 17))
    plain = b"http://c2.example.test/gate.php\0"
    blob = b"".join(xtea_encrypt_block(key, plain[i:i + 8]) for i in range(0, 32, 8))
    arr = lambda b: ", ".join(f"0x{b[i]:02x}" for i in range(len(b)))  # noqa: E731
    src = tmp_path / "x.c"
    src.write_text(
        "#include <stdint.h>\n#include <stdio.h>\n#include <string.h>\n"
        f"unsigned char KEY[16] = {{{arr(key)}}};\n"
        f"static const unsigned char BLOB[32] = {{{arr(blob)}}};\n"
        "__attribute__((noinline)) void config(char *out) {\n"
        "  uint32_t k[4]; memcpy(k, KEY, 16);\n"
        "  for (int b = 0; b < 32; b += 8) { uint32_t v[2]; memcpy(v, BLOB + b, 8);\n"
        "    uint32_t s = 0x9E3779B9u * 32;\n"
        "    for (int i = 0; i < 32; i++) { v[1] -= (((v[0] << 4) ^ (v[0] >> 5)) + v[0]) ^ (s + k[(s >> 11) & 3]);\n"
        "      s -= 0x9E3779B9u; v[0] -= (((v[1] << 4) ^ (v[1] >> 5)) + v[1]) ^ (s + k[s & 3]); }\n"
        "    memcpy(out + b, v, 8); } }\n"
        "int main(void) { char c[33] = {0}; config(c); puts(c); return 0; }\n")
    exe = tmp_path / "x"
    subprocess.run([CC, "-O1", "-o", str(exe), str(src)], check=True)
    out = tmp_path / "out"
    assert cli(["run", str(exe), "--out", str(out), "--quiet"]) == 0
    md = open(out / "report.md").read()
    assert "with xtea" in md and "http://c2.example.test/gate.php" in md

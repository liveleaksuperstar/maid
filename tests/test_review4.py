"""Accuracy work and the faults the new suite found (docs/REVIEW-3.md, second part; docs/DECISIONS.md)."""

import json
import os
import shutil
import subprocess

import pytest
from conftest import CC, HERE

from maid import gatebench, llm
from maid import symex as sx
from maid.agent import TaskContext, run_agent
from maid.binary import Binary
from maid.claimcheck import Checker
from maid.cli import main as cli
from maid.db import connect, set_meta
from maid.evidence import EvidenceStore
from maid.inventory import function_starting, inventory
from maid.tools import Tools
from maid.validator import Validator

FIX = os.path.join(HERE, "fixtures")


def _symbols(exe):
    out = {}
    for line in subprocess.run(["nm", "-S", "--defined-only", exe], capture_output=True, text=True,
                               check=True).stdout.splitlines():
        p = line.split()
        if len(p) == 4 and p[2] in "tT":
            out[p[3]] = (int(p[0], 16), int(p[1], 16))
    return out


@pytest.fixture(scope="module", params=["-O0", "-O1", "-O2"])
def shapes(request, tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    exe = str(tmp_path_factory.mktemp("shapes") / "shapes")
    subprocess.run([CC, request.param, "-fno-inline", "-w", "-o", exe, os.path.join(FIX, "shapes.c")], check=True)
    b = Binary(exe)
    return b, Checker(b), _symbols(exe), request.param, _jump_tables(exe)


def _jump_tables(exe):
    """Functions that dispatch through an indirect jump. gcc 16 at -O0 builds pick's seven-case switch
    as a chain of compares instead, which the switch shapes do not read."""
    out, name = set(), None
    for line in subprocess.run(["objdump", "-d", "--no-show-raw-insn", exe], capture_output=True, text=True,
                               check=True).stdout.splitlines():
        if line.endswith(">:"):
            name = line.split("<", 1)[1][:-2]
        elif "jmp" in line and "*" in line and name:
            out.add(name)
    return out


def _check(shapes, name, text):
    b, ck, syms = shapes[:3]
    lo, size = syms[name]
    return ck.check({"claim": text.format(f=f"sub_{lo:x}")}, {"id": 1, "kind": "func", "lo": lo, "hi": lo + size,
                                                               "payload": {}})


# (function, claim, is it true, must a false one be refuted on every build)
SHAPES = [
    ("find_input_first", "{f} walks a table of commands, comparing each against the input string in rdi.", True, False),
    ("find_input_first", "{f} walks a table of commands, comparing each against the input string in rsi.", False, True),
    ("find_input_second", "{f} walks a table of commands, comparing each against the input string (rsi).", True, False),
    ("find_input_second", "{f} walks a table of commands, comparing each against the input string in rdi.", False, True),
    ("two_buffers", "{f} reads a line and then copies HOME into the same stack buffer.", False, True),
    ("one_buffer", "{f} reads a line and then copies HOME into the same stack buffer.", True, False),
    ("pick", "{f} checks that the input index is within the range [0, 6), returning 0 otherwise.", False, True),
    ("pick", "{f} checks that the input index is within the range [0, 6], returning 0 otherwise.", True, False),
    ("pick", "{f} checks that the input index is within the range [0, 7), returning 0 otherwise.", True, False),
    ("pick", "{f} is a switch with 7 cases.", True, False),
    ("pick", "{f} is a switch with eight cases, the default among them.", True, False),
    ("pick", "{f} is a switch with 12 cases.", False, True),
    ("too_slow", "{f} compares the gap against 100000000 and returns 1 if it is greater.", True, False),
    ("too_slow", "{f} compares the gap against 100000000 and returns 1 if the gap is within the limit.", False, False),
    ("in_budget", "{f} compares its argument with 5000000 and returns 1 if it is below.", True, False),
    ("in_budget", "{f} compares its argument with 5000000 and returns 1 when it exceeds that.", False, False),
    ("same", "{f} returns the first argument.", True, False),
    ("same", "{f} returns the second argument.", False, True),
]


@pytest.mark.parametrize("name,text,true,always", SHAPES)
def test_new_shapes_never_refute_a_true_claim_or_prove_a_false_one(shapes, name, text, true, always):
    r = _check(shapes, name, text)
    if true:
        assert r.result != "refuted", r.text()
    else:
        assert r.result != "proved", r.text()
        if always and (name != "pick" or name in shapes[4]):  # a switch read only from its jump table
            assert r.result == "refuted", (shapes[3], r.text())


def test_a_threshold_read_backwards_is_refuted_somewhere(tmp_path):
    """The compiler decides whether the comparison survives as one the checker reads; where it does, the
    backwards reading is refuted, and it is on at least one of the builds."""
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    got = set()
    for opt in ("-O0", "-O1", "-O2"):
        exe = str(tmp_path / f"s{opt}")
        subprocess.run([CC, opt, "-fno-inline", "-w", "-o", exe, os.path.join(FIX, "shapes.c")], check=True)
        b = Binary(exe)
        syms = _symbols(exe)
        for name, text in (("too_slow", "{f} compares the gap against 100000000 and returns 1 if the gap is within the limit."),
                           ("in_budget", "{f} compares its argument with 5000000 and returns 1 when it exceeds that.")):
            lo, size = syms[name]
            got.add(Checker(b).check({"claim": text.format(f=f"sub_{lo:x}")},
                                     {"id": 1, "kind": "func", "lo": lo, "hi": lo + size, "payload": {}}).result)
    assert "refuted" in got and "proved" not in got


# ------------------------------------------------------------------ Windows x64
@pytest.fixture(scope="module")
def pe(tmp_path_factory):
    link = shutil.which("lld-link") or shutil.which("lld-link-18")
    if not link or not shutil.which("clang"):
        pytest.skip("needs clang and lld-link")
    d = str(tmp_path_factory.mktemp("pe"))
    t = "x86_64-pc-windows-msvc"

    def run(cmd):
        subprocess.run(cmd, check=True, capture_output=True)
    run(["clang", "-target", t, "-O1", "-fno-builtin", "-c", f"{FIX}/crt.c", "-o", f"{d}/crt.obj"])
    run([link, "/nologo", "/dll", "/noentry", "/machine:x64", f"{d}/crt.obj", f"/out:{d}/msvcrt.dll",
         f"/implib:{d}/msvcrt.lib"])
    run(["clang", "-target", t, "-O1", "-fno-inline", "-c", f"{FIX}/win_checks.c", "-o", f"{d}/w.obj"])
    run([link, "/nologo", "/entry:main", "/subsystem:console", "/machine:x64", f"{d}/w.obj", f"{d}/msvcrt.lib",
         "/debug:symtab", f"/out:{d}/w.exe", f"/pdb:{d}/w.pdb"])
    b = Binary(f"{d}/w.exe")
    names = {(v[0] if isinstance(v, tuple) else v): k for k, v in b.symbols.items()}
    return b, Checker(b), names


def test_windows_x64_arguments_are_read_from_the_windows_registers(pe):
    b, ck, names = pe
    assert b.format == "PE32+" and sx.win64(b) and ck.ex.win  # it compared the format with "pe": never true
    f = function_starting(b, names["quit"])
    t = {"id": 1, "kind": "func", "lo": f.lo, "hi": f.hi, "payload": {}}
    assert ck.check({"claim": f"sub_{f.lo:x} exits with status 2."}, t).result == "proved"  # exit(2): ecx
    assert ck.check({"claim": f"sub_{f.lo:x} exits with status 3."}, t).result == "refuted"
    g = function_starting(b, names["check"])
    t = {"id": 1, "kind": "func", "lo": g.lo, "hi": g.hi, "payload": {}}
    # the pointer check knows System V only: on Windows it must stay silent, and rdi is no argument there
    assert not ck.check({"claim": f"sub_{g.lo:x} takes a pointer in rdi."}, t).facts
    calls = [c for p in ck.paths(g) for c in p.calls if c.name == "strcmp"]
    assert calls and calls[0].args[0] is sx.S("rcx0")  # strcmp(given, ...): the function's first argument


# ------------------------------------------------------------------ the rules' own claims
def test_start_up_stubs_are_named_and_a_tail_call_is_not_frame_dummy(tmp_path):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    exe = str(tmp_path / "shapes")
    subprocess.run([CC, "-O2", "-fno-inline", "-w", "-o", exe, os.path.join(FIX, "shapes.c")], check=True)
    fwd = _symbols(exe)["forward"][0]
    shutil.copy(exe, exe + ".strip")
    subprocess.run(["strip", exe + ".strip"], check=True)
    out = tmp_path / "o"
    assert cli(["run", exe + ".strip", "--out", str(out), "--quiet"]) == 0
    con = connect(str(out / "maid.db"))
    claims = [r[0] for r in con.execute("SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'")]
    stubs = [c for c in claims if "is probably the runtime stub" in c]
    # _fini's line carries no note: the rule indexed one and raised, and its wording ("the loader calls")
    # was then refused by the role list, so the stub was never named on a real binary
    assert any("_fini" in c for c in stubs), stubs
    assert not any(f"sub_{fwd:x} is probably the runtime stub frame_dummy" in c for c in stubs), stubs
    assert sum("frame_dummy" in c for c in stubs) <= 1
    assert not con.execute("SELECT COUNT(*) FROM thread WHERE kind = 'rejected' AND json_extract(body, '$.by') = 'rules'"
                           ).fetchone()[0]


class _Twice:
    """A model that says the same thing twice in a batch, and again in the next step."""
    name = "twice"

    def __init__(self, claim):
        self.claim, self.calls = claim, 0

    def act(self, messages, schema, ctx):
        self.calls += 1
        return {"claims": [self.claim, dict(self.claim)], "next": "continue" if self.calls < 3 else "done"}


def test_a_claim_repeated_in_an_attempt_is_kept_once(tmp_path):
    store = EvidenceStore(connect(str(tmp_path / "d.db")), "0" * 64)
    page = store.put("disasm.range", "1", {"lo": 0x5000}, "; function sub_5000 [0x5000, 0x5010) page 1/1\n"
                     "0x5000: xor eax, eax\n0x5002: ret", {}, 0x5000, 0x5010)
    claim = {"claim": "sub_5000 clears eax and returns.", "kind": "behavior", "confidence": "medium",
             "cites": [{"ev": page, "quote": "0x5000: xor eax, eax"}, {"ev": page, "quote": "0x5002: ret"}]}
    ctx = TaskContext({"id": 1, "kind": "func", "lo": 0x5000, "hi": 0x5010, "attempts": 1, "payload": {}}, "card",
                      store, None, [page], [])
    res = run_agent(ctx, _Twice(claim), Validator(store))
    assert [c["claim"] for c in res.accepted] == [claim["claim"]]


# ------------------------------------------------------------------ toggles
def _judge_schema(model):
    seen = {}

    def chat(messages, schema, **kw):
        seen["schema"], seen["system"] = schema, messages[0]["content"]
        item = schema["properties"]["verdicts"]["items"]["properties"]
        v = {"verdict": "not shown"} if "verdict" in item else {"supported": False}
        return {"verdicts": [{"reason": "r", "line": "", **v}]}
    model._chat = chat
    out = model.judge_explained([{"claim": "c", "cites": []}], ["e"])
    return seen["schema"]["properties"]["verdicts"]["items"]["properties"], out


def test_the_abstaining_judge_is_a_setting_of_the_run(monkeypatch):
    monkeypatch.delenv("MAID_JUDGE_ABSTAIN", raising=False)
    m = llm.OpenAICompatModel("http://127.0.0.1:9/v1")
    props, out = _judge_schema(m)
    assert "supported" in props and out[0][0] is False  # off: "not supported" strikes
    m.judge_abstain = True
    props, out = _judge_schema(m)
    assert "verdict" in props and out[0][0] is None and out[0][1].startswith("abstained")  # on: kept, unjudged
    monkeypatch.setenv("MAID_JUDGE_ABSTAIN", "1")
    m.judge_abstain = False  # the flag wins over the environment, so an A/B arm is what its command says
    assert "supported" in _judge_schema(m)[0]
    del m.judge_abstain
    assert "verdict" in _judge_schema(m)[0]  # no flag: the environment, as before


def test_the_cli_flag_sets_it_on_the_judging_model_and_the_pin(monkeypatch):
    from maid import pin
    from maid.cli import _votes

    class Args:
        judge_votes, author_votes, judge_abstain = 1, 1, "on"
    inner = llm.OpenAICompatModel("http://127.0.0.1:9/v1")
    wrapped = _votes(llm.FallbackModel([inner]), Args)
    assert wrapped.judge_abstain is True and inner.judge_abstain is True
    monkeypatch.setattr(inner, "props", lambda: None)
    assert pin.describe(inner)["request"].get("judge_abstain") is True
    Args.judge_abstain = "off"
    assert _votes(inner, Args).judge_abstain is False and "judge_abstain" not in pin.describe(inner)["request"]


def test_ledger_disputes_off_keeps_a_judge_dispute_out_of_the_ledger(elf_pair, tmp_path):
    from test_replay import ORDER, _scripted
    rows = {}
    for arm in ("on", "off"):
        srv, _ = _scripted()
        db = str(tmp_path / f"{arm}.db")
        try:
            assert cli(["run", elf_pair[1], "--db", db, "--out", str(tmp_path / arm), "--model", "openai", "--endpoint",
                        f"http://127.0.0.1:{srv.server_port}/v1", "--ledger-disputes", arm, *ORDER]) == 0
        finally:
            srv.shutdown()
        con = connect(db)
        rows[arm] = (con.execute("SELECT COUNT(*) FROM thread WHERE kind = 'disputed'").fetchone()[0],
                     con.execute("SELECT COUNT(*) FROM ledger WHERE kind = 'refuted' AND reason LIKE "
                                 "'disputed by the entailment check%'").fetchone()[0])
    assert rows["on"][0] > 0 and rows["on"][1] > 0
    assert rows["off"][0] == rows["on"][0] and rows["off"][1] == 0  # still struck in its thread, not spread


# ------------------------------------------------------------------ computed values for the writer
def test_values_view_states_what_the_code_computes(shapes, tmp_path):
    b, _, syms, opt = shapes[:4]
    con = connect(str(tmp_path / "v.db"))
    tools = Tools(b, EvidenceStore(con, b.sha256))

    def text(name):
        ev = tools.values_view(syms[name][0])
        return tools.store.get(ev)["text"] if ev else ""
    two, one = text("two_buffers"), text("one_buffer")
    assert "(2 different buffers)" in two and "(the same buffer)" in one
    first = text("find_input_first")
    line = next(ln for ln in first.splitlines() if "call strcmp" in ln)
    # the caller's input is strcmp's first argument and the table entry its second, never the reverse; a
    # register the code did not set before the call is left out, so either half may be absent
    assert "1st rdi" in line or "2nd rsi" in line
    if "1st rdi" in line:
        assert "1st argument" in line.split("2nd")[0]
    if "2nd rsi" in line:
        assert "argument" not in line.split("2nd rsi")[1]
    for ln in (two + one + first).splitlines():  # every call line starts with its address: it can be cited
        assert ln.startswith(";") or ln.split(":")[0].startswith("0x")


def test_values_view_is_gathered_only_when_the_run_turns_it_on(elf_pair, tmp_path):
    from maid.roles import make_context
    b = Binary(elf_pair[1])
    f = next(i for i in inventory(b) if i.kind == "func" and any(x.flow == "call" for x in b.decode(i.lo, i.hi)))
    task = {"id": 1, "kind": "func", "key": f"{f.lo:#x}", "lo": f.lo, "hi": f.hi, "attempts": 1,
            "payload": {"name": f.name, "section": ".text", "source": "sweep"}}
    seen = {}
    for arm in ("off", "on"):
        con = connect(str(tmp_path / f"{arm}.db"))
        set_meta(con, "values", arm)
        tools = Tools(b, EvidenceStore(con, b.sha256))
        ctx = make_context(tools, task)
        seen[arm] = {tools.store.get(e)["tool"] for e in ctx.evidence}
    assert "values.view" not in seen["off"] and "values.view" in seen["on"]


# ------------------------------------------------------------------ the gate, by mutation
def test_the_gate_catches_every_mutated_address_callee_and_string(elf_pair, tmp_path):
    out = tmp_path / "o"
    assert cli(["run", elf_pair[1], "--out", str(out), "--quiet"]) == 0
    b = Binary(elf_pair[1])
    ck = Checker(b)
    for seed in range(1, 9):  # the seed picks which fact of each claim is changed, and to what
        res = gatebench.run(connect(str(out / "maid.db")), b.known_names(), seed=seed, checker=ck)
        for kind in ("address", "callee", "string"):
            assert res[kind]["mutants"] >= 5, (kind, res[kind])
            assert res[kind]["caught"] == res[kind]["mutants"], (seed, kind, res[kind]["survivors"][:3])
    assert "| address |" in gatebench.table(res)


def test_a_callee_belongs_to_the_block_the_claim_puts_it_in(tmp_path):
    """Found by the mutation bench: every name in the claim was a call somewhere in the cited record,
    so a callee moved to the other side of the branch passed."""
    store = EvidenceStore(connect(str(tmp_path / "c.db")), "0" * 64)
    cfg = store.put("cfg.view", "1", {"addr": "0x1170"}, "\n".join([
        "; cfg function sub_1170 [0x1170, 0x11bb): 4 blocks", "; B0 at 0x1170 (entry)",
        "0x1174: if (edi > 1) goto B2 at 0x1189 else B1 at 0x1176", "; B1 at 0x1176 from B0",
        '0x117d: call puts@plt after loading "usage"', "0x1188: return", "; B2 at 0x1189 from B0",
        "0x1190: call sub_11c0", "0x1197: return", "; B3 at 0x1199 from B2", "0x119c: call sub_11e0"]), {},
        0x1170, 0x11bb)
    v = Validator(store)
    cites = [{"ev": cfg, "addr": "0x1174", "quote": "0x1174: if (edi > 1) goto B2 at 0x1189 else B1 at 0x1176"},
             {"ev": cfg, "quote": "0x1190: call sub_11c0"}, {"ev": cfg, "quote": "0x119c: call sub_11e0"}]
    text = "In sub_1170, when edi > 1 it goes to 0x1189, which calls {}; otherwise to 0x1176, which calls puts@plt."
    claim = {"kind": "behavior", "confidence": "high", "cites": cites}
    assert v.check(dict(claim, claim=text.format("sub_11c0"))).ok
    r = v.check(dict(claim, claim=text.format("sub_11e0")))  # sub_11e0 is called, but in another block
    assert not r.ok and "the block at 0x1189 does not call sub_11e0" in r.errors[0]


def test_gatebench_command(elf_pair, tmp_path, capsys):
    out = tmp_path / "o"
    assert cli(["run", elf_pair[1], "--out", str(out), "--quiet"]) == 0
    capsys.readouterr()
    assert cli(["gatebench", "--db", str(out / "maid.db"), "--binary", elf_pair[1], "--json"]) == 0
    assert set(json.loads(capsys.readouterr().out)) == set(gatebench.KINDS)
    assert cli(["gatebench", "--db", str(tmp_path / "missing.db")]) == 2


# ------------------------------------------------------------------ rule claims graded false on held-out code
def _listing(lines):
    return [{"tool": "disasm.range", "ev_id": "ev:1",
             "text": "; function sub_1500 [0x1500, 0x1600) page 1/1\n" + "\n".join(lines)}]


def test_a_sleep_whose_argument_is_shifted_is_not_cited_as_the_immediate():
    from maid import anti
    shifted = anti.checks(_listing(["0x15d2: mov edi, 0x1e", "0x15d7: mov ecx, ebx", "0x15d9: shl edi, cl",
                                    "0x15db: call 0x11d0  ; <sleep@plt>"]), windows=False)
    assert not [c for c in shifted if c[0] == "sleep"]  # sleep(30 << tries) was claimed as "with 0x1e"
    plain = anti.checks(_listing(["0x15d2: mov edi, 0x258", "0x15db: call 0x11d0  ; <sleep@plt>"]), windows=False)
    assert [c[1] for c in plain if c[0] == "sleep"] == ["calls sleep@plt at 0x15db with 0x258 set at 0x15d2"]


def test_no_specialist_label_reads_as_a_finding():
    from maid import specialists
    assert not any(d.label.lower().startswith("vulnerab") for d in specialists.DOMAINS.values())

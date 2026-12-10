"""The model loop with a scripted model, and the HTTP backend against a fake llama-server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from maid.agent import run_agent
from maid.binary import Binary
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.inventory import inventory
from maid.llm import OpenAICompatModel
from maid.roles import make_context
from maid.tools import Tools
from maid.validator import Validator


def setup(elf_path, tmp_path):
    b = Binary(elf_path)
    store = EvidenceStore(connect(str(tmp_path / "a.db")), b.sha256)
    tools = Tools(b, store)
    main = next(i for i in inventory(b) if i.name == "main")
    task = {"id": 1, "kind": "func", "lo": main.lo, "hi": main.hi, "payload": {"name": "main"}, "attempts": 1}
    return b, store, tools, task, main


class Scripted:
    name = "scripted"

    def __init__(self, steps):
        self.steps = list(steps)
        self.seen = []

    def act(self, messages, schema, ctx):
        self.seen.append((messages, schema))
        step = self.steps.pop(0)
        return step(ctx) if callable(step) else step

    def judge(self, claim, evidence):
        return None


def test_tool_call_then_claim_then_repair(elf_pair, tmp_path):
    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    ctx = make_context(tools, task)
    page = ctx.evidence[0]
    line = next(ln for ln in store.get(page)["text"].splitlines() if "<puts@plt>" in ln)
    addr, insn = line.split("  ;")[0].split(": ", 1)
    good = {"claim": f"`main` calls puts@plt at {addr}.", "kind": "relation", "confidence": "high",
            "cites": [{"ev": page, "addr": addr, "quote": f"{addr}: {insn}"}, {"ev": page, "quote": "<puts@plt>"}]}
    bad = dict(good, claim="`main` calls puts@plt at 0x1337.")
    model = Scripted([
        {"tool": "data.read", "args": {"addr": f"{main.lo:#x}", "size": 16}},
        {"claims": [bad], "next": "done"},
        {"claims": [good], "next": "done"},  # the repair answer
    ])
    res = run_agent(ctx, model, Validator(store, b.known_names()))
    assert [c["claim"] for c in res.accepted] == [good["claim"]]
    assert any(store.get(e)["tool"] == "data.read" for e in ctx.evidence)
    # the grammar offered exactly the evidence IDs the task held at that step
    schema = model.seen[1][1]
    ev_enum = schema["anyOf"][0]["properties"]["claims"]["items"]["properties"]["cites"]["items"]["properties"]["ev"]
    assert set(ev_enum["enum"]) == set(ctx.evidence)
    assert "rejected" in model.seen[2][0][-1]["content"]


def test_bad_tool_call_is_reported_not_run(elf_pair, tmp_path):
    b, store, tools, task, _ = setup(elf_pair[0], tmp_path)
    ctx = make_context(tools, task)
    model = Scripted([{"tool": "shell", "args": {"cmd": "rm -rf /"}}, {"claims": [], "next": "done"}])
    res = run_agent(ctx, model, Validator(store))
    assert res.tool_errors and "not offered" in res.tool_errors[0]


def test_openai_backend_sends_schema_and_disables_thinking():
    seen = {}

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            out = {"choices": [{"message": {"content": json.dumps({"claims": [], "next": "done"})}}]}
            data = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        m = OpenAICompatModel(f"http://127.0.0.1:{srv.server_port}/v1", "qwen3.5-4b")
        assert m.act([{"role": "user", "content": "hi"}], {"type": "object"}) == {"claims": [], "next": "done"}
    finally:
        srv.shutdown()
    body = seen["body"]
    assert body["response_format"]["type"] == "json_schema"
    assert body["chat_template_kwargs"] == {"enable_thinking": False}


def test_interpretive_step_drops_facts_and_narration(elf_pair, tmp_path):
    """After the rules have written the facts, the model may only interpret, and not line by line."""
    from maid.validator import INTERPRETIVE

    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    ctx = make_context(tools, task)
    ctx.kinds, ctx.max_claims = INTERPRETIVE, 4
    page = ctx.evidence[0]
    line = next(ln for ln in store.get(page)["text"].splitlines() if "<puts@plt>" in ln)
    addr, insn = line.split("  ;")[0].split(": ", 1)
    q = f"{addr}: {insn}"
    fact = {"claim": f"`main` calls puts@plt at {addr}.", "kind": "relation", "confidence": "high",
            "cites": [{"ev": page, "addr": addr, "quote": q}, {"ev": page, "quote": "<puts@plt>"}]}
    narration = {"claim": f"`main` executes a call at {addr}.", "kind": "behavior", "confidence": "high",
                 "cites": [{"ev": page, "quote": q}, {"ev": page, "quote": q}]}
    purpose = {"claim": "`main` prints a message with puts@plt.", "kind": "behavior", "confidence": "medium",
               "cites": [{"ev": page, "addr": addr, "quote": q}, {"ev": page, "quote": "<puts@plt>"}]}
    model = Scripted([{"claims": [fact, narration, purpose], "next": "done"}])
    res = run_agent(ctx, model, Validator(store, b.known_names()))
    assert [c["claim"] for c in res.accepted] == [purpose["claim"]]
    assert not res.rejected
    errors = [e for r in res.dropped for e in r["errors"]]
    assert any("not allowed" in e for e in errors) and any("single instruction" in e for e in errors)
    kinds = model.seen[0][1]["anyOf"][0]["properties"]["claims"]["items"]["properties"]["kind"]["enum"]
    assert set(kinds) == set(INTERPRETIVE)
    assert "Add only" in model.seen[0][0][-1]["content"]


def test_second_model_judges_when_given(elf_pair, tmp_path):
    """With a judge model, verification asks it, not the author."""
    from maid.binary import Binary
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel

    class Doubter:
        name = "doubter"

        def __init__(self):
            self.calls = 0

        def judge(self, claim, evidence):
            self.calls += 1
            return claim["kind"] != "hypothesis"  # disputes every hypothesis

        def judge_explained(self, claims, evidence):  # M2.6: a reason and the line, kept with the dispute
            assert all(e.startswith("[ev:") for e in evidence)  # cited lines, by record
            return [(v, "" if v else "only suggested", "" if v else evidence[0].splitlines()[1][:40])
                    for v in (self.judge(c, evidence) for c in claims)]

    judge = Doubter()
    c = Coordinator(str(tmp_path / "j.db"), Binary(elf_pair[1]), HeuristicModel(), log=lambda *_: None,
                    timeout=120, strict="all", judge_model=judge)
    res = c.run()
    # a task whose only claims are hypotheses is blocked once they are all disputed, so the run may stall
    assert res.status in ("complete", "stalled"), res
    assert judge.calls > 0
    disputed = [json.loads(r[0]) for r in c.con.execute("SELECT body FROM thread WHERE kind = 'disputed'")]
    assert disputed and all(d["claim"]["judge_reason"] == "only suggested" for d in disputed)
    assert c.con.execute("SELECT COUNT(*) FROM ledger WHERE reason LIKE '%: only suggested'").fetchone()[0]


def test_openai_backend_sends_api_key_and_judges_a_batch_in_one_call():
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.headers.get("Authorization"), body))
            n = body["response_format"]["json_schema"]["schema"]["properties"]["verdicts"]["maxItems"]
            reply = {"verdicts": [{"supported": v, "reason": f"r{k}", "line": f"0x{k}: nop"}
                                  for k, v in enumerate([True, False, True][:n])]}
            data = json.dumps({"choices": [{"message": {"content": json.dumps(reply)}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        m = OpenAICompatModel(f"http://127.0.0.1:{srv.server_port}/v1", "qwen3.5-4b", api_key="k123")
        claims = [{"claim": f"claim {k}"} for k in range(3)]
        assert m.judge_all(claims, ["evidence"]) == [True, False, True]
        assert m.judge_explained(claims, ["evidence"])[1] == (False, "r1", "0x1: nop")  # M2.6
    finally:
        srv.shutdown()
    assert len(seen) == 2 and seen[0][0] == "Bearer k123"
    assert seen[0][1]["seed"] == 1 and seen[0][1]["cache_prompt"] is True  # M2.4, M2.3
    assert "3. claim 2" in seen[0][1]["messages"][1]["content"]


def test_gate_drops_paraphrases_of_proven_claims():
    from maid.agent import _restates

    notes = ["Executable section .text has entropy 6.14, consistent with ordinary unpacked code.",
             "sub_1780 treats rdi as a pointer to a structure or array: it reads offsets 8, 0x10, 0x18.",
             "sub_2ce0 calls fread@plt at 0x2d00."]
    assert _restates("The .text section has entropy 6.14, consistent with ordinary unpacked code.", notes)
    assert _restates("sub_1780 uses rdi as a base pointer to a structure, reading offsets 8, 0x10, and 0x18.", notes)
    assert not _restates("sub_2ce0 acts as a data loader that reads a structure from a file via fread@plt and "
                         "updates its fields from the loaded value.", notes)


def test_model_can_cite_what_the_rules_proved(elf_pair, tmp_path):
    """The rules' claims are one citable record, so an interpretation can quote what it builds on."""
    from maid.binary import Binary
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel

    class Builder(HeuristicModel):
        name = "builder"

        def act(self, messages, schema, ctx):
            if ctx.kinds == ("identity", "behavior", "data", "relation", "hypothesis"):
                return super().act(messages, schema, ctx)
            rec = next((ctx.store.get(e) for e in ctx.evidence if ctx.store.get(e)["tool"] == "rules.proven"), None)
            if rec is None:
                return {"claims": [], "next": "done"}
            line = rec["text"].splitlines()[1]
            return {"claims": [{"claim": "Taken together, these facts suggest a small helper routine.",
                                "kind": "hypothesis", "confidence": "low",
                                "cites": [{"ev": rec["ev_id"], "quote": line}]}], "next": "done"}

    c = Coordinator(str(tmp_path / "b.db"), Binary(elf_pair[1]), Builder(), log=lambda *_: None, timeout=120)
    res = c.run()
    assert res.status == "complete", res
    by_model = [r[0] for r in c.con.execute(
        "SELECT body FROM thread WHERE kind = 'claim' AND json_extract(body, '$.by') = 'model'")]
    assert by_model
    assert not [r[0] for r in c.con.execute("SELECT body FROM thread WHERE kind = 'rejected'")]


def test_quote_under_the_wrong_record_is_moved_to_the_right_one(elf_pair, tmp_path):
    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    ctx = make_context(tools, task)
    page = ctx.evidence[0]
    line = next(ln for ln in store.get(page)["text"].splitlines() if "<puts@plt>" in ln)
    addr, insn = line.split("  ;")[0].split(": ", 1)
    ctx.add(tools.call("data.read", {"addr": f"{main.lo:#x}", "size": 16}))
    other = ctx.evidence[-1]
    claim = {"claim": f"`main` calls puts@plt at {addr}.", "kind": "relation", "confidence": "high",
             "cites": [{"ev": other, "quote": f"{addr}:  {insn}"}, {"ev": page, "quote": "<puts@plt>"}]}
    # an address outside every other record keeps the cite where it was, and it fails
    stray = dict(claim, claim="`main` calls puts@plt.",
                 cites=[{"ev": other, "addr": "0x1", "quote": f"{addr}: {insn}"}])
    model = Scripted([{"claims": [claim, stray], "next": "done"}, {"claims": [], "next": "done"}])
    res = run_agent(ctx, model, Validator(store, b.known_names()))
    assert [c["cites"][0]["ev"] for c in res.accepted] == [page]
    assert "moved" in res.accepted[0]["validator_notes"][0]
    assert len(res.rejected) == 1


def test_cut_off_reply_is_asked_again_with_more_room():
    budgets = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            budgets.append(body["max_tokens"])
            cut = len(budgets) == 1
            msg = '{"claims": [{"claim": "unfinish' if cut else json.dumps({"claims": [], "next": "done"})
            out = {"choices": [{"message": {"content": msg}, "finish_reason": "length" if cut else "stop"}]}
            data = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        m = OpenAICompatModel(f"http://127.0.0.1:{srv.server_port}/v1", "qwen3.5-4b", max_tokens=100)
        assert m.act([{"role": "user", "content": "hi"}], {"type": "object"}) == {"claims": [], "next": "done"}
    finally:
        srv.shutdown()
    assert budgets == [100, 200]


def test_windows_x64_arguments_are_rcx_rdx_r8_r9():
    from maid.heuristic import HeuristicModel, SYSV_ARGS, WIN64_ARGS
    text = "\n".join(["0x1000: mov eax, [rcx+8]", "0x1003: mov edx, [rcx+0x10]", "0x1006: mov r8, [rdi+8]",
                      "0x100a: mov r9, [rdi+0x18]", "0x100e: mov rcx, rdi", "0x1011: call 0x2000  ; <sub_2000>",
                      "0x1016: ret"])
    recs = [{"tool": "disasm.range", "ev_id": "ev:x", "text": text}]
    win = [c["claim"] for c in HeuristicModel._fields("sub_1000", recs, arg_regs=WIN64_ARGS)]
    sysv = [c["claim"] for c in HeuristicModel._fields("sub_1000", recs, arg_regs=SYSV_ARGS)]
    assert any("treats rcx" in c for c in win) and not any("rdi" in c for c in win), win
    assert any("treats rdi" in c for c in sysv) and any("with its rdi in rcx" in c for c in sysv), sysv


def test_stall_breaker_closes_tools_after_repeats(elf_pair, tmp_path):
    """A model that keeps asking for the same tool output is told it has it, then must conclude."""
    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    ctx = make_context(tools, task)
    call = {"tool": "data.read", "args": {"addr": f"{main.lo:#x}", "size": 16}}
    runs = []
    real = tools.call
    tools.call = lambda *a, **k: runs.append(a) or real(*a, **k)

    class Looper(Scripted):
        def act(self, messages, schema, ctx):
            self.seen.append((messages, schema))
            if len(schema["anyOf"]) > 1:  # tools still offered: loop on the same call
                return call
            return {"claims": [], "next": "done"}

    model = Looper([])
    res = run_agent(ctx, model, Validator(store, b.known_names()))
    assert res.steps == 4 and res.repeats == 2, (res.steps, res.repeats)
    assert len(runs) == 1  # the repeats were answered from the cache, not run again
    assert "You already have ev:" in model.seen[2][0][-1]["content"]
    assert "Tool calls are closed" in model.seen[3][0][-1]["content"]
    assert len(model.seen[3][1]["anyOf"]) == 1  # the schema offers only a claim batch


def test_stall_breaker_holds_when_the_backend_ignores_the_schema(elf_pair, tmp_path):
    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    ctx = make_context(tools, task)
    model = Scripted([{"tool": "data.read", "args": {"addr": f"{main.lo:#x}", "size": 16}}] * 6)
    res = run_agent(ctx, model, Validator(store))
    # one real call, two repeats close the tools, three more calls are refused without running
    assert ctx.tools_closed and res.repeats == 5 and res.steps == 6 and not res.tool_errors


def test_the_function_stays_in_the_prompt_and_the_schema_offers_only_what_is_shown(elf_pair, tmp_path):
    """M1: tool results cannot push the task's own pages out, and no hidden record is citable."""
    from maid.agent import build_messages, shown_evidence

    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    ctx = make_context(tools, task)
    first = ctx.evidence[0]
    assert store.get(first)["tool"] == "disasm.range"
    for k in range(30):  # later tool calls, each a full preview
        ctx.add([store.put("strings.find", "1", {"k": k}, "\n".join(f"0x{k:x}{j:04x}: \"filler {j}\"" for j in range(200)),
                           {})])
    shown, left = shown_evidence(ctx)
    ids = [e for e, _ in shown]
    assert first in ids and left and ctx.evidence[-1] in ids  # the page, and the newest result
    model = Scripted([{"claims": [], "next": "done"}])
    run_agent(ctx, model, Validator(store, b.known_names()))
    messages, schema = model.seen[0]
    text = json.dumps(schema)
    assert all(e in text for e in ids) and not any(e in text for e in left)
    assert "NOT SHOWN" in messages[-1]["content"] and first in messages[-1]["content"]
    assert build_messages(ctx)[-1]["content"].count("<<<SAMPLE DATA") >= len(ids)


def test_repair_turn_is_json_and_limits_match_the_schema(elf_pair, tmp_path):
    """M2.1: the rejected claim is replayed as JSON; M2.2: the prompt states the schema's limits."""
    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    ctx = make_context(tools, task)
    page = ctx.evidence[0]
    bad = {"claim": "`main` calls puts@plt at 0x1337.", "kind": "relation", "confidence": "high",
           "cites": [{"ev": page, "quote": "<puts@plt>"}]}
    model = Scripted([{"claims": [bad], "next": "done"}, {"claims": [], "next": "done"}])
    model.name = "scripted"
    run_agent(ctx, model, Validator(store, b.known_names()))
    repair = model.seen[1][0]
    assert json.loads(repair[-2]["content"])["claims"][0]["claim"] == bad["claim"]
    first, schema = model.seen[0]
    claims = next(v for v in schema["anyOf"] if "claims" in v["properties"])["properties"]["claims"] \
        if "anyOf" in schema else schema["properties"]["claims"]
    n, cites = claims["maxItems"], claims["items"]["properties"]["cites"]["maxItems"]
    assert f"At most {n} claims in a batch, each with at most {cites} cites." in first[-1]["content"]


def test_judge_sees_the_cited_lines_wherever_they_are(elf_pair, tmp_path):
    """M2.5: a quote past the old 3,000-character prefix still reaches the judge, with context."""
    from maid.verify import cited_lines

    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    text = "\n".join(f"0x{k:x}: \"line {k}\"" for k in range(2000))
    ev = store.put("strings.find", "1", {"big": 1}, text, {})
    claim = {"claim": "x", "cites": [{"ev": ev, "addr": "0x7cf", "quote": '0x7cf: "line 1999"'}]}
    out = cited_lines(store, [claim])
    assert len(out) == 1 and '0x7cf: "line 1999"' in out[0] and '0x7cc: "line 1996"' in out[0]
    assert '0x0: "line 0"' not in out[0] and out[0].startswith(f"[{ev}]")


def test_prompt_puts_what_changes_last(elf_pair, tmp_path):
    """M2.3: the evidence comes before the tools and the feedback, so the prefix stays cacheable."""
    from maid.agent import build_messages

    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    ctx = make_context(tools, task, feedback="claim 1 failed")
    body = build_messages(ctx)[-1]["content"]
    assert body.index("EVIDENCE:") < body.index("FEEDBACK FROM REVIEW") < body.index("TOOLS you may call")


def test_pinned_pages_past_their_share_use_what_the_budget_has_left(elf_pair, tmp_path):
    """Codex on PR 11: a pinned page past PIN_SHARE was never shown, though the budget had room."""
    from maid.agent import shown_evidence

    b, store, tools, task, main = setup(elf_pair[0], tmp_path)
    ctx = make_context(tools, task)
    ctx.evidence = []
    for k in range(3):
        ctx.add([store.put("rules.proven", "1", {"k": k}, f"fact {k}: " + "y" * 230, {})])
    shown, left = shown_evidence(ctx, budget=1000)
    assert not left and len(shown) == 3


def test_abstaining_judge_strikes_only_a_shown_contradiction(monkeypatch):
    """MAID_JUDGE_ABSTAIN=1: three verdicts; "not shown" is no verdict (kept, unjudged), not a strike."""
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(body)
            reply = {"verdicts": [{"reason": f"r{k}", "line": f"0x{k}: nop", "verdict": v}
                                  for k, v in enumerate(["supported", "contradicted", "not shown"])]}
            data = json.dumps({"choices": [{"message": {"content": json.dumps(reply)}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    monkeypatch.setenv("MAID_JUDGE_ABSTAIN", "1")
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        m = OpenAICompatModel(f"http://127.0.0.1:{srv.server_port}/v1", "qwen3.5-4b")
        out = m.judge_explained([{"claim": f"claim {k}"} for k in range(3)], ["evidence"])
    finally:
        srv.shutdown()
    assert [v for v, _, _ in out] == [True, False, None]
    assert out[2][1] == "abstained: r2"
    item = seen[0]["response_format"]["json_schema"]["schema"]["properties"]["verdicts"]["items"]
    assert item["properties"]["verdict"]["enum"] == ["supported", "contradicted", "not shown"]
    assert "supported" not in item["properties"]
    system = seen[0]["messages"][0]["content"]
    assert "not shown" in system and "answer false" not in system

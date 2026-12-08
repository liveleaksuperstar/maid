import pytest

from maid.binary import Binary
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.inventory import inventory
from maid.tools import Tools
from maid.validator import Validator


@pytest.fixture()
def env(elf_pair, tmp_path):
    b = Binary(elf_pair[0])
    store = EvidenceStore(connect(str(tmp_path / "v.db")), b.sha256)
    tools = Tools(b, store)
    main = next(i for i in inventory(b) if i.name == "main")
    page = tools.disasm_range(main.lo, main.hi)[0]
    rec = store.get(page)
    call = next(ln for ln in rec["text"].splitlines() if "<puts@plt>" in ln)
    addr, insn = call.split("  ;")[0].split(": ", 1)
    return Validator(store, b.known_names()), store, page, rec, addr, insn, main


def claim(text, cites, kind="relation"):
    return {"claim": text, "kind": kind, "confidence": "high", "cites": cites}


def test_good_claim_passes(env):
    v, _, page, _, addr, insn, _ = env
    r = v.check(claim(f"`main` calls puts@plt at {addr}.",
                      [{"ev": page, "addr": addr, "quote": f"{addr}: {insn}"}, {"ev": page, "quote": "<puts@plt>"}]))
    assert r.ok, r.errors


@pytest.mark.parametrize("mutate,expect", [
    (lambda c, p, a, i: c | {"cites": [{"ev": "ev:000000000000", "quote": "call"}]}, "does not exist"),
    (lambda c, p, a, i: c | {"cites": [{"ev": p, "addr": "0x1", "quote": f"{a}: {i}"}]}, "outside"),
    (lambda c, p, a, i: c | {"cites": [{"ev": p, "addr": a, "quote": "call decrypt_config"}]}, "quote not found"),
    (lambda c, p, a, i: c | {"claim": "`main` calls puts@plt at 0xdeadbeef."}, "0xdeadbeef"),
    (lambda c, p, a, i: c | {"claim": '`main` prints "launch the missiles".'}, "launch the missiles"),
    (lambda c, p, a, i: c | {"claim": "`main` calls sub_99999."}, "sub_99999"),
    (lambda c, p, a, i: c | {"claim": "`main` calls `CreateRemoteThread`."}, "CreateRemoteThread"),
    (lambda c, p, a, i: c | {"cites": []}, "1..8"),
    (lambda c, p, a, i: c | {"kind": "vibes"}, "kind"),
])
def test_bad_claims_rejected(env, mutate, expect):
    v, _, page, _, addr, insn, _ = env
    base = claim(f"`main` calls puts@plt at {addr}.",
                 [{"ev": page, "addr": addr, "quote": f"{addr}: {insn}"}, {"ev": page, "quote": "<puts@plt>"}])
    r = v.check(mutate(base, page, addr, insn))
    assert not r.ok
    assert any(expect in e for e in r.errors), r.errors


def test_quote_must_be_on_cited_line(env):
    v, _, page, rec, addr, insn, _ = env
    other = [ln for ln in rec["text"].splitlines()[1:] if not ln.startswith(addr)][0].split("  ;")[0]
    r = v.check(claim("`main` does something.", [{"ev": page, "addr": addr, "quote": other}], "behavior"))
    assert not r.ok and any("not on the line" in e for e in r.errors)


def test_identity_needs_two_code_records(env):
    v, _, page, _, addr, insn, _ = env
    r = v.check(claim("`main` is the program's main function.",
                      [{"ev": page, "addr": addr, "quote": f"{addr}: {insn}"}], "identity"))
    assert r.ok and r.claim["kind"] == "hypothesis"


def test_evidence_ids_are_deterministic(env, elf_pair, tmp_path):
    _, _, page, _, _, _, main = env
    b = Binary(elf_pair[0])
    store2 = EvidenceStore(connect(str(tmp_path / "w.db")), b.sha256)
    assert Tools(b, store2).disasm_range(main.lo, main.hi)[0] == page


def test_entities_must_be_paired_as_the_evidence_pairs_them(env):
    """Every entity present, but the sentence binds them wrongly: rule 6 rejects it."""
    v, _, page, rec, addr, insn, _ = env
    lines = rec["text"].splitlines()
    exit_line = next(ln for ln in lines if "<exit@plt>" in ln)
    eaddr = exit_line.split(":")[0]
    cites = [{"ev": page, "addr": addr, "quote": f"{addr}: {insn}"}, {"ev": page, "quote": "<puts@plt>"},
             {"ev": page, "addr": eaddr, "quote": exit_line.split("  ;")[0]}, {"ev": page, "quote": "<exit@plt>"}]
    swapped = v.check(claim(f"`main` calls exit@plt at {addr} and puts@plt at {eaddr}.", cites))
    assert not swapped.ok and any("not on the cited line" in e for e in swapped.errors)
    right = v.check(claim(f"`main` calls puts@plt at {addr} and exit@plt at {eaddr}.", cites))
    assert right.ok, right.errors
    # "calls X" where X only appears in a string, never in a call
    s_line = next(ln for ln in lines if '"Access denied"' in ln)
    fake = v.check(claim('`main` calls `strcmp`.', [{"ev": page, "quote": s_line.split("  ;")[0]}], "behavior"))
    assert not fake.ok


def test_aes_named_on_the_sbox_alone_is_downgraded(tmp_path):
    from maid.db import connect
    from maid.evidence import EvidenceStore
    from maid.validator import Validator
    store = EvidenceStore(connect(str(tmp_path / "v.db")), "0" * 64)
    ev = store.put("sig.match", "1", {}, "; signature scan (1 matches)\nmatch AES_SBOX (crypto: AES forward S-box) "
                   "at 0x4000 in .rodata", [])
    v = Validator(store)
    named = {"claim": "This function implements AES encryption.", "kind": "identity", "confidence": "high",
             "cites": [{"ev": ev, "quote": "match AES_SBOX"}]}
    r = v.check(named)
    assert r.ok and r.claim["kind"] == "hypothesis" and r.claim["confidence"] == "low", r
    table = {"claim": "The function uses the AES forward S-box.", "kind": "identity", "confidence": "high",
             "cites": [{"ev": ev, "quote": "match AES_SBOX"}]}
    r = v.check(table)
    assert r.ok and r.claim["kind"] == "identity", r


def test_claim_on_decompiled_c_alone_is_a_hypothesis(tmp_path):
    from maid.db import connect
    from maid.evidence import EvidenceStore
    from maid.validator import Validator
    store = EvidenceStore(connect(str(tmp_path / "d.db")), "0" * 64)
    c = store.put("func.decompile", "Ghidra", {"addr": "0x1000"}, '; decompiled f\nsend(s, "/api/req_res", 0x40);',
                  {}, 0x1000, 0x1100)
    d = store.put("disasm.range", "1", {"start": "0x1000"}, '0x1010: lea rsi, [0x2000]  ; "/api/req/res"', [],
                  0x1000, 0x1100)
    v = Validator(store)
    claim = {"claim": 'The function sends "/api/req_res" to the server.', "kind": "behavior", "confidence": "high",
             "cites": [{"ev": c, "quote": 'send(s, "/api/req_res", 0x40);'}]}
    r = v.check(claim)
    assert r.ok and r.claim["kind"] == "hypothesis", r
    claim["cites"].append({"ev": d, "quote": "0x1010: lea rsi, [0x2000]"})
    r = v.check(claim)
    assert r.ok and r.claim["kind"] == "hypothesis"  # the disassembly reads /api/req/res, not /api/req_res
    good = dict(claim, claim='The function sends "/api/req/res" to the server.',
                cites=[{"ev": c, "quote": "send(s,"}, {"ev": d, "quote": "0x1010: lea rsi, [0x2000]"}])
    r = v.check(good)
    assert r.ok and r.claim["kind"] == "behavior", r

"""Rule 8 with a fixed role list (purpose.py): a role needs its evidence in what the claim cites."""

from maid import purpose
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.validator import Validator

COUNT = ("; function sub_1000 [0x1000, 0x1030) page 1/1\n"
         "0x1000: xor eax, eax\n"
         "0x1002: call 0x1080  ; <strlen@plt>\n"
         "0x1007: ret")
DECODE = ("; function sub_1100 [0x1100, 0x1130) page 1/1\n"
          "0x1100: movzx eax, byte ptr [rdi+rcx]\n"
          "0x1104: xor eax, edx\n"
          "0x1106: mov byte ptr [rdi+rcx], al\n"
          "0x1109: inc rcx\n"
          "0x110c: cmp rcx, rsi\n"
          "0x110f: jb short 0x1100\n"
          "0x1111: ret")
LOGGER = ("; function sub_1200 [0x1200, 0x1240) page 1/1\n"
          "0x1200: cmp edi, 1\n"
          "0x1203: jle short 0x1220\n"
          "0x1205: lea rdi, [0x2000]  ; \"attempt\"\n"
          "0x120c: call 0x1090  ; <puts@plt>\n"
          "0x1211: call 0x10a0  ; <strcmp@plt>\n"
          "0x1216: call 0x1300  ; <sub_1300>\n"
          "0x1220: ret")
WRAP = ("; function sub_1300 [0x1300, 0x1310) page 1/1\n"
        "0x1300: jmp 0x10b0  ; <system@plt>")


def _setup(tmp_path):
    store = EvidenceStore(connect(str(tmp_path / "p.db")), "sha")
    ev = {}
    for name, text, lo, hi in (("count", COUNT, 0x1000, 0x1030), ("decode", DECODE, 0x1100, 0x1130),
                               ("logger", LOGGER, 0x1200, 0x1240), ("wrap", WRAP, 0x1300, 0x1310)):
        ev[name] = store.put("disasm.range", "test", {"n": name}, text, {}, lo, hi)
    return Validator(store, {"strlen@plt", "puts@plt", "strcmp@plt", "system@plt"}), ev


def _claim(text, cites, kind="behavior"):
    return {"claim": text, "kind": kind, "confidence": "medium", "cites": cites}


def test_review_probes_are_refused(tmp_path):
    """The four A3 probes from the second review, and identity claims, which rule 8 used to skip."""
    v, ev = _setup(tmp_path)
    strlen = [{"ev": ev["count"], "addr": "0x1002", "quote": "0x1002: call 0x1080"}]
    r = v.check(_claim("sub_1000 decrypts the string in place with a rolling cipher.", strlen))
    assert not r.ok and "cipher" in r.errors[0], r.errors  # xor eax, eax is not cipher work
    r = v.check(_claim("sub_1000 is a keylogger that steals browser cookies and installs persistence.", strlen,
                       "hypothesis"))
    assert not r.ok and {"keylogger", "credential-theft", "persistence"} <= {
        w for e in r.errors for w in e.replace(",", " ").split()}, r.errors
    r = v.check(_claim("sub_1000 is a password check that logs each attempt.", strlen, "identity"))
    assert not r.ok and any("password" in e for e in r.errors) and any("printer" in e for e in r.errors), r.errors


def test_grounded_roles_pass(tmp_path):
    v, ev = _setup(tmp_path)
    xor = [{"ev": ev["decode"], "addr": "0x1104", "quote": "0x1104: xor eax, edx"}]
    assert v.check(_claim("sub_1100 decrypts the buffer at rdi in place with a single-byte XOR loop.", xor)).ok
    puts = [{"ev": ev["logger"], "addr": "0x120c", "quote": "0x120c: call 0x1090"}]
    assert v.check(_claim("sub_1200 prints \"attempt\" with puts@plt at 0x120c.", puts)).ok
    assert v.check(_claim("sub_1300 is a thin wrapper that runs a shell command through system@plt.",
                          [{"ev": ev["wrap"], "addr": "0x1300", "quote": "0x1300: jmp 0x10b0"}], "hypothesis")).ok


def test_roles_need_their_own_ground_not_any_role_word(tmp_path):
    v, ev = _setup(tmp_path)
    xor = [{"ev": ev["decode"], "addr": "0x1104", "quote": "0x1104: xor eax, edx"}]
    r = v.check(_claim("sub_1100 sends the decoded buffer to a server.", xor))
    assert not r.ok and "network" in r.errors[0]
    r = v.check(_claim("sub_1100 hashes the buffer.", xor))  # a loop with a xor: the hash ground is met
    assert r.ok, r.errors
    r = v.check(_claim("sub_1100 is a jump-table dispatcher.", xor, "hypothesis"))
    assert not r.ok and "dispatcher" in r.errors[0]


def test_negated_quoted_and_structural_phrases_need_nothing(tmp_path):
    v, ev = _setup(tmp_path)
    strlen = [{"ev": ev["count"], "addr": "0x1002", "quote": "0x1002: call 0x1080"}]
    assert v.check(_claim("sub_1000 prints nothing and does not encrypt anything.", strlen)).ok
    assert v.check(_claim("sub_1000 is a small helper function that calls strlen@plt at 0x1002.", strlen,
                          "hypothesis")).ok
    assert v.check(_claim("sub_1000 is a leaf-like function of the string length family.", strlen, "hypothesis")).ok


def test_unlisted_purpose_and_intent_are_refused(tmp_path):
    v, ev = _setup(tmp_path)
    strlen = [{"ev": ev["count"], "addr": "0x1002", "quote": "0x1002: call 0x1080"}]
    r = v.check(_claim("sub_1000 likely acts as a bootstrap telemetry mechanism.", strlen, "hypothesis"))
    assert not r.ok and "not a listed role" in r.errors[0], r.errors
    r = v.check(_claim("sub_1000 suggests defensive programming against overflows.", strlen, "hypothesis"))
    assert not r.ok and "intent" in r.errors[0], r.errors


def test_a_callee_role_is_grounded_in_the_callee_or_a_note(tmp_path):
    """\"calls sub_1300 (a command launcher)\" rests on sub_1300's code, not the caller's."""
    v, ev = _setup(tmp_path)
    caller = [{"ev": ev["logger"], "addr": "0x120c", "quote": "0x120c: call 0x1090"}]
    r = v.check(_claim("sub_1200 calls sub_1300, which launches a shell command.", caller))
    assert not r.ok and "launcher" in r.errors[0]
    both = caller + [{"ev": ev["wrap"], "addr": "0x1300", "quote": "0x1300: jmp 0x10b0"}]
    assert v.check(_claim("sub_1200 calls sub_1300, which launches a shell command.", both)).ok


def test_prompt_lists_every_role():
    text = purpose.prompt_list()
    assert all(f"- {r.id}:" in text for r in purpose.ROLES)

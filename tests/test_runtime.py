"""Start-up stubs known by shape: frame_dummy and _fini reference nothing by name."""

from maid import runtime


def test_frame_dummy_and_fini_by_shape():
    fd = "0x11b0: endbr64\n0x11b4: jmp 0x1120  ; <sub_1120>\n0x11b9: nop dword ptr [rax]"
    assert runtime.match(fd, 0x10)[0] == "frame_dummy"
    fini = "0x14c0: endbr64\n0x14c4: sub rsp, 8\n0x14c8: add rsp, 8\n0x14cc: ret"
    assert runtime.match(fini, 0xd)[0] == "_fini"


def test_other_small_functions_are_not_stubs():
    assert runtime.match("0x1: endbr64\n0x5: jmp qword ptr [0x4000]  ; <strcmp@got>", 8) is None  # a PLT slot
    assert runtime.match("0x1180: lea rax, [rdi+rsi]\n0x1184: ret", 5) is None  # op_add
    assert runtime.match("0x11a0: ret", 1) is None
    big = "0x2000: jmp 0x1120  ; <sub_1120>"
    assert runtime.match(big, 0x100) is None  # past MAX_STUB


def test_a_stub_known_by_shape_is_claimed_without_a_note():
    """_fini's lines carry no "  ; <name>" note: the claim cites the line alone (it used to raise
    IndexError, which dropped the rule's claims on every stripped gcc build)."""
    from maid.heuristic import HeuristicModel
    head = "; function sub_14c0 0x14c0-0x14cd"
    text = head + "\n0x14c0: endbr64\n0x14c4: sub rsp, 8\n0x14c8: add rsp, 8\n0x14cc: ret"
    recs = [{"tool": "disasm.range", "text": text, "ev_id": "E1"}]
    out = HeuristicModel._runtime(("E1", head, "sub_14c0", "x", "0x14c0", "0x14cd"), "sub_14c0", recs)
    assert len(out) == 1 and "_fini" in str(out[0])

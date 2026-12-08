"""Stack strings (Q3) report only bytes the stores really leave in the frame."""

from types import SimpleNamespace

from maid import stackstr


def run(*texts):
    return [x for v in stackstr.find([SimpleNamespace(addr=0x1000 + 4 * k, text=t, flow="")
                                      for k, t in enumerate(texts)]).values() for x in v]


def test_bytes_built_by_immediates_are_found():
    assert run("mov dword ptr [rsp], 0x2e646d63", "mov dword ptr [rsp+4], 0x657865") == ["cmd.exe"]


def test_an_unknown_value_overwrites_stale_bytes():
    """Codex on PR 20: an overwrite from an untracked register used to leave the old byte in place."""
    out = run("mov dword ptr [rsp], 0x646d63", "mov byte ptr [rsp], al", "mov byte ptr [rsp+3], 0x78")
    assert "cmdx" not in out


def test_a_moved_frame_register_does_not_join_two_strings():
    """Codex on PR 20: offsets from before `sub rsp, 4` were mixed with offsets after it."""
    out = run("mov dword ptr [rsp], 0x646d63", "sub rsp, 4", "mov dword ptr [rsp+3], 0x6578652e")
    assert "cmd.exe" not in out


def test_other_writes_to_the_frame_end_the_string():
    out = run("mov dword ptr [rsp], 0x6c6c6568", "movaps xmmword ptr [rsp], xmm0", "mov dword ptr [rsp+4], 0x6f")
    assert "hello" not in out


def test_a_compare_against_the_frame_changes_nothing():
    """Codex on PR 23: `cmp byte ptr [rsp], 0x63` ended the string as if it had written the frame."""
    assert run("mov dword ptr [rsp], 0x2e646d63", "cmp byte ptr [rsp], 0x63",
               "mov dword ptr [rsp+4], 0x657865") == ["cmd.exe"]

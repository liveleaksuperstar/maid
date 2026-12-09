"""Inflated (pumped) files are cut at their padding and analysed, not refused."""

import hashlib
import io
import os
import random

import pytest

from maid import binary as binmod
from maid.binary import Binary, UnsupportedBinary
from maid.inflate import BLOCK, Run, plan, scan

MiB = 1 << 20


def test_scan_finds_runs_across_block_edges():
    rnd = random.Random(0)  # never 0x00 or 0xcc next to a run: os.urandom made the run one byte longer 1 time in 256
    data = (rnd.randbytes(MiB + 122) + b"\x01" + b"\0" * (9 * MiB + 7) + b"\x01" + rnd.randbytes(4998) + b"\x01"
            + b"\xcc" * (8 * MiB) + b"x")
    runs, digest = scan(io.BytesIO(data), len(data))
    assert digest == hashlib.sha256(data).hexdigest()
    assert [(r.byte, r.size) for r in runs] == [(0, 9 * MiB + 7), (0xCC, 8 * MiB)]
    assert runs[0].start == MiB + 123  # the exact edge, not the block's


def test_plan_cuts_at_the_first_run_with_only_small_islands_after():
    runs = [Run(100, 50 * MiB, 0), Run(51 * MiB, 900 * MiB, 0)]
    cut, gaps = plan(900 * MiB + 10, runs, limit=64 * MiB)
    assert cut == 100 and gaps == [(50 * MiB, 51 * MiB), (900 * MiB, 900 * MiB + 10)]
    assert plan(10, [], limit=64 * MiB) == (10, [])
    with pytest.raises(ValueError):  # 400 MiB of real content after the padding
        plan(1000 * MiB, [Run(100, 500 * MiB, 0)], limit=64 * MiB)


def test_pumped_pe_is_analysed_with_its_overlay_island(pe_path, tmp_path, monkeypatch):
    monkeypatch.setattr(binmod, "MAX_FILE", 4 * MiB)
    pe = open(pe_path, "rb").read()
    island = b"MZ" + os.urandom(4094)
    p = tmp_path / "pumped.exe"
    p.write_bytes(pe + b"\0" * (20 * MiB) + island)
    b = Binary(str(p))
    assert b.layout.trimmed and b.layout.cut == len(pe) and len(b.data) == len(pe)
    assert b.layout.size == len(pe) + 20 * MiB + 4096 and b.layout.padding >= 20 * MiB
    assert b.layout.islands == [(len(pe) + 20 * MiB, island)]
    assert b.sha256 == hashlib.sha256(p.read_bytes()).hexdigest()  # the sample's identity, padding included
    assert b.sections and b.entry


def test_large_file_of_real_content_is_still_refused(pe_path, tmp_path, monkeypatch):
    monkeypatch.setattr(binmod, "MAX_FILE", 4 * MiB)
    p = tmp_path / "big.exe"
    p.write_bytes(open(pe_path, "rb").read() + os.urandom(40 * MiB))
    with pytest.raises(UnsupportedBinary):
        Binary(str(p))


def test_triage_reports_the_padding_and_the_embedded_pe(pe_path, tmp_path, monkeypatch):
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel

    monkeypatch.setattr(binmod, "MAX_FILE", 4 * MiB)
    pe = open(pe_path, "rb").read()
    p = tmp_path / "pumped.exe"
    p.write_bytes(pe + b"\0" * (20 * MiB) + pe)  # a second PE after the padding
    c = Coordinator(str(tmp_path / "t.db"), Binary(str(p)), HeuristicModel(), log=lambda *_: None, timeout=120)
    res = c.run()
    assert res.status == "complete", res
    claims = [r[0] for r in c.con.execute(
        "SELECT json_extract(body, '$.claim.claim') FROM thread WHERE kind = 'claim'") if r[0]]
    assert any("bytes of the single byte 0x00 from" in x for x in claims), claims
    assert any("holds an embedded PE executable" in x for x in claims), claims
    assert any("Most of the file is padding" in x for x in claims), claims

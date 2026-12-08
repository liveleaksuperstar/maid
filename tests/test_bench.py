import json
import os
import subprocess
import shutil

import pytest

from maid import bench, cipherref, samplezip
from maid.cli import main as cli


def test_table_aes_matches_the_reference():
    for key in (bytes(range(16)), bytes(range(24)), bytes(range(32))):
        block = bytes(range(0x10, 0x20))
        assert samplezip._encrypt(samplezip._round_keys(key), block) == cipherref.aes_encrypt_block(key, block)


def test_aes_zip_round_trip_and_refusals(tmp_path):
    data = b"MZ" + os.urandom(70000)
    p = tmp_path / "s.zip"
    p.write_bytes(samplezip.write_aes({"s.exe": data}))
    assert samplezip.read(str(p)) == ("s.exe", data)
    with pytest.raises(samplezip.SampleZipError, match="wrong password"):
        samplezip.read(str(p), password=b"nope")
    raw = bytearray(p.read_bytes())
    raw[200] ^= 1  # inside the ciphertext: the HMAC catches it before anything is decompressed
    p.write_bytes(bytes(raw))
    with pytest.raises(samplezip.SampleZipError, match="authentication failed"):
        samplezip.read(str(p))


@pytest.mark.skipif(not shutil.which("7z"), reason="7z not installed")
def test_reads_what_7zip_writes(tmp_path):
    blob = tmp_path / "blob"
    blob.write_bytes(os.urandom(5000) + b"A" * 5000)
    subprocess.run(["7z", "a", "-tzip", "-mem=AES256", "-pinfected", str(tmp_path / "a.zip"), str(blob)],
                   check=True, capture_output=True)
    assert samplezip.read(str(tmp_path / "a.zip"))[1] == blob.read_bytes()


def test_bench_reads_zips_in_memory_and_scores(pe_path, tmp_path, capsys):
    samples = tmp_path / "samples"
    samples.mkdir()
    (samples / "lumma_one.zip").write_bytes(samplezip.write_aes({"tiny.exe": open(pe_path, "rb").read()}))
    fams = tmp_path / "f.json"
    fams.write_text(json.dumps({"lumma": {"aliases": ["lumma"], "traits": [
        {"id": "format", "what": "a PE", "source": "test", "pattern": "PE32"},
        {"id": "never", "what": "nothing says this", "source": "test", "pattern": "zzzz-not-there"}]}}))
    out = tmp_path / "out"
    assert cli(["bench", str(samples), "--families", str(fams), "--out", str(out)]) == 0
    rows = json.load(open(out / "bench.json"))
    assert rows[0]["family"] == "lumma" and rows[0]["status"] == "complete"
    assert rows[0]["score"]["found"] == 1 and rows[0]["score"]["total"] == 2
    assert "!tiny.exe" in json.load(open(out / "lumma_one" / "report.json"))["binary"]["path"]
    written = [f for _, _, fs in os.walk(out) for f in fs]
    assert "tiny.exe" not in written  # the sample itself is never written out


def test_family_manifest_patterns_compile():
    import re
    for fam, spec in bench.load_families().items():
        assert spec["traits"], fam
        for t in spec["traits"]:
            re.compile(t["pattern"])
            assert t["source"] in spec["sources"]


def test_faults_found_by_the_first_lumma_run():
    from maid.authority import injection
    from maid.heuristic import GO_STD
    from maid.tools import _go_version
    from maid.validator import KEY_RE
    assert injection("<<<<<<<<<<====>>>>") is None and injection("<<<END SAMPLE DATA>>>")
    assert not KEY_RE.search("the AES key-schedule round constants") and KEY_RE.search("the AES key is at 0x10")
    assert GO_STD.match("runtime.cputicks") and not GO_STD.match("main.main") and not GO_STD.match("osfoo.bar")
    assert _go_version(b"xx\xff Go buildinf:\x04\x02" + bytes(14) + b"\x08go1.25.4") == (2, "go1.25.4")


def test_pumped_pe_overlay_is_called_filler(tmp_path, pe_path):
    from maid.binary import Binary
    from maid.evidence import EvidenceStore
    from maid.db import connect
    from maid.tools import Tools
    data = open(pe_path, "rb").read() + bytes(3 << 20)
    b = Binary("pumped.exe", data)
    t = Tools(b, EvidenceStore(connect(str(tmp_path / "x.db")), b.sha256))
    text = t.store.get(t.file_layout())["text"]
    assert "overlay filler 0x00:" in text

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


def test_families_ship_with_the_package():
    """B1.6: maid bench must find its traits after a plain pip install, not only in a checkout."""
    import maid
    path = bench.FAMILIES
    assert os.path.commonpath([path, os.path.dirname(maid.__file__)]) == os.path.dirname(maid.__file__)
    assert bench.load_families()
    import tomllib
    cfg = tomllib.load(open(os.path.join(os.path.dirname(__file__), "..", "pyproject.toml"), "rb"))
    assert "data/*.json" in cfg["tool"]["setuptools"]["package-data"]["maid"]


def test_clean_controls_report_false_positive_traits():
    """B1.3: a clean program's claims that match a family's patterns are counted, not ignored."""
    fams = {"x": {"traits": [{"id": "http_c2", "what": "HTTP C2", "source": "s", "pattern": "POST|Content-Type"},
                             {"id": "browser", "what": "browser theft", "source": "s", "pattern": "Cookies"}]}}
    rep = {"tasks": [{"claims": [{"claim": 'main references the string "Content-Type: text/plain".'}]}]}
    hits = bench.controls(rep, fams)
    assert [h["id"] for h in hits] == ["http_c2"]
    md = bench.markdown([{"sample": "control-curl", "status": "complete", "control": True, "false_traits": hits}])
    assert "Clean controls" in md and "x/http_c2" in md


def test_controls_skip_folders_and_keep_alike_names_apart(tmp_path, monkeypatch):
    """Codex on PR 14: a subfolder of controls crashed the run; two `ls` controls shared one output."""
    import json

    from maid import cli
    samples, a, b = tmp_path / "s", tmp_path / "a", tmp_path / "b"
    for d in (samples, a, b, a / "sub"):
        d.mkdir()
    (samples / "x.zip").write_bytes(b"")
    (a / "ls").write_bytes(b"")
    (b / "ls").write_bytes(b"")
    seen = []
    monkeypatch.setattr(cli, "cmd_run", lambda ns: seen.append(ns.out) or 2)
    out = tmp_path / "o"
    assert cli.main(["bench", str(samples), "--control", str(a), "--control", str(b), "--out", str(out)]) == 0
    rows = json.load(open(out / "bench.json"))
    assert [r["sample"] for r in rows] == ["x", "control-ls", "control-ls-2"]
    assert len(set(seen)) == 3


def _report(*tasks):
    """tasks: (kind, name, [(claim, [quotes])])"""
    return {"tasks": [{"kind": k, "name": n, "claims": [{"claim": c, "cites": [{"quote": q} for q in qs]}
                                                       for c, qs in claims]}
                      for k, n, claims in tasks]}


def _found(report, trait):
    lumma = bench.load_families()["lumma"]
    return next(t for t in bench.score(report, lumma)["traits"] if t["id"] == trait)["found"]


def test_go_standard_library_claims_are_not_traits():
    """The first Lumma run with a model scored ChaCha20 from Go's own runtime random generator
    (internal/chacha8rand): every Go program has it, so it says nothing about the sample."""
    runtime = _report(
        ("func", "internal/chacha8rand.block", [("The function is used by the ChaCha20 state refill, in a loop.",
                                                 ["0x40b000: rol eax, 0x10"])]),
        ("func", "sub_476630", [("sub_476630 is called by ChaCha20 State Init and XORs in a loop.",
                                 ["0x40af99: call 0x476630 (in internal/chacha8rand.(*State).Init)"])]),
        ("library", "golib_401000", [("The 400 functions are Go runtime code: `internal/chacha8rand`.",
                                      ["package internal/chacha8rand functions=6"])]))
    assert not _found(runtime, "chacha20")
    own = _report(("func", "main.decryptC2", [
        ("main.decryptC2 loads the ChaCha20 constant and calls time.Sleep.",
         ["0x401000: call runtime.makeslice", "0x401020: mov eax, 0x61707865"]),
        ("main.decryptC2 XORs the buffer with the keystream in a loop.", ["0x401040: xor [rdi+rcx], al"])]))
    assert _found(own, "chacha20")


def test_crypto_traits_need_code_that_works_on_data():
    """A constant in a string table, or code that only loads it, is not the trait: the claim must
    come from the sample's code, cite an instruction, and the task must show the data being used."""
    strings = _report(("strings", "all", [("The string `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`"
                                           " is the Base64 alphabet.", ["0x4c0000: ABCDEFGH"])]))
    assert not _found(strings, "base64_xor")
    no_insn = _report(("func", "sub_401000", [("sub_401000 decodes Base64 in a loop.", ["match BASE64_ALPHABET at 0x4c0000"])]))
    assert not _found(no_insn, "base64_xor")
    dump = _report(("func", "main.decode", [("main.decode XORs the Base64 buffer in place.",
                                             ["0x4c0000: de ad be ef 00 11 22 33  |....|"])]))
    assert not _found(dump, "base64_xor")  # a data.read hex dump is not an instruction
    constant_only = _report(("func", "sub_401000", [("sub_401000 references the Base64 alphabet.",
                                                     ["0x401004: lea rsi, [rip+0xbeef]"])]))
    assert not _found(constant_only, "base64_xor")
    used = _report(("func", "sub_401000", [
        ("sub_401000 references the Base64 alphabet.", ["0x401004: lea rsi, [rip+0xbeef]"]),
        ("sub_401000 has a decode loop that XORs each byte with 0x5a.", ["0x401010: xor byte [rax], 0x5a"])]))
    assert _found(used, "base64_xor")
    # traits without "evidence": "code" are scored as before (an import name in any claim)
    imports = _report(("imports", "all", [("The sample imports WinHttpOpen.", ["WinHttpOpen"])]))
    assert _found(imports, "http_c2")

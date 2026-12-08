"""Config extractors (configx.py) on a fixture that stores made-up configs in each family's
published layout. Built here and read statically; nothing is run."""

import os
import re
import sqlite3
import subprocess

import pytest

from conftest import CC
from maid import authority, configx
from maid.binary import open_binary
from maid.cli import main

HERE = os.path.dirname(__file__)


class User(authority.Terminal):
    def ask(self, prompt):
        return re.search(r"Type (\d{6})", prompt)[1]


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    exe = str(tmp_path_factory.mktemp("configs") / "configs")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", exe, os.path.join(HERE, "fixtures", "configs.c")], check=True)
    return exe


def _values(found, family, kind="c2"):
    return [f.value for f in found if f.family == family and f.kind == kind]


def test_lumma_both_layouts(built):
    found = configx.extract(open_binary(built))
    assert _values(found, "Lumma") == ["panel.example.shop/api", "cdn-sync.example.xyz", "gate.example.top/x1",
                                       "mirror.example.icu/x2"]  # the table's third slot is noise: the list ends
    cha = [f for f in found if f.how.startswith("ChaCha20")]
    assert all("counter from 2" in f.how for f in cha) and cha[1].addr - cha[0].addr == 0x80


def test_emotet_block_static_and_functions_only_with_emulation(built):
    b = open_binary(built)
    assert _values(configx.extract(b), "Emotet") == ["45.33.2.1:8080", "91.121.5.7:443", "185.4.3.2:7080"]
    more = _values(configx.extract(b, emulate=True), "Emotet")
    assert more[3:] == ["8.209.67.104:8080", "51.75.33.120:443", "103.75.201.2:7080"]


def test_agenttesla_needs_dotnet_and_splits_strings_by_accessor_calls(built):
    b = open_binary(built)
    assert configx.agenttesla(b) == []  # not a .NET program
    b.imports.add("_CorExeMain")
    found = configx.agenttesla(b)
    table = next(f for f in found if f.kind == "table")
    assert "10 strings delimited by accessor calls" in table.value
    assert _values(found, "AgentTesla", "smtp") == ["smtp.mailhost.example.com"]
    assert _values(found, "AgentTesla", "email") == ["exfil@example.com"]
    assert _values(found, "AgentTesla", "telegram") == ["1234567890:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw0"]
    assert _values(found, "AgentTesla", "url") == ["https://api.telegram.org/bot"]


@pytest.mark.parametrize("path", ["/bin/ls", "/usr/bin/git"])
def test_no_config_in_ordinary_programs(path):
    if not os.path.exists(path):
        pytest.skip(path)
    assert configx.extract(open_binary(path), emulate=True) == []


def test_cited_claims_in_the_report(built, tmp_path):
    out = tmp_path / "out"
    assert main(["run", built, "--out", str(out), "--quiet"]) in (0, 1)
    report = (out / "report.md").read_text()
    assert 'gives the C2 address "panel.example.shop/api"' in report
    assert 'gives the C2 address "45.33.2.1:8080"' in report
    assert "8.209.67.104" not in report  # the C2 functions wait for the user's emulation switch
    authority.grant("emulate-code", terminal=User())
    out2 = tmp_path / "emu"
    assert main(["run", built, "--out", str(out2), "--quiet", "--emulate"]) in (0, 1)
    assert 'gives the C2 address "8.209.67.104:8080"' in (out2 / "report.md").read_text()
    con = sqlite3.connect(out2 / "maid.db")
    text = con.execute("SELECT text FROM evidence WHERE tool='config.extract'").fetchone()[0]
    assert re.search(r'Emotet c2 "8\.209\.67\.104:8080" at 0x[0-9a-f]+: emulated sub_[0-9a-f]+: it stores '
                     r"0x08d14368 and 0x1f900001 through its pointer argument", text)

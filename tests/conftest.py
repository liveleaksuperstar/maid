import os
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(__file__)
# The C compiler the build tests use. CI runs the suite with gcc and again with clang, so a rule
# that holds for only one compiler's output shows up as a named failure.
CC = os.environ.get("MAID_TEST_CC", "gcc")
sys.path.insert(0, HERE)


@pytest.fixture(scope="session")
def elf_pair(tmp_path_factory):
    """(unstripped, stripped) builds of tests/fixtures/sample.c."""
    if shutil.which(CC) is None:
        pytest.skip("gcc not available")
    d = tmp_path_factory.mktemp("elf")
    full, stripped = str(d / "sample"), str(d / "sample.stripped")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", full, os.path.join(HERE, "fixtures", "sample.c")], check=True)
    shutil.copy(full, stripped)
    subprocess.run(["strip", stripped], check=True)
    return full, stripped


@pytest.fixture(scope="session")
def pe_path(tmp_path_factory):
    from pe_builder import build

    p = tmp_path_factory.mktemp("pe") / "tiny.exe"
    p.write_bytes(build())
    return str(p)


@pytest.fixture(autouse=True)
def _state_dir(tmp_path, monkeypatch):
    """Grants and the audit log go to a per-test folder, never the user's own."""
    monkeypatch.setenv("MAID_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("MAID_KB", str(tmp_path / "kb.sqlite"))  # never the user's knowledge base

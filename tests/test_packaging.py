"""Release packaging: one version everywhere, `maid --version`, a closed pipe, and what ships."""

import json
import pathlib
import tomllib

import maid
from maid import entry

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_one_version_everywhere():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
    assert project["version"] == maid.__version__ == plugin["version"]
    assert f"## [{maid.__version__}]" in (ROOT / "CHANGELOG.md").read_text()


def test_version_flag(capsys):
    assert entry.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == f"maid {maid.__version__}"


def test_closed_pipe_is_not_an_error(monkeypatch):
    import os
    import sys

    def cli(args):
        raise BrokenPipeError

    monkeypatch.setattr("maid.cli.main", cli)
    saved = os.dup(sys.stdout.fileno())
    try:
        assert entry.main(["board"]) == 0
    finally:
        os.dup2(saved, sys.stdout.fileno())
        os.close(saved)


def test_license_and_source_distribution():
    assert "Apache License" in (ROOT / "LICENSE").read_text()
    manifest = (ROOT / "MANIFEST.in").read_text()
    for part in ("tests", "docs", "integrations", "skills", "bench", ".claude-plugin"):
        assert f"graft {part}" in manifest, part

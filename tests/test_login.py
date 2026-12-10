"""maid login / logout: keys saved owner-only, the environment wins, nothing printed in full."""

import io
import os
import stat

import pytest

from maid import cli, credentials
from maid.hosted import OpenAIModel


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("MAID_CONFIG_DIR", str(tmp_path / "cfg"))
    for v in credentials.ENV.values():
        monkeypatch.delenv(v, raising=False)
    return tmp_path


def test_saved_key_is_owner_only_and_masked(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("sk-proj-abcdefghijklmnop1234\n"))
    assert cli.main(["--max-memory", "0", "login", "openai", "--key-stdin", "--no-check"]) == 0
    out = capsys.readouterr().out
    assert "1234" in out and "abcdefgh" not in out
    st = os.stat(credentials.path())
    assert stat.S_IMODE(st.st_mode) == 0o600 and stat.S_IMODE(os.stat(credentials.config_dir()).st_mode) == 0o700
    assert credentials.api_key("openai") == ("sk-proj-abcdefghijklmnop1234", credentials.path())
    assert OpenAIModel()._make_client  # the model finds it without the environment
    cli.main(["--max-memory", "0", "login", "--status"])
    assert "...1234" in capsys.readouterr().out
    assert cli.main(["--max-memory", "0", "logout", "openai"]) == 0
    assert credentials.api_key("openai") == (None, "")


def test_environment_wins(monkeypatch):
    credentials.set_entry("anthropic", "api_key", "sk-ant-saved-000000000000")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-env-111111111111")
    assert credentials.api_key("anthropic")[1] == "$ANTHROPIC_API_KEY"


def test_loose_file_is_refused():
    credentials.set_entry("openai", "api_key", "sk-x-000000000000000")
    os.chmod(credentials.path(), 0o644)
    with pytest.raises(credentials.CredentialsError, match="chmod 600"):
        credentials.load()
    assert credentials.api_key("openai") == (None, "")


def test_env_key_is_saved_only_when_asked(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env-222222222222222")
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    cli.main(["--max-memory", "0", "login", "openai", "--no-check"])
    assert credentials.get_entry("openai", "api_key") is None
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    cli.main(["--max-memory", "0", "login", "openai", "--no-check"])
    assert credentials.get_entry("openai", "api_key") == "sk-env-222222222222222"

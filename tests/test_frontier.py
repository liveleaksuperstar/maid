"""maid frontier: the estimate, the spending gate, and that only maid's own test programs go out.
Nothing here sends a request: hosted runs are never started (the gate stops them, or eval is faked)."""

from __future__ import annotations

import io
import shutil

import pytest

from maid import cli, frontier

pytestmark = pytest.mark.skipif(not shutil.which("gcc"), reason="builds the held-out programs with gcc")


@pytest.fixture(scope="module", autouse=True)
def built():
    import subprocess
    subprocess.run(["sh", str(frontier.bench_dir()) + "/heldout/build.sh"], check=True, stdout=subprocess.DEVNULL)


@pytest.fixture(autouse=True)
def creds(monkeypatch, tmp_path):
    monkeypatch.setenv("MAID_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setattr(frontier, "credential", lambda p: {"local": "local", "anthropic": "key",
                                                           "openai": "chatgpt"}[p])


def fr(tmp_path, *extra):
    return cli.main(["--max-memory", "0", "frontier", "--out", str(tmp_path / "fr"), "--programs", "rle,combo", *extra])


def test_estimate_prices_api_arms_and_marks_the_plan(tmp_path, capsys):
    assert fr(tmp_path, "--estimate-only") == 0
    out = capsys.readouterr().out
    assert "| claude | claude-opus-5-5 |" in out and "ChatGPT plan (no API charge)" in out
    assert "| local | local | 0 | free (local) |" in out


def test_no_spending_without_a_yes(tmp_path, monkeypatch, capsys):
    started = []
    monkeypatch.setattr(frontier, "_quiet_main", lambda argv, log: started.append(argv) or 2)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))  # not a terminal
    assert fr(tmp_path, "--arms", "claude") == 3
    assert fr(tmp_path, "--arms", "claude", "--yes-spend-up-to", "0.01") == 3
    assert started == []
    assert "above --yes-spend-up-to" in capsys.readouterr().err


def test_only_test_programs(tmp_path, capsys):
    assert cli.main(["--max-memory", "0", "frontier", "--programs", "/tmp/sample.exe", "--estimate-only"]) == 2
    with pytest.raises(SystemExit):  # no file argument at all
        cli.main(["--max-memory", "0", "frontier", "/tmp/sample.exe"])


def test_runs_local_first_with_each_arms_models(tmp_path, monkeypatch):
    calls = []

    def fake_main(argv, log):
        calls.append(argv)
        return 2  # every run fails: nothing is measured, nothing is spent
    monkeypatch.setattr(frontier, "_quiet_main", fake_main)
    assert fr(tmp_path, "--arms", "claude,local", "--yes-spend-up-to", "1000") == 0
    arms = [a[a.index("--out") + 1].split("/")[-2] for a in calls if a[0] == "eval"]
    assert arms == ["local", "local", "claude", "claude"]
    claude = next(a for a in calls if "--provider" in a)
    assert claude[claude.index("--provider") + 1] == "anthropic"
    assert all(a[1].startswith(str(frontier.bench_dir())) for a in calls)


def test_hosted_runs_stop_once_the_cost_passes_the_cap(tmp_path, monkeypatch, capsys):
    import os
    evals = []

    def fake_main(argv, log):
        if argv[0] == "eval":
            evals.append(argv)
            out = argv[argv.index("--out") + 1]
            open(os.path.join(out, "maid.db"), "w").close()
        return 0
    monkeypatch.setattr(frontier, "_quiet_main", fake_main)
    monkeypatch.setattr(frontier, "run_cost", lambda db: 60.0)
    monkeypatch.setattr(frontier, "measure", lambda db, truth, sheet: {
        "accuracy": {}, "usage_total": {"prompt_tokens": 1, "completion_tokens": 1}, "structure": {},
        "model_claims": 0, "kept": 0, "cost_usd": 60.0})
    rc = cli.main(["--max-memory", "0", "frontier", "--out", str(tmp_path / "fr"), "--programs", "rle,tok,combo",
                   "--arms", "claude", "--yes-spend-up-to", "1000", "--max-usd", "100"])
    assert rc == 1 and len(evals) == 2  # 60, then 120 > 100: the third is not started
    assert "passed the cap" in capsys.readouterr().err

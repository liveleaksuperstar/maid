"""Diff mode and the story report: both restate verified claims, cite them, and add nothing."""

import json
import os
import shutil
import sqlite3
import subprocess

import pytest
from conftest import CC

from maid.cli import main as cli
from maid.db import connect
from maid.diff import compare
from maid.diff import markdown as diff_md
from maid.story import build, markdown as story_md

HERE = os.path.dirname(__file__)
SAMPLE = os.path.join(HERE, "fixtures", "sample.c")


def _cc(src: str, out: str) -> str:
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    subprocess.run([CC, "-O1", "-fno-inline", "-x", "c", "-o", out, src], check=True)
    subprocess.run(["strip", out], check=True)
    return out


@pytest.fixture(scope="module")
def builds(tmp_path_factory):
    """Two builds of sample.c: the second has a new password, a new length check and its message."""
    d = tmp_path_factory.mktemp("diff")
    v1 = open(SAMPLE).read()
    v2 = v1.replace('"hunter2-maid"', '"hunter3-maid"').replace(
        "static void greet", "static int too_long(const char *s) {\n    int n = 0;\n    while (*s++) n++;\n"
                             "    return n > 64;\n}\n\nstatic void greet").replace(
        "    greet(argv[1]);", '    if (too_long(argv[1])) {\n        puts("too long");\n        return 3;\n    }\n'
                              "    greet(argv[1]);")
    assert v2 != v1
    (d / "v2.c").write_text(v2)
    return _cc(SAMPLE, str(d / "v1")), _cc(str(d / "v2.c"), str(d / "v2"))


@pytest.fixture(scope="module")
def diffed(builds, tmp_path_factory):
    out = tmp_path_factory.mktemp("diffout")
    assert cli(["diff", builds[0], builds[1], "--out", str(out)]) == 0
    return out, json.load(open(out / "diff.json"))


def _cites(x):
    if isinstance(x, dict):
        if "ev" in x and "quote" in x:
            yield x
        for v in x.values():
            yield from _cites(v)
    elif isinstance(x, list):
        for v in x:
            yield from _cites(v)


def _rows(d, status):
    return [r for r in d["functions"] if r["status"] == status]


def test_diff_finds_the_patch(diffed):
    out, d = diffed
    s = d["summary"]
    assert s.get("added", 0) == 1 and s.get("removed", 0) == 0, s
    assert s.get("identical", 0) >= 5, s
    # main is matched to main, and what changed in it is the new check and its message
    main = next(r for r in d["functions"] if r["label"] == "main")
    assert main["status"] == "changed" and main["old"] and main["new"]
    added_text = " ".join(c["claim"] for c in main["added"])
    assert '"too long"' in added_text
    assert main["hunks"], "changed code is quoted"
    # the password check: its string changed, wherever the compiler put it
    every_new = " ".join(c["claim"] for r in d["functions"] for c in r["added"])
    every_gone = " ".join(c["claim"] for r in d["functions"] for c in r["gone"])
    assert "hunter3-maid" in every_new and "hunter2-maid" in every_gone
    assert any("hunter3-maid" in c["claim"] for c in d["binary"]["added"])
    assert not any("puts" in c["claim"] for c in d["binary"]["added"] + d["binary"]["gone"]), \
        "imports did not change, so no import claim may show up"
    assert d["dropped"] == 0
    md = (out / "diff.md").read_text()
    assert "## Changed functions" in md and "## Added functions" in md and "(added)" in md


def test_every_diff_citation_quotes_its_side(diffed):
    out, d = diffed
    n = 0
    for ci in _cites(d):
        assert ci["side"] in ("old", "new")
        path = out / "evidence" / ci["side"] / (ci["ev"].replace(":", "_") + ".txt")
        assert ci["quote"] in path.read_text(), (ci, path)
        n += 1
    assert n > 10


def test_diff_of_a_run_with_itself_is_empty(diffed):
    out, _ = diffed
    db = str(out / "old" / "maid.db")
    d = compare(connect(db), connect(db))
    assert set(d["summary"]) == {"identical"}
    assert not d["binary"]["added"] and not d["binary"]["gone"]
    assert "No function changed." in diff_md(d)


def test_diff_reuses_runs_and_takes_databases(diffed, builds, capsys):
    out, d = diffed
    assert cli(["diff", builds[0], builds[1], "--out", str(out)]) == 0
    assert "reusing the complete run" in capsys.readouterr().out
    out2 = out / "again"
    assert cli(["diff", str(out / "old" / "maid.db"), str(out / "new" / "maid.db"), "--out", str(out2)]) == 0
    assert json.load(open(out2 / "diff.json"))["summary"] == d["summary"]
    assert cli(["diff", str(out / "nope"), builds[1], "--out", str(out2)]) == 2


def test_diff_resumes_an_unfinished_side(diffed, builds, capsys):
    """A side whose run stopped early is resumed, not reused as if it were complete."""
    out, d = diffed
    con = connect(str(out / "old" / "maid.db"))
    con.execute("UPDATE meta SET v='timeout' WHERE k='status'")
    con.close()
    assert cli(["diff", builds[0], builds[1], "--out", str(out)]) == 0
    said = capsys.readouterr().out
    assert "resuming the unfinished run" in said and "reusing the complete run" in said
    from maid.db import get_meta
    assert get_meta(connect(str(out / "old" / "maid.db")), "status") == "complete"
    assert json.load(open(out / "diff.json"))["summary"] == d["summary"]


def test_diff_keeps_changed_constants(tmp_path):
    """A changed limit or flag is a change even when the value is large; only addresses are masked."""
    src = "int limit(int x) {{ return x > {0} ? {0} : x; }}\nint main(int c, char **v) {{ return limit(c); }}\n"
    outs = []
    for k, v in enumerate(("0x1000", "0x2000")):
        (tmp_path / f"c{k}.c").write_text(src.format(v))
        exe = _cc(str(tmp_path / f"c{k}.c"), str(tmp_path / f"c{k}"))
        assert cli(["run", exe, "--out", str(tmp_path / f"o{k}"), "--quiet"]) in (0, 1)
        outs.append(connect(str(tmp_path / f"o{k}" / "maid.db")))
    d = compare(*outs)
    changed = [r for r in d["functions"] if r["status"] == "changed"]
    assert changed, d["summary"]
    quoted = " ".join(ci["quote"] for r in changed for h in r["hunks"] for ci in h.get("old", []) + h.get("new", []))
    assert "0x1000" in quoted and "0x2000" in quoted


def test_diff_leaves_out_citations_that_no_longer_match(diffed, tmp_path):
    """An edited evidence record no longer hashes to its ID: claims citing it are not shown."""
    out, _ = diffed
    db = tmp_path / "new.db"
    shutil.copy(out / "new" / "maid.db", db)
    for ext in ("-wal", "-shm"):
        if os.path.exists(str(out / "new" / "maid.db") + ext):
            shutil.copy(str(out / "new" / "maid.db") + ext, str(db) + ext)
    con = sqlite3.connect(db)
    ev = con.execute("SELECT ev_id FROM evidence WHERE tool='strings.find' AND text LIKE '%too long%'").fetchone()[0]
    con.execute("UPDATE evidence SET text = replace(text, 'too long', 'too lung') WHERE ev_id=?", (ev,))
    con.commit()
    con.close()
    d = compare(connect(str(out / "old" / "maid.db")), connect(str(db)))
    assert d["dropped"] > 0
    assert not any(ci["ev"] == ev for ci in _cites(d))


def test_story_follows_the_calls_from_the_entry(diffed):
    out, _ = diffed
    st = build(connect(str(out / "new" / "maid.db")))
    first = st["steps"][0]
    assert first["id"] == "1" and first["start"] and "entry point" in first["claims"][0]["claim"]
    assert st["labels"].get(next(f for f, lab in st["labels"].items() if lab == "main")) == "main"
    texts = [c["claim"] for s in st["steps"] for c in s["claims"]]
    assert any("is probably main" in t for t in texts)
    assert any("strcmp" in t for t in texts) and any("too long" in t for t in texts)
    # steps nest: main's steps sit under the step that hands main over
    hand = next(s for s in st["steps"] if any("is probably main" in c["claim"] for c in s["claims"]))
    assert any(s["id"].startswith(hand["id"] + ".") for s in st["steps"])
    assert "ends the program" in st["glance"]
    md = (out / "new" / "story.md").read_text()
    assert "## Timeline" in md and "## At a glance" in md
    for ci in _cites(st):
        assert ci["quote"] in (out / "new" / "evidence" / (ci["ev"].replace(":", "_") + ".txt")).read_text()


def test_story_tags_the_attack_chain(tmp_path):
    exe = _cc(os.path.join(HERE, "fixtures", "anti.c"), str(tmp_path / "anti"))
    assert cli(["run", exe, "--out", str(tmp_path / "out"), "--quiet"]) in (0, 1)
    st = json.load(open(tmp_path / "out" / "story.json"))
    assert "anti-analysis" in st["glance"] and "ends the program" in st["glance"]
    md = (tmp_path / "out" / "story.md").read_text()
    assert md.index("anti-analysis") < md.index("## Timeline")


def test_story_keeps_sample_text_inert(tmp_path):
    """Strings written to steer an AI or a Markdown viewer stay text in the story."""
    exe = _cc(os.path.join(HERE, "fixtures", "inject.c"), str(tmp_path / "inject"))
    assert cli(["run", exe, "--out", str(tmp_path / "out"), "--quiet"]) in (0, 1)
    md = story_md(build(connect(str(tmp_path / "out" / "maid.db"))))
    assert "<<<" not in md and "</evidence>" not in md
    assert "&lt;&lt;&lt;END SAMPLE DATA" in md


def test_story_and_diff_over_mcp(builds, tmp_path, monkeypatch):
    from maid.mcp_server import Server

    monkeypatch.setenv("MAID_HOME", str(tmp_path / "home"))
    s = Server()
    shas = []
    for b in builds:
        shas.append(s.open({"path": b})["sha256"])
        assert s.dissect({"wait": True, "timeout": 120})["status"] == "complete"
    assert "## Timeline" in s.story({})
    text = s.diff({"old": shas[0][:12], "new": shas[1][:12]})
    assert "## Changed functions" in text and "hunter3-maid" in text
    with pytest.raises(Exception, match="same binary"):
        s.diff({"old": shas[0][:12], "new": shas[0][:12]})

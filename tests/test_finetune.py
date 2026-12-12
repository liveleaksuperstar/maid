"""bench/finetune: recorded prompts, the leak guard, and judge and author examples (no torch needed)."""

import importlib.util
import json
import os
import shutil

import pytest
from conftest import HERE

from maid import llm
from maid.llm import OpenAICompatModel

ROOT = os.path.join(HERE, "..")
BANK = os.path.join(ROOT, "bench", "accuracy")


def _data():
    spec = importlib.util.spec_from_file_location("ft_data", os.path.join(ROOT, "bench", "finetune", "data.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Reply:
    status_code = 200
    is_redirect = False

    def __init__(self, content):
        self.content = content

    def raise_for_status(self):
        pass

    def json(self):
        return {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(self.content)}}]}


def test_record_writes_one_line_per_call_only_when_asked(tmp_path, monkeypatch):
    m = OpenAICompatModel("http://127.0.0.1:9/v1")
    monkeypatch.setattr(m, "_post", lambda body: _Reply({"claims": [], "next": "done"}))
    monkeypatch.delenv(llm.RECORD_ENV, raising=False)
    m.act([{"role": "user", "content": "u"}], {}, None)
    assert not list(tmp_path.iterdir())
    monkeypatch.setenv(llm.RECORD_ENV, str(tmp_path))

    class Ctx:
        task = {"id": 7, "attempts": 2}

    m.act([{"role": "user", "content": "u"}], {"type": "object"}, Ctx())
    (f,) = list(tmp_path.iterdir())
    row = json.loads(f.read_text())
    assert row["kind"] == "act" and row["meta"]["task"] == 7 and row["meta"]["attempt"] == 2
    assert row["reply"] == {"claims": [], "next": "done"} and row["messages"][0]["content"] == "u"


def test_record_dir_option_sets_the_environment(tmp_path, monkeypatch):
    from maid.cli import main
    monkeypatch.delenv(llm.RECORD_ENV, raising=False)
    main(["accuracy", "score", os.path.join(BANK, "combo-4b-20261208.jsonl"), "--record-dir", str(tmp_path / "r")])
    assert os.environ[llm.RECORD_ENV] == str(tmp_path / "r")
    monkeypatch.delenv(llm.RECORD_ENV)


def _corpus(tmp_path, graded, name="corpus"):
    """Five 'programs' that are all the hand-graded combo run: enough to exercise the code."""
    for p in ("sp1", "sp2", "sp3", "sp4", "sp5"):
        run = tmp_path / name / p / "runs" / "b1"
        run.mkdir(parents=True)
        shutil.copy(os.path.join(BANK, "combo-4b-20261208.db"), run / "maid.db")
        shutil.copy(os.path.join(BANK, "combo.strip"), tmp_path / name / p / "b1.strip")
        (tmp_path / name / p / "prog.c").write_text(f"/* {p} */ int main(void) {{ return 0; }}\n")
        (run / "claims.jsonl").write_text("".join(json.dumps(r) + "\n" for r in graded))
        (tmp_path / name / p / "builds.json").write_text(json.dumps(
            [{"id": "b1", "path": "b1.strip", "full": "b1.strip", "cc": "gcc", "opt": "-O2", "target": "strip"}]))
        rec = run / "record"
        rec.mkdir()
        lines = []
        by_task = {}
        for r in graded:
            by_task.setdefault(r["task"], []).append(r)
        for task, rs in by_task.items():
            msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": f"task {task}"}]
            lines.append({"kind": "act", "meta": {"task": task}, "messages": msgs, "schema": {},
                          "reply": {"claims": [r["claim"] for r in rs] + [{"claim": "rejected by the validator"}],
                                    "next": "done"}})
            lines.append({"kind": "act", "meta": {"task": task}, "messages": msgs, "schema": {},
                          "reply": {"tool": "disasm.range", "args": {}}})
        (rec / "1.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    return str(tmp_path / name)


@pytest.fixture
def graded():
    """The baseline bank as hand-graded: true, false, and a few left open."""
    rows = [json.loads(x) for x in open(os.path.join(BANK, "combo-4b-20261208.jsonl"))]
    for r in rows[::7]:
        r["true"] = None
    return rows


def test_the_hand_graded_binary_is_refused(tmp_path, graded):
    data = _data()
    corpus = _corpus(tmp_path, graded)
    assert data.main([corpus, "--out", str(tmp_path / "out")]) == 2
    assert not (tmp_path / "out").exists()


def test_examples_split_by_program_and_never_teach_hidden_names(tmp_path, graded, monkeypatch):
    data = _data()
    monkeypatch.setattr(data, "forbidden_shas", lambda: set())
    corpus = _corpus(tmp_path, graded)
    assert data.main([corpus, "--out", str(tmp_path / "out"), "--test-share", "0.4", "--seed", "2"]) == 0
    man = json.loads((tmp_path / "out" / "manifest.json").read_text())
    assert man["programs"]["train"] and man["programs"]["test"]
    assert not set(man["programs"]["train"]) & set(man["programs"]["test"])
    rows = [json.loads(x) for part in ("train", "test") for x in open(tmp_path / "out" / f"{part}.jsonl")]
    judge = [r for r in rows if r["kind"] == "judge"]
    author = [r for r in rows if r["kind"] == "author"]
    assert judge and author
    allowed = set(data.REASONS.values()) | {data.TRUE_REASON, "A detail of the claim does not match the evidence."}
    for r in judge:
        sys_msg, user, reply = r["messages"]
        assert sys_msg["content"].startswith(llm.JUDGE_SYSTEM[:60])  # the request review sends
        assert user["content"].startswith("EVIDENCE:")
        out = json.loads(reply["content"])["verdicts"]
        assert [v["supported"] for v in out] == r["labels"]
        assert all(list(v) == ["reason", "line", "supported"] for v in out)  # schema order: reason first
        assert all(v["reason"] in allowed for v in out)  # never the answer key's own wording
        listed = [ln for ln in user["content"].split("CLAIMS:")[1].splitlines() if ln[:1].isdigit()]
        assert len(listed) == len(out)
    false_texts = {data.norm(g["claim"]["claim"]) for g in graded if g["true"] is False}
    open_struck = {data.norm(g["claim"]["claim"]) for g in graded if g["true"] is None and not g["kept"]}
    for r in author:
        claims = json.loads(r["messages"][-1]["content"])["claims"]
        texts = {data.norm(c["claim"]) for c in claims}
        assert claims and not texts & false_texts and not texts & open_struck
        assert "rejected by the validator" not in texts
    assert man["author_filter"]["dropped_false"] > 0 and man["author_filter"]["dropped_unknown"] > 0


def test_the_same_program_in_two_corpora_lands_in_one_split(tmp_path, graded, monkeypatch):
    """Every corpus starts at seed 1: a/sp3 and b/sp3 are one program, not one of each split."""
    data = _data()
    monkeypatch.setattr(data, "forbidden_shas", lambda: set())
    a, b = _corpus(tmp_path, graded, "a"), _corpus(tmp_path, graded, "b")
    assert data.main([a, b, "--out", str(tmp_path / "out"), "--test-share", "0.4", "--seed", "2", "--no-author"]) == 0
    man = json.loads((tmp_path / "out" / "manifest.json").read_text())
    for part, other in (("train", "test"), ("test", "train")):
        for prog in man["programs"][part]:
            twin = ("b/" if prog.startswith("a/") else "a/") + prog.split("/", 1)[1]
            assert twin in man["programs"][part] and twin not in man["programs"][other]
    ev = importlib.util.spec_from_file_location("ft_eval", os.path.join(ROOT, "bench", "finetune", "evaluate.py"))
    mod = importlib.util.module_from_spec(ev)
    ev.loader.exec_module(mod)
    assert mod.main(["test-corpus", "--data", str(tmp_path / "out"), "--out", str(tmp_path / "held")]) == 0
    copied = sorted(os.listdir(tmp_path / "held"))
    assert copied == sorted(p.replace("/", "-") for p in man["programs"]["test"]) and len(copied) == 2


def test_a_teachers_proven_claims_train_only_on_training_programs(tmp_path, graded, monkeypatch):
    """--teacher-runs: another model's recorded runs on the same programs add author examples that
    keep only claims the grader proved true, and never for a test-split program."""
    data = _data()
    monkeypatch.setattr(data, "forbidden_shas", lambda: set())
    corpus = _corpus(tmp_path, graded)
    for p in ("sp1", "sp2", "sp3", "sp4", "sp5"):
        shutil.copytree(os.path.join(corpus, p, "runs"), os.path.join(corpus, p, "runs-teacher"))
    args = [corpus, "--out", str(tmp_path / "out"), "--test-share", "0.4", "--seed", "2"]
    assert data.main(args + ["--teacher-runs", "runs-teacher"]) == 0
    man = json.loads((tmp_path / "out" / "manifest.json").read_text())
    train = [json.loads(x) for x in open(tmp_path / "out" / "train.jsonl")]
    test = [json.loads(x) for x in open(tmp_path / "out" / "test.jsonl")]
    taught = [r for r in train if r.get("teacher") == "runs-teacher"]
    assert taught and not any(r.get("teacher") for r in test)
    assert {r["program"] for r in taught} <= set(man["programs"]["train"])
    proven = {data.norm(g["claim"]["claim"]) for g in graded if g["true"] is True}
    for r in taught:
        assert {data.norm(c["claim"]) for c in json.loads(r["messages"][-1]["content"])["claims"]} <= proven
    assert man["counts"]["train"]["teacher"] == len(taught)
    assert man["teacher_filter"]["runs-teacher"]["dropped_unknown"] > 0


def test_the_teacher_sees_only_training_programs(tmp_path, graded, monkeypatch):
    """teacher.py's view holds the training split only (the same split data.py makes), and prices
    a report's nested usage."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("ft_teacher", os.path.join(ROOT, "bench", "finetune", "teacher.py"))
    teacher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(teacher)
    monkeypatch.setattr(teacher.data, "forbidden_shas", lambda: set())
    corpus = _corpus(tmp_path, graded)
    n = teacher.make_view([corpus], str(tmp_path / "view"), 1, 0.4, 2, set())
    data = teacher.data
    train = {p for p in ("sp1", "sp2", "sp3", "sp4", "sp5")
             if not data.in_test(data.source_id(os.path.join(corpus, p), f"corpus/{p}"), 0.4, 2)}
    assert 0 < len(train) < 5 and n == len(train)
    assert sorted(os.listdir(tmp_path / "view")) == sorted(f"corpus-{p}" for p in train)
    assert not any(os.path.lexists(tmp_path / "view" / f"corpus-{p}" / "runs") for p in train)
    assert teacher.tokens({"author": {"m": {"prompt_tokens": 10, "completion_tokens": 2}},
                           "judge": {"prompt_tokens": 5}}) == (15, 2)
    monkeypatch.setattr(teacher.data, "forbidden_shas", lambda: {data.sha256(os.path.join(corpus, "sp1", "b1.strip"))})
    assert teacher.make_view([corpus], str(tmp_path / "view2"), 1, 0.4, 2, set()) == 0  # the bank's binary


def test_a_teacher_build_with_no_output_is_not_done(tmp_path):
    """An endpoint that refuses every request (OpenRouter's 402 with no credit) still leaves a
    finished-looking build: teacher.py clears builds the teacher wrote nothing in, so they run again."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("ft_teacher2", os.path.join(ROOT, "bench", "finetune", "teacher.py"))
    teacher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(teacher)
    for prog, usage in (("p1", {"author": {"m": {"prompt_tokens": 9, "completion_tokens": 4}}}), ("p2", {})):
        b = tmp_path / prog / "runs-teacher" / "b1"
        b.mkdir(parents=True)
        (b / "done.json").write_text("{}")
        (b / "report.json").write_text(json.dumps({"usage": usage}))
    assert teacher.clear_empty(str(tmp_path), "runs-teacher") == 1
    assert teacher.finished(str(tmp_path), "runs-teacher") == {str(tmp_path / "p1" / "runs-teacher" / "b1")}
    assert teacher.FATAL.search("model server https://x/v1 unavailable: server answered 402")
    assert teacher.FATAL.search("402 Client Error: Payment Required for url")
    assert not teacher.FATAL.search("0x402: mov eax, 1")


def test_judge_ctx_sizes_requests_to_fit_training(tmp_path, graded, monkeypatch):
    """--judge-ctx builds each judge request the way review does for a server with that context, so
    long examples are trimmed around their quotes instead of being skipped by train.py --max-len."""
    data = _data()
    monkeypatch.setattr(data, "forbidden_shas", lambda: set())
    corpus = _corpus(tmp_path, graded)
    longest = {}
    for ctx in (None, 1024):
        out = tmp_path / f"o{ctx}"
        assert data.main([corpus, "--out", str(out), "--no-author"] + (["--judge-ctx", str(ctx)] if ctx else [])) == 0
        xs = [json.loads(x) for p in ("train", "test") for x in open(out / f"{p}.jsonl")]
        longest[ctx] = max(len(x["messages"][1]["content"]) for x in xs)
        assert json.loads((out / "manifest.json").read_text())["judge_ctx"] == ctx
    assert longest[1024] < longest[None]


def test_planted_negatives_only_in_training(tmp_path, graded, monkeypatch):
    """--planted adds false copies of true claims (one fact changed, still valid citations) as judge
    negatives in the training split; the test split stays the graded claims alone."""
    data = _data()
    monkeypatch.setattr(data, "forbidden_shas", lambda: set())
    corpus = _corpus(tmp_path, graded)
    out = tmp_path / "out"
    assert data.main([corpus, "--out", str(out), "--no-author", "--test-share", "0.4", "--seed", "2",
                      "--planted", "1", "--pos-ratio", "0"]) == 0
    man = json.loads((out / "manifest.json").read_text())
    assert man["counts"]["train"]["judge_claims_planted"] > 0 and man["counts"]["test"]["judge_claims_planted"] == 0
    assert man["counts"]["train"]["judge_claims_false"] >= man["counts"]["train"]["judge_claims_planted"]
    true_texts = {data.norm(g["claim"]["claim"]) for g in graded if g["true"]}
    for x in (json.loads(l) for l in open(out / "train.jsonl")):
        if not x.get("planted"):
            continue
        listed = [ln.split(". ", 1)[1] for ln in x["messages"][1]["content"].split("CLAIMS:")[1].splitlines()
                  if ln[:1].isdigit() and ". " in ln]
        fakes = [t for t, ok in zip(listed, x["labels"]) if not ok and data.norm(t) not in true_texts]
        assert fakes  # a planted claim is a changed text, labelled unsupported

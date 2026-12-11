"""Our own fine-tuning stays local: no weights, adapters, training data or logs are ever tracked.

maid ships the tools to fine-tune a model (docs/FINETUNE.md); what those tools made on our machines
(adapters, merged or GGUF weights, data.py folders, training logs) never goes to git or a release.
.gitignore keeps them out of `git add`; this test catches a forced add or a renamed file.
"""

import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

WEIGHT_SUFFIXES = {".safetensors", ".gguf", ".ckpt", ".pt", ".pth", ".onnx", ".npz", ".h5"}
NAMES = {"adapter_config.json", "train.jsonl", "test.jsonl", "train_log.jsonl", "trainer_state.json",
         "optimizer.pt", "sources.local.json"}
DIRS = re.compile(r"(^|/)(ft-data|ft-run|ft-gguf|ft-eval|ft\d+b-[^/]*|train-own)/")
MAX_BYTES = 5 << 20   # the largest file maid tracks is a 1.4 MB graded bank


def tracked() -> list[str]:
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        skip = {".git", ".venv", "__pycache__", ".pytest_cache", "maid-out", "build"}
        return [str(p.relative_to(ROOT)) for p in ROOT.rglob("*")
                if p.is_file() and not skip & set(p.relative_to(ROOT).parts)]
    return [p for p in out.stdout.decode().split("\0") if p]


def is_chat(path: Path) -> bool:
    """A data.py example: a JSON object with a `messages` list of role/content chats."""
    try:
        with path.open(encoding="utf-8") as f:
            line = f.readline()
        row = json.loads(line)
    except (OSError, ValueError, UnicodeDecodeError):
        return False
    msgs = row.get("messages") if isinstance(row, dict) else None
    return isinstance(msgs, list) and bool(msgs) and all(isinstance(m, dict) and "role" in m for m in msgs)


def offenders(paths: list[str]) -> list[str]:
    bad = []
    for rel in paths:
        p = ROOT / rel
        name = Path(rel).name
        why = None
        if Path(rel).suffix.lower() in WEIGHT_SUFFIXES or name.startswith("adapter_model."):
            why = "model weights"
        elif name in NAMES or DIRS.search(rel):
            why = "fine-tuning output"
        elif p.is_file() and p.stat().st_size > MAX_BYTES:
            why = f"{p.stat().st_size >> 20} MiB"
        elif rel.endswith((".jsonl", ".json")) and p.is_file() and is_chat(p):
            why = "training chats"
        if why:
            bad.append(f"{rel} ({why})")
    return bad


def test_no_training_files_are_tracked():
    bad = offenders(tracked())
    assert not bad, "fine-tuning output is tracked; it must stay local:\n  " + "\n  ".join(bad)


def test_the_guard_catches_each_kind(tmp_path, monkeypatch):
    monkeypatch.setattr(__import__(__name__), "ROOT", tmp_path)
    files = {"run/adapter/adapter_model.safetensors": "x", "w/qwen-maid-Q4_K_M.gguf": "x",
             "ft-data/manifest.json": "{}", "data/examples.jsonl":
             json.dumps({"messages": [{"role": "user", "content": "q"}, {"role": "assistant", "content": "a"}]}),
             "bench/accuracy/bank.jsonl": json.dumps({"claim": "c", "verdict": "true"}),
             "docs/notes.md": "fine"}
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    bad = offenders(list(files))
    assert len(bad) == 4 and not any(b.startswith(("bench/", "docs/")) for b in bad), bad

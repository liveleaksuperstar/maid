"""Memory safety is a project requirement: our code is Python, and every dependency that touches
untrusted bytes is pure Python or Rust. These checks stop a C parser or raw-memory API sneaking in."""

import ast
import pathlib
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "maid"
ALLOWED_DEPS = {"pyelftools", "pefile", "iced-x86", "requests"}  # pure Python, or Rust (iced-x86)
FORBIDDEN_IMPORTS = {"ctypes", "cffi", "capstone", "lief", "r2pipe", "rzpipe", "mmap", "pickle", "marshal"}


def test_no_unsafe_imports():
    for f in SRC.rglob("*.py"):
        tree = ast.parse(f.read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module.split(".")[0]]
            bad = set(names) & FORBIDDEN_IMPORTS
            assert not bad, f"{f.name} imports {bad}"


# serve.py starts the user's own llama-server (an argv list, never a shell) and never sees the
# binary under analysis; procs.py starts only `python -m maid worker` (R5). Nothing else in maid
# may start a process.
LAUNCHERS = {"serve.py", "procs.py"}


def test_no_eval_exec_or_subprocess():
    for f in SRC.rglob("*.py"):
        tree = ast.parse(f.read_text())
        if f.name in LAUNCHERS:
            assert "shell=True" not in f.read_text() and "os.system" not in f.read_text()
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec"}, f"{f.name} calls {node.func.id}"
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                mod = node.module if isinstance(node, ast.ImportFrom) else node.names[0].name
                assert mod not in {"subprocess", "os.system"}, f"{f.name} imports {mod}"


def test_dependencies_are_memory_safe():
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    names = {d.split(">")[0].split("=")[0].split("<")[0].strip().lower() for d in deps}
    assert names <= ALLOWED_DEPS, names - ALLOWED_DEPS


def test_procs_starts_only_maid_workers():
    import sys

    import pytest

    from maid import procs
    for argv in (["/bin/sh", "-c", "true"], [sys.executable, "-c", "print(1)"], [sys.executable, "-m", "maid", "run"]):
        with pytest.raises(ValueError):
            procs.start(argv)

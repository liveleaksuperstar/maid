"""Go runtime and standard-library functions: named, grouped into library tasks, kept out of traits."""
import os
import shutil
import subprocess

import pytest

from maid import golib

GO = shutil.which("go")


def test_names():
    lib = ["runtime.mallocgc", "internal/chacha8rand.block", "encoding/base64.(*Encoding).Decode",
           "internal/abi.(*Type).Len", "type:.eq.main.Config", "go:buildid", "slices.Sort[go.shape.int]",
           "vendor/golang.org/x/crypto/chacha20.(*Cipher).XORKeyStream", "golang.org/x/sys/windows.LoadDLL",
           "sync.(*Once).doSlow", "runtime.gcenable.gowrap1"]
    own = ["main.main", "main.decryptC2", "main.(*Bot).Run.func1", "github.com/evil/loader/c2.Fetch",
           "sub_401000", "", "net/stealer.Run"]
    for n in lib:
        assert golib.is_library(n), n
    for n in own:
        assert not golib.is_library(n, own=("net/stealer",)), n
    assert golib.is_library("memeqbody", bare=True) and not golib.is_library("memeqbody")
    assert golib.package("internal/abi.(*Type).Len") == "internal/abi"
    assert golib.package("github.com/a/b.c.F") == "github.com/a/b"
    blob = b"\x00garbage path\tx/cmd/loader\nmod\tx\t(devel)\t\nbuild\t-compiler=gc\n"
    assert golib.module_paths(blob) == ("x", "x/cmd/loader")
    assert golib.module_paths(b"nothing here") == ()


@pytest.mark.skipif(GO is None, reason="go toolchain not available")
@pytest.mark.parametrize("goos", ["linux", "windows"])
def test_stripped_go_binary_spends_tasks_on_its_own_code(tmp_path, goos):
    """A stripped Go program of ~1,800 functions: the runtime and standard library become a few
    library tasks, and the program's own functions keep a function task each."""
    import sys
    sys.path.insert(0, os.path.dirname(__file__))
    from test_e2e import run

    (tmp_path / "go.mod").write_text("module example.com/loader\ngo 1.21\n")
    (tmp_path / "main.go").write_text('''package main

import (
	"encoding/base64"
	"fmt"
	"os"
)

//go:noinline
func decode(s string) []byte {
	b, _ := base64.StdEncoding.DecodeString(s)
	for i := range b {
		b[i] ^= 0x5a
	}
	return b
}

func main() { fmt.Println(string(decode(os.Args[0]))) }
''')
    exe = str(tmp_path / ("loader.exe" if goos == "windows" else "loader"))
    env = dict(os.environ, GOOS=goos, GOARCH="amd64", CGO_ENABLED="0", GOFLAGS="-mod=mod",
               GOCACHE=str(tmp_path / "cache"), GOPATH=str(tmp_path / "gopath"))
    subprocess.run([GO, "build", "-ldflags=-s -w", "-o", exe, "."], cwd=tmp_path, env=env, check=True)
    b, c, res = run(exe, tmp_path, timeout=300)
    assert res.status == "complete", res
    assert b.go_functions > 1000 and len(b.go_library) > 0.9 * b.go_functions
    assert "example.com/loader" in b.go_modules
    funcs = [t["payload"]["name"] for t in c.board.tasks(kind="func")]
    assert "main.decode" in funcs and "main.main" in funcs
    assert len(funcs) < 20, funcs  # was one task per runtime function: ~2,200
    lib = c.board.tasks(kind="library")
    assert lib and all(t["state"] == "done" for t in lib)
    assert res.coverage.functions_done == res.coverage.functions_total
    claims = [r[0] for r in c.con.execute(
        "SELECT json_extract(m.body, '$.claim.claim') FROM thread m JOIN tasks t ON t.id = m.task_id "
        "WHERE m.kind = 'claim' AND t.kind = 'library'")]
    assert any("Go runtime and standard-library code" in x and "`runtime`" in x for x in claims)
    assert any("main.decode" in x or "main.main" in x for x in claims)  # who calls into the library

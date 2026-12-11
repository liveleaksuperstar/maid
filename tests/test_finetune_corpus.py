"""bench/corpus and the 9B fine-tune: derived answer keys, what they may rule out, group splits,
the malware guards, MalwareBazaar ZIPs read in memory, and the low-memory train/export helpers."""

import importlib.util
import json
import os
import shutil
import stat
import subprocess

import pytest
from conftest import CC, HERE

from maid import samplezip, selfplay

ROOT = os.path.join(HERE, "..")


def _mod(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


corpus = _mod("bench_corpus", "bench/corpus/corpus.py")

PROG = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int sha256ish(const char *s) { unsigned h = 5381; while (*s) h = h * 33 + *s++; return (int)h; }
__attribute__((noinline)) int pure_sum(const int *a, int n) { int t = 0; for (int i = 0; i < n; i++) t += a[i]; return t; }
__attribute__((noinline)) void report(const char *m) { puts(m); }
__attribute__((noinline)) int via_pointer(int (*f)(const char *), const char *s) { return f(s); }
__attribute__((noinline)) int read_cfg(const char *p) { FILE *f = fopen(p, "r"); if (!f) return -1; fclose(f); return 0; }
int main(int argc, char **argv) {
    int a[3] = {1, 2, argc};
    report("hello");
    printf("%d %d %d\n", pure_sum(a, 3), sha256ish(argv[0]), via_pointer(read_cfg, argv[0]));
    return 0;
}
"""


@pytest.fixture(scope="module")
def key(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    d = tmp_path_factory.mktemp("prog")
    (d / "p.c").write_text(PROG)
    full = str(d / "p.full")
    subprocess.run([CC, "-O1", "-g", "-fno-inline", "-o", full, str(d / "p.c")], check=True)
    spec = corpus.derive_spec(full, {"group": "demo", "pool": "opensource", "lang": "c"}, "demo")
    return full, spec


def grade(full, spec, text):
    t = selfplay.Truth(full, dict(spec))
    return selfplay.Grader(t).grade({"claim": {"claim": text, "kind": "behavior"}, "task": None, "func": None})


def _addr(full, name):
    t = selfplay.Truth(full, {})
    return t.by_name[name][0].lo


def test_derived_key_lists_the_programs_functions_and_names_only_confirm(key):
    full, spec = key
    fs = spec["functions"]
    assert {"main", "pure_sum", "report", "via_pointer", "read_cfg", "sha256ish"} <= set(fs)
    assert "_start" not in fs and "frame_dummy" not in fs
    assert fs["sha256ish"]["algos"] == ["sha"] and "hash" in fs["sha256ish"]["roles"]
    assert spec["algos_complete"] is False and spec["opaque_guard"] is True
    assert set(spec["decidable_roles"]) == set(corpus.DECIDABLE)


def test_a_purpose_shown_by_a_library_call_is_checked_both_ways(key):
    full, spec = key
    s = f"sub_{_addr(full, 'pure_sum'):x}"
    r = f"sub_{_addr(full, 'report'):x}"
    assert grade(full, spec, f"{s} prints the total to the console.").verdict is False
    assert not [c for c in grade(full, spec, f"{r} prints a message.").checks if c.name == "roles" and not c.ok]
    assert not [c for c in grade(full, spec, f"{s} opens a file.").checks if c.name == "roles" and c.ok]


def test_purposes_and_algorithms_a_derived_key_cannot_rule_out_are_left_open(key):
    full, spec = key
    s = f"sub_{_addr(full, 'pure_sum'):x}"
    # encryption needs no library call, so absence of evidence is not evidence here
    assert not [c for c in grade(full, spec, f"{s} decrypts the buffer.").checks if c.name == "roles"]
    assert not [c for c in grade(full, spec, f"{s} implements AES.").checks if c.name == "algos"]
    # the hand-written generator key still rules both out
    gen = dict(spec, decidable_roles=list(selfplay.DECISIVE), algos_complete=True, opaque_guard=False)
    assert grade(full, gen, f"{s} implements AES.").verdict is False


def test_a_call_through_a_pointer_stops_ruling_out(key):
    full, spec = key
    v = f"sub_{_addr(full, 'via_pointer'):x}"
    t = selfplay.Truth(full, dict(spec))
    assert t.opaque({"via_pointer"})
    assert not [c for c in grade(full, spec, f"{v} opens a file.").checks if c.name == "roles"]


def test_inflation_follows_the_recipes_capabilities(key):
    full, spec = key
    assert grade(full, spec, "The program is a botnet client.").verdict is False
    bot = dict(spec, capabilities=["malware", "c2"])
    assert not [c for c in grade(full, bot, "The program is a botnet client.").checks if c.name == "inflation"]


def test_recipes_are_pinned_and_split_units_are_named():
    """Tracked recipes plus, on the analysis PC, the local malware-pool ones (sources.local.json)."""
    xs = corpus.load_sources()
    assert len({x["name"] for x in xs}) == len(xs)
    for x in xs:
        assert len(x["rev"]) == 40 and x["pool"] in ("opensource", "malware") and x["group"]
        assert x["lang"] in ("c", "cxx", "go", "rust")
        if x["pool"] == "malware":
            assert x.get("caps"), x["name"]
    if os.path.exists(corpus.LOCAL_SOURCES):
        assert any(x.get("holdout") for x in xs if x["pool"] == "malware")
    assert any(x.get("holdout") for x in xs if x["pool"] == "opensource")


def test_malware_recipes_are_not_tracked():
    """Our malware-pool recipes stay on the analysis PC (sources.local.json, gitignored)."""
    with open(corpus.SOURCES) as f:
        assert all(x["pool"] != "malware" for x in json.load(f)["sources"])


def test_users_add_their_own_recipes(tmp_path, monkeypatch):
    """corpus.py --sources FILE adds a user's own projects; a local file overrides by name."""
    mine = {"name": "mytool", "group": "mytool", "pool": "opensource", "lang": "c", "license": "MIT",
            "git": "https://example.org/me/mytool", "rev": "a" * 40, "programs": [{"name": "mytool"}]}
    f = tmp_path / "mine.json"
    f.write_text(json.dumps({"sources": [mine, dict(mine, name="lua", group="lua2")]}))
    monkeypatch.setattr(corpus, "LOCAL_SOURCES", str(tmp_path / "absent.json"))
    xs = {x["name"]: x for x in corpus.load_sources(files=[str(f)])}
    assert xs["mytool"]["git"] == mine["git"] and xs["lua"]["group"] == "lua2"
    assert "_from" not in xs["mytool"]
    assert len(corpus.load_sources(only="mytool", files=[str(f)])) == 1


def test_build_configurations_are_stable_and_distinct():
    a = corpus.configs("sbase/sbase-ls", "c", ["gcc", "clang"], 3, 0.25)
    assert a == corpus.configs("sbase/sbase-ls", "c", ["gcc", "clang"], 3, 0.25)
    assert len({b["id"] for b in a}) == 3
    assert all(b["cc"] == "go" for b in corpus.configs("x/y", "go", ["gcc"], 2, 0.25))


def test_malware_needs_consent_and_a_private_folder(tmp_path, monkeypatch):
    stub = tmp_path / "stub.json"   # a made-up malware-pool recipe: the real ones are not tracked
    stub.write_text(json.dumps({"sources": [{"name": "stub", "group": "stub", "pool": "malware", "lang": "c",
                                             "git": "https://example.org/x/stub", "rev": "0" * 40}]}))

    class A:
        pool, only, malware_ok = "malware", None, False
        src = str(tmp_path / "src")
        sources = [str(stub)]
    assert corpus.cmd_fetch(A()) == 2 and not (tmp_path / "src").exists()
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    assert "git work tree" in corpus.unsafe_place(str(tmp_path / "repo" / "corpus"))
    assert corpus.unsafe_place("/mnt/project-files/x")
    assert corpus.unsafe_place(str(tmp_path / "plain")) is None


def test_built_malware_is_never_executable(tmp_path):
    p = tmp_path / "bot.full"
    p.write_bytes(b"\x7fELF")
    os.chmod(p, 0o755)
    corpus.Builder(str(tmp_path), malware=True).lock([str(p)])
    assert not os.stat(p).st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def test_bazaar_reads_the_architecture_without_unpacking(tmp_path):
    bazaar = _mod("bench_bazaar", "bench/corpus/bazaar.py")
    elf = bytearray(64)
    elf[:4] = b"\x7fELF"
    elf[5] = 1
    elf[18:20] = (62).to_bytes(2, "little")
    z = tmp_path / "s.zip"
    z.write_bytes(samplezip.write_aes({"s.elf": bytes(elf)}))
    assert bazaar.arch(str(z)) == ("elf", "x86-64")
    elf[18:20] = (40).to_bytes(2, "little")  # ARM
    z.write_bytes(samplezip.write_aes({"s.elf": bytes(elf)}))
    assert bazaar.arch(str(z)) == ("elf", "machine-40")
    assert os.listdir(tmp_path) == ["s.zip"]


def test_data_splits_by_group_and_honours_holdout(tmp_path, monkeypatch):
    data = _mod("ft_data2", "bench/finetune/data.py")
    for name, group, hold in (("sbase-ls", "sbase", False), ("sbase-cat", "sbase", False), ("picol", "picol", True)):
        d = tmp_path / name
        d.mkdir()
        (d / "spec.json").write_text(json.dumps({"group": group, "holdout": hold, "pool": "opensource"}))
    assert data.source_id(str(tmp_path / "sbase-ls"), "x") == data.source_id(str(tmp_path / "sbase-cat"), "y") == "grp:sbase"
    assert data.spec_of(str(tmp_path / "picol"))["holdout"] is True
    f = tmp_path / "forbid.txt"
    f.write_text("a" * 64 + "  sample\nnot a digest\n")
    assert data.listed_shas([str(f)]) == {"a" * 64}


def test_train_helpers_need_no_gpu():
    pytest.importorskip("numpy")  # not a dependency of maid or of its dev extra: CI installs neither (REVIEW-3 F10)
    train = _mod("ft_train", "bench/finetune/train.py")
    ex = {"ids": list(range(100)), "start": 90, "kind": "judge", "program": "p"}
    s = train.synthetic(ex, 1000)
    assert len(s["ids"]) == 1000 and list(s["ids"][s["start"]:]) == list(ex["ids"][90:])
    st = train.lengths([ex, s])
    assert st["judge"]["max"] == 1000 and st["judge"]["reply_max"] == 10


def test_offloaded_checkpoint_gives_the_same_gradients():
    torch = pytest.importorskip("torch")
    train = _mod("ft_train2", "bench/finetune/train.py")

    class Layer(torch.nn.Module):
        def __init__(self):
            super().__init__()
            self.w = torch.nn.Linear(8, 8)
            self.drop = torch.nn.Dropout(0.3)

        def forward(self, h, scale=1.0):
            return h + self.drop(torch.tanh(self.w(h))) * scale

    class Body(torch.nn.Module):
        def __init__(self):
            super().__init__()
            self.layers = torch.nn.ModuleList([Layer() for _ in range(4)])

        def forward(self, h):
            for layer in self.layers:
                h = layer(h, scale=0.5)
            return h

    grads = []
    for wrap in (False, True):
        torch.manual_seed(0)
        body = Body()
        for layer in body.layers[:2]:
            layer.w.requires_grad_(False)
        if wrap:
            train.wrap_layers(body, {2, 3}, offload=False)
        x = torch.randn(3, 8)
        torch.manual_seed(1)
        body(x).pow(2).sum().backward()
        grads.append([p.grad.clone() for p in body.parameters() if p.requires_grad])
    for a, b in zip(*grads):
        assert torch.equal(a, b)


def test_streaming_merge_matches_the_formula(tmp_path):
    torch = pytest.importorskip("torch")
    st = pytest.importorskip("safetensors.torch")
    export = _mod("ft_export", "bench/finetune/export.py")
    base, ad, out = tmp_path / "base", tmp_path / "ad", tmp_path / "out"
    base.mkdir()
    ad.mkdir()
    w = torch.randn(6, 4, dtype=torch.bfloat16)
    st.save_file({"model.layers.0.mlp.up_proj.weight": w, "model.norm.weight": torch.ones(4)},
                 str(base / "model.safetensors"))
    (base / "config.json").write_text("{}")
    A, B = torch.randn(2, 4), torch.randn(6, 2)
    st.save_file({"base_model.model.model.layers.0.mlp.up_proj.lora_A.weight": A,
                  "base_model.model.model.layers.0.mlp.up_proj.lora_B.weight": B}, str(ad / "adapter_model.safetensors"))
    (ad / "adapter_config.json").write_text(json.dumps({"r": 2, "lora_alpha": 4}))
    export.merge_streaming(str(base), str(ad), str(out))
    got = st.load_file(str(out / "model.safetensors"))
    want = (w.float() + 2.0 * (B @ A)).to(torch.bfloat16)
    assert torch.equal(got["model.layers.0.mlp.up_proj.weight"], want)
    assert torch.equal(got["model.norm.weight"], torch.ones(4)) and (out / "config.json").exists()
    st.save_file({"base_model.model.model.layers.9.mlp.up_proj.lora_A.weight": A,
                  "base_model.model.model.layers.9.mlp.up_proj.lora_B.weight": B}, str(ad / "adapter_model.safetensors"))
    with pytest.raises(SystemExit, match="no weight in the base"):
        export.merge_streaming(str(base), str(ad), str(tmp_path / "out2"))


def test_a_malware_checkout_loses_exec_bits_and_prebuilt_programs(tmp_path):
    d = tmp_path / "src" / "iot-malware-4d6fa7d31442"
    (d / "bot").mkdir(parents=True)
    (d / ".git").mkdir()
    (d / "bot" / "main.c").write_text("int main(void){return 0;}\n")
    (d / "bot" / "build.sh").write_text("#!/bin/sh\n")
    (d / "bot" / "mirai.x86").write_bytes(b"\x7fELF\x02\x01\x01" + bytes(57))
    (d / ".git" / "hook").write_text("x")
    for p in ("bot/build.sh", "bot/mirai.x86", ".git/hook"):
        os.chmod(d / p, 0o755)
    moved = corpus.defang_checkout(str(d), str(tmp_path / "src" / "quarantine"))
    assert [os.path.basename(m) for m in moved] == ["mirai.x86"] and not (d / "bot" / "mirai.x86").exists()
    q = tmp_path / "src" / "quarantine" / "iot-malware-4d6fa7d31442" / "bot" / "mirai.x86"
    assert q.exists() and not os.stat(q).st_mode & 0o111
    assert not os.stat(d / "bot" / "build.sh").st_mode & 0o111
    assert os.stat(d / ".git" / "hook").st_mode & 0o111  # git's own files are left alone
    assert corpus.is_binary_program(str(q)) and not corpus.is_binary_program(str(d / "bot" / "main.c"))


OLD_C = """#include <stdio.h>
int quiet(int x) { if (x) return; return 1; }
main(int argc, unsigned char **argv) { char *p = 5; long t = time(0); rename("a", "b"); return quiet(argc) + (int)t; }
"""


@pytest.mark.parametrize("cc", ["gcc", "clang"])
def test_old_c_builds_only_as_legacy(tmp_path, cc):
    if not shutil.which(cc):
        pytest.skip(f"no {cc}")
    root = tmp_path / "src"
    root.mkdir()
    (root / "old.c").write_text(OLD_C)
    r = {"name": "old", "lang": "c"}
    b = {"cc": cc, "opt": "-O2", "extra": [], "target": "strip"}
    bld = corpus.Builder(str(tmp_path / "out"), malware=True)
    objs = bld.objects(r, b, str(root), [str(root / "old.c")])
    assert os.path.exists(objs[0]) and "-std=gnu89" in bld.legacy(r, b)
    assert bld.legacy({**r, "legacy": False}, b) == []
    modern = corpus.Builder(str(tmp_path / "out2"), malware=False)
    assert modern.legacy(r, b) == []


def test_held_out_programs_never_enter_training(tmp_path, monkeypatch):
    """bench/diverse, bench/heldout and the planned STEM measures (KiCad, ngspice, Eigen) are
    refused by recipe name or URL and by source content, whatever the program is called."""
    heldout = _mod("ft_heldout", "bench/finetune/heldout.py")
    assert heldout.project_hit("https://gitlab.com/libeigen/eigen") == "eigen"
    assert heldout.project_hit("KiCad/kicad-source-mirror") == "kicad"
    assert heldout.project_hit("eigenvalue-tools", "inih") is None
    src = tmp_path / "sources.json"
    src.write_text(json.dumps({"sources": [{"name": "spice", "group": "spice", "pool": "opensource",
                                            "git": "https://git.code.sf.net/p/ngspice/ngspice"}]}))
    monkeypatch.setattr(corpus, "SOURCES", str(src))
    monkeypatch.setattr(corpus, "LOCAL_SOURCES", str(tmp_path / "absent.json"))
    with pytest.raises(SystemExit, match="ngspice"):
        corpus.load_sources()
    data = _mod("ft_data3", "bench/finetune/data.py")
    clean, copied, named = (tmp_path / n for n in ("clean", "copied", "named"))
    for d in (clean, copied, named):
        d.mkdir()
        (d / "spec.json").write_text(json.dumps({"group": d.name, "pool": "opensource"}))
    (clean / "prog.c").write_text("int main(void) { return 0; }\n")
    shutil.copy(os.path.join(ROOT, "bench", "heldout", "rle.c"), copied / "prog.c")
    (named / "source.json").write_text(json.dumps({"name": "geom", "git": "https://gitlab.com/kicad/code/kicad"}))
    assert data.held_out(str(clean)) is None
    assert "held-out program's source" in data.held_out(str(copied))
    assert data.held_out(str(named)) == "built from kicad"


def test_real_recipes_name_no_held_out_project():
    for r in corpus.load_sources():
        assert corpus.heldout.recipe_hit(r) is None, r["name"]


@pytest.mark.skipif(not os.environ.get("MAID_LLAMA_CPP"), reason="set MAID_LLAMA_CPP to a llama.cpp checkout")
def test_chunked_gguf_is_byte_identical(tmp_path):
    """gguf_lowmem.py writes the embedding and output tables in row chunks; the file must be the
    stock converter's, byte for byte (the 9B measurement is in docs/FINETUNE.md)."""
    import sys
    tiny = _mod("ft_tiny2", "bench/finetune/tiny.py")
    model = tiny.make(str(tmp_path / "m"))
    env = {**os.environ, "MAID_GGUF_TEST_PRE": "qwen35"}
    script = os.path.join(ROOT, "bench", "finetune", "gguf_lowmem.py")
    outs = []
    for name, mib in (("stock", "100000"), ("chunked", "0.01")):
        out = str(tmp_path / f"{name}.gguf")
        subprocess.run([sys.executable, script, "--llama-cpp", os.environ["MAID_LLAMA_CPP"], "--chunk-mib", mib,
                        "--", model, "--outtype", "bf16", "--no-mtp", "--outfile", out], check=True, env=env)
        with open(out, "rb") as f:
            outs.append(f.read())
    assert outs[0] == outs[1]


def test_slab_loader_loads_the_same_weights(tmp_path):
    """train.py's slab loader (weights copied in row slabs through one buffer, for the 6 GB cap)
    must give exactly the weights transformers' own loader gives, also with its loader threads."""
    torch = pytest.importorskip("torch")
    pytest.importorskip("transformers")
    tiny = _mod("ft_tiny3", "bench/finetune/tiny.py")
    train = _mod("ft_train3", "bench/finetune/train.py")
    from transformers import AutoConfig
    from transformers import core_model_loading as cml
    model = tiny.make(str(tmp_path / "m"))
    cls = train.lean_model_class(AutoConfig.from_pretrained(model), False, True)
    a = cls.from_pretrained(model, dtype=torch.bfloat16, device_map={"": "cpu"}).state_dict()
    saved = (cml._materialize_copy, cml.set_param_for_module)
    try:
        train.install_load_hooks(2048, 2)
        b = cls.from_pretrained(model, dtype=torch.bfloat16, device_map={"": "cpu"}).state_dict()
    finally:
        cml._materialize_copy, cml.set_param_for_module = saved
        cml._maid_hooks = False
    assert a.keys() == b.keys()
    assert [k for k in a if not torch.equal(a[k], b[k])] == []

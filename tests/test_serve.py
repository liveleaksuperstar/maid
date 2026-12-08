"""maid serve: refuse a model server that would not fit, cap the one that does."""

from maid.serve import GiB, capped, plan

MEM16 = {"MemTotal": 16 * GiB, "MemAvailable": 10 * GiB}


def model(tmp_path, gib):
    p = tmp_path / "m.gguf"
    with open(p, "wb") as f:
        f.truncate(int(gib * GiB))  # sparse: only the size matters
    return str(p)


def test_gpu_model_fits_and_keeps_the_prompt_cache_small(tmp_path):
    p = plan(model(tmp_path, 5.5), 8082, gpu=True, mem=MEM16, others=[])
    assert p.ok and p.need < 2 * GiB
    assert p.argv[p.argv.index("--cache-ram") + 1] == "512"  # llama-server's default is 8192 MiB
    assert p.argv[p.argv.index("-ngl") + 1] == "99"


def test_cpu_model_counts_its_weights_and_kv(tmp_path):
    p = plan(model(tmp_path, 2.6), 8081, gpu=False, ctx=8192, mem=MEM16, others=[])
    assert p.ok and p.need > 3.5 * GiB and p.cap > p.need


def test_refused_when_it_would_not_leave_headroom(tmp_path):
    p = plan(model(tmp_path, 5.5), 8081, gpu=False, mem={"MemTotal": 16 * GiB, "MemAvailable": 7 * GiB}, others=[])
    assert not p.ok and "headroom" in p.reason


def test_second_model_in_ram_is_refused_by_default(tmp_path):
    m = model(tmp_path, 1.0)
    other = ["llama-server -m a.gguf -ngl 0"]
    assert not plan(m, 8081, gpu=False, mem=MEM16, others=other).ok
    assert plan(m, 8081, gpu=False, mem=MEM16, others=other, allow_second=True).ok
    assert plan(m, 8081, gpu=True, mem=MEM16, others=other).ok  # on the GPU it adds little RAM


def test_capped_runs_in_a_scope_with_no_swap(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda n: "/usr/bin/systemd-run")
    cmd = capped(["llama-server"], 3 * GiB, "maid-llama-8081")
    assert cmd[:4] == ["systemd-run", "--user", "--scope", "--quiet"]
    assert f"MemoryMax={3 * GiB}" in cmd and "MemorySwapMax=0" in cmd and cmd[-1] == "llama-server"
    monkeypatch.setattr("shutil.which", lambda n: None)
    assert capped(["llama-server"], GiB, "x") == ["llama-server"]  # macOS: no systemd, budget only

"""maid serve: refuse a model server that would not fit, cap the one that does."""

from maid.serve import GiB, capped, darwin_meminfo, plan, supervise, vram

MEM16 = {"MemTotal": 16 * GiB, "MemAvailable": 10 * GiB}


def model(tmp_path, gib):
    p = tmp_path / "m.gguf"
    with open(p, "wb") as f:
        f.truncate(int(gib * GiB))  # sparse: only the size matters
    return str(p)


def test_gpu_model_fits_and_keeps_the_prompt_cache_small(tmp_path):
    p = plan(model(tmp_path, 5.5), 8082, gpu=True, mem=MEM16, others=[], platform="linux", gpu_mem=None)
    assert p.ok and p.need < 2 * GiB
    assert p.argv[p.argv.index("--cache-ram") + 1] == "512"  # llama-server's default is 8192 MiB
    assert p.argv[p.argv.index("-ngl") + 1] == "99"


def test_cpu_model_counts_its_weights_and_kv(tmp_path):
    p = plan(model(tmp_path, 2.6), 8081, gpu=False, ctx=8192, mem=MEM16, others=[], platform="linux", gpu_mem=None)
    assert p.ok and p.need > 3.5 * GiB and p.cap > p.need


def test_refused_when_it_would_not_leave_headroom(tmp_path):
    p = plan(model(tmp_path, 5.5), 8081, gpu=False, mem={"MemTotal": 16 * GiB, "MemAvailable": 7 * GiB}, others=[],
             platform="linux")
    assert not p.ok and "headroom" in p.reason


def test_second_model_in_ram_is_refused_by_default(tmp_path):
    m = model(tmp_path, 1.0)
    other = ["llama-server -m a.gguf -ngl 0"]
    assert not plan(m, 8081, gpu=False, mem=MEM16, others=other, platform="linux", gpu_mem=None).ok
    assert plan(m, 8081, gpu=False, mem=MEM16, others=other, allow_second=True, platform="linux").ok
    assert plan(m, 8081, gpu=True, mem=MEM16, others=other, platform="linux", gpu_mem=None).ok  # on the GPU it adds little RAM


def test_capped_runs_in_a_scope_with_no_swap(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda n: "/usr/bin/systemd-run")
    monkeypatch.setattr("maid.serve.user_scopes", lambda: True)
    cmd = capped(["llama-server"], 3 * GiB, "maid-llama-8081")
    assert cmd[:4] == ["systemd-run", "--user", "--scope", "--quiet"]
    assert f"MemoryMax={3 * GiB}" in cmd and "MemorySwapMax=0" in cmd and cmd[-1] == "llama-server"
    monkeypatch.setattr("shutil.which", lambda n: None)
    assert capped(["llama-server"], GiB, "x") == ["llama-server"]  # macOS: no systemd, budget only


def test_no_user_manager_means_supervision(monkeypatch):
    """systemd-run present but no user bus (a container, ssh without lingering): run directly, so
    serve() caps by supervising the process instead of failing to start."""
    monkeypatch.setattr("shutil.which", lambda n: "/usr/bin/systemd-run")
    monkeypatch.setattr("maid.serve.user_scopes", lambda: False)
    assert capped(["llama-server"], GiB, "x") == ["llama-server"]


VM_STAT = """Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               61234.
Pages active:                            301234.
Pages inactive:                          290000.
Pages speculative:                        12000.
Pages throttled:                              0.
Pages wired down:                        150000.
Pages purgeable:                          10000.
"""


def test_darwin_memory_from_vm_stat():
    m = darwin_meminfo(VM_STAT, 16 * GiB)
    assert m["MemTotal"] == 16 * GiB
    # purgeable pages are already counted among the active and inactive ones (Codex on PR 19)
    assert m["MemAvailable"] == (61234 + 290000 + 12000) * 16384


def test_apple_silicon_counts_gpu_weights_as_ram(tmp_path):
    """P1: on an M2 the 9B on Metal needs its weights and KV cache in RAM: about 8 GiB, not 1.5."""
    m = model(tmp_path, 5.5)
    linux = plan(m, 8082, gpu=True, mem=MEM16, others=[], platform="linux", gpu_mem=None)
    mac = plan(m, 8082, gpu=True, mem=MEM16, others=[], platform="darwin")
    assert linux.need < 2 * GiB
    assert 7.5 * GiB < mac.need < 8.5 * GiB
    assert not mac.ok and "headroom" in mac.reason  # 10 GiB available leaves too little on 16 GiB


def test_apple_silicon_second_server_is_in_ram_even_on_gpu(tmp_path):
    m = model(tmp_path, 1.0)
    big = {"MemTotal": 32 * GiB, "MemAvailable": 24 * GiB}
    other = ["/opt/homebrew/bin/llama-server -m a.gguf -ngl 99"]
    assert not plan(m, 8081, gpu=True, mem=big, others=other, platform="darwin").ok
    assert plan(m, 8081, gpu=True, mem=big, others=other, platform="darwin", allow_second=True).ok


def test_vram_is_checked_on_a_discrete_card(tmp_path):
    """P1: RX 7600, 8 GiB: a 9B with a 16K context and a desktop does not fit; a 4B does."""
    card = {"total": 8 * GiB, "used": int(0.6 * GiB)}
    nine = plan(model(tmp_path, 5.5), 8082, gpu=True, mem=MEM16, others=[], platform="linux", gpu_mem=card)
    assert not nine.ok and "VRAM" in nine.reason
    four = tmp_path / "four"
    four.mkdir()
    assert plan(model(four, 2.6), 8082, gpu=True, mem=MEM16, others=[], platform="linux", gpu_mem=card).ok


def test_vram_read_from_amdgpu_sysfs(tmp_path):
    dev = tmp_path / "card1" / "device"
    dev.mkdir(parents=True)
    (dev / "mem_info_vram_total").write_text(str(8 * GiB))
    (dev / "mem_info_vram_used").write_text(str(GiB))
    (tmp_path / "card0" / "device").mkdir(parents=True)  # an integrated card without the files
    assert vram(str(tmp_path)) == {"total": 8 * GiB, "used": GiB}
    assert vram(str(tmp_path / "none")) is None


def test_supervisor_stops_a_server_over_its_cap():
    import subprocess
    import sys

    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    t = supervise(proc, cap=GiB, poll=0.05, measure=lambda pid: 2 * GiB)
    t.join(15)
    assert proc.poll() is not None


def test_template_and_flash_attention_flags_need_no_confirmation():
    """D1.2: the README's `-- --jinja` and MODELS.md's `-fa on` are inside the default plan."""
    from maid.serve import plain_extra
    assert plain_extra(None) and plain_extra(["--jinja"]) and plain_extra(["--jinja", "-fa", "on"])
    assert not plain_extra(["--host", "0.0.0.0"]) and not plain_extra(["--jinja", "--mlock"])
    assert not plain_extra(["-fa"])  # a flag without its value is not one of the known pairs


def gguf_file(path, meta: dict, tensors: list[tuple[str, int]]):
    """A GGUF v3 header with the given metadata (ints, strings, int lists) and tensor table; the
    data area is sparse, so only the sizes are real."""
    import struct

    def s(x):
        b = x.encode()
        return struct.pack("<Q", len(b)) + b

    out = b"GGUF" + struct.pack("<IQQ", 3, len(tensors), len(meta))
    for k, v in meta.items():
        out += s(k)
        if isinstance(v, str):
            out += struct.pack("<I", 8) + s(v)
        elif isinstance(v, list):
            out += struct.pack("<IIQ", 9, 4, len(v)) + b"".join(struct.pack("<I", x) for x in v)
        else:
            out += struct.pack("<II", 4, v)
    off = 0
    for name, n in tensors:
        out += s(name) + struct.pack("<IQ", 1, n) + struct.pack("<IQ", 0, off)
        off += n
    data_start = (len(out) + 31) // 32 * 32
    with open(path, "wb") as f:
        f.write(out)
        f.truncate(data_start + off)
    return str(path)


QWEN35_9B = {"general.architecture": "qwen35", "qwen35.block_count": 32, "qwen35.attention.head_count": 16,
             "qwen35.attention.head_count_kv": 4, "qwen35.attention.key_length": 256,
             "qwen35.attention.value_length": 256, "qwen35.full_attention_interval": 4,
             "tokenizer.ggml.tokens": "skipped"}


def test_hybrid_model_is_sized_from_its_header(tmp_path):
    """Qwen3.5 keeps a KV cache in one layer in four, and llama.cpp leaves the input embeddings in
    RAM when there is a separate output matrix: the 9B measured 5.4 GiB on an 8 GiB card, where
    the file-size estimate (6.7 GiB) refused it beside a desktop using 1.3 GiB."""
    from maid import gguf

    p = gguf_file(tmp_path / "q.gguf", QWEN35_9B, [("token_embd.weight", int(0.53 * GiB)),
                                                 ("output.weight", int(0.78 * GiB)),
                                                 ("blk.0.attn_q.weight", int(3.92 * GiB))])
    meta, sizes = gguf.read(p)
    assert gguf.kv_per_token(meta) == 8 * 4 * 512 * 2  # 8 attention layers, K and V at f16: 32 KiB
    assert abs(gguf.gpu_weights(sizes) - 4.70 * GiB) < 0.01 * GiB
    card = {"total": 8 * GiB, "used": int(1.3 * GiB)}
    ok = plan(p, 8081, gpu=True, mem=MEM16, others=[], platform="linux", gpu_mem=card)
    assert ok.ok, ok.reason
    full = dict(QWEN35_9B)
    del full["qwen35.full_attention_interval"]  # every layer attention: 128 KiB a token, 2 GiB at 16K
    q = gguf_file(tmp_path / "f.gguf", full, [("token_embd.weight", int(0.53 * GiB)),
                                              ("output.weight", int(0.78 * GiB)), ("blk.0.attn_q.weight", int(3.92 * GiB))])
    assert not plan(q, 8081, gpu=True, mem=MEM16, others=[], platform="linux", gpu_mem=card).ok


def test_tied_embeddings_stay_on_the_card_and_bad_headers_fall_back(tmp_path):
    from maid import gguf

    p = gguf_file(tmp_path / "t.gguf", QWEN35_9B, [("token_embd.weight", 100), ("blk.0.w", 900)])
    assert gguf.gpu_weights(gguf.read(p)[1]) == 1000  # no output.weight: the embeddings are the output layer
    bad = tmp_path / "bad.gguf"
    bad.write_bytes(b"GGUF" + b"\xff" * 40)
    assert gguf.read(str(bad)) is None
    assert gguf.read(model(tmp_path, 0.1)) is None  # not a GGUF at all: the size estimate is used


def test_a_huge_layer_count_falls_back_instead_of_allocating(tmp_path):
    """Codex on PR 29: block_count 0xffffffff built a four-billion-entry list before the server's
    memory cap existed."""
    from maid import gguf
    meta = dict(QWEN35_9B, **{"qwen35.block_count": 0xFFFFFFFF})
    assert gguf.kv_per_token(meta) is None
    p = gguf_file(tmp_path / "huge.gguf", meta, [("blk.0.w", 1000)])
    assert plan(p, 8081, gpu=True, mem=MEM16, others=[], platform="linux", gpu_mem=None).ok

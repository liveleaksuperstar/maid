#!/usr/bin/env python3
"""Turn a trained adapter into a GGUF that llama-server (and so maid) can load.

    python bench/finetune/export.py --model ~/models/Qwen3.5-9B --adapter ft-run/adapter --out ft-gguf \\
        --llama-cpp ~/llama.cpp [--llama-quantize /usr/bin/llama-quantize] [--quant Q4_K_M] [--control] \\
        [--name qwen3.5-9b-maid]

Steps: merge the LoRA adapter into the bf16 base (the 4-bit training copy is not used for this, so
nothing is rounded twice), convert the merged checkpoint with llama.cpp's convert_hf_to_gguf.py,
and quantize it with llama-quantize.

The merge streams: each safetensors shard of the base is copied, and every adapted weight in it
is replaced in place by W + (alpha / r) * B @ A, one tensor at a time. No model object is built, so
a 9B (19 GB in bf16) merges in well under 1 GB of RAM (measured: docs/FINETUNE.md). --merge-with
peft loads the whole bf16 model instead (19 GB of RAM for the 9B: not on the PC).

--control converts the untuned base the same way. Compare the tuned model with this control, not
with the GGUF maid uses today: that one was quantized with an importance matrix, so a difference
between them would mix the fine-tune with the quantization.
"""

from __future__ import annotations

import argparse
import glob
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def merge(model: str, adapter: str, out: str) -> str:
    import torch
    from peft import PeftModel
    from transformers import AutoModelForImageTextToText, AutoTokenizer

    base = AutoModelForImageTextToText.from_pretrained(model, dtype=torch.bfloat16, device_map={"": "cpu"})
    merged = PeftModel.from_pretrained(base, adapter).merge_and_unload()
    merged.save_pretrained(out, safe_serialization=True)
    AutoTokenizer.from_pretrained(adapter).save_pretrained(out)
    src = model if os.path.isdir(model) else _snapshot(model)
    for p in glob.glob(os.path.join(src, "*")):  # processor and template files the converter may read
        name = os.path.basename(p)
        if os.path.isfile(p) and not name.endswith((".safetensors", ".bin")) and not os.path.exists(os.path.join(out, name)):
            shutil.copy(p, out)
    return out


def _header(path: str) -> tuple[dict, int]:
    import json
    with open(path, "rb") as f:
        n = int.from_bytes(f.read(8), "little")
        return json.loads(f.read(n)), 8 + n


def merge_streaming(model: str, adapter: str, out: str) -> str:
    """W += scale * B @ A for every adapted Linear, one tensor at a time (see the module doc).

    A merged weight has the same dtype and shape as the base weight, so each shard keeps its exact
    layout: the shard is copied as it is, then each adapted tensor is read, merged in fp32 and
    written back over its own bytes. Peak RAM is one weight in fp32 plus its delta (about 0.4 GiB
    for the 9B's MLP), whatever the shard size."""
    import json

    import torch
    from safetensors import safe_open

    src = model if os.path.isdir(model) else _snapshot(model, weights=True)
    with open(os.path.join(adapter, "adapter_config.json")) as f:
        acfg = json.load(f)
    r, alpha = acfg["r"], acfg["lora_alpha"]
    scale = alpha / (r ** 0.5) if acfg.get("use_rslora") else alpha / r
    if acfg.get("use_dora") or acfg.get("rank_pattern") or acfg.get("alpha_pattern"):
        raise SystemExit("streaming merge handles plain LoRA only; use --merge-with peft")
    lora: dict[str, dict[str, torch.Tensor]] = {}
    with safe_open(os.path.join(adapter, "adapter_model.safetensors"), "pt") as f:
        for k in f.keys():  # noqa: SIM118 - safe_open has no __iter__
            # base_model.model.<module>.lora_A.weight (PEFT may drop the adapter name, or keep .default)
            mod, _, part = k.removeprefix("base_model.model.").rpartition(".lora_")
            lora.setdefault(mod, {})[part.split(".")[0]] = f.get_tensor(k)
    os.makedirs(out, exist_ok=True)
    done = set()
    shards = sorted(glob.glob(os.path.join(src, "*.safetensors")))
    if not shards:
        raise SystemExit(f"no safetensors in {src}")
    dtypes = {"BF16": torch.bfloat16, "F16": torch.float16, "F32": torch.float32}
    for shard in shards:
        dst = os.path.join(out, os.path.basename(shard))
        hdr, base = _header(shard)
        todo = [(k, v) for k, v in hdr.items() if k != "__metadata__" and k.endswith(".weight")
                and k[:-len(".weight")] in lora]
        shutil.copyfile(shard, dst + ".tmp")
        with open(dst + ".tmp", "r+b") as f:
            for k, info in todo:
                mod = k[:-len(".weight")]
                if info["dtype"] not in dtypes:
                    raise SystemExit(f"{k}: dtype {info['dtype']} is not supported by the streaming merge")
                a0, a1 = info["data_offsets"]
                f.seek(base + a0)
                w = torch.frombuffer(bytearray(f.read(a1 - a0)), dtype=dtypes[info["dtype"]]).reshape(info["shape"])
                ab = lora[mod]
                delta = (ab["B"].float() @ ab["A"].float()) * scale
                if tuple(delta.shape) != tuple(w.shape):
                    raise SystemExit(f"{k}: adapter delta {tuple(delta.shape)} vs weight {tuple(w.shape)}")
                merged = (w.float() + delta).to(w.dtype).contiguous()
                del delta, w
                f.seek(base + a0)
                f.write(merged.view(torch.uint8).numpy().tobytes() if merged.dtype == torch.bfloat16
                        else merged.numpy().tobytes())
                del merged
                done.add(mod)
        os.replace(dst + ".tmp", dst)
    missing = sorted(set(lora) - done)
    if missing:
        raise SystemExit(f"{len(missing)} adapted modules have no weight in the base checkpoint, e.g. {missing[:3]}; "
                         "the checkpoint's key names differ from the trained model's (use --merge-with peft)")
    for p in glob.glob(os.path.join(src, "*")):  # config, index, tokenizer, template, processor files
        name = os.path.basename(p)
        if os.path.isfile(p) and not name.endswith((".safetensors", ".bin")):
            shutil.copy(p, out)
    print(f"merged {len(done)} modules (scale {scale:g}) into {len(shards)} shards", flush=True)
    return out


def _snapshot(model: str, weights: bool = False) -> str:
    from huggingface_hub import snapshot_download
    if weights:
        return snapshot_download(model)
    return snapshot_download(model, allow_patterns=["*.json", "*.jinja", "*.txt", "*.model"])


def tools(llama_cpp: str | None, quantize: str | None) -> tuple[str, str]:
    """convert_hf_to_gguf.py from a llama.cpp checkout (Python only, nothing to build) and a
    llama-quantize binary: --llama-quantize, else the checkout's build, else the one on PATH."""
    conv = os.path.join(llama_cpp or "", "convert_hf_to_gguf.py")
    cands = [quantize or "", os.path.join(llama_cpp or "", "build", "bin", "llama-quantize"),
             shutil.which("llama-quantize") or ""]
    q = next((p for p in cands if p and os.path.isfile(p)), None)
    if not llama_cpp or not os.path.exists(conv):
        raise SystemExit("need a llama.cpp checkout for convert_hf_to_gguf.py (--llama-cpp); the gguf pip "
                         "package does not include the converter")
    if not q:
        raise SystemExit("need llama-quantize: --llama-quantize PATH, or build it in the checkout")
    usage = subprocess.run([q], capture_output=True, text=True, check=False)
    if "--max-buffer-size" not in usage.stdout + usage.stderr:
        raise SystemExit(f"{q} has no --max-buffer-size: update and rebuild llama.cpp "
                         "(without it llama-quantize needs 4.6 GiB for the 9B)")
    return conv, q


def has_mtp(hf_dir: str) -> bool:
    """Whether the converter would add a multi-token-prediction block (Qwen3.5/Qwen3-Next); it
    refuses --no-mtp for every other architecture."""
    import json
    with open(os.path.join(hf_dir, "config.json")) as f:
        cfg = json.load(f)
    text = cfg.get("text_config") or {}
    archs = " ".join(cfg.get("architectures") or [])
    return bool(any(k in d for d in (cfg, text) for k in ("mtp_num_hidden_layers", "num_nextn_predict_layers"))
                or "Qwen3_5" in archs or "Qwen3Next" in archs)


def gguf(conv: str, q: str, hf_dir: str, out_stem: str, quant: str, buf_mib: int = 256, keep: bool = False) -> str:
    """Convert and quantize, each step in well under 6 GB of RAM (docs/FINETUNE.md, "System RAM").

    Stock convert_hf_to_gguf.py peaks at 8.0 GiB on the 9B (its 248,320-row tables go through fp32
    whole), and llama-quantize at 4.6 GiB by default (one fp32 buffer per tensor). gguf_lowmem.py
    writes the tables in row chunks (0.9 GiB), and --max-buffer-size makes llama-quantize work in
    slabs (0.35 GiB). Both give byte-identical files (measured on a stand-in with the 9B's tables)."""
    llama_cpp = os.path.dirname(conv)
    full = out_stem + "-bf16.gguf"
    if not os.path.exists(full):
        # --no-mtp: the GGUF maid serves has no multi-token-prediction block (32 blocks, not 33), and
        # transformers does not keep those weights in a merged checkpoint
        subprocess.run([sys.executable, os.path.join(HERE, "gguf_lowmem.py"), "--llama-cpp", llama_cpp, "--",
                        hf_dir, "--outtype", "bf16", *(["--no-mtp"] if has_mtp(hf_dir) else []),
                        "--outfile", full + ".part"], check=True)
        os.replace(full + ".part", full)
    small = f"{out_stem}-{quant}.gguf"
    if not os.path.exists(small):
        subprocess.run([q, "--max-buffer-size", str(buf_mib), full, small + ".part", quant], check=True)
        os.replace(small + ".part", small)
    if not keep and os.path.exists(full):  # 18 GB for the 9B: free the disk before the next conversion
        os.remove(full)
    return small


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True, help="the base checkpoint the adapter was trained on")
    ap.add_argument("--adapter", help="the trained adapter; omit with --control to convert only the base "
                                      "(the untuned model a first data run serves)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--llama-cpp", help="a llama.cpp checkout (for convert_hf_to_gguf.py); omit to merge only")
    ap.add_argument("--llama-quantize", help="the llama-quantize binary, e.g. /usr/bin/llama-quantize "
                                             "(default: the checkout's build/bin, then PATH)")
    ap.add_argument("--quant", default="Q4_K_M")
    ap.add_argument("--name", help="GGUF file stem (default: <model folder name, lower case>-maid)")
    ap.add_argument("--merge-with", choices=["stream", "peft"], default="stream",
                    help="stream (default): shard by shard, little RAM; peft: load the whole bf16 model")
    ap.add_argument("--control", action="store_true", help="also convert the untuned base the same way")
    ap.add_argument("--keep-bf16", action="store_true", help="keep the bf16 GGUF and merged checkpoint")
    a = ap.parse_args(argv)
    if not a.adapter and not (a.control and a.llama_cpp):
        ap.error("--adapter is required, unless --control and --llama-cpp convert only the base")

    base_name = os.path.basename(os.path.normpath(a.model)).lower()
    a.name = a.name or f"{base_name}-maid"
    os.makedirs(a.out, exist_ok=True)
    conv, q = tools(a.llama_cpp, a.llama_quantize) if a.llama_cpp else (None, None)  # fail before the merge
    tuned = os.path.join(a.out, f"{a.name}-{a.quant}.gguf")
    merged = os.path.join(a.out, "merged")
    if not a.adapter:
        made = []
    elif a.llama_cpp and os.path.exists(tuned):  # a re-run after a crash: the tuned GGUF is done
        made = [tuned]
    else:
        merged = (merge_streaming if a.merge_with == "stream" else merge)(a.model, a.adapter, merged)
        print(f"merged checkpoint: {merged}", flush=True)
        if not a.llama_cpp:
            return 0
        made = [gguf(conv, q, merged, os.path.join(a.out, a.name), a.quant, keep=a.keep_bf16)]
        if not a.keep_bf16:
            shutil.rmtree(merged, ignore_errors=True)
    if a.control:
        src = a.model if os.path.isdir(a.model) else None
        if src is None:
            from huggingface_hub import snapshot_download
            src = snapshot_download(a.model)
        stem = a.name.removesuffix("-maid") if a.name.endswith("-maid") else base_name
        made.append(gguf(conv, q, src, os.path.join(a.out, f"{stem}-control"), a.quant, keep=a.keep_bf16))
    if not a.keep_bf16:
        for p in glob.glob(os.path.join(a.out, "*-bf16.gguf*")):
            os.remove(p)
        shutil.rmtree(merged, ignore_errors=True)
    for m in made:
        print(f"gguf: {m}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

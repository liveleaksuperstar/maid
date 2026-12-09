#!/usr/bin/env python3
"""Turn a trained adapter into a GGUF that llama-server (and so maid) can load.

    python bench/finetune/export.py --model Qwen/Qwen3.5-4B --adapter ft-run/adapter --out ft-gguf \\
        --llama-cpp ~/llama.cpp [--quant Q4_K_M] [--control]

Steps: merge the LoRA adapter into the bf16 base on the CPU (the 4-bit training copy is not used
for this, so nothing is rounded twice), save the merged checkpoint, convert it with llama.cpp's
convert_hf_to_gguf.py, and quantize it with llama-quantize.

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


def _snapshot(model: str) -> str:
    from huggingface_hub import snapshot_download
    return snapshot_download(model, allow_patterns=["*.json", "*.jinja", "*.txt", "*.model"])


def gguf(llama_cpp: str, hf_dir: str, out_stem: str, quant: str) -> str:
    conv = os.path.join(llama_cpp, "convert_hf_to_gguf.py")
    q = next((p for p in (os.path.join(llama_cpp, "build", "bin", "llama-quantize"), shutil.which("llama-quantize") or "")
              if p and os.path.exists(p)), None)
    if not os.path.exists(conv) or not q:
        raise SystemExit(f"need {conv} and llama-quantize (build llama.cpp first)")
    full = out_stem + "-bf16.gguf"
    # --no-mtp: the GGUF maid serves has no multi-token-prediction block (32 blocks, not 33), and
    # transformers does not keep those weights in a merged checkpoint
    subprocess.run([sys.executable, conv, hf_dir, "--outtype", "bf16", "--no-mtp", "--outfile", full], check=True)
    small = f"{out_stem}-{quant}.gguf"
    subprocess.run([q, full, small, quant], check=True)
    return small


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True, help="the base checkpoint the adapter was trained on")
    ap.add_argument("--adapter", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--llama-cpp", help="a llama.cpp checkout with build/bin/llama-quantize; omit to merge only")
    ap.add_argument("--quant", default="Q4_K_M")
    ap.add_argument("--name", default="qwen3.5-4b-maid")
    ap.add_argument("--control", action="store_true", help="also convert the untuned base the same way")
    ap.add_argument("--keep-bf16", action="store_true", help="keep the bf16 GGUF and merged checkpoint")
    a = ap.parse_args(argv)

    os.makedirs(a.out, exist_ok=True)
    merged = merge(a.model, a.adapter, os.path.join(a.out, "merged"))
    print(f"merged checkpoint: {merged}", flush=True)
    if not a.llama_cpp:
        return 0
    made = [gguf(a.llama_cpp, merged, os.path.join(a.out, a.name), a.quant)]
    if a.control:
        src = a.model if os.path.isdir(a.model) else None
        if src is None:
            from huggingface_hub import snapshot_download
            src = snapshot_download(a.model)
        made.append(gguf(a.llama_cpp, src, os.path.join(a.out, "qwen3.5-4b-control"), a.quant))
    if not a.keep_bf16:
        for p in glob.glob(os.path.join(a.out, "*-bf16.gguf")):
            os.remove(p)
        shutil.rmtree(merged, ignore_errors=True)
    for m in made:
        print(f"gguf: {m}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

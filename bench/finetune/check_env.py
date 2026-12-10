#!/usr/bin/env python3
"""Can this machine train? Checks the GPU stack before an hours-long run finds out the hard way.

    python bench/finetune/check_env.py [--model Qwen/Qwen3.5-4B] [--gguf tools/models/Qwen3.5-4B-Q4_K_M.gguf]

Prints one line per check and exits 1 if training cannot start. With --model it also checks that
the checkpoint's chat template renders a reply the way the GGUF's template does (llama-server
renders maid's prompts with the GGUF's template), since a mismatch would train on text the
served model never sees.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import struct
import sys

OK, BAD, WARN = "ok  ", "FAIL", "warn"


def gguf_meta(path: str, keys: tuple[str, ...] = ("tokenizer.chat_template", "general.architecture",
                                                   "general.base_model.0.repo_url")) -> dict:
    """The named string keys from a GGUF header (no tensors are read; arrays are skipped)."""
    sizes = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
    out = {}
    with open(path, "rb") as f:
        def rd(fmt):
            return struct.unpack("<" + fmt, f.read(struct.calcsize("<" + fmt)))[0]

        def rs():
            return f.read(rd("Q")).decode("utf-8", "replace")

        def skip(t):
            if t == 8:
                f.seek(rd("Q"), 1)
            elif t == 9:
                it, n = rd("I"), rd("Q")
                if it in sizes:
                    f.seek(sizes[it] * n, 1)
                else:
                    for _ in range(n):
                        skip(it)
            else:
                f.seek(sizes[t], 1)

        if f.read(4) != b"GGUF":
            raise ValueError("not a GGUF file")
        rd("I")
        rd("Q")
        for _ in range(rd("Q")):
            k, t = rs(), rd("I")
            if k in keys and t == 8:
                out[k] = rs()
            else:
                skip(t)
    return out


def main(argv=None) -> int:
    # ROCm: memory-efficient attention on RDNA3 (gfx110X) is behind this flag; without it SDPA falls back
    # to math attention, whose 16 x T x T scores take ~1.6 GB at 7K tokens per full-attention layer
    os.environ.setdefault("TORCH_ROCM_AOTRITON_ENABLE_EXPERIMENTAL", "1")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", help="HF checkpoint dir or id, to compare chat templates")
    ap.add_argument("--gguf", help="the GGUF maid serves today")
    a = ap.parse_args(argv)
    fail = False

    def say(mark, msg):
        nonlocal fail
        fail |= mark == BAD
        print(f"[{mark}] {msg}", flush=True)

    say(OK if sys.version_info >= (3, 10) else BAD, f"python {sys.version.split()[0]}")
    for mod in ("torch", "transformers", "peft", "bitsandbytes", "accelerate"):
        try:
            m = importlib.import_module(mod)
            say(OK, f"{mod} {getattr(m, '__version__', '?')}")
        except Exception as e:  # noqa: BLE001
            say(BAD if mod != "accelerate" else WARN, f"{mod}: {e}")
    for mod, why in (("fla", "flash-linear-attention: fast Gated DeltaNet kernels (without it: slower, more memory)"),
                     ("causal_conv1d", "causal-conv1d: fast short convolution (without it: slower)")):
        try:
            importlib.import_module(mod)
            say(OK, why.split(":")[0])
        except Exception:  # noqa: BLE001
            say(WARN, why)
    try:
        import torch
    except Exception:  # noqa: BLE001
        return 1
    hip = getattr(torch.version, "hip", None)
    say(OK if hip else WARN, f"torch built for ROCm {hip}" if hip else f"torch is not a ROCm build (cuda {torch.version.cuda})")
    if not torch.cuda.is_available():
        say(BAD, "no GPU visible to torch (ROCm: is the user in the render and video groups? "
                 "HSA_OVERRIDE_GFX_VERSION=11.0.0 if the card is gfx1102 and the wheel lacks it)")
        return 1
    p = torch.cuda.get_device_properties(0)
    arch = getattr(p, "gcnArchName", "?")
    free, total = torch.cuda.mem_get_info()
    say(OK, f"GPU {p.name} ({arch}), {total / 2**30:.1f} GiB, {free / 2**30:.1f} GiB free")
    if free < 6.5 * 2**30:
        say(WARN, "less than 6.5 GiB free: stop llama-server (and anything else on the GPU) before training")
    say(OK if torch.cuda.is_bf16_supported() else BAD, "bf16 on the GPU")
    try:
        x = torch.randn(256, 256, device="cuda", dtype=torch.bfloat16)
        (x @ x).sum().item()
        say(OK, "bf16 matmul")
    except Exception as e:  # noqa: BLE001
        say(BAD, f"bf16 matmul: {e}")
    try:
        import bitsandbytes as bnb
        lin = bnb.nn.Linear4bit(256, 256, bias=False, compute_dtype=torch.bfloat16, quant_type="nf4").cuda()
        y = lin(torch.randn(4, 256, device="cuda", dtype=torch.bfloat16))
        y.float().sum().item()
        say(OK, "bitsandbytes 4-bit (NF4) layer on the GPU")
    except Exception as e:  # noqa: BLE001
        say(BAD, f"bitsandbytes 4-bit on the GPU: {e} (fallback: --quant int8 or --quant none won't fit 8 GB)")
    import torch.nn.functional as F
    from torch.nn.attention import SDPBackend, sdpa_kernel
    q = torch.randn(1, 16, 4096, 256, device="cuda", dtype=torch.bfloat16, requires_grad=True)
    fast = None
    for backend in (SDPBackend.EFFICIENT_ATTENTION, SDPBackend.FLASH_ATTENTION):
        try:
            with sdpa_kernel(backend):
                F.scaled_dot_product_attention(q, q, q, is_causal=True).sum().backward()
            fast = backend.name
            break
        except Exception as e:  # noqa: BLE001
            say(WARN, f"attention kernel {backend.name}: {str(e).splitlines()[0][:120]}")
    q.grad = None
    torch.cuda.reset_peak_memory_stats()
    base = torch.cuda.memory_allocated()
    F.scaled_dot_product_attention(q, q, q, is_causal=True).sum().backward()  # what training will use
    peak = (torch.cuda.max_memory_allocated() - base) / 2**30
    if fast:
        say(OK if peak < 1.0 else WARN, f"attention forward+backward at 4K tokens: {peak:.2f} GiB ({fast})")
    else:
        say(BAD, f"no memory-efficient attention kernel runs: math attention takes {peak:.2f} GiB forward+backward "
                 "at 4K tokens per full-attention layer, too much beside the weights on 8 GB. Usual cause: torch "
                 "was built against another aotriton than the one installed")
    del q

    if a.model and a.gguf:
        try:
            from transformers import AutoTokenizer
            tok = AutoTokenizer.from_pretrained(a.model)
            meta = gguf_meta(a.gguf)
            msgs = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}]
            mine = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True, enable_thinking=False)
            from jinja2.sandbox import ImmutableSandboxedEnvironment
            env = ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True)
            env.globals["raise_exception"] = lambda m: (_ for _ in ()).throw(ValueError(m))
            theirs = env.from_string(meta["tokenizer.chat_template"]).render(
                messages=msgs, add_generation_prompt=True, enable_thinking=False)
            say(OK if mine == theirs else BAD, "chat template matches the GGUF's" if mine == theirs else
                f"chat templates differ:\n  checkpoint: {mine!r}\n  gguf:       {theirs!r}")
            print(json.dumps({k: v for k, v in meta.items() if k != "tokenizer.chat_template"}))
        except Exception as e:  # noqa: BLE001
            say(WARN, f"template comparison: {e}")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())

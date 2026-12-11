#!/usr/bin/env python3
"""QLoRA fine-tune of Qwen3.5 (9B or 4B), or any Hugging Face causal LM, on maid's own graded mistakes
(docs/FINETUNE.md).

    python bench/finetune/train.py --model ~/models/Qwen3.5-9B --data ft-data --out ft-run [--kinds judge,author]
    python bench/finetune/train.py ... --dry-run     # one step per length on a ladder: what fits?

One example is one chat from bench/finetune/data.py; the loss is on the reply only. The prompt is
rendered with the model's own chat template and thinking off, which is what llama-server renders
for maid (`enable_thinking: false`), so the model learns exactly the text it will be asked for.

Memory (8 GB card that also drives the desktop): the decoder is loaded in 4 bits (bitsandbytes
NF4). For the 9B that is not enough on its own: its 248K x 4096 input embedding and its separate
output layer are 2 GB each in bf16, and the vision tower another 0.8 GB. So, by default when the
embedding is not tied to the output layer:
  - the input embedding is never loaded: its rows are read straight from the checkpoint file on
    disk (a memory map, so it costs neither VRAM nor RAM; only 4096 numbers per token go to the card),
  - the vision tower is never loaded either (maid sends text only),
  - the output layer is quantized to NF4 like the rest (--head-bf16 keeps it in bf16),
  - each decoder layer is checkpointed with its input kept in CPU memory, not on the card
    (--offload-acts; 32 layers x 8 KiB per token would be 1.75 GiB at 7K tokens),
  - the loss runs over the reply in chunks of --loss-chunk positions, recomputing each chunk's logits
    in backward (one chunk of 248K-wide logits at a time).
--top-layers K puts adapters only in the last K layers; the layers below run without a graph.

System RAM (the PC's queue caps a job at 6 GB, no swap): weights go to the card one tensor at a
time as they are quantized (the largest, the 9B's output layer, passes through RAM once: 1.9 GiB);
the embedding is read from disk; examples are kept as int32 token arrays; the offloaded layer
inputs (layers x tokens x 8 KiB) are checked against --ram-limit-gib before each step, and a
guard thread ends the run cleanly if anonymous memory passes the limit (bench/finetune/ram.py).
Every run prints its peak RAM (anonymous, VmHWM, and the cgroup's).

This script trains; it never runs maid or a sample. Nothing here leaves the machine: the model and
the data are read from local paths (set HF_HUB_OFFLINE=1 once the model is downloaded).
"""

from __future__ import annotations

import argparse
import glob
import json
import math
import os
import random
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram  # noqa: E402

TARGETS = r"self_attn\.(q|k|v|o)_proj|linear_attn\.(in_proj_qkv|in_proj_z|out_proj)|mlp\.(gate|up|down)_proj"


def load_examples(path: str, kinds: set[str], limit: int | None, seed: int):
    """The examples of these kinds, shuffled, read one at a time (the file is not held in memory)."""
    offs = []
    with open(path, "rb") as f:
        while True:
            off = f.tell()
            line = f.readline()
            if not line:
                break
            m = re.search(rb'"kind": *"([a-z]+)"', line)
            if m and m.group(1).decode() in kinds:
                offs.append(off)
    random.Random(seed).shuffle(offs)
    offs = offs[:limit] if limit else offs
    with open(path, "rb") as f:
        for off in offs:
            f.seek(off)
            x = json.loads(f.readline())
            if x["kind"] in kinds:
                yield x


QWEN_EMPTY_THINK = "<think>\n\n</think>\n\n"


def render(tok, messages: list[dict]) -> tuple[str, str]:
    """(prompt, reply): the prompt ends where llama-server's generation prompt ends.

    Qwen3.5 (a ChatML template with a thinking switch): the prompt must end with the empty thinking
    block llama-server sends for `enable_thinking: false`, and the reply is the content plus
    <|im_end|>. Any other model: the reply is what its own template appends to the prompt for the
    last message (content and end-of-turn marker), so no model's format is baked into the data."""
    prompt = tok.apply_chat_template(messages[:-1], tokenize=False, add_generation_prompt=True,
                                     enable_thinking=False)
    content = messages[-1]["content"]
    template = tok.chat_template if isinstance(tok.chat_template, str) else ""
    if "<|im_start|>" in template and "enable_thinking" in template:
        if not prompt.endswith(QWEN_EMPTY_THINK):
            raise SystemExit("the chat template did not render the empty thinking block llama-server sends; "
                             "check the tokenizer's chat template against the GGUF's (check_env.py)")
        return prompt, content + "<|im_end|>"
    full = tok.apply_chat_template(messages, tokenize=False, enable_thinking=False)
    if full.startswith(prompt) and content in full[len(prompt):]:
        return prompt, full[len(prompt):].rstrip("\n")
    return prompt, content + (tok.eos_token or "")


def encode(tok, x: dict, max_len: int) -> dict | None:
    prompt, reply = render(tok, x["messages"])
    p = tok(prompt, add_special_tokens=False)["input_ids"]
    r = tok(reply, add_special_tokens=False)["input_ids"]
    if len(p) + len(r) > max_len:
        return None
    import numpy as np
    return {"ids": np.asarray(p + r, dtype=np.int32), "start": len(p), "kind": x["kind"],
            "program": x.get("source") or x.get("program")}


# a router (MoE "mlp.gate", "router") picks experts: adapting it is not wanted
NOT_TARGETS = re.compile(r"(^|\.)(router|gate)$|visual|vision|lora_")


def modules(model, top: int) -> tuple[list[str], set[int]]:
    """Adapter targets, picked by architecture: Qwen3.5's attention, Gated DeltaNet and MLP
    projections (TARGETS) when the model has them; for any other causal LM, every Linear inside a
    decoder layer except routers (the usual "all linear" choice). --top-layers K keeps the last K."""
    import torch
    names, linear = [], []
    for n, mod in model.named_modules():
        m = re.search(r"(?:^|\.)layers\.(\d+)\.(.+)$", n)
        if not m:
            continue
        if re.fullmatch(TARGETS, m.group(2)):
            names.append((int(m.group(1)), n))
        elif isinstance(mod, torch.nn.Linear) and not NOT_TARGETS.search(n):
            linear.append((int(m.group(1)), n))
    names = names or linear
    if not names:
        raise SystemExit("no adapter targets found: no Linear layers under model.layers.N")
    layers = {k for k, _ in names}
    keep = set(sorted(layers)[-top:]) if top else layers
    return [n for k, n in names if k in keep], keep


def backbone_and_head(model):
    """The text decoder, its input embedding and the output layer, under PEFT's wrapper."""
    m = model.get_base_model() if hasattr(model, "get_base_model") else model
    body = m.model.language_model if hasattr(m.model, "language_model") else m.model
    return body, body.embed_tokens, m.get_output_embeddings()


class MmapRows:
    """An input embedding read from the checkpoint file: a memory map of the bf16 matrix, so a
    lookup touches only the rows asked for and the 2 GB table is neither in RAM nor on the card.
    Frozen (nothing trains the embedding), so reading it from disk changes nothing."""

    def __init__(self, model_dir: str):
        import numpy as np
        self.path, self.key, info, base = self._locate(model_dir)
        dt = {"BF16": np.uint16, "F16": np.float16, "F32": np.float32}.get(info["dtype"])
        if dt is None:
            raise SystemExit(f"{self.key}: embedding dtype {info['dtype']} is not supported")
        self.dtype_name = info["dtype"]
        self.shape = tuple(info["shape"])
        self.rows = np.memmap(self.path, dtype=dt, mode="r", offset=base + info["data_offsets"][0],
                              shape=self.shape)

    @staticmethod
    def _locate(model_dir: str):
        files = sorted(glob.glob(os.path.join(model_dir, "*.safetensors")))
        idx = os.path.join(model_dir, "model.safetensors.index.json")
        if os.path.exists(idx):
            with open(idx) as f:
                wm = json.load(f)["weight_map"]
        else:
            wm = None
        pat = re.compile(r"^(model\.language_model\.|model\.|transformer\.)?(embed_tokens|wte|tok_embeddings)\.weight$")
        for fp in files:
            with open(fp, "rb") as f:
                n = int.from_bytes(f.read(8), "little")
                hdr = json.loads(f.read(n))
            for k, info in hdr.items():
                if k != "__metadata__" and pat.match(k) and (wm is None or wm.get(k) == os.path.basename(fp)):
                    return fp, k, info, 8 + n
        raise SystemExit(f"no input embedding (model.language_model.embed_tokens.weight) in {model_dir}")

    def __call__(self, ids):
        import numpy as np
        import torch
        a = np.asarray(ids.cpu().numpy() if hasattr(ids, "cpu") else ids)
        flat = np.ascontiguousarray(self.rows[a.reshape(-1)])
        t = torch.from_numpy(flat)
        t = t.view(torch.bfloat16) if self.dtype_name == "BF16" else t.to(torch.bfloat16)
        return t.reshape(*a.shape, self.shape[1])


class _Absent:
    """Stands in for a module that is deliberately not loaded (the vision tower; the embedding,
    which MmapRows serves). Has no weights, so the checkpoint's tensors for it are never read."""


def lean_model_class(cfg, drop_embed: bool, drop_vision: bool):
    """The checkpoint's model class, built without the modules this script does not load."""
    import torch
    from transformers import AutoModelForImageTextToText, AutoModelForCausalLM

    try:
        base = AutoModelForImageTextToText._model_mapping[type(cfg)]
    except KeyError:
        base = AutoModelForCausalLM._model_mapping[type(cfg)]

    class Absent(torch.nn.Module, _Absent):
        def __init__(self, what):
            super().__init__()
            self.what = what

        def forward(self, *args, **kwargs):
            raise RuntimeError(f"the {self.what} was not loaded (train.py runs text only, embedding from disk)")

    class Lean(base):
        def __init__(self, config, *args, **kwargs):
            super().__init__(config, *args, **kwargs)
            inner = self.model
            if drop_vision and hasattr(inner, "visual"):
                inner.visual = Absent("vision tower")
            if drop_embed:
                body = inner.language_model if hasattr(inner, "language_model") else inner
                body.embed_tokens = Absent("input embedding")

        def get_input_embeddings(self):
            body = self.model.language_model if hasattr(self.model, "language_model") else self.model
            return body.embed_tokens

    Lean.__name__ = Lean.__qualname__ = base.__name__
    return Lean


class _Offloaded:
    """Checkpoint a decoder layer with its input held in CPU memory.

    Forward runs the layer without a graph and keeps only its input, on the CPU. Backward copies
    the input back, runs the layer again with a graph and backpropagates through it, which is what
    reentrant checkpointing does, minus the input on the card. A dummy input that needs a gradient
    keeps the graph connected when the layer's own input does not (the embedding is frozen), and
    the random state is replayed so LoRA dropout draws the same mask twice."""

    def __init__(self, layer, offload: bool):
        import torch
        slot: dict[str, torch.Tensor] = {}  # this layer's pinned buffer, grown only, reused every step

        def pinned_like(h):
            n = h.numel() * h.element_size()
            buf = slot.get("buf")
            if buf is None or buf.numel() < n:
                slot.pop("buf", None)
                del buf
                if hasattr(torch._C, "_host_emptyCache"):
                    torch._C._host_emptyCache()  # hand the smaller block back instead of caching it
                slot["buf"] = buf = torch.empty(((n >> 20) + 1) << 20, dtype=torch.uint8, pin_memory=True)
            return buf[:n].view(h.dtype).view(h.shape)

        class Fn(torch.autograd.Function):
            @staticmethod
            def forward(ctx, h, dummy, run):
                ctx.run, ctx.dev, ctx.dtype = run, h.device, h.dtype
                ctx.rng = torch.get_rng_state()
                ctx.dev_rng = torch.cuda.get_rng_state(h.device) if h.device.type == "cuda" else None
                if offload and h.device.type == "cuda":
                    # pinned, one buffer per layer grown to the longest example and reused: a copy to
                    # the GPU from ordinary memory kept its pages on the PC (ROCm), and torch's own
                    # pinned cache would keep one block per power-of-two length
                    ctx.h = pinned_like(h)
                    ctx.h.copy_(h)
                else:
                    ctx.h = h.detach()
                with torch.no_grad():
                    return run(h)

            @staticmethod
            def backward(ctx, gout):
                h = to_device(ctx.h, ctx.dev).detach().requires_grad_(ctx.needs_input_grad[0])
                with torch.random.fork_rng(devices=[ctx.dev] if ctx.dev_rng is not None else []):
                    torch.set_rng_state(ctx.rng)
                    if ctx.dev_rng is not None:
                        torch.cuda.set_rng_state(ctx.dev_rng, ctx.dev)
                    with torch.enable_grad():
                        out = ctx.run(h)
                torch.autograd.backward(out, gout)
                ctx.h = None
                return (h.grad if ctx.needs_input_grad[0] else None), None, None

        self.fn = Fn
        self.layer = layer
        self.forward = layer.forward
        self.dummy = torch.ones(1, requires_grad=True)

    def __call__(self, hidden_states, *args, **kwargs):
        import torch
        if not torch.is_grad_enabled():
            return self.forward(hidden_states, *args, **kwargs)
        return self.fn.apply(hidden_states, self.dummy, lambda h: self.forward(h, *args, **kwargs))


def wrap_layers(body, trainable_layers: set[int], offload: bool) -> None:
    """Layers with adapters: offloaded checkpoints. Layers below the lowest adapter: no graph at all
    (nothing there trains, and nothing above needs their gradient)."""
    import torch
    lowest = min(trainable_layers) if trainable_layers else 0
    for i, layer in enumerate(body.layers):
        if i < lowest:
            fwd = layer.forward

            def frozen(*args, _f=fwd, **kwargs):
                with torch.no_grad():
                    return _f(*args, **kwargs)
            layer.forward = frozen
        else:
            layer.forward = _Offloaded(layer, offload)


def _ce_chunk(head, pred, gold):
    import torch.nn.functional as F
    logits = head(pred).float()
    return F.cross_entropy(logits, gold, reduction="sum"), (logits.argmax(-1) == gold).sum()


def loss_on(model, ex: dict, device, chunk: int = 256) -> tuple:
    import torch
    from torch.utils.checkpoint import checkpoint

    body, embed, head = backbone_and_head(model)
    ids = torch.as_tensor(ex["ids"], dtype=torch.long).unsqueeze(0)
    emb = to_device(embed(ids) if isinstance(embed, MmapRows) else embed(ids.to(embed.weight.device)), device)
    h = body(inputs_embeds=emb, use_cache=False).last_hidden_state  # [1, T, H]
    s = ex["start"]
    pred = h[0, s - 1:-1]  # position t predicts token t + 1: only the reply's tokens are scored
    gold = to_device(ids[0, s:], device)
    total, right = 0.0, 0
    for k in range(0, gold.shape[0], chunk):
        if torch.is_grad_enabled():
            l, c = checkpoint(_ce_chunk, head, pred[k:k + chunk], gold[k:k + chunk], use_reentrant=False)
        else:
            l, c = _ce_chunk(head, pred[k:k + chunk], gold[k:k + chunk])
        total = total + l
        right += int(c)
    n = gold.shape[0]
    return total / n, torch.tensor(right / n)


def vram_sysfs() -> dict | None:
    """The card's own VRAM counters (amdgpu): torch's mem_get_info does not see the desktop or a
    llama-server here, so the budget is read from the driver."""
    for d in sorted(glob.glob("/sys/class/drm/card*/device")):
        try:
            with open(os.path.join(d, "mem_info_vram_total")) as f:
                total = int(f.read())
            with open(os.path.join(d, "mem_info_vram_used")) as f:
                used = int(f.read())
        except OSError:
            continue
        return {"total": total, "used": used}
    return None


def to_device(t, device):
    """t on `device`. A CPU tensor bound for the GPU goes through pinned memory first: on the PC
    (ROCm), copying from ordinary CPU memory left the source's pages in RAM after it was freed,
    which over a training run (every step moves each layer's input back from RAM) would add up."""
    import torch
    device = torch.device(device)
    if device.type == "cpu" or t.device.type != "cpu" or t.is_pinned():
        return t.to(device)
    p = torch.empty(t.shape, dtype=t.dtype, pin_memory=True)
    p.copy_(t)
    return p.to(device)


_DTYPES = {"BF16": "bfloat16", "F16": "float16", "F32": "float32"}


def install_load_hooks(slab_bytes: int, trace: int) -> None:
    """Two changes to how transformers loads weights, both for the 6 GB RAM cap.

    slab_bytes > 0: a weight bound for the GPU is copied from the checkpoint in slabs of rows
    through one reused pinned buffer, instead of as one pageable CPU copy of the whole tensor. Host
    RAM per tensor is then one slab plus the buffer, whatever the tensor's size, and the driver
    never pins or stages the source itself (the v5 dry run's RAM grew by about each tensor's bf16
    size as the 9B loaded, with the GPU nearly empty).
    trace > 0: print the RAM breakdown (ram.breakdown) after each of the first `trace` weights
    and after any weight that raised anonymous memory by 0.25 GiB or more."""
    import torch
    from transformers import core_model_loading as cml

    if getattr(cml, "_maid_hooks", False):
        return
    cml._maid_hooks = True
    if slab_bytes > 0 and hasattr(cml, "_materialize_copy"):
        orig_copy = cml._materialize_copy
        pinned: dict[str, torch.Tensor] = {}
        import threading
        lock = threading.Lock()  # one buffer: loader threads (unquantized loads are async) take turns

        def slab_copy(tensor, device=None, dtype=None):
            dev = torch.device(device) if device is not None and not isinstance(device, torch.device) else device
            if dev is None or not hasattr(tensor, "get_shape") or not hasattr(tensor, "get_dtype"):
                return orig_copy(tensor, device, dtype)
            shape, src = list(tensor.get_shape()), _DTYPES.get(tensor.get_dtype())
            if not shape or src is None:
                return orig_copy(tensor, device, dtype)
            sdt = getattr(torch, src)
            row = sdt.itemsize
            for d in shape[1:]:
                row *= d
            rows = max(1, slab_bytes // max(row, 1))
            if rows >= shape[0] and dev.type == "cpu":
                return orig_copy(tensor, device, dtype)
            # every size goes through the pinned buffer when bound for the GPU: on the PC (ROCm), a
            # weight copied from an ordinary CPU tensor left that whole bf16 copy in RAM afterwards
            # (v6 trace: anonymous memory rose by each weight's bf16 size, only for unstaged ones)
            dst = torch.empty(shape, dtype=dtype or sdt, device=dev)
            with lock:
                return _slabs(tensor, dst, shape, sdt, row, rows)

        def _slabs(tensor, dst, shape, sdt, row, rows):
            if "buf" not in pinned:
                try:
                    pinned["buf"] = torch.empty(slab_bytes, dtype=torch.uint8, pin_memory=True)
                except RuntimeError:
                    pinned["buf"] = torch.empty(slab_bytes, dtype=torch.uint8)
            for r0 in range(0, shape[0], rows):
                part = tensor[r0:r0 + rows]
                stage = pinned["buf"][:part.numel() * sdt.itemsize].view(sdt).view(part.shape)
                stage.copy_(part)
                del part
                dst[r0:r0 + rows].copy_(stage)
            return dst

        cml._materialize_copy = slab_copy
    if trace > 0 and hasattr(cml, "set_param_for_module"):
        orig_set = cml.set_param_for_module
        state = {"n": 0, "last": ram.anon()}

        def traced(model, target_name, param, *args, **kwargs):
            out = orig_set(model, target_name, param, *args, **kwargs)
            state["n"] += 1
            now = ram.anon()
            if state["n"] <= trace or now - state["last"] >= ram.GIB // 4:
                print(json.dumps({"load": state["n"], "name": target_name, "shape": list(getattr(param, "shape", [])),
                                  "dtype": str(getattr(param, "dtype", "")), "device": str(getattr(param, "device", "")),
                                  "ram_gib": ram.breakdown()}), flush=True)
            state["last"] = now
            return out

        cml.set_param_for_module = traced


def local_model(model: str) -> str:
    """A checkpoint folder for a folder or a Hugging Face id ("Qwen/Qwen3.5-4B", "meta-llama/..."):
    the id is downloaded once (weights, config, tokenizer; no other formats) into the HF cache.
    The embedding is read from the safetensors files themselves, so a folder is needed."""
    path = os.path.expanduser(model)
    if os.path.isdir(path):
        return path
    from huggingface_hub import snapshot_download
    return snapshot_download(model, allow_patterns=["*.json", "*.safetensors", "*.jinja", "*.txt", "*.model",
                                                    "*.tiktoken"])


def tied(model_id: str) -> bool:
    from transformers import AutoConfig
    cfg = AutoConfig.from_pretrained(model_id)
    return bool(getattr(cfg, "tie_word_embeddings", False) or
                getattr(getattr(cfg, "text_config", None), "tie_word_embeddings", False))


def lengths(enc: list[dict]) -> dict:
    out = {}
    for kind in sorted({e["kind"] for e in enc}):
        xs = sorted(len(e["ids"]) for e in enc if e["kind"] == kind)
        rs = sorted(len(e["ids"]) - e["start"] for e in enc if e["kind"] == kind)
        q = lambda v, p: v[min(len(v) - 1, int(p * len(v)))]  # noqa: E731
        out[kind] = {"n": len(xs), "p50": q(xs, .5), "p90": q(xs, .9), "p99": q(xs, .99), "max": xs[-1],
                     "reply_p90": q(rs, .9), "reply_max": rs[-1]}
    return out


def synthetic(ex: dict, n: int) -> dict:
    """An example of n tokens with the real example's reply: its prompt repeated or cut to fit.
    Memory depends on length, not content."""
    import numpy as np
    p, r = np.asarray(ex["ids"][:ex["start"]]), np.asarray(ex["ids"][ex["start"]:])
    need = max(n - len(r), 1)
    prompt = np.tile(p, need // max(len(p), 1) + 1)[:need]
    return {"ids": np.concatenate([prompt, r]).astype(np.int32), "start": len(prompt), "kind": ex["kind"],
            "program": ex["program"]}


def dry_run(model, opt, enc, tokens, device, a, vram0, guard) -> int:
    """One optimizer step per length; the first that runs out of memory ends the ladder."""
    import torch
    cuda = device.type == "cuda"
    longest = max(enc, key=lambda e: len(e["ids"]))
    reply = max(enc, key=lambda e: len(e["ids"]) - e["start"])  # memory for the loss grows with the reply
    plan = sorted({int(x) for x in a.ladder.split(",") if x.strip()} | {len(longest["ids"])})
    weights = torch.cuda.memory_allocated() / 2**30 if cuda else float("nan")
    rows, fits = [], 0
    model.train()
    for n in plan:
        if a.ram_max_tokens is not None and n > a.ram_max_tokens:
            rows.append({"tokens": n, "ram_stop": True, "ram_max_tokens": a.ram_max_tokens,
                         "need_gib": round(n * a.ram_per_token / ram.GIB, 2)})
            print(json.dumps(rows[-1]), flush=True)
            break
        ex = longest if n == len(longest["ids"]) else synthetic(reply, n)
        if cuda:
            torch.cuda.empty_cache()
            torch.cuda.reset_peak_memory_stats()
        t0 = time.time()
        try:
            loss, _ = loss_on(model, ex, device, a.loss_chunk)
            loss.backward()
            opt.step()
            opt.zero_grad(set_to_none=True)
            if cuda:
                torch.cuda.synchronize()
        except torch.OutOfMemoryError:
            opt.zero_grad(set_to_none=True)
            rows.append({"tokens": n, "oom": True})
            print(json.dumps(rows[-1]), flush=True)
            break
        secs = time.time() - t0
        row = {"tokens": len(ex["ids"]), "seconds": round(secs, 1), "loss": round(loss.item(), 4),
               "ram_anon_peak_gib": round(guard.peak / ram.GIB, 2)}
        if cuda:
            row["peak_gib"] = round(torch.cuda.max_memory_allocated() / 2**30, 2)
            row["reserved_gib"] = round(torch.cuda.max_memory_reserved() / 2**30, 2)
            if vram0:  # what the driver says others (desktop, servers) held before this process started
                row["free_after_gib"] = round((vram0["total"] - vram0["used"]) / 2**30 - row["reserved_gib"] - 0.3, 2)
        rows.append(row)
        fits = len(ex["ids"])
        print(json.dumps(row), flush=True)
    last = next((r for r in reversed(rows) if "seconds" in r and r["tokens"] > 1000), rows[0] if rows else None)
    out = {"dry_run": True, "weights_gib": round(weights, 2), "fits_up_to": fits,
           "card_gib": round(torch.cuda.get_device_properties(device).total_memory / 2**30, 2) if cuda else None,
           "others_gib": round(vram0["used"] / 2**30, 2) if vram0 else None,
           "longest_example": len(longest["ids"]), "train_tokens": tokens,
           "est_hours_per_epoch": round(last["seconds"] * tokens / last["tokens"] / 3600, 1)
           if last and "seconds" in last else None,
           "ladder": rows, **guard.report(), "ram_per_token_kib": round(a.ram_per_token / 1024, 1),
           "ram_max_tokens": a.ram_max_tokens}
    # the old single-line keys, so existing job scripts that grep peak_gib keep working
    ok = [r for r in rows if "peak_gib" in r]
    if ok:
        out["peak_gib"] = ok[-1]["peak_gib"]
    print(json.dumps(out), flush=True)
    return 0


def sdpa_probe(torch) -> None:
    """Turn off fused attention kernels that do not run on this card (a torch built against another
    aotriton than the one installed fails with 'device kernel image is invalid'), so a long run
    uses math attention instead of crashing at its first full-attention layer."""
    import torch.nn.functional as F
    q = torch.randn(1, 2, 64, 64, device="cuda", dtype=torch.bfloat16, requires_grad=True)
    for name, off in (("efficient", torch.backends.cuda.enable_mem_efficient_sdp),
                      ("flash", torch.backends.cuda.enable_flash_sdp)):
        from torch.nn.attention import SDPBackend, sdpa_kernel
        backend = SDPBackend.EFFICIENT_ATTENTION if name == "efficient" else SDPBackend.FLASH_ATTENTION
        try:
            with sdpa_kernel(backend):
                F.scaled_dot_product_attention(q, q, q, is_causal=True).sum().backward()
            torch.cuda.synchronize()
        except Exception as e:  # noqa: BLE001
            off(False)
            print(f"{name} attention kernel does not run here ({str(e).splitlines()[0][:100]}); "
                  "using the others (math attention needs much more memory: see --max-len)", flush=True)


def main(argv=None) -> int:
    # ROCm: memory-efficient attention on RDNA3 (gfx110X) is behind this flag; without it SDPA falls back
    # to math attention, whose 16 x T x T scores take ~1.6 GB at 7K tokens per full-attention layer
    os.environ.setdefault("TORCH_ROCM_AOTRITON_ENABLE_EXPERIMENTAL", "1")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True, help="HF checkpoint dir or id (Qwen/Qwen3.5-9B or -4B, Apache-2.0)")
    ap.add_argument("--data", required=True, help="folder with train.jsonl and test.jsonl (data.py)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--kinds", default="judge,author")
    ap.add_argument("--max-len", type=int, default=7168, help="tokens; longer examples are skipped and counted")
    ap.add_argument("--max-examples", type=int, help="train on at most this many (after shuffling)")
    ap.add_argument("--epochs", type=float, default=1.0)
    ap.add_argument("--lr", type=float, default=1e-4)
    ap.add_argument("--warmup", type=float, default=0.05, help="share of steps")
    ap.add_argument("--grad-accum", type=int, default=8)
    ap.add_argument("--rank", type=int, default=16)
    ap.add_argument("--alpha", type=int, default=32)
    ap.add_argument("--dropout", type=float, default=0.05)
    ap.add_argument("--top-layers", type=int, default=0, help="adapters in the last K layers only (0: all)")
    ap.add_argument("--quant", choices=["nf4", "int8", "none"], default="nf4")
    ap.add_argument("--eval-every", type=int, default=50, help="optimizer steps between held-out losses")
    ap.add_argument("--eval-examples", type=int, default=120)
    ap.add_argument("--save-every", type=int, default=100, help="optimizer steps between adapter saves")
    ap.add_argument("--hours", type=float, default=0, help="stop and save after this long (0: no limit)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--load-slab-mib", type=float, default=256,
                    help="copy each weight to the GPU in slabs this size through a pinned buffer (0: transformers' own copy)")
    ap.add_argument("--load-trace", type=int, default=0,
                    help="print the RAM breakdown after each of the first N weights loaded (and after any big jump)")
    ap.add_argument("--no-resume", dest="resume", action="store_false",
                    help="start over even if --out has step-N checkpoints (default: continue after the last)")
    ap.add_argument("--device", default="auto", help="auto, cuda (also ROCm), cpu")
    ap.add_argument("--dry-run", action="store_true",
                    help="one training step per length in --ladder (and the longest example); report peak memory")
    ap.add_argument("--ladder", default="2048,4096,6144,7168,8192",
                    help="dry run: token lengths to try, smallest first; stops at the first that runs out of memory")
    ap.add_argument("--embed-cpu", choices=["auto", "on", "off"], default="auto",
                    help="read the input embedding from the checkpoint file on disk (auto: on the card's runs, "
                         "when the embedding is not tied to the output layer)")
    ap.add_argument("--keep-vision", action="store_true", help="keep the vision tower loaded (it is never used)")
    ap.add_argument("--head-bf16", action="store_true", help="keep the output layer in bf16 instead of NF4")
    ap.add_argument("--offload-acts", choices=["on", "off"], default="on",
                    help="keep each checkpointed layer's input in pinned CPU memory (on, default)")
    ap.add_argument("--loss-chunk", type=int, default=256, help="reply positions per output-layer chunk")
    ap.add_argument("--ram-limit-gib", type=float, default=5.0,
                    help="end the run cleanly past this much anonymous RAM, and size steps to stay under it "
                         "(0: no limit; never more than the job's cgroup cap less 0.5)")
    ap.add_argument("--ram-margin-gib", type=float, default=0.75,
                    help="RAM kept free above the offloaded activations when sizing a step")
    a = ap.parse_args(argv)
    a.model = local_model(a.model)

    guard = ram.RamGuard(a.ram_limit_gib, label="train.py")
    guard.mark("start")
    import torch
    from peft import LoraConfig, get_peft_model
    from transformers import AutoConfig, AutoTokenizer

    torch.manual_seed(a.seed)
    device = torch.device("cuda" if (a.device == "auto" and torch.cuda.is_available()) or a.device == "cuda"
                          else "cpu")
    if device.type == "cuda":
        sdpa_probe(torch)
    guard.mark("torch")
    kinds = set(a.kinds.split(","))
    if a.dry_run:  # the ladder sets the lengths tried; keep every real example so the longest is one of them
        a.max_len = max([a.max_len, 1 << 20])
    tok = AutoTokenizer.from_pretrained(a.model)
    enc, skipped = [], 0
    for x in load_examples(os.path.join(a.data, "train.jsonl"), kinds, a.max_examples, a.seed):
        e = encode(tok, x, a.max_len)
        if e:
            enc.append(e)
        else:
            skipped += 1
    held = [e for e in (encode(tok, x, a.max_len)
                        for x in load_examples(os.path.join(a.data, "test.jsonl"), kinds, a.eval_examples, a.seed))
            if e]
    guard.mark("examples")
    train_progs = {e["program"] for e in enc}
    if train_progs & {e["program"] for e in held}:
        raise SystemExit("a program is in both splits; rebuild the data with data.py")
    tokens = sum(len(e["ids"]) for e in enc)
    print(f"train: {len(enc)} examples, {tokens} tokens ({skipped} over --max-len skipped); "
          f"held out: {len(held)}", flush=True)
    if not enc:
        raise SystemExit("no training examples")

    print(json.dumps({"lengths": lengths(enc)}), flush=True)

    dtype = torch.bfloat16
    gpu = (device.index or 0) if device.type == "cuda" else "cpu"
    is_tied = tied(a.model)
    embed_disk = a.embed_cpu == "on" or (a.embed_cpu == "auto" and device.type == "cuda" and not is_tied)
    if embed_disk and is_tied:
        raise SystemExit("--embed-cpu on: this checkpoint ties the embedding to the output layer, which must "
                         "stay on the card; use --embed-cpu off")
    drop_vision = not a.keep_vision
    vram0 = vram_sysfs() if device.type == "cuda" else None
    mcfg = AutoConfig.from_pretrained(a.model)
    cls = lean_model_class(mcfg, embed_disk, drop_vision)
    # one tensor at a time, straight to its device: no module is placed on the CPU, so nothing is
    # upcast to fp32 there (the 9B's embedding alone would be 4 GiB of RAM in fp32)
    kw = {"dtype": dtype, "device_map": {"": gpu}}
    if a.quant != "none":
        from transformers import BitsAndBytesConfig
        skip = ["visual"] + (["lm_head"] if a.head_bf16 or is_tied else [])
        kw["quantization_config"] = (BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                                        bnb_4bit_use_double_quant=True,
                                                        bnb_4bit_compute_dtype=dtype,
                                                        llm_int8_skip_modules=skip)
                                     if a.quant == "nf4" else
                                     BitsAndBytesConfig(load_in_8bit=True, llm_int8_skip_modules=skip))
    install_load_hooks(int(a.load_slab_mib * 2 ** 20), a.load_trace)
    model = cls.from_pretrained(a.model, **kw)
    guard.mark("model_loaded")
    if device.type == "cuda":
        torch.cuda.empty_cache()  # the bf16 staging copies the quantizer freed; VRAM is needed for training
    print(json.dumps({"model_loaded": ram.breakdown()}), flush=True)
    body = backbone_and_head(model)[0]
    if embed_disk:
        del body.embed_tokens  # the placeholder; a plain attribute, not a module, from here on
        body.embed_tokens = MmapRows(a.model)
    for p in model.parameters():
        p.requires_grad_(False)
    model.config.use_cache = False
    targets, trainable_layers = modules(model, a.top_layers)
    cfg = LoraConfig(r=a.rank, lora_alpha=a.alpha, lora_dropout=a.dropout, target_modules=targets,
                     bias="none", task_type="CAUSAL_LM")
    model = get_peft_model(model, cfg)
    offload = a.offload_acts == "on" and device.type == "cuda"
    wrap_layers(backbone_and_head(model)[0], trainable_layers, offload)
    guard.mark("adapters")
    # RAM per token of a training step: every checkpointed layer's input (bf16) when offloaded
    hidden = body.config.hidden_size
    n_layers = len(body.layers)
    a.ram_per_token = (n_layers - min(trainable_layers)) * hidden * 2 if offload and trainable_layers else 0
    a.ram_max_tokens = (max(0, guard.headroom() - int(a.ram_margin_gib * ram.GIB)) // a.ram_per_token
                        if a.ram_per_token and guard.limit else None)
    trainable = sum(p.numel() for p in model.parameters() if p.requires_grad)
    emb = backbone_and_head(model)[1]
    where = "disk (memory map)" if isinstance(emb, MmapRows) else emb.weight.device.type
    print(f"adapters on {len(targets)} modules in {len(trainable_layers)} layers, {trainable / 1e6:.1f}M trainable "
          f"parameters; embedding on {where}, output layer "
          f"{'bf16' if a.head_bf16 or is_tied or a.quant == 'none' else a.quant}", flush=True)
    print(json.dumps({"ram": guard.report(), "ram_per_token_kib": round(a.ram_per_token / 1024, 1),
                      "ram_max_tokens": a.ram_max_tokens}), flush=True)
    if not a.dry_run and a.ram_max_tokens is not None:
        over = [e for e in enc if len(e["ids"]) > a.ram_max_tokens]
        if over:
            enc = [e for e in enc if len(e["ids"]) <= a.ram_max_tokens]
            held = [e for e in held if len(e["ids"]) <= a.ram_max_tokens]
            tokens = sum(len(e["ids"]) for e in enc)
            print(f"{len(over)} examples over the RAM budget ({a.ram_max_tokens} tokens) skipped; "
                  f"{len(enc)} remain", flush=True)
            if not enc:
                raise SystemExit("no training examples fit the RAM budget")
    params = [p for p in model.parameters() if p.requires_grad]
    opt = torch.optim.AdamW(params, lr=a.lr, weight_decay=0.0, betas=(0.9, 0.99))

    if a.dry_run:
        return dry_run(model, opt, enc, tokens, device, a, vram0, guard)

    steps = max(1, math.ceil(len(enc) * a.epochs / a.grad_accum))
    warm = max(1, int(a.warmup * steps))

    def lr_at(k):
        return a.lr * (k / warm if k < warm else 0.5 * (1 + math.cos(math.pi * (k - warm) / max(1, steps - warm))))

    os.makedirs(a.out, exist_ok=True)
    log = open(os.path.join(a.out, "train_log.jsonl"), "a")
    with open(os.path.join(a.out, "args.json"), "w") as f:
        json.dump({**vars(a), "examples": len(enc), "tokens": tokens, "skipped": skipped, "steps": steps,
                   "targets": len(targets), "trainable": trainable}, f, indent=1)

    def held_out():
        model.eval()
        tot = {}
        with torch.no_grad():
            for e in held:
                loss, acc = loss_on(model, e, device, a.loss_chunk)
                t = tot.setdefault(e["kind"], [0.0, 0.0, 0])
                t[0] += loss.item()
                t[1] += acc.item()
                t[2] += 1
        model.train()
        return {k: {"loss": round(v[0] / v[2], 4), "token_acc": round(v[1] / v[2], 4), "n": v[2]}
                for k, v in tot.items()}

    def save(tag, with_opt=False):
        # written under a temporary name and renamed, so a power cut never leaves half a checkpoint
        d = os.path.join(a.out, tag)
        tmp = d + ".tmp"
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
        model.save_pretrained(tmp)
        tok.save_pretrained(tmp)
        if with_opt:
            torch.save(opt.state_dict(), os.path.join(tmp, "optimizer.pt"))
        shutil.rmtree(d, ignore_errors=True)
        os.replace(tmp, d)
        return d

    first = 1
    done = sorted((int(m.group(1)), m.group(0)) for m in
                  (re.fullmatch(r"step-(\d+)", x) for x in (os.listdir(a.out) if a.resume else [])) if m)
    done = [(k, t) for k, t in done if os.path.exists(os.path.join(a.out, t, "optimizer.pt"))]
    if done and done[-1][0] < steps:
        from peft import set_peft_model_state_dict
        from safetensors.torch import load_file
        k, tag = done[-1]
        set_peft_model_state_dict(model, load_file(os.path.join(a.out, tag, "adapter_model.safetensors")))
        opt.load_state_dict(torch.load(os.path.join(a.out, tag, "optimizer.pt"), map_location=device))
        first = k + 1
        print(f"resuming after step {k} of {steps} ({tag})", flush=True)

    rng = random.Random(a.seed)
    order = []
    while len(order) < steps * a.grad_accum:
        xs = list(range(len(enc)))
        rng.shuffle(xs)
        order += xs
    if first == 1:
        base = held_out() if held else {}
        print(json.dumps({"step": 0, "held_out": base}), flush=True)
        log.write(json.dumps({"step": 0, "held_out": base}) + "\n")
    t0, run_loss, run_acc, n = time.time(), 0.0, 0.0, 0
    model.train()
    for step in range(first, steps + 1):
        for g in opt.param_groups:
            g["lr"] = lr_at(step)
        for k in range(a.grad_accum):
            ex = enc[order[(step - 1) * a.grad_accum + k]]
            loss, acc = loss_on(model, ex, device, a.loss_chunk)
            (loss / a.grad_accum).backward()
            run_loss += loss.item()
            run_acc += acc.item()
            n += 1
        torch.nn.utils.clip_grad_norm_(params, 1.0)
        opt.step()
        opt.zero_grad(set_to_none=True)
        row = {"step": step, "of": steps, "lr": lr_at(step), "loss": round(run_loss / n, 4),
               "token_acc": round(run_acc / n, 4), "minutes": round((time.time() - t0) / 60, 1)}
        if device.type == "cuda":
            row["peak_gib"] = round(torch.cuda.max_memory_allocated() / 2**30, 2)
        row["ram_anon_peak_gib"] = round(guard.peak / ram.GIB, 2)
        run_loss, run_acc, n = 0.0, 0.0, 0
        if held and (step % a.eval_every == 0 or step == steps):
            row["held_out"] = held_out()
        print(json.dumps(row), flush=True)
        log.write(json.dumps(row) + "\n")
        log.flush()
        if step % a.save_every == 0:
            save(f"step-{step}", with_opt=True)
        if a.hours and time.time() - t0 > a.hours * 3600:
            print(f"--hours {a.hours} reached at step {step} of {steps}", flush=True)
            break
    d = save("adapter")
    print(f"adapter: {d}", flush=True)
    print(json.dumps({"ram": guard.report()}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

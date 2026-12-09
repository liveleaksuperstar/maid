#!/usr/bin/env python3
"""QLoRA fine-tune of the Qwen3.5 4B on maid's own graded mistakes (docs/FINETUNE.md).

    python bench/finetune/train.py --model Qwen/Qwen3.5-4B --data ft-data --out ft-run [--kinds judge,author]
    python bench/finetune/train.py ... --dry-run     # one step on the longest example: does it fit?

One example is one chat from bench/finetune/data.py; the loss is on the reply only. The prompt is
rendered with the model's own chat template and thinking off, which is what llama-server renders
for maid (`enable_thinking: false`), so the model learns exactly the text it will be asked for.

Memory (8 GB card): the weights are loaded in 4 bits (bitsandbytes NF4), gradients are
checkpointed, and the output layer runs only on the reply's positions: with a 248K vocabulary,
logits for a 7K-token prompt would take 3.5 GB in bf16 alone. --top-layers K puts adapters only in
the last K layers, and since nothing below them needs a gradient, backward stops there.

This script trains; it never runs maid or a sample. Nothing here leaves the machine: the model and
the data are read from local paths (set HF_HUB_OFFLINE=1 once the model is downloaded).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import re
import sys
import time

TARGETS = r"self_attn\.(q|k|v|o)_proj|linear_attn\.(in_proj_qkv|in_proj_z|out_proj)|mlp\.(gate|up|down)_proj"


def load_examples(path: str, kinds: set[str], limit: int | None, seed: int) -> list[dict]:
    xs = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            x = json.loads(line)
            if x["kind"] in kinds:
                xs.append(x)
    random.Random(seed).shuffle(xs)
    return xs[:limit] if limit else xs


def render(tok, messages: list[dict]) -> tuple[str, str]:
    """(prompt, reply): the prompt ends where llama-server's generation prompt ends."""
    prompt = tok.apply_chat_template(messages[:-1], tokenize=False, add_generation_prompt=True,
                                     enable_thinking=False)
    if not prompt.endswith("<think>\n\n</think>\n\n"):
        raise SystemExit("the chat template did not render the empty thinking block llama-server sends; "
                         "check the tokenizer's chat template against the GGUF's (check_env.py)")
    return prompt, messages[-1]["content"] + "<|im_end|>"


def encode(tok, x: dict, max_len: int) -> dict | None:
    prompt, reply = render(tok, x["messages"])
    p = tok(prompt, add_special_tokens=False)["input_ids"]
    r = tok(reply, add_special_tokens=False)["input_ids"]
    if len(p) + len(r) > max_len:
        return None
    return {"ids": p + r, "start": len(p), "kind": x["kind"], "program": x.get("source") or x.get("program")}


def modules(model, top: int) -> list[str]:
    names = []
    layers = set()
    for n, _ in model.named_modules():
        m = re.search(r"language_model\.layers\.(\d+)\.(" + TARGETS + r")$", n) or \
            re.search(r"^model\.layers\.(\d+)\.(" + TARGETS + r")$", n)
        if m:
            names.append((int(m.group(1)), n))
            layers.add(int(m.group(1)))
    if not names:
        raise SystemExit("no adapter targets found: is this a Qwen3.5 checkpoint?")
    keep = set(sorted(layers)[-top:]) if top else layers
    return [n for k, n in names if k in keep]


def backbone_and_head(model):
    """The decoder that returns hidden states, and the output layer, under PEFT's wrapper."""
    m = model.get_base_model() if hasattr(model, "get_base_model") else model
    return m.model, m.get_output_embeddings()


def loss_on(model, ex: dict, device) -> tuple:
    import torch
    import torch.nn.functional as F

    body, head = backbone_and_head(model)
    ids = torch.tensor([ex["ids"]], device=device)
    h = body(input_ids=ids, use_cache=False).last_hidden_state  # [1, T, H]
    s = ex["start"]
    pred = h[0, s - 1:-1]  # position t predicts token t + 1: only the reply's tokens are scored
    logits = head(pred).float()
    gold = ids[0, s:]
    loss = F.cross_entropy(logits, gold)
    acc = (logits.argmax(-1) == gold).float().mean()
    return loss, acc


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
    ap.add_argument("--model", required=True, help="HF checkpoint dir or id (Qwen/Qwen3.5-4B, Apache-2.0)")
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
    ap.add_argument("--device", default="auto", help="auto, cuda (also ROCm), cpu")
    ap.add_argument("--dry-run", action="store_true", help="one step on the longest example, report peak memory")
    a = ap.parse_args(argv)

    import torch
    from peft import LoraConfig, get_peft_model
    from transformers import AutoModelForImageTextToText, AutoTokenizer

    torch.manual_seed(a.seed)
    device = torch.device("cuda" if (a.device == "auto" and torch.cuda.is_available()) or a.device == "cuda"
                          else "cpu")
    if device.type == "cuda":
        sdpa_probe(torch)
    kinds = set(a.kinds.split(","))
    tok = AutoTokenizer.from_pretrained(a.model)
    train_x = load_examples(os.path.join(a.data, "train.jsonl"), kinds, a.max_examples, a.seed)
    test_x = load_examples(os.path.join(a.data, "test.jsonl"), kinds, a.eval_examples, a.seed)
    enc = [e for e in (encode(tok, x, a.max_len) for x in train_x) if e]
    skipped = len(train_x) - len(enc)
    held = [e for e in (encode(tok, x, a.max_len) for x in test_x) if e]
    train_progs = {e["program"] for e in enc}
    if train_progs & {e["program"] for e in held}:
        raise SystemExit("a program is in both splits; rebuild the data with data.py")
    tokens = sum(len(e["ids"]) for e in enc)
    print(f"train: {len(enc)} examples, {tokens} tokens ({skipped} over --max-len skipped); "
          f"held out: {len(held)}", flush=True)
    if not enc:
        raise SystemExit("no training examples")

    dtype = torch.bfloat16
    kw = {"dtype": dtype}
    if a.quant != "none":
        from transformers import BitsAndBytesConfig
        kw["quantization_config"] = (BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                                        bnb_4bit_use_double_quant=True,
                                                        bnb_4bit_compute_dtype=dtype,
                                                        llm_int8_skip_modules=["visual", "lm_head"])
                                     if a.quant == "nf4" else
                                     BitsAndBytesConfig(load_in_8bit=True, llm_int8_skip_modules=["visual", "lm_head"]))
        kw["device_map"] = {"": device.index or 0} if device.type == "cuda" else {"": "cpu"}
    model = AutoModelForImageTextToText.from_pretrained(a.model, **kw)
    if a.quant == "none":
        model.to(device)
    for p in model.parameters():
        p.requires_grad_(False)
    model.config.use_cache = False
    # non-reentrant checkpointing and no input gradients: layers below the lowest adapter keep no graph
    if hasattr(model, "activation_checkpointing_enable"):  # transformers >= 5.2x; the old name is deprecated
        model.activation_checkpointing_enable(activation_checkpointing_kwargs={"use_reentrant": False})
    else:
        model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    targets = modules(model, a.top_layers)
    cfg = LoraConfig(r=a.rank, lora_alpha=a.alpha, lora_dropout=a.dropout, target_modules=targets,
                     bias="none", task_type="CAUSAL_LM")
    model = get_peft_model(model, cfg)
    trainable = sum(p.numel() for p in model.parameters() if p.requires_grad)
    print(f"adapters on {len(targets)} modules, {trainable / 1e6:.1f}M trainable parameters", flush=True)
    params = [p for p in model.parameters() if p.requires_grad]
    opt = torch.optim.AdamW(params, lr=a.lr, weight_decay=0.0, betas=(0.9, 0.99))

    if a.dry_run:
        ex = max(enc, key=lambda e: len(e["ids"]))
        if device.type == "cuda":
            torch.cuda.reset_peak_memory_stats()
        t0 = time.time()
        model.train()
        loss, _ = loss_on(model, ex, device)
        loss.backward()
        opt.step()
        opt.zero_grad(set_to_none=True)
        peak = torch.cuda.max_memory_allocated() / 2**30 if device.type == "cuda" else float("nan")
        total = torch.cuda.get_device_properties(device).total_memory / 2**30 if device.type == "cuda" else float("nan")
        print(json.dumps({"dry_run": True, "tokens": len(ex["ids"]), "seconds": round(time.time() - t0, 1),
                          "loss": round(loss.item(), 4), "peak_gib": round(peak, 2), "card_gib": round(total, 2),
                          "est_hours_per_epoch": round((time.time() - t0) * tokens / len(ex["ids"]) / 3600, 1)}))
        return 0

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
                loss, acc = loss_on(model, e, device)
                t = tot.setdefault(e["kind"], [0.0, 0.0, 0])
                t[0] += loss.item()
                t[1] += acc.item()
                t[2] += 1
        model.train()
        return {k: {"loss": round(v[0] / v[2], 4), "token_acc": round(v[1] / v[2], 4), "n": v[2]}
                for k, v in tot.items()}

    def save(tag):
        d = os.path.join(a.out, tag)
        model.save_pretrained(d)
        tok.save_pretrained(d)
        return d

    rng = random.Random(a.seed)
    order = []
    while len(order) < steps * a.grad_accum:
        xs = list(range(len(enc)))
        rng.shuffle(xs)
        order += xs
    base = held_out() if held else {}
    print(json.dumps({"step": 0, "held_out": base}), flush=True)
    log.write(json.dumps({"step": 0, "held_out": base}) + "\n")
    t0, run_loss, run_acc, n = time.time(), 0.0, 0.0, 0
    model.train()
    for step in range(1, steps + 1):
        for g in opt.param_groups:
            g["lr"] = lr_at(step)
        for k in range(a.grad_accum):
            ex = enc[order[(step - 1) * a.grad_accum + k]]
            loss, acc = loss_on(model, ex, device)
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
        run_loss, run_acc, n = 0.0, 0.0, 0
        if held and (step % a.eval_every == 0 or step == steps):
            row["held_out"] = held_out()
        print(json.dumps(row), flush=True)
        log.write(json.dumps(row) + "\n")
        log.flush()
        if step % a.save_every == 0:
            save(f"step-{step}")
        if a.hours and time.time() - t0 > a.hours * 3600:
            print(f"--hours {a.hours} reached at step {step} of {steps}", flush=True)
            break
    d = save("adapter")
    print(f"adapter: {d}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

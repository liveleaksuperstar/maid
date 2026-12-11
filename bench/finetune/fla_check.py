#!/usr/bin/env python3
"""Is flash-linear-attention safe to train with here? Same numbers as transformers' own code?

    python bench/finetune/fla_check.py [--device cuda]      # exit 0: use it; 1: uninstall it

Qwen3.5's Gated DeltaNet layers run transformers' pure-PyTorch chunked delta rule unless the
`fla` package is installed, in which case transformers calls fla's Triton kernel instead. The
PyTorch version is slow and memory-hungry (the 9B dry run: 83 s and 2.2 GiB of activations for one
2K-token step on the RX 7600). fla is much faster, but its kernels are Triton code compiled for
the card, and ROCm on a gfx1102 consumer card is not what they are tested on. So before training
with it: run both on the same random inputs, forward and backward, and compare.

Each side runs in its own process (the choice is made when transformers is imported); the
reference hides fla from the import system.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

SHAPES = dict(b=1, t=1024, hk=4, hv=8, dk=128, dv=128)  # 9B: 16 key heads, 32 value heads, dims 128


def run(side: str, device: str, out: str) -> None:
    if side == "ref":
        sys.modules["fla"] = None  # importlib then raises ImportError: transformers keeps its own code
    import torch
    from transformers.models.qwen3_5 import modeling_qwen3_5 as m

    torch.manual_seed(0)
    s = SHAPES
    dt = torch.bfloat16
    q = torch.randn(s["b"], s["t"], s["hv"], s["dk"], device=device, dtype=dt, requires_grad=True)
    k = torch.randn(s["b"], s["t"], s["hv"], s["dk"], device=device, dtype=dt, requires_grad=True)
    v = torch.randn(s["b"], s["t"], s["hv"], s["dv"], device=device, dtype=dt, requires_grad=True)
    g = (-torch.rand(s["b"], s["t"], s["hv"], device=device) * 0.5).requires_grad_(True)
    beta = torch.rand(s["b"], s["t"], s["hv"], device=device, dtype=dt).requires_grad_(True)
    o, _ = m.torch_chunk_gated_delta_rule(q, k, v, g=g, beta=beta, use_qk_l2norm_in_kernel=True)
    gy = torch.randn_like(o)
    (o.float() * gy.float()).sum().backward()
    torch.save({"o": o.detach().float().cpu(), **{f"d{n}": t.grad.float().cpu() for n, t in
                                                  (("q", q), ("k", k), ("v", v), ("g", g), ("beta", beta))}}, out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--device", default="cuda")
    ap.add_argument("--tol", type=float, default=0.05, help="max |diff| / max |ref|, per tensor")
    ap.add_argument("--side", choices=["ref", "fla"], help=argparse.SUPPRESS)
    ap.add_argument("--out", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if a.side:
        run(a.side, a.device, a.out)
        return 0
    import importlib.util
    if importlib.util.find_spec("fla") is None:
        print(json.dumps({"fla": "not installed"}))
        return 1
    import torch
    with tempfile.TemporaryDirectory() as d:
        res = {}
        for side in ("ref", "fla"):
            p = os.path.join(d, side + ".pt")
            r = subprocess.run([sys.executable, os.path.abspath(__file__), "--side", side, "--device", a.device,
                                "--out", p], capture_output=True, text=True, check=False)
            if r.returncode != 0:
                print(json.dumps({"fla_ok": False, "side": side, "error": r.stderr[-1500:]}))
                return 1
            res[side] = torch.load(p)
    errs = {}
    for k, ref in res["ref"].items():
        got = res["fla"][k]
        scale = ref.abs().max().item() or 1.0
        errs[k] = round((got - ref).abs().max().item() / scale, 4) if got.shape == ref.shape else None
    ok = all(e is not None and e <= a.tol for e in errs.values())
    print(json.dumps({"fla_ok": ok, "rel_err": errs, "tol": a.tol}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

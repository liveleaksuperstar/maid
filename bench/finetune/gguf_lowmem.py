#!/usr/bin/env python3
"""llama.cpp's convert_hf_to_gguf.py, with the big tables written in row chunks (fits 6 GB of RAM).

    python bench/finetune/gguf_lowmem.py --llama-cpp ~/llama.cpp -- MODEL_DIR --outtype bf16 --no-mtp --outfile X.gguf

Stock conversion turns each tensor into fp32 as a whole before writing it. For the 9B that is the
token embedding and the separate output layer, each 248,320 x 4,096: 3.8 GiB in fp32 plus the
bf16 copy and the rounding temporaries, so the converter peaks near 8 GiB. That is over the PC's
6 GB per-job cap (docs/FINETUNE.md, "System RAM").

This runs the same converter with one change: a token-embedding or output tensor larger than
--chunk-mib (fp32) is handed to the writer as a gguf.LazyChunkedTensor whose chunks read a slab of
rows straight from the safetensors file and round it on its own. Rows never span a chunk and the
quantization blocks never span a row, so the bytes written are the same as the stock converter's;
tests/test_finetune_export.py checks that on a stand-in with the 9B's table sizes.

Only those two tables are chunked, and only when the converter passes them through unchanged
(same name in the checkpoint, same shape). For Qwen3.5 they are copied as they are. A model whose
converter transforms them is converted the stock way, with a warning.

Needs a llama.cpp whose gguf-py has LazyChunkedTensor (December 2026 or newer); an older checkout
stops with a message instead of running the stock path, since that path is the one that does not
fit. A RAM guard (ram.py) ends the run with exit code 3 before the job's memory cap would.
"""

from __future__ import annotations

import argparse
import functools
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def _index(model_dir: str) -> dict[str, tuple[str, str, list[int]]]:
    """tensor name -> (shard path, dtype, shape), from the shards' own headers."""
    out = {}
    for shard in sorted(glob.glob(os.path.join(model_dir, "*.safetensors"))):
        with open(shard, "rb") as f:
            n = int.from_bytes(f.read(8), "little")
            hdr = json.loads(f.read(n))
        for k, v in hdr.items():
            if k != "__metadata__":
                out[k] = (shard, v["dtype"], v["shape"])
    return out


def _rows(shard: str, name: str, r0: int, r1: int):
    import numpy as np
    from safetensors import safe_open
    with safe_open(shard, "pt") as f:
        x = f.get_slice(name)[r0:r1]
    return x.float().numpy().astype(np.float32, copy=False)


def install(chunk_bytes: int, model_dir: str, log=print) -> None:
    """Patch the converter's ModelBase so big embedding/output tables are written in chunks."""
    import gguf
    from conversion import base

    if not hasattr(gguf, "LazyChunkedTensor"):
        raise SystemExit("this llama.cpp's gguf-py has no LazyChunkedTensor: update llama.cpp "
                         "(the stock converter needs ~8 GiB of RAM for the 9B's tables)")
    index = _index(model_dir)
    ModelBase = base.ModelBase
    if getattr(ModelBase, "_maid_lowmem", False):
        return
    orig = ModelBase.prepare_tensors

    def chunked(self, name: str, new_name: str, t):
        big = len(t.shape) == 2 and t.shape[0] * t.shape[1] * 4 > chunk_bytes
        if not big:
            return t
        table = any(self.match_model_tensor_name(new_name, key, None)
                    for key in (gguf.MODEL_TENSOR.TOKEN_EMBD, gguf.MODEL_TENSOR.OUTPUT))
        src = index.get(name)
        if src is None:  # the converter may drop a wrapper prefix (model.language_model.x -> model.x)
            leaf = ".".join(name.split(".")[-2:])
            hits = [k for k, v in index.items() if k.endswith("." + leaf) and list(v[2]) == list(t.shape)]
            if len(hits) == 1:
                name, src = hits[0], index[hits[0]]
        if not table or src is None or list(src[2]) != list(t.shape) or src[1] not in ("BF16", "F16", "F32"):
            log(f"gguf_lowmem: {name} -> {new_name} {tuple(t.shape)} is converted whole (not a plain table copy)")
            return t
        rows, cols = t.shape
        step = max(1, chunk_bytes // (cols * 4))
        chunks = [functools.partial(_rows, src[0], name, r, min(r + step, rows)) for r in range(0, rows, step)]
        log(f"gguf_lowmem: {new_name} {rows}x{cols} in {len(chunks)} chunks of {step} rows")
        return gguf.LazyChunkedTensor(chunks, (rows, cols), "float32")

    def prepare_tensors(self):
        if not getattr(self, "_maid_wrapped", False):
            inner = self.modify_tensors

            def modify_tensors(data_torch, name, bid):
                for new_name, t in inner(data_torch, name, bid):
                    yield new_name, chunked(self, name, new_name, t)
            self.modify_tensors = modify_tensors
            self._maid_wrapped = True
        return orig(self)

    ModelBase.prepare_tensors = prepare_tensors
    ModelBase._maid_lowmem = True

    pre = os.environ.get("MAID_GGUF_TEST_PRE")  # tests only: the stand-in's tokenizer has no known hash
    if pre:
        for cls in vars(base).values():
            if isinstance(cls, type) and "get_vocab_base_pre" in vars(cls):
                cls.get_vocab_base_pre = lambda self, tokenizer, _p=pre: _p


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    rest = argv[argv.index("--") + 1:] if "--" in argv else []
    own = argv[:argv.index("--")] if "--" in argv else argv
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--llama-cpp", required=True, help="llama.cpp checkout (convert_hf_to_gguf.py, gguf-py)")
    ap.add_argument("--chunk-mib", type=float, default=256, help="fp32 size of one chunk (default 256)")
    ap.add_argument("--ram-limit-gib", type=float, default=5.0, help="RAM guard: anonymous memory limit")
    a = ap.parse_args(own)
    if not rest:
        ap.error("give the converter's arguments after --")
    model_dir = next((x for x in rest if not x.startswith("-") and os.path.isdir(x)), None)
    if model_dir is None:
        ap.error("no model folder among the converter's arguments")

    sys.path.insert(0, HERE)
    import ram
    guard = ram.RamGuard(a.ram_limit_gib, label="gguf_lowmem")

    llama = os.path.abspath(os.path.expanduser(a.llama_cpp))
    sys.path[:0] = [os.path.join(llama, "gguf-py"), llama]
    install(int(a.chunk_mib * 2 ** 20), model_dir)
    import convert_hf_to_gguf as conv
    sys.argv = [os.path.join(llama, "convert_hf_to_gguf.py"), *rest]
    conv.main()
    print(json.dumps({"gguf_lowmem": guard.report()}), flush=True)
    guard.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Just enough of a GGUF header to size a model: attention shape and tensor sizes.

`maid serve` sized the KV cache from the file size alone (64 KiB a token for a 9B), which is
right for a model whose every layer is attention. Qwen3.5 is hybrid: one layer in four
(`full_attention_interval`) keeps a KV cache, the others a small fixed recurrent state, so the
9B needs 32 KiB a token, and the old estimate refused it on an 8 GB card where it fits.
llama.cpp also keeps the input embedding table in system RAM when the model has a separate
output matrix. Measured on an RX 7600 (8 GiB), 16K context: Qwen3.5-4B Q4_K_M 3.19 GiB of
VRAM, Huihui-Qwen3.5-9B Q4_K_M 5.38 GiB.

Only the header is read (key-value metadata and the tensor table); nothing is loaded. Any
parse problem returns None and the caller falls back to the file-size estimate.
"""

from __future__ import annotations

import os
import struct

_SCALAR = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d"}
_STRING, _ARRAY = 8, 9
MAX_KV = 1 << 16
MAX_TENSORS = 1 << 16
MAX_ARRAY_KEEP = 4096  # longer arrays (the tokenizer's) are skipped, not kept
MAX_STRING = 1 << 26
MAX_LAYERS = 4096  # real models have tens to a few hundred; a larger count is a damaged or crafted header
ALIGN = 32


class _Bad(Exception):
    pass


class _Reader:
    def __init__(self, f):
        self.f = f

    def take(self, fmt: str):
        n = struct.calcsize(fmt)
        b = self.f.read(n)
        if len(b) != n:
            raise _Bad("truncated")
        return struct.unpack(fmt, b)

    def string(self, keep: bool = True) -> str | None:
        (n,) = self.take("<Q")
        if n > MAX_STRING:
            raise _Bad("string too long")
        if not keep:
            self.f.seek(n, 1)
            return None
        b = self.f.read(n)
        if len(b) != n:
            raise _Bad("truncated")
        return b.decode("utf-8", "replace")

    def value(self, t: int, keep: bool = True):
        if t == _STRING:
            return self.string(keep)
        if t == _ARRAY:
            et, n = self.take("<IQ")
            if et in _SCALAR and (not keep or n > MAX_ARRAY_KEEP):
                self.f.seek(struct.calcsize(_SCALAR[et]) * n, 1)
                return None
            if n > 1 << 24:
                raise _Bad("array too long")
            out = [self.value(et, keep and n <= MAX_ARRAY_KEEP) for _ in range(n)]
            return out if keep and n <= MAX_ARRAY_KEEP else None
        if t not in _SCALAR:
            raise _Bad(f"type {t}")
        return self.take(_SCALAR[t])[0]


def read(path: str) -> tuple[dict, dict[str, int]] | None:
    """(metadata, tensor name -> bytes in the file), or None when the header cannot be read."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if f.read(4) != b"GGUF":
                return None
            r = _Reader(f)
            (version,) = r.take("<I")
            if version < 2:
                return None
            n_tensors, n_kv = r.take("<QQ")
            if n_kv > MAX_KV or n_tensors > MAX_TENSORS:
                return None
            meta: dict = {}
            for _ in range(n_kv):
                key = r.string()
                (t,) = r.take("<I")
                keep = not key.startswith("tokenizer.")
                meta[key] = r.value(t, keep)
            infos = []
            for _ in range(n_tensors):
                name = r.string()
                (nd,) = r.take("<I")
                if nd > 8:
                    return None
                r.take(f"<{nd}Q")
                _typ, off = r.take("<IQ")
                infos.append((off, name))
            align = meta.get("general.alignment") if isinstance(meta.get("general.alignment"), int) else ALIGN
            base = (f.tell() + align - 1) // align * align
    except (OSError, _Bad, struct.error, UnicodeError, MemoryError):
        return None
    infos.sort()
    sizes: dict[str, int] = {}
    for i, (off, name) in enumerate(infos):
        end = infos[i + 1][0] if i + 1 < len(infos) else size - base
        if end < off:
            return None
        sizes[name] = end - off
    return meta, sizes


def kv_per_token(meta: dict) -> int | None:
    """Bytes of f16 K and V cache per token, over the layers that keep one; None when the
    metadata does not say."""
    arch = meta.get("general.architecture")
    if not isinstance(arch, str):
        return None
    g = lambda k: meta.get(f"{arch}.{k}")  # noqa: E731
    layers, hkv, klen = g("block_count"), g("attention.head_count_kv"), g("attention.key_length")
    vlen = g("attention.value_length") or klen
    if not isinstance(layers, int) or not 0 < layers <= MAX_LAYERS:
        return None
    if klen is None:  # older files: head size from the embedding width
        emb, heads = g("embedding_length"), g("attention.head_count")
        if not isinstance(emb, int) or not isinstance(heads, int) or heads <= 0:
            return None
        klen = vlen = emb // heads
    interval = g("full_attention_interval")
    attn = [i for i in range(layers) if not (isinstance(interval, int) and interval > 1) or (i + 1) % interval == 0]
    if isinstance(hkv, list):  # per-layer counts; 0 marks a layer without attention
        per = [hkv[i] if i < len(hkv) and isinstance(hkv[i], int) else 0 for i in attn]
    elif isinstance(hkv, int) and hkv > 0:
        per = [hkv] * len(attn)
    else:
        return None
    return sum(per) * (klen + vlen) * 2


def gpu_weights(sizes: dict[str, int]) -> int:
    """Bytes of weights that go to the card: all but the input embeddings, which llama.cpp keeps
    in system RAM unless the output layer shares them (no separate output.weight)."""
    total = sum(sizes.values())
    if "output.weight" in sizes:
        total -= sizes.get("token_embd.weight", 0)
    return total

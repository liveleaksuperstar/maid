#!/usr/bin/env python3
"""A tiny random Qwen3.5 with the 9B's layout, for testing the fine-tune scripts without a download.

    python bench/finetune/tiny.py OUT [--tied]

Same architecture class (Qwen3_5ForConditionalGeneration), the same mix of Gated DeltaNet and
full-attention layers (every 4th), a separate output layer (untied, as in the 9B) and a small
vision tower, so every module name train.py and export.py look for exists. The tokenizer is a
byte-level BPE trained on a few lines, with a chat template that renders like Qwen3.5's with
thinking off. The weights are random: this checks plumbing, never quality.
"""

from __future__ import annotations

import argparse
import os
import sys

TEMPLATE = (
    "{% for m in messages %}<|im_start|>{{ m['role'] }}\n{{ m['content'] }}<|im_end|>\n{% endfor %}"
    "{% if add_generation_prompt %}<|im_start|>assistant\n"
    "{% if enable_thinking is defined and enable_thinking is false %}<think>\n\n</think>\n\n{% endif %}"
    "{% endif %}")


def make(out: str, tied: bool = False, layers: int = 8, hidden: int = 64, vocab: int = 512) -> str:
    import torch
    from tokenizers import Tokenizer, decoders, models, pre_tokenizers, trainers
    from transformers import AutoModelForImageTextToText, PreTrainedTokenizerFast
    from transformers.models.qwen3_5 import Qwen3_5Config

    special = ["<|endoftext|>", "<|im_start|>", "<|im_end|>", "<think>", "</think>"]
    tk = Tokenizer(models.BPE())
    tk.pre_tokenizer = pre_tokenizers.ByteLevel(add_prefix_space=False)
    tk.decoder = decoders.ByteLevel()
    text = ['{"verdicts": [{"reason": "The cited lines show this.", "line": "call 0x1040", "supported": true}]}',
            "EVIDENCE: sub_1149 calls puts at 0x1160. CLAIMS: 1. sub_1149 prints a message.",
            "You are maid's judge. Decide whether each claim is supported by the evidence."] * 20
    tk.train_from_iterator(text, trainers.BpeTrainer(vocab_size=vocab - 8, special_tokens=special,
                                                     initial_alphabet=pre_tokenizers.ByteLevel.alphabet()))
    tok = PreTrainedTokenizerFast(tokenizer_object=tk, eos_token="<|im_end|>", pad_token="<|endoftext|>")
    tok.chat_template = TEMPLATE
    n = len(tok)
    types = ["full_attention" if (i + 1) % 4 == 0 else "linear_attention" for i in range(layers)]
    cfg = Qwen3_5Config(
        text_config=dict(hidden_size=hidden, intermediate_size=hidden * 3, num_hidden_layers=layers,
                         num_attention_heads=4, num_key_value_heads=2, head_dim=16, vocab_size=n,
                         layer_types=types, full_attention_interval=4, linear_num_key_heads=2,
                         linear_num_value_heads=4, linear_key_head_dim=16, linear_value_head_dim=16,
                         linear_conv_kernel_dim=4, tie_word_embeddings=tied, max_position_embeddings=65536,
                         rope_parameters={"mrope_interleaved": True, "mrope_section": [1, 1, 0],
                                          "rope_type": "default", "rope_theta": 10000000,
                                          "partial_rotary_factor": 0.25}),
        vision_config=dict(depth=1, hidden_size=32, intermediate_size=64, num_heads=2, out_hidden_size=hidden,
                           patch_size=16, spatial_merge_size=2, temporal_patch_size=2,
                           num_position_embeddings=64),
        tie_word_embeddings=tied)
    torch.manual_seed(0)
    model = AutoModelForImageTextToText.from_config(cfg, dtype=torch.bfloat16)
    os.makedirs(out, exist_ok=True)
    model.save_pretrained(out, safe_serialization=True)
    tok.save_pretrained(out)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out")
    ap.add_argument("--tied", action="store_true")
    a = ap.parse_args(argv)
    print(make(a.out, a.tied))
    return 0


if __name__ == "__main__":
    sys.exit(main())

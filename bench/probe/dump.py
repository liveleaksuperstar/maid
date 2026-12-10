#!/usr/bin/env python3
"""Activations for a truth probe: what the 4B's hidden state says about a claim before it answers.

    python bench/probe/dump.py --model ~/models/Qwen3.5-4B --out probe/acts \
        --bank bench/accuracy/combo-4b-20261209-size.jsonl:bench/accuracy/combo-4b-20261209-size.db \
        --corpus ~/maid-eval/selfplay

Stop llama-server first: the model is loaded once more here, in 4 bits (about 4 GiB).

For every graded claim this rebuilds the request review sends the judge for that claim alone
(`verify.judge_claims`, as `maid accuracy replay` and bench/finetune/data.py do), renders it with
the checkpoint's chat template up to the point where the model would start its answer, runs one
forward pass and keeps the hidden state of the last token at every --every-th layer. No text is
generated. The judge's written verdict is a weak signal (AUROC 0.62 to 0.68 on five graded
runs, about what counting the claim's words gives); the literature reports 0.83 to 0.95 for a
linear probe on the same information before it is written (docs/ACCURACY.md, "Truth probe").
Whether that holds for claims about disassembly is what this measures.

Writes OUT.npz (X: claims x layers x hidden, float16; layers: the layer numbers) and
OUT.rows.jsonl (one bank row per claim, in the same order, with "source": the bank or corpus it
came from). bench/probe/fit.py trains and tests the probe on them.

--bank BANK.jsonl:RUN.db takes a graded bank and the database of the run it was drawn from.
--corpus DIR takes a self-play corpus (DIR/bank.jsonl, DIR/<program>/runs/<build>/maid.db).
Only torch, transformers and numpy are needed, as for bench/finetune; maid itself imports none.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))

from maid import accuracy  # noqa: E402
from maid.db import get_meta  # noqa: E402
from maid.evidence import EvidenceStore  # noqa: E402
from maid.llm import OpenAICompatModel  # noqa: E402
from maid.validator import Validator  # noqa: E402
from maid.verify import judge_claims  # noqa: E402


class Recorder(OpenAICompatModel):
    """A judge that sends nothing: it keeps the request review would send and answers 'no verdict'."""

    def __init__(self):
        super().__init__("http://127.0.0.1:9/v1")
        self.calls: list[list[dict]] = []

    def _chat(self, messages, schema, max_tokens=None, retry=True, kind="act", meta=None, purpose="author"):
        self.calls.append(messages)
        raise KeyError("recorder")  # judge_explained turns this into no verdict


def connect_ro(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{os.path.abspath(path)}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return con


def requests_for(rows: list[dict], con: sqlite3.Connection, source: str) -> list[tuple[dict, list[dict]]]:
    """(row, judge messages) for each graded row whose claim today's validator still accepts.
    One claim per request, so a claim's state does not depend on which claims it was listed with."""
    store = EvidenceStore(con, get_meta(con, "sha256") or "")
    validator = Validator(store, None)
    out = []
    for r in rows:
        if r.get("true") is None:
            continue
        v = validator.check(r["claim"])
        if not v.ok:
            continue
        rec = Recorder()
        judge_claims(store, rec, [v.claim], accuracy.proven_ids(con, store.sha, r["task"]))
        if rec.calls:  # the first request is the full one; a judge with no verdict asks again with half
            out.append(({**r, "source": source}, rec.calls[0]))
    return out


def gather(banks: list[str], corpora: list[str]) -> list[tuple[dict, list[dict]]]:
    items = []
    for spec in banks:
        bank, _, db = spec.rpartition(":")
        if not bank:
            raise SystemExit(f"--bank wants BANK.jsonl:RUN.db, got {spec}")
        name = os.path.splitext(os.path.basename(bank))[0]
        rows = [dict(r, program=r.get("program") or name.split("-")[0]) for r in accuracy.load(bank)]
        items += requests_for(rows, connect_ro(db), name)
    for corpus in corpora:
        by_run: dict[tuple[str, str], list[dict]] = {}
        for r in accuracy.load(os.path.join(corpus, "bank.jsonl")):
            by_run.setdefault((r["program"], r["build"]), []).append(r)
        for (prog, build), rows in sorted(by_run.items()):
            db = os.path.join(corpus, prog, "runs", build, "maid.db")
            if os.path.isfile(db):
                items += requests_for(rows, connect_ro(db), os.path.basename(os.path.normpath(corpus)))
    return items


def render(tok, messages: list[dict]) -> str:
    """The prompt as llama-server sends it: thinking off, ending where the answer starts."""
    return tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True, enable_thinking=False)


def pick_layers(n_layers: int, every: int) -> list[int]:
    """Hidden-state indices to keep: index 0 is the embedding output, n_layers the last block."""
    return sorted(set(range(every, n_layers + 1, every)) | {n_layers})


def collect(items, encode, forward, layers: list[int], max_len: int, log=print):
    """X[claim][layer] = hidden state of the last prompt token. encode(messages) -> token ids;
    forward(ids) -> one vector per hidden-state index. Requests over max_len tokens are skipped:
    cutting one would remove either the evidence or the claim."""
    import numpy as np

    X, rows, skipped, t0 = [], [], 0, time.time()
    for k, (row, messages) in enumerate(items):
        ids = encode(messages)
        if len(ids) > max_len:
            skipped += 1
            continue
        hs = forward(ids)
        X.append(np.stack([np.asarray(hs[i], dtype=np.float32) for i in layers]).astype(np.float16))
        rows.append(row)
        if (k + 1) % 50 == 0:
            log(f"{k + 1}/{len(items)} claims, {time.time() - t0:.0f} s", flush=True)
    return (np.stack(X) if X else np.zeros((0, len(layers), 0), np.float16)), rows, skipped


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", required=True, help="the checkpoint folder (the one the GGUF was made from)")
    ap.add_argument("--out", required=True, help="prefix: OUT.npz and OUT.rows.jsonl")
    ap.add_argument("--bank", action="append", default=[], help="BANK.jsonl:RUN.db (repeatable)")
    ap.add_argument("--corpus", action="append", default=[], help="a self-play corpus folder (repeatable)")
    ap.add_argument("--every", type=int, default=2, help="keep every N-th layer (and the last)")
    ap.add_argument("--max-len", type=int, default=6144, help="skip requests longer than this many tokens")
    ap.add_argument("--quant", choices=["nf4", "none"], default="nf4")
    ap.add_argument("--device", default="auto")
    ap.add_argument("--limit", type=int, help="only the first N claims (a smoke test)")
    a = ap.parse_args(argv)

    items = gather(a.bank, a.corpus)
    if a.limit:
        items = items[:a.limit]
    print(f"{len(items)} graded claims with a judge request", flush=True)
    if not items:
        return 1

    import numpy as np
    import torch
    from transformers import AutoModelForImageTextToText, AutoTokenizer

    device = torch.device("cuda" if (a.device == "auto" and torch.cuda.is_available()) or a.device == "cuda" else "cpu")
    tok = AutoTokenizer.from_pretrained(a.model)
    kw = {"dtype": torch.bfloat16}
    if a.quant == "nf4":
        from transformers import BitsAndBytesConfig
        kw["quantization_config"] = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                                       bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=torch.bfloat16,
                                                       llm_int8_skip_modules=["visual", "lm_head"])
        kw["device_map"] = {"": device.index or 0} if device.type == "cuda" else {"": "cpu"}
    model = AutoModelForImageTextToText.from_pretrained(a.model, **kw)
    if a.quant == "none":
        model.to(device)
    model.eval()
    body = model.model  # the decoder that returns hidden states (as bench/finetune/train.py uses it)

    def encode(messages):
        return tok(render(tok, messages), add_special_tokens=False)["input_ids"]

    @torch.no_grad()
    def forward(ids):
        out = body(input_ids=torch.tensor([ids], device=device), use_cache=False, output_hidden_states=True)
        return [h[0, -1].float().cpu().numpy() for h in out.hidden_states]

    n_layers = len(forward(encode(items[0][1]))) - 1
    layers = pick_layers(n_layers, a.every)
    X, rows, skipped = collect(items, encode, forward, layers, a.max_len)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    np.savez_compressed(a.out + ".npz", X=X, layers=np.array(layers))
    accuracy.save(a.out + ".rows.jsonl", rows)
    print(json.dumps({"claims": len(rows), "skipped_too_long": skipped, "layers": layers,
                      "hidden": int(X.shape[2]) if len(rows) else 0,
                      "true": sum(bool(r["true"]) for r in rows), "out": a.out + ".npz"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

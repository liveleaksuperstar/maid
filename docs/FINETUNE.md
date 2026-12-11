# Fine-tuning Qwen3.5 (9B, or the 4B) on its own mistakes

maid's default model is Qwen3.5 9B; the 4B is the smaller option. Everything here works for both
(`--model` picks the checkpoint); the 9B needs the low-memory settings below to train on an 8 GB card.

maid's judge and author are the same model. The prompt rules, the validator and the code
checks catch most wrong claims, but some kinds pass all of them: a guessed purpose for a callee,
swapped argument roles, an opcode that "doubles" when it triples. [SELFPLAY.md](SELFPLAY.md)
produces thousands of such claims graded without a person. This folder turns them into a LoRA
fine-tune that runs on one 8 GB card, and measures it on the hand-graded banks, which it
never trains on.

## Your own model

Anyone can fine-tune their own local model with maid; nothing here needs our data. One command goes
from nothing to a tuned GGUF that `maid serve` loads, measured against the untuned one:

```bash
pip install -e .            # maid itself, then the training packages (step 0 below)
bench/finetune/train-own.sh Qwen/Qwen3.5-4B ~/my-model --llama-cpp ~/llama.cpp --programs 120 \
    [--sources my-projects.json] [-- --kinds judge --max-len 4096]
maid serve ~/my-model/gguf/qwen3.5-4b-maid-Q4_K_M.gguf
```

It converts the base model to a GGUF, generates `--programs` self-play programs with answer keys,
fetches and builds your own projects (`--sources`, recipes in `bench/corpus/sources.json`'s format;
CORPUS.md, "Your own projects"), lets the untuned model analyse every build with recording on,
grades its claims, builds the data (`data.py`), trains, exports the tuned GGUF next to the control,
and judges both on the held-out programs (`compare.md`). Every step resumes. Any Hugging Face causal
LM works ("Another base model"); arguments after `--` go to `train.py`, so the low-memory settings
below apply. Graded programs need source: a binary with no source has no answer key, so it can be
analysed but not trained on.

Everything lands in the output folder, which the script refuses to put inside a git work tree.
`.gitignore` covers weights, adapters and fine-tuning folders, and `tests/test_no_training_files.py`
fails if any are tracked: maid ships the tools, never a trained model or its data. Ours stay on
the machine that made them, and so do yours.

## What is trained

| Role | Example | Target | Why it is safe to learn |
|---|---|---|---|
| judge | the exact request review sends the judge (`verify.judge_claims`), rebuilt from the run's database the way `maid accuracy replay` does | the grader's verdict per claim, with a reason naming the kind of check that failed ("the callee's purpose is guessed") | the grader's "false" matched every hand grade so far (27 of 27); its "true" matched about 93% |
| author | a claim batch the model wrote during a self-play run, recorded with `--record` | the same reply with every claim the grader marked false, or the validator rejected, taken out; open claims stay only if review kept them | the model is shown only text it wrote itself, minus its mistakes (rejection-sampling fine-tuning) |

The judge's reasons never use the answer key's names (`run_it`, `check_password`): the judge sees
a stripped build, and a target that names what it cannot see would teach it to invent names.

Training data comes from three pools, all graded without a person ([CORPUS.md](CORPUS.md)):
self-play programs (bench/selfplay), open-source projects built many ways, and leaked-source
malware families built the same way on the analysis PC. Real samples from MalwareBazaar are a test
set only. The split is by program for self-play and by project or malware family for the rest (one
group is never on both sides), and some groups are always held out (`holdout` in
bench/corpus/sources.json, `data.py --test-groups`).

The split is by program: no held-out program's code is in training. `data.py` refuses any run whose
binary is the hand-graded `combo` (by SHA-256), so the banks in `bench/accuracy/` stay a clean
measure of whether training on generated programs helps on a real one.

## Hardware: why it fits 8 GB

The RX 7600 (gfx1102, 8 GB) trains it; the M2 MacBook is not needed (maid stays single-machine). The
card also drives the desktop, which holds about 1.1 GB at idle, so a run has about 6.5 GiB.

The 9B (Qwen/Qwen3.5-9B: 32 layers, hidden 4096, MLP 12288, a 248,320-token vocabulary, an output
layer separate from the embedding, a 0.41B vision tower) as `train.py` loads it:

| Part | 9B with the old settings | 9B, default settings |
|---|---|---|
| 32 decoder layers (6.9B parameters) in NF4 | 3.6 GB | 3.6 GB |
| input embedding (1.02B parameters) | 2.0 GB bf16 on the card | 0 on the card (CPU, a row lookup) |
| output layer (1.02B parameters) | 2.0 GB bf16 | 0.53 GB NF4 |
| vision tower (0.41B parameters) | 0.8 GB bf16 | dropped (maid sends text only) |
| LoRA rank 16 on every attention, DeltaNet and MLP projection (40M), AdamW | 0.6 GB | 0.6 GB |
| each layer's checkpointed input, 32 x 8 KiB per token | 1.75 GiB at 7K tokens | 0 on the card (pinned RAM) |
| one layer recomputed in backward, plus the loss on 256 reply positions at a time | 0.5 to 1 GB | 0.5 to 1 GB |
| **total** | **about 11 GB: does not fit** | **about 5.3 to 5.8 GB** |

So the defaults (all automatic when the embedding is not tied to the output layer, as in the 9B):
`--embed-cpu auto`, the vision tower dropped (`--keep-vision` keeps it), an NF4 output layer
(`--head-bf16` keeps bf16), `--offload-acts on` and `--loss-chunk 256`. The offloaded checkpoint
gives the same gradients as plain backpropagation (tested, with LoRA dropout on). Host RAM: the
embedding (2 GB) and the offloaded inputs (up to 1.75 GB) on a 16 GB PC with the desktop running.

`train.py --dry-run` runs one optimizer step at each length of `--ladder` (2K, 4K, 6K, 7K and 8K
tokens by default) and at the longest real example, stops at the first that runs out of memory and
prints the peak at each, `fits_up_to`, and `free_after_gib`: what the driver's own counter says is
left once the desktop's share is counted (torch's free-memory query does not see other processes on
this card). It also prints the token lengths of the data (p50, p90, p99, max per kind), so
`--max-len` can be set knowing how many examples it skips. If even 4K does not fit, `--top-layers 16`
puts adapters in the upper half only; the lower half then runs without a graph.

Time, roughly: the 9B's forward and backward with recomputation is about 5.6e10 FLOPs per token
(4B: 3e10); at the 5 to 10 TFLOPs an RX 7600 sustains through bitsandbytes, an epoch of 3M tokens
takes 5 to 9 hours. `--dry-run` prints an estimate from the measured step time; `--hours` stops and
saves at a time limit, and `--save-every` keeps adapters along the way.

If the 9B cannot fit at a useful length, the fallbacks are: the 4B on the PC (same scripts), or the
9B on a 32 GB Mac with MLX's LoRA trainer ([MODELS.md](MODELS.md)), which has room for it in bf16.

## Steps

The steps `train-own.sh` runs, one by one, as we ran them for the 9B (on our PC, through its job
queue). Its malware pool is ours and local: its recipes are in a gitignored `sources.local.json`.

```bash
# 0. software (once): PyTorch for the ROCm version installed on the PC (AMD's "Install PyTorch for
#    ROCm" page for Radeon gives the exact wheel), then the rest. bitsandbytes lists ROCm support for
#    gfx110X; check_env.py runs a 4-bit layer on the card to prove it before anything long starts.
python -m venv ~/ft && . ~/ft/bin/activate
pip install torch --index-url https://download.pytorch.org/whl/rocmX.Y   # X.Y: the PC's ROCm
pip install "transformers>=5.9" peft accelerate bitsandbytes jinja2 gguf
pip install "flash-linear-attention>=0.4.2" --no-build-isolation   # optional, faster DeltaNet
hf download Qwen/Qwen3.5-9B --local-dir ~/models/Qwen3.5-9B   # Apache-2.0, ~19 GB (or -4B, ~9 GB)
python bench/finetune/check_env.py --model ~/models/Qwen3.5-9B --gguf tools/models/Qwen3.5-9B-Q4_K_M.gguf

# 1. data: self-play and real programs, run with recording on (GPU: the model being tuned serves maid,
#    since author examples must be its own replies). See CORPUS.md for fetch (network) vs build (none).
python bench/selfplay/selfplay.py gen --out ~/sp-ft --n 120 --builds 2 --cc gcc,clang
python bench/corpus/corpus.py build --src ~/corpus-src --out ~/corpus-os --builds 2
python bench/corpus/corpus.py build --src ~/maid-samples/corpus-src --out ~/maid-samples/corpus-mal \
    --pool malware --malware-ok --builds 3
for c in ~/sp-ft ~/corpus-os ~/maid-samples/corpus-mal; do
  python bench/selfplay/selfplay.py run $c --record --accept-partial -- --model openai \
      --endpoint http://127.0.0.1:8081/v1 --timeout 1800
  python bench/selfplay/selfplay.py grade $c
done
python bench/corpus/bazaar.py forbid ~/maid-samples/bazaar > ~/bazaar.sha256   # never train on these
python bench/finetune/data.py ~/sp-ft ~/corpus-os ~/maid-samples/corpus-mal --out ~/ft-data \
    --forbid ~/bazaar.sha256

# 2. train (GPU: stop llama-server first)
python bench/finetune/train.py --model ~/models/Qwen3.5-9B --data ~/ft-data --out ~/ft-run --dry-run
python bench/finetune/train.py --model ~/models/Qwen3.5-9B --data ~/ft-data --out ~/ft-run --kinds judge \
    --max-len <fits_up_to from the dry run> --hours 10

# 3. GGUF: merge shard by shard, convert, quantize (each under 1 GiB of RAM; needs a December 2026
#    or newer llama.cpp, see "System RAM"); --control converts the untuned base the same way
python bench/finetune/export.py --model ~/models/Qwen3.5-9B --adapter ~/ft-run/adapter --out ~/ft-gguf \
    --llama-cpp ~/llama.cpp --llama-quantize /usr/bin/llama-quantize --control

# 4. measure: each GGUF served in turn on the same port
maid serve ~/ft-gguf/qwen3.5-9b-control-Q4_K_M.gguf --port 8081 &
python bench/finetune/evaluate.py judge --endpoint http://127.0.0.1:8081/v1 --data ~/ft-data \
    --label control --json ~/ft-eval/control.json
# stop it, then serve ~/ft-gguf/qwen3.5-9b-maid-Q4_K_M.gguf and run again with --label tuned
python bench/finetune/evaluate.py compare ~/ft-eval/control.json ~/ft-eval/tuned.json
```

The author is measured with new runs: `evaluate.py test-corpus` copies the held-out programs, and
`selfplay.py run` and `grade` on that copy, once per model, give its truth rate and how many claims
it still makes. A full `maid eval` of `bench/accuracy/combo.strip` with the tuned model, graded as
[ACCURACY.md](ACCURACY.md) says, gives the number for the accuracy log.

## Choices

- **Judge first.** Its labels are per claim and clean, its prompt is rebuilt exactly, and a replay
  measures it in minutes. The author's effect needs full runs to measure, so it trains second
  (`--kinds judge,author`), once the judge result is known.
- **Compare with a control quantized the same way.** The GGUF maid uses today was quantized by
  Unsloth with an importance matrix. A tuned model quantized without one, compared against it,
  would mix the fine-tune with the quantization. `export.py --control` builds the fair baseline.
- **Merge, then quantize**, rather than serving the adapter with `llama-server --lora`: llama.cpp
  fuses and reorders the Gated DeltaNet projections on conversion, which LoRA conversion does not
  always follow. A merged checkpoint goes through the same converter as the base. The merge streams
  shard by shard (W + alpha/r * B @ A on the safetensors, no model object), so the 9B merges in
  under 1 GiB of RAM; loading it whole in bf16 would need 19 GB on a 16 GB PC. It gives the same
  weights as PEFT's merge_and_unload, bit for bit (checked on a tiny Qwen3.5; `--merge-with peft`
  still does it that way).
- **The rendered prompt must match llama-server's.** Training renders with the checkpoint's chat
  template and thinking off, which ends in an empty `<think></think>` block exactly as llama-server
  renders maid's requests; `check_env.py` compares the template with the GGUF's.
- **Balance.** All-true judge examples outnumber those with a false claim; training keeps at most
  two for each one with a false claim (`--pos-ratio`), so the judge is not taught that everything
  is supported, and not so few that it learns to strike everything ("true claims struck" is
  reported for this).

## System RAM (6 GB per job)

The PC that trains has 16 GB of RAM, a desktop, and a disk only its owner can unlock, so one job that
runs it out of memory is the failure that cannot be fixed from afar. Its queue caps every job at
6 GB with no swap, and each script keeps well under that and reports its peak (`ram.py`: anonymous
memory, VmHWM, the cgroup's memory.peak). Measured on a stand-in with the 9B's 248,320 x 4,096
embedding and output tables (anonymous memory; file pages read through mmap are not counted, since
the kernel drops them under pressure):

| step | stock | here | how |
|---|---|---|---|
| train | ~10 GB (crashed the PC) | under 5 GiB, guarded | embedding read from disk, no vision tower, tensors straight to the card |
| merge | 19 GB (PEFT, whole model) | 0.9 GiB | one tensor at a time, in place |
| convert_hf_to_gguf | 8.0 GiB | 0.9 GiB | `gguf_lowmem.py`: the two tables written in 256 MiB row chunks |
| llama-quantize | 4.6 GiB | 0.35 GiB | `--max-buffer-size 256`: slabs of rows |

Both conversion changes give byte-identical files (`cmp`, and `test_chunked_gguf_is_byte_identical`
with `MAID_LLAMA_CPP` set). They need a llama.cpp whose gguf-py has `LazyChunkedTensor` and whose
llama-quantize has `--max-buffer-size` (tested at 40bf364, 2026-12-10); export.py stops with a
message on an older checkout rather than run the stock path.

## Held out

`heldout.py` lists what maid is measured on: bench/heldout's four programs, bench/diverse's ten,
bench/stem's three (KiCad kimath geometry, Eigen's dense solve, ERFA/pyerfa), and ngspice's sparse
solver. `corpus.py` refuses a recipe whose name, group or git URL names one of those projects;
`data.py` refuses a run built from one, a run whose source file is a held-out program's source
(so a rebuild with another compiler is still caught), and a run whose binary is a held-out binary.

## Teacher

A bigger model's claims are better examples than the tuned model's own. `teacher.py` runs one on the
training programs only (the split `data.py` makes; no test or held-out program, and no hand-graded
binary, is sent), with recording on, and grades its claims; `data.py --teacher-runs` keeps, as author
examples, only the claims the grader proved true:

```bash
maid grant remote-endpoint --for https://openrouter.ai/api/v1 --uses 200 --minutes 720   # one code
MAID_API_KEY=... python bench/finetune/teacher.py ~/sp-ft ~/corpus-os --out ~/teacher \
    --endpoint https://openrouter.ai/api/v1 --model-name qwen/qwen3.5-397b-a17b \
    --price-in 0.45 --price-out 3.0 --max-usd 40          # --estimate-only first; --max-builds 3 for a smoke run
python bench/finetune/data.py ~/sp-ft ~/corpus-os ~/teacher --out ~/ft-data --teacher-runs runs-teacher
```

Use a teacher whose terms allow training on its outputs. Open weights under Apache-2.0 (Qwen3.5-397B)
or MIT do. Anthropic's Commercial Terms (section D.4) forbid using Claude "to train competing AI
models" without Anthropic's approval, so Claude is used to measure maid and, at run time, to check a
local model's claims, never as a teacher. The cap counts each finished build's tokens at the prices
given; set the same limit on the API key, which is the hard stop. Teacher examples are marked
(`teacher` in each example, `counts.train.teacher` in the manifest), and test examples are never a
teacher's, so the judge's test numbers still measure the tuned model alone.

## Another base model

The data is plain chats (`messages`), with no tokenizer or template baked in, so one data folder
trains any causal LM. `train.py --model` takes a folder or a Hugging Face id; adapters go on
Qwen3.5's attention, DeltaNet and MLP projections, or on every Linear in a decoder layer (routers
excepted) for any other architecture. One command trains, exports a tuned and a control GGUF, and
judges both:

```bash
bench/finetune/retrain.sh Qwen/Qwen3.5-4B ~/ft-data ~/ft-4b --llama-cpp ~/llama.cpp --eval -- --kinds judge
```

Every step resumes (training continues after its last `step-N` checkpoint, which keeps the
optimizer state; a resumed run gives the same adapter as an uninterrupted one), so after a power
cut the same command carries on. GGUF export needs an architecture llama.cpp converts.

**Carry-over.** The 9B's data trains the 4B unchanged (job 88): its tuned-vs-control judge numbers
say how much of the gain is in the data rather than in the 9B. The author examples are the 9B's
own replies, so for the 4B they are distillation from the 9B (filtered by the grader), not its own
best replies; the judge examples are model-independent. Distillation proper, using the tuned 9B's
verified outputs on new programs as data for a smaller or different model, is the same pipeline:
run the corpus with the tuned 9B serving, `data.py`, then `retrain.sh` on the other model.

## Limits

- The grader decides about 40% of claims; arithmetic, data flow and branch claims stay open, so the
  fine-tune learns little about them.
- Real programs' keys are derived, so they decide fewer claims than a generated program's: a
  purpose is ruled out only when it needs a library call and no call through a pointer could reach
  one, and an algorithm is only ever confirmed by a function's own name ([CORPUS.md](CORPUS.md)).
- The grader's "true" is about 93% clean: some trained "supported" verdicts are wrong.
- A fine-tuned model is a new model file: record its SHA-256 in the accuracy log, and keep the
  untuned GGUF as the default until the tuned one wins on the combo banks.

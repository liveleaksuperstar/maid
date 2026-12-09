# Fine-tuning the 4B on its own mistakes

maid's judge and author are the same Qwen3.5 4B. The prompt rules, the validator and the code
checks catch most wrong claims, but some kinds pass all of them: a guessed purpose for a callee,
swapped argument roles, an opcode that "doubles" when it triples. [SELFPLAY.md](SELFPLAY.md)
produces thousands of such claims graded without a person. This folder turns them into a LoRA
fine-tune of the 4B that runs on one 8 GB card, and measures it on the hand-graded banks, which it
never trains on.

## What is trained

| Role | Example | Target | Why it is safe to learn |
|---|---|---|---|
| judge | the exact request review sends the judge (`verify.judge_claims`), rebuilt from the run's database the way `maid accuracy replay` does | the grader's verdict per claim, with a reason naming the kind of check that failed ("the callee's purpose is guessed") | the grader's "false" matched every hand grade so far (27 of 27); its "true" matched about 93% |
| author | a claim batch the model wrote during a self-play run, recorded with `--record` | the same reply with every claim the grader marked false, or the validator rejected, taken out; open claims stay only if review kept them | the model is shown only text it wrote itself, minus its mistakes (rejection-sampling fine-tuning) |

The judge's reasons never use the answer key's names (`run_it`, `check_password`): the judge sees
a stripped build, and a target that names what it cannot see would teach it to invent names.

The split is by program: no held-out program's code is in training. `data.py` refuses any run whose
binary is the hand-graded `combo` (by SHA-256), so the banks in `bench/accuracy/` stay a clean
measure of whether training on generated programs helps on a real one.

## Hardware: why it fits 8 GB

The RX 7600 XT (gfx1102, 8 GB) trains it; the M2 MacBook is not needed (maid stays single-machine).

| Part | Memory |
|---|---|
| weights in 4 bits (NF4), vision tower and the 248K-entry embedding in bf16 | about 3.5 GB |
| LoRA rank 16 on every attention, DeltaNet and MLP projection, with AdamW state | about 0.5 GB |
| activations at 7K tokens, checkpointed per layer | about 1.5 to 2 GB |
| output layer on the reply's tokens only | under 0.4 GB (all 7K positions would need 3.5 GB) |

`train.py --dry-run` runs one step on the longest example and prints the peak; run it first.
llama-server must not hold the card while training. If it does not fit: `--max-len 5120`, or
`--top-layers 16` (adapters in the upper half only; backward stops there, so it is also about a
third faster).

Time, roughly: a 4B forward and backward with recomputation is about 3e10 FLOPs per token; at the
5 to 10 TFLOPs a 7600 XT sustains through bitsandbytes, an epoch of 3M tokens (about 1,200 judge
examples) takes 3 to 5 hours. `--dry-run` prints an estimate for the real data; `--hours` stops and
saves at a time limit.

## Steps

All GPU steps run on Heather's PC through the build thread's queue.

```bash
# 0. software (once): PyTorch for the ROCm version installed on the PC (AMD's "Install PyTorch for
#    ROCm" page for Radeon gives the exact wheel), then the rest. bitsandbytes lists ROCm support for
#    gfx110X; check_env.py runs a 4-bit layer on the card to prove it before anything long starts.
python -m venv ~/ft && . ~/ft/bin/activate
pip install torch --index-url https://download.pytorch.org/whl/rocmX.Y   # X.Y: the PC's ROCm
pip install "transformers>=5.9" peft accelerate bitsandbytes jinja2 gguf
pip install "flash-linear-attention>=0.4.2" --no-build-isolation   # optional, faster DeltaNet
huggingface-cli download Qwen/Qwen3.5-4B --local-dir ~/models/Qwen3.5-4B   # Apache-2.0, ~9 GB
python bench/finetune/check_env.py --model ~/models/Qwen3.5-4B --gguf tools/models/Qwen3.5-4B-Q4_K_M.gguf

# 1. data: a self-play corpus run with recording on (GPU: the 4B serves maid)
python bench/selfplay/selfplay.py gen --out ~/sp-ft --n 40 --builds 2 --cc gcc,clang   # 80 builds, ~4 h at 3 min each
python bench/selfplay/selfplay.py run ~/sp-ft --record -- --model openai --endpoint http://127.0.0.1:8081/v1
python bench/selfplay/selfplay.py grade ~/sp-ft
python bench/finetune/data.py ~/sp-ft --out ~/ft-data

# 2. train (GPU: stop llama-server first)
python bench/finetune/train.py --model ~/models/Qwen3.5-4B --data ~/ft-data --out ~/ft-run --dry-run
python bench/finetune/train.py --model ~/models/Qwen3.5-4B --data ~/ft-data --out ~/ft-run --kinds judge

# 3. GGUF: merge on the CPU, convert, quantize; --control converts the untuned base the same way
python bench/finetune/export.py --model ~/models/Qwen3.5-4B --adapter ~/ft-run/adapter --out ~/ft-gguf \
    --llama-cpp ~/llama.cpp --llama-quantize /usr/bin/llama-quantize --control

# 4. measure: each GGUF served in turn on the same port
maid serve ~/ft-gguf/qwen3.5-4b-control-Q4_K_M.gguf --port 8081 &
python bench/finetune/evaluate.py judge --endpoint http://127.0.0.1:8081/v1 --data ~/ft-data \
    --label control --json ~/ft-eval/control.json
# stop it, then serve ~/ft-gguf/qwen3.5-4b-maid-Q4_K_M.gguf and run again with --label tuned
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
  always follow. A merged checkpoint goes through the same converter as the base.
- **The rendered prompt must match llama-server's.** Training renders with the checkpoint's chat
  template and thinking off, which ends in an empty `<think></think>` block exactly as llama-server
  renders maid's requests; `check_env.py` compares the template with the GGUF's.
- **Balance.** All-true judge examples outnumber those with a false claim; training keeps at most
  two for each one with a false claim (`--pos-ratio`), so the judge is not taught that everything
  is supported, and not so few that it learns to strike everything ("true claims struck" is
  reported for this).

## Limits

- The grader decides about 40% of claims; arithmetic, data flow and branch claims stay open, so the
  fine-tune learns little about them.
- Generated programs are small and benign. The combo banks measure transfer to a real binary;
  malware samples are a further step.
- The grader's "true" is about 93% clean: some trained "supported" verdicts are wrong.
- A fine-tuned 4B is a new model file: record its SHA-256 in the accuracy log, and keep the
  untuned GGUF as the default until the tuned one wins on the combo banks.

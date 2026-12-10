# Models

maid works without a model: `--model heuristic` (the default) runs the rules alone, and the
coverage rule never depends on a model. A model adds interpretation: what a function is for,
what a branch means, what a group of functions does together.

## What maid expects from a server

Any OpenAI-compatible chat endpoint with JSON-schema constrained output: llama.cpp's
`llama-server`, maid's own MLX server on Apple Silicon (below), vLLM or SGLang. maid checks
every reply against the schema itself too (schemacheck.py) and treats one that breaks it as a
bad reply, because some servers accept `response_format` and ignore it: `mlx_lm.server`
(ml-explore/mlx-lm issue 1007) and Ollama's MLX engine (ollama issue 17933). With those, many
replies would fail and none would be trusted, so use `maid serve --engine mlx` instead. maid turns thinking off for its short structured steps, keeps
each prompt near 4K tokens of evidence, and asks for at most 2,048 tokens per reply (twice that
once if a reply is cut off).

Tested with Qwen3.5-9B and Qwen3.5-4B (Q4_K_M). The rules carry the facts either way.
**The 9B is the default** (`--model-name qwen3.5-9b`, since 9 December 2026): its raw claims
were true about 19 points more often than the 4B's, for a run of about 25 minutes instead of 15.
The 4B reaches the same coverage and call graph and stays a documented option when speed or
memory matters (`--model-name qwen3.5-4b`, or `MAID_MODEL=qwen3.5-4b`): a 16 GB MacBook, a CPU
judge or fallback beside the 9B, or a quick first pass. Either fits the 8 GB RX 7600 at maid's
default 16K context (below).

## Starting a server: maid serve

Start model servers with `maid serve` rather than by hand. It exists because a 9B on the GPU
and a 4B on the CPU once ran a 16 GB machine out of memory: llama-server keeps a prompt cache
in system RAM, 8 GiB by default, and the kernel killed the desktop along with the servers.

`maid serve`:

1. sets the prompt cache to 512 MiB;
2. estimates the server's RAM (1 GiB overhead, the prompt cache, and with `--cpu` the weights
   plus KV cache) and refuses to start unless it fits in available memory with
   max(2 GiB, 15% of RAM) to spare. On macOS (Apple Silicon) the weights and KV cache count as
   RAM in both modes, because Metal uses unified memory, and available memory comes from
   `vm_stat`: the 9B at a 16K context needs about 8 GiB there, which a 16 GB MacBook with
   apps open usually cannot spare, so use the 4B or a smaller context on the M2;
3. on Linux with an amdgpu card, reads free VRAM from sysfs and refuses a GPU plan whose
   weights, KV cache and buffers do not fit beside 0.75 GiB for the desktop. The KV cache and
   the weights on the card are read from the GGUF header (gguf.py): Qwen3.5 keeps a KV cache
   in one layer in four, and llama.cpp leaves the input embeddings in RAM when the model has a
   separate output matrix. Measured on the 8 GB RX 7600 at 16K: the 4B uses 3.2 GiB (3.5
   estimated), the 9B 5.4 GiB (5.7 estimated), so the 9B fits while the desktop uses up to
   about 1.5 GiB of the card;
4. refuses a second model in system RAM while one is already there, unless `--allow-second`
   (on macOS every llama-server counts, found with `ps`);
5. caps the server: on Linux it runs in a systemd user scope (`maid-llama-PORT`) with
   `MemoryMax` at 1.25 times the estimate and no swap; where there is no systemd (macOS),
   maid polls the server's resident size each second and stops it at the same cap. Either
   way it is the server that goes, not the desktop.

```bash
maid serve Qwen3.5-9B-Q4_K_M.gguf --port 8080 -- --jinja -fa on    # on the GPU
maid serve Qwen3.5-4B-Q4_K_M.gguf --cpu --ctx 8192 --port 8081      # a CPU judge or fallback
maid serve Qwen3.5-4B-Q4_K_M.gguf --cpu --dry-run                   # show the plan only
systemctl --user stop maid-llama-8081.scope                         # stop one
```

Measured on an RX 7600: the 9B on the GPU settles at about 0.25 GB of RAM under its
1.9 GiB cap (the rest is reclaimable page cache), and the CPU 4B fits its 5.4 GiB cap.

## MLX on Apple Silicon: maid serve --engine mlx

On a Mac with Apple Silicon, MLX is usually faster than llama.cpp's Metal backend for the same
model. maid runs it through its own small server, `maidmlx` (src/maidmlx/), because mlx_lm's
server does not enforce JSON schemas. maidmlx loads the model with mlx_lm and masks, at every
token, whatever the schema does not allow, using llguidance (written in Rust). It speaks the
same protocol as llama-server, so `maid run --model openai --endpoint ...` is unchanged.

```bash
pip install 'maid[mlx]'                                      # mlx, mlx-lm, llguidance (Apple Silicon only)
maid serve ~/models/Qwen3.5-9B-MLX-4bit --engine mlx --dry-run     # show the plan
maid serve ~/models/Qwen3.5-9B-MLX-4bit --engine mlx --port 8080
maid run ./sample --model openai --endpoint http://127.0.0.1:8080/v1 --model-name qwen3.5-9b
```

The model is a folder in MLX format (config.json, *.safetensors, tokenizer files), such as
the mlx-community conversions on Hugging Face. The memory plan is the same as for llama-server
on a Mac: weights (the safetensors files), the KV cache from config.json (Qwen3.5 keeps one in
one layer in four), a 512 MiB prompt cache and 1 GiB overhead must fit in available memory with
max(2 GiB, 15% of RAM) to spare. The server's resident size is polled against the cap, and the
cap is passed to MLX as its own memory limit too. maidmlx listens on 127.0.0.1 only, serves one
request at a time, and is counted as a model in memory by the next `maid serve`.

Limits:

- One slot. Parallel requests (several 4B workers sharing one server) are not implemented yet;
  run them one after the other, or start a second server with `--allow-second` if memory allows.
- Qwen3.5's linear-attention layers keep a state that cannot be rolled back, so the prompt
  cache reuses a cached prompt only when the new prompt extends it; llama-server has the same
  limit with these models.
- Tested without a Mac: the HTTP side, the memory plan and the token mask (with llguidance and
  a small tokenizer, on random logits) run in CI everywhere. `MAID_MLX_MODEL=<folder> pytest
  tests/test_mlx.py` runs the one test that loads a real model; run it once on the Mac.

## Reference hardware

| Machine | Suggested setup |
|---|---|
| M2 MacBook | llama-server with Metal; Qwen3.5-4B Q8_0, or 9B Q4_K_M if memory allows |
| Apple Silicon, 32 GB | `maid serve --engine mlx`; Qwen3.5-9B 4-bit at 16K with room to spare, or a 4B judge beside a 9B author (`--allow-second`); a 35B-A3B at 4-bit fits but is untested with maid |
| RX 7600, 8 GB VRAM | llama-server with ROCm/HIP or Vulkan; 9B Q4_K_M (about 5.5 GB) on the GPU, `-c 16384` |

A context of 16K tokens is enough for maid and leaves VRAM for the weights.

## Two models: an author and a judge

```bash
maid run ./sample --model openai --endpoint http://127.0.0.1:8080/v1 --model-name qwen3.5-9b \
    --judge-endpoint http://127.0.0.1:8081/v1 --judge-model-name qwen3.5-4b
```

The judge reads each task's interpretive claims with their cited evidence, in one call, and
answers supported or not for each. A disputed claim is set aside and shown struck through.

## Hosted models: Claude and OpenAI (opt-in)

Local models stay the default. `--provider anthropic` or `--provider openai` runs the model on that
company's servers instead, for a frontier-model baseline or when samples may leave the machine.

```bash
pip install 'maid[claude]'          # or 'maid[openai]', or 'maid[hosted]' for both
export ANTHROPIC_API_KEY=...         # or `ant auth login`; OPENAI_API_KEY for openai
maid run ./sample --provider anthropic                       # claude-opus-5-5, effort medium
maid run ./sample --provider openai --model-name gpt-6.2-sol --effort high
maid run ./sample --model openai --judge-provider anthropic  # local 9B writes, Claude judges
maid run ./sample --provider anthropic --fallback-endpoint http://127.0.0.1:8080/v1  # 9B while Claude is out
```

**The binary's contents leave this machine.** Disassembly, strings, decoded data and maid's notes
go to the provider. maid prints a warning and asks for your confirmation on the terminal (the
`remote-endpoint` grant) before the first request, for the author and for a hosted judge alike.
Do not use a hosted provider for incident data, unreleased samples or client files. OpenAI
requests are sent with `store: false`.

| | local (default) | anthropic | openai |
|---|---|---|---|
| default model | qwen3.5-9b | claude-opus-5-5 | gpt-6.2-astra |
| key | none (`MAID_API_KEY` if the server wants one) | `ANTHROPIC_API_KEY` or an `ant auth login` profile | `OPENAI_API_KEY` |
| JSON | grammar-constrained | structured outputs | strict structured outputs (Responses API) |
| sampling | temperature 0.2, seed 1 (repeatable) | none: the model rejects it | none |
| thinking | off | adaptive, `--effort` | reasoning, `--effort` (low, medium, high) |

Keys are read from the environment only: never a flag, never logged, recorded or pinned.

What stays the same: the prompts, the evidence tools, the validator, judge, critic and symbolic
checks, and `schemacheck` on every reply. Providers do not enforce some schema keywords maid uses
(`maxLength`, `maxItems`, `pattern`, numeric bounds), so maid takes them out of the request, says
them in the field's description, and still enforces them on the reply. OpenAI's strict mode needs
every property listed, so optional ones are sent as nullable and the nulls are removed again.

Failures: the SDK retries 429, 529 and 5xx with backoff (it honours Retry-After), then maid treats
the provider as unavailable, exactly like a local server that went away (table below). A refusal
(malware analysis can trip a provider's safety classifier) is a bad reply for that step; on Claude
Opus 5.5, Sonnet 5.5 and Fable maid also turns on the server-side refusal fallback, so a declined
request is re-run on another Claude model in the same call. The report counts both.

Cost: the report's "Hosted model use" line gives calls, tokens, cached tokens and an estimate in US
dollars from the list prices in `hosted.PRICES` (as of 2026-12-10). A model not in the table is
counted in tokens only. `--procs` stays local-only: raise `--workers` for a hosted provider.

## When the server goes away

| Situation | Behaviour |
|---|---|
| Connection refused, timeout or 5xx | retried after 1, 2, 4 and 8 s (a loading llama-server answers 503) |
| Still unavailable | the task is given back without using an attempt; workers wait |
| `--fallback-endpoint` given | the fallback answers; the main server is tried again after 60 s |
| Unavailable for `--model-wait` seconds (default 600) | the run goes on with the rules alone, marks those tasks as degraded, and probes the model every 30 s |
| Judge unavailable | reviews wait; once degraded, tasks are reviewed without the judge and marked |

A run that was killed continues with `maid run BINARY --db DB --resume`.

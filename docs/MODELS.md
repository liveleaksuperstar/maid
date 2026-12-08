# Models

maid works without a model: `--model heuristic` (the default) runs the rules alone, and the
coverage rule never depends on a model. A model adds interpretation: what a function is for,
what a branch means, what a group of functions does together.

## What maid expects from a server

Any OpenAI-compatible chat endpoint with JSON-schema constrained output: llama.cpp's
`llama-server`, vLLM or SGLang. maid turns thinking off for its short structured steps, keeps
each prompt near 4K tokens of evidence, and asks for at most 2,048 tokens per reply (twice that
once if a reply is cut off).

Tested with Qwen3.5-9B and Qwen3.5-4B (Q4_K_M). The rules carry the facts either way. The 9B
writes better interpretations; the 4B reaches the same coverage and call graph.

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

Measured on an RX 7600 XT: the 9B on the GPU settles at about 0.25 GB of RAM under its
1.9 GiB cap (the rest is reclaimable page cache), and the CPU 4B fits its 5.4 GiB cap.

## Reference hardware

| Machine | Suggested setup |
|---|---|
| M2 MacBook | llama-server with Metal; Qwen3.5-4B Q8_0, or 9B Q4_K_M if memory allows |
| RX 7600 XT, 8 GB VRAM | llama-server with ROCm/HIP or Vulkan; 9B Q4_K_M (about 5.5 GB) on the GPU, `-c 16384` |

A context of 16K tokens is enough for maid and leaves VRAM for the weights.

## Two models: an author and a judge

```bash
maid run ./sample --model openai --endpoint http://127.0.0.1:8080/v1 --model-name qwen3.5-9b \
    --judge-endpoint http://127.0.0.1:8081/v1 --judge-model-name qwen3.5-4b
```

The judge reads each task's interpretive claims with their cited evidence, in one call, and
answers supported or not for each. A disputed claim is set aside and shown struck through.

## When the server goes away

| Situation | Behaviour |
|---|---|
| Connection refused, timeout or 5xx | retried after 1, 2, 4 and 8 s (a loading llama-server answers 503) |
| Still unavailable | the task is given back without using an attempt; workers wait |
| `--fallback-endpoint` given | the fallback answers; the main server is tried again after 60 s |
| Unavailable for `--model-wait` seconds (default 600) | the run goes on with the rules alone, marks those tasks as degraded, and probes the model every 30 s |
| Judge unavailable | reviews wait; once degraded, tasks are reviewed without the judge and marked |

A run that was killed continues with `maid run BINARY --db DB --resume`.

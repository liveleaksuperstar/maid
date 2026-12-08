# maid

**M**ulti-**a**gent **i**nstrumented **d**issection: a reverse engineering toolkit where a
coordinator runs a kanban board of small tasks, role-specific workers pick them up, an
independent verifier checks every result, and the loop stops only when a measurable coverage
rule says the binary is fully dissected. Every claim in the report is cited to concrete tool
output and checked by code, not by a model.

Targets: **PE, ELF and Mach-O** (executables and libraries; ELF, Mach-O and COFF object
files; fat Mach-O) on **x86 and x86-64**. Interfaces: an **MCP server** and **Claude Code plugin**, plus a CLI.

It follows the design doc *Small-model RE toolkit: architecture and design*: tools think, the
model routes and summarises; citations are data, not prose; small context by construction.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest
maid run ./some-binary --out out          # offline, no model needed
maid board --db out/maid.db               # the kanban board and coverage
maid thread --db out/maid.db 7            # one task's thread: claims, rejections, reviews
maid evidence --db out/maid.db ev:1a2b3c4d5e6f   # reopen the exact tool output behind a citation
```

With a local model behind llama.cpp (any OpenAI-compatible server works):

```bash
maid serve Qwen3.5-4B-Q4_K_M.gguf --port 8080 -- --jinja   # starts llama-server only if it fits in memory
maid run ./some-binary --model openai --endpoint http://127.0.0.1:8080/v1 --model-name qwen3.5-4b
maid run ./some-binary --model openai --judge all  # judge every claim, not only interpretations
maid run ./some-binary --model openai --judge-endpoint http://127.0.0.1:8081/v1 --judge-model-name qwen3.5-4b
                                      # a second model judges, so the author never grades itself
maid run ./some-binary --decompiled prog.decomp.json  # Ghidra's C as extra evidence (integrations/ghidra)
```

`maid serve` checks the server's expected RAM (weights if they stay on the CPU, KV cache, a
512 MiB prompt cache instead of llama-server's 8 GiB default, 1 GiB overhead) against available
memory with headroom, refuses a second model in system RAM, and on Linux runs the server in a
systemd scope with `MemoryMax` and no swap, so a runaway server is the only thing killed.
`--dry-run` prints the plan; `--cpu` keeps the weights in RAM (for a judge while the GPU is busy).

If the model server dies or restarts, tasks wait for it (`--model-wait`, default 600 s) without
using up attempts, a `--fallback-endpoint` answers meanwhile if given, and after the wait the run
finishes with the rules alone, marking those tasks as degraded. A killed run continues with
`maid run BINARY --db out/maid.db --resume` (add `--retry-blocked` to retry blocked tasks).

## Evaluation

Score maid against an answer key: a stripped build and the same build with symbols.

```bash
gcc -O2 -o prog prog.c && cp prog prog.stripped && strip prog.stripped
maid eval prog.stripped prog                       # heuristic baseline
maid eval prog.stripped prog --model openai        # the local model on the same tools
```

It reports function-boundary precision and recall, exact-range rate, call-graph recall
from verified claims, citation validity (accepted / emitted claims), model steps and
reworked tasks. On `tests/fixtures/sample.c` the offline baseline gets recall 1.0,
precision 0.92, exact ranges 1.0, call-graph recall 1.0 and citation validity 1.0.

## Ghidra

`integrations/ghidra/maid_import.py` imports a report into Ghidra as plate comments with
citations, and applies proposed names to auto-named functions. See its README.

## MCP server and plugin

`maid mcp` serves maid over MCP (stdio). Tools: `maid_open`, `maid_tool` (the evidence
adapters), `maid_evidence`, `maid_validate`, `maid_dissect`, `maid_board`, `maid_thread`,
`maid_report`. Any MCP client can use it, for example Claude Code:

```bash
claude mcp add maid -- maid mcp
```

This repository is also a Claude Code plugin (`.claude-plugin/plugin.json`, `.mcp.json`,
and the `dissect-binary` skill). Install maid first (`pip install -e .`) so `maid` is on PATH,
then add the repository as a plugin. Workspaces live in `$MAID_HOME` (default `~/.cache/maid`).

Add more workers to a running board from other processes:

```bash
maid worker --db out/maid.db --binary ./some-binary --role function
```

## How the workflow runs

```
             ┌────────────── coordinator (only it creates tasks) ──────────────┐
             │ seed → react to Done → reap expired leases → check coverage     │
             └─────────────────────────────────────────────────────────────────┘
 Backlog ──claim──► In progress ──submit──► Review ──approve──► Done
    ▲                   │                     │
    └──── release / lease expired ◄───────────┴── reject (with reasons, rework)
                        └──► Blocked (out of attempts or rework rounds)
```

Task graph: `triage` → `sweep`, `strings`, `imports` → one `func` task per function and one
`region` task per non-function region → `rollup` once everything else is Done.

| Role | Task kinds | Default instances |
|---|---|---|
| triage | triage, rollup | 1 |
| disasm | sweep, region | 1 |
| strings | strings, imports | 1 |
| function | func | 3 |
| verify | anything in Review | 2 |

Change counts with `--workers function=6,verify=3`.

### No two workers ever conflict

All state lives in one SQLite file. Every transition runs inside `BEGIN IMMEDIATE` (the
database write lock) as a compare-and-set on the expected state and holder:

- **One task per piece of the binary.** `UNIQUE(kind, key)`; functions and regions are keyed
  by start address, so the same code can never be two tasks.
- **One owner per task.** `claim` flips one Backlog row to In progress only if it is still in
  Backlog; the loser of a race simply gets the next task.
- **Leases.** Workers heartbeat between model steps. A crashed or stuck worker's task goes
  back to Backlog when its lease expires, and the stale worker's later writes fail with
  `Conflict` instead of overwriting the new owner.
- **Four-eyes review.** A reviewer can never review a task it did.
- **Dependencies.** A task is claimable only when all its dependencies are Done.
- **Bounded retries.** After 3 failed attempts or 2 rejected reviews a task is Blocked.

Tests cover 16 threads and 4 separate processes racing for the same tasks.

### Threads

Each task has a thread: the worker posts the evidence it gathered, every accepted claim, every
rejected claim with the validator's errors, and tool errors; the verifier posts its verdict
and reasons. A reworked task's prompt includes the last rejection reasons.

### Verification

A task moves Review → Done only if, for its latest attempt:

1. it has at least one accepted claim;
2. every claim re-passes the validator against a fresh read of the evidence store;
3. (func/region) some claim cites evidence inside the task's address range;
4. (func/region) the gathered disassembly covers every byte of the range;
5. the entailment judge does not dispute it (`--judge`, default `interpretive` with a real
   model: behavior, identity and hypothesis claims get a yes/no check; data and relation
   claims are already checked mechanically). A disputed claim is set aside, shown struck
   through in the report, and never becomes a note; the task can pass on its other claims.
   With `--judge-endpoint` / `--judge-model-name` a second model judges instead of the author.

Approved claims become `note.write` evidence that later tasks (the rollup) cite.

### When is the binary "fully dissected"?

The loop ends with status `complete` only when all of these hold:

| # | Condition |
|---|---|
| C1 | triage, sweep, strings and imports are Done |
| C2 | the inventory partitions every executable byte (item sizes sum to the executable byte count) |
| C3 | every function in the inventory is Done (verified) |
| C4 | every executable byte lies in a Done func or region task (byte coverage 100%) |
| C5 | the rollup is Done |
| C6 | no task is Blocked |
| C7 | every data object code refers to (globals, tables; not strings or import slots) is Done |

If only Blocked tasks remain, the loop stops with `stalled` and the report lists what could
not be verified, rather than pretending. `--timeout` gives `timeout`.

## Citation enforcement

The model's reply each step must match a JSON schema rebuilt from live state: either a tool
call from a fixed list with checked arguments, or a claim batch whose `ev` fields are an enum
of the evidence IDs the task holds. The validator then applies the doc's rules: the evidence
exists; the address is inside the record's range; the quote is in the record (and on the
line for that address); every address, `sub_XXXX`, quoted string, `name` and `name@plt` in
the claim text appears in the cited records; `identity` claims without a signature hit or two
code records are downgraded to `hypothesis`. A rejected claim gets one repair attempt with the
error messages, then is dropped and logged.

## Signatures and identity claims

`sig.match` scans for well-known constants (AES S-boxes and T-tables, SHA-1/SHA-256/SHA-512,
MD5, CRC-32, Blowfish, ChaCha/Salsa, TEA, Base64, FNV, UPX). Disassembly marks references to
them (`<sig:AES_SBOX>`), and function tasks receive the matches inside or referenced from
their range. An `identity` claim ("this function uses AES") is only accepted when it cites a
`sig.match` record or two independent code records; otherwise it is downgraded to
`hypothesis`.

The report writes one file per cited record under `evidence/`, and every citation links to
it, so a reader can open the exact tool output a claim rests on.

## Defaults chosen (open questions in the design doc)

| Question | Default in v0.1 |
|---|---|
| Language | Python 3.11+ (confirmed) |
| Formats | PE, ELF, Mach-O (decided). New formats plug in via `LOADERS` in `binary.py` |
| Architectures | x86 and x86-64 only (decided; no ARM, MIPS, APK/DEX) |
| Use cases | all: malware triage, vulnerability research, CTF, legacy software |
| Model | Qwen3.5-4B via an OpenAI-compatible endpoint, thinking off; 9B allowed; `heuristic` offline baseline |
| Interface | MCP server and Claude Code plugin from the start, plus CLI, Markdown and JSON report |
| Backends | pyelftools / pefile + iced-x86 now; Ghidra decompiler adapter is Phase 2 of the doc |

## Reference hardware

| Machine | Suggested serving |
|---|---|
| M2 MacBook | `llama-server` built with Metal; Qwen3.5-4B Q8_0, or 9B Q4_K_M if memory allows |
| RX 7600 XT, 8 GB VRAM | `llama-server` built with Vulkan (or ROCm/HIP); 4B Q8_0 fully offloaded, or 9B Q4_K_M (~5.5 GB) with a modest context |

maid keeps each prompt near 4K tokens of evidence (about 8K total), so a short context
(`-c 16384`) is enough and leaves VRAM for the weights.

## Memory safety

maid is written in Python and every dependency that touches the untrusted binary is
memory-safe:

| Dependency | Role | Implementation |
|---|---|---|
| pyelftools | ELF parsing | pure Python |
| pefile | PE parsing | pure Python |
| maid.macho | Mach-O parsing | pure Python (`struct`, bounds-checked) |
| maid.coff | COFF object parsing | pure Python (`struct`, bounds-checked) |
| iced-x86 | x86 / x86-64 decoding | Rust |
| requests | talking to the model server | pure Python |

There is no C disassembler (capstone), no `ctypes`/`cffi`, no `eval`, no subprocess, and the
target is never executed. File size is capped, section bounds are checked against the file,
and all reads are bounds-checked slices. `tests/test_memory_safety.py` fails the build if any
of that changes. (SQLite via Python's standard library stores only maid's own data.)

## Layout

```
src/maid/
  binary.py      format loaders (ELF, PE) and x86 decoding
  macho.py       Mach-O loader (thin, fat, executables, objects)
  coff.py        COFF .obj loader
  cfg.py         basic blocks and branch conditions (cfg.view)
  jumptables.py  switch jump tables (absolute, PIC-relative, i386 GOT-relative)
  demangle.py    Itanium C++ demangler (pure Python)
  msvc_demangle.py  MSVC C++ demangler (pure Python)
  gopclntab.py   Go function names from pclntab (survives stripping)
  decompiled.py  import of a decompiler's export (Ghidra script in integrations/)
  capabilities.py  import names -> capabilities
  runtime.py     C-runtime start-up stubs
  mcp_server.py  MCP server (stdio JSON-RPC)
  inventory.py   partition of executable bytes into functions and regions
  tools.py       tool adapters; each call writes evidence records
  sigs.py        known-algorithm constant signatures
  evidence.py    append-only, content-addressed evidence store
  validator.py   citation rules 0-6
  agent.py       per-task model loop, live JSON schema, repair
  llm.py         OpenAI-compatible backend (llama-server, vLLM, SGLang)
  heuristic.py   model-free baseline that reads evidence like a model would
  board.py       kanban board, claiming, leases, transitions
  roles.py       roles, task kinds, evidence gathering per kind
  worker.py      worker instances (threads or processes)
  verify.py      independent review
  coordinator.py task graph and the main loop
  coverage.py    the stopping rule
  report.py      Markdown and JSON report, linked evidence files
  evaluate.py    scoring against an unstripped answer key
  cli.py         command line
```

## Known limits in v0.1

- Function discovery uses symbols and unwind / function-start tables (.eh_frame, .pdata,
  LC_FUNCTION_STARTS) first, then call targets, code and data pointers, relocations and
  post-padding starts. Without unwind data it can split a function at an aligned block
  after padding; every byte is still covered and verified.
- Object files: ELF relocations (section-relative included) are resolved, so strings and
  static calls are annotated; Mach-O objects resolve external calls only. COFF `.obj` files
  (MSVC, clang-cl, mingw) are supported the same way as ELF objects.
- A decompiler is optional: `--decompiled` imports a Ghidra export as extra evidence; maid
  never runs one itself. Without it, claims are about calls, strings, references, constants,
  branches, switch tables, globals, structure fields and likely indirect callees.
- Indirect calls (function-pointer tables, C++ virtual calls) get likely callees as
  hypotheses, not call-graph edges; virtual-call candidates are not narrowed by type.
- C++ names (Itanium and MSVC) are demangled in the report; claims keep the exact mangled names.
- Structure fields are pooled across callers and callees that hand the same pointer on
  (x86-64, along each function's straight-line start); the report lists them as shared structures.
- Tested with Qwen3.5-9B and 4B (Q4_K_M); docs/DECISIONS.md has the runs. Rules write the
  mechanical facts; the model adds interpretation, so coverage never depends on the model.

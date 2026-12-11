# Changelog

All notable changes to maid. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versions follow [Semantic Versioning](https://semver.org/); before 1.0, a minor version may
change the command line, the report format or the database schema. Every design decision and the
measurement behind it is in [docs/DECISIONS.md](docs/DECISIONS.md).

## [Unreleased]

### Added

- Run-and-trace checks for trusted software (docs/TRACE.md). Every analysis has a risky-or-unknown
  switch, on by default (nothing runs). `--no-risky` (MCP `"risky": false`) runs a program the user
  marked with `maid trust add` (a terminal code, bound to the file's sha256), confined (no network;
  user, PID and mount namespaces; temp folder; limits; timeout), under gdb, unless a malware signal
  matches. Claims are checked against the calls, return values and effects the runs showed
  (`check.by = "trace"`); the report says whether the program ran. New commands `maid trust` and
  `maid trace`; `--trace-runs`, `--trace-timeout`, `--trace-evidence` (off until measured).

### Documentation

- README Security and risk: the risky-or-unknown switch (on by default, never executes), run-and-trace
  for files you mark trusted with `--no-risky`, and what that confinement does not stop.
- README positions maid as an evidence-backed binary analysis automation framework, and says
  plainly that a head-to-head against a Ghidra-plus-LLM workflow is in progress and not yet won.
- README: a "Correct it" section near the top on marking claims right or wrong from the CLI,
  Ghidra or MCP, and what maid does with the verdicts.
- README pitches maid as a local assistant that is right most of the time and shows its work,
  with an opt-in hosted mode: a local-against-hosted table on the held-out programs (9B 46/64 kept
  true; Claude 94/94 with the judge on, 132/135 with it off), costs, and what the numbers do not show
  (small `-O1` programs, kept-true is not coverage, Claude graders, purpose claims). Frontier grades
  added under docs/paper/data/frontier/. The held-out grades are now described as Claude-graded with a
  human spot check, not "by hand".
- README rewritten to be read top-down: what maid does in four steps, an annotated excerpt of a
  real report on a held-out program with each model claim's grade, and the raw model against the
  gated report on the four held-out programs (61% against 72% true, with intervals).
  A section near the top points to `train-own.sh` for tuning your own model on its mistakes,
  with a marked place for the measured tuned-against-untuned gain, which is not measured yet.
- "Safe by construction" replaced with a Security and risk section: memory-safe parsing,
  static-only by default and the caps lower the risk; untrusted input reaching CPython's C code,
  resource exhaustion, prompt injection and the missing OS sandbox remain. The same caveats are
  in docs/ARCHITECTURE.md (Memory safety), and docs/FORMATS.md now names the opt-in `--emulate`.

### Fixed

- Windows x64 code was read with the System V argument registers by the symbolic executor (it
  compared the format with "pe", which no loader writes). "Returns the first argument" was refuted for
  every function. `_fini` was never named (the rule raised), and any one-jump function was named
  `frame_dummy`. The interpreter kept a register's upper half after a 32-bit shift by 0. A long-sleep
  finding cited an immediate that is shifted before the call. The specialist label "Vulnerability"
  is "Copy, format and command calls".
- Third review (docs/REVIEW-3.md). The symbolic executor prunes a branch as an opaque predicate only
  with a proof: sampling had pruned ordinary branches such as `(a >> 8) == 2`, and true claims
  about the code behind them were refuted. The symbolic checker no longer refutes a register-width
  slip or reads a negated statement as the statement ("never sleeps for 600 seconds" was proved).
  Expression interning is safe across verifier threads. A number is grounded as a shift product
  only on a cited shift; an identity claim needs its algorithm named in the cited match. A worker
  that lost its lease posts nothing, and an attempt's posts are one transaction. The judge's
  evidence is shared out across the cited records instead of cut at the end. HTTP 408 and 429 are
  retried; `maid accuracy score --log` writes into the table.

### Added

- `--limits small|large` and `--prompt-chars`, `--max-claims`, `--part-insns`, `--judge-chars`: the four
  sizes that were constants for a 16K-token model are run settings, stored on the board. The defaults
  are the old values. `--judge-self refuse` stops a run in which the writer would judge its own claims;
  otherwise the run and the report say when it does.
- Model servers other than llama-server: the context size is read from `/v1/models` (`max_model_len`)
  when there is no `/props`, and a request field a stricter server refuses (`cache_prompt`,
  `chat_template_kwargs`) is left out and the request sent again.
- `--judge-abstain on|off`: the abstaining judge as a recorded run setting instead of an environment
  variable. `--ledger-disputes off` keeps judge disputes out of the refuted ledger. `--values on`
  gives each function task a `values.view` record computed by symbolic execution. All three are off
  or unchanged by default; `bench/ab/ab.sh` runs the A/B arms that measure them.
- `maid gatebench`: mutates a run's true rule claims and counts what the validator and the symbolic
  checks still pass. `--replay-dir DIR`: a recorded run (`--record-dir`) replayed with no model.
- Four more shapes in the symbolic checker: the compare argument that holds the caller's input, "the
  same stack buffer", a switch's range and case count, the side of a threshold a value is returned on.

- `maid login` / `maid logout`: save an API key in a 0600 file (the environment wins), sign in to a
  Claude Console account through `ant auth login`, or Sign in with ChatGPT (`--chatgpt`) so
  `--provider openai` draws on a ChatGPT plan. `maid login --status` shows what maid would use.
- `maid frontier`: the frontier baseline and the big-model pass on maid's own test programs only,
  with a cost estimate and a typed yes (or `--yes-spend-up-to`) before anything is sent.

- Hosted providers, opt-in: `--provider anthropic` (Claude, default claude-opus-5-5) or `--provider
  openai` (default gpt-6.2-astra), `--judge-provider` to judge on another provider than the author,
  `--synth-provider`, `--effort`. Keys from `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` only; a warning
  and the `remote-endpoint` confirmation before any evidence leaves the machine; replies still
  checked by schemacheck; outages and rate limits fall back like a local server; the report gives
  calls, tokens and an estimated cost. `pip install 'maid[claude]'`, `'maid[openai]'` or
  `'maid[hosted]'`. Local models stay the default.

- Blind role questions in review (`--blind`, default on): a claim that code prints, uses the
  network, encrypts, checks for a debugger, compares a password or runs a command is checked
  against the binary without the claim in view, and struck when nothing in its call reach does it.
- A calibrated keep threshold (`maid accuracy calibrate`, `--calibration`, `--keep-target`,
  `--keep-mode`, `--keep-confidence`): one score per claim from the gate's signals, and a threshold
  with a stated guarantee on held-out graded claims (docs/CALIBRATION.md).
- `--reason-first`: the author reasons in plain text before writing each JSON step.

- `--author-votes N`: self-consistency voting for the writer. Each claim batch is asked for N - 1
  more times at a higher temperature; a behaviour, identity or hypothesis claim is kept only if at
  least half the answers make it. Default 1.
- `integrations/ghidra/maid_decompile.py`: runs Ghidra headless and writes the `--decompiled`
  export, with clear exit codes when Ghidra or Java is missing or Ghidra fails.
- `bench/selfplay/selfplay.py --runs NAME` for A/B arms, `run --decompile`, and a "role claims" line
  in `grade`.

- `maid serve --engine mlx`: maid's own MLX server for Apple Silicon (`python -m maidmlx`,
  `pip install 'maid[mlx]'`), with JSON-schema constrained output through llguidance, under the
  same memory budget and cap as llama-server.

- `maid accuracy score` prints a Wilson interval and a function-resampled interval beside the
  kept truth rate, the share of true claims the gate kept, the share of functions whose kept claims
  are all true, and the rate by kind, task and claim length. New actions: `compare` (two gates on
  the same claims, or two runs), `signals` (AUROC and risk against coverage of any per-claim
  score), `split` (calibration and test halves that share no function or text), `graders`
  (agreement of two gradings), `plan` (graded claims a target needs).
- Two graded runs on today's code: the 4B (39 of 45 kept claims true) and the 9B (64 of 68).
- `bench/probe/`: activation dump and linear truth-probe fit for the 4B (needs torch on the GPU
  machine; not yet run). `bench/heldout/`: four programs nothing in maid was tuned on.
- `MAID_MAX_CLAIM_WORDS=N` (an experiment, off by default): a model claim of more than N words is
  sent back once to be cut to one fact.

### Changed

- Validator rule 8 uses a fixed list of 27 roles, each with the evidence it needs (purpose.py). The
  evidence must be on a quoted line, in the cited code of the function the role is about, or in a
  verified record. The rule now applies to identity and relation claims too, and refuses purpose
  phrases outside the list and words of intent. The writer's prompt lists the same roles.
  It replaces the second review's rule 8 (A3) and keeps its grounds for the capability families.
- A function's decompiled C, when imported, is shown first and pinned with its disassembly.
- Every model reply is checked against the JSON schema it was asked for (schemacheck.py); one
  that breaks it is a bad reply, as one that does not parse already was. Servers that accept
  `response_format` and ignore it (mlx_lm.server, Ollama's MLX engine) no longer slip
  wrong-shaped replies through.
- `maid serve` on macOS counts running MLX servers as models in memory.
- The pin records an MLX model's backend, quantisation and a hash over its folder.

## [0.1.0] - unreleased draft

The first release. Static analysis only: maid never runs the file it analyses.

### Dissection

- A kanban board of tasks (triage, sweep, strings, imports, one task per function, data
  objects, flows, interpreters, specialists, rollup) worked by workers with fixed roles,
  leased so two workers never hold one task, and a coordinator that stops only when a coverage
  rule in code holds: every function, every executable byte and every referenced global has
  been accounted for.
- Formats: PE, ELF, Mach-O (thin and fat) and COFF objects, x86 and x86-64; inflated files are
  cut at their padding; stripped Go binaries get names from the pclntab, with the Go runtime and
  standard library grouped into a few tasks.
- Call graph with function-pointer tables, C++ virtual calls and switch jump tables; branch
  logic from a control-flow view; structure fields pooled across functions; Itanium and MSVC
  C++ demangling in pure Python.
- Malware triage: anti-analysis checks ranked by distance from the entry point, checks that end
  the program, XOR decode loops, API hashing, stack strings, crypto constants and key-material
  candidates, packer signatures, and a static benchmark against family write-ups (`maid bench`).

### Claims and checking

- Every claim cites evidence records by ID with an exact quote; a validator checks each quote,
  address and name against the record, twice (when the claim is made and at review).
- Rules write the mechanical claims; the model only interprets. A second model can judge the
  interpretive claims (`--judge-endpoint`), with `--judge-votes N`; an adversarial critic and
  specialist reviewers (crypto, network, vulnerability, anti-analysis) can downgrade them.
- A ledger keeps refuted claims refuted unless new evidence reopens them; a local knowledge base
  of known functions can name library code, or abstain.
- Disassembly notes for the small model: stack canaries, import roles and argument order,
  arithmetic idioms, decimal values of immediates.
- `maid accuracy sheet|score|replay` measures how many kept claims are true, against graded
  banks in `bench/accuracy/`; the log is [docs/ACCURACY.md](docs/ACCURACY.md).
- `maid judgebench` plants validator-passing false claims to measure the judge.

### Reports and interfaces

- `report.md` and `report.json`, with every citation linked to the evidence file behind it.
- `maid story`: the run as a timeline from the entry point, each step a verified claim.
- `maid diff`: two builds or two samples, functions matched and only the claims that changed.
- `maid feedback`: an analyst marks claims right or wrong (CLI, Ghidra or proposed over MCP);
  verdicts change the report, the ledger, the knowledge base and the accuracy grades.
- `maid mcp`: an MCP server over stdio; the repository is also a Claude Code plugin.
- Ghidra scripts to import a report and to export Ghidra's decompiled C as evidence.

### Running it

- `maid serve` starts llama-server only if the model fits in memory (Apple Silicon unified
  memory or discrete-GPU VRAM), under a memory cap.
- Graceful recovery: model outages wait and retry or fall back to a second endpoint, crashed
  workers release their leases, and a killed run continues with `--resume`.
- `maid run --procs N` runs function workers as separate processes.
- `maid doctor` checks Python, dependencies, tools, the state folder and the audit log.
- `maid --version`; output piped into `head` no longer ends in a traceback.

### Safety

- Memory-safe parsing: pure-Python ELF and PE parsers and a Rust x86 decoder; no C
  disassembler, no ctypes or cffi (enforced by `tests/test_memory_safety.py`).
- Text from the sample is fenced as data in every prompt and inert in the report; names from the
  sample cannot forge evidence.
- User-only actions (a remote model endpoint, analyst verdicts) need a code typed on the
  controlling terminal or a signed one-use grant, and are written to a hash-chained audit log.
- Caps on sections, symbols, memory and MCP requests, so a crafted file fails with an error
  instead of exhausting the machine.

### Packaging

- `pip install .` builds a wheel with the `maid` command; the source distribution carries the
  tests, docs, Ghidra scripts, Claude Code plugin and accuracy banks. `requirements.lock` pins
  every dependency by hash.
- Apache-2.0 license text in `LICENSE`.

[Unreleased]: https://github.com/liveleaksuperstar/maid/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/liveleaksuperstar/maid/releases/tag/v0.1.0

# maid

**Hand maid a binary, get back a reverse-engineering report you can check line by line: every
claim cites the evidence behind it. It runs offline, on an ordinary PC or laptop.**

maid is an evidence-backed binary analysis automation framework for x86 and x86-64 programs
(PE, ELF, Mach-O). Explaining a page of assembly is something any capable language model can do;
maid's value is the system around the model. It extracts evidence from the whole binary
systematically, works through every function without an analyst orchestrating each step, checks
every claim against that evidence, tracks what is verified, only interpreted or still unknown,
and leaves an analysis anyone can audit.

It runs on a small local model by default, which is right most of the time, not always; an opt-in
hosted mode sends the binary to a frontier model and is right nearly always on the programs
measured so far. Both are measured below, with their limits. A head-to-head against a well-built
Ghidra-plus-LLM workflow, on the same binaries and budget, is in progress; until it is done, maid
has not been shown to beat that workflow.

(The name: **M**ulti-**a**gent **i**nstrumented **d**issection.)

## What it does

Give maid a binary and it hands back a report in which every statement points at the tool
output it rests on: an address, a disassembly line, a string, a call-graph edge.

1. **Rules first.** Plain code reads the file: functions, calls, strings, imports, branches,
   switch tables, structure fields. These facts need no model and take seconds.
2. **A small model reads the rest.** A local model (Qwen3.5-9B by default) works through the
   functions one small task at a time and writes claims about what the code does, each with
   citations.
3. **A gate checks every claim.** Code checks that each quote exists and names what the claim
   names, a symbolic checker tests claims about values and branches, and a judge model asks
   whether the cited text supports the sentence. Claims that fail are struck, and stay visible
   in the report.
4. **The report says how far to trust each part.** Every function is graded **verified**,
   **interpreted**, **accounted for** or **unresolved**, so a reader can see what was only
   located and what was actually read.

A valid citation is not a true claim: the model can quote a real line and still draw the wrong
conclusion. The gate catches some of those, not all, and the numbers below say how many.

## What a report looks like

An excerpt from a real run of the 9B on `rle`, a 13-function run-length coder in
[`bench/heldout/`](bench/heldout/) that nothing in maid was tuned on. Each model claim was
graded afterwards against the C source
([docs/paper/data/heldout-9b-rle-graded.jsonl](docs/paper/data/heldout-9b-rle-graded.jsonl)).
Lines are shortened and re-wrapped, struck claims (crossed out in the Markdown report) are
marked `[struck]`, and the `>>` lines are annotations, not part of the report.

```text
### flow_155d — done
- In sub_14ee, fread@plt at 0x155d reads input into the buffer rdi points to, set at
  0x155a.  (relation, medium, by rules)
    ev:e00d3ee12048 @ 0x155a: mov rdi, r12
      >> A rules fact: read straight from the instructions, no model involved.
- sub_14ee allocates two heap buffers (0x10000 and 0x20000 bytes) at 0x1538 and 0x1545,
  then reads 0x10000 bytes into the first buffer via fread@plt at 0x155d.
  (behavior, high, by model)
    ev:e00d3ee12048: 0x1538: call malloc@plt {args: 1st edi = 0x10000}
    ev:e00d3ee12048: 0x1545: call malloc@plt {args: 1st edi = 0x20000}
      >> Written by the model, kept by the gate. Graded TRUE.
- [struck] sub_14ee passes the read input buffer (r12) and the file pointer (r14) to
  sub_1280 at 0x1588 ...  (disputed by the entailment check: ... the claim states the
  file pointer is passed ...)
      >> Written by the model, struck by the judge. Graded FALSE: the call passes
      >> r12, r13, rbp and 0x20000 (in, n, out, cap), not the FILE*.

### sub_144e [0x144e, 0x14ee) — done · interpreted
- In sub_144e, when rbx <=u 0xf it goes to 0x147e, which calls printf@plt.
  (behavior, high, by rules)
- The loop terminates when the index rbx exceeds the length of the buffer (rbp), or
  when the index exceeds 15 (0xf), ensuring at most 16 bytes are printed.
  (behavior, high, by model)
    ev:04aedd81f2bd: cmp rbx, rbp / cmp rbx, 0xf / jbe short 0x147e
      >> Kept. Graded TRUE: the source loop is `i < n && i < 16`.
- If the input pointer rsi is null, the function skips the loop and prints a newline
  character.  (behavior, high, by model)
    ev:04aedd81f2bd: test rsi, rsi / je short 0x14c8 / mov edi, 0xa
      >> Kept, but graded FALSE: rsi is the length n, not a pointer. Real quotes,
      >> right control flow, wrong reading of what the register holds.
```

Every `ev:` id opens the full tool output behind it (`maid evidence --db out/maid.db ev:...`, or
the linked file in `out/evidence/`). The last claim is the kind of mistake that remains: every
quote is real and the control flow is right, but the model named the register's role wrongly,
and nothing in the gate caught it.

## Raw model against the gated report

On the four held-out programs in [`bench/heldout/`](bench/heldout/) (a hash-table store, the
run-length coder, a loader-like beacon and a postfix calculator; none used to tune prompts,
rules or the gate), with Qwen3.5-9B, 109 model claims were graded against the C source by a
Claude model (a person spot-checked 30 of them and agreed on all 30):

| | claims | true | 95% interval |
|---|---|---|---|
| everything the model wrote | 109 | 66 (61%) | 51 to 69% |
| what the report keeps after the gate | 64 | 46 (72%) | 60 to 81% |

The gate struck 25 of the 43 false claims and 20 of the 66 true ones; struck claims stay in the
report, marked. With the 4B on the same programs the kept rate was 30 of 40 (75%, 60 to 86%),
from 47% true as written. Four small programs is a small sample: read these as "roughly three
kept claims in four are right on code maid has not seen", not as a precise rate. maid scores
higher on the program its rules and prompts were developed against, and that number does not
carry over. Every measurement, with its interval and data, is in
[docs/ACCURACY.md](docs/ACCURACY.md).

The rules' own facts (calls, strings, branches, boundaries) are much more reliable; see
[Results](#results).

## Local or hosted

| | local (default) | hosted (opt-in) |
|---|---|---|
| model | Qwen3.5-9B on your own machine | a frontier model (Claude or OpenAI) through its API |
| the binary | never leaves your machine | its contents are sent to the provider, after a warning and your confirmation |
| kept claims true, held-out programs | 46 of 64 (72%, 60 to 81%) | 94 of 94 with the judge on (96 to 100%); 132 of 135 (98%, 94 to 99%) with the judge off, the default for a hosted writer |
| cost | your electricity | about $1 to $2 per held-out program, $5.54 for the 42-function test program |

```bash
export ANTHROPIC_API_KEY=...                    # or OPENAI_API_KEY with --provider openai
maid run ./some-binary --provider anthropic     # maid asks before sending anything
```

See [docs/MODELS.md](docs/MODELS.md) for providers, keys and fallbacks.

The hosted numbers come from one run of Claude (claude-opus-5-5) on the same four held-out
programs, on 11 December 2026. A second Claude grader, blind to which model wrote each claim,
agreed with the first on 133 of 135 Claude claims and 106 of 109 of the 9B's. A hosted writer
runs with the judge off because, judging its own claims, it struck 41 of them and 38 were true
([docs/DECISIONS.md](docs/DECISIONS.md#a-frontier-writer-and-the-judge-after-it-11-december-2026)).
Data: [docs/paper/data/frontier/](docs/paper/data/frontier/).

### What these numbers do not show

- **Small programs.** The four held-out programs are small C programs built at `-O1`. Nothing
  here says how maid does on large, `-O2`, C++, stripped real-world or obfuscated code. A larger
  benchmark on varied unseen binaries, compared against a Ghidra-plus-model baseline, is in
  progress.
- **Kept-true is not coverage.** A report that says less scores higher on "kept claims true".
  How much of each program the claims actually explain is the other half of the measure, and the
  new benchmark scores it alongside truth.
- **The graders are Claude models**, the same family as the hosted writer, and a claim's style
  can hint at which model wrote it. One person checked 30 of the 9B's claims; no person has
  checked the hosted claims yet.
- **Purpose is the hard part.** Most of maid's checks test low-level facts (values, branches,
  arguments). Claims about what a function is for ("the licence check") rest mostly on the
  model and the judge, and that is where the local model's mistakes concentrate.

## Correct it: mark claims right or wrong

You are the final grader. Every claim in the report has an ID (`c:` and 12 hex digits); mark it
right or wrong from the command line, from Ghidra (**Tools > maid > Mark claim**), or from an
MCP client, and maid feeds the verdict back:

```bash
maid feedback list --db out/maid.db                       # claims with their IDs
maid feedback mark c:1a2b3c4d5e6f wrong --db out/maid.db \
    --why "it reads argv, not a file" --correct "It parses the command line." --name parse_args
maid feedback mark c:1a2b3c4d5e6f right --db out/maid.db
maid feedback import out/report.verdicts.jsonl --db out/maid.db   # the file Ghidra writes
maid report --db out/maid.db                              # the report with your verdicts
```

- A wrong claim moves to the report's struck claims and the ledger's refuted ones; a true claim the judge struck comes back; your correction becomes a claim of its own, citing what
  you wrote.
- Verdicts and names on functions go into a local knowledge base, so a later run on any binary
  with a matching function starts from what you said.
- `maid feedback export` turns your verdicts into a graded bank for measuring accuracy.

maid asks for a code on your terminal before it applies verdicts, so a model or text in a
sample cannot apply one; over MCP a verdict is only proposed until you accept it. Details:
[docs/USAGE.md](docs/USAGE.md#maid-feedback) and
[integrations/ghidra](integrations/ghidra/README.md).

## Make it better: train your own model on its mistakes

The model is the weak link, and maid can teach it. `train-own.sh` generates practice programs
with answer keys, runs maid on them, grades every claim automatically, and fine-tunes a LoRA on
the model's own mistakes (guessed purposes, swapped argument roles, misread arithmetic), on one
8 GB card. It ends with a GGUF that `maid serve` loads and a comparison against the untuned
model on graded claims it never trained on. Nothing in it needs our data:

```bash
bench/finetune/train-own.sh Qwen/Qwen3.5-4B ~/my-model --llama-cpp ~/llama.cpp --programs 120
maid serve ~/my-model/gguf/qwen3.5-4b-maid-Q4_K_M.gguf
```

Add `--sources my-projects.json` to train on builds of your own code as well, so the model learns
the kind of programs you actually read. Setup, hardware and choices:
[docs/FINETUNE.md](docs/FINETUNE.md#your-own-model).

**Measured gain:** not yet measured on the held-out programs. A tuned-against-untuned run of the
9B on `bench/heldout/` is queued; its kept-true rate, with interval, goes here when it is graded.

## Install

Python 3.11 or newer, on Linux or macOS (CI runs on Linux; Windows hosts are untested). maid is
not on PyPI, and `pip install maid` installs an unrelated package of the same name; install
it from a checkout:

```bash
git clone https://github.com/liveleaksuperstar/maid && cd maid
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements.lock   # the exact, hash-checked dependencies
pip install --no-deps .                              # or -e . to work on maid itself
maid --version && maid doctor
```

`requirements.lock` pins every dependency, including the parsers that read untrusted files,
to versions whose hashes were checked when it was made (`uv pip compile pyproject.toml
--generate-hashes --universal --python-version 3.11 -o requirements.lock`), so a new upload to
PyPI cannot reach the analysis process without a change to this file. A plain `pip install .`
also works and takes the newest compatible versions. For the tests: `pip install pytest && pytest`.

The one optional extra is `maid[mlx]`: MLX for `maid serve --engine mlx` on Apple Silicon (it installs
nothing elsewhere). The Ghidra scripts run inside Ghidra and need nothing from pip,
and the Claude Code plugin is the repository itself. A local model needs llama.cpp's
`llama-server` (see [docs/MODELS.md](docs/MODELS.md)); without one, maid runs on its rules alone.

**New here? Start with [docs/TUTORIAL.md](docs/TUTORIAL.md)**: one small program through a run,
the report, the story, a diff, your own verdicts, the MCP server and a local model.

## Quick start

```bash
maid run ./some-binary --out out          # offline: the rules alone, no model needed
less out/report.md                        # the cited report
less out/story.md                         # the same claims told as a timeline from the entry point
maid board --db out/maid.db               # the kanban board and coverage
maid thread --db out/maid.db 7            # one task: evidence, claims, rejections, review
maid evidence --db out/maid.db ev:1a2b3c4d5e6f   # the exact tool output behind a citation
```

With a local model:

```bash
maid serve Qwen3.5-9B-Q4_K_M.gguf --port 8080 -- --jinja      # starts only if it fits; --jinja and -fa need no confirmation
maid run ./some-binary --model openai --endpoint http://127.0.0.1:8080/v1 --model-name qwen3.5-9b
```

With a second model as judge, so the author never grades its own claims:

```bash
maid serve Qwen3.5-4B-Q4_K_M.gguf --cpu --ctx 8192 --port 8081
maid run ./some-binary --model openai --model-name qwen3.5-9b \
    --judge-endpoint http://127.0.0.1:8081/v1 --judge-model-name qwen3.5-4b
```

If the run is interrupted (a crash, a reboot, a killed model server), continue it:

```bash
maid run ./some-binary --db out/maid.db --out out --resume
```

From Claude Code or any MCP client:

```bash
claude mcp add maid -- maid mcp
```

## What is inside

- **Formats:** PE, ELF, Mach-O (thin and fat) and COFF objects, including stripped Go
  binaries. Files pumped with padding past the size limit are cut at the padding, not refused.
- **Analysis:** a static call graph: direct calls, imports and switch tables resolved,
  function-pointer tables and C++ virtual calls as candidate targets, and every call through a
  register, a structure field or a dynamically resolved API listed as unresolved;
  branch logic and switch tables; structure fields, pooled across functions; strings,
  imports, entropy, padding, overlay and resources; crypto and packer signatures; demangled
  C++ names; collapsed junk-code clusters; Go function names from the pclntab, even when
  stripped, with the Go runtime and standard library grouped into a few tasks.
- **Malware triage:** timing, language, VM and debugger checks ranked by distance from the
  entry point, the checks that end the program, in-place XOR decode loops with a breakpoint
  address, and the most-called helpers.
- **Models:** Qwen3.5-9B (default) or 4B (faster, less memory) behind llama.cpp or any OpenAI-compatible server, with an
  optional second model as judge. Works fully offline without a model.
- **Diff and story:** `maid diff` matches the functions of two builds or samples and reports only
  what changed, cited on both sides; `story.md` tells the run as a cited timeline from the entry
  point, tagged with what each step does.
- **Interfaces:** CLI, MCP server and Claude Code plugin; Markdown and JSON reports with every
  citation linked to the tool output behind it.
- **Recovery:** a crashed or killed run, or a model server that goes away, picks up where it
  stopped.

## Results

What the rules and the parsers get right, scored against builds with symbols:

| Binary | Result |
|---|---|
| stb_image, gcc -O2, stripped (137 functions), Qwen3.5-9B | every function found, direct-call graph 215 of 215 edges, 98.6% of citations valid, 42 min |
| sqlite3 shell (2,795 functions), rules only | complete in 44 s, 33,499 claims, none rejected |
| static glibc binary (1,141 functions), rules only | boundary precision and recall 0.998, direct-call graph 1.0, 12 s |
| stripped Go program, 8 MB | 7,907 function names recovered from pclntab, 106 s |
| structure fields on stb_image built 12 ways | 99.4% of offsets match DWARF |

Score maid yourself against a build with symbols: `maid eval prog.stripped prog`.

## Accuracy history

The headline numbers are in [Raw model against the gated report](#raw-model-against-the-gated-report).
[docs/ACCURACY.md](docs/ACCURACY.md) logs every measurement since the first baseline (4B,
37 of 52 kept claims true), how claims are graded, and which numbers are in-sample (measured on
the program the change was written against) and so overstate what to expect on new code.

## Security and risk

maid is built to lower the risk of opening a hostile file, not to remove it. What it does:

- **Memory-safe parsing.** maid is Python, and the third-party code that parses the file is pure
  Python (pyelftools, pefile, maid's own Mach-O, COFF, demangler and pclntab parsers) or Rust
  (the iced-x86 decoder). There is no ctypes, cffi, mmap, pickle or eval, and
  `tests/test_memory_safety.py` enforces that.
- **Static by default.** Every analysis has a "risky or unknown software" switch, on by
  default: the program is never executed. For software you trust (your own builds, open-source
  tools you compiled), `maid run FILE --no-risky` can run it, confined, and check claims against
  what it actually did. It runs only if you marked that exact file trusted on the terminal
  (`maid trust add FILE`), no malware signal matches (a malware hash list or sample folder, a
  sample-style name, anti-debugger or VM checks, a hidden payload), and the host can confine it
  (Linux x86-64 ELF only). Anything flagged is never executed, whatever the switch says. Separately,
  `--emulate` interprets decode loops in maid's own Python model of x86, after you confirm it on
  the terminal. See [docs/TRACE.md](docs/TRACE.md).
- **Caps.** maid's own process is capped at 4 GiB by default (`--max-memory`), files with more
  than 16,384 sections or 2,000,000 symbols are refused, padding past the size limit is cut,
  `--timeout` bounds a run, and `maid serve` starts a model server only inside a memory budget,
  under a hard cap. A crashed or killed run resumes with `--resume`.
- **Text from the sample is fenced.** Strings from the binary reach the model only inside marked
  data blocks, and a model cannot make maid act: user-only actions need your confirmation on
  the terminal or a grant you made ([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#permissions)).

What remains:

- **Untrusted input still reaches C code.** CPython's own C runs on sample bytes (zlib for
  sample ZIPs, `re`, `hashlib`, SQLite), and a bug in Python or a dependency could still be
  reachable from a crafted file. Dependencies are pinned by hash in `requirements.lock`, which
  limits supply-chain surprises but not bugs in the pinned versions.
- **Resource exhaustion.** A crafted file can still make parsing slow or memory-hungry. The caps
  above turn that into a failed run instead of a frozen machine; they do not make it fast.
- **Prompt injection.** Text in a sample can still try to steer the model's wording. The fence
  and phrase checks are a signal, not a control; what limits the damage is that every claim must
  be cited and validated, and that the model has no power to act.
- **A trusted program run is only partly confined.** With the switch off, the program has no
  network, a fresh process space, a temporary folder and memory, CPU and time limits, but it runs
  as your user and can read and write your files. Turn the switch off only for software you would
  run anyway.
- **Same user, same machine.** maid runs as you, with no OS sandbox yet
  ([docs/SANDBOX.md](docs/SANDBOX.md) is a design). For real malware, use a disposable VM or a
  separate machine with no access to anything you care about.

## Limits

- **x86 and x86-64 only.** ARM, MIPS, .NET, Java and APK/DEX are refused.
- **Purpose is the weak spot.** The most common false claims left are wrong guesses about what a
  function is for, misread data flow and swapped argument roles. The judge passed all eleven
  false claims kept in the last graded run.
- **The judge strikes true claims too**: 15 to 28 in every 65 to 72 in the runs above. Struck
  claims are listed in the report, not deleted.
- **"Complete" is a coverage rule**: every function, byte and referenced global has been
  accounted for. It does not mean every function is understood.
- **Indirect calls** through tables and virtual calls are hypotheses, not edges; some clang
  jump tables are not recovered, which hides the calls behind them. See
  [docs/FORMATS.md](docs/FORMATS.md#limits).
- **Speed.** A local 9B takes about 20 seconds per function; a few hundred functions is an
  overnight run. The rules alone take seconds.
- **Alpha.** Before 1.0 the command line, the report format and the database schema may change.

## Documentation

| Document | Contents |
|---|---|
| [docs/TUTORIAL.md](docs/TUTORIAL.md) | a hands-on walk through every part of maid on a small program |
| [docs/ACCURACY.md](docs/ACCURACY.md) | how many kept claims are true, how it is measured, and the log of every measurement |
| [docs/paper/](docs/paper/) | technical report: what citing evidence does and does not buy with a small model, with every number traced to its file |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | how maid works: binary, evidence, board, workers, rules, validator, verifier and judge, coverage, error recovery, report, source layout |
| [docs/USAGE.md](docs/USAGE.md) | every command and option |
| [docs/TOOLS.md](docs/TOOLS.md) | the evidence tools that claims cite |
| [docs/FORMATS.md](docs/FORMATS.md) | supported formats, inflated files, calling conventions, limits |
| [docs/MODELS.md](docs/MODELS.md) | model servers, `maid serve` and memory, author and judge, outages |
| [docs/MCP.md](docs/MCP.md) | the MCP server and Claude Code plugin |
| [docs/SANDBOX.md](docs/SANDBOX.md) | design only: a future layered sandbox for running samples, and how traces become evidence |
| [docs/SELFPLAY.md](docs/SELFPLAY.md) | self-play: generated programs with answer keys, and a grader that marks claims true or false without a person |
| [docs/FINETUNE.md](docs/FINETUNE.md) | fine-tune your own local model in one command (`train-own.sh`); how we tuned the 9B on one 8 GB card, measured on banks it never saw |
| [docs/CORPUS.md](docs/CORPUS.md) | real programs for the fine-tune: open-source projects and leaked-source malware built many ways, keys derived from debug builds, MalwareBazaar as a test set |
| [docs/DECISIONS.md](docs/DECISIONS.md) | every design decision, its reason and the measurements behind it |
| [docs/SYMBOLIC.md](docs/SYMBOLIC.md) | symbolic checks of claims about constants, arithmetic, branches and pointers, before the judge; what they caught |
| [integrations/ghidra](integrations/ghidra) | import a report into Ghidra, mark claims right or wrong, export Ghidra's C as evidence |
| [CHANGELOG.md](CHANGELOG.md) | what each release added |

## License

Apache-2.0; see [LICENSE](LICENSE).

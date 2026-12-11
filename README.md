# maid

**M**ulti-**a**gent **i**nstrumented **d**issection: a static reverse-engineering toolkit for
x86 and x86-64 binaries that runs on a small local model.

A coordinator splits the binary into small tasks on a kanban board. Workers with fixed roles
pick the tasks up without ever clashing, an independent verifier checks each result, and the
run stops only when a coverage rule written in code says every function, every executable byte
and every referenced global has passed review. Every claim in the report cites concrete tool
output (an address, a disassembly line, a string, a table) that code has checked: the cited text
exists and names what the claim names. That stops invented addresses and names, not wrong
readings: a model can cite a real line and still draw the wrong conclusion from it (about one
kept claim in six on the accuracy bench, [ACCURACY.md](docs/ACCURACY.md)).

Coverage is not understanding, so the report grades every function, region and data object as
**verified** (the model's reading was also checked deterministically and held), **interpreted**
(a model reading passed review), **accounted for** (structural facts only) or **unresolved**
(nothing passed review), and lists every call site whose target is decided at run time.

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
- **Safe by construction:** Python with no third-party native parser (pyelftools and pefile
  are pure Python, the decoder is Rust); CPython's own C code still touches sample bytes
  (zlib for sample ZIPs, `re`, `hashlib`, SQLite). The target is never executed, model servers are started inside a memory budget, and a crashed or killed run
  picks up where it stopped.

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

## Accuracy: how many claims are true

A valid citation is not a true claim. The validator checks that every quote is in the evidence
it cites and that the addresses and names match; it does not check that the sentence follows.
That is the judge's job, and on a small model the judge makes mistakes both ways. So maid tracks
a second number: of the model claims the report keeps, how many are actually true, graded by
hand against the program's source ([docs/ACCURACY.md](docs/ACCURACY.md)).

On the 42-function test program in `bench/accuracy/` with Qwen3.5-4B as author and judge:

| measurement | kept claims true | false claims kept | true claims struck |
|---|---|---|---|
| baseline, before the accuracy work | 37 of 52 (71%) | 15 | 23 of 60 |
| full run after PR 27 | 43 of 50 (86%) | 7 | 28 of 71 |
| full run after PR 30, two judge votes | 49 of 61 (80%) | 12 | 15 of 64 |

Read these with care. They come from one small test program, graded by Claude (Opus) against
its C source, and a sample of about 100 claims, so a few claims move the rate by several points.
The rules' own claims (calls, strings, branches, signatures) are not in the sample; they are
mechanical and were near 100% valid in every run, but are not hand-graded either. The 9B has not
been graded this way yet.

## Limits

- **Static only.** maid never runs the sample. Code that is decrypted or unpacked at run time
  stays opaque, apart from what the rules can decode statically (in-place XOR loops, stack
  strings, API hashes).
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

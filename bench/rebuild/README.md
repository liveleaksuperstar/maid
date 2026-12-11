# Rebuild-and-compare bench

The claim-truth numbers (docs/ACCURACY.md) say how often what maid states is right. They do not say
how much of a program maid explains: a report can be 90% right and still skip half the program.
This bench measures the second thing in two ways, on seventeen programs nothing in maid was written
against: twelve written for it, and five real open-source tools:

1. **Rebuild and compare.** A model is given maid's report and asked to write a program that behaves
   the same. The rewrite is compiled and run on the same inputs as the original; the score is the
   share of inputs where standard output and exit status match exactly. Behaviour is judged by
   running, not by a grader, so this score cannot be talked into a pass.
2. **Coverage.** Each function's inputs, outputs and effects are written down in the source (the
   `@fn` lines, the key) before any model has seen the program. The report is checked against them:
   automatically (does a kept model claim speak to each facet at all) and by a blind grader (does it
   state each facet correctly).

Beside maid, the same model gets a **plain baseline**: Ghidra's decompiled C, one function at a time,
with one question and nothing of maid around it. Both arms' claims are graded together, blind.

## The programs (`progs/`)

| program | language, build | what it is | exit codes |
|---|---|---|---|
| `dates` | C, -O0 | day of week, date differences, adding days, ISO weeks | number of bad lines |
| `huffman` | C, -O1 | Huffman code lengths over stdin's bytes, with a min-heap | 0, 1 empty |
| `lru` | C, -O1 | LRU cache: hash chains and a doubly linked recency list | 0, 2 usage |
| `csvstat` | C, -O2 | CSV with quoting, per-column statistics in fixed point | 0, 2, 3 |
| `stackvm` | C, -O2 | bytecode stack machine, wrapping 32-bit arithmetic, jumps | 0, 11-17 |
| `utf8` | C, -O2 | UTF-8 validation (overlong, surrogates), code point listing | 0, 1, 2 |
| `bigfact` | C, -O3 | big-number add, multiply and factorial in base 10000 | 0 |
| `glob` | C, -Os | shell-style matching with classes and escapes, recursive `*` | 0, 1, 2 |
| `ledger` | C++, -O1 | double-entry book, std::map, exceptions for errors | 0, 1 |
| `maze` | C++, -O2 | breadth-first shortest path on a grid, optional diagonals | 0, 1, 2 |
| `roman` | Rust, opt-level 2 | Roman numerals both ways, canonical forms only (std, so the Rust runtime is in the binary) | 0, 1, 2 |
| `bracket` | Go | bracket nesting with strings and comments skipped (the whole Go runtime) | 0, 1, 2 |

Each reads stdin and its arguments and writes stdout; none reads the clock, randomness or the
environment, so a run is a function of its input. The key's 58 functions include ones the compiler
inlined: `coverage` reports those as inlined rather than missed.

**Held out.** These files are listed in `bench/finetune/heldout.py` (sources, binaries and names),
so no fine-tune trains on them. Same rule as `bench/heldout/README.md`: never tune a rule, note or
prompt on a mistake found here; reproduce it elsewhere and tune there. Once tuned on, the set is spent.

## Real tools (`REAL` in rebuild.py)

| program | project, pinned commit | language, build | functions in the .full build |
|---|---|---|---|
| `jo` | jpmens/jo 4ab6e55 | C, -O2 | 70 |
| `xxhsum` | Cyan4973/xxHash 2ec67ca | C, -O3 | 107 |
| `cmark` | commonmark/cmark 67e0430 (0.31.2) | C, -O2 | 177 |
| `xq` | zeux/pugixml b6fecd9, behind `real/pugixml/xq.cpp` (an XPath driver, the only part written here) | C++, -O3 | 244 |
| `astyle` | saalen/astyle 5543ebd (Artistic Style) | C++, -O2 | 590 |

All stripped, all dynamically linked, none in `bench/corpus` (the fine-tune corpus) or any other
training set, and all named in `bench/finetune/heldout.py` (by project, so a corpus recipe for any of
them is refused). `rebuild.py build` clones each at its commit into `build/src/` and compiles it with
gcc or g++ directly: none of the projects' own build scripts runs. cmark needs two generated
headers; `real/cmark/` holds small hand-written ones. The sources are not committed here.

Real tools have no hand-written key. Coverage counts every own function of the `.full` build
(start-up code, the C++ standard library's instantiations and language runtimes left out), and the
blind facet sheet samples 25 functions per tool with four generic facets: what it takes, what it
returns, what it changes or outputs, what it is for. Rebuilding cmark or astyle from any report is a
long shot for any model; their main figures are coverage and claim truth, and their rebuild scores
show where the ceiling is. The `source` arm is for progs/ only.

## Cases (`cases.py`)

Forty seeded inputs per program (for the real tools, built from their documented options; no file
arguments, benchmark modes or clock): ordinary inputs, edge cases (empty input, limits, wrap-around,
ties) and error cases (bad usage, malformed input). The expected output is never written by hand:
`rebuild.py cases` runs the original build on each input and stores what it printed and its exit
status. So the key is the program itself.

How well do the cases probe the programs? `rebuild.py selftest` feeds each C program's own source
back as the "rewrite" (must score 1.00), a stub (scores 0.00-0.07), and twelve single-operator
mutants each (`<` for `<=`, `==` for `!=`, `+` for `-`). Cases told 77 of 96 mutants apart from the
original (80%; per program 8-11 of 12). A surviving mutant is either equivalent (changes nothing
observable) or a gap; `stackvm` was 5 of 12 until its generator learned to write well-formed programs.

## Arms

| arm | the rewriter is given |
|---|---|
| `report` | maid's report, condensed to fit (`digest`: summary, every kept model claim per function, imports, strings, up to six rule facts per function) |
| `report+code` | the report and Ghidra's decompiled C, half the budget each |
| `code` | Ghidra's decompiled C only: what maid adds is `report+code` minus this |
| `baseline` | the plain baseline's function descriptions (`baseline.py`) |
| `source` | the original source: the ceiling, what the rewriter and harness allow at best |
| `none` | the file name only: the floor, what can be guessed from "roman" or "maze" |

Every arm sees the file name, because maid does. The rewriter may answer in C or Python and gets up
to two more turns when its code does not compile (the compiler's message only; it never sees a case).
The rewriter is a choice of the run, not of the bench: the first round uses the local 9B (free); a
frontier rewriter is the stronger test and costs money, so it waits.

## Scores

- `compare`: per program, compiled or not, cases passed (exact stdout and exit status), by kind, and
  a line-level partial score for diagnosis.
- `score`: per arm, the mean pass rate over programs with a bootstrap interval (programs resampled),
  programs at 90% or more, and paired differences between arms by program. Twelve programs give wide
  intervals: read the paired differences, not the levels.
- `coverage`: per program, keyed functions with a kept model claim, and facets addressed (inputs,
  outputs, effects). Keyword-based and generous; the graded figure comes from `blind.py`.
- `blind.py make/score`: claims of every arm pooled and shuffled, function names made neutral
  (`f_1289` for both `sub_1289` and Ghidra's `FUN_00101289`) and citations left out, since only
  maid's arm has them. Grade against the source and the `.full` build's disassembly. Scores, per arm
  and per suite (own programs, real tools): true share with a Wilson interval for all claims, for
  **purpose claims** ("this is the licence check", found by maid's own role list in `purpose.py`
  plus a few intent phrasings) and for the rest apart, since purpose claims are the valuable ones
  and rest on the weakest check; and **facets explained**, the share of key facets (inputs, outputs,
  effects, purpose) the arm's claims state correctly, with the purpose facet apart.

Read the true share and the explained share together. Saying less raises the first and lowers the
second, so a cautious report cannot look better than it is.

## Head to head (`PROTOCOL.md`, `h2h.py`, `baseline.py`)

`PROTOCOL.md` is written before any run and fixes the comparison: arm A (Ghidra plus a hosted model,
a good workflow: bottom-up, callee summaries, a verbatim quote per claim, paid, built but not run),
arm B (Ghidra plus the same local 9B with that workflow, the fair free baseline), arm C (maid) and
B0 (the plain one-function-at-a-time baseline). Same binaries, same machine, equal model budgets: C
runs first, `h2h.py budget` reads its tokens per binary, B gets that many, A the same as B. The
metrics (M1 to M7: function descriptions right, program behaviour named, false and missed claims,
cost per binary, share of claims independently verifiable, analyst time) and the decision rules are
in the protocol; anything changed after a run is listed in its Changes section with the reason.
`h2h.py cost` gives tokens, model seconds and dollars per arm. `behaviour.json` holds five behaviour
items and one analyst task per program, written from the sources before any run; `blind.py` builds a
behaviour sheet from each arm's program summary. Analyst time needs people: the protocol gives the
tasks, the timing and the Latin square, and no figure is made up for it.

## Calibration (`calib.py`)

The keep score promises a true share; `calib.py` checks the promise on these unseen programs, not on
graded banks. `label` grades each replayed claim against a key derived from the debug build of the
same source (`.dbg`, built with `-g` and kept only when its `.text` is byte-identical to the
stripped build): the self-play grader's derived facts, plus the DWARF signature (argument count, an
Nth argument, returning a value or not). `report` gives the reliability table, ECE, Brier, AUROC and
the true share of claims kept at the shipped threshold against what the threshold promises, from the
debug-build labels, the sheet grades and the blind grades, each apart. The derived labels decide few
claims and mostly true ones, so read their AUROC with care. `fit` refuses any row about a held-out
program (`heldout_guard.py`): these programs are for measuring, never for fitting.

## Safety

Rewrites are model-written code, compiled and run on the machine that runs the bench. Every compile
and run goes through `sandboxed`: an empty temporary directory, no network (`unshare -rn`: a new user
and network namespace; `selftest` says whether it was available), limits on CPU (4 s), memory
(1 GiB), file size (1 MiB) and open files, a clean environment, a wall-clock timeout and capped
output. The harness refuses to run rewrites as root, and refuses a non-local model endpoint unless
`--allow-remote` is given (the material would leave the machine, and a hosted model costs money).

## Run

```bash
bench/rebuild/rebuild.py build && bench/rebuild/rebuild.py cases && bench/rebuild/rebuild.py key
bench/rebuild/rebuild.py selftest                     # harness and case strength, no model
# per program: maid eval build/P.strip build/P.full --out runs/P ...; maid accuracy sheet ...
bench/rebuild/rebuild.py rebuild --arm report --runs runs --endpoint http://127.0.0.1:8081/v1 --out rebuilt
bench/rebuild/rebuild.py compare --rebuilt rebuilt/report
bench/rebuild/rebuild.py score rebuilt/none rebuilt/report rebuilt/source
```

`jobs/job-rebuild-v1-9b.sh` does all of it on the PC, resumably, with the prebuilt binaries (so the
PC reads the same bytes as the cloud build, checked against `SHA256SUMS`, and needs no rustc or go).
The real tools' cases are written there: the cloud build never ran them. Ghidra is
optional: without it the `code`, `report+code` and `baseline` arms are skipped.

## Limits

- Seventeen programs, all command-line tools with text in and text out; five are real, and only
  two of those (cmark, astyle) are large. Programs that talk to a
  network, a GUI or files other than stdin are out of reach of this kind of test.
- A rewrite can pass by guessing from the file name; the `none` arm measures how much.
- `source` scores below 1.00 when the rewriter, not the report, is the limit: read `report` against it.
- The automatic coverage counts mentions, not correctness. Use the graded facets for claims.

> Second independent review, at 2fccb41 (9 December 2026). Its item IDs (A1-A5, C1, R1-R4, U1-U4, T1-T5)
> are its own; the fixes are under "Second review fixes" in docs/DECISIONS.md.

# maid: independent review and prioritized improvements

Reviewed 2026-12-09 at local main `2fccb41`, from `maid-main-20261209T222014-0649.bundle`. Nothing was changed in the repo. No model server was available, so every finding about model behaviour comes from reading code, the committed graded banks, or a stand-in model object; none is a new measurement of Qwen.

## Verdict

The deterministic half of maid is strong. The loaders survived 1,600 fresh fuzz cases with no crash and no hang, function boundaries and the direct call graph scored 1.0 on a stripped Rust binary, and the board's locking holds. The weak half is the part that makes maid more than a disassembler: the model's claims. Three things stand out.

1. Nobody knows the current truth rate. The last end-to-end graded run was iteration 2. Rule 7's argument check, rule 8, the symbolic checks, jump tables and the fine-tune have only been replayed on banks that were used to design them.
2. The gate fails open in places. A judge that returns nothing keeps every claim, and several validator rules can be passed with wording.
3. "Interpreted" overstates what the model read. On `/bin/ls`, the model can be shown at most 12% of `main`.

## What I ran

| Check | Result |
|---|---|
| Full test suite, gcc 13.3, Python 3.13, Ubuntu 24.04 | 641 passed, 1 failed, 41 skipped |
| Full test suite, `MAID_TEST_CC=clang` (clang 18.1) | 639 passed, 2 failed, 42 skipped |
| Fuzzing: 1,600 mutated ELF, PE and Mach-O files, new seeds, header-field and truncation mutations | 0 crashes, 0 hangs, worst case 0.23 s, peak 51 MiB |
| `maid run /bin/ls` (rules only) | complete in 12.4 s, 191 functions, 626 tasks |
| `maid eval` on a stripped Rust program (573 functions) | boundary precision and recall 1.0, call-graph recall 1.0, 68 s, 124 MiB |
| `maid eval` on a stripped static C++ program (4,698 functions) | stalled: 42 functions Blocked by the rules' own rejected claims; see R4 |
| MCP server driven as a client (13 tools, 12 calls) | all calls answered; errors clean; see U1 |
| Recovery probes (review raises; verifiers die; model server down) | see R1, R2 |
| Validator, symbolic checker and judge probes with adversarial claims | see A2 to A5 |

Not checked: any real Qwen run, `maid serve` on hardware, the MLX backend, the sandbox host package on a real host, and the `maid-eval` folder on the PC (the device link dropped before I could read it).

## Priority 1: fix before trusting model claims

### A1. Measure the truth rate at HEAD, on a program the rules were not tuned on

- **Evidence.** `docs/ACCURACY.md:246` is the newest full-run row (iteration 2, PR 30). Everything after it is a validator-only replay (`:247-248`) or has no number. `docs/AGENTS.md` "Results: not measured yet". The single bench binary is built from `tests/fixtures/*.c`, the same code rules 7 and 8, the glosses and the hex/decimal check were written against, so replays on it are in-sample.
- **The samples are too small for the decisions taken on them.** 95% intervals: baseline 37/52 is 58 to 82%; PR 27 run 43/50 is 74 to 93%; iteration 2 run 49/61 is 69 to 88%. The intervals overlap, so "71% to 80%" is suggestive, not shown. `--judge-votes` was decided on 86.7% against 85.5% (52/60 against 65/76), which is noise.
- **One grader.** Claude (Opus) graded every bank; the footnote at `ACCURACY.md:250` shows a regrade after an outside review, so grader error is real and unmeasured.
- **The rules' claims are never graded.** The iteration 2 report shows 458 rule claims against 61 model claims. Some are judgements, not reads: "imports `ptrace`, which suggests writing into other processes" for a `ptrace(TRACEME)` anti-debug check (iteration 2 report, H4).
- **Do.** (a) One full 4B run at HEAD on combo, graded, logged. (b) A held-out bench: 3 to 5 small open-source programs never used in tests, 300+ graded model claims in total, with a second grader on a 50-claim overlap to report agreement. (c) Print a Wilson interval beside every rate in `maid accuracy score`. (d) Grade a 100-claim sample of rule hypotheses once. (e) Add a per-function metric: share of functions whose kept claims contain no false one.
- **Impact.** Every other accuracy item depends on this. Without it, improvements cannot be told from noise.
- **Fixed when.** `ACCURACY.md` has a dated HEAD row with intervals on combo and on the held-out set, and `score` prints intervals.

### A2. The judge fails open

- **Evidence.** `llm.py:282-285` returns `(None, "", "")` for every claim on any `ModelError`: an HTTP 4xx, a cut-off reply, prose instead of JSON, a schema break. `verify.py:82-85` strikes only `v is False`, so "no verdict" keeps the claim, writes it as a note, and the review is recorded as judged (`worker.py:319-321`). Probe: a judge answering HTTP 400, then one answering prose, each approved "tally is a keylogger that steals browser cookies." with no dispute and no marker.
- **Why it matters in practice.** The README's own judge example uses `--ctx 8192`, while the judge is sent up to 16,000 characters of disassembly (`llm.py:84`) plus claims and 48 + 150n output tokens. Hex-heavy text tokenizes poorly, so overflow and a 400 are plausible exactly on big tasks. Unverified without a server.
- **Do.** Treat no verdict as "not judged": retry once, then hand the review back like an outage, or keep the claim marked `unjudged` and grade the function no higher than "accounted for". Count unjudged claims in the report header. Size the judge prompt from the server's context (`/props`, `/tokenize`) instead of a character constant.
- **Fixed when.** The probe above yields no approved, unmarked claim; a test covers 4xx, truncation and prose.

### A3. Rule 8 (roles need grounds) is easy to satisfy by accident and easy to step around

- **Evidence, probes on a compiled test program:**
  - "count decrypts the string in place with a rolling cipher", citing one line of a function that only calls `strlen`, was **accepted**. The cipher ground at `validator.py:104` includes `\bxor\b`, and `xor eax, eax` is in nearly every function. The grounds are searched in the whole cited record, not the quoted lines (`validator.py:371,380`).
  - "tally is a password check that logs each attempt", sent as kind `identity`, was **accepted**: rule 8 runs only for behavior and hypothesis (`validator.py:246`).
  - "tally is a keylogger that steals browser cookies and installs persistence" was **accepted**: the role list has six families and none of these words.
  - "tally loops exactly 4096 times and returns 7" was **accepted**: rule 4 grounds hex numbers only (`validator.py:226`), not decimals.
- **Do.** Ground a role on the quoted lines, or lines the claim names, not the whole record. Exclude zeroing idioms (`xor r, r`) and require a loop or a signature for cipher words. Apply rule 8 to identity claims. Extend the role list from `capabilities.py` (keylogging, persistence, injection, credential theft, screen capture) so each capability word needs its import. Ground decimal numbers the same way as hex.
- **Impact.** Role claims were 40 of the false claims in the banks; this closes the cheapest ways past the rule.
- **Fixed when.** The four probe claims are rejected, and a validator-only replay shows true claims struck does not rise by more than 2 per bank.

### A4. An identity claim needs "two code records", and a function's own disassembly and CFG count as two

- **Evidence.** `validator.py:290-296`. Probe: "tally is the CRC32 checksum routine of zlib", citing the function's `disasm.range` and its `cfg.view`, was accepted as `identity`, confidence high. Both records are views of the same bytes.
- **Do.** Require a signature or KB match for identity; otherwise downgrade to hypothesis. If two records are kept as an alternative, require non-overlapping address ranges.
- **Fixed when.** The probe is downgraded to hypothesis.

### A5. The symbolic checker "proves" a sleep claim with the wrong unit

- **Evidence.** `claimcheck.py:239`: `want = {n * scale, n}` accepts the bare number for any unit that is not ms or minutes. Probe: for `usleep(5)`, "nap sleeps for 5 seconds." returned **proved**. A proved claim skips the judge (`verify.py:72`) and makes the function "verified" (`status.py`), the highest grade. `Sleep(5)` (5 ms) read as "5 seconds" passes the same way.
- **Do.** When the claim names a unit, convert with the callee's unit and compare exactly; accept the bare number only when the claim names no unit.
- **Impact.** Small in volume, but "verified" must never be wrong, or the grade loses its meaning.
- **Fixed when.** The probe returns refuted, and a test covers `sleep`, `usleep` and `Sleep` with each unit.

## Priority 2: honest coverage and recovery

### C1. "Interpreted" does not say how much of the function the model saw

- **Evidence.** The prompt holds 16,000 characters (`agent.py:59`), at most 60% for the function's own pages (`agent.py:193`), each page cut at 4,000 characters (`agent.py:220`). Measured on `/bin/ls` with the run's own evidence, as an upper bound (no proven-facts record or callee notes competing): 11 of 191 functions are only partly shown, and they hold 35% of all instructions. `main` (0x4da0): 192 of 1,647 instructions, 12%. The largest (0x14790): 320 of 1,848, 17%. Review checks that the gathered disassembly covers the range (`verify.py:101-108`), not that it was shown. One kept claim then grades the whole function "interpreted".
- **Do.** Split a function that does not fit into chunk tasks along CFG regions, each with its own claims, and a function-level task that reads the chunk notes, as modules already do for functions. Until then, store the share shown per task and print it; cap the status at "partly interpreted" below a threshold.
- **Impact.** The largest functions are usually the most important ones (`main`, dispatchers, parsers). This is the biggest gap between what the report says and what was read.
- **Fixed when.** The probe script reports 100% of instructions shown across a function's tasks, or the report lists each partly read function with its share.

### R1. A review that raises is retried forever

- **Evidence.** `worker.py:178-185` gives a task back after an exception only for non-verify roles. A verifier's task stays in Review until its lease expires, is reaped, and is claimed again; reviews have no attempt counter. Probe (review raising on the strings task, lease 2 s): 9 error posts in 25 s, state still `review`, `rework=0`; the run ended only because I passed a timeout. `maid run` has no default timeout (`cli.py:898`). `ARCHITECTURE.md` says "a verifier gives its review back at once", which the code does not do.
- **Do.** Count failed reviews per task; after 2, block the task with the traceback as the reason. Give the review back immediately on exception.
- **Fixed when.** The probe ends "stalled" with that task Blocked and named in the report.

### R2. The coordinator does not notice dead workers

- **Evidence.** `board.claim` and `claim_review` run outside the worker's `try` (`worker.py:150-153`), so a SQLite error there ends the thread. `coordinator.py:300-350` uses `_alive()` only for reaping. Probe (both verifier threads dead): the run sat with one task in Review until my timeout. With no `--timeout` it never ends.
- **Do.** Wrap the claim in the loop's error handling with backoff. In the coordinator, restart a dead worker thread, and if a role has open work, no live worker and no progress for N minutes, stop with status `stalled` and say why.
- **Fixed when.** The probe either recovers by restarting the verifiers or ends `stalled` within the limit.

### R3. A run where the model never answered still says "model: qwen" at the top

- **Evidence.** With the endpoint unreachable, the run completed in degraded mode and marked each task, which is good. The header still reads `model: openai-compat:qwen3.5-4b` and "coverage complete". There is also no check that the endpoint answers before the run starts; with the default `--model-wait 600` a mistyped port means ten quiet minutes.
- **Do.** One request to the endpoint before seeding, with a clear error. Put "N of M tasks done without the model; K claims unjudged" in the report header and the final status line.

### R4. The rules write claims their own validator rejects, and a rules-only run then stalls

- **Evidence.** `maid eval` on a stripped static C++ program (4,698 functions, rules only): `status: stalled`, exit code 1, 42 functions Blocked, 255 rule claims rejected, after 643 s and 416 MiB. Boundaries and calls were still good (precision 0.9991, recall 0.9996, call-graph recall 0.986). The rejections are the accuracy rules turned on the rules' own output: 200 times "sub_X makes no direct calls in [range)" was rejected by rule 7 because the cited code has a call (the claim is false, or means an indirect or tail call); 38 times the PEB anti-debug claim was rejected by rule 8 for not citing a debugger check (in glibc code this is a false positive on an `fs:`/`gs:` read); 17 times a string of spaces was too short a quote. A function whose only non-layout claim is rejected fails review ("needs at least one behavior, relation, identity or hypothesis claim") and is Blocked after two reworks.
- **Do.** Fix the "makes no direct calls" rule so it agrees with rule 7. Restrict the PEB rule to PE files. When a rule claim is rejected, drop it and still pass the function on its layout facts as "accounted for", with the rejection counted as a rule bug in the report. Add a static C++ and a Rust binary to the test corpus with the assertion "0 rule claims rejected, status complete".
- **Impact.** Any large static Linux binary currently ends "stalled" without a model. Each validator rule added for the model should be run against the rules' own claims before it lands.
- **Fixed when.** The same run ends `complete` with 0 rule claims rejected.

## Priority 3: usability

### U1. The MCP report is cut to the first 60,000 characters with no notice

- **Evidence.** `mcp_server.py:398` slices `out[:MAX_TEXT]`. For `/bin/ls` the report is 836,508 bytes, so a client gets 7%: triage, the import list, the string list and the first functions. The rollup, behaviour tables and hypotheses are at the end and never arrive. Same for `maid_story`.
- **Do.** Add `section` and `page` arguments and a short default view (summary, status table, behaviour tables, headings with sizes). Always say when text was cut and how to get the rest.
- **Fixed when.** A client can reach every section of the `ls` report, and no result is cut silently.

### U2. The report has no summary and buries the model's claims

- **Evidence.** `ls` report: 8,675 lines; rollup at line 8,437. In the iteration 2 report the model's 61 claims sit among 458 rule claims. The rules-only rollup for `ls` is seven switch-table facts; nothing says "lists directories, reads these environment variables".
- **Do.** Open the report with one page: what the program does (capabilities from imports and strings, with citations), the model's top claims by function, anti-analysis findings, and what was not read. Move enumerations (imports, strings, regions, data) to linked files. Add a "model claims only" view.

### U3. Command-line rough edges

- `maid run /nonexistent` prints a traceback (`inflate.py:149`) instead of one line.
- `maid board --db missing.db` and `maid report --db missing.db` create an empty database at that path and print zeros (`db.connect` always creates the file). Read-only commands should open read-only and fail on a missing file.
- `README.md:64` says "There are no optional extras"; `pyproject.toml` defines `mlx`.
- `README.md:136-137` shows 44/50 and 50/61; the log has the regraded 43/50 and 49/61.

### U4. Library code takes the model's time outside Go

- **Evidence.** Go runtime code is grouped into library tasks. A stripped Rust hello-world-sized program gives 573 function tasks, nearly all `std`; at the README's 20 s per function that is over 3 hours for a handful of functions of the program's own. The knowledge base (`kb.py`) can recognise library code but ships empty.
- **Do.** Ship or build on first use KB packs for Rust std, libstdc++, glibc and MSVCRT static code, and fold matches into library tasks the way `golib.py` does.
- **Fixed when.** The Rust probe opens func tasks for the program's own functions and a handful of library tasks.

## Priority 4: hygiene

- **T1. The suite is not green on Ubuntu 24.04**, which is what `ci.yml` runs on GitHub. `test_segments_with_packed_relative_relocations_keep_import_names` expects `printf`, and Ubuntu's fortified gcc emits `__printf_chk`. `test_critic.py` picks "hash" or "parser" by address parity (`:23`); clang 18 aligns every function to 16, so no "parser" claim exists and two tests fail. Accept both spellings; choose by index, not address.
- **T2. `build/lib/` is tracked**: 90 files, 34 already differ from `src/`. Remove it and ignore `build/`.
- **T3. 41 references to `docs/REVIEW.md`**, which is not on main. Land it or drop the references.
- **T4. The memory-safety test covers `src/maid` only**, not `maidhost` or `maidmlx`, and does not catch `os.fork`, `os.exec*`, `os.posix_spawn` or `multiprocessing`. I found no violation; the test should say so for all three packages.
- **T5. The fuzz test uses one fixed seed** (`test_robustness.py:29`). Keep it for CI and add a nightly run with a random, logged seed.

## Design of the coordinator

The coordinator is code, not a model, and that is the right choice for a 4B: scheduling, deduplication and stopping are exact, and the board's compare-and-set transitions hold under the race tests. Two structural limits are worth knowing:

1. **Review is not independent in the sense the docs suggest.** In a rules-only run, "passed review" means the same validator ran twice. With a model, the judge is by default the same 4B that wrote the claim. The four-eyes rule separates worker names, not judgement. The measured judge (strikes 63% of false and 38% of true claims at baseline) adds less than its cost suggests; `maid compare-agents` exists to test this and has never been run. Run it as part of A1 before investing more in the judge.
2. **Deterministic checks are the lever that works.** Symbolic checks refuted 18 of 95 false claims and 0 of 198 true ones. Each new claim shape the checker can read moves claims from "the 4B's opinion" to "checked". After A1, the most valuable accuracy work is more shapes (return values, argument counts, loop bounds, string-to-call pairing), not more prompts or votes.

## Suggested order for the implementing thread

1. A2, A5, R1, R2, R4 (small, contained, each with a probe to turn into a test).
2. A3, A4 with a validator-only replay to watch true claims struck.
3. T1 to T3, U3 (an hour of cleanup; makes CI trustworthy again).
4. C1 share-shown accounting and U1, U2 (report and MCP).
5. A1 full run and held-out bench on the PC, then `compare-agents`.
6. C1 chunked functions, U4 library packs.

The probe scripts are in project files under `review-fable/probes/` (`probe1.py` to `probe5.py`, `fuzz.py`, `mcp.py`); each is short enough to turn into a test.

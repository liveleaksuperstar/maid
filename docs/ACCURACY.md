# Accuracy: how many kept claims are true

maid checks that every claim cites real evidence: the quote is in the record, the addresses and
names are in what it cites. That is citation validity, and it was near 100% on every run. It
does not say the claims are right. This file tracks the number that does: of the claims the
report keeps, how many are true, judged by hand against the program's source.

## How it is measured

1. Run maid on the 42-function test binary in `bench/accuracy/` (the test fixtures linked into
   one program; `build.sh` rebuilds it, but the graded claims are about the committed build):

   ```
   maid eval bench/accuracy/combo.strip bench/accuracy/combo.full --out run --model openai \
       --endpoint http://127.0.0.1:8081/v1
   ```

2. Draw 100 accepted model claims, kept and struck alike. Claims already graded in a bank carry
   their verdict, so only new ones need grading:

   ```
   maid accuracy sheet --db run/maid.db --out run/claims.jsonl \
       --known bench/accuracy/combo-4b-20261208.jsonl
   ```

3. Grade each line with `null` in `"true"`: `true` or `false`, and in `"why"` what is wrong.
   Check against `tests/fixtures/*.c` and the disassembly of `combo.full`. A claim is false
   when a material part is wrong (a wrong fact, address, role, argument or purpose); a width
   slip (dword for qword) is let pass.

4. Score it and add a row to the log below:

   ```
   maid accuracy score run/claims.jsonl --label "what changed" --log docs/ACCURACY.md \
       --log-model "qwen3.5-4b Q4_K_M" --log-binary "combo (42 functions)"
   ```

Claims you marked with `maid feedback` (in Ghidra or on the command line) are grades too:
`sheet` fills them in with `"graded_from": "analyst"`, and `maid feedback export --db run/maid.db
--out graded.jsonl` writes every analyst-graded model claim of a run as a bank to score or replay.

A change to the gate alone (validator, judge prompt, what the judge is shown) can be measured
on the claims already graded, in minutes and without grading anything new:

```
maid accuracy replay bench/accuracy/combo-4b-20261208.jsonl --db bench/accuracy/combo-4b-20261208.db \
    --binary bench/accuracy/combo.strip --model openai --endpoint http://127.0.0.1:8081/v1
```

Without `--model openai` only the validator runs again and the recorded judge verdicts stand.
The critic is not replayed. A change to what the author model writes (its prompt, the notes on
disassembly lines) needs a new run and a newly graded sample.

Report both rates. A fix that raises the kept truth rate by striking many true claims has not
made the report better: "true claims struck" must not rise much.

A larger, automatically graded bank comes from self-play on generated programs: see
[SELFPLAY.md](SELFPLAY.md). The hand-graded banks here stay the ground truth it is checked against.

## Baseline (2026-12-08): why false claims survived

Qwen3.5-4B Q4_K_M as author and judge, critic `headline`, main at e0a101e plus PR 25. 112
accepted model claims, 100 sampled, graded by Claude (Opus) against the source. The bank is
`bench/accuracy/combo-4b-20261208.jsonl`; the run is `combo-4b-20261208.db`.

| | all | kept in report | struck by judge/critic |
|---|---|---|---|
| true | 60/100 | 37/52 (71%) | 23/48 |

Findings:

- **The judge barely tells true from false.** It struck 51 of the 52 struck claims (the critic
  one). It struck 25 of 40 false claims and 23 of 60 true ones: 63% against 38%. Its reasons
  for striking true claims were mostly "the evidence does not explicitly state" a fact that sat
  in a cited note or in the part of a record it was not shown. It saw only three lines around
  each quote, all of a task's claims shared one evidence block with no sign of which record
  went with which claim, and the schema made it write the verdict before its reason.
- **The stack canary was read as program logic** in 10 of the 40 false claims ("compares the
  result against a threshold in fs:[0x28]", "reads a byte from fs:[0x28]"). 3 were kept.
- **A callee's role was guessed from its neighbours** in 8 ("a wrapper that prints a string"
  for a function that calls `system`). 5 were kept.
- **Arithmetic and register details** were wrong in 9: `lea ecx, [rcx+rcx*2]` read as
  doubling, `shr rax, 0x3f` as "non-zero", buffer and key arguments swapped, a loop read
  backwards.
- **Purpose inflated** in 7 ("an exfiltration routine"); most were struck.
- **"Not called by any function"** was kept for a function called through a table of function
  pointers: `xrefs.to` counted only instructions, not pointers stored in data.

## Changes

1. Disassembly notes (`glosses.py`): `{stack-protector canary ...}` on fs:[0x28] / gs:[0x14]
   lines; what an import does and its argument order on call lines (`{runs a shell command:
   system(command)}`); arithmetic idioms (sign-bit shifts, `lea` multiplies, division by a
   magic constant); tables of string pointers. `cfg.view` writes the canary branch as "stack
   canary changed (stack-protector check)", for gcc and clang alike.
2. `xrefs.to` lists data slots that hold a pointer to the function, and the rules state it
   ("The address of sub_X is stored at 0x3da0 in .data.rel.ro, so it can be called through a
   pointer").
3. Validator rule 7: a claim naming fs:[0x28] must call it the canary; "is not called" must cite
   an `xrefs.to` with no references; "makes no calls" must cite code without calls.
4. The judge: reason and evidence line before the verdict; each claim listed with the records it
   cites; short records (40 lines or fewer) shown whole, and the lines a claim names by address
   always shown; a checklist of the details to check, and that a cited note's label counts as
   shown. Evidence budget 12,000 to 16,000 characters.
5. The author prompt says what the braces notes are, and not to guess a callee's role from its
   name or caller.

Measured so far without a model: the validator replay (change 3) on the baseline bank strikes 2
more false kept claims and 1 true one (36/49 kept true, 73%). Changes 1, 2, 4 and 5 need the GPU:
a judge replay for 4, a new run and graded sample for all of them.

## Iteration 2 (after PR 27's measurements)

The PR 27 run kept 44 of 50 claims true (88%; 43 of 50 after the regrade in footnote 1), but the 4B judge now struck more true claims than
false ones (28 of 72 true, 22 of 28 false). Reading the 28 true claims it struck:

- **The judge misread code the notes did not cover**: `lea eax, [rdi+rsi]` "computes an address,
  not a sum"; djb2's `shl 5` then add "is h * 32, not h * 33"; `setne` read backwards.
- **It argued against facts the rules had proven** (a djb2 signature, a call) because the facts
  were in the task's `rules.proven` record, which the claim did not cite and the judge did not see.
- **It disputed claims for detail they leave out** ("does not explicitly state 'user input'").
- Judgebench agrees: the 4B catches 93 of 100 planted false claims but disputes 29 of 100 true
  ones; the 9B disputes 7 and catches 40.

The six false claims kept: 0x258 read as 400 seconds; opcode 3 (x3) read as doubling (the VM
handler record carried no notes); a strcmp branch, an exit status and argc read wrongly; a
switch called a divide-by-3 dispatcher.

Changes:

1. More notes: `lea r, [a+b]` as a sum with no memory read; `setcc` as 1 or 0 on its condition;
   the decimal value of an immediate moved into an argument register or compared
   (`{0x258 = 600}`); and the same notes inside `vm.handlers` lines.
2. Validator: a hex number with only a decimal, or a decimal and a time unit, in brackets must
   agree ("0x258 (400 seconds)" fails); a size or count in brackets, such as "0x10 (4 bytes)" or
   "0x2004 (10 cases)", is another fact and passes.
3. The judge sees the task's proven facts after the cited lines, and is told that proven facts,
   signatures and the notes are correct and that a claim is disputed for what it gets wrong, not
   for what it leaves out.
4. `--judge-votes N`: the judge answers N times, each with the claims in another order and another
   seed, and a claim is
   struck only when every answer disputes it. Default 1: the GPU replay (below) showed 2 cuts true claims
   struck but lowers the kept truth rate.

Measured without a model: the validator replay on the PR 27 bank strikes the "0x258 (400
seconds)" claim and nothing true (44/49 kept true, 90%). Changes 1, 3 and 4 need the GPU.

## Iteration 2 results (PR 30, main a543859)

Measured on the 4B on 2026-12-08. Judge replays on both graded banks, with one judge answer and
with two (a claim struck only when both dispute it):

| bank | votes | kept true | false kept | false struck | true struck |
|---|---|---|---|---|---|
| baseline | 1 | 33/40 (82.5%) | 7 | 33/40 | 27/60 |
| baseline | 2 | 40/53 (75.5%) | 13 | 27/40 | 20/60 |
| PR 27 | 1 | 52/60 (86.7%) | 8 | 20/28 | 20/72 |
| PR 27 | 2 | 65/76 (85.5%) | 11 | 17/28 | 7/72 |

With one vote, the iteration 2 judge strikes fewer true claims than PR 27's (20 of 72 on the PR 27
bank, down from 28) and keeps 52 true claims instead of 44, but lets 3 more false ones through.
A second vote cuts true claims struck further (7 of 72) at a small cost in kept truth on the PR 27
bank (85.5% against 86.7%) and a large one on the baseline bank (75.5% against 82.5%): the false
claims a single 4B answer catches are often the ones a second answer lets go.

Full run with `--judge-votes 2` (993.5 s, 43 of 43 functions, 93 model claims accepted, quote
validity 0.912), all 93 accepted claims graded (`bench/accuracy/combo-4b-20261208-iter2.jsonl`):
50 of 61 kept claims true (82%; 49 of 61 after the regrade in footnote 1), 17 of 28 false struck, 15 of 65 true struck. Against the PR 27
run (44 of 50, 88%; 28 of 72 true struck) it keeps more true claims and drops fewer, but its kept
truth rate is lower.

Decision: `--judge-votes` stays at 1 by default. Kept truth is the number this log tracks, and a
second vote lowered it on both banks. Use 2 when coverage matters more than precision.

The eleven false claims kept show where to go next, since the judge passed them all:

- Roles invented from names or shape: walk read as a validator, main as a "challenge sequence",
  the canary as defensive programming, ptrace(TRACEME) as debugging another process.
- Data flow misread: strcpy into "the same buffer" (it is a different one), the rdtsc threshold
  attributed to clock_gettime, decode's length read as the key length, "combined input" printed.
- Argument roles: an int read as a pointer (main_switch), inner's second argument called its first.

## Iteration 3 (writer side)

The judge passed every false claim the iteration 2 run kept, so this round changes what the
writer sees and is told:

1. An `{args: 1st edi = 0x3, 2nd rsi = rdi}` note on each call line in `disasm.range` (64-bit
   code), read back to the previous call or jump. A stack address says so ("address of stack
   rsp+0x40"), `lea esi, [rdi+0x1]` reads as arithmetic, and a load reads "value at [...]".
   The run kept "the first argument (rsi)" for inner(3, r), "takes a pointer in rdi" for an
   int, and "the same stack buffer" for buffers at rsp and rsp+0x40.
2. Validator rule 7: "the first argument (rsi)" fails, since rsi is only ever the 2nd
   (System V); an ordinal any convention gives the register passes.
3. Prompt: name arguments by the note's ordinals; name a role only when the code shows it (a
   check is a compare whose result picks the return or a branch; a loop that adds is a sum);
   two stack buffers are the same only at the same offset; the canary says nothing about intent.

Changes 1 and 3 need a new run and a graded sample; the validator replay measures 2.

## Iteration 4: purpose and role claims

Of 108 claims in the three graded banks that give code a role, 40 are false: "a minimal wrapper
around the system call interface for printing a string" for a function that calls `system`,
"logging" for code that prints nothing, "obfuscation or exfiltration" with no network call, "AES
encryption" for a single S-box pass. The symbolic checks cannot see these: they are about purpose,
not values.

1. Validator rule 8: a behaviour or hypothesis claim that gives code a role (prints or logs,
   uses the network, encrypts or decrypts, detects a debugger, checks a password, runs a
   command) must cite what shows it: the call to the import that does it, the string it
   compares, the cipher signature or xor/rotate work. A role said to be absent ("without
   logging", "prints nothing"), a word inside a quoted string, and a role a cited verified note
   or proven fact already states need nothing.
2. Prompt: cite the call, string or signature behind a role, also for a called function's role.

Replay without a model (validator only, symbolic checks on, recorded judge), rule 8 off then on:

| bank | kept true, off | kept true, on | false struck | true struck |
|---|---|---|---|---|
| baseline | 36/47 (77%) | 36/45 (80%) | 29/40 to 31/40 | 24/60 both |
| PR 27 | 44/47 (94%) | 43/46 (94%) | 25/28 both | 28/72 to 29/72 |
| iteration 2 | 50/58 (86%) | 49/57 (86%) | 20/28 both | 15/65 to 16/65 |

Two false claims struck, two true ones lost: both true ones label a callee "(debugger check)"
without citing its code, which the rule asks the writer to do. Most role claims cite a verified
note that already gives the role, so a replay cannot show the rule's main effect: a writer told
to cite the grounds, and turned back when it does not. That needs a new run.

## How sure the numbers are (2026-12-09)

Until now this file compared rates like 43/50 and 49/61 as if they were exact. They are not.
`maid accuracy score` now prints, next to every rate:

- the Wilson interval, which treats claims as independent, and an interval from resampling whole
  functions, which does not. Claims about one function are right or wrong together (in the three
  older banks one function has 2 of 9 claims true and another 9 of 9), so the second is the
  honest one. The design effect on kept claims is 1.1 to 1.4: 100 kept claims tell about as much
  as 70 to 90 independent ones.
- the share of true claims the gate kept, not only the share of kept claims that are true.
- the share of functions whose kept claims are all true. The per-claim rate rises when the writer
  splits one claim into three; this one does not.
- the kept truth rate by claim kind, task kind and claim length.

The rest of the toolbox (all in `accstats.py`, pure Python, seeded):

```
maid accuracy compare replayed.jsonl            # two gates on the same graded claims (paired)
maid accuracy compare run-a.jsonl --other run-b.jsonl   # two runs (unpaired)
maid accuracy signals bank.jsonl [--signal score --signal signals.probe]
maid accuracy split bank.jsonl --out half [--by program]   # calibration/test, no shared function or text
maid accuracy graders mine.jsonl --other theirs.jsonl      # agreement and Cohen's kappa
maid accuracy plan --from-rate 0.85 --to-rate 0.90         # graded claims a target needs
```

What the plan says: to show one run is above 85% when it is really at 90% takes about 400 graded
kept claims; to show a run at 90% beats a run at 85% takes about 960 kept claims per run. A run on
combo yields 45 to 70. So two runs on combo can never rank two versions 5 points apart, and every
"improved from A to B" in the log above this section is within noise except the baseline against
the rest. A gate change is different: replayed on the same graded claims it is a paired
comparison, and `compare` reports how many claims changed for the better and for the worse with a
sign test. Rule 7 on the baseline bank, for example: 6 false claims newly struck against 1 true
one, kept truth +9 points (interval +1 to +17).

Rule for this log from here on: a number is quoted with its interval; a change is called an
improvement only when the paired interval excludes zero, or the unpaired one does on runs big
enough for it.

## 4B against 9B on today's code (2026-12-09, main 2fccb41)

The first graded full runs since iteration 2. Same command and defaults for both models, each
judging its own claims; 100 claims sampled from each, all 200 graded by Claude (Fable) against
the sources and the disassembly of `combo.full`, shuffled together with the model hidden.
Banks: `bench/accuracy/combo-4b-20261209-size.jsonl`, `combo-9b-20261209-size.jsonl` and their
run databases.

| | kept true | interval (functions resampled) | all claims true | true claims kept | false claims struck | functions all true |
|---|---|---|---|---|---|---|
| 4B | 39/45 (87%) | 75 to 97% | 70/100 | 39/70 (56%) | 24/30 | 27/32 |
| 9B | 64/68 (94%) | 87 to 100% | 89/100 | 64/89 (72%) | 7/11 | 37/40 |

- **The 4B's 87% cannot be told from iteration 2's 80%.** 49/61 lies inside the interval.
- **The gate throws away 44% of the 4B's true claims** (31 of 70) to get there, and keeps 45
  claims in 100. All the work since the baseline moved precision; this is the first time the
  other side is in the table with an interval, and it is the larger loss.
- **The 9B is better at writing, not at judging.** 89 of its 100 raw claims are true against 70.
  On kept claims its lead is 7 points with an interval of -4 to +21: not shown. It also writes
  shorter claims (10 of 100 have 26 words or more; the 4B has 44).
- 18 of the 200 grades were judgement calls (marked `"borderline": true`). Graded strictly the
  rates are 35/45 (78%) and 62/68 (91%); graded leniently 39/45 and 65/68.
- **Second grader.** Claude (Opus) graded the first 50 lines of the 4B sheet with the verdicts
  removed (53 claims matched by text): the two gradings agree on 47 (89%, interval 77 to 95%),
  Cohen's kappa 0.77. In 5 of the 6 disagreements the second grader is the stricter one, all on
  role or naming claims (FNV-1 for FNV-1a, "alignment padding" for an early-return `ret`,
  "initialization" for exit-time code, an invented "status flag"); in the sixth it accepts "input
  passed in rsi", which this bank marks false by precedent. So the grades here lean lenient on
  purpose claims, and about one grade in nine depends on who grades. A rate from one grader
  carries that on top of its sampling interval.

Where the 4B's kept false claims came from: an invented role twice ("timing gate enforcing a
minimum duration", "sum of non-zero values"), an off-by-one range, a reversed return value with a
wrong unit, argv[1] placed in the wrong register (twice). Where its struck true claims went: the
judge's own misreadings (`lea eax, [rdi+rsi]` "is an address, not a sum" despite the note; the
jump-table case counted from the wrong entry; FNV-1a "is FNV-1") and "the evidence confirms X,
but does not explicitly state Y" for a Y that is a fair summary.

### The judge is about as good as counting words

`maid accuracy signals` ranks claims by a score and reports the AUROC: the chance that a true
claim scores above a false one (0.5 is a coin, 1.0 is perfect). On the four hand-graded 4B runs
(370 distinct claims):

| score | AUROC | interval |
|---|---|---|
| gate (kept by judge and critic) | 0.65 | 0.60 to 0.70 |
| shortness (fewer words is better) | 0.62 | 0.53 to 0.70 |
| the writer's stated confidence | 0.53 | 0.48 to 0.58 |
| gate and shortness together | 0.70 | 0.63 to 0.77 |

A claim the judge struck is true 96 times in 181 (53%, interval 46 to 60%): its strike is close
to a coin flip on a population that is 66% true. The judge costs a model call per task; the word
count costs nothing and carries about the same information. The length effect was first seen on
the three older banks and then held on the two new runs, which were graded afterwards (4B: 14 of
16 claims under 18 words true, 27 of 44 of 26 words or more; 9B: 36 of 39 and 7 of 10).
Splitting the judge's written reasons into "says the claim is wrong" and "says the evidence does
not state it" does not help either: the claims behind both kinds of reason are true about half
the time (35 of 62 and 11 of 26 on four runs). The self-play bank agrees on the gate (0.67 on 330
auto-graded claims of 20 programs); its 0.75 for shortness is inflated, because the grader marks
a claim true only when few words are left unchecked, which favours short claims.

What follows from this:

1. A keep threshold calibrated on the current signals can only trade coverage for precision
   along a curve this flat: keeping the top 40% of claims by gate and shortness gives about 82%.
   It makes the promise honest; it does not make it 90%. A stronger signal is needed first.
2. The writer matters more than the gate. Raw truth is 70% for the 4B and 89% for the 9B, and
   no gate measured here adds 19 points.
3. Any new signal (a probe, blind questions, agreement across samples) should be put through
   `maid accuracy signals` on a split by function or program before it is wired into review. One
   that does not beat 0.70 is not worth a model call.

### Experiment: a word limit on model claims

`MAID_MAX_CLAIM_WORDS=N` sends a model claim of more than N words back once to be cut to one
fact (the rules' claims are exempt; off by default). As a strike on the graded 4B run, N = 30
would keep 34/38 instead of 39/45: no measurable change, as expected of a filter on 45 claims.
The point is the live effect, where the writer rewrites instead of losing the claim, and that
needs a run: the same command with and without `MAID_MAX_CLAIM_WORDS=25`, graded with the model
and the setting hidden. Report the per-function rate as well, since shorter claims raise the
per-claim rate by themselves.

## Truth probe (bench/probe): built, not yet run on the model

The research pass ranks a linear probe on the 4B's hidden states as the most promising new
signal (0.83 to 0.95 AUROC in the literature, 0.89 for Qwen3-4B on trivia questions). Those
numbers are for short factual answers, and the papers report that such probes transfer poorly
between datasets. Whether a probe reads truth for claims about disassembly is unknown, and the
bar it has to clear is known: 0.70.

- `bench/probe/dump.py` rebuilds, for each graded claim, the request review sends the judge for
  that claim alone, runs one forward pass of the checkpoint (4-bit, no generation) and stores the
  last token's hidden state at every second layer.
- `bench/probe/fit.py` fits a ridge logistic probe per layer with numpy, picks the layer inside
  each training fold, and reports AUROC three ways: on a held-out source (train on self-play,
  test on the hand-graded combo runs), by program, by function. It writes each claim's
  out-of-fold score as `signals.probe`, so `maid accuracy signals` compares probe, judge and
  word count on the same rows.

Tested here with a stand-in for the model (planted direction found, noise reported as chance);
the torch path has not run. About 800 graded claims exist (five hand-graded runs and the
self-play bank), which is few for a 2,560-dimension state: expect a wide interval, and treat a
by-function AUROC well above the by-program one as overfitting to combo.

## Held-out bench (bench/heldout)

Every number above is about combo, whose sources are the test fixtures that the rules, notes and
prompts were written against. `bench/heldout/` holds four programs nothing was tuned on (a hash
table store, a run-length coder, a loader-like beacon, a postfix calculator), with a build script
and the rules for keeping them held out. No model run on them exists yet.
## Iteration 5: blind role questions and a calibrated keep threshold

Details in [CALIBRATION.md](CALIBRATION.md).

1. Blind role questions (default on): a role claim is checked by asking whether the code it is about,
   or anything it calls, does that job at all, answered from the binary without the claim. A "no"
   over a closed call reach strikes it. On all three banks it contradicted 8 claims, all false; the
   replay strikes one more false claim on the baseline bank and no true one (36/44 kept true, 82%).
2. A combined claim score and a keep threshold calibrated on held-out functions (`--calibration`,
   off by default). In functions mode at an 80% target, 80% of held-out functions had no false claim
   kept (review alone: 70%), keeping 237 of review's 332 claims; at 90%, 91% clean and a third of the
   claims kept. The score's AUROC is 0.66: not yet strong enough to certify "kept claims at least 90%
   true" (claims mode), which needs about 160 kept calibration claims or a stronger score.
3. Reason first, then JSON (`--reason-first`, off): one run per arm, graded blind. Kept truth was the same
   (87% vs 89%), but 87% of claims were true as written against 70% (11 false claims written against 35).
   The judge then struck true and false claims alike, so the gain was lost at the gate. A second seed pair
   would settle whether this is writer variance.

## Iteration 6: a fixed list of roles, voting, and pseudo-C

Purpose claims are still the largest group of false claims a reader is left with. Three changes
aim at them (Heather approved them on 2026-12-09); only the first can be measured without a GPU.

1. **A fixed list of roles** (`src/maid/purpose.py`, validator rule 8). A claim may give code a
   role only from a list of 27 (printer, network, exfiltration, cipher, hash, check, password,
   dispatcher, wrapper, launcher, anti-debug, anti-vm, anti-analysis, timing, file, injection,
   loader, keylogger, screen-capture, persistence, credential-theft, allocator, copy, lookup,
   parser, driver), each with the evidence it needs. The evidence must be on a line the claim
   quotes, in the cited code of the function the role is about (the claim's first-named function
   or the last one named before the role word, so "calls sub_1290 (VM check)" rests on sub_1290's
   code), or in a record that states a verified conclusion (a signature match, a proven fact, a
   verified note). A word elsewhere in a long record no longer counts for a role about another
   function, and `xor eax, eax` is not cipher work. Cipher, hash and parser roles also need a
   loop in that code unless a signature names the algorithm. A purpose phrase whose head names
   no listed role ("a conditional logging or status check mechanism" passes only for its roles;
   "a bootstrap telemetry mechanism" is refused) and words of intent ("defensive programming",
   "malicious", "ransomware") are refused. Rule 8 now covers identity, relation and hypothesis
   claims too, not only behaviour and hypothesis. Role words inside names (`runtime.parsedebugvars`,
   `internal/godebug.lookup`) and quoted strings are not roles. The same list, with what each
   role needs, is in the writer's prompt for function, module, flow and rollup tasks.
2. **Self-consistency voting** (`src/maid/vote.py`, `--author-votes N`). A claim batch is asked
   for N - 1 more times at temperature 0.7 with other seeds; an interpretive claim goes on only if
   at least half the batches make it. Writer side: needs a run.
3. **Pseudo-C first** (`--decompiled`, made by `integrations/ghidra/maid_decompile.py`). The
   function's decompiled C is pinned ahead of its disassembly (5,000 characters at most) with a
   note that C is for reading and disassembly for citing; rule 5d still downgrades a claim that
   cites the C alone for an address or string. Writer side: needs a run.

Replay without a model (validator with symbolic checks, blind role questions, recorded judge) on
top of the second review's fixes, calibrated keep and the accuracy-measurement work. "Before" is
the review's rule 8 (role words with grounds on the cited lines, review A3); "after" is the role
list, which replaces it and takes over A3's grounds (the capability families' APIs and artefacts,
keyboard, screen, persistence, injection and credential-store grounds, and xor that is not
`xor r, r`).

| bank | kept true, before | kept true, after | false kept | false struck | true struck |
|---|---|---|---|---|---|
| baseline (4B) | 36/43 (84%) | 36/44 (82%) | 7 to 8 | 33/40 to 32/40 | 24/60 both |
| PR 27 (4B) | 42/46 (91%) | 42/45 (93%) | 4 to 3 | 25/29 to 26/29 | 29/71 both |
| iteration 2 (4B) | 47/56 (84%) | 48/54 (89%) | 9 to 6 | 20/29 to 23/29 | 17/64 to 16/64 |
| size run (4B, 2026-12-09) | 38/44 (86%) | 39/44 (89%) | 6 to 5 | 24/30 to 25/30 | 32/70 to 31/70 |
| size run (9B, 2026-12-09) | 63/67 (94%) | 63/67 (94%) | 4 both | 7/11 both | 26/89 both |
| all five | 226/256 (88.3%) | 228/254 (89.8%) | 30 to 26 | 109/139 to 113/139 | 128/354 to 126/354 |

Caught: "a multi-stage validation or challenge sequence" for main (it calls eleven fixtures and
sums their results), "defensive programming" for a compiler canary, "the password verification
fails" for a module claim with no compare cited, "orchestrates ... sub_14ac to validate" for a
list walk, and "validates the integrity of a data structure" for code that calls two helpers and
prints. Lost: "a conditional logging or status check mechanism" for sub_157b, which does print (the
review's rule 8 struck it only because the cited line was not the puts call).

The two size-run banks were graded after the role list was first written, so they were a held-out
check at first, and the first version failed it: on the 9B bank it struck 9 more true claims and
caught nothing ("integrity checking" for a binary with hash signatures, "dispatcher" for a
function that calls three checks in a row, "wrapper" and "S-box lookup" resting on verified notes,
a hash role read against the caller named in "is called by sub_17a1"). I then fixed those cases
(integrity checking is a hash role; a dispatcher may rest on two or more named calls; a wrapper on
notes that name one callee; a lookup on an S-box; a signature or note that names the algorithm
grounds the cipher, hash and lookup roles; a caller named after "called by" is not the subject;
"challenge" and "guard" are no longer role words; validating the stack canary is not a check
role). So the size banks are no longer held out either: every number above is in-sample, and the
next graded run is the first honest measure.

The held-out checks were on what the rules write: rules-only runs on 20
builds of ten fixture programs (gcc -O0 and -O2), `ls`, `sort` and `base64`, and the test suite's
Go, PE and Mach-O programs. The role list rejects none of the rules' own claims there (the first
version rejected Go runtime names such as `runtime.parsedebugvars` as parser roles and the junk
rule's "stalls analysis" as a timing role; both fixed). The two writer-side changes and the role
list's effect on what the writer says need a GPU run and a newly graded sample (see the GPU runs
in docs/DECISIONS.md, "Purpose claims").

**Held-out A/B (2026-12-10, Heather's PC, 4B, 15 self-play programs from seed 500, graded
automatically).** Each arm adds to the role list; "pre" is main before this branch.

| arm | kept claims true | all decided true | role claims kept true | false role claims kept |
|---|---|---|---|---|
| pre | 35/42 (83%) | 61/90 (68%) | 7/10 | 3 |
| role list | 34/37 (92%) | 60/71 (84%) | 19/20 | 1 |
| + votes 3 | 20/23 (87%) | - | 14/16 | 2 |
| + pseudo-C | 26/30 (87%) | - | 9/12 | 3 |
| + votes 3 and pseudo-C | 23/26 (88%) | 31/40 (78%) | 13/15 | 2 |

The role list is the only change that helped: all the true claims struck in its arm were struck by
the judge or critic, none by rule 8. Voting made about 40% fewer claims at three times the cost and
kept no larger share true; pseudo-C did worst on unstripped builds. The samples are small, but
nothing argues for turning either on: `--author-votes` stays 1 and `--decompiled` stays opt-in.

## Iteration 7: an abstaining judge (experimental, off)

Over 370 hand-graded 4B claims the judge's keep or strike separated true from false only weakly
(AUROC 0.65), and the claims it struck were 53% true: most strikes said the claim "goes beyond the
evidence", which is as often a true claim the cited lines do not spell out as a false one. With
`MAID_JUDGE_ABSTAIN=1` the judge answers one of three verdicts instead of a yes or no: supported,
contradicted (it must point to the line that disagrees), or not shown. Only "contradicted" strikes; a
"not shown" claim stays, marked unjudged with the reason "abstained: ...", as a claim the judge could
not answer always has. Computed checks (symbolic, blind role questions, rule 8, the role list) strike
as before. Measure it with replays on the graded banks (the two arms are paired claim by
claim) before it becomes a default; the job is accuracy-owner/abstain/job-abstain-replay-9b.sh.

Whole-program claims are the weakest kind. Pooled over every hand-graded bank and round so far
(2026-12-10), rollup claims were 26 of 37 kept true (70%) against 498 of 597 (83%) for function
claims, and the gate barely moved them (raw 44 of 64, 69%). Two of their recurring mistakes were
the rules' own doing or plainly checkable, both seen on the combo banks only: the import rule said
`ptrace` "suggests writing into other processes" (3 of 3 such kept claims false: it is
PTRACE_TRACEME, a debugger check), now "process tracing (a debugger check, or reading and writing
another process)"; and the stack canary called anti-analysis or defensive programming (3 kept
false), now rejected by rule 7.

Automatic grading of real programs (`bench/accuracy/autograde.py`, the key bench/corpus derives from
the unstripped build) cannot stand in for hand grading on its own. On the two size banks, against
their hand grades: 9B, it decided 35 of 100 claims and agreed on 33 of 35 (94%), but found none of
the 11 false claims; 4B, it decided 17 of 100, agreed on 14 of 17, and found none of 30 false. Its
"true" is right 97% (9B) and 88% (4B) of the time, so it is used to pre-grade: the rest is graded by
hand, and a slice of its "true" verdicts is re-checked by hand every round. A kept-truth rate from
auto verdicts alone would be inflated, since the grader confirms and almost never refutes.

## Held-out 9B, and a human check of the grading (2026-12-10)

The 9B (Qwen3.5-9B, 16K context) on the four held-out programs, 109 claims graded from the source:
46 of 64 kept claims true (72%, 95% interval 60 to 81; 57 to 85 allowing for claims clustered by
function), 66 of 109 true as written (61%); the gate struck 25 of 43 false claims and 20 of 66 true
ones. The 4B on the same programs, triage facts left out (the 9B's sheets have none): 31 of 40 kept
true by its first grader (Fable). One grader (Opus) regraded all 96 of the 4B's non-triage claims so
the two models are compared on one standard; it agreed with Fable on 92 of 96. On that one grader:
kept true 9B 46 of 64 (72%), 4B 30 of 40 (75%, 60 to 86), difference 3 points (interval -17 to +23);
true as written 9B 66 of 109 (61%), 4B 45 of 96 (47%); false claims struck 9B 25 of 43, 4B 41 of 51.
The regrade knew which model wrote each claim (not blind). File: heldout-4b-opus-regraded.jsonl. The 9B writes truer claims (61% against about 51%) but its own gate keeps
more of its false ones, and the 94% it scored on combo does not carry over to code it was not tuned
on. Its kept mistakes are mostly invented roles ("validator", "dispatcher"), registers or arguments
read in the wrong role, stories about the compiler's start-up stubs, and data misread (the value
stack taken for a function table). Files: accuracy-owner/heldout-9b-*-graded.jsonl.

Every number in this log rests on model graders. Heather graded 30 of these claims (20 kept, 10
struck, drawn at random) from the C source, blind to the thread's verdicts: she agreed on all 30
(kappa 1.00; agreement interval 89 to 100%). She marked 9 as true or false "at the logic level",
since register and address details cannot be checked from source; the thread's grade agreed with
her logic-level verdict on each. Data: accuracy-owner/heather-sample/human-check.json.

## Iteration 8: start-up stubs by shape, return-value checks (2026-12-10)

Two kinds of mistake that reached kept claims on held-out code also have a shape code can check, so
they are fixed by rule rather than by prompt (they were reproduced on the combo build first):
- gcc's `frame_dummy` (only a jump to `register_tm_clones`) and `_fini` (an empty frame) reference no
  import, so they were left to the model, which wrote stories about them ("a constructor for a
  global object", "ensures the relocation order") on every program. `runtime.match` now knows both
  by their exact instructions, so the model no longer writes about them.
- `claimcheck` reads "returns K", "returns K if REG is zero", "returns K if sub_X returns 0" and
  "returns REG": a claim is refuted when, on the paths the condition allows, the function returns
  something else (sampled by symbolic execution), or when no path returns that register. It is
  narrow on purpose: on 1,015 distinct combo claims it fires on none, and it catches the held-out
  shapes "returns rdi unchanged if rsi is zero" (the guard returns 0) and "returns 0 if find returns
  0" (it returns -1).

## Third review (2026-12-11): the gate's own mistakes

docs/REVIEW-3.md found the symbolic checker refuting true claims (an ordinary branch pruned as an
opaque predicate, a register-width slip, a negated statement) and proving a false one ("never sleeps
for 600 seconds"), and the validator grounding numbers and identities too easily. Replayed on the
five banks (validator, symbolic, blind, recorded judge), main 93299d1 against the fixes: 228/254 to
229/255 kept true (89.8% both; Wilson 85 to 93%), false kept 26 both, false struck 113/139 both, true
struck 126/354 to 125/354. One claim changes: the true "Opcode 0x03 ... multiplies the counter (rcx)
by 3" on the 9B bank is no longer refuted. The banks hold no obfuscated code and no negated claim
with a checked shape, so they cannot show the rest; no held-out replay is possible without the
held-out runs' databases. Nothing here is a measured gain in kept truth.

## After the third review (2026-12-11): four shapes, a rule-claim sample, and what waits for the PC

Replay on the five banks with four more shapes in the symbolic checker (swapped compare argument,
"the same buffer", a switch's range and case count, the side of a threshold): 229/249 kept true
(92.0%, Wilson 88 to 95%), from 229/255; 6 more false claims struck, no true one; false kept 26 to
20. **In-sample**: the shapes were written from these claims. Their out-of-sample check is a new
fixture built six ways, on which no true claim is refuted (tests/test_review4.py); a rate on unseen
model claims needs a run.

The rules' judgement claims were graded for the first time: 41 of 46 true (89%, Wilson 77 to 95%) on
the four held-out programs, rules only, graded by Claude (Mythos) from the source, the symbol table
and the disassembly. The 5 false ones: "Vulnerability:" as the label on a bounded fgets and sscanf
(3), and a `sleep(30 << tries)` back-off read as `sleep(0x1e)`, "a long delay" (2). Both are fixed.
Before the fix that names `_fini`, no run named it at all: the rule raised on every binary.

Waiting for the GPU (`bench/ab/ab.sh`, one command; arms base, abstain, reason, reason-abstain,
values, ledger-off, judge4b-abstain): everything that changes what the writer writes or the judge
decides. None of it is on by default.

## Four more claim kinds checked by computation (2026-12-11)

`claimcheck2.py` adds shapes to the symbolic checker, each refuting only on a fact the code fixes at
every call site or path it reads:
- **call arguments**: "calls sub_X with the second argument set to 1", "passing rdi as the first
  argument", "with the address 0x2120 and the result of sub_14a0 as arguments", "with a format string
  at 0x2120 and ... as the argument" (the argument after a printf-family format);
- **functions that return nothing**: "returns the modified buffer", "returns 0 if rsi is 0" are
  refuted when a path reaches `ret` without writing rax (Go binaries and functions that touch xmm0 or
  x87, whose results are not in rax, are skipped);
- **strings at addresses**: "the string literal at 0x22c8" is refuted when the bytes there, in a
  read-only section, are not text (combo's 0x22c8 is a byte table); a quoted string said to be there
  is compared with them;
- **compare strings**: "uses strncmp to compare the input against \"set\" (length 3)" is refuted when
  no compare call of that function gets that string (unless the function holds an immediate that could
  start an inline compare: gcc -O2 compares "sum" byte by byte) or gets another length.
- the bytecode-pointer shape now reads "advances rdi by 2" when rdi is the interpreter's pointer; this
  turns one wrongly **proved** false claim on the calib banks ("Opcode 0x03 ... advances rdi by 2", it
  advances 1) into a refuted one.

Measured by running the checker alone on every graded claim of 14 banks (the five combo banks, the
four calib banks and words25 on combo; the eight held-out banks of replay-v1 on nerv's exact builds):
**true refuted 0/846 before and after; false refuted 36/327 to 48/327**; 2 true claims are now proved
(skip the judge), no false one. Replay (validator, symbolic, blind, recorded judge), all 14 banks:
550/620 (88.7%) to 550/611 (90.0%) kept true, false kept 70 to 61, true struck unchanged (296). Five
combo banks: 229/249 to 229/248 (92.3%, Wilson 88 to 95%). Held-out: 77/97 to 77/95 (81.1%, 72 to
88%). **In-sample**: the shapes were written after reading these banks' kept false claims. Out of
sample: on the 473 ungraded claims of the ten diverse-v1 9B runs the new shapes refute nothing and
prove nothing; tests/test_claimcheck2.py builds a new fixture eight ways (gcc and clang, -O0 to -Os)
and checks 14 true claims are never refuted and 7 false ones never proved (refuted at -O1). An early
draft refuted a true strncmp claim at gcc -O2 and a "string" that was a double constant; both are fixed
and tested. The shapes are narrow: most kept false claims are about purpose or about arithmetic the
claim words loosely (sub_18ea "adds" what it multiplies), which these do not read.

## A frontier writer on the held-out programs (2026-12-11)

`maid frontier --arms claude` (claude-opus-5-5, effort medium, main fc532ac, $11.31 for the four
held-out programs and combo). On the held-out programs Claude kept 94 of 94 claims true (96 to 100%)
with the judge on, and 132 of its 135 claims were true before review (98%, 94 to 99%), which is what a
hosted writer now keeps with the judge off by default. A second grader, given only the sources and the
244 held-out claims of both models shuffled, with no model, verdict or earlier grade: Claude 134 of 135
true, 9B 65 of 109; it agreed with the first grader on 133 of 135 Claude claims and 106 of 109 9B
claims. Both graders are Claude models and the writing style can hint at the model; no person has
checked the hosted claims. Small `-O1` C programs only. Data: [paper/data/frontier/](paper/data/frontier/);
the judge decision is in DECISIONS.md.

## Return values, call counts, lengths and loops by computation (2026-12-11)

More shapes in `claimcheck2.py`, and two fixes to `claimcheck.py`:
- **bounded return values**: "returns -1" is refuted when every path's return value is bounded by
  its form (a constant, a setcc result: 0 or 1, a choice between such, a small mask) and none can be
  it. Fix: "returns -1" (any negative decimal) never matched the shape at all before; the number
  pattern's alternation dropped the sign.
- **call counts**: "sub_1a40 is called four times from sub_13b0 at 0x13b8, ..." against the calls on
  every path through the caller, only when no path loops or is cut; listed sites must all be call sites.
- **length arguments**: "reads up to 255 bytes", "copies 16 bytes", "with a size of 64" against the
  length argument of the one library call the sentence names (fgets, read, memcpy, malloc, ...).
- **loop bounds**: "loops up to 32 times" is refuted when no immediate in the function is the
  bound, a multiple or fraction of it by a power of two up to 64, or one off.
- **alloc/free verbs**: "allocates 24 bytes via _ZdlPvm" (operator delete) and the reverse.
- **one-operation arithmetic**: "adds the value at [rsi+0x14] to rdi and returns it" against the
  return value on sampled inputs, for every width the claim leaves open. "the value at rdi" without
  brackets is read both ways (graders marked the same phrase true on combo and false on tok).
- **pointer fix**: "the structure pointed to by rdi" was refuted for `movsd xmm0, [rdi+0x10]`,
  an instruction symex does not model (a true claim on the unseen shapes build). A register named
  inside brackets of an unmodelled instruction now makes the answer unknown.

**In-sample** (the 14 graded banks, 846 true, 327 false): true refuted 0 before and after, false
refuted 48 before and after, replay kept true 550/611 (90.0%) both. Nothing here was written from
these banks' kept false claims, and none of them has these shapes in a checkable form.
**Unseen** (889 ungraded claims: the ten diverse-v1 9B runs and the four 9B calibration runs on
combo; every claim the checker decides was graded here by hand from the source and disassembly):
main refutes 1 claim, and it is true (the movsd pointer); this branch refutes 2, both false
("allocates ... via _ZdlPvm"), and proves 8 more, all true (call counts with their sites).
tests/test_claimcheck2.py's fixture, built eight ways, now holds 26 true claims never refuted and 13
false ones never proved (refuted at -O1). Small: these shapes are rare in the model's claims.

## Data flow across calls (2026-12-11)

symex.py now records every register as each call is made (`Call.regs`), and `claimcheck2.py` reads
claims about what flows where:
- **"X in REG" at a call**: "calls sub_13c0 with rdi in rsi and ebx in rdi", "with 3 in edi". A
  register name in a claim is read two ways, the function's input and the register as the call is
  made; the claim is refuted only when the argument matches neither. "rdi in rdi" is read only as the
  input (as the call is made it is true of every call: the fixture test caught that proving a false
  claim).
- **stack and canary arguments**: "with the stack frame address in rdi", "the stack canary as the
  argument" (a stack address is rsp-based; the canary is an fs: load).
- **results of callees**: "prints the result of sub_14a0" is refuted when sub_14a0 returns no value
  (a path reaches ret without writing rax), or when no value printf prints (counted from its format,
  never with float conversions, which travel in xmm registers) carries that call's result.
- **stores through pointers, across calls**: "sets [rdi+0x14] to 0x78", "stores rsi into [rdi]",
  "increments the counter at offset 0x10 of the structure in rdi". The stores of every path and of the
  functions it passes the pointer to (rewritten in the caller's terms by substituting the call's
  arguments, one level deep) are compared on sampled inputs. "Never written" is refuted only when the
  pointer does not escape (saved to memory, passed to an import or further down), no store uses it
  with a variable offset (a loop over the structure), and no unmodelled instruction touches memory.
- **proof fix**: a claim was proved when its only unchecked part was a number ("with ebx in edi and
  7 in esi"); an unchecked number now counts as content, so such a claim stays unknown.

**In-sample** (14 graded banks): true refuted 0/846 before and after; false refuted 48 to 52/327
("ebx in rdi", "rdi passed as the first argument", and three "the result of sub_14a0", which returns
nothing); replay kept true 550/611 (90.0%) to 550/608 (90.5%). Held-out alone unchanged (77/95).
**Unseen** (889 ungraded claims, every decision graded here by hand): no new refutation; 4 more
claims proved, all true (sub_14a0's three stores; sub_18f7 called with a stack address). The fixture
test adds 6 true and 6 false data-flow claims across eight builds. What this does not do: follow
values through memory a callee reads back (the substituted stores are used to hold a claim or keep
it unknown, never to refute one by value), aliasing between two different pointers (still assumed
apart), and more than one call level.

## Rebuild and compare, and coverage (bench/rebuild, 2026-12-11)

Truth rate says how often what maid states is right, not how much of the program it explains.
`bench/rebuild/` measures that on twelve new held-out programs (C at -O0 to -O3 and -Os, C++, Rust,
Go) and five real open-source tools, stripped, at -O2/-O3 (jo, xxhsum, cmark, pugixml, Artistic
Style): a model rewrites each program from maid's report, and the rewrite is run against the original
on 40 seeded inputs (pass = same stdout and exit status). Arms bracket it: the file name only (floor),
the source (ceiling), Ghidra's C alone, maid's report with and without Ghidra's C, and a plain
baseline (Ghidra plus the same raw model, one function at a time). A per-function key of inputs,
outputs and effects, written in the sources before any model saw them, gives a coverage figure, and
the two arms' claims are graded together, blind, with purpose claims scored apart and coverage
("facets explained") beside the true share, so saying less does not score better. No model run yet: the first round
(`bench/rebuild/jobs/job-rebuild-v1-9b.sh`, all local, the 9B as rewriter) is queued for the PC.
The cases tell 77 of 96 single-operator mutants of the C programs apart from the original.
A pre-registered head-to-head (`bench/rebuild/PROTOCOL.md`) compares maid against Ghidra plus the
same local 9B with a good prompt, at equal token budgets (and a hosted-model arm, built, not run), and
`bench/rebuild/calib.py` checks the keep score's calibration on these unseen programs against labels
from their debug builds (ECE, reliability table).

## Log

One row per measurement. "Kept true" is the headline number; "false kept" is the count a reader
of the report would be misled by; "true struck" is what the gate threw away.

Rows from 2026-12-09 on name the interval in the change column (functions resampled, 95%).

| date | change | model | binary | kept true | false kept | all true | false struck | true struck |
|---|---|---|---|---|---|---|---|---|
| 2026-12-08 | baseline (e0a101e + PR 25) | qwen3.5-4b Q4_K_M | combo (42 functions) | 37/52 (71%) | 15 | 60/100 (60%) | 25/40 | 23/60 |
| 2026-12-08 | replay: validator rule 7, recorded judge | qwen3.5-4b Q4_K_M | combo (42 functions) | 36/49 (73%) | 13 | 60/100 (60%) | 27/40 | 24/60 |
| 2026-12-08 | replay: new judge | qwen3.5-4b Q4_K_M | combo (42 functions) | 32/40 (80%) | 8 | 60/100 (60%) | 32/40 | 28/60 |
| 2026-12-08 | PR 27 full run | qwen3.5-4b Q4_K_M | combo (42 functions) | 43/50 (86%) ¹ | 7 | 71/100 (71%) | 22/29 | 28/71 |
| 2026-12-08 | replay on the PR 27 bank: hex/decimal check, recorded judge | qwen3.5-4b Q4_K_M | combo (42 functions) | 44/49 (90%) | 5 | 72/100 (72%) | 23/28 | 28/72 |
| 2026-12-08 | iter 2 replay, baseline bank, judge votes 1 | qwen3.5-4b Q4_K_M | combo (42 functions) | 33/40 (82%) | 7 | 60/100 (60%) | 33/40 | 27/60 |
| 2026-12-08 | iter 2 replay, baseline bank, judge votes 2 | qwen3.5-4b Q4_K_M | combo (42 functions) | 40/53 (75%) | 13 | 60/100 (60%) | 27/40 | 20/60 |
| 2026-12-08 | iter 2 replay, PR 27 bank, judge votes 1 | qwen3.5-4b Q4_K_M | combo (42 functions) | 52/60 (87%) | 8 | 72/100 (72%) | 20/28 | 20/72 |
| 2026-12-08 | iter 2 replay, PR 27 bank, judge votes 2 | qwen3.5-4b Q4_K_M | combo (42 functions) | 65/76 (86%) | 11 | 72/100 (72%) | 17/28 | 7/72 |
| 2026-12-08 | iter 2 full run (PR 30), judge votes 2 | qwen3.5-4b Q4_K_M | combo (42 functions) | 49/61 (80%) ¹ | 12 | 64/93 (69%) | 17/29 | 15/64 |
| 2026-12-09 | replay on the baseline bank: symbolic checks (validator rerun, recorded judge) | qwen3.5-4b Q4_K_M | combo (42 functions) | 36/47 (77%) | 11 | 60/100 (60%) | 29/40 | 24/60 |
| 2026-12-09 | replay on the PR 27 bank: symbolic checks (validator rerun, recorded judge) | qwen3.5-4b Q4_K_M | combo (42 functions) | 44/47 (94%) | 3 | 72/100 (72%) | 25/28 | 28/72 |
| 2026-12-09 | size run at 2fccb41, graded blind to model (interval 75 to 97%) | qwen3.5-4b Q4_K_M | combo (42 functions) | 39/45 (87%) | 6 | 70/100 (70%) | 24/30 | 31/70 |
| 2026-12-09 | size run at 2fccb41, graded blind to model (interval 87 to 100%) | qwen3.5-9b | combo (42 functions) | 64/68 (94%) | 4 | 89/100 (89%) | 7/11 | 25/89 |
| 2026-12-09 | replay on the baseline bank: blind role questions (validator, symbolic, recorded judge) | qwen3.5-4b Q4_K_M | combo (42 functions) | 36/44 (82%) | 8 | 60/100 (60%) | 32/40 | 24/60 |
| 2026-12-09 | held-out functions, 8 splits pooled: calibrated keep, functions mode 80% (review alone: 278/332) | qwen3.5-4b Q4_K_M | combo (42 functions) | 201/237 (85%) | 36 | - | - | - |
| 2026-12-09 | held-out functions, 8 splits pooled: calibrated keep, functions mode 90% | qwen3.5-4b Q4_K_M | combo (42 functions) | 96/109 (88%) | 13 | - | - | - |
| 2026-12-09 | size run at 2fccb41, graded blind to model (interval 75 to 97%) | qwen3.5-4b Q4_K_M | combo (42 functions) | 39/45 (87%) | 6 | 70/100 (70%) | 24/30 | 31/70 |
| 2026-12-09 | size run at 2fccb41, graded blind to model (interval 87 to 100%) | qwen3.5-9b | combo (42 functions) | 64/68 (94%) | 4 | 89/100 (89%) | 7/11 | 25/89 |
| 2026-12-10 | replay on the baseline bank: role list (validator, symbolic, blind, recorded judge; in-sample) | qwen3.5-4b Q4_K_M | combo (42 functions) | 36/44 (82%) | 8 | 60/100 (60%) | 32/40 | 24/60 |
| 2026-12-10 | replay on the PR 27 bank: role list (validator, symbolic, blind, recorded judge; in-sample) | qwen3.5-4b Q4_K_M | combo (42 functions) | 42/45 (93%) | 3 | 71/100 (71%) | 26/29 | 29/71 |
| 2026-12-10 | replay on the iteration 2 bank: role list (validator, symbolic, blind, recorded judge; in-sample) | qwen3.5-4b Q4_K_M | combo (42 functions) | 48/54 (89%) | 6 | 64/93 (69%) | 23/29 | 16/64 |
| 2026-12-10 | replay on the 4B size bank: role list (validator, symbolic, blind, recorded judge; in-sample) | qwen3.5-4b Q4_K_M | combo (42 functions) | 39/44 (89%) | 5 | 70/100 (70%) | 25/30 | 31/70 |
| 2026-12-10 | replay on the 9B size bank: role list (validator, symbolic, blind, recorded judge; in-sample) | qwen3.5-9b | combo (42 functions) | 63/67 (94%) | 4 | 89/100 (89%) | 7/11 | 26/89 |
| 2026-12-10 | full run, control for reason-first (feat/calibrated-keep, blind on) | qwen3.5-4b Q4_K_M | combo (42 functions) | 57/64 (89%) | 7 | 83/118 (70%) | 28/35 | 26/83 |
| 2026-12-10 | full run, --reason-first | qwen3.5-4b Q4_K_M | combo (42 functions) | 48/55 (87%) | 7 | 76/87 (87%) | 4/11 | 28/76 |
| 2026-12-11 | replay on all five banks: third review fixes (validator, symbolic, blind, recorded judge; in-sample; main 93299d1: 228/254) | qwen3.5-4b and 9b | combo (42 functions) | 229/255 (90%, 86-93%) | 26 | 354/493 (72%) | 113/139 | 125/354 |
| 2026-12-11 | replay on all five banks: four more symbolic shapes (in-sample: written from these claims; before: 229/255) | qwen3.5-4b and 9b | combo (42 functions) | 229/249 (92%, 88-95%) | 20 | 354/493 (72%) | 119/139 | 125/354 |
| 2026-12-11 | replay on all five banks: call-argument, void-return, string and compare-string shapes (in-sample; before: 229/249) | qwen3.5-4b and 9b | combo (42 functions) | 229/248 (92%, 88-95%) | 19 | 354/493 (72%) | 120/139 | 125/354 |
| 2026-12-11 | replay on all 14 graded banks: data-flow shapes (call registers, callee results, stores across calls; in-sample; before: 550/611) | qwen3.5-4b and 9b | combo + held-out | 550/608 (90.5%) | 58 | | 269/327 | 296/846 |

¹ Regraded after review (Codex on PR 28): the claims that `sub_165e` compares the table entries against an input in `rsi` are false; `argv[1]` is passed in `rdi` and `rsi` holds the table entry (0x168f, 0x1694). The two full-run rows are recomputed with `maid accuracy score`. The replay rows on the PR 27 bank were scored with the old grade: each counts one more true claim than it should if that replay kept the claim, or one fewer false claim caught if it struck it.

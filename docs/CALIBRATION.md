# Calibrated keeping, blind role questions, and reasoning before JSON

Three changes from the second accuracy research pass (ideas 1, 3 and 5 of
`research/accuracy-research-20261209.md`), all aimed at the same number as
[ACCURACY.md](ACCURACY.md): how many of the claims the report keeps are true.

| | what it does | default | measured |
|---|---|---|---|
| Blind role questions (`blindcheck.py`) | a role claim becomes yes/no questions answered from the binary, without the claim | on (`--blind off`) | replay, all three banks |
| Calibrated keep threshold (`calibrate.py`) | one score per claim from the gate's signals; keep a claim only above a threshold with a stated guarantee | off (`--calibration FILE`) | held-out functions, all three banks |
| Reason first, then JSON (`llm.py`) | the author reasons in plain text, then a second call writes the JSON step | off (`--reason-first`) | needs a GPU run (below) |

## Blind role questions

The judge is shown the claim and its cited lines, and the 4B judge agrees with what it is shown:
every false claim the iteration 2 run kept had passed it. Chain-of-verification (Dhuliawala et al.,
arXiv 2309.11495) found that verification questions answered *without* the claim in view are what
make the check independent: a checker that sees the claim copies its mistake.

For each role a claim gives code (it prints or logs, uses the network, encrypts or decrypts,
checks for a debugger, checks a password, runs a command) maid asks one question, for example
"Does this code, or a function it calls, print or write output?", about the functions the claim
names (sub_X or a symbol; else the task's function), and answers it from the binary alone: the
imports called from those functions and everything they call, three levels deep, plus the
instructions that do the job (xor or rotate of two different operands, rdtsc, cmps or a loop that
compares bytes) and crypto signature matches. The claim's wording picks the role and the functions;
its citations, quotes and reasoning never reach the answer.

- **yes**: something in the reach does it, with the addresses.
- **no**: nothing in the reach does it, and the reach is closed: no call through a register or a
  table, no raw `syscall`, no import looked up at run time (dlsym, GetProcAddress), and no deeper
  call left unfollowed.
- **unknown**: not shown, but the reach is not closed.

A "no" contradicts the claim. Review strikes it with the answer as the reason and a `blind.check`
evidence record as the citation, and the ledger records it as refuted. Answers are also inputs to
the keep score.

Rule 8 of the validator ([ACCURACY.md](ACCURACY.md), iteration 4) asks that a role claim *cite*
what shows the role. The blind questions differ: they do not care what was cited, so they also
catch a role that rides on a cited note, a guess about a callee, or a citation of the wrong record.

**Measured** (replay, validator and symbolic checks on, recorded judge, blind questions off then on):

| bank | kept true, off | kept true, on | false struck | true struck |
|---|---|---|---|---|
| baseline | 36/45 (80%) | 36/44 (82%) | 31/40 to 32/40 | 24/60 both |
| PR 27 | 42/46 (91%) | 42/46 (91%) | 25/29 both | 29/71 both |
| iteration 2 | 48/57 (84%) | 48/57 (84%) | 20/29 both | 16/64 both |

Over all 293 graded claims, the questions contradicted 8 claims, all false (sub_155f "prints a
string" around a call to `system`, "exfiltration" with no network call), and struck no true claim.
Seven of the eight were already struck by rule 8 or the judge, so the replay gain is one claim. The
banks were written before rule 8 existed; a writer that cites a verified note with the role
attached is where the blind questions should matter more, and only a new run shows that.

## The calibrated keep threshold

Each model claim that reaches the judge step gets a score from what the gate learned about it:

- the judge's verdict (supported, disputed, or not asked);
- the symbolic check (proved, unknown) and the blind questions (supported, unknown);
- whether it gives code a role, its kind and confidence, whether it cites a verified record
  (a note, proven facts, a signature, a symbolic check) or raw code, how many numbers it states,
  its length, and whether it hedges ("likely", "may").
- Later: the self-consistency vote share (`agreement`), when the voting work lands, and a truth
  probe (research idea 2). The score takes any of them that every training row has.

The score is a logistic model with an L2 penalty, fitted in pure Python. The threshold comes from
graded claims the fit never saw, in one of two modes:

**claims**: "kept claims are at least T true with probability C". For each threshold on a fixed
grid (0.45 to 0.9), the calibration claims scoring at least that much are a sample of what maid would
keep there; with k of n false, the binomial tail P(Binomial(n, 1 - T) <= k) is a p-value for "more
than 1 - T are false". A threshold is certified when that is at most (1 - C) / 10 (Bonferroni over
the 10 grid points), and the lowest certified threshold, which keeps the most, is used. This is
selective risk control (Geifman and El-Yaniv 2017; Learn-then-Test, Angelopoulos et al., arXiv
2110.01052).

**functions**: "at least a share T of functions has no false claim kept". This is Mohri and
Hashimoto's conformal factuality (arXiv 2402.10978, Theorem 4.1) with a function as the output: each
calibration function's conformity score is the highest score among its false claims, and the
threshold is the ceil((n + 1) T)-th smallest. It needs no confidence level and it treats functions,
not claims, as the exchangeable unit, which suits claims that share a function's mistakes.

Both say so in the report ("Keep threshold: ..."), and claims under the threshold are listed as
held back, not refuted: a low score is not evidence against a claim, so the ledger does not block a
later task from restating it on better evidence. When no threshold meets the target with the data
in hand, review keeps what it would have kept and the report says the floor could not be
certified, never that it holds. The calibration file stores the calibration scores, not only the
threshold, so `--keep-target` and `--keep-mode` stay settings at run time.

The guarantee is about claims (or functions) like the calibration ones: the same model, prompts and
gate, on code like the banks'. The banks are one 42-function test program graded three times. A new
binary, model or prompt is a new distribution, and the threshold has to be recalibrated on graded
claims from it (the self-play grader, [SELFPLAY.md](SELFPLAY.md), can supply them).

### How it is measured

```
maid accuracy replay bench/accuracy/combo-4b-20261208.jsonl --db bench/accuracy/combo-4b-20261208.db \
    --binary bench/accuracy/combo.strip --out rp/base.jsonl          # and the pr27 and iter2 banks
maid accuracy calibrate rp/base.jsonl rp/pr27.jsonl rp/iter2.jsonl --out cal.json \
    --keep-mode functions --keep-target 0.8
```

`calibrate` drops repeated claim texts (the banks hold 274 distinct texts in 293 rows), keeps the
claims the threshold decides (graded, by the model, not struck by the validator, a symbolic check or a
blind question), and splits them by function into fit, calibration and test shares (40/30/30).
Claims about one function never sit on two sides. It prints the threshold, the test share's kept
truth and clean functions next to review's own decisions, and the score's AUROC.

### Results (2026-12-09, recorded judge verdicts)

233 distinct claims about 52 functions. Pooled over eight random function splits (test shares only):

| keep rule | kept true | functions with no false claim kept |
|---|---|---|
| review alone (validator, symbolic, blind, judge) | 278/332 (84%) | 90/129 (70%) |
| functions mode, target 80% | 201/237 (85%) | 103/129 (80%) |
| functions mode, target 90% | 96/109 (88%) | 117/129 (91%) |
| claims mode, 80% at 80% or 90% at 90% | no threshold certified on any split | |

- Both function targets were met on held-out functions (80% and 91% clean against targets of
  80% and 90%). The price is coverage: at 90% the report keeps a third of what review keeps.
- The score separates true from false claims only weakly: AUROC 0.66 in grouped 5-fold
  cross-validation, 0.60 to 0.66 on test splits. The judge's verdict alone reaches 0.64. That is the
  research doc's warning: one weak signal, recombined, is still weak. Signals still to add are
  vote agreement and the truth probe.
- Claims mode cannot certify 80% or 90% yet: on a 66-claim calibration share the best grid
  point kept 17 of 19 true, and with the Bonferroni correction the bound needs more. About 160 kept
  calibration claims that are 95% true would certify 90% at 90% confidence (`calibrate.needed`).
  With a 60% calibration share and today's score keeping about a third of claims near 95% true,
  that is on the order of 900 graded claims, or fewer with a stronger score.

`bench/accuracy/calibration-4b-combo.json` is the file to use today: functions mode, target 80%,
fitted on 40% of the functions and calibrated on the other 60% (31 functions, 143 claims). It is
calibrated on the recorded judge's verdicts; a run with today's judge should recalibrate after a
judge replay (`maid accuracy replay ... --model openai --out`).

## Reason first, then JSON

The author writes every step under a JSON schema from its first token. Tam et al. (*Let Me Speak
Freely?*, arXiv 2408.02442) measured what that costs a small model on reasoning: Llama-3-8B scored
75.1 on GSM8K answering in text, 48.9 under a JSON schema, and "nearly identical" to free text
when it answered freely and a second step converted the answer to the format.

With `--reason-first`, each author step is two calls. The first is the same prompt with a request
to think in plain text (at most about 200 words, 450 tokens): what the code does, the evidence ID
and line behind each conclusion, what the evidence does not show, and whether a tool call would
serve better. It has no schema and thinking stays off. The second call adds those notes and asks for
the step as JSON under the same schema as before, quoting from EVIDENCE, not from the notes. So the
evidence-ID enum, the validator and every check after it are unchanged. A repair round (a rejected
claim sent back) stays a single JSON call. An empty or failed first reply falls back to JSON from the
first token. The reasoning calls are counted apart (`author-reason` in the run's usage) and
recorded with `--record-dir`, and the model pin says `reason_first`.

The judge is unchanged: it already writes its reason before its verdict inside the schema.

**Measured once (2026-12-10, PC, one run per arm).** Two 4B evals on combo.strip from this branch,
with every accepted model claim graded blind by the accuracy-measurement thread:

| arm | time | model claims | true as written | kept true | false kept | false struck | true struck |
|---|---|---|---|---|---|---|---|
| control | 872 s | 118 | 83/118 (70%) | 57/64 (89%) | 7 | 28/35 | 26/83 |
| `--reason-first` | 1158 s | 87 | 76/87 (87%) | 48/55 (87%) | 7 | 4/11 | 28/76 |

- Kept truth is the same within its interval (89% and 87%), so the report is not better.
- What the writer produced did change: 11 false claims instead of 35, with 87% true as written
  against 70% (Fisher p = 0.004; function-clustered bootstrap 95% intervals 79-94% against 60-81%).
  The earlier full runs wrote 60-71% true. Still, one run per arm cannot rule out run-to-run writer
  variance, which the accuracy-measurement thread warns about.
- The gain is lost at the judge. On the reason-first claims the judge struck true and false claims
  at the same rate (28 of 76 and 4 of 11), so it removed about as many true claims as the writer had
  stopped getting wrong.
- Decision: `--reason-first` stays off by default. It costs 1.3x the time and did not raise kept
  truth. The writer-side signal is worth one more seed pair (both arms, `--model-seed 2`) before
  dropping it. If that holds up, the judge is the stage to fix, and so is a gate that keeps more
  claims when the writer is this accurate.
The commands for another pair are the same with `--model-seed 2` (and a new `--out`).


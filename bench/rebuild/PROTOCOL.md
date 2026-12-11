# Head-to-head protocol (pre-registered 2026-12-11, before any arm ran)

Question: is maid materially better than a well-designed Ghidra + LLM workflow on the same binaries,
hardware and budget? If it is not, it is a wrapper. This file fixes the arms, metrics, grading and
decision rules before any result exists. Changing any of them after a result is seen must be logged
under "Changes" below with the date and the reason, and the original analysis reported too.

## Binaries

The seventeen programs of this bench (README.md): twelve written for it (C at -O0 to -O3 and -Os,
C++, Rust, Go) and five real open-source tools (jo, xxhsum, cmark, pugixml behind `xq`, Artistic
Style), all stripped, none ever trained on (bench/finetune/heldout.py). Every arm reads the same
`.strip` bytes (build/SHA256SUMS). Results are reported per suite (own, real), never pooled.

## Arms

| arm | what | model | runs now? |
|---|---|---|---|
| **A** | Ghidra + frontier model, the good workflow (`baseline.py --workflow good`) | Claude or GPT, hosted | no: paid; built and tested with a stand-in |
| **B** | Ghidra + local model, the good workflow | the same 9B GGUF and server as C | yes (PC queue) |
| **C** | maid's full pipeline at the commit under test, default settings | the 9B | yes (PC queue) |
| B0 | Ghidra + local model, one question per function (`--workflow simple`) | the 9B | ablation only |

The good workflow (baseline.py) is a fair, careful setup, not a strawman: bottom-up order with
callee summaries in each prompt, explicit inputs/outputs/effects/purpose, a required verbatim quote
per claim, "leave it out rather than guess", and a whole-program summary step.

**Same hardware:** nerv (RX 7600, 8 GB), one llama-server, same GGUF, same context, temperature 0.
**Equal budgets:** C runs first. B then gets, per binary, the prompt+completion tokens C used
(`h2h.py budget`) as `--token-budget`; it stops describing functions at 85% and spends the rest on
the program summary. A gets the same token budget as B. Wall time is recorded, not capped.
**Ghidra:** the same headless export (integrations/ghidra/maid_export_decompiled.py) feeds A, B, and
C's `code` rebuild arm. C itself does not read it (maid's default run), which favours A and B.

## Metrics (primary M1-M3, then M4-M6; M7 needs people)

- **M1 correct function descriptions:** share of key facets (inputs, outputs, effects, purpose) a
  function's shown claims state correctly. Own programs: every keyed function present in the binary
  (the `@fn` lines). Real tools: 25 functions per tool sampled with a fixed seed, generic facets.
  Purpose claims' true share is reported apart.
- **M2 program behaviour:** share of `behaviour.json` items (five per program, written before any
  run) the arm's program summary states correctly. maid's summary: the report's Summary section and
  its kept whole-program claims; A/B: summary.md.
- **M3 false positives:** false share of claims shown to the reader (maid: kept claims; A/B: all),
  with a Wilson interval, and the count of false statements about program behaviour.
- **M4 false negatives:** facets and behaviour items not stated correctly: 1 - M1 and 1 - M2.
- **M5 compute cost per binary:** prompt+completion tokens, model seconds, wall seconds; dollars for
  A (`h2h.py cost`).
- **M6 independently verifiable:** share of shown claims a script can check against the binary
  without trusting the model: maid claims whose citations re-open (by construction) and, apart, those
  settled by computation (symbolic checks); A/B claims whose quote occurs verbatim in Ghidra's C.
- Secondary: rebuild-and-compare pass rate (README), and calibration of maid's keep score on these
  programs (calib.py: ECE, reliability table, kept true share at the shipped threshold), against
  labels from the debug builds (selfplay grader + DWARF signatures) and against the blind grades.

## Grading

`blind.py make` pools all arms, shuffles with seed 11, replaces function names with neutral ones
(`f_1289`) and drops citations (only C has them). Graders work from the source and the `.full`
disassembly and never open key.json until every sheet is done. A claim is false if any part is
wrong (docs/ACCURACY.md convention). A second grader grades at least 50 shared claims and 20 facet
rows; agreement and kappa are reported, and the first grader's labels are the ones scored.

## Decision rules (fixed now)

Differences are C minus B, paired by program, with a 95% bootstrap interval (programs resampled),
per suite.

1. maid **has a reason to exist** on a suite if (a) M1 and M2 are no worse (interval lower bound above
   -5 points) and (b) M3 is better (false share interval entirely below B's) or M6 is better by at
   least 20 points with M3 no worse.
2. maid **is a wrapper** on a suite if M1, M2 and M3 all show no difference and M5 costs more.
3. Anything else is reported as mixed, metric by metric. A against C is descriptive only (different
   model class), and so is the cost of matching A's quality locally.
4. No metric is dropped or added after results; a new idea becomes a new, separately labelled analysis.

## M7: analyst time to a correct conclusion (people, not run here)

Each program has one task with a fixed answer (`behaviour.json`, "task"). Protocol:

- Participants: at least 4 analysts with Ghidra experience. Each gets the stripped binary in Ghidra
  plus exactly one aid: C's report, B's report, A's report, or nothing (control).
- Assignment: a Latin square over (analyst, program) so each analyst meets every aid equally often
  and no analyst sees the same program twice. Order randomised per analyst.
- Timing: the clock starts when the task is shown and stops when the analyst submits an answer the
  moderator marks correct against the key; wrong answers are told "not yet" and the clock runs on;
  cap 20 minutes (censored, counted as 20 with a flag).
- Also recorded: whether the analyst acted on a false claim from the aid (misled), and a 1-5 trust
  rating of the aid afterwards.
- Analysis: median time per aid, paired by program; share solved within the cap; misled count.
  Pre-registered comparison: C against B and against no aid.

## Changes

(none yet)

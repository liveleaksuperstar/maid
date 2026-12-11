> Third review, at main `93299d1` (11 December 2026), by Claude (Mythos). Its item IDs (F1 to F12,
> P1 to P3) are its own. The fixes are under "Third review fixes" in docs/DECISIONS.md, and each has
> a test in tests/test_audit3.py that fails on `93299d1` and passes with the fix.

# maid: third review

No model server and no GPU were available. Everything here comes from reading the code, probes
against compiled programs, the committed graded banks, and the obfuscated builds rebuilt with
`bench/obfuscated/build.sh` (clang 18.1.3). Nothing about what a Qwen model writes was measured.

## Verdict

The deterministic checks are the part of the gate that can be trusted, so their mistakes cost the
most: a wrong "refuted" strikes a true claim, shows counter-evidence for it and puts it in the
ledger; a wrong "proved" skips the judge and grades the function "verified". Four findings are of
that kind (F1 to F4), and two of them are in the unflattening work that landed today. The rest are
places where the validator accepted more than its rule says (F5, F6, F12), where two workers could
write into one attempt (F7), and where the judge was shown less than its claims cite (F8).

On the graded banks the fixes change one claim: a true claim the symbolic checker had refuted is
kept (F3). That is the honest size of the measurable effect; see "Accuracy" below.

## Findings, most serious first

### F1. An ordinary branch is pruned as an opaque predicate, and true claims are then refuted

- **Evidence.** `symex.py:917`: `Executor.never` returned `satisfiable([c]) is None`, that is, "no
  sampled input made it true". `symex.py:995` then drops that side of the branch. Sampling tries
  special values, the condition's own constants and random words. `(a >> 8) == 2` holds only for
  512 to 767, and none of those is drawn.
- **Reproduced.** `tests/fixtures/branches.c`, gcc 13.3 at -O0 and -O2 and clang 18 at -O0: the
  `sleep(7)` behind `if ((a >> 8) == 2)` is on no path. In `/usr/bin/sort`, an overflow check
  `n + n/2 + 1 == 0` (true for one value) is pruned the same way.
- **Impact.** `claimcheck` reads the remaining paths as all of them. For the fixture, "returns 1
  after sleeping when the high bits match" came back **refuted: every path returns 0**. A struck
  true claim with counter-evidence, and a row in the refuted ledger.
- **Fix.** A branch is pruned only with a proof. `symex.decide` lists every assignment of the low
  bits a condition can depend on (add, multiply, and/or/xor/not, constant shifts and width changes
  pass low bits to low bits) and returns the truth values it can take; `never` is true only for
  `{0}`. Two values that always differ modulo 2, 4, 8, 16, 64 or 256 are never equal. The
  subtraction form of AND that instruction substitution writes, `(u | v) - u`, is bounded by `v`.
- **Verified.** The fixture's branches are kept on gcc and clang. On the self-play tuning set and
  on the held-out obfuscated builds every branch pruned before is still pruned (176 and 283, 102
  and 187), all by proof, and `bench/obfuscated/probe.py` prints the same numbers as before, in the
  same time (4 s). `decide` agrees with brute force on 1,500 random conditions over 6 and 8-bit
  inputs (8,000 in the probe run, 610 decided, none wrong).
- **Lost.** An opaque predicate the proof cannot settle (a remainder by 3, a predicate over values
  wider than 14 bits in total) is no longer pruned. The path count rises there; no verdict is wrong.

### F2. Hash-consed expressions are not one object per expression when two verifiers run

- **Evidence.** `symex.py:76` and `:93`: the lookup in `X._interned` and the insert are separate
  steps, and `__eq__` is identity. The default run has two verifier threads
  (`roles.DEFAULT_WORKERS`), each with its own `Checker`, sharing the class-level table.
- **Impact.** Two threads building `rdi0` at the same moment each get their own object. Later
  comparisons in the losing thread (`_base(a, r0)` in the pointer check, `r == trunc(S("rax0"))`
  in the returns check) fail, which reads as "rdi is never used as an address" or as a function
  that does write rax. Rare, and not reproducible on demand, which is the worst kind.
- **Fix.** The miss path takes a lock and looks again.
- **Verified.** The test pauses one thread between its failed lookup and its insert while another
  builds the same symbol: two objects before, one after.

### F3. The opcode check refutes a true claim over a register width

- **Evidence.** `claimcheck.py:343`. "Opcode 0x03 multiplies the counter (rcx) by 3" is compared at
  64 bits; the code is `lea ecx, [rcx+rcx*2]`, so `rcx` becomes `zext(ecx*3)` and the comparison
  fails for large `rcx`. The reason shown was "rcx becomes ecx0*3", which is the claim.
- **Impact.** One true claim struck on the 9B bank (`combo-9b-20261209-size`, row 60). The grading
  convention lets a width slip pass. docs/SYMBOLIC.md said no true claim was refuted; that was
  measured before this bank existed.
- **Fix.** A 64-bit failure that holds at 32 bits gives no verdict (neither refuted nor proved).

### F4. A negated statement is proved by what it denies, or refuted by what it does not say

- **Evidence.** `claimcheck.py:214` and `_covered` (`:1005`). The shapes match "sleeps for N
  seconds" wherever it stands, and a proof allows one unchecked word.
- **Reproduced on combo.** "sub_135f never sleeps for 600 seconds." was **proved** (it calls
  `sleep(600)`); "sub_135f does not sleep for 700 seconds." was **refuted**.
- **Fix.** A statement inside a negated clause (not, never, no, without, cannot, n't, fails to, and
  so on, back to the last clause break) gets no verdict. A negation in another clause changes
  nothing: "is not a wrapper; it sleeps for 400 seconds" is still refuted.
- **Verified.** The four probes return unknown; on the five banks no refutation or proof is lost.

### F5. Rule 4c grounds a number on any small number in the record

- **Evidence.** `validator.py:155`: a number is grounded when it is `2**k` or `2**k ± 1` for any
  `k` among the record's numbers. Every record holds a 3 or a 0xc, so "returns 7" and "loops 4097
  times" pass for any function. The second review's probe (A3) is rejected only because its fixture
  has neither.
- **Fix.** `k` must be the amount of a cited shift instruction.
- **Verified.** On the banks one already struck false claim gains a second reason; nothing else moves.

### F6. Any signature record vouches for any identity

- **Evidence.** `validator.py:309`: an identity claim keeps its kind when it cites a `sig.match`
  record. "sub_16eb is the MD5 compression function", citing a scan that matched djb2 and TEA, was
  accepted as `identity`. A scan with "(0 matches)" counted too.
- **Fix.** The scan must hold a match line, and an algorithm the claim names (names.ALGORITHMS)
  must be named in the cited records; otherwise the claim is a hypothesis.
- **Verified.** The five true identity claims in the banks keep their kind.

### F7. A worker that lost its lease still writes into the attempt

- **Evidence.** `worker.py:288-301`: claims, evidence and rejections are posted one statement at a
  time, then `submit` checks ownership. `Heartbeat.lost` is set and never read. `Board.reap` with a
  live worker, `giveback` and `recover` hand the attempt back uncounted, so the next owner posts
  under the same attempt number, and `review` reads every post with that number. `_verify`
  (`:356-385`) posts disputes, ledger rows and an "approved" review before `approve` checks.
- **Impact.** Two workers' claims merged into one attempt (duplicates in the report, a model's
  claims past the four-claim cap), half an attempt left by a kill between two posts, and refuted
  ledger rows from a reviewer that no longer held the task.
- **Fix.** `Board.must_hold` inside one transaction with the posts and the move; `db.tx` joins an
  open transaction, so the block commits or rolls back whole.

### F8. The judge is not shown the records of its last claims

- **Evidence.** `llm.py:388`: the evidence is joined and cut at the budget, from the end. The
  task's proven facts are appended last. `verify.judge_claims` did not know the budget.
- **Impact.** With an 8K context (the README's own judge example) or a task citing many long
  records, the last claims are judged on nothing, by a judge told to say false unless shown. Not
  seen on combo: its largest judged task holds 5,682 characters of evidence.
- **Fix.** `judge_claims` asks the judge for its budget and gives each cited record a share around
  its quotes; what still does not fit is cut per record, not at the end.

### F9. Smaller ones

- **Vote seed (`verify.py:299`).** An extra judge vote set the shared judge's seed and set it back;
  a second verifier thread reads the moved seed. The vote now uses a copy of the judge.
- **429 and 408 (`llm.py:301`).** Counted as a bad reply, which costs the task its model step.
  Now retried like a 5xx and, when it lasts, reported as an outage.
- **`maid accuracy score --log` (`accuracy.py:280`).** Appended the row at the end of the file,
  under the table's footnote. It now goes into the table.

### F10. The suite fails on a clean install, and CI is not running

- **Evidence.** `tests/test_finetune_corpus.py::test_train_helpers_need_no_gpu` calls
  `train.synthetic`, which imports numpy (`bench/finetune/train.py:483`). numpy is not a dependency
  of maid or of `maid[dev]`, which is all `ci.yml` installs. In a fresh Python 3.11 environment:
  1 failed, 861 passed. It passes only where numpy happens to be installed.
- **Nobody saw it** because no CI job has started since at least 10 December: every run on main and
  on this branch ends in two seconds with "The job was not started because recent account payments
  have failed or your spending limit needs to be increased". That is an account setting, not code.
- **Fix.** The test skips without numpy. With it, a fresh 3.11 environment passes.

### F12. An address typed beside a quote counts as "inside the function"

- **Evidence.** `verify.py:125`. The validator checks a cite's address only against a record with a
  range or a line for it. A cite of a string list with `addr` set to an address in the function
  satisfied "at least one claim cites evidence inside the range".
- **Fix.** The address counts only when the record's range covers it or its text names it.

## Found by the tests added afterwards

The suite gained a differential test of the two executors, a mutation bench for the gate, a replay of
recorded runs, stress tests and Windows fixtures (docs/DECISIONS.md, "Accuracy work after the third
review"). Their first runs found these, each fixed with a test in tests/test_review4.py or
tests/test_symex_diff.py:

- **F13. Windows x64 code was read with the System V registers.** `symex.py` set `self.win` by
  comparing `Binary.format` with `"pe"`; the loaders write `"PE32+"` and `"COFF"`. So on every
  Windows binary the executor took `Sleep` and `ExitProcess` arguments from rdi, treated rdi and rsi
  as lost across calls, and the pointer check, which is meant to stay silent there, ran. "exits with
  status 2" for `exit(2)` was unknown; with a stale constant in rdi it would have been a wrong
  verdict. One helper, `symex.win64`, is now used everywhere.
- **F14. "Returns the first argument" was refuted for every function.** `claimcheck._returns`
  removed the space from the phrase before looking it up, found no register called `firstargument`,
  and concluded no path returns it. A function that returns its first argument had the true claim
  struck.
- **F15. The start-up stubs added in iteration 8 were not named on real binaries.** `_fini`'s line
  has no note; the rule indexed one and raised (`rule _runtime failed: IndexError` on all four
  held-out programs and on /usr/bin/sort). Once that was fixed, the validator's role list refused
  the rule's own wording ("the loader calls"). And `frame_dummy` matched any function that is one
  jump, so a tail-call thunk in /usr/bin/sort was named frame_dummy. It is now the one-jump function
  that `.init_array` points to.
- **F16. The interpreter kept the upper half of a register after a 32-bit shift by 0.** A 32-bit
  operation on a register clears its upper 32 bits even when the count is 0. `emulate.py` and
  `emufast.py` both skipped the write, and they are only ever compared with each other. Found by
  running random code through `symex.py` and `emulate.py` and comparing: 21 of 400 programs
  disagreed, all on this; none of 320 after the fix.
- **F17. The rules repeated a claim word for word inside one attempt** (three branches worded
  alike in /usr/bin/sort). A claim already accepted in the attempt is now skipped.
- **F18. Two rule claims graded false on real code.** A sample of the rules' judgement claims was
  graded for the first time (below). "Vulnerability: main calls fgets and sscanf" is the specialist
  review's label on a bounded read; the label is now "Copy, format and command calls". "Calls
  sleep with 0x1e ... a long delay" was `sleep(30 << tries)`, a retry back-off: the rule cited the
  immediate loaded before a shift. It now gives no finding when the register is changed between
  the load and the call.

- **F19. A callee on the wrong side of a branch passed the validator.** "Goes to 0x1189, which
  calls sub_11e0" was accepted when sub_11e0 is called in another block of the cited control-flow
  record: rule 6 asked only that some cited call names it. Found by the mutation bench on its third
  CI-style run (the surviving mutant depends on the seed). Rule 6c reads the block at that address.

## Not fixed: proposals that need a model run

P1 is now an option (`--ledger-disputes off`), measured by the `ledger-off` arm of `bench/ab/ab.sh`.

- **P1. Judge disputes go to the refuted ledger.** `worker._verify` records every judge dispute as
  refuted; later tasks see it under "ALREADY REFUTED" and restatements are dropped
  (`agent._gate`). docs/ACCURACY.md measures that a claim the judge struck is true 53% of the time.
  Half of those rows suppress true facts in callers and summaries. Calibration strikes are already
  kept out for this reason. Proposal: only deterministic refutations (symbolic, blind, rule 6, an
  analyst's verdict, a critic verdict that rests on new evidence) enter the ledger; judge disputes
  stay in the task's thread. It changes what the writer sees, so it needs an A/B run.
- **P2. The single-instruction gate has no repair turn.** `agent._gate` drops a claim whose quotes
  are all one instruction line. "sub_x sleeps for 600 seconds", citing the call line alone, is
  dropped unseen by the validator. Count these in a run (`dropped` posts) before changing it.
- **P3. `ARG_ORDINAL` accepts both conventions for every binary** (`validator._REG_ORDINALS`:
  "second argument (rdx)" passes on ELF). The validator does not know the format; passing it in is
  a small change, worth making with a graded sample to watch true claims struck.

## Accuracy

Validator, symbolic checks and blind questions rerun on the five graded combo banks, recorded
judge (`maid accuracy replay BANK --db DB --binary bench/accuracy/combo.strip`):

| | kept true | false kept | false struck | true struck |
|---|---|---|---|---|
| main 93299d1 | 228/254 (89.8%, Wilson 85.4 to 92.9%) | 26 | 113/139 | 126/354 |
| with the fixes | 229/255 (89.8%, Wilson 85.5 to 92.9%) | 26 | 113/139 | 125/354 |

One claim changes, for the better (F3), and none for the worse: no change that these banks can
show. They are in-sample for every rule, hold no obfuscated code and almost no negated claims, and
were written by runs in which F7 and F8 did not occur. The held-out runs' databases are not in the
repository, so the gate cannot be replayed on them, and the 9B's 72% on held-out programs stands
unmeasured against this branch. A graded run on the PC is the next number that means anything:
`bench/heldout` at this commit, and the obfuscated builds, where F1 decides what is refuted.

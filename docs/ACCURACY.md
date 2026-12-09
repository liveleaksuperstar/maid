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

The PR 27 run kept 44 of 50 claims true (88%), but the 4B judge now struck more true claims than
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
   struck only when every answer disputes it. Default 1 until the GPU replay shows whether 2 cuts
   true claims struck without letting many false ones back.

Measured without a model: the validator replay on the PR 27 bank strikes the "0x258 (400
seconds)" claim and nothing true (44/49 kept true, 90%). Changes 1, 3 and 4 need the GPU.

## Log

One row per measurement. "Kept true" is the headline number; "false kept" is the count a reader
of the report would be misled by; "true struck" is what the gate threw away.

| date | change | model | binary | kept true | false kept | all true | false struck | true struck |
|---|---|---|---|---|---|---|---|---|
| 2026-12-08 | baseline (e0a101e + PR 25) | qwen3.5-4b Q4_K_M | combo (42 functions) | 37/52 (71%) | 15 | 60/100 (60%) | 25/40 | 23/60 |
| 2026-12-08 | replay: validator rule 7, recorded judge | qwen3.5-4b Q4_K_M | combo (42 functions) | 36/49 (73%) | 13 | 60/100 (60%) | 27/40 | 24/60 |
| 2026-12-08 | replay: new judge | qwen3.5-4b Q4_K_M | combo (42 functions) | 32/40 (80%) | 8 | 60/100 (60%) | 32/40 | 28/60 |
| 2026-12-08 | PR 27 full run | qwen3.5-4b Q4_K_M | combo (42 functions) | 44/50 (88%) | 6 | 72/100 (72%) | 22/28 | 28/72 |
| 2026-12-08 | replay on the PR 27 bank: hex/decimal check, recorded judge | qwen3.5-4b Q4_K_M | combo (42 functions) | 44/49 (90%) | 5 | 72/100 (72%) | 23/28 | 28/72 |
| 2026-12-09 | replay on the baseline bank: symbolic checks (validator rerun, recorded judge) | qwen3.5-4b Q4_K_M | combo (42 functions) | 36/47 (77%) | 11 | 60/100 (60%) | 29/40 | 24/60 |
| 2026-12-09 | replay on the PR 27 bank: symbolic checks (validator rerun, recorded judge) | qwen3.5-4b Q4_K_M | combo (42 functions) | 44/47 (94%) | 3 | 72/100 (72%) | 25/28 | 28/72 |

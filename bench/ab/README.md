# A/B runs that need a model

`ab.sh` runs maid once per arm and program and leaves a sheet of claims to grade for each. The arms
are the changes that alter what the writer writes or what the judge decides, which no replay on
graded claims can measure (docs/ACCURACY.md):

| arm | flags | question |
|---|---|---|
| `base` | `--judge-abstain off` | the default |
| `abstain` | `--judge-abstain on` | does a judge that only strikes on a shown contradiction keep more true claims without keeping more false ones? |
| `reason` | `--reason-first` | reason-first wrote truer claims (87% against 70%) and the judge then struck them at random: repeat it |
| `reason-abstain` | both | does the writer's gain survive a judge that abstains? |
| `values` | `--values on` | do computed call arguments, buffers and return values stop the misreadings they describe? |
| `ledger-off` | `--ledger-disputes off` | do summaries and callers say more true things when judge disputes are not shown as refuted? |
| `large` | `--limits large` | with a model served at 64K tokens of context or more: does reading a function whole (parts of 768 instructions, 96,000 characters a prompt, 8 claims a task) write truer claims than the small-model sizes? Not in the default arms; compare with `base` on the same model |
| `judge4b-abstain` | `--judge-endpoint ... --judge-abstain on` | the 4B catches more planted false claims than the 9B (93 against 40 of 100) and disputes more true ones (29 against 7): does abstaining keep the first and drop the second? Only with `JUDGE_ENDPOINT` set |

Every run is recorded (`--record-dir`), so a later gate change can be replayed on it with
`maid run FILE --replay-dir DIR` and no model.

Grade with the arm hidden, by the convention in docs/ACCURACY.md. `maid accuracy plan` says what a
set can show: the four held-out programs give about 100 claims a run, enough to see a 15-point
difference, not a 5-point one. Use `SEEDS="1 2"` before believing a difference between two arms: the
reason-first result was one run per arm. `SETS="obf"` runs the obfuscated held-out builds
(docs/OBFUSCATION.md owes these numbers).

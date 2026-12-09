# Single agent against multi-agent

maid splits a binary into tasks for workers with fixed roles, and a second opinion (the judge,
then the critic) reviews the model's claims. Every extra role is extra inference. This file
records whether that buys accuracy, and at what cost. The tool is `maid compare-agents`
([USAGE.md](USAGE.md#maid-compare-agents)).

## What is compared

| | single | multi (the default) |
|---|---|---|
| who does the tasks | one agent (role `solo`), one task at a time | triage, disasm, strings and function workers in parallel |
| review | code alone: validator, scope and coverage checks | the same code, then an independent judge on interpretive claims, then the critic on headline claims |
| summaries (modules, specialists, rollup) | yes, by the same agent | yes |
| model, prompts, tools, evidence | the same | the same |

Both keep maid's per-function tasks. A 4B model has a 16K-token context, far too small for a
binary, so "one agent reads the whole program in one conversation" cannot be run; the
comparison isolates what the extra agents add: the second opinion and the parallel roles.
Summaries over other tasks' notes are counted apart (purpose `summary`), so the cost of the
decomposition itself is visible too.

## How to measure

On the accuracy bench binary (docs/ACCURACY.md), with the model server running:

```
maid compare-agents bench/accuracy/combo.strip bench/accuracy/combo.full --out agents \
    --model openai --endpoint http://127.0.0.1:8081/v1 \
    --known bench/accuracy/combo-4b-20261208.jsonl --known bench/accuracy/combo-4b-20261208-pr27.jsonl
```

Grade the `null` rows of `agents/single/claims.jsonl` and `agents/multi/claims.jsonl` as
ACCURACY.md says (or pre-grade them with the self-play grader and hand-check its "true"
verdicts), then:

```
maid compare-agents bench/accuracy/combo.strip bench/accuracy/combo.full --out agents --table
```

Read the rows together:

- **kept claims true**: the share of what a reader sees that is right. With no judge, single keeps
  every accepted claim, so its rate is the author's raw truth rate.
- **kept true claims (estimate)**: kept claims times their truth rate. A gate that raises the rate
  by striking true claims shows here as fewer true claims kept.
- **tokens per kept true claim**: prompt plus completion tokens, all purposes, per true claim the
  report keeps. This is the cost question: what each correct statement costs.
- **wall time** depends on the server's slots; on a one-slot server parallel workers only queue.

## Results

Not measured yet: this needs the model server on the GPU. The first row goes here with the date,
the model, the commit, and the two columns of `agents.md`.

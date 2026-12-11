# Frontier model on maid: Claude (claude-opus-5-5, effort medium) vs the local 9B
Run 2026-12-11 on nerv, maid main fc532ac, `maid frontier --arms claude`. Cost $11.31 total
(rle smoke $1.02, kvstore $1.54, beacon $1.83, tok $1.38, combo $5.54); maid's estimate was $12-48.
No refusals. 28 calls answered by Anthropic's server-side fallback model (7 kvstore, 21 combo); maid does not
record which model, so a few claims may come from it. No schema errors.

## Truth of claims (Opus grader, logic level, against the C sources)
| program set | kept true | 95% interval | all claims true | 95% interval |
|---|---|---|---|---|
| Claude, held-out (kvstore, rle, beacon, tok) | 94/94 (100%) | 96-100 | 132/135 (98%) | 94-99 |
| Claude, combo (fixture maid's rules were written on) | 127/130 (98%; 3 borderline) | 93-99 | 147/151 | 93-99 |
| 9B, held-out (2026-12-10 run, same grader) | 46/64 (72%) | 60-81 | 66/109 (61%) | 51-69 |

Per program (held-out): rle 21/21 kept, 27/28 raw; kvstore 26/26, 32/33; beacon 25/25, 36/37; tok 22/22, 37/37.
Grades: grades-claude.json (B = borderline, counted false when strict) and smoke-claude-rle-grades.md.

## What it shows
- Claude's writer is almost always right on these small programs; the 9B's is right about 6 times in 10.
- maid's judge (Claude judging Claude) hurts: on held-out it struck 41 claims, of which 38 were true and 1 false
  (2 borderline). With a frontier writer, the judge mostly throws away true findings.
- The few misses: naming the wrong CRT stub in a hedged guess (rle, kvstore), calling sub_12bf "acquires a
  handle" (beacon), and calling an injection-test string compare a "password check" (combo).

## Caveats
- Not blind: one grader (Opus, same family as the model graded) saw which arm it was grading. The 9B figures
  are from the 2026-12-10 held-out run at an older main, not a fresh paired run. The local and local+claude arms
  were not run (the 9B was busy with queue job 65).
- Small, unoptimised (-O1) C programs. Says nothing about large, optimised or obfuscated code.
- combo's built-in rule grader said 28% of 20; hand grading finds most of those "false" verdicts are grader bugs
  (it reads the claim's own words as quoted strings; flags "opcode"/"password"/"hash" role words; wrong VM opcode
  key). Fix before trusting self-play numbers on long claims.

## maid bugs found
1. `maid grant remote-endpoint` is one use per program run, but `maid frontier` docs say once per command, so
   a 5-program run needs 5 typed codes.
2. Self-play/auto grader false negatives above.
3. Server-side fallback answers are counted but the answering model isn't recorded per claim.

## Blind second grade (added 2026-12-11 17:40 UTC)
A fresh grader (Opus subagent, given only the C sources and the 244 held-out claims of both arms shuffled,
no arm, kept/struck or earlier grade) graded every claim. Files: blind/claims-to-grade.jsonl,
blind/grades-blind.jsonl, blind/key-arm-A-claude-B-9b.json (A = Claude, B = 9B).

| arm | kept true | 95% interval | all claims true | 95% interval |
|---|---|---|---|---|
| Claude (A) | 94/94 | 96-100 | 134/135 | 96-100 |
| 9B (B) | 46/64 | 60-81 | 65/109 | 50-68 |

Agreement with the first grader: Claude claims 133/135, 9B claims 106/109. The two Claude disagreements
are the hedged CRT-stub guesses (blind grader: true, first grader: borderline), both struck by the judge.
Caveat that remains: both graders are Claude models, and the claims' writing style can hint at the arm.

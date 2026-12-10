# maid's accuracy problem: what I found, what I built, and what is wrong with it

Claude (Fable), 2026-12-09. Branch `feat/accuracy-measurement` at 7cab21a, on main 2fccb41.
Everything here ran in a cloud container with no model server. The only model output I worked
with is what the PC produced: five graded runs on the combo binary and the self-play bank.

## The short version

I set out to raise the truth rate and did not raise it. What I delivered is a measurement of
where it stands, tools that say how sure each number is, and evidence that the current plan
(stack more gates on the judge) is aimed at the weaker lever. Nothing in this branch changes
what maid keeps or strikes by default.

## What the evidence says

1. **Today's rate.** 4B: 39 of 45 kept claims true (87%, interval 75 to 97%). 9B: 64 of 68 (94%,
   87 to 100%). First graded full runs since iteration 2.
2. **Nobody could have known whether accuracy improved.** A combo run yields 45 to 70 kept
   claims. Telling 85% from 90% between two runs needs about 960 per run. Iteration 2's 80% and
   today's 87% are the same number as far as the data can say.
3. **The gate is weak.** On 370 hand-graded 4B claims the judge's keep-or-strike ranks true
   above false with AUROC 0.65. Counting the claim's words gives 0.62. A claim the judge strikes
   is true 53% of the time. The writer's confidence field is noise (0.53).
4. **The gate is expensive.** It discards 31 of the 4B's 70 true claims to remove 24 of 30 false
   ones. Precision went up; nearly half the correct content went in the bin.
5. **The writer is the stronger lever.** The 9B's raw claims are 89% true against 70% (gap 19
   points, interval 6 to 32). That is larger than anything a gate has added.

## Where I disagree with the work in flight

- **A calibrated keep threshold will be honest but will not reach 90% at useful coverage** with
  today's signals. Keeping the top 40% of claims by judge and length gives about 82% on the
  pooled banks. The threshold is worth having for the promise it lets maid make; it needs a
  signal well above 0.70 before the promise is one anyone wants.
- **More judge votes multiply a 0.65 signal.** The log already showed two votes lowering kept
  truth. I would not spend more GPU there.
- **I agree with** blind tool-answered questions and symbolic checks: they add information the
  4B does not have, which is the only thing that moves a curve this flat. And with anything that
  improves what the writer sees (pseudo-C, the role list).
- **A recommendation I can back:** where 25 minutes instead of 15 is acceptable, run the 9B. It
  is the one change with a measured effect outside noise.

## What is wrong with my own work

### The grading

- **One grader, and it was me.** I graded all 200 claims. Model labels were hidden and the order
  shuffled, but the 4B's long hedged style is recognisable, so "blind" is weaker than it sounds.
- **18 of 200 were judgement calls.** Strict grading gives the 4B 78%, lenient 87%. That swing is
  as large as the differences people have been celebrating. I marked them in the file.
- **I followed precedent I am not sure is right.** I graded "input passed in rsi" false for
  `sub_165e` because an earlier bank did, though at function entry argv really is in rsi.
- **No second grader yet.** `maid accuracy graders` exists; nobody has run it.

### The headline claim, "the judge is about as good as a word count"

- The intervals overlap almost entirely (0.60 to 0.70 against 0.53 to 0.70). The fair statement
  is "not shown to be better", which I wrote as "about as good".
- It is all one binary, pooled across four versions of the code and judge prompt.
- The judge gives a yes or no; a word count gives a ranking. AUROC flatters a ranking. A judge
  that reported a probability might score higher.
- **The length effect is partly an artifact of the grading rule.** A claim is false when any part
  is wrong, so a claim with more parts is false more often by construction. Length predicts the
  grade without being a sign of a worse writer. This is why I added the per-function rate, and why
  the word-limit switch must not be judged on the per-claim rate.
- I formed the length idea on the three old banks and it held on the two new runs, which is the
  one piece of out-of-sample confirmation in this document. But I graded those new runs myself
  after forming the idea.

### The tools

- Bootstrap intervals over 30 to 50 functions are approximate and tend to be too narrow.
- `compare` across two runs treats them as independent although both describe the same 42
  functions. The interval is probably too wide; I did not model it.
- `plan` uses a normal approximation and a design effect of 1.4 measured on one binary.
- `split` ties together functions that share a claim text. On combo that can chain many functions
  into one unit and leave a lopsided split. And a split by function on one binary is still one
  binary: it does not protect a threshold from overfitting combo.

### The probe

- **It has never run on the model.** I tested the plumbing with made-up activations. The torch
  code is written from reading the fine-tune scripts, not from running them.
- **My design differs from the papers.** They probe the tokens of an answer the model generated.
  I probe the last token of the judge's prompt, before any answer. That is cheaper and needs no
  recorded prompts, and it may simply not carry the signal.
- **About 800 graded claims against a 2,560-dimension state** is thin. The papers used thousands
  and still report poor transfer between datasets.
- The probe would read the 4-bit PyTorch weights; maid serves a Q4_K_M GGUF. Similar, not equal.
- Even if it works there is no way to use it in a run yet: it needs llama-server stopped. I built
  the experiment, not the feature.

### The held-out bench

- I wrote the four programs, and I am the same family of model that wrote maid's rules. They are
  held out from tuning, not from my habits.
- Small, benign, one compiler setting, about 35 functions. One run gives a rate to within about
  8 points: enough to see if combo's number collapses on unseen code, not enough for more.
- No answer-key spec, so the automatic grader cannot help; every claim is hand-graded.
- It is spent the first time anyone tunes on it, and nothing enforces that.

### The word-limit switch

- An environment variable, not a real option, to stay out of other threads' files.
- The repair step can return only one claim, so a long claim is shortened, not split. Facts will
  be dropped. Coverage will fall by an amount I have not measured.
- One combo run cannot show its effect unless the effect is huge.

### What I did not do

- Library naming with FunctionID and BSim: no Ghidra here, and combo has no library code to
  measure it on.
- `maid compare-agents`, which the review asked for and which would say whether review earns its
  cost at all.
- Grading the rules' own claims (458 of them per run against about 100 from the model).
- A model run on the held-out bench, so the question that matters most, "what is the rate on a
  program maid has not seen", is still open.

## What would change my mind

- If the probe's held-out AUROC comes back above 0.80, the gate is worth investing in again and
  my "writer first" advice weakens.
- If the held-out bench comes back near combo's rate, the worry about in-sample tuning was
  overstated. If it comes back 15 points lower, every number in the log needs that caveat.
- If a second grader agrees with me on fewer than 85% of claims, the grading convention needs
  tightening before any further measurement is worth its GPU time.

## Next, in order

1. Run the probe experiment (10 minutes of GPU). It decides whether gate work continues.
2. Run the held-out bench with both models; I grade it.
3. Second grader on 50 shared claims.
4. Then choose: if the probe fails, put effort into the writer (9B by default where time allows,
   the fine-tune, better input) and into deterministic checks; keep the judge only if
   `compare-agents` shows it pays.

Commands for 1 to 3 are in `accuracy-owner/gpu-runs.md`. Numbers and method are in
`docs/ACCURACY.md` on the branch.

# Obfuscated code

How maid's symbolic executor (src/maid/symex.py) copes with compiler obfuscation, and how that was
measured. Model accuracy on obfuscated programs is still owed (see the end).

## The bench

`bench/obfuscated/` builds `bench/heldout`'s four programs five ways with clang 18 and an
out-of-tree LLVM pass plugin (`Obf.cpp`) that implements the three classic OLLVM transforms:

| build | what it does |
|---|---|
| `plain` | nothing: the same-compiler control (`bench/heldout`'s own baseline is gcc) |
| `sub` | add, sub, and, or, xor rewritten as mixed boolean-arithmetic, e.g. `a+b` as `(a^b) + 2*(a&b)` |
| `bcf` | every block behind an opaque predicate, `x*(x+1) & 1 == 0` on a global the compiler cannot see; the never-taken side writes junk |
| `fla` | control-flow flattening: one dispatcher, a state variable holding random 32-bit block ids |
| `all` | sub + bcf + fla |

The plugin is our own code, not OLLVM's: OLLVM forks track old LLVM releases, and a plugin built
against the installed LLVM needs no compiler build. The obfuscated programs behave exactly like the
plain ones: 160 of 160 random-input runs (kvstore commands, tok expressions, rle files) gave
identical output and exit status. `bench/obfuscated/build.sh` reproduces the PC job's binaries bit
for bit.

Held-out rule: these builds are for measuring. The executor was tuned on twelve self-play programs
(`maid.selfplay_gen.program(1000..1011)`) built the same five ways, and on
`tests/fixtures/obfuscated.c`.

## What broke and what changed

`bench/obfuscated/probe.py` runs the executor over every function and compares each build with
`plain`: calls seen with the same constant arguments, functions with a finished path, capped paths.
No model is involved.

1. **Memory and time on mixed boolean-arithmetic.** Expressions are graphs that share
   sub-expressions; a chain of MBA rewrites in one block shares heavily. Four functions walked them
   as trees, which is exponential in depth: `_mk_lin` ordered terms by their printed text (1.4 GB
   for one 181-instruction path, over 4 GB per self-play program: `MemoryError` under a 4 GB cap),
   `_syms` and `_consts` recursed through every path to a node, and `X.__eq__` compared two
   separately built copies field by field (a depth-40 compare took 19 s). Now: expressions are
   hash-consed (one object per distinct expression, equality is identity), text over 512
   characters prints as a structural digest, the walks visit each node once, `subst` is memoized,
   and a value nested deeper than 160 becomes unknown rather than overflowing Python's recursion
   limit. Peak per function on the `all` builds: 1,434 MB before, 2 MB after.
2. **Flattening.** The executor follows a loop at most twice per block per path. In a flattened
   function every block returns to the dispatcher, so every path stopped after two blocks. Now
   `Executor.flat_ids` recognises the state ids (32-bit constants the function both moves and
   compares, at least three), and a visit is counted per (block, state): a real loop inside the
   flattened code returns to the same state and is still capped. A compare of a two-way constant
   choice with a constant folds to the choice's condition (`cmp(eq, ite(c, A, B), A)` is `c`), so a
   conditional next state forks once instead of down the whole compare tree.
3. **Opaque predicates.** `Executor.never(c)` asks whether a branch condition is false on every
   input; if exactly one side of a branch is, only the other is followed (`Executor.opaque` records
   where). It is asked only of conditions whose constants are all small (|k| <= 255) and that
   contain a nonlinear operation, the shape of opaque predicates. The answer is a proof, not a
   sample (docs/REVIEW-3.md, F1): `symex.decide` lists every assignment of the low bits the
   condition can depend on. Addition, multiplication, and/or/xor/not, constant shifts and width
   changes pass low bits to low bits, so `x*(x+1) & 1` is settled by one bit of `x`, and two sides
   that differ modulo a small power of two are never equal. The first version pruned whenever no
   sampled input satisfied the condition; that also pruned `(a >> 8) == 2` and an overflow check
   in /usr/bin/sort, and claims about the code behind them were refuted. On the self-play builds
   and the held-out builds every branch pruned by sampling is pruned by proof (176 and 283 on
   self-play `bcf` and `all`, 102 and 187 held-out), all reading only the obfuscator's own
   globals, and plain builds prune nothing. The subtraction form of AND that the `sub` pass
   writes, `(u | v) - u`, is bounded by `v`, which the `all` builds need.

Mixed boolean-arithmetic itself needed no simplifier: claims are checked by evaluating both sides
on sampled inputs, so `(x^y) + 2*(x&y)` already equals `x+y`.

## Numbers

Self-play programs (the tuning set), calls with constant arguments seen / 138:

| build | before | after | capped paths before | after |
|---|---|---|---|---|
| sub | 138 | 138 | 352/1094 | 352/1094 |
| bcf | 138 | 138 | 939/2757 | 262/714 |
| fla | 133 | 138 | 477/717 | 244/635 |
| all | out of memory | 137 | - | 268/514 |

Held-out obfuscated builds (measured once, not tuned on), calls seen / 62 and capped paths:

| build | before | after | capped before | after |
|---|---|---|---|---|
| plain | 62 | 62 | 45/436 | 45/436 |
| sub | 62 | 62 | 46/436 | 46/436 |
| bcf | 60 | 61 | 721/2563 | 98/422 |
| fla | 55 | 58 | 490/594 | 243/631 |
| all | 46 | 60 | 3197/3354 | 210/617 |

One regression: on `fla`, one held-out function no longer finishes any path (24 of 25 before, 23
after); it was not investigated, to keep the held-out set unspent.

## Limits and what is owed

- The 9B's claim accuracy on these builds is not measured yet. The PC job
  (`job-obf-9b.sh`, 20 runs, plain and all first) is queued; grade its claims from
  `bench/heldout/*.c` as for the held-out bench and compare `plain` with each variant.
- What the model sees is unchanged: disassembly of flattened code still shows the dispatcher, and
  opaque branches are still in the listing. Feeding the model the unflattened block order and
  marking pruned branches is the next step if the 9B run shows the drop is in the writer.
- Not covered: virtualizing protectors (VMProtect, Themida), self-modifying code, opaque
  predicates the proof cannot settle (a remainder by a number that is not a power of two, more
  than 14 input bits in all, large constants): both sides are followed, flattening whose state is encoded
  (e.g. XORed with a key on every use).
- Only x86-64 ELF from clang 18 was measured.

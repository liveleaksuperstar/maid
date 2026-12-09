# Self-play: a claim bank graded without a person

[ACCURACY.md](ACCURACY.md) measures how many of maid's kept claims are true by grading a hundred
claims by hand. That is the ground truth, but it is slow, and a hundred claims about one binary
cannot tune a prompt, a judge setting or a fine-tune without overfitting to that binary.

Self-play makes the answer key first. It writes small C programs whose every function it knows
(what it is for, which algorithm it implements, what its arguments are, what each opcode of an
interpreter does), builds each several ways, lets maid dissect the stripped build, and grades
every claim against the unstripped build and the program's spec. The result is a bank that
grows with GPU time instead of grading time.

## Pieces

| Piece | What it does |
|---|---|
| `src/maid/selfplay_gen.py` | writes a program from 33 templates (string hashes, CRC-32, Adler-32, XOR, RC4, TEA, Caesar, Base64, password check, printf, system, getenv, ptrace, sleep, cpuid, socket connect, file write, string and array helpers, a dense switch, a bytecode interpreter with random opcodes, a table of function pointers, a linked list, wrappers that add call depth) with its spec |
| `src/maid/selfplay.py` | the grader: a claim against the build's symbols, calls and strings and the spec |
| `maid selfplay gen \| grade \| agree` | one program; one run graded; the grader measured against a hand-graded bank |
| `bench/selfplay/selfplay.py` | the batch: build many programs with many flags, run `maid eval` on each, grade them all into one bank |
| `bench/accuracy/combo.spec.json` | the answer key written by hand for the hand-graded binary, so the grader can be checked against the hand grades |

Each program is built with a few configurations drawn from gcc or clang, `-O0` to `-O3` and
`-Os`, PIE or not, stack protector on or off, frame pointer kept or omitted, and inlining allowed
(`-DSP_INLINE`) or not. The answer key is the build with `-g` and symbols. maid reads it stripped,
or for about a quarter of builds with only the debug info removed, so that claims naming functions
are tested too.

## How the grader decides

It breaks a claim into the parts that can be checked and checks each one:

| Check | Example of a part it marks wrong |
|---|---|
| calls | "sub_156d calls sub_1290" when it does not; "is not called" for a function in a pointer table; "makes no calls" for one that does |
| sites | "system@plt at 0x15d2" when the call there is to getenv |
| strings | a quoted string that is not in the binary |
| numbers | "0x258 (400 seconds)" |
| canary | fs:[0x28] read as a threshold, a flag or a file descriptor |
| algorithms | "AES encryption" for an S-box lookup; "CRC-32" for Adler-32 |
| roles | "prints a string" for a wrapper around system(); "debugger check" for a hash |
| inflation | "exfiltration", "ransomware", "steganography" in a program with no such capability |
| arguments | "rdi as the key" when the key is the third argument |
| opcodes | "opcode 3 doubles" when it triples; "advances by 2 bytes" for an opcode with no operand |

A purpose is checked against the function and everything it calls, because "sub_X verifies the
password" is true of a function whose callee does the comparing. A label in brackets right after
a function ("sub_142e (AES encryption)") is checked against that function alone.

The verdict follows the hand-grading rule, that a claim is false when a material part is wrong:

- **false** when any part fails a check;
- **true** only when at least one part passed, no more than four content words were left
  unchecked (`--max-unchecked`), and none of those words is about arithmetic, data flow or a branch
  ("adds", "if", "otherwise", "backwards", "compares"), the details a claim most often gets wrong
  and no check covers;
- **open** (`null`) otherwise. An open claim is left for a person or a stronger model; the grader
  never guesses.

## How far it can be trusted

`maid selfplay agree` grades a hand-graded bank and compares. Measured on the two hand-graded
banks of the 4B's claims about `combo` (the rules were tuned on the first, then checked on the
second):

| bank | decided | false verdicts that match | true verdicts that match |
|---|---|---|---|
| baseline (e0a101e) | 42 of 100 | 19 of 19 | 21 of 23 |
| PR 27 | 39 of 100 | 8 of 8 | 29 of 31 |

So a "false" from the grader has been right every time so far, and a "true" about 93% of the time;
60% of claims are left open. The four true verdicts the hand grades disagree with all have a
wrong detail the checks do not cover (a single byte for a loop over a buffer, a stack slot for a
return value, logging for a function that reads stdin).

A second test needs no person: maid's rules write claims mechanically, so they are true. On 60
builds of 30 programs the grader marked 3,036 rule claims true and 10 false, and all 10 were real
mistakes in maid's rules, not in the grader:

- the interpreter rule misses the bias before a jump table (`dec r8d` or `sub eax, 3` ahead of
  `cmp`, when the lowest opcode is not 0), so it labels every handler with the wrong opcode;
- the XOR-loop rule took index arithmetic (`xor r10, -2` in an unrolled string reverse) for a
  decoding loop.

`tests/test_selfplay.py` keeps both checks: every false verdict on the hand banks must match, true
verdicts must stay at 85% or better, and the rules' claims about a generated program must all be
graded true.

## Use

```bash
# one program and its spec
maid selfplay gen --seed 7 --out sp7

# a corpus: 50 programs, 2 builds each
python bench/selfplay/selfplay.py gen --out corpus --n 50 --builds 2 --cc gcc,clang

# maid on every build (resumable; arguments after -- go to maid eval)
python bench/selfplay/selfplay.py run corpus -- --model openai --endpoint http://127.0.0.1:8081/v1
python bench/selfplay/selfplay.py status corpus

# grade every run: corpus/bank.jsonl (one line per claim) and corpus/summary.json
python bench/selfplay/selfplay.py grade corpus

# one run by hand
maid selfplay grade --db corpus/sp7/runs/gcc-O2-strip/maid.db --truth corpus/sp7/gcc-O2-strip.full \
    --spec corpus/sp7/spec.json --out claims.jsonl

# the grader against a hand-graded bank
maid selfplay agree bench/accuracy/combo-4b-20261208.jsonl --db bench/accuracy/combo-4b-20261208.db \
    --truth bench/accuracy/combo.full --spec bench/accuracy/combo.spec.json
```

Bank lines are the lines of `maid accuracy` banks (`claim`, `kept`, `struck_by`, `true`, `why`)
plus the program, build, compiler and `-O` level, `graded_by: "auto"`, and `auto` with every check
the grader made. `maid accuracy score` reads them; its rates count only graded claims, so with a
self-play bank they are rates over the claims the rules could decide. Report the share decided
next to them.

## What the bank is for

- **Tuning the gate.** `maid accuracy replay` on a self-play bank measures a judge or validator
  change on thousands of claims instead of a hundred, across compilers and optimisation levels.
- **Finding rule bugs.** `grade --rules` grades the rules' own claims: anything marked false is
  a bug in maid's rules or in the grader, and both are worth fixing.
- **Training data.** Claims graded false, with the check that failed as the reason, are the
  negative examples a fine-tune (LoRA on the 4B) or a judge prompt needs; claims graded true are
  the positives. Because the grader leaves open what it cannot check, the false set is the cleaner
  one: use it first, and treat true verdicts as about 93% clean.

## Limits

- Generated programs are small and benign; they are not malware and not large. The hand-graded
  banks and real samples stay the measure of how maid does on real binaries.
- The checks cover calls, sites, strings, numbers, the canary, algorithms, purposes, arguments
  and opcodes. Arithmetic, data flow and branch conditions are not checked, so claims about them
  stay open.
- ELF x86-64 only for now: the batch builds with the host's gcc and clang. `-m32` and MinGW PE
  builds can be added to the matrix where those toolchains are installed.
- The spec for the hand-graded binary (`combo.spec.json`) was written by hand; generated specs
  come from the templates.

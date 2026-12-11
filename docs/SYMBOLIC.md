# Symbolic checks: what the code computes, not what a model thinks

maid's entailment judge is the same small model that wrote the claims, so it shares the author's
blind spots. On the hand-graded banks it kept "0x258 (400 seconds)", "opcode 3 doubles ecx" and
"prints either 0x4078 or 0x4080 depending on strcmp" ([ACCURACY.md](ACCURACY.md)). Each of those
is a statement about values the code computes, and code can settle it. `symex.py` and
`claimcheck.py` do that, before the judge, in every review (`--symbolic on`, the default).

## How it works

**`symex.py`** follows every path through one function (up to caps) and writes each register
and memory value as an expression over the function's inputs: the registers at entry (`rdi0`),
what memory held (`[rsi0+0x8]`), and what each call returned (`ret@0x17db`). A path is the list
of branch conditions that lead along it. Instructions are decoded by iced-x86 (Rust), as
everywhere in maid; their effect is computed in Python. Nothing of the sample runs: no memory of
the sample is mapped, no call is followed into an import, no instruction reaches the host.

Two expressions are compared by evaluating them on up to 96 assignments of their inputs:
special values first (0, 1, -1, sign bits, all ones), then the constants the path's conditions
compare against and their neighbours, then random words. A difference is a proof, and the
assignment is the witness. Agreement on every sample is evidence, not proof, so the record says
"held", never "proved equal". There is no SMT solver: z3 and angr are C++, and maid's
dependencies must be memory safe ([DECISIONS.md](DECISIONS.md), `tests/test_memory_safety.py`).
Arithmetic, linear sums and the low bits of a sum are simplified exactly, so `lea ecx,
[rcx+rcx*2]` reads as `ecx0*3`.

**`claimcheck.py`** reads a claim for statements of fixed shapes and asks symex about each:

| shape | example it reads | how it is decided |
|---|---|---|
| arg | "sleeps for 400 seconds", "exits with status 2", "sleep@plt with argument 0x258" | the constant each call to sleep / exit receives (Sleep counts milliseconds) |
| opcode | "Opcode 0x03 doubles ecx", "advances the instruction pointer by 2 bytes" | one turn of the interpreter loop from its head, through that opcode's jump-table entry (a bias such as `sub eax, 3` is undone), back to the head: the register's new value against `2*old`; the bytecode pointer's change |
| case | "for input 6 it divides by 3" | the switch case's return value against `x/3` for every argument register |
| ops | "cases perform addition, subtraction, multiplication, division, negation" | each case classified by what it does to its values; an operation no case performs |
| signbit | "shifts by 0x3f (i.e. checks non-zero)" | `x >> 63` against `x != 0` |
| branch | "if they match prints 0x4080, otherwise 0x4078", "either ... or ... depending on" | on which outcomes of the strcmp-like call each print of that address happens |
| pointer | "a buffer pointed to by rsi", "takes a pointer in rdi" | whether the register's entry value is ever the base of a memory address, here or in a callee it is passed to (two levels) |
| direction | "iterates backwards" | one turn of each loop: do the addresses it reads go up or down |
| moved | "result moved to ebx" | the first write to ebx after the call: the result, or something made from it |
| shift | "shifts eax right by 32 bits at 0x129a" | the instruction's shift amount |
| returns | "returns -1 if rsi is zero", "returns the first argument" | the values the paths that condition allows return; the register a path returns |
| swapped | "comparing each against the input string in rsi" | at the compare call, whether that register holds a value from the function's own arguments; refuted only when it does not and the other argument does |
| same buffer | "copies HOME into the same stack buffer" | the copy's destination against the frame offsets earlier calls on the path filled |
| range, cases | "the index is within [0, 6)", "a switch with 12 cases" | the size of the function's one jump table, when an argument indexes it from 0 (the table's size or one more for the default holds as a count) |
| threshold | "returns 1 if the gap is within the limit" (of 0x5f5e100) | on sampled inputs, the side of the constant on which that value is returned; no verdict when the value has another cause |

Each statement gets a verdict: **held**, **refuted** (with the instruction addresses and what the
code computes), or **unknown** (the shape matched, the code could not decide: an unknown value,
a loop cut at the cap, no input the sampler found for a path). A claim is:

- **refuted** if any statement is. Review strikes it like a judge dispute, with the counter-evidence
  as the reason; it goes to the ledger; the check is stored as a `symex.check` record and cited in
  the report ("~~claim~~ (refuted by a symbolic check: ...; see `ev:...`)").
- **proved** if at least one statement held, none failed or was unknown, and at most one content
  word of the claim was left unchecked. The judge does not see it (it is not the model's opinion to
  overturn), and the report marks it "verified by symbolic execution".
- **unknown** otherwise: the claim goes to the judge as before.

Every checked claim carries `check = {"by": "symbolic", "result", "ev", "facts"}` in the task's
thread, for the status helper (`status.py`: "verified" needs every kept interpretive claim proved).
A check that raises leaves the claim unchecked; it never strikes it.

## Results

Measured with `maid accuracy replay ... --binary bench/accuracy/combo.strip` (validator and
symbolic checks rerun, recorded judge verdicts kept), against the same replay with
`--symbolic off`:

| bank | kept true, off | kept true, on | false kept | true struck |
|---|---|---|---|---|
| baseline (e0a101e) | 36/49 (73%) | 36/47 (77%) | 13 → 11 | 24 → 24 |
| PR 27 | 44/49 (90%) | 44/47 (94%) | 5 → 3 | 28 → 28 |
| iteration 2 (PR 39 bank) | 51/61 (84%) | 51/59 (86%) | 10 → 8 | 15 → 15 |

Across the three banks it refuted 18 of the 95 false claims (kept and struck) and none of the
198 true ones. (On the 9B bank graded later it refuted one true claim, a register-width slip;
fixed, see Limits.) Six of the refuted claims had been kept by the judge.

Those checks were written while reading these banks, so they are not a fair test on their own.
Two held-out tests:

- **Generated programs.** 40 builds of 20 self-play programs (gcc and clang, `-O0` to `-O3`,
  `-Os`, PIE or not, inlining on or off), with claims written from each program's spec and a
  planted error for each: "takes a pointer in REG" for every parameter, "opcode K doubles /
  triples / negates" and "advances by N bytes" for every interpreter opcode, "sleeps for N
  seconds" for every `sleep`. No true claim was refuted (0 of 338). Planted errors refuted: 120
  of 202 pointer claims, 23 of 64 pointer-advance claims, 8 of 24 opcode claims, 10 of 10 sleep
  claims. The rest stayed unknown: maid finds no jump table in most clang builds of the
  interpreters, so their opcode claims are not read.
- **The rules' own claims** on the same 40 builds (6,414, true by construction): none refuted, but
  only 4 have a shape it reads, so this mostly shows it leaves other claims alone.

`tests/test_claimcheck.py` keeps the bank result (no true claim refuted, the named false ones
are) and builds the fixtures at `-O0`, `-O1` and `-O2` with the suite's compiler.

## Limits

- A statement inside a negated clause ("never sleeps for 600 seconds", "does not exit with status
  3") gets no verdict: the shapes read statements, and the first was once proved by the call it
  denies. A 64-bit register named for a 32-bit operation ("multiplies rcx by 3" for `lea ecx,
  [rcx+rcx*2]`) gets none either: a width slip is not a wrong reading (docs/REVIEW-3.md, F3, F4).
- It reads only the shapes above. A claim's purpose, a function's role ("a logging routine"),
  argc read as an input length, and most data-flow stories stay with the judge.
- One function at a time, plus callees for the pointer check. Two different address expressions
  are assumed not to alias. Loops are followed twice per block per path; a cut loop makes the
  pointer check answer unknown.
- x86-64 SysV argument registers for the pointer and swapped-argument checks, which stay silent on
  Windows x64. There the executor reads arguments from rcx, rdx, r8 and r9 (it did not before
  REVIEW-3 F13) and the argument, returns and case checks are tested on a PE fixture.
- "held" is agreement on samples. A "proved" claim is one whose every readable part held; it is
  not a proof of the whole claim's meaning.

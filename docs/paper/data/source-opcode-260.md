# Source: 260 of 260 opcode verdicts right on every vm.c build

**Claim:** On `tests/fixtures/vm.c`, built 20 ways (gcc and clang; -O0, -O1, -O2, -O3, -Os; 64 and 32 bit), maid's symbolic opcode checks give the right verdict on 13 graded claims per build. That is 260 of 260, with no wrong verdicts and no unknowns.

**Code measured**
- The branch feat/symbolic-checks at 3bb774f (based on main a38690b), merged with feat/jump-tables at cd75759 (scratch merge e402a3e).
- The jump-table branch is required. Without it, maid finds no interpreter in most optimised builds, so the opcode claims there are never checked.
- Toolchain: gcc 13.3.0 and clang 18.1.3 (Ubuntu 24.04), with gcc-multilib for -m32. Run on 2026-12-10.

**Reproduce:** `python opcode260.py /path/to/maid-checkout` ([opcode260.py](opcode260.py), next to this file). The checkout must have both branches merged. The script builds the 20 binaries in a temporary directory, checks the claims, and prints one row per build: p = proved, r = refuted, u = unknown, X = wrong.

**Claims (14; 13 graded)**

| # | claim | truth |
|---|---|---|
| 1 | Opcode 0x03 multiplies the accumulator by 3. | true |
| 2 | Opcode 0x04 doubles the accumulator. | false |
| 3 | Opcode 0x06 negates the accumulator. | false (it XORs) |
| 4 | Opcode 0x01 increments the accumulator. | false (adds the operand) |
| 5 | Opcode 0x02 decrements the accumulator. | false (subtracts the operand) |
| 6 | Opcode 0x08 halves the accumulator. | ungraded (`acc >>= 1`; rounds down for negatives) |
| 7 | Opcode 0x07 triples the accumulator. | false (negates) |
| 8 | Opcode 0x05 negates the accumulator. | false (pops) |
| 9 | Opcode 0x04 advances the instruction pointer by 1 byte. | true |
| 10 | Opcode 0x06 advances the instruction pointer by 2 bytes. | true |
| 11 | Opcode 0x07 advances the instruction pointer by 2 bytes. | false |
| 12 | Opcode 0x02 advances the bytecode pointer by 2 bytes. | true |
| 13 | Opcode 0x08 advances the instruction pointer by 1 byte. | true |
| 14 | Opcode 0x05 advances the instruction pointer by 3 bytes. | false |

**Log**
```
vm.gcc-O0              prrrrprrpprppr
vm.gcc-O0-m32          prrrrprrpprppr
vm.gcc-O1              prrrrprrpprppr
vm.gcc-O1-m32          prrrrprrpprppr
vm.gcc-O2              prrrrprrpprppr
vm.gcc-O2-m32          prrrrprrpprppr
vm.gcc-O3              prrrrprrpprppr
vm.gcc-O3-m32          prrrrprrpprppr
vm.gcc-Os              prrrrprrpprppr
vm.gcc-Os-m32          prrrrprrpprppr
vm.clang-O0            prrrrprrpprppr
vm.clang-O0-m32        prrrrprrpprppr
vm.clang-O1            prrrrprrpprppr
vm.clang-O1-m32        prrrrprrpprppr
vm.clang-O2            prrrrprrpprppr
vm.clang-O2-m32        prrrrprrpprppr
vm.clang-O3            prrrrprrpprppr
vm.clang-O3-m32        prrrrprrpprppr
vm.clang-Os            prrrrprrpprppr
vm.clang-Os-m32        prrrrprrpprppr
{'right': 260, 'ungraded': 20}
```

**Caveats for the paper**
- This is one small fixture interpreter (10 opcodes), and I wrote the claims while working on the checker. It is a regression result, not a held-out one.
- For held-out numbers, see docs/SYMBOLIC.md "Results" (generated self-play programs). With the jump-table branch, 18 of 24 planted opcode errors and 50 of 64 planted pointer-advance errors were refuted, and 0 true claims were refuted.
- The before/after contrast: before commit 3bb774f, each -O0 build refuted 2 true claims. The accumulator lives in a stack slot, and the check only examined registers. On i386 the pointer advance stayed unknown.
- Claim 6 is proved because "halves" accepts C division or a right shift. It is left out of the count.
- The regression test in the repo is `tests/test_claimcheck.py::test_vm_opcodes_on_every_build`. It covers -O0 and -O2, 64 and 32 bit, with the suite's compiler, and skips when no interpreter is found.

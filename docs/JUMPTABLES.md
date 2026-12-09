# Jump tables

`jumptables.py` resolves the indirect jumps compilers emit for `switch` statements and for
computed `goto` (threaded interpreters). The result feeds the CFG (`cfg.py`), function discovery
(`inventory.py`: case blocks are not functions), the interpreter detector (`vm.py`) and the call
graph (resolved and candidate sites).

## How

Earlier versions matched instruction text for a few shapes (`jmp [r*8+T]`, `lea; movsxd; add;
jmp`). That missed most clang output, every -O0 build, i386 PIC from clang, and computed goto. The
current code evaluates the path to the jump instead:

1. Walk back from the jump along its straight-line path, following a single jump into a block when
   nothing falls into it (48 instructions at most, never before the function's start).
2. Run that path forward over symbolic expressions. Registers, stack slots (including -O0 spills),
   pushes and pops are tracked. A register read before the path writes it takes the constant its
   last write in the function gives, but only when that constant is an address (a table base
   hoisted out of a dispatch loop, the GOT from `call thunk; add`, clang's `call next; pop`).
   Loads from read-only data are kept as expressions. Loads from writable data are unknown,
   because a global's value is the program's, not the file's.
3. A bounds check on the path (`cmp i, N` with `ja`, `jae`, `jbe` or `jb`, or clang's `sub i, N;
   ja`) gives the number of cases. Each case number is substituted and the target computed,
   reading entries through `Binary.read` and `Binary.pointer_at`, which applies relative
   relocations and is bounds-checked.
4. With no bounds check, a mask (`and eax, 7`) or the width of the load the index comes from (one
   byte) bounds the table. With nothing at all, entries are read from the start while they land in
   the function; that result is only `candidates`.

When the whole path gives nothing, the same is tried from after each jump into the path (the
block may also be entered from code maid does not see), and once more without constants taken
from before the path.

## What it returns

`Binary.jump_table_details()` maps each indirect jump to a `JumpTable`:

| field | meaning |
|---|---|
| `table`, `targets` | first entry read; one target per case index |
| `status` | `resolved` (the bound is proven) or `candidates` (entries read while they stay in the function) |
| `how` | `bounds check`, `mask`, `index width` or `scanned` |
| `kind` | `switch`, or `calls` when the entries are other functions (`return handlers[i](x)`) |
| `fetch`, `fetch_size` | the load the case index came from (the opcode fetch in an interpreter) |

`Binary.jump_tables()` keeps its old shape, `{jump: (table, targets)}`, for resolved switches
only. The CFG also follows candidate tables, so the calls behind them are not hidden, and says
that their size is not proven. A `calls` table never hides its targets as switch cases.

## Measured (December 2026, gcc 13.3 and clang 18.1)

`tests/fixtures/jumptables.c` has dense, biased, `char`, 64-bit, nested and fall-through
switches, an interpreter indexed through `code[i++]`, and a computed-goto interpreter. Built 40
ways (gcc and clang; -O0, -O1, -O2, -O3, -Os; PIE, non-PIC, i386 PIE, i386 non-PIC):

| | before | after |
|---|---|---|
| indirect jumps resolved | 208 of 528 | 528 of 528 |
| calls in blocks the CFG reaches | 1,644 of 2,520 | 2,520 of 2,520 |
| builds where both interpreters are found | 0 of 40 | 40 of 40 |

For the non-PIC builds, every entry was checked against the linker's own relocations
(`-Wl,-q`): no wrong target. On system binaries (Ubuntu 24.04, stripped, unwind data gives the
function extents) resolved switch tables went from 33 to 54 in bash and from 32 to 48 in
ld.bfd. python3.12 keeps its 158 and gains 24 tail-call tables and 9 candidates. Of the tables
the old matcher found, one in python3.12 is no longer called resolved. Its bounds check tests a
value combined from two registers, so it is now a candidate.

With the symbolic claim checks (branch feat/symbolic-checks), `tests/fixtures/vm.c` built 30
ways: the interpreter is found in 30 builds (was 14). Opcode claims get a verdict in 16 builds
(gcc and clang, -O1 to -Os, x86-64), with 64 verdicts, all right. The -O0 and i386 builds still
get `unknown` from the symbolic executor, not from the table.

Newer compilers, seen in the local CI on Heather's PC (gcc 16.2, clang 23.1): gcc 16 at -O0
emits compare chains, not tables, for these switches, so there is nothing to find. clang 23 turns
`return tbl[i](x)` over a constant table into a switch whose cases tail-jump to each function.
That is a real switch, and the functions stay functions.

The call graph (callgraph.py) reports each table as a `jump table` site, `resolved` or
`candidates`, and a tail call through a table of function pointers as a `call table` site that
names its targets. vm.py takes the opcode bias (`sub eax, 3` ahead of the bounds check) from the
table's own evaluation.

## Limits

- x86 and x86-64 only, like the rest of maid. MSVC's image-relative tables and two-level
  (byte map then jump table) switches follow from the same evaluation but are not yet tested
  against MSVC output.
- A bound split across two registers, or checked in another function, is not read: the table
  becomes a candidate or stays unresolved.
- `vm.py` now counts any byte-indexed dispatch in a loop. That includes escape decoders and format
  interpreters, which the old detector also matched when they fetched through an advancing
  pointer. 16- and 32-bit opcodes (regex engines) count only when the fetch pointer moves by a
  constant.

# Diverse held-out bench

Ten small programs nothing in maid was written against, wider than `bench/heldout` (four C
programs at -O1): other optimisation levels, C++, Rust, Go and Windows PE. Same rule as
`bench/heldout/README.md`: never tune a rule, note or prompt on a mistake found here; reproduce it
on a fixture or a self-play program and tune there. Once tuned on, the set is spent.

| program | language, build | what it is |
|---|---|---|
| `ini.c` | C, -O2 | INI reader: trim, sections, last definition wins, number suffixes |
| `b64.c` | C, -Os | URL-safe base64 without padding, bitwise CRC-32 trailer |
| `sched.c` | C, -O0 | min-heap of timed jobs with handler callbacks, one re-queues itself |
| `bits.c` | C, -O3 | bitmap first-fit allocator, popcount, odd-only sieve, saturating byte add (vectorised) |
| `serial.c` | C, PE x86-64, -O1 | product-key check: base-34 groups, two check characters, a revoked batch |
| `unlz.c` | C, PE x86 (32-bit), -O1 | LZ77 expander with overlap copies and three error codes, Adler-32 |
| `shapes.cpp` | C++, -O1 | virtual interface, three classes, a hand-rolled growing array |
| `wordfreq.cpp` | C++, -O2 | std::map, std::sort with a lambda, exceptions from option parsing |
| `ring.rs` | Rust, no_std, opt-level 1 | ring buffer, checked arithmetic, enum commands (no std, so the binary is the program) |
| `luhn.go` | Go | Luhn check, brand by prefix, a map of tallies (with the whole Go runtime) |

The two PE files carry MinGW's start-up code (about 150 and 240 functions) and the Go file its
runtime (about 1,800): they also measure whether maid spends its effort on the program or on the
library around it. Their `.full.exe` has no symbol table (zig's linker writes a PDB instead), so
`maid eval` reports no boundary scores for them; grade their claims from the source and the
disassembly kept in the run database.

Build with `bench/diverse/build.sh` (gcc, g++, rustc, go, and `pip install ziglang` for the PE
pair). To run on a machine without those toolchains, use the prebuilt binaries published beside
each results round, so every run reads the same bytes. Run and grade as in `bench/heldout/README.md`,
with `--sample-size 60` on the three large ones.

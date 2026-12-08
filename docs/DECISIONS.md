# Design decisions and revisions

A running log of what maid decided, what changed after critique, and why. The original
design is the doc *Small-model RE toolkit: architecture and design*.

## Fixed by Heather

- Python; PE, ELF and Mach-O; x86 and x86-64 only; all use cases; Qwen3.5-4B default, 9B
  allowed; M2 MacBook and RX 7600 XT (8 GB); MCP from the start; must be memory safe.

## Decisions taken during the build

| Decision | Why |
|---|---|
| SQLite file as the board, evidence store and threads | One file gives atomic transitions across threads and processes (`BEGIN IMMEDIATE` compare-and-set) with no server to run. |
| Coordinator is the only task creator | Keeps the task graph deterministic; workers can't flood the board. |
| Leases + background heartbeat | A crashed worker's task comes back; a slow model (minutes per step on a laptop) never loses its task. |
| Four-eyes review, reviewer ≠ owner | Verification must be independent of the work it checks. |
| Inventory partitions every executable byte into functions and regions | Makes "fully dissected" measurable (byte coverage 100%) instead of a feeling. |
| pyelftools, pefile, own Mach-O parser, iced-x86 (Rust) | Memory safety. Capstone and LIEF (C/C++) were the design doc's picks; replaced. |
| Own MCP server on the standard library | Keeps dependencies small and memory-safe; the protocol subset needed is tiny. |
| Heuristic model | Runs the whole pipeline offline, gives a floor to compare the LLM against, and is the test double. |

## Revisions after critique

1. **Function over-splitting** (ls: 702 functions found vs 333 real). Added unwind / function
   start tables (.eh_frame, .pdata, LC_FUNCTION_STARTS) as the primary source and stopped
   weak heuristics from splitting a known range. Now 340.
2. **O(n²) lookups** made a 2 MB binary impractical. Added an xref index and binary-search
   function lookup; sqlite3 (2 MB, ~2.8k functions) dissects in ~30 s offline.
3. **Leases vs slow models.** Heartbeat only between steps could expire mid-call; moved to a
   background heartbeat thread with its own connection.
4. **Coverage could be gamed** by "function X occupies [a, b)". Review now needs at least one
   behavior/relation/identity/hypothesis claim per function.
5. **LLM spend on trivia.** Padding and import-stub regions are classified by rule.
6. **Fuzzing found a crash** on addresses ≥ 2^63 (SQLite INTEGER is signed). Stored as two's
   complement.
7. **Identity claims were unreachable** (rule 5 needs `sig.match`, which didn't exist). Added a
   constant-signature scanner (AES, SHA, MD5, CRC-32, Blowfish, ChaCha, TEA, Base64, FNV, UPX).
8. **32-bit code**: `lea esi,[esi+0]` filler and the call-next-instruction get-PC idiom broke
   boundaries. Fixed; 32-bit boundary recall 0.93 → 1.0.
9. **Object files**: ELF `.o` sections all sit at address 0. Laid out like a linker would;
   relocations name call targets.
10. **First real-model run** (Qwen3.5-9B Q4_K_M on the RX 7600 XT): claims were well cited, but
    the model labelled format facts `identity` and concluded "looks packed" from ordinary
    entropy. Fixed the kind definitions and the triage card, and added the interpretive
    entailment judge: disputed claims are set aside rather than failing the task.

## Open items

- A decompiler adapter (Ghidra headless) for richer function claims.
- COFF `.obj` support; string references through section-relative relocations in objects.
- Real-model numbers on a larger corpus (CTF and crackme binaries) and the 4B model.

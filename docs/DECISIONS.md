# Design decisions and revisions

A running log of what maid decided, what changed after critique, and why. The original
design is the doc *Small-model RE toolkit: architecture and design*.

## Fixed by Heather

- Python; PE, ELF and Mach-O; x86 and x86-64 only; all use cases; Qwen3.5-4B default, 9B
  allowed; M2 MacBook and RX 7600 (8 GB); MCP from the start; must be memory safe.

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
   constant-signature scanner (AES, SHA, MD5, CRC-32, Blowfish, ChaCha, TEA, Base64, FNV, MurmurHash3, UPX).
8. **32-bit code**: `lea esi,[esi+0]` filler and the call-next-instruction get-PC idiom broke
   boundaries. Fixed; 32-bit boundary recall 0.93 → 1.0.
9. **Object files**: ELF `.o` sections all sit at address 0. Laid out like a linker would;
   relocations name call targets.
10. **First real-model run** (Qwen3.5-9B Q4_K_M on the RX 7600): claims were well cited, but
    the model labelled format facts `identity` and concluded "looks packed" from ordinary
    entropy. Fixed the kind definitions and the triage card, and added the interpretive
    entailment judge: disputed claims are set aside rather than failing the task.
11. **Second real-model run**: the model skipped a call (call-graph recall 0.75) and narrated
    single instructions. The rules now write every mechanical claim (calls, references,
    strings, layout) first, and the model only adds interpretation on top. Call-graph recall
    1.0, 4 of 4 edges.
12. **Third run**: the model still restated rule facts. Once the facts exist, the model's schema
    allows only behavior / identity / hypothesis claims, at most 4, and a code-side gate drops
    repeats and single-instruction narration (counted as `dropped`, not as citation failures).
    Enumeration tasks (sweep, strings, imports) no longer go to the model. 430 s → 240 s.
13. **The model misnamed djb2** ("double-byte logic"). Small constants are now matched with the
    operation that uses them (djb2, FNV-1a, sdbm), so the rules make the identity claim. Imports
    map to capabilities (network, process injection, anti-debug, registry...) as hypotheses.
14. **Object files**: ELF relocations against the object's own symbols, section symbols
    included, are resolved, so strings and static calls show up in `.o` disassembly.
15. **Runtime stubs ate model time.** gcc/glibc start-up stubs are named by rule from the import
    each references, _start yields main, and the model skips them. i386 PIC code now resolves
    GOT-relative references (get-PC thunk tracking), so 32-bit PIE strings and imports show.
16. **Branch logic read by code.** Run 5 misread which path of main prints usage. A cfg.view tool
    writes each conditional jump as a condition (`cmp edi, 1; jle` -> `if (edi <= 1) goto B4`)
    and each call with the strings loaded before it; rules turn each branch into a claim.
17. **COFF objects** (.obj, x86 and x86-64): own pure-Python parser, sections laid out like a
    linker, relocations resolved; object disassembly now shows linked addresses, not the
    placeholders in the unrelocated fields.
18. **A per-callee JSON scan** made sqlite3 take 86 s; a partial expression index brings it to 26 s.
19. **Decompiler as an export, not a subprocess.** A Ghidra script writes decompiled C to JSON
    (RVAs, sha256); `--decompiled` turns each function into `func.decompile` evidence. maid stays
    subprocess-free and memory safe, and works the same with or without Ghidra installed.
20. **Linked PE and Mach-O corpus** (lld-link, ld64.lld) scored against symbol tables; PE COFF
    symbol tables and jmp [IAT] thunks are read.
21. **stb_image corpus** (16 builds) exposed lost call edges in large functions and false
    starts from data values in 32-bit images; both fixed (call graph 1.0, precision ≥ 0.99).
22. **Validator rule 6** checks that the claim pairs entities the way the cited lines do.
23. **Workers sized to model slots** (llama-server /props), so a one-slot server is not
    flooded.
24. **Switch jump tables** (critique item 2, in part): gcc and clang tables, absolute,
    PC-relative (x86-64 PIC) and GOT-relative (i386 PIC, both thunk idioms), sized from the
    bounds check. cfg.view lists the cases, case blocks are never mistaken for functions, and
    the rules claim each switch. 99 tables in sqlite3. Alignment-only blocks are hidden from the
    CFG and fall-through skips them.
25. **Data objects as tasks** (critique item 3): every data address code refers to, plus every
    ELF data symbol, becomes a "data" task (import slots, strings, jump tables and unwind data
    excluded; size runs to the next object, at most 4 KiB). Rules claim who reads, writes or
    takes the address of each object and what its pointer words point to; data.read now names
    the object it reads, and data symbols name globals in disassembly. Coverage rule C7: a run
    is complete only when every data task is done. sqlite3: 1025 objects, 38 s in all; stb_image
    corpus unchanged (16/16 complete).
26. **Function-pointer tables** (critique item 2, callbacks): a data reference whose words point
    to two or more function starts is shown as `{table: f, g, ...}` in disassembly, and indexed
    addressing (`[reg*8 + table]`, i386 `[ebx + reg*4 - K]`) now counts as a reference to the
    table's start. When a function uses such a table and then makes an indirect call, the rules
    add a medium-confidence hypothesis naming the table's functions as likely callees; these are
    not added to the call graph. sqlite3: 7 such dispatches. C++ vtables show as tables in
    constructors; virtual calls through `[rax + K]` are linked in 27.
27. **Virtual calls** (critique item 2, vtables): a code-pointer table whose address code stores
    into memory is taken as a vtable being installed; entries the loader fills with imported
    methods count (`name@got`). A `call [R + K]` right after `R` is loaded from memory is a
    virtual call through slot K/width, annotated with what every vtable puts in that slot (at
    most 8 candidates) and claimed as a medium-confidence hypothesis. Tested with g++ -m64/-m32;
    on a Qt program (/usr/bin/assistant) 23 virtual calls are linked, run time unchanged. The
    candidates are every class's entry for the slot, not narrowed by the object's type.
28. **A second model can judge** (critique item 1): `--judge-endpoint` / `--judge-model-name`
    (also `MAID_JUDGE_*` and the MCP `maid_dissect` arguments) send verification to a different
    model, so the author never grades its own claims. On the target hardware: author 9B on the
    GPU, judge 4B on the CPU (or the M2), with `--judge interpretive` so only behaviour,
    identity and hypothesis claims wait on the slower judge. Without the options the author
    judges, as before.
29. **C++ names demangled in Python** (demangle.py). Installing a third-party demangler was
    blocked, and calling c++filt would hand untrusted names to a C parser, so maid has its own
    Itanium demangler: on 34,874 names from libstdc++, Qt and LLVM it matches c++filt on 99.6%,
    returns nothing on 0.1% and differs cosmetically on 0.25% (pack expansions in parameters).
    200,000 mutated names never raise; input is capped at 4 KiB and output at 16 KiB, since
    substitutions can double the text at every step. Claims keep the exact mangled names (they
    are what the evidence contains); the report adds a "C++ names" table and the function card
    gives the model the readable form. MSVC names (`?f@@YAXXZ`, PE imports from msvcp and
    friends) have their own demangler (msvc_demangle.py), checked against llvm-undname on the
    9,743 decorated exports of wine's msvcp/msvcr DLLs: 98.6% identical, the rest left mangled
    (local static scopes `?1??`); one known difference in a `const` on a static member.
30. **Structure fields** (critique item 4, in part): along the straight-line start of a
    function (to the first unconditional jump or return), the rules follow the x86-64 argument
    registers through plain copies, forget them when written or across calls, and collect the
    offsets read and written through them. Two or more offsets give a hypothesis such as "bump
    treats the pointer passed in rdi as a structure: it reads offsets 0x10 and writes offsets 0,
    0x10, 0x14". Offsets are written the way the disassembler writes them, so each one is cited.
    sqlite3: 1478 such claims, none rejected. i386 stack arguments are followed too: pushes,
    pops and `sub/add esp` are counted (the `call next; pop` idiom nets to zero), `[esp+X]`
    and `[ebp+X]` loads are mapped to argument numbers, giving "its stack argument 1".
    Scored against DWARF (fieldcheck.py, scripts/fields.py) on stb_image built 12 ways (gcc and
    clang, -O0 to -O2, 32 and 64-bit): 99.4% of 1,062 claimed offsets are member starts of the
    parameter's structure (nested and arrays of structures included); the misses were a hidden
    struct-return pointer, which the scorer now accounts for. `lea esp, [esp-K]` frames and -O0
    spills (`mov [rbp-0x18], rdi` then a reload) are followed. About a fifth of the claims are
    on pointers to plain arrays or buffers, so the wording is "a structure or array".
31. **The judge reads only the model's claims** (default `--judge interpretive`). The 9B run
    on stb_image showed verification as the bottleneck: with one slot, the verifier spent its
    model calls judging rule-made "behavior" and "hypothesis" claims ("makes no direct calls",
    capability hints, structure fields) that code derived from the lines it cites, and 115
    rules-only regions queued behind them. Claims are now posted with `by: rules|model`, and in
    interpretive mode only the model's interpretive claims go to the judge. `--judge all`
    still judges everything.
32. **One judge call per task**, not per claim: the HTTP judge receives the task's claims as a
    numbered list and returns one verdict each (schema-fixed length); a malformed answer counts
    as no opinion. Fewer calls on a busy slot; the risk is a verdict landing on the wrong
    number, which the fixed-length schema and short lists (at most 4 model claims) keep small.
    Also fixed: `MAID_API_KEY` was never sent (the header line had slipped out of `__init__`).
33. **Paraphrases of proven claims are dropped.** In the stb_image run the 9B restated rule
    claims in other words ("The .text section has entropy 6.14, ..."; "uses rdi as a base pointer
    ... offsets 8, 0x10, 0x18"), which the exact-text check let through. A claim is now dropped
    when 70% of its words (five or more) are in one proven claim.
34. **The model can cite what the rules proved.** Most of the 9B's rejected claims in the
    stb_image run quoted a proven rule claim ("In sub_6a20, when eax != 0 it goes to ...") that
    was shown to it as plain text, not as evidence. The rules' claims are now written as one
    `rules.proven` record, shown in place of the plain list and citable like any tool output.
35. **Go binaries name themselves.** A stripped Go binary keeps its pclntab (function entry
    to name, for stack traces); gopclntab.py reads the Go 1.2, 1.16, 1.18 and 1.20+ layouts
    with every offset bounds-checked, from `.gopclntab` / `__gopclntab` or, on PE, found by
    its magic in read-only data and accepted only when most entries land in code. On a
    stripped 8 MB Go program (/usr/bin/paruz) 7,907 functions get their real names (main.main,
    runtime.main, ...); the full run completes in 106 s. Also checked tonight: a static glibc
    binary (1,141 functions) scores boundary precision and recall 0.998, call graph 1.0, every
    citation valid, in 12 s.

36. **A quote under the wrong record is moved, not rejected.** The full 9B run on stb_image
    (gcc -O2, 137 functions, all of revisions 25 to 35) completed in 44.7 min: boundary recall
    1.0, precision 0.993, call graph 215/215, 1,808 claims accepted, 96 rejected, 66 dropped by
    the gate, 8 disputed by the judge, citation validity 0.950. Every rejection was "quote not
    found", and 120 of the 158 failing quotes were copied correctly but filed under the wrong
    evidence ID (a disassembly line cited as the cfg.view record, a proven claim cited as a
    note). Before validation, code now moves such a cite to the record in the task's working
    set that holds the quote (whitespace folded; with an address, only to a record that covers
    it) and notes the move on the claim. The validator's rules are unchanged. The rest were
    real mistakes, mostly a wrong block address in a copied branch line, and stay rejected.
    Rerun with the fix: 42.2 min, rejected 96 → 27, dropped 66 → 43, citation validity
    0.950 → 0.986, 53 cites moved, 12 disputed by the judge; structure and call graph unchanged.
37. **A cut-off reply is asked again.** That rerun lost three model steps to replies cut at
    1,024 tokens (four claims with quoted cites run long), which can never parse. The default
    budget is now 2,048, and a reply the server reports as cut off (`finish_reason: length`)
    is requested once more with twice the room before it counts as a failed step.
38. **Structures shared across functions.** At each direct call in the straight-line start of a
    function, an argument register still holding the caller's own argument gives a rule claim
    "f calls g at A with its rdi in rsi" (true as dataflow, whatever g's arity). The report then
    pools field claims: (f, rdi) and (g, rsi) join only when g uses rsi (it reads fields through
    it or hands it on), so a leftover copy in an unused register joins nothing; groups are listed
    under "Shared structures" with the offsets read and written by all members. Checked against
    DWARF on stb_image built six ways (gcc/clang, -O0 to -O2, x86-64): 249 of 254 scorable
    hand-offs connect parameters of the same type (the rest: `&s->img_x` at offset 0 passed as
    `int *`, a hidden result pointer), and 17 of 18 groups hold a single structure type, the
    18th being a clone the scorer cannot map. On gcc -O0 the `stbi_io_callbacks` group (seven
    functions, reads 0, 8, 0x10) and the `stbi__context` group come out whole.
39. **Windows x64 arguments.** Field and hand-off claims assumed the System V registers
    (rdi, rsi, rdx, rcx, r8, r9) everywhere. PE32+ and COFF objects now use the Microsoft x64
    registers (rcx, rdx, r8, r9), so rdi and rsi, which are callee-saved there, are never read
    as arguments. Mach-O and ELF keep System V.
40. **Model servers start through `maid serve`, inside a memory budget.** The two-model run
    (9B author on the GPU, 4B judge on the CPU) ran Heather's 16 GB machine out of memory:
    the kernel log shows the GPU server at 8.5 GB of anonymous RAM, which is llama-server's
    host prompt cache (`--cache-ram`, 8,192 MiB by default), and the OOM killer took the
    desktop app along with both servers. `maid serve` (src/maid/serve.py) now (1) sets the
    prompt cache to 512 MiB; (2) estimates the server's RAM (overhead, prompt cache, and for
    `--cpu` the weights plus KV cache) and refuses unless it fits in MemAvailable with
    max(2 GiB, 15% of RAM) left over; (3) refuses a second model in system RAM unless
    `--allow-second`; (4) on Linux runs it under `systemd-run --user --scope` with
    `MemoryMax` at 1.25x the estimate and `MemorySwapMax=0`, so if it outgrows the estimate
    the kernel kills that scope alone. Measured: the 9B on the GPU settles at about 0.25 GB
    anonymous RAM under its 1.9 GiB cap (the rest is reclaimable page cache from the mapped
    weights), and the CPU 4B fits its 5.4 GiB cap. On macOS there is no systemd, so only the
    budget applies.
41. **Graceful recovery.** Heather asked that maid recover from errors on its own.
    - *Model server down or restarting.* A connection error, timeout or 5xx is retried
      (1, 2, 4, 8 s; a llama-server answers 503 while it loads) and then raised as
      `ModelUnavailable`, distinct from a bad reply. The worker gives the task back without
      using up an attempt (`Board.giveback`) and waits, so an outage never blocks a task.
      After `--model-wait` seconds (default 600) the run goes on degraded: the rules still
      write every fact, the task carries a `degraded` comment, and the model is probed every
      30 s so the run picks it up again when it returns.
    - *Judge down.* An unreachable judge no longer counts as "no opinion" (which waved claims
      through): the review goes back to the queue, and only once degraded is a task reviewed
      without the entailment check, with a comment saying so.
    - *Fallback model.* `--fallback-endpoint` / `--fallback-model-name` (e.g. the 4B on the
      CPU) answer while the primary is unavailable; the primary is retried after 60 s.
    - *Worker crash.* An exception gives the task back (as before); a verifier now also gives
      its review back at once (`Board.unreview`) instead of holding it until the lease expires.
    - *Killed run.* `--resume` checks the board belongs to the same binary, then
      `Board.recover` returns every claim and review the dead process held at once, without
      costing attempts; `--retry-blocked` gives blocked tasks a fresh set. Done work stays done.
    Tests (tests/test_recovery.py) take the model down mid-run and bring it back, keep it down
    for good, crash a worker, kill a run holding an hour-long lease and resume it, and drive a
    real HTTP server through 503s, a closed port and a fallback.
42. **Inflated files are cut, not refused.** A pumped Lumma loader (1.27 GB, mostly zeros) hit the
    256 MiB limit. inflate.py reads the file in 1 MiB blocks, hashes all of it (the sha256 stays
    the sample's identity) and records every run of one byte value of 8 MiB or more. A file over
    the limit is loaded up to the first run after which only padding and at most 32 MiB of other
    content remain, never cutting inside the image its headers describe (PE section table, ELF
    section headers); the content after the cut is kept as islands. A section that runs into the
    padding is clipped there. Offsets are unchanged because the loaded bytes are the file's own
    prefix. A file whose real content exceeds the limit is still refused.
43. **`file.layout` tool (in triage).** Lists padding runs, islands (entropy, magic), sections cut at
    the padding, the PE overlay and every PE resource (type/name/language, offset, size, entropy,
    magic: MZ+PE, ELF, ZIP, GZIP, 7Z, RAR, CAB, PNG). Rules state the padding as fact and flag an
    embedded executable (in a resource or after the padding), RCDATA of 1 MiB or a quarter of the
    file, high-entropy RCDATA, a large overlay, and a file that is mostly padding.
44. **Two models under the memory caps.** stb_image (gcc -O2, stripped) with the 9B writing on
    the GPU and the 4B judging on the CPU, both started by `maid serve`: complete in 37.2 min,
    call graph 215/215, 1,910 claims accepted, 27 rejected, 63 dropped, citation validity 0.986.
    The 4B judge disputed 76 interpretive claims against 12 when the 9B judged itself. A sample
    of its disputes is mostly right (an invented name "stbi__shiftsigned", "referenced by exactly
    one external caller at 0xed60" for the function's own address, a "push/pop to align the
    stack" story) with some over-strict ones (a plain wrapper description). Free memory never
    went below 6.7 GB. A separate judge is the better default when two models fit.
45. **Junk-code clusters.** Loaders bury their logic among thousands of generated functions
    (3,369 random ones in one Lumma sample). junk.py collapses a run of at least 64 adjacent
    functions into one `junk` task when every member has no symbol name, makes no import or
    indirect call, references no string or import slot, is 90% or more arithmetic, moves and
    plain jumps, and the run looks generated (large random immediates in 20% of instructions on
    average, or 30% of members sharing a mnemonic sequence). The `junk.view` tool lists the
    members' shapes and the callers outside; the rules describe the cluster as a whole, and
    coverage counts its functions once its task is verified. A test builds 120 generated
    functions and gets one task; sqlite3, stb_image (two builds), Wine's cmd.exe and a Go
    program get none.
46. **Long names.** Go generics and C++ templates produce names of 400+ characters, which made
    rule claims exceed the 400-character limit (65 rejections and a stall on a Go program). Names
    over 80 characters are written as their first 80 in backticks followed by "...", still a
    substring of the evidence; a claim still too long shortens every name further, and quotes
    are cut to 290 characters (a prefix of a line is still on the line). The Go program now
    completes with no rejection.

47. **Environment checks and decode loops, by rule (anti.py).** Each rule asks for the shape of
    a check, not the use of an API: two clock reads (rdtsc, or a clock API twice; the API pair is
    low confidence, since programs time themselves), a sleep of 30 s or more with its argument
    cited, a CIS language ID compared after a locale call, cpuid with the hypervisor leaf or a
    test of bit 31 of ecx (followed through register copies), sidt/sgdt/sldt/str, the VMware
    port, int 0x2d, a PEB read, a debugger API, a string naming a VM or analysis tool. Decode
    loops are short backward loops with no call that XOR a buffer in place (`xor [p], k`, or a
    byte loaded, XORed and stored back) through the index the loop steps; the instruction after
    the loop is cited as the breakpoint. A first version that flagged any add/sub/xor loop and
    any single clock or locale call made 318 claims on sqlite3 (7 rejected); the shapes above
    make 2 on sqlite3 (two gettimeofday pairs, low confidence), 1 on curl, 0 on Wine's cmd.exe
    and notepad.exe, and none rejected. A compiled fixture with cpuid, rdtsc, ptrace, a 600 s
    sleep and a XOR loop gets all five. The rules only read; maid never runs the sample.
48. **Call ranks and checks that exit (report).** From verified claims only: call sites per
    internal function, depth from the entry point or main by breadth-first search over call
    claims, and functions that run or call a check and exit on a branch (exit-family calls only,
    so stack-canary failures do not count).

49. **Stall breaker (related work P1).** Studies of LLM reverse-engineering agents found long runs
    of repeated low-level tool calls to be the strongest failure signal. The agent loop caches
    each tool call; a repeat, or any call whose records the task already holds, gets "you already
    have ev:X" instead of new output. After two such calls (failing calls count too) the tools
    leave the schema and the prompt says to submit claims. A backend that ignores the schema is
    refused the same way until the step budget ends. Each submission records its repeat count.

50. **Crypto beyond exact tables (related work P2, first part).** 30 more constants (DES, SM4,
    Twofish, Camellia, Keccak, BLAKE2, RC5/RC6, SipHash, xxHash, Murmur64A, CityHash, CRC-64,
    AES round constants) and three code idioms (AES S-box computed with xtime 0x1b and affine
    0x63, TEA rounds with shifts 4 and 5, Adler-32). Tables masked with a repeating 1-, 2- or
    4-byte XOR key are found by the XOR of bytes s apart, which cancels any key of period s,
    and the key is read back. Only high-entropy tables are searched masked: allowing every table
    gave 270 masked hits on 751 system binaries, all false (CRC tables are linear, so a CRC table
    XORed with a key is more of the same table); the restricted set gives none. Validator rule
    5b fixes prototype bias: an identity or behavior claim that names AES on the S-box alone
    (ARIA and Square share it), TEA or RC5 on the golden-ratio constant, or SHA-256 or BLAKE2s
    on their shared initial state, is downgraded to a low hypothesis unless it cites a cue only
    that algorithm has. Naming the table itself ("uses the AES forward S-box") is not affected.

51. **Permission hierarchy (Heather's request).** Models read attacker-written text, so they get
    the read-only evidence tools of their task and nothing else, checked in code, not only by the
    schema. Coordinator code can ask for a user action but not grant it. User-only actions
    (running the sample, the sandbox, model servers beyond the memory plan, remote endpoints, the
    big-model pass, deleting data, unvetted Ghidra scripts) need a six-digit code typed on the
    controlling terminal (/dev/tty, so piping into stdin does not work) or a one-use HMAC-signed
    grant minted that way, valid 15 minutes. Every step goes to a hash-chained append-only log.
    Sample text is fenced in prompts, and since fences alone do not stop injection, code drops
    model claims that echo injection phrases or declare a file safe, and a rule reports strings
    aimed at an AI reader. Tests: a fixture with three hostile strings gets two or more
    prompt-injection findings; a scripted model that obeys them (asks for a shell, declares the
    file benign, repeats the instruction) gets nothing accepted; forged, expired, reused and
    wrong-action grants are refused; an edited or deleted log line is detected. Stated limit: a
    process of the same user with its own terminal is outside what this can stop.

52. **Crypto, second part: keys, reference decrypts, corpus.** Functions that use a cipher's
    constants gather `crypto.keys`: the data they load that is not code, a string, a pointer table
    or a known table, 32 bytes each with entropy, in file byte order. A rule turns each into a
    low-confidence key-or-ciphertext hypothesis citing both the bytes and the loading
    instruction, and validator rule 5c requires that pair for any claim about a key. `crypto.try`
    decrypts file bytes with pure-Python AES (ECB/CBC), ChaCha20, RC4, TEA, XTEA or XOR inside
    maid's process (checked against FIPS-197, RFC 8439 and the classic RC4/TEA/XTEA vectors); the
    sample is never run, so this is a read-only model tool. Crypto corpus (tests/
    test_crypto_corpus.py, stripped, -O0 and -O3): 10 of 16 named exactly, 3 at family level
    (AES at -O3 keeps only the S-box, and the masked S-box carries no second cue: both correctly
    held back from "AES" by rule 5b), 3 missed: RC4 at both levels (no constant at all) and the
    run-time S-box at -O0, where xtime sits in its own function, out of the idiom's window. On
    the AES case, `crypto.keys` lists both the key and the ciphertext, and `crypto.try` recovers
    the plaintext.

53. **Ledger of refuted claims and hypothesis lifecycle (related work P3, P4).** Rejections used to
    live only in each task's thread, so a rework or a caller could say the same wrong thing again,
    and hypotheses were never revisited. The ledger records disputed claims and validator
    rejections of the "says something the line contradicts" kind (rule 6 binding errors only:
    a bad quote is a citing slip, and recording it would suppress true facts). Refuted rows are
    shown to tasks that touch their addresses or names, and model claims restating them (same
    70% word-overlap test as for proven claims) are dropped; rule claims are exempt, being read
    off the code. Hypotheses get IDs; a different task confirms or refutes one only with new
    evidence and only once that task passes review. This also answers weakness 7 (rule
    hypotheses unchecked): they are now open items that later tasks can settle. Lookups go
    through address and name indexes: a full scan per task took sqlite3 (2,795 functions, 2,688
    rule hypotheses) from 53 s to 190 s; with the indexes it is back to 53 s.

54. **Flow tasks from sources to sinks (related work P6, deep upgrade #1).** One task per input
    source call; code follows the value and the model only interprets the chain. FORGE's gain
    came from decomposing per source and pruning; here the pruning is mechanical (a value no
    register or slot keeps is dropped) and the caps are hard (64 sources, depth 6, 40
    functions). Each hop is its own cited claim, so the validator checks the chain hop by hop.
    The test program's two chains (read -> handle -> run_it -> system; getenv -> strcpy) are
    found in full. On real binaries: sqlite3 30 flow tasks (one getenv -> memcpy), curl 11,
    Wine's cmd.exe 23 (two GetEnvironmentVariableW -> memcpy), no rejected claim, and sqlite3
    still finishes in 55 s. Import calls through the GOT or IAT are indirect calls, which the
    first version skipped and so found no sources at all on real binaries.

55. **Decompiler corroboration, interpreters (related work P5).** Validator rule 5d: a claim that
    cites decompiled C keeps its kind only if every address and string it names is also in a
    cited disassembly or data record; otherwise it is a hypothesis (S1's "/api/req_res" vs
    "/api/req/res"). Disassembly stays the primary view. Interpreters get a `vm` task with the
    handler table, and their pseudo-C is withheld (BAR: the decompiler hid a stack machine's
    state). Detecting the test interpreter needed jump-table recovery to accept a bound check
    on a byte in memory (`cmp byte ptr [rdi], 9`), the usual form when the opcode is read
    straight from the bytecode. sqlite3 gets 9 `vm` tasks (its tokenizer, format and pattern
    parsers are byte-driven state machines, worded as "interpreter or byte-driven parser"); curl
    and Wine's cmd.exe none; no rejected claim. The Ghidra-wrapper exit-code check from P5 waits
    for the wrapper: maid does not run Ghidra (a user-only action), it only imports the export,
    which already fails loudly on a bad or mismatched file.

56. **Bottom-up summaries (deep upgrade #2).** Callee notes already fed callers, but func tasks
    ran entry-first, so most callers ran before their callees and saw nothing; and the rollup's
    prompt budget kept only the newest ~40 of sqlite3's notes. Now func tasks are ranked by
    call-graph height (leaves first) instead of entry-first; a priority, not a dependency,
    because a blocked callee must not stall every caller. Functions are grouped into modules by
    local call affinity (how linkers lay out object files; CodeCut's idea, simplified to a
    window of 8 neighbours), then modules of modules, 12 at a time; the rollup reads the top
    level. Modules do depend on their members: a module summary without its members' notes
    would be empty, and a blocked member already stops the run from completing. Notes carried
    upward are ranked by what they say (identity, behaviour, name) over how the code is wired;
    the first sqlite3 run showed why: branch-condition notes from the lowest addresses filled
    the rollup. Below 24 functions nothing changes but the order. Lost: a run that times out
    now has its leaves explained rather than its entry point; the report is partial either way,
    and the entry is still explained before the rollup.

57. **Static malware benchmark (Heather approved MalwareBazaar as the source).** maid may not
    download live malware itself, so Heather downloaded two Lumma samples. MalwareBazaar's ZIPs
    use WinZip AES, which Python's zipfile cannot read, and installing pyzipper was not an
    option; `samplezip.py` does AE-1/AE-2 in pure Python (PBKDF2-HMAC-SHA1, AES-CTR with 32-bit
    tables, HMAC checked before anything is decompressed) and is tested against 7-Zip's output.
    The sample goes from the ZIP into `Binary(data=...)`: never onto disk. Traits come from the
    ESET, Microsoft, Trellix and Acronis write-ups, as patterns over validated claims.

    First run, rules only: both samples are **loaders**, not the stealer. One is a Go 1.25 (386)
    binary pumped with 6 MiB of zeros, with process-hollowing imports (Get/SetThreadContext) and
    900 KiB of high-entropy data in .rdata; the other is a trojanised game launcher ("NFS
    Carbon Online") with a 428 KB, entropy-7.99 RCDATA resource and WinHTTP imports. Both
    complete (44 s and 7 s), 3 of 8 traits each, 0 rejected claims. The misses (ChaCha20 C2
    list, Telegram, browser paths) live in the encrypted payload; reading them would mean
    running the loader, which is the sandbox's job, not maid's.

    The run exposed five faults, all fixed: (1) a 6 MiB zero overlay was not called padding
    (runs under 8 MiB were not listed): overlays now report entropy, magic and their filler
    byte; (2) rule 5c refused "AES key-schedule round constants" as a key claim; (3) the Go
    runtime's clock reads (runtime.cputicks) were called a timing check: in Go standard-library
    functions they are now stated as timekeeping, at low confidence (names can be forged, so
    the fact is kept); (4) a run of "<<<<" in a table was flagged as prompt injection: the fake
    delimiter now needs a word after it; (5) the old Go build's `syscall` package matched the
    anti-analysis trait (the pattern now uses maid's own wording). New: Go toolchain identity
    from the build info, and high-entropy blobs (≥ 256 KiB, entropy > 7.8) inside non-code
    sections. The blob rule also fires on 14 of 459 benign /usr/bin binaries (compressed assets:
    Qt resources, gresources), so it is a low-confidence hypothesis; byte-uniformity (chi-square)
    does not separate them, since the Lumma blob is not uniform either.

58. **Specialist roles (deep upgrade #3).** A specialist is a task kind with a domain card and
    tools, not a new worker role: another role would add a model worker, and with one
    llama-server slot extra workers only queue requests. Specialists start after every function
    is explained, because they are chosen from verified notes rather than guessed up front, and
    they read notes rather than raw code, so they cost one task per domain. Members are picked
    by code, never by the model (a model claiming "this is the C2 code" cannot pull a function
    into the network review). Import names match exactly, with only spelled variants (A/W,
    _s, _chk): `system` must not pick `systemd_notify`. Lost: a specialist cannot start
    before the last function is done, so on a timeout it may never run; the func notes it
    would restate are in the report anyway.

59. **Adversarial critic (deep upgrade #4).** The judge asks whether evidence supports a claim,
    and small models agree with plausible claims. The critic asks for the best other reading
    and, crucially, a tool call that would separate the two, so the verdict rests on new
    evidence rather than on the model changing its mind. Bounded: two challenges per task,
    headline claims only (identity anywhere; behaviour only in specialist, module and rollup
    tasks by default, where a wrong summary does the most harm). Refuting needs the referee to
    favour the alternative outright; an undecided verdict only downgrades. Self-critique by one
    small model is known to be weak, so the referee is the judge model when one is configured.
    Real run (9B, sample, `--critic all`): 4 challenges, all claims correct and all held; the
    9B's alternatives were far-fetched ("a return-to-self loop"), which is the failure mode to
    watch: a critic that only invents exotic alternatives adds cost, not checks. Off when the
    judge is off; `--critic off` turns it off alone.

60. **Local knowledge base with an abstain path (deep upgrade #5, related work P7).** BinRex
    found retrieval worth 25 points but only with two views agreeing above 0.75 and an
    abstention otherwise, so: two MinHash views (normalised 3-instruction shingles; imports,
    constants and string text), banded for lookup, accepted only when both reach 0.75 and the
    function has at least 8 instructions and a non-empty profile. Weak matches are not shown at
    all, rather than shown with a low score, because a small model treats any named candidate
    as an answer. Byte-level FLIRT patterns were not used: they break across compilers and need
    relocation info maid does not keep; the normalised view is FLIRT's idea at instruction level.
    Entries come only from the user's `maid kb` (a library with symbols, or a finished run's
    verified identities): writing the KB from a run automatically would let one sample poison
    the analysis of the next. Check: a KB of zlib, bzip2, xz and libcrypto (1,930 functions)
    names crc32_z, adler32_z and inflateEnd inside upx, avr-strip and djpeg (which embed zlib)
    and matches nothing in sqlite3 or curl (which do not); 1,377 sqlite3 lookups take 3.3 s.
    Recall is modest (inflate itself is missed: its build differs), precision is what matters
    for an identity claim.

61. **Model pinning and the big-model pass (related work P8, deep upgrade #6).** Each run
    records, per model (author, judge, synthesis), what llama-server says it serves (model file,
    build, context, default sampling), what maid asks for (temperature, max_tokens, thinking off,
    JSON schema), the quantisation from the file name, and the GGUF's sha256 when the endpoint is
    local (hashed once per file version, cached in the state folder: 5 GiB takes seconds, every
    run would be waste). Nothing is guessed: a remote server's weights are not hashed. It goes
    to report.json (`model_pin`) and one line per model in report.md. The big-model pass is a
    model for the rollup only (`--synth-endpoint`), the one task where breadth of synthesis
    matters most and the evidence is already verified notes; it obeys the same validator and
    judge. It is a user-only action every run (decision 51: models never pick
    which model sees the evidence), and a remote endpoint needs the remote-endpoint grant too.

62. **Ghidra scripts run for real (Heather allowed headless Ghidra from tools/).** The export
    worked as written. The import did not: it used maid's addresses as Ghidra addresses, but
    Ghidra rebases a PIE to 0x100000, so every comment would have landed on nothing; and it
    could only ask for its file in the GUI. Now report.json carries maid's image base, the
    import shifts by the difference, takes the report path as a script argument, and in
    headless mode refuses a sha256 mismatch instead of asking. Checked on the test program and
    on curl (see integrations/ghidra/README.md).

Real-model runs on the sample (Qwen3.5-9B Q4_K_M, RX 7600, one llama-server slot):

| Run | Time | Functions | Call-graph recall | Citation validity |
|---|---|---|---|---|
| 1 (initial) | 320 s | 12/12 | 0.75 | 0.982 |
| 2 (rules first) | 431 s | 12/12 | 1.0 | 0.969 |
| 3 (interpret only) | 240 s | 12/12 | 1.0 | 0.976 |
| 4 (idioms, rule-only enumerations) | 200 s | 12/12 | 1.0 | 0.992 |
| 5 (runtime stubs by rule) | 132 s | 12/12 | 1.0 | 1.000 |
| 6: **4B** Q4_K_M, CPU only (GPU busy with 9B), with cfg.view | 749 s | 12/12 | 1.0 | 0.992 |

Run 4 named djb2 correctly and the model built on it ("implements a DJB2 string hash ...,
returns 0x1505 if the string is empty"). Run 5 skips runtime stubs: 28 model steps, no rejected
citations. Remaining weakness: branch logic in main is sometimes misread (which path prints
usage), which the judge only partly catches; a decompiler view would help.

**4B vs 9B.** With the rules carrying the facts, the 4B model reaches the same coverage, call
graph and citation validity; the difference is in interpretation. 4B wrote more filler
hypotheses ("likely a placeholder") and one wrong behaviour claim (the strcmp check "returns 0
if they match"), which the 4B judge itself disputed and set aside. Its time here is CPU time
(the GPU held the 9B server), so it says nothing about 4B speed on a GPU. Recommendation: 9B
where it fits (RX 7600), 4B on the M2 or when the GPU is shared; both are usable.

## Self-critique (end of night 1)

What the design gets right: facts come from code and are checked by code; the model can only
add interpretation, and every sentence it writes is tied to quotable evidence. Coverage is a
rule, not a feeling. Formats and both bitnesses are tested against answer keys.

Where it is still weak, most important first:

1. **The judge is the same model as the author.** Interpretive claims are checked by the model
   that wrote them (with a stricter prompt). It caught its own wrong strcmp claim in the 4B run,
   but a shared blind spot passes. Better: judge with rules where a rule exists (rule 6 is a
   start), and with a second model when one is available.
2. **Indirect calls are invisible.** Switch tables are now resolved (24); vtables and callbacks
   still show as "indirect call", their targets found only through pointer scans, with no
   call-graph edges.
3. **"Completely dissected" covers code, not data.** Fixed in 25: globals and tables that code
   refers to are tasks now. Structure layouts (field offsets) are still not recovered.
4. **No type or argument recovery.** Claims name calls and strings but not what is passed in
   registers beyond the strings loaded before a call.
5. **The kanban helps less than it looks with one model slot.** Rule work is instant; model
   work is serial on a single-slot server. The board's value is resumability, four-eyes review
   and isolation, not speed, unless the server runs several slots.
6. **Heuristic boundaries without unwind data** (32-bit PE) still rely on after-padding.

## Self-critique (night 2)

Status of the night-1 list:

1. Judge = author: **addressed** (28). A second model can judge, and rule-made claims no longer
   go to any judge (31). Still open: no run yet with two real models (planned: 9B author on the
   GPU, 4B judge on the CPU).
2. Indirect calls: **mostly addressed** (26, 27). Function-pointer tables and vtable slots give
   likely callees as hypotheses. Candidates are not narrowed by type, and they never become
   call-graph edges, on purpose: an edge is a fact, and these are guesses.
3. Data: **addressed** (25).
4. Types: **started** (30). Field offsets per pointer argument; no propagation of a structure
   across callers and callees, no argument counts.
5. One slot: **eased** (31, 32). Verification no longer queues behind rule claims, and the judge
   takes one call per task. The model's time per function now dominates; on stb_image (136
   functions) that is roughly 20 s per function for the 9B on the RX 7600.
6. Boundaries without unwind data: unchanged.

New weaknesses found tonight:

7. **Hypotheses from rules are unchecked by design.** Structure-field and indirect-callee claims
   are derived by code and skip the judge; they are labelled medium-confidence hypotheses, but
   a bug in a rule would spread silently. Each rule now has a test against compiled code, and
   sqlite3 runs show zero rejected citations. Field offsets are now scored against DWARF
   (99.4%); indirect callees are not scored yet.
8. **Demanglers are matched to one reference each** (c++filt, llvm-undname). Their outputs are
   for the reader only; claims keep the mangled names, so a demangling bug cannot make a claim
   wrong.

## Review fixes (docs/REVIEW.md)

Fixes from the independent review, by item ID. Each landed as its own pull request with tests.

- **T1.** Import names go through one normaliser (`names.py`) before rule tables are consulted:
  `__strcpy_chk`, `_strcpy_s`, `fopen64`, `fread_unlocked`, `__isoc99_`, A/W, `@N`, `__imp_`.
  A fortified sink is reported "with a fortified size check", not "without a bound", because
  `__strcpy_chk` aborts on an overflow of a destination whose size the compiler knew. The sdbm
  idiom also matches gcc 13's `(h << 10) + h << 6 - h`; the jump-table bound check now finds a
  `cmp` with flag-neutral instructions between it and the `ja`. CI runs the build tests again
  with clang so a codegen-dependent rule fails by name.
- **S1, S2.** Every name read from the file (symbols, sections, imports, exports, relocation and
  stub names) passes through `names.safe_name` once, at load time: control characters, Unicode
  line separators and the evidence delimiters `< > " ` ;` become `\xNN`, length is capped at 200,
  and a defined symbol that imitates maid's own forms (`x@plt`, `sub_401000`) is shown as
  `sym:…`. `EvidenceStore.put` escapes any character other than `\n` that `str.splitlines()`
  breaks on, so a record's lines are the lines its tool wrote. The validator compares names with
  whitespace normalised on both sides. Rules read section data from `bin.info`'s `result`, and
  each enrichment rule runs under a guard so one rule tripping on odd bytes drops only its own
  claims. A strings task with no strings now claims that (it used to go Blocked). Not done yet:
  moving every rule off rendered text onto `result` (about 60 parse sites in heuristic.py); the
  guard and the full-pipeline fuzz test bound the damage until then.
- **R1.** A Backlog task whose dependency is Blocked used to wait forever, and with modules the
  run never ended. `Board.release_blocked_deps` (called each coordinator turn) drops such
  dependencies and records them as `missing` in the payload; the module runs on the members that
  are Done and its card says which are missing. A task whose every dependency is Blocked becomes
  Blocked, and the release carries up through modules of modules. The report lists blocked tasks
  and the summaries written without them. Ctrl-C ends the run as `interrupted` and the report is
  still written.
- **C1.** An ELF with no section headers for its code (sstrip, UPX, much Linux malware) is read
  from its `PT_LOAD` segments (`seg0`, `seg1`, ...), imports and GOT slots from `PT_DYNAMIC`,
  function ranges from `PT_GNU_EH_FRAME`'s table, and import stubs from `jmp [GOT slot]` after a
  boundary. `bin.info` says so and the triage rule claims it. A file with no executable byte
  ends `unreadable: no executable bytes found` instead of a Blocked task.
- **C2.** `Insn` uses slots and interned mnemonics (360 to 214 bytes per instruction on
  libLLVM-17). The 2M-instruction cap per section stays as a memory bound, but where it cuts,
  `func.list` and a claim say so, coverage rule C8 fails, and the report status names the bytes
  not reached. Open: a compact sweep (arrays plus text on demand) that removes the cap.
- **C3.** Section names are made unique at load (`.text`, `.text#2`, ...), so the sweep keyed by
  name keeps every section (COFF `/Gy`, `-ffunction-sections`).
- **C4.** Strings in executable sections are kept where code references their start (six or
  more characters, not a function start) or where the run is at least 24 characters. On python3,
  gcc and git this adds no false strings.
- **T1, clang.** The clang CI job found four rules tied to gcc's output, now fixed: flow tasks
  follow tail calls (`jmp system@plt`, `jmp run_it`); an indirect tail call through a table of
  function pointers (`jmp [rcx+rax*8]`) pairs with the table like an indirect call; and
  `data.read` reads clang's relative string tables (`reltable.*`, int32 offsets from the table)
  when two or more entries land exactly on string starts. The clang job is now blocking.
- **P1.** `serve.plan` counts weights and KV cache as RAM on Darwin in both modes (Metal is
  unified memory), reads available memory from `vm_stat` and `hw.memsize`, finds other servers
  with `ps`, and caps by polling resident size where systemd is absent. On Linux it reads amdgpu
  VRAM from sysfs and refuses a GPU plan that does not fit beside 0.75 GiB for the desktop. The
  estimates are unit-tested with fake inputs; the real numbers need a run on the M2 and the
  RX 7600 (`maid serve … --dry-run`).
- **B1.5.** `maid judgebench` plants validator-passing false claims (algorithm, direction,
  register, returns, count) next to a run's true claims and scores the judge: catch rate per
  kind and the rate of disputed true claims. The harness is tested with an oracle and an
  always-agree judge; the Qwen 4B and 9B numbers need a run with a model server. The critic is
  not scored yet. Also: a defined symbol is shown as `sym:` only when it contains a whole
  `sub_<hex>` token (so `sub_bytes` keeps its name).
- **S3.** Task cards name code by address (`sub_11f0`, `data_4010`, "the call at 0x…"); symbol,
  section and import names reach the model only inside fenced evidence, and a C++ name in its
  own fence. Review feedback is fenced too, since it quotes claims and tool errors.
- **S4.** The report puts every quote in a code span (fence longer than any backtick run inside)
  and escapes claim text outside the claim's own backtick pairs: Markdown punctuation is
  backslash-escaped and `< > &` become entities. A sample string such as
  `![x](https://…/beacon.png)` or `<img onerror=…>` renders as text, not as a live image or HTML.
- **S5.** MCP: a dissection without `resume` never deletes the earlier workspace (it opens
  `<sha>-<n>.db`), and `maid run` refuses an existing database unless `--resume` or `--force`.
  `workers` (1 to 16 per role), `timeout` and `model_wait` are bounded; `disasm.range` and
  `junk.view` cover at most 64 KiB per tool call (internal gathering is not capped). The
  dissection runs in a background thread and `maid_board` reports it; large JSON results are
  cut inside their lists; `maid_close`, at most four open binaries, and an optional
  `MAID_ROOTS` allowlist for `maid_open`.
- **S6.** A `remote-endpoint` grant names its URL (`maid grant remote-endpoint --for URL`) and
  serves only that URL; an unscoped grant never serves a scoped action. Grants are spent and the
  audit log appended under an flock on `state.lock`, so two processes cannot both spend one grant
  (tested with 8 racing processes) or fork the chain (4 x 200 concurrent appends verify clean).
  `audit.head` holds the newest hash and the count, so removing entries from the end is reported.
  "Local" means every resolved address is loopback (`x.localhost` is resolved, not trusted), a
  local model session ignores proxy variables, and model calls refuse redirects.

- **V1.** Validator weak points. (1) Bare names: an identifier-shaped word that is a known
  symbol or a capability API, or any known name after "calls"/"imports"/"via", must be in the
  cited records ("calls system" citing a record without `system` is rejected; "the system
  console" is not a name). (2) A quote under 12 characters must be a whole line or contain a
  name or string; quotes made only of mnemonics, registers and numbers are refused. (3) A claim
  that cites notes and no code is capped at the weakest note's confidence, and at hypothesis
  when a note is one. (4) Every validation recomputes each cited record's ID from its stored
  content, so review now catches an edited store; the report says what review checked and
  whether a model judged. (5) IDs stay 48 bits: the hash covers the binary's own sha256, so a
  sample cannot be built to collide with its own records, a run holds thousands of records
  (collision odds near 1e-7), and every extra digit is one more thing a 4B model must copy
  exactly. A collision is no longer ignored: `put` raises `EvidenceCollision` when an ID
  already names different content.

- **V2.** The restatement gate compares facts, not only words: a claim is a paraphrase of a
  refuted or proven one only if most of its words match and it adds no number, address, name,
  algorithm or negation the other lacks. The same text with new evidence (an ID the refuted
  claim did not cite) passes the gate, and once reviewed the ledger row becomes `reopened`, by
  the rule that lets a task confirm a hypothesis. `ALGORITHMS` moved to names.py so the gate and
  the judge benchmark use one list.
- **M1.** The function's own pages and the rules' proven facts are pinned at the front of the
  prompt (up to 60% of the budget; the first page always), the newest other records fill the
  rest, and the schema offers only the IDs shown. A "NOT SHOWN" line lists what was left out.
  Probe over 400 sampled functions of the local CPython 3.13 binary: first page present in all
  400, records left out in 19 (worst 103), schema IDs equal to the shown IDs in all. Not done:
  splitting a function larger than the budget into windows with a final step over their
  claims; the rejected-quote counts before and after need a real-model run.
- **M2.1, M2.2.** The repair turn replays the rejected claim as JSON in the batch format, and the
  prompt's limits (claims per batch, cites per claim) are generated from the constants the
  schema uses; the fixed "At most 8 claims" left the system prompt.

- **M2.3 to M2.6.** The prompt puts stable content first (card, limits, proven and refuted
  claims, evidence in the task's order) and what changes between steps last (tools, feedback,
  what was left out), and every request sends `cache_prompt: true`, so llama-server reuses the
  KV cache for the unchanged prefix. No fixed slot per worker: llama-server already sends a
  request to the slot whose cached prompt is most similar, and maid does not know the slot
  count of every server. Every request sends a seed (default 1), recorded in the model pin.
  The judge sees each cited line with three lines either side instead of record prefixes cut
  at 3,000 characters, so a quote deep in a record is never cut off. The judge answers with a
  short reason and the line it relied on; a disputed claim keeps both, in the thread, the
  ledger and the report. The speed-up and the effect of reasons on verdicts need a model run.
- **B1.** Benchmark definitions. (1, 2) `maid eval` splits citation validity: the model's own
  claims get `model_quote_validity`, since the rules' claims cannot fail by construction, and
  the docs say validity means "quote found", not "true". `--sample-claims` writes a random
  sample of accepted model claims with their cited lines to mark by hand: the truth rate needs
  a person or a larger model with the source. (3) `maid bench --control` scores clean programs
  against every family's traits and reports each match as a false positive. (4) Unpacked
  samples of several families are a data task for a machine with samples. (5) is
  `maid judgebench`. (6) families.json ships as package data.

- **P2.** maid's own process. ELF and Mach-O files with more than 16,384 sections or 2,000,000
  symbols are refused from their headers (COFF already had caps). An executable section over
  bytes an earlier one covers is no longer swept again (bin.info notes it). `section_for` is a
  bisect when sections do not overlap. `data_pointers` no longer builds a set of every aligned
  word: it intersects the candidate code addresses with a memoryview of each data section, in
  C, so a 32 MiB section of distinct words costs no extra set and takes a fraction of a second.
  The CLI caps its own data memory (`--max-memory`, default 4 GiB, RLIMIT_DATA on Linux, the
  nearest enforced limit elsewhere) and reports MemoryError as a clean exit 2; `maid serve` is
  exempt because llama-server would inherit the limit. No separate child process for loading:
  the cap and the existing `--timeout` cover the same ground with less machinery. The MCP
  server is started through the CLI, so it runs under the cap too.
- **R2, R3, R4.** Leases: a gap between coordinator turns of more than 30 s (or 20 polls)
  extends every lease by the gap, and a lease that expires under a live worker gives the attempt
  back. Post-sweep enrichment runs step by step, each failure logged on the board. The loop
  recomputes coverage only when the board's counts change and backs off to 1 s when idle.
  Monotonic time measures the gap; leases stay wall-clock, since several processes share them.

- **Q1 to Q5.** (Q1) PE imports keep their DLL (`imports.list` shows `dll=` and `delay-load`),
  ordinals of ws2_32, wsock32 and oleaut32 are named through pefile's own table (ws2_32 115 is
  `WSAStartup`), delay-load imports are read, and `imports.list` reports the imphash. Import
  names themselves stay plain, so every rule table still matches them. (Q2) apihash.py: about
  4,900 hashes of loader and capability API names under seven common schemes; a matching
  constant of 0x100000 or more is annotated in the disassembly and the rules state a hypothesis
  that the function resolves that API by hash. (Q3) stackstr.py replays immediate stores (and
  immediates moved through a register) into a byte map per frame register and annotates each
  printable ASCII or UTF-16 run of four or more characters; the rules claim it as data. (Q4)
  For a function whose constants name TEA/XTEA or AES and which loads key and data candidates,
  the rules try each key on each other candidate (both word orders for TEA) and keep a
  crypto.try record only when the output is text or starts with MZ, then claim it as a
  hypothesis. (Q5) specialists' call patterns accept every spelling names.py knows; one table
  of variants is tested against flow, capabilities, anti and specialists.

- **D1, P3.** Docs and small fixes. README says "no third-party native parser" and lists what
  CPython's own C code (zlib, re, hashlib, sqlite3) does with sample bytes; the quick start's
  `--jinja` and `-fa` no longer ask for the terminal code (`serve.PLAIN_EXTRA`: flags that only
  change templating or attention kernels). The report says who wrote each claim (rules or
  model), marks tasks done in degraded mode, and shows a claim the critic left undecided as a
  low-confidence hypothesis (the downgrade is now written to the thread; before, it changed
  only an in-memory dict). The injection filters are documented as a signal, not a control.
  SANDBOX.md says trace text needs the S1 escaping. `maid worker` and MCP `maid_open` read
  sample ZIPs like `maid run`. String scans are compiled regexes (4x faster, same runs, checked
  against the old loops); entropy stays a loop, since `Counter` and `bytes.count` were no
  faster. Quote matching reads the fence's `‹‹‹`/`›››` back as `<<<`/`>>>`. `critic.run`
  returns copies; `FallbackModel` reads its cool-downs under its lock. `maid doctor` checks
  versions, helpers, state-folder modes and the audit chain. `requirements.lock` pins every
  dependency with hashes. Left open: `inflate` still refuses a pumped file whose padding is
  not one repeated byte (a fallback that loads only what the headers describe needs its own
  review, since it changes what "the file" means for coverage).

- **R5.** `maid run --procs N` starts N function workers as `python -m maid worker`
  processes after the sweep, so rules-only work uses more than one core. Each process loads
  the file itself (memory is per process, under its own `--max-memory`), which is simpler and
  safer than sharing parsed state between processes. Only function workers: they hold almost
  all CPU-bound work. Local model servers only, because a child process cannot ask the
  terminal for the remote-endpoint grant, and the big-model pass stays in the main process.
  `maid worker` now refuses a board made for another file.

- **Review follow-ups (1).** The automated review of PRs #3-#22 found real gaps; fixed here.
  A remote judge endpoint now asks for the same consent as a remote author endpoint (it had
  skipped it). MCP `_fit` no longer loops on a list it cannot shorten further. The UTF-16
  string regex is possessive, so an 8 MiB run scans in bounded memory. A code section that
  partly overlaps another keeps its own bytes (trimmed, not dropped). Grant scopes lowercase
  only the scheme and host; the audit chain's head is rebuilt when its file is missing, and
  `verify_audit` holds the lock. `maid` starts at `maid.entry`, so `maid doctor` runs before
  any checked dependency is imported. Stack strings are forgotten when the frame register
  moves or the frame is written some other way. `crypto.try` keeps a readable prefix of a
  decryption followed by other bytes. A short quoted string is specific enough to cite.
  Data and relation claims that rest only on a hypothesis note become hypotheses, like
  identity and behavior claims. Reopening a refuted claim needs evidence the refuted row did
  not cite, and matches the row the claim paraphrases. `cited_lines` falls back to the quoted
  lines alone instead of cutting later quotes off. Pinned pages past their share use what is
  left of the prompt budget. `strcpy_s` and friends are described as taking a destination
  size, and `getenv_s` is read as filling its second argument.

- **Review follow-ups (2).** `--retry-blocked` makes a module wait again on the members it
  had run without, so it does not finish before they are retried. On the segment fallback, a
  non-code section header inside a PT_LOAD segment gives way to the segment. macOS available
  memory no longer adds purgeable pages, which vm_stat already counts as active or inactive.
  The judge benchmark's true set leaves out claims the judge disputed. `maid_open` reaches the
  latest numbered workspace, so a run started with a fresh workspace can be resumed after a
  reopen, and refuses a fifth binary when every open one is running instead of exceeding the
  cap. `maid bench --control` skips subfolders and gives same-named controls their own folders.

- **Accuracy of kept claims.** A hand-graded sample of a 4B run found 37 of 52 kept claims true
  (71%) while citation validity was near 100%. The judge struck true and false claims at nearly
  the same rate; 10 of 40 false claims misread the stack canary, others guessed a callee's role
  or misread an idiom, and one function called through a pointer table was "never called".
  Disassembly lines now carry notes for the canary, imports and idioms (`glosses.py`),
  `xrefs.to` counts pointers in data, validator rule 7 checks three readings, and the judge
  sees whole short records, which record goes with which claim, and reasons before its
  verdict. `maid accuracy` keeps graded claims as a bank, replays the gate on them, and logs
  the truth rate per change in [ACCURACY.md](ACCURACY.md).
- **Accuracy, iteration 2.** The 4B judge struck 28 of 72 true claims on the PR 27 run, mostly by
  misreading `lea`, shifts and `setcc` or by arguing with facts the rules had proven. More notes
  (sums, setcc, decimals, VM handlers), a hex/decimal check in the validator, the task's proven
  facts shown to the judge, and `--judge-votes` (strike only when every answer disputes).
- **Self-play claim bank.** Hand grading gives a hundred claims at a time. Generated C programs
  (33 templates, random constants, keys and opcodes, built with gcc and clang at every `-O`
  level) come with a spec of every function, and `selfplay.py` grades claims against it and the
  unstripped build: calls, call sites, strings, numbers, the canary, algorithms, purposes,
  arguments, opcodes. A part that fails makes the claim false; a claim is true only when checked
  parts remain and few, and no arithmetic or branch words, are left unchecked; the rest stay open.
  On the two hand-graded banks every false verdict (27) matched and 50 of 54 true ones did, with
  about 40% decided. Grading the rules' own claims on 60 builds found two rule bugs (the
  interpreter's jump-table bias, an XOR-loop false positive). See [SELFPLAY.md](SELFPLAY.md).
- **Fine-tuning on maid's own mistakes.** The self-play bank trains a QLoRA adapter for the 4B
  (bench/finetune). The judge learns from the exact request review sends it, rebuilt from the run
  database, with the grader's verdicts as targets and reasons that name only the kind of check
  that failed (the answer key's names are invisible to the judge, so a target using them would
  teach invention). The author learns from its own recorded replies with false and unchecked
  claims removed (rejection sampling), since no better author exists to imitate. The split is by
  program; the hand-graded combo binary is refused by SHA-256, so its banks measure transfer.
  On 8 GB: NF4 weights, checkpointing, and the output layer only on the reply's positions (a
  248K vocabulary makes full logits the largest tensor). The adapter is merged and the result
  quantized, and compared with the base quantized the same way, not with the imatrix GGUF in use.
  See [FINETUNE.md](FINETUNE.md).
- **Accuracy, iteration 3 (writer side).** The judge passed all eleven false claims the iteration
  2 run kept, so the fix is in what the writer sees: an `{args: ...}` note on each call line
  (which value goes in which argument, read back to the previous call or jump), a validator
  check that an argument ordinal fits its register, and prompt rules on roles, stack buffers
  and the canary. Not a data-flow checker: the symbolic-execution work verifies values.
- **Accuracy, iteration 4 (roles).** False role claims (40 of 108 in the banks) are guesses from
  names and neighbours. Rule 8 asks a role for its grounds in the cited records, from a short
  table of roles whose grounds are mechanical (an import, an instruction, a string, a
  signature). Roles with no mechanical ground (validator, dispatcher, orchestrator) are left to
  the prompt and the judge: a lexical test for "validates" would pass on any compare,
  including the canary's.
- **Analyst verdicts.** Claims have IDs; the analyst marks them right or wrong, or corrects
  them, from Ghidra (Tools > maid > Mark claim writes a verdict file), the command line, or MCP
  (queued only). Applying is the user-only action `analyst-verdict`, confirmed on the terminal,
  because a verdict changes the report, the ledger and what the knowledge base tells later runs.
  Verdicts are evidence records, so a correction is a cited claim; wrong ones are refuted in the
  ledger; on functions they are kept against the KB fingerprints, where a later run on a
  matching function sees them and a wrong one stops the KB offering that name; and they are
  accuracy grades (`maid feedback export`). Verdict text never comes from parsed comments.

- **Story report and diff mode.** Both restate verified claims and add none, so neither needs the
  validator again or a model: the story orders claims along the verified call graph and the
  claims' addresses, and the diff pairs functions by rules and compares claims with addresses
  masked and names mapped across. A model-written narrative was left out on purpose: a 4B summary
  of a story would be new, unverified text. Diff mode matches by rules in the BinDiff order
  (identical code, names, call-graph neighbours, then similarity) because it needs no training
  data and explains each match; each citation carries its side and is checked against that
  side's records before the diff is written.

- **Go runtime and standard library (Lumma bench).** On a 2,482-function Go loader the 4B got
  through 171 functions in 30 minutes, most of them runtime code, and the ChaCha20 trait was
  scored on Go's runtime random generator (`internal/chacha8rand`). Go names already came from
  the pclntab; now each name also gets its size (functions run to the next entry, so a pointer
  into a function's tail no longer splits it), and `golib.py` says which are runtime, standard
  library (first path element of a `go list std` package, or `golang.org/x/`), compiler-generated
  or runtime assembly. The program's own packages (`main`, and its module path from the build
  info) never are; third-party packages stay ordinary functions, since an author may have
  written them. Runs of library functions become rules-only `library` tasks (`lib.view`); on a
  stripped hello-world-sized Go program that is 1 function task and 6 library tasks instead of
  some 2,200 function tasks. `maid bench` ignores claims about library code (from PR #31), and
  traits marked `"evidence": "code"` (ChaCha20, Base64/XOR) need a claim from a code task that
  cites an instruction, plus a claim in the same task showing data being worked on (a loop, an
  XOR, a decode): a constant in a string table or data dump alone no longer scores.
  Not done yet: knowledge-base and signature matches as library labels for C and C++ binaries.
- **Rule fixes from self-play.** Grading the rules' own claims on generated programs found two
  bugs. The interpreter rule numbered handlers by table index, but a switch whose lowest opcode is
  K is compiled with `sub eax, K` (or `dec`, `add -K`, `lea r, [rax-K]`) ahead of the bounds check,
  so every opcode was off by K; `vm.py` now reads that bias and `vm.handlers` labels the real
  opcodes. The XOR-loop rule took `xor r10, -2` (index arithmetic in clang's unrolled string
  reverse) for decoding; the XOR must now change the byte that is loaded and stored back. Rule
  claims on 180 generated builds: 0 graded false, from 10.

- **Payload decryption without running the sample.** Loaders keep their second stage encrypted
  in a resource, the overlay or a data blob, and their C2 addresses behind a decode loop.
  `payload.scan` (on by default) undoes the common encodings in Python: a repeating XOR key is
  read off the DOS header and stub every linker writes, so a key of up to 64 bytes costs one
  pass; a result counts only when the output is a file whose header checks out. RC4 has no
  constants, so its shape (a 256-entry table swapped in a loop) triggers RC4 tries with the key
  and data the function, or its callers' set-up, loads; passphrase keys are strings, so strings
  count there. For decoders no rule recognises, `decode.emulate` interprets the loop.
- **An interpreter, not Unicorn.** Unicorn is QEMU's C code fed the sample's bytes, which the
  memory-safety rule forbids, and it can call host hooks. emulate.py is Python over iced-x86's
  decoder: about forty integer instructions, flags, rep string moves and a few SSE moves and
  XORs; everything else, every system-reaching instruction (syscall, int, in/out, cpuid,
  rdtsc), any call into an import or through a pointer, and any address outside the file's
  sections and a fake stack stops the run with the reason. Reads through fs/gs give zero (the
  stack canary), writes through them stop. It is still the sample's logic driving maid's
  process, so it is a user-only action (`emulate-code`, per invocation), off by default, with
  instruction, write, call-depth and time caps. Runs start at a caller's argument set-up, so
  the decoder sees its real buffer, length and key; registers not set there are zero.
- **Go code in the interpreter (Lumma loader 4e73).** A Go function checks its stack on entry
  through the goroutine (g), found through thread-local storage (fs on 32-bit Windows, gs on
  32-bit Linux, r14 on x86-64). For a Go binary every fs/gs read gives the address of a fake g
  whose stack guard is the fake stack's floor, laid out so both TLS forms find it; nothing of the
  real runtime state exists. Go's allocator, memmove, memclr and the 386 x87 float helpers are
  computed in Python (GO_STUBS), into a capped bump heap; a call to a panic, the scheduler or a
  system call stops the run with the name. Other library code (duffcopy, makeslice) is followed
  as ordinary code. Added for it: rcr/rcl, SSE2 scalar doubles, a .bss tail for PE sections
  whose memory is larger than their file bytes, and a set-up start that skips stores through
  registers computed before it. On 4e73 the obfuscated, control-flow-flattened decoder
  (main.wrlmdlzuarpore) then runs from all 18 call sites: 11 imported names and decoy
  strings, and from main.main a 909,301-byte blob copied from .rdata that decodes to a PE
  file (79 million instructions, 47 s). That size needs speed: emufast.py compiles the common
  instructions once into Python closures (3.7 times as fast, checked against the plain
  interpreter on random code), and decode.emulate gives one run per call the long caps
  (300 million instructions, 300 s, 64 MiB written) when its set-up wrote 64 KiB or more and
  it stopped on the ordinary caps. A decoded executable is reported by sha256 and its
  headers; `maid payload --emulate` writes it, after asking for the user's code again.

- **Config extractors.** `config.extract` decodes three families' published layouts in Python:
  Lumma (base64 + 32-byte XOR key; from 2025 a ChaCha20 table of 0x80-byte slots, key then
  8-byte nonce, counter carried across slots: eSentire, Jan 2025; Elastic nightMARE, Oct 2025),
  AgentTesla v3 (`b ^ (i & 0xff) ^ 0xaa` over one string array, split by the accessor calls'
  offset and length: G. Orlando, 2022; only for .NET files), and Emotet (an XOR block before
  2022; per-C2 builder functions from 2022, which need emulation and so wait for `--emulate`:
  VMware, VMRay 2022). A decoded value is a fact about the data, the family a hypothesis, and the
  claims say so. Elastic calls Lumma's ChaCha20 "slightly customized"; maid uses the standard
  cipher, so a build that changed the cipher is missed rather than misread. The fixture
  (tests/fixtures/configs.c) holds made-up values in these layouts; no real sample of the three
  families has been run through the extractors yet. On python3, perl, git and libcrypto they find
  nothing.

- **Symbolic checks before the judge.** An outside critique made the point our numbers showed:
  the judge is the same small model, so it repeats the author's misreadings (a hex constant read
  as the wrong decimal, `lea [rcx+rcx*2]` as doubling, a print on both sides of a strcmp read as
  an else branch). `symex.py` executes one function symbolically in Python and `claimcheck.py`
  checks ten fixed claim shapes against it; refuted claims are struck with counter-evidence, and
  claims every part of which held skip the judge. Pure Python, no z3 or angr (C++); the PR 35
  emulator was not reused because it computes concrete values from one starting state, and these
  checks need every input left open. Equality is tested by sampling inputs, so a refutation has a
  witness and agreement is reported as "held", not "proved equal". On the three hand-graded banks
  it refuted 18 of 95 false claims and 0 of 198 true ones; on claims written from 40 generated
  builds it refuted 0 of 338 true ones ([SYMBOLIC.md](SYMBOLIC.md)). On by default: it reads only
  shapes it can decide, and a check that fails to run leaves the claim alone.

## Sandbox build (2026-12-09)

The sandbox design was critiqued before building (docs/SANDBOX.md, "Critique before building")
and its software built in three stages: maid's gate, transfer and hostile-bundle ingest; the
host's independent receiver, pre-flight, firewall, Firecracker jail, tripwires and packer; and
benign drill programs. Main changes from the design: diode OUT is received on an IP-less NIC as
raw Ethernet; live samples need a switch on both machines; drills and samples are separate kinds;
D3 matches run wording only, so static "calls" claims are unaffected; a guest probing the host
ends the run (K1) instead of burning the host. No VM has been booted and no sample run.

- **P1, measured.** The VRAM plan sized the KV cache from the file size (64 KiB a token for a
  9B), right for a model whose every layer is attention. Qwen3.5 is hybrid: the 9B needs
  32 KiB a token, and llama.cpp keeps its 0.5 GiB input embedding table in RAM. The plan
  estimated 6.7 GiB and refused the 9B beside a desktop using 1.3 GiB of the 8 GiB card; it
  then ran in 5.4 GiB. `maid serve` now reads the GGUF header (metadata and tensor table only)
  for the attention layout and the tensor sizes, and falls back to the file-size estimate when
  the header cannot be read: 5.7 GiB for the 9B, 3.5 GiB for the 4B (3.2 measured).

- **Coverage is not understanding (outside critique, 2026-12-08).** A reviewer pointed out that
  "every executable byte accounted for" says nothing about whether each behaviour is understood,
  that a real citation can carry a wrong reading, and that a static call graph cannot be complete.
  Three changes. (1) Every function, region and data object gets one status (status.py):
  unresolved (nothing passed review), accounted for (rules' structural facts only), interpreted
  (a model reading passed review) or verified (every kept interpretive claim also passed a
  deterministic check, `claim["check"]["result"] == "proved"`, the field agreed with the symbolic
  checker's thread). The report's status line no longer says "fully dissected"; it says coverage
  is complete and how many functions were interpreted and verified, and the coverage table says
  "passed review" where it said "verified". (2) callgraph.py classifies every call site, and every
  jump that leaves its function or has a computed target, as resolved, candidates (vtable slots,
  function-pointer tables, including a table loaded into a register just before the call) or
  unresolved (register, memory, or `dynamic api` in a function that calls GetProcAddress, dlsym
  or a similar resolver). The report lists candidate and unresolved sites under their function and
  counts them; README now says "direct-call graph" for the edge-recall numbers. Rules-only runs
  grade every function "accounted for": the rules interpret nothing. (3) `--agents single` and
  `maid compare-agents` (docs/AGENTS.md) measure the second opinion and the parallel roles
  against one agent, with tokens, calls and seconds per purpose taken from the server's `usage`.
  The status is kept apart from unresolved edges on purpose: folding them in would grade most C++
  and malware functions unresolved and hide how much was read.

## Jump tables by evaluation (December 2026)

Switch tables are found by evaluating the path to each indirect jump symbolically, not by
matching instruction text, so clang, -O0, i386 PIC and computed goto are covered (528 of 528
jumps in the 40-build fixture, against 208). A table is `resolved` only when its size is proven
by a bounds check, a mask or the index's width. Otherwise it is a `candidate`: the CFG follows it,
and the call graph says it is not proven. Constants taken from before the path must be
addresses, and loads from writable data stay unknown, because a small number set earlier in
linear order, or a global's initial value, is often not the value on the real path. Tables whose
entries are other functions are tail calls (`kind = calls`), not switches, so their targets stay
functions. See docs/JUMPTABLES.md.

## MLX backend and reply schema checks (December 2026)

maid can serve its model with MLX on Apple Silicon (`maid serve MODEL_DIR --engine mlx`). mlx_lm's
own server was not used: it ignores `response_format` (ml-explore/mlx-lm issue 1007), as does
Ollama's MLX engine (ollama issue 17933), so a 4B would answer in free text. maidmlx is a small
OpenAI-compatible server in its own package and process (`python -m maidmlx`): mlx_lm loads the
model, and llguidance (Rust) masks every token the JSON schema does not allow. It takes the mask as
bytes (`compute_bitmask`), never a raw pointer. maid never imports MLX; the extra `maid[mlx]`
installs it on Apple Silicon only. The memory plan is llama-server's on a Mac (weights from the
safetensors, KV cache from config.json counting only full-attention layers), and the cap is also
passed to MLX as its memory limit. One slot, loopback only, main thread only (MLX streams belong
to the thread that made them).

Every reply is now also checked against its schema in maid (schemacheck.py, pure Python, only the
keywords maid uses; an unknown keyword raises so a schema is never half-checked). A reply that
breaks it is a ModelError, like one that does not parse. On macOS the memory cap reads top's MEM
(physical footprint) as well as the resident size, because Metal buffers need not be resident
pages, and `maid serve` counts MLX servers as models in memory.

Tested without a Mac: the HTTP side through maid's own client, the memory plan, and the token mask
with the real llguidance and a small trained tokenizer on random logits (every finished reply
passes maid's action schema). Loading a real model is one test, run with MAID_MLX_MODEL set.

The reference PC's card is an RX 7600 (gfx1102, 8 GiB, as check_env.py reports it), not an
RX 7600 XT (a 16 GB card); the docs said XT and now say RX 7600.

## Accuracy: measure the gate before adding to it (2026-12-09)

Two graded full runs on main 2fccb41 (4B: 39/45 kept claims true, 70/100 raw; 9B: 64/68 and
89/100) and a look at the four 4B banks together changed what the accuracy work should assume.
The judge's verdict ranks true above false with AUROC 0.65, about what the claim's word count
gives (0.62); a struck claim is true half the time; the gate discards 44% of the 4B's true claims.
The samples a combo run yields (45 to 70 kept claims) cannot separate rates 5 points apart, so
earlier rows of the accuracy log differ by noise.

Decisions: every rate is reported with an interval that resamples functions (accstats.py); a
gate change is judged by the paired comparison on replayed claims; a new signal must beat AUROC
0.70 on a split by function or program before it goes into review; numbers for "a program maid
has not seen" come from bench/heldout, which is kept out of tests and tuning. Not done: no change
to the judge, validator or prompts was made on the strength of these numbers, because the same
numbers say a run on combo could not confirm it. Details in docs/ACCURACY.md.
## Second review fixes (December 2026)

An independent review at 2fccb41 (item IDs below are its own) found places where maid's gate
failed open or its recovery did not recover. Each fix has the review's probe as a test in
tests/test_fable_review.py.

- **A2, the judge fails closed.** A judge reply that cannot be read (HTTP 4xx, prose, a cut-off
  reply, a schema break) used to keep every claim as if judged. Now the judge is asked once more
  with half the evidence, then the claim is kept marked `unjudged` with the error as its reason.
  An unjudged claim does not count toward "interpreted" (status.py), the report marks it and
  counts unjudged claims in its header. Handing the review back like an outage was rejected: an
  overflowing prompt overflows again, so the task would never finish. The judge's evidence is
  sized from the server's context (/props n_ctx, 2 characters a token for disassembly) instead of
  a fixed 16,000 characters, which could overflow an 8K context. With `--judge-votes`, a dispute
  plus a non-answer used to count as support; now it is a dispute.
- **Review marks reach the report.** The symbolic checker's `proved` and the unjudged mark are
  set during review, after the claim was posted, and the report read only the posted claim, so a
  real run could never grade a function "verified" (the test injected the mark by hand). The
  approved review now carries `marks` per claim text, and the report merges them.
- **A5, sleep units.** "Sleeps for 5 seconds" was proved for `usleep(5)`: any unit other than ms or
  minutes also accepted the bare argument. Now a claim that names a unit is converted with the
  callee's unit (sleep seconds, usleep microseconds, Sleep/SleepEx milliseconds) and compared
  exactly; only a claim with no unit may mean the bare argument.
- **R1, a review that raises.** It used to wait for its lease and be retried for ever. Now it is
  given back at once, and after two failures on one attempt the task is Blocked with the error as
  the reason, which the report shows next to the blocked task.
- **R2, dead workers.** A database error while claiming ended the worker thread unnoticed. The
  claim is now inside the loop's error handling, with backoff; after five failures in a row the
  worker stops and says why. The coordinator restarts a dead worker thread twice; when a role has
  open work and no live worker left, the run ends `stalled` with the reason (meta `stall_reason`,
  the report's status line and the CLI's last lines).
- **R3, a model that never answered.** `maid run` asks the endpoint once before seeding and stops
  with an error when it does not answer (`--skip-model-check` starts anyway and waits as before).
  The report header and the final lines say how many tasks were done without the model and how
  many reviews ran without the judge.
- **R4, the rules' own claims.** On a stripped static C++ program (4,694 functions) a rules-only run
  stalled with 42 functions Blocked: the validator rules added for the model rejected 255 of the
  rules' own claims. "Makes no direct calls" ignored direct calls with no name (ifunc PLT slots,
  `call 0`), which rule 7 rightly sees; the rules now say "calls code at 0x..." for those and
  claim no calls only when there are none. The PEB read (fs:[0x30], gs:[0x60]) is reported only in
  PE and COFF files: glibc keeps its pointer guard at fs:[0x30]. A string too short or blank to
  identify its line is cited by its line alone. A function the rules can only place (layout facts)
  now passes as "accounted for"; the "needs a behaviour claim" rule applies when the model wrote a
  claim. A rule claim the validator rejects is dropped and counted in the report header as a bug
  in the rules. The same run now ends `complete` in 537 s with 0 rule claims rejected. A static
  C++ and a Rust program run in tests/test_fable_review.py with MAID_SLOW=1 (minutes each).
- **A3, rule 8 grounds.** A role is grounded only on cited lines: the line each quote is on, the
  lines whose address the claim names, and the four lines after each (a named branch target is
  where the work starts). Matches, verified notes, proven facts and decoded configs count whole.
  Cipher words need a signature or xor/rotate work with distinct operands (`xor eax, eax` only
  zeroes) in code with a backward jump. Rule 8 also covers identity claims, and five capability
  families: keylogging, screen capture, persistence, injection into a process ("command
  injection", a vulnerability class, is not one) and credential theft. Rule 4c grounds decimal
  numbers that are values in the code ("returns 7", "loops 4096 times", "a threshold of 10",
  "sleeps 600 seconds"): the number must be in the cited evidence, in decimal or hex, in the
  callee's time unit, as a loop bound (n - 1) or element bytes, or as a shift (33 is shl 5 plus
  an add). Counts the rules make ("holds 19 instructions") are not values and are not checked.
  The review's probes are all rejected. Validator replay, recorded judge, on the three graded
  banks: true claims struck 24/60, 29/71, 17/64 (before: 24, 29, 16); false claims struck 32/40,
  25/29, 20/29 (before: 31, 25, 20); kept truth 36/44, 42/46, 47/56 (before: 36/45, 42/46, 48/57).
- **A4, identity.** Two views of the same bytes (a function's disassembly and its CFG) counted as
  two code records. An identity now needs a signature or knowledge-base match, or a cited verified
  identity note; otherwise it is a hypothesis.
- **T1 to T5, U3, hygiene.** The suite is green on Ubuntu 24.04 with gcc 13 and clang 18 as well as
  on Arch: the RELR test accepts `__printf_chk` (Ubuntu's gcc fortifies by default), and the critic
  test picks its claim word by task, not by address parity (clang aligns every function to 16).
  `build/` is no longer tracked. docs/REVIEW.md (the first review, PR 2, never merged) is landed so
  its 41 references resolve, and the second review is docs/REVIEW-2.md. The memory-safety test now
  reads maid, maidhost and maidmlx and catches os.fork, os.exec*, os.posix_spawn*, os.spawn*,
  os.popen, pty and multiprocessing as well as subprocess; only serve.py, procs.py and
  maidhost/launch.py start processes, none through a shell. The fuzz tests keep their fixed seed in
  CI; MAID_FUZZ_SEED=random draws and prints one (a nightly CI job). `maid run /missing` prints one
  line, and commands that read a run (board, thread, evidence, report, story, feedback, payload,
  judgebench) refuse a missing database instead of creating an empty one. README's extras and
  accuracy numbers now match pyproject.toml and the regraded log.
- **A1, the parts that are code.** `maid accuracy score` prints a 95% Wilson interval beside each
  rate (the baseline's 37/52 is 58 to 82%, so most earlier differences between runs are within
  noise), and a per-function measure: the share of tasks whose kept claims are all true (22 of 35
  on the baseline bank). New log rows carry the interval. The rest of A1 (a graded full run at
  HEAD, a held-out bench with a second grader, grading a sample of rule hypotheses, running
  `compare-agents`) needs the GPU and a grader, and is for the PC.
- **C1, how much of a function the model saw.** Each model step records which of the function's
  instruction lines were in its prompt; the worker posts the share (seen, total) for the attempt.
  A function whose share is under 80% is graded "partly interpreted", a fifth grade between
  interpreted and accounted for, and the report lists each such function with its share and
  marks the share on its heading. Splitting long functions into chunk tasks is the fuller fix and
  is separate work.
- **U1, MCP report paging.** `maid_report` and `maid_story` take `section` and `page`. A report
  longer than one page (50,000 characters) comes first as its opening, its summary sections and a
  table of every section with its size, then any section by name, page by page; a test walks every
  section of a run and gets every byte back. Any other text result over the limit now ends with a
  note saying how much was cut.
- **U2, a summary page.** The report opens with a Summary: capabilities from the imports (the
  rules' cited "which suggests" claims), anti-analysis findings, the model's main readings (the
  rollup first, then high confidence), and what was not read. The enumerations (imports, strings,
  regions, data) move to report-<kind>.md, linked from report.md; MCP and report.json keep
  everything. report-model.md lists the model's claims alone, kept and struck.
- **A key-material claim names a cipher only when it cites one.** The rules said "next to the
  cipher constants it uses" while citing only the load and the bytes; with rule 8 on cited lines
  that was rejected (26 times on the static C++ program, 8 on /bin/ls). It now cites the signature
  line, and when the candidates were gathered for an RC4-like loop shape, which no record states,
  it says "key material candidate" without the cipher word.
## Blind role questions, a calibrated keep threshold, reasoning before JSON (December 2026)

Ideas 1, 3 and 5 of the second accuracy research pass, approved by Heather. Details and numbers in
docs/CALIBRATION.md.

- **Blind questions are answered by tools, not the model.** Every role in rule 8's list can be
  settled from imports, a few instructions and signature matches over the call reach, so no extra
  model call was needed and the answers are deterministic. Only "no" strikes a claim, and only
  over a closed reach (no indirect call, raw syscall, run-time import lookup or unfollowed depth).
  On the banks: 8 contradicted, all false. On by default. A model-answered fallback for roles the
  tools cannot settle is left for the fixed role list work, which may add such roles.
- **The blind module keeps its own role vocabulary** instead of importing rule 8's patterns, so the
  validator's list can change (the purpose-claims thread is fixing the role list) without silently
  changing what the questions ask.
- **Two keep modes.** The goal was "kept claims at least 90% true at stated confidence" (claims
  mode: a binomial bound with Bonferroni over a fixed 10-point grid, chosen over fixed-sequence
  testing because the top of a fixed grid is often empty and stops the sequence). The banks cannot
  certify it yet. Functions mode is Mohri and Hashimoto's own procedure with a function as the
  output, valid with 15 to 31 calibration functions, and treats functions as the exchangeable unit,
  which the clustering of mistakes by function calls for. Both are in; the shipped file uses
  functions mode at 80%.
- **The score decides, including over a judge dispute.** The calibration measured the score with
  the judge's verdict as one input, so review keeps any claim whose score passes, even one the judge
  disputed; with today's weights a disputed claim never does. Claims under the threshold are held
  back, not refuted, and do not enter the refuted ledger.
- **Calibration is off by default** and reports "could not be certified" rather than a number when
  the data does not support the target. The guarantee is stated with its population (claims like
  the calibration ones) in the report.
- **Splits are by function after deduplicating claim texts**, as the accuracy-measurement thread
  asked, so a function's claims never sit in both the calibration and the test share.
- **Reason first is two calls, not thinking mode.** Turning on Qwen's thinking under a grammar
  makes the server constrain or strip the thinking depending on build; a plain-text first call
  and a schema-bound conversion work the same on llama-server and maidmlx. Off by default until a
  GPU run and graded sample measure it. Measured 2026-12-10 (one run per arm): kept truth unchanged
  (48/55 vs 57/64), 1.3x slower, so it stays off. Claims as written were truer (87% vs 70%, p = 0.004),
  but the judge struck them at random; a second seed pair is owed before the idea is dropped.
- **Fixed on the way:** review overwrote symbolic-check refutations with the judge's disputes when
  both ran (`disputed = [...]` after `disputed += refuted`), so a refuted claim could drop out of the
  thread's disputed list. Review now appends.

### U4: toolchain library code outside Go

A stripped Rust program of a few functions had 573 function tasks, nearly all `std`; a static
C++ one 4,694. `libcode.py` finds such code and the coordinator groups it into rules-only
`library` tasks, as `golib.py` does for Go. Five reasons, recorded per function in the run's
meta (`library`) and on each `lib.view` line, so a claim about the group cites why:

- name: a symbol of Rust std/core/alloc and their vendored crates (legacy and v0 mangling),
  libstdc++ (`_ZNSt`, `__cxa_`), glibc internals, or C runtime start-up;
- kb: a match against a library pack (`maid kb pack`), both views at 0.75, or for a function
  with no profile, the code view at 0.9 against an entry with no profile either. Such entries
  are never accepted as an identity (lookup still needs both views);
- path: the function cites Rust standard-library source paths (directly or through a panic
  Location record) and no other source file;
- callers: the largest set whose every referrer (direct call, address taken in code, or a data
  table that code refers to) is library code or in the set. The entry point's taking of `main`'s
  address, an export, or any reference the program's own code makes keeps a function out;
- between: nothing refers to it and library code lies on both sides (a static link copies whole
  objects).

A function holding decode-like work (non-zeroing xor, rotates, syscall, cpuid, rdtsc, AES/SHA
instructions) is never grouped by callers, path or between. Grouping needs at least 16 functions.

Packs are built, not shipped: `kbpack.py` compiles maid's own drivers (`packs/pack.rs`,
`pack.cpp`, `pack.c`) with the local toolchain through `procs.compile_pack` (compilers only, an
argv list, no shell) and keeps the library's functions, not the driver's. Library code differs
between toolchain versions, so a pack matches that toolchain's builds best. The KB's profile view
now leaves out constants that are addresses inside the binary (at 0x100000 or above): in a
non-PIE build they are layout, and they kept libstdc++ functions from matching between builds.

Measured here (rustc 1.97, g++ 13.3): Rust probe 573 functions to 38 function tasks and 22
library tasks; a static C++ program 4,694 to 103 function tasks and 55 library tasks, its
rules-only run 661 s to 38 s; in every probe none of the program's own functions was grouped
at -O2. One known miss at -O0: a Rust closure the program passes to an iterator adapter is
called only from monomorphised std code and is grouped (`u4main0`).

The entry function's references never vouch for a function: i386 PIE start-up code pushes
`main`'s address from a GOT slot only `_start` reads, and the callers rule first counted that
as a library referrer and grouped `main` with all it calls (the `-m32` shapes test caught it).

### C1: long functions read in parts

With a model, a function of more than 160 instructions becomes `chunk` tasks of at most 128
(two disassembly pages), cut at basic-block starts (`chunks.py`), at most 24 parts. Each part is
read whole (its share shown is 100%) and makes its own cited claims. The function's task waits
for its parts and is explained from their verified notes (as a module from its members), plus
its callers, signatures and CFG; the rules carry the parts' calls up ("sub_x calls ..."). Its
share shown is the parts' (`report.collect`). A part that is blocked is listed as missing and
the function still runs; if every part is blocked, it reads its own listing as before. Rules-only
runs are not chunked: the rules read every instruction whatever the length.

`bench/checks/checks.sh` repeats these measurements on another machine without a person or a
Claude session: the test suite (gcc and clang), library packs, rules-only runs of the Rust and
static C++ probes, and, when a model server answers, model runs of a long-function probe, the
Rust probe and /bin/ls. It is resumable and writes one line per step to `summary.txt`.

### Default model: Qwen3.5-9B (9 December 2026)

Heather approved making the 9B the default. On the PC's graded runs its raw claims were true
about 19 points more often than the 4B's, for a run of about 25 minutes instead of 15.

- `llm.DEFAULT_MODEL = "qwen3.5-9b"`: the default of `--model-name` (run, eval, diff and the other
  model commands, still overridden by `$MAID_MODEL`), of the MCP server's model and judge names,
  of `OpenAICompatModel`, and of `maidmlx --model-name`. Tutorial, README, USAGE and MODELS.md
  show the 9B; the 4B stays documented as the option for speed and low memory (a 16 GB MacBook,
  a CPU judge or fallback beside the 9B, a quick first pass).
- Fit on the 8 GB RX 7600: `maid serve` keeps its 16K default context. The 9B Q4_K_M measured
  5.4 GiB on that card at 16K (5.7 estimated from the GGUF header), which leaves room for a
  desktop using up to about 1.3 GiB; `tests/test_default_model.py` checks the plan at the
  default context. A busier desktop makes `maid serve` refuse with a VRAM reason rather than
  start a server that spills; then close apps, pass `--ctx 8192`, or use the 4B.
- Not changed: the judge still defaults to the author's model, and the graded banks and
  ACCURACY.md rows keep the model they were measured with.

## Purpose claims: a role list, voting, pseudo-C (December 2026)

Heather approved three of the coordinator's ideas for purpose claims, now the largest group of
false claims a reader is left with: a fixed list of roles, self-consistency voting, and decompiled
C for the writer. The thread "Implement Fable review fixes" owns the review's A3/A4 items in
validator.py at the same time; the role list lives in its own module so the two meet in one line.

1. **Roles are a closed list (purpose.py).** Rule 8 used six role families, searched the whole
   cited record for a ground (so `xor eax, eax` anywhere made "decrypts" pass) and skipped identity
   claims. Now 27 roles, each with the evidence it needs, which the claim must show on a line it
   quotes, in the cited code of the function the role is about, or in a verified record (signature,
   proven fact, verified note). "The function the role is about" is the claim's first-named
   function or the last one named before the role word, a heuristic that reads "sub_A calls sub_B,
   which launches a command" as about sub_B, and accepts either. Cipher, hash and parser roles need
   a loop unless a signature names the algorithm. A purpose phrase ("acts as a X mechanism") whose
   words name no listed role, and words of intent (defensive programming, malicious, ransomware),
   are refused, so the writer cannot describe its way around the list. Rule 8 applies to every kind
   but `data`. The prompt shows the same list, built from the same table, so they cannot disagree.
   Rejected: a `role` enum field in the claim schema. It would make the 4B pick a role for claims
   that have none, and the text would still need checking.
2. **Names are not roles.** The first version read `runtime.parsedebugvars` as a parser role and
   `internal/godebug.lookup` as a lookup, and rejected about 180 of the rules' own claims on the test suite's Go programs; the junk
   rule's "stalls analysis" read as a timing role. Role words inside backticked names, identifiers
   (with `_`, `.`, `@`, digits or camelCase) and quoted strings are now blanked first. Every
   validator rule is run against the rules' own claims before it lands (the review's R4): rules-only
   runs on 20 fixture builds, `ls`, `sort`, `base64` and the suite's Go, PE and Mach-O programs
   reject no rule claim that main did not.
3. **Voting is on the writer, opt-in, and only for interpretive claims (vote.py).** N - 1 extra
   samples at temperature 0.7 and seed + 1000k (the default 0.2 is too narrow for a vote to see a
   guess change). Claims match when they give code the same roles about the same functions, or
   share most words and every number and name. A failed sample counts as an empty batch, so a flaky
   server makes the vote stricter. Data and relation claims are checked by code already; voting
   them would multiply cost for nothing. The kept wording is the earliest sample's. Default 1 until
   a graded run shows the gain, as with `--judge-votes`.
4. **maid still starts no Ghidra (decision 19).** `integrations/ghidra/maid_decompile.py` is a
   standalone wrapper the user runs: it finds analyzeHeadless, runs the existing export in a
   throwaway project with a timeout, checks the export, and exits 2 (no Ghidra or Java) or 3 (Ghidra
   failed) with nothing written. That is the wrapper exit-code check decision 55 left open. Inside
   maid, a function's pseudo-C is gathered first and pinned ahead of its disassembly, capped at
   5,000 characters so a long function keeps room for the lines claims cite; the prompt says the C
   is for reading and the disassembly for citing, and rule 5d is unchanged. Interpreters still get
   no pseudo-C (decision 55). Tested with Ghidra 11.0.3 on OpenJDK 21.
5. **The role list replaces the review's rule 8 (A3).** After the rebase both existed; the review's
   version grounded roles on the cited lines plus four after them, mine on the cited code of the
   role's own function plus a loop. Replayed on the five graded banks with every other gate on,
   mine keeps 228/254 true (89.8%) against 226/256 (88.3%): 4 fewer false claims kept, 2 fewer true
   claims struck. Its grounds (the capability families' APIs and artefacts, the extra keyboard,
   screen, persistence, injection and credential words) moved into purpose.py and the old table,
   `_grounds`, `_ground_lines` and `_loops` were deleted. Rule 4c (decimal values) and A4 (identity
   on two views of one function) stay in validator.py, untouched. A4's test claim changed from "the
   CRC32 checksum routine" to a name with no role, since rule 8 now asks a checksum role for a hash
   ground.
6. **Measured so far: the gate only, in-sample.** ACCURACY.md, iteration 6. The two 2026-12-09
   size-run banks were a held-out check until the first version failed it (9 more true claims
   struck on the 9B bank, nothing caught); I fixed those cases, so every bank is now in-sample.
   Vote agreement could not go through `maid accuracy signals` (the AUROC 0.70 bar for a review
   signal): no graded run has votes yet. Voting stays a writer-side filter, off by default, and is
   not a review signal; the A/B below gives the first agreement data.
   `bench/selfplay/selfplay.py` takes `--runs NAME` (one folder per arm of an A/B run) and
   `run --decompile`, and `grade` prints a "role claims" line, for the held-out measurement below.

7. **Result of the held-out A/B (2026-12-10): keep the role list, leave voting and pseudo-C off.**
   Kept claims true: pre 83%, role list 92%, + votes 87%, + pseudo-C 87%, both 88% (ACCURACY.md,
   iteration 6). Only the role list helped; the other two cost more and did not. They stay as
   options for a larger model or a later graded run.

GPU runs planned (done 2026-12-10 except the hand-graded combo run):

- **Held-out A/B on self-play programs.** `selfplay.py gen --out ~/sp-purpose --n 15 --builds 1
  --start 500` (seeds the fine-tune corpus did not use), then `run ~/sp-purpose --runs ARM -- --model
  openai --endpoint ...` for five arms: `pre` (main before this branch), `roles` (this branch),
  `votes3` (`--author-votes 3`), `decomp` (`run --decompile`, needs Ghidra and a JDK 17+ on the PC),
  `both`. Then `grade ~/sp-purpose --runs ARM` for each and compare the "role claims" line and the
  kept truth rate. About 15 builds x 3 min per arm, the vote arms about 2 to 3 times that.
- **One hand-graded run on combo** at this branch's head with `--author-votes 3 --decompiled`, a
  100-claim sheet graded as before, so the log has a full-run row after iteration 2.

## Hosted providers: Claude and OpenAI beside the local models (December 2026)

Heather asked for a setting to use Claude or OpenAI as the model. Local small models stay the
default (the project's premise); hosted ones are opt-in, and also give the paper a frontier-model
baseline on the same evidence and checks.

1. **One flag, `--provider local|anthropic|openai`, plus `--judge-provider` and `--synth-provider`.**
   A hosted provider fills in `--model openai`, its endpoint and its default model, so `maid run X
   --provider anthropic` is the whole command. The judge's provider is separate, so a local 9B can
   write and Claude judge, or the reverse. Without `--judge-provider`, a judge named by
   `--judge-endpoint` is local and one named only by `--judge-model-name` runs on the author's
   provider. `$MAID_PROVIDER`, `$MAID_JUDGE_PROVIDER` and `$MAID_EFFORT` set defaults.
2. **Official SDKs as optional extras, imported only when chosen** (`maid[claude]`, `maid[openai]`).
   Plain HTTP would have kept the dependency list shorter, but the SDKs carry each provider's retry
   policy (Retry-After, 529 overload), credential lookup (`ant auth login` profiles) and API
   changes. The core install still needs neither; the memory-safety rule covers core dependencies
   and the SDKs' native parts (pydantic-core, jiter) are Rust.
3. **Current flagship defaults: claude-opus-5-5 and gpt-6.2-astra** (checked 2026-12-10). OpenAI
   goes through the Responses API with `store: false`.
4. **Same guarantees.** Structured outputs on both providers, then schemacheck on every reply as
   for local servers. Providers do not enforce `maxLength`, `maxItems`, `pattern` or numeric bounds,
   so `hosted.adapt_schema` removes them from the request and states them in the description;
   schemacheck still enforces them, so nothing is loosened, a violation is a bad reply. OpenAI
   strict mode needs every property required: optional ones become nullable and nulls are dropped
   before the check. A root that is not an object (tool call or claims) is wrapped and unwrapped.
5. **Failures map onto what maid already does.** 408/409/429/5xx/529, connection errors and
   401/402/403 become ModelUnavailable after the SDK's own retries (4): the task is given back,
   `--fallback-endpoint` (a local model) answers, `--model-wait` bounds the wait. A key or model
   problem is caught before the run by `reachable()` (one `models.retrieve` call). A 400 or a
   refusal is a bad reply (ModelError). For Claude models that take it, the server-side refusal
   fallback is on; usage counts refusals and fallback answers so a baseline says who answered.
6. **No temperature or seed.** Claude Opus 5.5 rejects sampling parameters and cannot turn thinking
   off; `--effort` (default medium) sets how much it thinks, and thinking gets 16,000 tokens of
   room above maid's own caps. Hosted runs are not repeatable bit for bit; `--reason-first` is
   skipped (the model reasons first anyway).
7. **Data leaves the machine, so it asks.** Every hosted endpoint goes through the existing
   `remote-endpoint` grant, after a printed warning naming the provider. The MCP server never
   prompts, so it needs a grant made beforehand. Keys come from the environment only and never
   reach records, usage, the pin or the report (a test checks this). `--procs` stays local-only.
8. **Cost accounting.** Usage per purpose now also keeps cached tokens, refusals, fallbacks and
   an estimated cost from `hosted.PRICES` (list prices on 2026-12-10); the report has a "Hosted
   model use" line. Unknown models are counted in tokens.

Not done: no live call was made (no keys in this environment); the request shapes are checked
against the installed SDKs (anthropic 2.19, openai 3.66) over an in-memory transport. A first real
run should be small (one function, `--provider anthropic`) to confirm the schema adaptation is
accepted by both APIs before a whole-binary baseline.

## Sign-in and the frontier comparison command (December 2026)

1. **Keys in one owner-only file; the environment wins.** `maid login` saves an API key to
   `~/.config/maid/credentials.json` (folder 0700, file 0600, atomic write, a lock for writers);
   a file others can read is refused. Never in the repository, a run folder, a log or a report.
2. **Sign-in only where the provider allows it.** Anthropic: a Claude Console sign-in through its own
   `ant auth login`, which the user runs (maid starts no other program and never sees the token); Claude subscription sign-in is not built, because
   Anthropic's terms bar third-party tools from it (February 2026). OpenAI: Sign in with ChatGPT,
   which OpenAI documents for open-source apps that run locally
   (developers.openai.com/siwc/token-sharing-open-source, preview).
3. **The ChatGPT flow as documented.** Loopback callback on 127.0.0.1 (never localhost) started
   before the browser; PKCE S256, fresh state and nonce; first sign-in registers with
   `dynamic_agent_client` and keeps the issued client id; a persistent opaque host id (urn:uuid).
   The ID token is verified against OpenAI's published keys (issuer, audience, expiry, nonce) and the
   grant must include `chatgpt.tokens.use.direct`, or nothing is saved. Tokens are renewed two
   minutes before expiry under the file lock, the record is re-read under it, and the rotated
   refresh token is saved every time. Logout revokes at OpenAI and keeps the host id.
4. **Requests in that flow** are streamed, unstored, without `max_output_tokens`, and an API key
   wins when both exist. OpenAI's docs do not say whether `text.format` (strict JSON schema) works
   there; if the flow answers 400 naming it, maid asks for JSON in words for the rest of the run
   and schemacheck still rejects any reply that breaks the schema. Plan usage is counted as
   `plan_calls`, with no dollar cost; a plan limit (`subscription_sharing_usage_*`) is an outage,
   not a bad reply.
5. **`maid frontier` runs only maid's own test programs** (the four held-out programs and combo); it
   takes no file argument, so a sample cannot reach a hosted API through it. Arms: local, claude,
   gpt, local+claude, local+gpt (the last two are the big-model pass over the 9B's claims).
6. **It asks before spending.** The estimate is scaled from a measured run (combo, 9B, multi-agent:
   7,650 prompt and 1,069 completion tokens per function, 3.1 calls per function) plus thinking
   tokens by effort, which are a guess; shown as a 2x range. A typed `yes`, or `--yes-spend-up-to`
   that is at least the high estimate; hosted runs stop once spending passes `--max-usd` (default
   the high estimate). The usual remote-endpoint and big-model-pass confirmations apply, once per
   process.

Not done: no sign-in or hosted call was made (no account or key here); OpenAI's endpoints, the
callback and the ID token check are tested against fakes and a locally signed token. The first real
`maid login openai --chatgpt` confirms the flow; the first `maid frontier --programs combo` run
confirms the estimate against real usage.

## Fine-tuning the 9B on real programs (2026-12-10)

maid's default is now the 9B, so the fine-tune targets it. On the 8 GB RX 7600, which also drives
the desktop (about 1.1 GB), the old train.py could not load it: the 9B's input embedding and its
separate output layer are 2 GB each in bf16 and the vision tower 0.8 GB, next to 3.6 GB of NF4
layers. train.py now keeps the embedding on the CPU, drops the vision tower, quantizes the output
layer, keeps each checkpointed layer input in pinned RAM (its own checkpoint, same gradients as
plain backpropagation, tested) and computes the loss in chunks: about 5.3 to 5.8 GB at 7K tokens by
arithmetic. The dry run measures it on the card at a ladder of lengths before any long run. The
export merges shard by shard (5 GB of RAM instead of 19 GB), bit-identical to PEFT's merge.

More data comes from real programs (docs/CORPUS.md): 18 open-source projects and six leaked-source
malware families, built across compilers and options, with answer keys derived from their debug
builds. A derived key cannot rule out what it cannot see, so the grader got three spec fields
(`decidable_roles`, `opaque_guard`, `algos_complete`) that narrow what it marks false; self-play
specs leave them out and grade as before. Checked on the hand-graded combo banks: 89% agreement
against 90% for the hand-written key, on fewer decided claims. Splits are by project or family;
picol, tinyxml2, microsocks and one malware family are always held out, and MalwareBazaar samples (kept
zipped, read in memory) are a test set only.

Measured on the PC since (December 10): the 6 GB per-job cap holds at every step. Export runs in
under 1 GiB (row-chunked GGUF conversion, llama-quantize in slabs; byte-identical files). Loading
leaked RAM until every CPU-to-GPU copy went through pinned memory: on this ROCm stack a copy from
ordinary memory kept the source's pages (anonymous peak 2.85 GiB after the fix). The card is the
limit: 2,048 tokens per example fit, at about 10 s per step. Held-out programs (bench/heldout,
diverse, stem; KiCad, Eigen, ERFA, ngspice) are refused by binary, source and project name.
Training takes any Hugging Face causal LM (`retrain.sh`), and resumes after a crash.

## Third review fixes (11 December 2026)

A review at 93299d1 (docs/REVIEW-3.md, item IDs F1 to F12) looked for places where a deterministic
check gives a wrong verdict, since those are trusted over the judge. Each fix has a test in
tests/test_audit3.py that fails at 93299d1.

- **F1, an opaque predicate is pruned only with a proof.** `Executor.never` pruned a branch when no
  sampled input satisfied it. `(a >> 8) == 2` and `n + n/2 + 1 == 0` (in /usr/bin/sort) have
  witnesses the sampler does not draw, so real code was lost and a true "returns 1" was refuted with
  "every path returns 0". `symex.decide` now exhausts the low bits a condition depends on and
  `never` needs its answer. Rejected: a wider witness search (values built from the condition's
  shifts and constants). It fixed the known cases and left the rule "not found means absent" in
  place; it also cost 14 times the run time before caching. Rejected: keeping the sampled pruning
  and marking verdicts that rest on it. With the proof, every branch pruned on the tuning set and on
  the held-out obfuscated builds is still pruned, so nothing was left for a second class to cover.
  Lost: predicates the proof cannot settle (remainder by a number that is not a power of two, more
  than 14 input bits) keep both sides.
- **F2, one object per expression across threads.** Hash-consing looked up and inserted in two
  steps while two verifier threads share the table; the miss path now locks.
- **F3, F4, the symbolic checker abstains where its reading is not the claim's.** A 64-bit register
  named for a 32-bit operation gets no verdict (it was refuted, against the grading convention), and
  a statement inside a negated clause gets none ("never sleeps for 600 seconds" was proved by the
  `sleep(600)` it denies). Rejected: reading negations and inverting the verdict. "Does not sleep
  for 700 seconds" would then be proved by any other sleep, and "never" has more than one scope.
- **F5, F6, the validator.** A number counts as a shift product (33 as shl 5 plus an add) only for
  the amount of a cited shift instruction, not for any number in the record. An identity claim
  keeps its kind only when the cited records name the algorithm it names, and a signature scan with
  no match is not a signature.
- **F7, an attempt is posted whole, by its owner.** The posts of a finished attempt and its move to
  review are one transaction that starts with `Board.must_hold`; review's posts, ledger rows and
  verdict likewise. `db.tx` joins a transaction already open. Before, a worker whose lease had run
  out posted beside the new owner under the same attempt number (giveback, recover and a reaped
  lease under a live worker all hand the number back). Not done: the comments a worker posts while
  it works (claimed by, share shown) stay outside; they carry no claim.
- **F8, the judge's evidence is shared out, not cut at the end.** `judge_claims` asks the judge for
  its budget (`judge_chars`) and gives every cited record a share around its quotes.
- **F9, F12.** An extra judge vote uses a copy of the judge instead of moving the shared seed; 408
  and 429 are retried like a 5xx; `maid accuracy score --log` writes its row into the table; a
  cite's address counts toward "inside the function" only when its record confirms it.
- **F10, the suite on a clean install.** One fine-tune test needed numpy, which neither maid nor its
  dev extra installs, so the suite failed wherever numpy was absent (the CI image); it now skips.
  CI itself has not started a job since 10 December (an account billing message), so the two CI
  jobs were run by hand: Python 3.13 and 3.11 with gcc, and the clang job's files with clang.
- **Measured.** Replay on the five graded banks: 228/254 to 229/255 kept true (89.8% both), true
  claims struck 126 to 125, nothing else moves. The banks cannot show more: see docs/REVIEW-3.md.
- **Left as proposals** (they change what the writer sees or writes, so they need a graded run):
  judge disputes out of the refuted ledger, a repair turn for the single-instruction gate, the
  calling convention passed to the validator.

## Accuracy work after the third review (11 December 2026)

Heather asked for every recommendation of the third review to be built. What follows is split by
what could be measured here (no GPU) and what is built and waits for the PC.

**Measured here.**

- **Four more shapes in the symbolic checker** (docs/SYMBOLIC.md): which compare argument holds the
  caller's input ("comparing each against the input string in rsi"), whether a copy goes "into the
  same stack buffer" an earlier call filled, the range and the count of a switch's cases, and on
  which side of a constant a function returns a value. Each refutes only on a closed case: the
  swapped register only when the other argument is the input, the buffer only when both are fixed
  frame offsets, the range only for a table an argument indexes from 0, the threshold only when the
  return value follows the comparison on every sample. In-sample they strike 6 more false claims on
  the five banks and no true one (229/255 to 229/249 kept true, 89.8% to 92.0%; false kept 26 to
  20). They were written from those claims, so that number is not evidence they generalise. The
  out-of-sample check is `tests/fixtures/shapes.c`, written afterwards: on 6 builds (gcc and clang,
  -O0 to -O2) no true claim is refuted and no false one proved.
- **A gate bench by mutation** (`maid gatebench`, gatebench.py). One fact changed in each of the
  rules' true claims. On combo: address 365/365, callee 90/90, string 46/46, name 19/19, pairing
  4/4 caught, and count 0/7 until the case-count shape was added (7/7 with `--binary`). Its test,
  run over several seeds, then found a survivor: "goes to 0x1189, which calls sub_11e0" passed when
  sub_11e0 is called in another block of the cited record. Validator rule 6c now reads the block.
- **The rules' judgement claims, graded for the first time.** 46 claims on the four held-out
  programs built here (stubs, main, regions, hand-offs, capability and anti-analysis hypotheses,
  specialist notes): 41 true (89%, Wilson 77 to 95%). The 5 false ones are two rule faults, fixed
  (REVIEW-3 F18). Sheet: docs/paper/data/heldout-rules-graded.jsonl. The mechanical branch and call
  claims were not hand-graded; the mutation bench is their check. Looking at rule claims on
  bench/heldout does not spend it for model claims, which nothing here read; both faults were
  reproduced on a synthetic listing and a generic label before the fix.
- **Tests that found faults** (REVIEW-3, F13 to F17): symex against emulate.py on random code, a
  recorded run replayed through the pipeline (`--replay-dir`, replaymodel.py), the board under many
  workers, worker processes and SIGKILL at arbitrary moments, the checker on a Windows x64 fixture.

**Built, off or unmeasured until a graded run** (`bench/ab/ab.sh` runs the arms):

- **`--judge-abstain on|off`.** The abstaining judge was an environment variable; it is now a flag
  on every model command, carried to worker processes and written to the model pin, so the two arms
  of an A/B differ in one recorded setting. Default off, as before. Rejected: making it the default
  on the strength of the 53% figure. That figure says the current judge strikes badly, not that the
  abstaining one strikes well; the replay job on the PC is the measurement.
- **`--values on|off`** (values.py). A `values.view` record per function from symbolic execution:
  what each call receives and where it comes from, which stack buffers are written, what eax holds
  at return. Only values the executor knows are stated; an argument register is listed only when
  the code set it since the last call, because a leftover register is not an argument. Default off:
  it changes what the writer reads. Rejected: adding the facts as rule claims. A rule claim is kept
  as true, and "eax at return" is true only for the paths followed.
- **`--ledger-disputes on|off`.** Off keeps a judge dispute out of the refuted ledger (P1). Default
  on: the change needs the `ledger-off` arm.
- **The 4B as an abstaining judge for the 9B** needs no code: `--judge-endpoint` with
  `--judge-abstain on`, the `judge4b-abstain` arm.

**Not done.**

- **More held-out programs.** The review said the held-out bench was four programs. There are
  seventeen: bench/heldout (4), bench/diverse (10) and bench/stem (3). None is spent for model
  claims, so adding programs was the wrong fix; running the arms over all three sets is the right
  one, and the PE, Rust and Go builds need toolchains the PC has.
- **Held-out run databases in the repository.** They are on the PC. `ab.sh` records every run, so
  the next ones can be replayed.
- **A repair turn for the single-instruction gate and the calling convention in the validator**
  (P2, P3): both strike or keep model claims and want a graded sample.
- **Lint beyond undefined names.** CI gains a job for syntax errors and undefined names; six unused
  imports and variables in src are left.

## Size limits as settings, and the writer as its own judge (11 December 2026)

Heather asked what maid would need to run with a large open-weights model served in a data centre
instead of a 9B on an 8 GB card, then asked for the small-model limits to become settings, for the
checks to stay as they are, and for the fixes that came out of the question.

**The four limits.** Four constants existed because the default model has 16K tokens of context:
16,000 characters of evidence in a prompt (`agent.PROMPT_BUDGET_CHARS`), 4 claims the model may add
to a task after the rules (`worker._work`), 128 instructions in a part of a long function
(`chunks.PART`), and 16,000 characters of evidence in a judge call (`llm.JUDGE_EVIDENCE_CHARS`).
They are `limits.Limits` now: `--limits small|large` and one option each. The defaults are the old
values, and a default run stores the defaults, prints nothing new and builds the same prompts.

- **Where they live.** In the board's meta table, like `values` and the keep gate: worker threads
  and `--procs` processes read the same row through `Tools.limits`, so a part is never planned at
  one size and shown at another. The two that sit on the model object (the judge's evidence cap,
  the reply's token room) are set from the same resolved value. `maid worker` takes no limit
  options: it reads the board.
- **A part must be shown whole.** Review C1 was a function shown in part and graded as read. A
  longer part with the old prompt would bring that back, so `Limits.problem()` refuses a part the
  pinned share of the prompt cannot hold (about 125 characters of prompt an instruction: the
  defaults show 128 in 9,600) and says the prompt size it needs. A stored row that does not fit
  loads as the defaults.
- **Resume.** A resumed run keeps the stored limits unless the command names others, and the part
  size cannot change: the chunk tasks are already on the board.
- **Derived sizes.** A function is split past a part and a quarter (160 at the default, as before).
  The reply gets 512 tokens a claim and never less than the old 2,048. The pseudo-C's share of the
  prompt grows with the budget; a disassembly page stays 64 instructions.
- **The context check.** With limits other than the defaults, the run asks the server for its
  context and stops at the start when the prompt cannot fit. Before, an oversized prompt was an
  HTTP 400 on every task. The default path makes no new request.
- **`large` is arithmetic, not a measurement.** 768 instructions a part, the 96,000 characters that
  show it whole, and 8 claims (the per-step cap the schema already had). Nobody has graded a run
  at these sizes. More evidence in a prompt can lower accuracy as easily as raise it (the 9B's
  attention is the reason for the bottom-up notes), and 8 claims a task doubles what the judge
  reads. The arms to run are in the hand-off note for the PC session.
- **Not lifted.** The number of callee and member notes a task gathers (`roles.MODULE_NOTES`,
  `ROLLUP_NOTES`), the cites a claim (4), the steps a task (6), and the 4,000 characters of any one
  record. They are not context limits in the same way, and each changes what the writer sees.

**The checks are unchanged.** The validator, the symbolic checker, the blind questions and the
citation rule do not read these numbers. With a stronger writer they matter more, not less: the
claims get more ambitious, and these are what say which were verified.

**The writer as its own judge.** Without a second model the writer judges its own claims. That is
the only choice on an 8 GB card, so it stays the default, but it was silent. The run now prints
one line, the report says "The judge was the model that wrote the claims", and `--judge-self
refuse` makes it an error for setups that have a second model to give. `_same_judge` counts a
judge as the writer when provider, endpoint and model name are the same. Nothing measured says a
larger model fixes this: the judge's AUROC of 0.65 was measured with the writer judging itself, and
a judge that reads the code the way the writer did agrees with its mistakes at any size.

**Servers other than llama-server.** A large model is served by vLLM or SGLang, not llama.cpp.
Two things in `OpenAICompatModel` assumed llama-server: the context came from `/props` only, so
the judge's evidence was never sized to the context of another server (it is read from
`/v1/models` `max_model_len` now, when `/props` is absent), and every request carries
`cache_prompt` and `chat_template_kwargs`. A server that validates its request and names the field
in a 400 or 422 gets the request again without it, remembered for the model object; a refusal that
names neither is an error as before. This is tested against a stand-in server written from the
documented behaviour, not against vLLM or SGLang: there is no GPU here. Worker counts still come
from `/props` slots; for another server pass `--workers`.

**Not done.**

- **The unflattened view for the writer** (docs/OBFUSCATION.md). It waits for the 9B run on the
  obfuscated builds, which says whether the drop is in the writer at all.
- **P2 and P3** of the third review: both change which model claims are kept and want a graded
  sample.

## Open items

- rizin as a second decompiler source (not installed on this machine).
- Narrowing virtual-call candidates by the object's type; following shared structures past the first
  branch (hand-offs are read only along a function's straight-line start).
- Section-relative relocations in Mach-O objects.
- Real-model numbers on a larger corpus (CTF and crackme binaries); 4B on a GPU.

## Training stays local; users train their own (2026-12-11)

Heather: people should be able to train their own local model with maid, but the training we did
stays local. Audit of main's full history (b8bc7de, 1,523 blobs): no weights, adapters, GGUFs,
optimizer states, training data or logs were ever tracked. Graded measurement banks
(bench/accuracy, docs/paper/data) stay: they are test results the fine-tune may never train on, and
the paper is reproduced from them. The malware-pool recipes left `sources.json` for the gitignored
`sources.local.json` on the analysis PC (her choice; history not rewritten). `.gitignore` covers
weights and fine-tuning folders, and `tests/test_no_training_files.py` fails if any weight file,
data.py chat file, fine-tuning folder or file over 5 MiB is tracked. `train-own.sh` is the
one-command path for a user's own model.

## gcc 16 -O0 builds `pick` without a jump table (11 December 2026)

Landing `feat/limits-settings` on the PC (gcc 16.2.1) failed two cases of
`test_new_shapes_never_refute_a_true_claim_or_prove_a_false_one`: the false "switch with 12 cases" and
"range [0, 6)" claims about `pick` came back `unknown` at `-O0`, not `refuted`. gcc 16 at `-O0` builds the
seven-case switch as a chain of compares (gcc 13, gcc 16 at `-O1`/`-O2` and clang 23 at every level use a
jump table), and the switch shapes read the jump table only. `unknown` is the honest answer there: no
wrong verdict. The test now requires the refutation for `pick` only on builds where `pick` dispatches
through an indirect jump, and still requires that no false claim is proved on any build. Reading a
compare-chain switch is left for later; it would need its own test on this build.

## A teacher for the fine-tune: open weights, not Claude (2026-12-11)

Heather asked to train the 9B on a frontier model's verified claims. Anthropic's Commercial Terms
(D.4) forbid using the services to build a competing product, "including to train competing AI
models", without approval; a local model tuned to do maid's job instead of Claude is too close to
that. She chose an Apache-2.0 open-weight teacher, Qwen3.5-397B-A17B (same family as the 9B).
`teacher.py` sends training programs only and caps spend; `data.py --teacher-runs` keeps only
grader-proven claims (`--teacher-open drop`). `maid grant remote-endpoint --uses N --minutes M`
lets one typed code cover a batch against one URL (remote-endpoint only; every other action stays
one use, 15 minutes); it also ends the one-code-per-program chore of `maid frontier`.
## A frontier writer, and the judge after it (11 December 2026)

First live `maid frontier` run (claude-opus-5-5, effort medium, main fc532ac, Heather's key, $11.31 for
all five programs). Hand-graded against the sources (one Opus grader, not blind): on the four held-out
programs Claude kept 94 of 94 true claims (95% interval 96-100) and 132 of its 135 claims were true
before review; the 9B's held-out run (10 December, same grader) kept 46 of 64 (72%, 60-81), 66 of 109
raw. combo: 127 of 130 kept, 147 of 151 raw. combo's rule grader called most of its sample false;
nearly all of those were grader errors (it reads the claim's own words as quoted strings, and flags
role words such as "opcode", "password" and "hash"), so self-play grades of long claims are not
trusted until that is fixed.

The judge (Claude judging Claude) struck 41 held-out claims: 38 true, 1 false, 2 borderline. With a
writer that strong it removes almost only true findings, so **a hosted writer now runs with the judge
off by default** (`_judge` in cli.py, and the MCP server); `--judge interpretive|all` still turns it
on, and the validator, citations and symbolic checks are unchanged. A local writer keeps the judge.
Replayed on that day's claims, judge off keeps 132 of 135 true (98%) instead of 94 of 94 (100%): three
wrong claims kept against 38 true ones regained. The `hybrid-claude` / `hybrid-gpt` frontier arms test
the other half: the 9B writes, the frontier model judges and summarises.

Two more fixes from the run. `maid frontier` checks before it starts that the grants it needs are
waiting when it has no terminal (one `remote-endpoint` per provider URL and one `big-model-pass` cover
the whole command, since its runs share one process), instead of failing at the first hosted run. And
calls answered by a provider's server-side fallback model (28 of 300 here) are now counted per model
(`fallback_by:<model>` in usage, named in the report's cost line) and priced as that model when maid
knows its price.

## Run-and-trace checks, behind a risky-or-unknown switch (2026-12-11)

Heather asked for claims checked by running the program, with a checkbox for risky or unknown
software. The switch is **on by default**: maid never runs a program unless the run says
`--no-risky` (MCP `"risky": false`) **and** the user marked that exact file trusted on a terminal
(`maid trust add`, a signed record bound to its sha256) **and** no malware signal matches (malware
lists and pool, sample archives, debugger/VM checks, hidden payloads), checked again at every run.
Turning the box off is a request; trusting a file is the permission, and it cannot come from a model
or an MCP client. Malware stays static-only until the sandbox (SANDBOX.md) is built and drilled.

The run is confined with util-linux `unshare` (user, network, PID, mount namespaces) rather than
Python's `os.unshare`: gdb forks a probe before the program, which as PID 1 ended the namespace, and a
PID namespace without its own /proc made gdb read the wrong process's memory. `unshare --fork
--mount-proc` solves both. gdb, not ptrace through ctypes, does the tracing: ctypes is forbidden by
the memory-safety rule, and gdb is the program's tracer either way. The confinement does not hide
the user's files from the program; that is why only software the user would run anyway qualifies.

Trace verdicts go into the existing `check` field as `by: "trace"` and are treated like the symbolic
checks: refuted is struck with the run's counterexample, proved skips the judge. Shapes refute only on
a counterexample a run saw (a return value outside the claimed set, a call a "never calls" claim
denies, a network or file effect a "does not" claim denies) and prove only what a run establishes
(given-input claims, calls from the function's own call instruction, effects). On 1,355 in-sample and
215 unseen graded claims: 0 true refuted, 0 false refuted, 0 proved (docs/TRACE.md). Today's claims
are not in testable shapes, so `--trace-evidence on` (a `trace.view` record per function, and a
prompt line asking for claims like "sub_X(5) returns 120") is the next measurement; off until a
graded GPU run shows it helps.

## Planted negatives for the judge fine-tune (2026-12-12)

The third tune (graded claims, `--pos-ratio 4`, judge and author examples) made the 9B judge keep
almost everything: it struck 24 of 688 true claims (control 163) but caught only 46 of 163 false
ones (control 106), and none of 24 on the self-play test set. The grader decides few claims false
(6% on open source), so the training split had 22 false claims. `data.py --planted R` adds, for a
share R of true graded claims in the training split only, a copy with one fact changed
(judgebench's algorithm, register, direction, returns and count mutations, plus a callee swapped
for another name the binary has), kept only if it still passes the validator, labelled
unsupported. The test split stays the graded claims alone, so the judge replay still measures real
claims. judgebench uses the same mutation kinds, so after such a tune its score is no longer an
independent measure of the judge.

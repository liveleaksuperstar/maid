# Real programs for the fine-tune: open source, leaked-source malware, and MalwareBazaar

Self-play ([SELFPLAY.md](SELFPLAY.md)) writes small programs with a full answer key. Real code is
bigger, messier and closer to what maid is for, so `bench/corpus/` adds three more sources:

| Pool | What | Answer key | Used for |
|---|---|---|---|
| opensource | 18 projects pinned in `bench/corpus/sources.json`: sbase (40 of its tools), Lua, zlib, lz4, libdeflate, chibicc, kilo, picol, tinyxml2 (C++), tiny-AES-c, cJSON, Monocypher, mbedtls (10 programs), microsocks, inih, jsmn, two Go programs, hexyl (Rust) | derived from the debug build | training, except the held-out groups |
| malware | leaked source of real families, pinned in `bench/corpus/sources.local.json` on the analysis machine only (gitignored: the recipes of our own training corpus stay local) | derived from the debug build, plus the family's real capabilities | training, except the held-out families |
| MalwareBazaar | real x86 samples of Mirai, Gafgyt and Tsunami/Kaiten | none: graded by people | test only |

Each program is built several ways (`--builds`, drawn per program from: gcc or clang; -O0 to -O3
and -Os; PIE or not; stack protector on or off; frame pointer kept or omitted). Go builds with and
without optimisation; Rust at opt-level 0 to 3 and s. A quarter of builds keep their symbols
(`.sym`), the rest are stripped, as in self-play.

## The derived key

`corpus.py build` writes `spec.json` next to each program (`derive_spec`):

- every function of the program from the debug build (the C runtime's own `_start`, `frame_dummy`
  and the like left out), with every call, tail call and call through the PLT or GOT, exactly as the
  self-play key has them;
- a purpose wherever a library call shows it: the import table of
  [selfplay.py](../src/maid/selfplay.py) (`IMPORT_ROLES`, now most of libc's output, file, process,
  network, environment and time calls), followed through the call graph;
- an algorithm or purpose from a function's own name (`sha256_update` is SHA and hashing,
  `aes_encrypt` is AES and encryption), which can only confirm a claim;
- the family's capabilities for malware (a recipe's `caps`, e.g. malware and C2 for a botnet, plus
  ransomware for a locker), which the purpose-inflation check reads: "exfiltration" in a claim about
  a botnet with no such capability is false, "botnet" is not.

What such a key can rule out is narrower than a generated program's, and the grader is told so by
three spec fields:

| Field | Value for real programs | Effect |
|---|---|---|
| `decidable_roles` | output, exec, env, network, file, timing, antidebug | a purpose is marked false only if it needs a library call; "decrypts" or "checks a password" for code without a name saying so stays open |
| `opaque_guard` | true | nothing is ruled out for a function that (with its callees) calls through a pointer the key cannot follow |
| `algos_complete` | false | a named algorithm is confirmed by a function's name, never ruled out by its absence |

Self-play specs leave these out, so their grading is unchanged.

**How far to trust it.** The derived key was checked two ways. First, maid's rule claims (which
are true by construction) on 24 builds of 12 programs: 3,972 decided, all true, none false. Second,
on the hand-graded combo banks (493 claims, the same binary graded against its hand-written key and
against a key derived from its debug build): the derived key decides fewer claims (129 against 176)
and agrees with the hand grades as often (89% against 90%). Its "true" is the weak side, as it is
for self-play: some claims with an unchecked wrong detail pass.

## Splits

`data.py` treats a real program's group (project or family) as the unit of the split, so sbase's
libutil, or a family's bot and its loader, are never on both sides. Groups marked `holdout` (picol,
tinyxml2, microsocks, and one malware family) are always in the test split, and `--test-groups` adds more. The
SHA-256 of every MalwareBazaar sample (`bazaar.py forbid`) goes to `data.py --forbid`, and anything
under bench/heldout or behind the hand-graded banks is refused as before.

## Malware handling

Static only, as for every sample maid reads:

- `fetch` and `build` refuse the malware pool without `--malware-ok`, and refuse to write it inside
  a git work tree or a shared or mounted folder. Keep it under `~/maid-samples` on the analysis PC.
- Every file `build` writes for it (binaries, objects, archives) has no execute bit (0444), and each
  program folder has a `DO-NOT-RUN.txt`. Nothing in bench/corpus runs a built program; maid only
  reads files.
- MalwareBazaar samples stay in the password-protected ZIP they are served in. `bazaar.py` reads the
  architecture in memory (`maid.samplezip`), and maid opens sample ZIPs the same way
  (`maid run sample.zip`, `maid bench`). They are never unpacked to disk.

## Your own projects

`--sources FILE` (repeatable, on every `corpus.py` command) adds recipes in the same format as
`sources.json`: a name, a group (the split unit), the git URL and a 40-character commit, the
language, a license, and the programs to build. A file named `bench/corpus/sources.local.json` is
read too, without the flag; git ignores it. FINETUNE.md, "Your own model", runs the whole path.

## Steps

Network is needed only for fetching:

```bash
# on the PC, with the network (not in the queue)
python bench/corpus/corpus.py fetch --src ~/corpus-src                      # open source
python bench/corpus/corpus.py fetch --src ~/maid-samples/corpus-src --pool malware --malware-ok
python bench/corpus/bazaar.py fetch --out ~/maid-samples/bazaar --key-file ~/.config/maid/abuse-ch.key

# offline (queue jobs)
python bench/corpus/corpus.py build --src ~/corpus-src --out ~/corpus-os --builds 2
python bench/corpus/corpus.py build --src ~/maid-samples/corpus-src --out ~/maid-samples/corpus-mal \
    --pool malware --malware-ok --builds 3
python bench/selfplay/selfplay.py run ~/corpus-os --record --accept-partial -- --model openai \
    --endpoint http://127.0.0.1:8081/v1 --timeout 1800
python bench/selfplay/selfplay.py grade ~/corpus-os
```

Real programs are large (Lua has 785 functions), so runs use maid's `--timeout` and
`selfplay.py run --accept-partial`: what maid verified before the limit is graded like any other run.

MalwareBazaar's API needs a free Auth-Key (https://auth.abuse.ch/), read from a file or
`MB_AUTH_KEY` and sent only to mb-api.abuse.ch. The test on real samples: `maid bench` (or
`maid run sample.zip`) on the held-out folder once with the tuned model and once with the control,
then analysts mark each claim with `maid feedback` (CLI, Ghidra or MCP). `maid accuracy compare --other`
gives both truth rates with intervals.

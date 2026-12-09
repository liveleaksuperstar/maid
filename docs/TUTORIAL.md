# Tutorial: dissect a small program, end to end

This walks one small program through everything maid does: a run, the report, the board and a
task's thread, the evidence behind a citation, the story, a diff against a new build, your own
verdicts, the MCP server, and finally a run with a local model. The offline steps take a few
seconds each and need no GPU. Outputs below are from Linux with gcc 13 at `-O2`; your
addresses, hashes and IDs will differ, so copy them from your own output.

## 1. Install

Python 3.11 or newer, and a C compiler for the test program.

```bash
git clone https://github.com/liveleaksuperstar/maid && cd maid
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements.lock   # exact, hash-checked dependencies
pip install --no-deps -e .
maid --version && maid doctor
```

`maid doctor` prints one line per check. `llama-server not found` is only a warning: you need it
for step 9, not before.

## 2. Build a target

The test program checks a password and greets you. Build it, and strip a copy so maid gets no
symbol names:

```bash
mkdir -p ~/maid-tutorial && cp tests/fixtures/sample.c ~/maid-tutorial/ && cd ~/maid-tutorial
gcc -O2 -o sample sample.c
strip -o sample.stripped sample
```

At `-O2` gcc inlines `check_password`, `greet` and `checksum` into `main`, so there is one
function of the program's own and seven of C runtime glue. That is what a real stripped binary
looks like.

## 3. Run maid offline

```bash
maid run ./sample.stripped --out out
```

```
[coordinator] inventory: 8 functions, 5 regions, 2 data objects
...
status: complete in 0.4s | functions 8/8 | bytes 593/593 | blocked 0
report: out/report.md
json:   out/report.json
story:  out/story.md
```

Without `--model` maid uses its rules alone. The coordinator put tasks on a board (triage,
sweep, strings, imports, one per function, one per data object), workers took them, a verifier
reviewed each, and the run stopped when the coverage rule held: every function, every
executable byte and every referenced global accounted for. `complete` means that rule held,
not that every function is understood.

## 4. Read the report

```bash
less out/report.md
```

Every claim is a bold sentence followed by the evidence it cites:

```
- **sub_10c0 references the string "hunter2-maid" at 0x10d3.** _(data, high, by rules)_ `c:519b7e71a8fb`
  - [`ev:2c1eaea6c74b`](evidence/ev_2c1eaea6c74b.txt): `"hunter2-maid"`
```

`c:...` is the claim's ID, `ev:...` the evidence record it cites, and the quoted text must
appear in that record; the validator checked it when the claim was made and again at review.
`by rules` means code wrote it; claims a model writes say so, and say whether a judge checked
them.

## 5. Look behind a claim

The board, one task's thread, and one evidence record:

```bash
maid board --db out/maid.db                  # tasks per state, then coverage as JSON
maid board --db out/maid.db --limit 30 | grep sub_10c0
#   #9    func     sub_10c0                         verify-2
maid thread --db out/maid.db 9               # task 9: evidence, claims, rejections, review
maid evidence --db out/maid.db ev:2c1eaea6c74b
```

```
ev:2c1eaea6c74b  disasm.range {"end": "0x1157", "page": 0, "start": "0x10c0"}
; function sub_10c0 [0x10c0, 0x1157) page 1/1
...
0x10d3: lea rsi, [0x201d]  ; "hunter2-maid"
0x10da: mov rdi, rbp
0x10dd: call 0x10a0  ; <strcmp@plt> {compares two strings, returns 0 when equal: strcmp(a, b)}
...
0x10ef: mov edx, 0x1505  ; <sig:DJB2_HASH> {0x1505 = 5381}
```

The text in braces is a note maid's code added (what an import does, the decimal value of a
constant, a matched signature). A small model reads these notes instead of working the
arithmetic out itself. The same files are in `out/evidence/`, linked from the report.

## 6. The story

`maid run` also wrote `out/story.md`: the run told from the entry point down through the calls,
each step a verified claim with its citations.

```
1 Start: sub_1160 (probably _start) (entry point).
  1.1 sub_10c0 is probably main: sub_1160 passes it to __libc_start_main.
    1.1.1 In sub_10c0, when edi <= 1 it goes to 0x112e, which calls puts@plt after loading
          "usage: sample <password>"; otherwise to 0x10cf, which calls strcmp@plt after
          loading "hunter2-maid".
    1.1.3 In sub_10c0, when eax != 0 it goes to 0x1141, which calls puts@plt after loading
          "Access denied".
    ...
    1.1.8 sub_10c0 references the string "Access denied" at 0x1141. sub_10c0 calls exit@plt
          at 0x1152. [ends the program]
```

"At a glance" at the top lists the tags the story reaches (anti-analysis, decoding, network,
ending the program ...) in order; for malware that is the attack chain. `maid story --db
out/maid.db --out out` rewrites it on its own.

## 7. Diff two builds

Change the password and the exit status, build again, and compare:

```bash
sed -e 's/hunter2-maid/correct-horse/' -e 's/exit(2);/exit(3);/' sample.c > sample2.c
gcc -O2 -o sample2 sample2.c && strip sample2
maid diff ./sample.stripped ./sample2 --out diff
```

```
changed 1 | same code, new data 0 | added 0 | removed 0 | identical 7
diff: diff/diff.md
```

`diff/diff.md` says what changed and cites each side:

```
## In short
- `sub_10c0` (main): now uses `correct-horse`; no longer uses `hunter2-maid`; 2 other claims differ
```

Each side was dissected first (into `diff/old` and `diff/new`); a finished run you already
have can be given as its `maid.db` instead of the binary. Small differences such as a section's
entropy moving from 5.37 to 5.38 also show up under "Whole-binary changes": they are real, just
not interesting.

## 8. Your own verdicts

You can tell maid a claim is right or wrong. List the claims of the main task:

```bash
maid feedback list --db out/maid.db --task 9
```

```
c:519b7e71a8fb  task 9 func sub_10c0: sub_10c0 references the string "hunter2-maid" at 0x10d3.
...
```

Confirm one and give the function its real name:

```bash
maid feedback mark c:519b7e71a8fb right --name main --db out/maid.db
```

maid shows the verdict and asks you to type a six-digit code on this terminal. That is on
purpose: verdicts change the report, the ledger of refuted claims and the knowledge base, so
only a person at the terminal may make them, never a model or a script reading the sample
(`maid grant analyst-verdict` allows one batch from a script). A wrong claim is marked the same
way, with `wrong --why "..." --correct "..."`; it moves to the report's struck claims, and the
correction becomes a claim of its own. Then:

```bash
maid report --db out/maid.db --out out       # the report with your verdicts
```

In Ghidra, **Tools > maid > Mark claim** writes the same verdicts to a file that `maid feedback
import` applies; see [integrations/ghidra/README.md](../integrations/ghidra/README.md).

Two more checks you can do offline. Score the run against the unstripped build (works only when
you have one):

```bash
maid eval ./sample.stripped ./sample --out evalout
# "boundary_precision": 1.0, "call_graph_recall": 1.0, "citation_validity": 1.0, ...
```

And see the validator refuse a claim whose quote is not in the evidence it cites, in the next
step.

## 9. The MCP server

From Claude Code:

```bash
claude mcp add maid -- maid mcp
```

Then ask it, for example, "open ~/maid-tutorial/sample.stripped with maid, dissect it and
summarise the report". The tools are listed in [MCP.md](MCP.md). A client can also do the
analysis itself: run evidence tools with `maid_tool` and check each of its own claims with
`maid_validate`. Asked about the disassembly above, the validator accepts

```json
{"claim": "sub_10c0 compares argv[1] with the string \"hunter2-maid\" using strcmp.",
 "kind": "behavior", "confidence": "high",
 "cites": [{"ev": "ev:66aaeb551080", "addr": "0x10dd", "quote": "call 0x10a0  ; <strcmp@plt>"}]}
```

and refuses the same claim citing `"call aes_decrypt"` with `cite 0: quote not found in
ev:66aaeb551080`. Note what it does not refuse: "sub_10c0 decrypts the password with AES",
citing the real strcmp line, passes the validator too. The validator checks that the evidence
is real and quoted exactly; whether the sentence follows from it is the judge's job (step 10),
and the judge is not perfect. See [ACCURACY.md](ACCURACY.md) for how often it is wrong.

## 10. With a local model

The rules write the mechanical claims (calls, strings, branches, signatures). A model adds
interpretation: what a function is for, what a loop computes, what a region of data holds. With
llama.cpp's `llama-server` and a Qwen3.5 GGUF (see [MODELS.md](MODELS.md)):

```bash
maid serve Qwen3.5-9B-Q4_K_M.gguf --port 8080 -- --jinja       # starts only if it fits in memory
maid run ./sample.stripped --out out-9b --model openai --endpoint http://127.0.0.1:8080/v1
```

The model name defaults to `qwen3.5-9b`. On a smaller machine, serve
`Qwen3.5-4B-Q4_K_M.gguf` instead and add `--model-name qwen3.5-4b`: faster and about 2 GiB
lighter, with claims true less often.

The report now has claims `by model`, each checked by the validator, and the interpretive ones
by a judge. With room for a second model, let a different one judge, so the author never grades
itself:

```bash
maid serve Qwen3.5-4B-Q4_K_M.gguf --cpu --ctx 8192 --port 8081
maid run ./sample.stripped --out out-judged --model openai --model-name qwen3.5-9b \
    --judge-endpoint http://127.0.0.1:8081/v1 --judge-model-name qwen3.5-4b
```

If the model server dies mid-run, tasks wait for it (`--model-wait`, default ten minutes) and
then carry on with the rules alone; if maid itself is killed, continue with `--resume`:

```bash
maid run ./sample.stripped --db out-9b/maid.db --out out-9b --resume --model openai
```

## Where next

- [USAGE.md](USAGE.md): every command and option, including `maid bench` for malware sample ZIPs
  and `maid accuracy` to measure how many kept claims are true.
- [ARCHITECTURE.md](ARCHITECTURE.md): how the board, workers, validator, judge and coverage rule
  fit together.
- [ACCURACY.md](ACCURACY.md): the measured truth rate of kept model claims, and what still goes
  wrong.

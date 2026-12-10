# Held-out bench

Four small programs that nothing in maid was written against: no rule, disassembly note, prompt
line or validator check was tuned on them, and they are not in `tests/`. `bench/accuracy/combo`
is the opposite: its sources are the test fixtures, so every replay on it is in-sample. Numbers
from this folder are the ones to quote for "how accurate is maid on a program it has not seen".

| program | what it is | what it tests |
|---|---|---|
| `kvstore.c` | open-addressing hash table driven by stdin commands | structure fields, a probe loop, a non-standard hash |
| `rle.c` | run-length pack and unpack of a file, Fletcher-16, hex preview | loops with bounds, an overflow guard, a checksum that is not CRC/Adler |
| `beacon.c` | decodes an embedded address with a rolling key, checks its environment, connects, sends one line | loader-like roles: decode, sandbox check, network, retry with back-off |
| `tok.c` | tokenizer and a postfix calculator over a table of function pointers | indirect calls, a table of handlers, error codes |

**Keep it held out.** Do not add these files to tests, do not write a rule, note or prompt example
from a claim maid gets wrong here, and do not grade them with a spec written after looking at
maid's output. When a mistake found here motivates a fix, reproduce it on a fixture or a self-play
program first and tune there. Once a fix has been tuned on this folder, the folder is spent: add
new programs and say so in docs/ACCURACY.md.

## Run and grade

```bash
bench/heldout/build.sh                 # build/*.full (answer key) and build/*.strip (what maid reads)
for p in kvstore rle beacon tok; do
  maid eval bench/heldout/build/$p.strip bench/heldout/build/$p.full --out ho/$p \
      --model openai --endpoint http://127.0.0.1:8081/v1
  maid accuracy sheet --db ho/$p/maid.db --out ho/$p/claims.jsonl --size 400   # every model claim
done
```

Grade every line (`"true"`, and `"why"` for a false one) against the `.c` file and the disassembly
of the `.full` build, by the convention in docs/ACCURACY.md, with the model name hidden when two
models are compared. Add `"program": "<name>"` to each line, concatenate the four files, then:

```bash
maid accuracy score ho/all.jsonl       # rates with intervals; functions are resampled within programs
maid accuracy graders ho/all.jsonl --other ho/all-second-grader.jsonl   # on at least 50 shared claims
```

Four programs give about 35 functions and, at three model claims a function, about 100 claims a
run. `maid accuracy plan` says what that can show: a kept truth rate to within about 8 points. It
is enough to see whether the in-sample rate on combo holds up, not to rank two gates; use replay
and `maid accuracy compare` on the same claims for that.

The binaries are not committed: the graded claims of a run are about the build that run read, so
keep `build/` (and its `COMPILER` file) next to the graded sheet.

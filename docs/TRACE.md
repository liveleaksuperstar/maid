# Run-and-trace checks, and the risky-or-unknown switch

Static checks read the code. For software you trust (your own test programs, open-source tools you
built yourself) maid can also **run** the program, confined, and check claims against what it did.
This is opt-in per file, and it is never available for malware: that is the sandbox's job
([SANDBOX.md](SANDBOX.md)), which is designed but not yet built and tested on hardware.

## The switch

Every analysis carries a **risky or unknown software** switch. It is **on by default**: maid treats
the program as risky, never executes it, and analyses it statically, exactly as before.

| where | switch on (default) | switch off |
|---|---|---|
| command line | `maid run FILE` | `maid run FILE --no-risky` |
| MCP | `maid_dissect` (no `risky` argument) | `maid_dissect` with `"risky": false` |
| report | "Dynamic checks: off. ... never run" | "Dynamic checks: on. You marked this exact file as trusted ..." |

Turning the switch off is a request, not a permission. maid runs the program only when **all** hold:

1. the switch is off for this run;
2. you marked this exact file as trusted, on a terminal: `maid trust add FILE` shows a six-digit
   code that you type back. The record is bound to the file's sha256 and signed with your grant key
   (authority.py), so a model, an MCP client or text inside the program cannot create it, an edited
   record does not count, and a rebuilt or swapped file is not trusted. `maid trust list`,
   `maid trust remove FILE`, `maid trust check FILE` (would it run, and why not);
3. no malware signal matches. These win over your trust record and are checked again at every run:
   - the sha256 is on a malware list (`$MAID_MALWARE_HASHES`, files of sha256s, and
     `malware-sha256.txt` in maid's state folder);
   - the file is inside a malware pool folder (`$MAID_MALWARE_POOL`, default `~/maid-samples`),
     or a file named by its sha256 is there (MalwareBazaar and similar name samples that way);
   - the file is named like a repository download (a sha256, `.malware`, `.infected`, ...);
   - it was read from an archive or memory (`maid bench` samples), not a file on disk;
   - maid's own triage finds debugger, virtual-machine or keyboard-layout checks (anti.py), or a
     hidden payload (payload.scan). A long `sleep` or a timed loop does not block: daemons and
     benchmarks do that;
4. this host can confine the run: Linux, x86-64, `gdb` and util-linux `unshare` on PATH, and the
   kernel allows unprivileged user namespaces. Only x86-64 ELF executables are run. Mach-O and PE are
   never run (no Wine). On a Mac, tracing is unavailable and maid stays static.

If any fails, maid says why on stderr and in the report, and the analysis goes on statically.

## The confinement

`procs.run_trace` is the only code in maid that starts the analysed program:

- `unshare --user --map-current-user --net --pid --fork --mount-proc --kill-child`: a network
  namespace with only a downed loopback (the tracer checks this inside before anything starts and
  stops if not), a PID namespace so everything the program starts dies with the run, a fresh /proc;
- gdb started with `-nx -nh`, auto-loading and debuginfod off, so nothing in the binary's sections
  is loaded into gdb; the program's environment is emptied (PATH and LANG only);
- a fresh temporary folder (deleted afterwards) as working folder and HOME, holding a copy of the
  program and the run's input files; stdin from the run's text or /dev/null;
- limits: 2 GB address space for gdb and the program together, CPU seconds, 64 MB per file
  written, 256 open files, no core dumps; a wall-clock timeout (20 s default, `--trace-timeout`),
  after which the whole process group is killed.

**What it does not stop.** The program runs as your user. It cannot reach the network, but it can
read your files and write anywhere your user can (the namespace maps your own user, and there is no
filesystem sandbox or seccomp filter). That is acceptable only for software you would run anyway,
which is what the trust step asks you. For anything else, keep the switch on.

## What is recorded

`data/gdbtrace.py`, inside gdb, puts a breakpoint on every function's entry and `ret`
instructions and every PLT stub, and catches system calls on files, sockets and processes. For each
call of a program function: its arguments (rdi..r9), its return value (rax at its own `ret`), who
called it (the return address, checked against the call instruction before it), and the program
functions on the stack when it made an import call or system call (so a helper's effect counts as
its caller's). Loader and C-library housekeeping (opening `/etc`, `/usr`, `/proc` ...; Unix sockets)
is not counted as the program's effect. Each function stops being recorded after 200 calls; a run
stops after 50,000 events.

Give the runs with `--trace-runs FILE`, a JSON list such as:

```json
[{"args": ["pack", "in.txt"], "files": {"in.txt": "aaaabbbcc\n"}},
 {"args": [], "stdin": "set a 1\nget a\n"}]
```

`maid trace FILE --no-risky [--trace-runs RUNS] [--out trace.json]` runs it and prints the summary
without a model.

## The checks (`by: "trace"`)

tracecheck.py reads claims for a few shapes and compares them with the trace. A run is ground truth
for what it covered and silent about the rest, so a check refutes only on a counterexample and
proves only what a run can establish:

| shape | proved | refuted |
|---|---|---|
| `sub_X(5) returns 120`, `given 5, it returns 120` | every recorded call with 5 returned 120 | a call with 5 returned something else (if "the input" could be any argument, only when no reading fits) |
| `returns 0`, `returns 0 or 1`, `returns a boolean`, with no condition | never | the function returned a value the claim does not allow (compared as 32- and 64-bit) |
| `does not return`, `never returns` | never | it returned |
| `calls puts`, `calls sub_X, sub_Y and sub_Z` | the call was made from this function's own call instruction | `does not call` / `never calls` it, and the run saw it |
| `connects to 10.0.0.5`, `creates a socket`, `opens a file`, `runs a command`, `prints to stdout`, `reads from stdin` | it did, while the function was on the stack (an address or port in the claim must match) | `does not use the network`, `never opens files`, `does not run commands` ..., and it did |

Results join the symbolic checks' in the claim's `check` field (`{"by": "trace", ...}`, evidence
record `trace.check`). Review treats them alike, and a traced verdict outranks the model judge:
a refuted claim is struck with the run's counterexample as its reason; a proved claim (every part
held, at most one content word unchecked) is kept without asking the judge. The report says
"verified by running the program" for such a claim.

`--trace-evidence on` also gives each function task a `trace.view` record (calls, arguments, return
values, effects) and asks the writer for claims a run can test ("sub_X(5) returns 120"). It is off
until a graded GPU run measures it.

## Measurements (2026-12-11)

`bench/trace/measure.py` runs a program's runs once and checks every graded claim of its banks.

| bank | claims | a trace fact | true refuted | false refuted | proved |
|---|---|---|---|---|---|
| in-sample: combo banks (bench/accuracy + accuracy-owner combo banks) | 1,355 | 63 | 0 | 0 | 0 |
| unseen: held-out 4B and 9B (kvstore, rle, beacon, tok) | 215 | 35 | **0** | 0 | 0 |

Inputs for the held-out programs are in `bench/trace/heldout-runs.json`, written from each
program's usage line. The combo binary stops at its anti-analysis fixture in the first function
`main` calls, so most of it never runs (and `maid run --no-risky` would refuse it anyway).

What this says: on claims written without a trace, the checks stay safe (no true claim refuted) but
decide nothing. The 9B's claims are long and mix a checkable part ("calls sub_1242") with readings
a run cannot test ("to validate input"), so trace facts fired on 35 of 215 claims and covered none
whole. The lever is the writer: `--trace-evidence on` puts the run in front of it and asks for
testable claims. That needs a GPU run, graded blind, against the same runs without it.

Held-out note: the subject rule (which function a clause is about) was corrected after reading the
first held-out output (a callee in "A calls B, then calls C" was read as C's caller). No verdict
changed (0 refuted, 0 proved before and after), but the held-out set has now been seen by this
checker; the diverse and STEM sets have not and are kept for its next measurement.

# Ghidra integration

`maid_import.py` brings a finished maid run into Ghidra:

- every verified claim for a function or region becomes a plate comment at its start
  address, with its kind and citations (`ev:…@0x…`) so you can reopen the evidence with
  `maid evidence --db … ev:…`;
- a hypothesis claim that proposes a name (`… is likely \`parse_config\``) renames a still
  auto-named function, with source type ANALYSIS so your own names are never overwritten.

Copy the script into a Ghidra script directory (or add this folder in Script Manager), open
the same binary, run **Tools → maid → Import report**, and pick `report.json`. The script
warns if the report's sha256 does not match the program.

## Marking claims right or wrong

Each comment line ends with the claim's ID (`{c:1a2b3c4d5e6f}`). With the cursor in a
function, **Tools → maid → Mark claim** (`maid_mark.py`) lists that function's claims, kept and
struck, and asks whether the one you pick is right, why, and with "wrong", what is true instead
and the function's real name (it also renames the function and adds a bookmark). It appends the
answer to `report.verdicts.jsonl` beside the report and changes nothing else in maid. Apply the
file from a terminal:

```
maid feedback import maid-out/report.verdicts.jsonl --db maid-out/maid.db
maid report --db maid-out/maid.db     # then import the new report.json again
```

maid lists the verdicts and asks for a code typed on that terminal before it changes the run,
its report or the knowledge base. The script reads only the report (it remembers its path from
the import), never the comments in the listing: those quote the sample, and nothing in them can
become a verdict. Wrong claims come back as "(marked wrong by you)" lines; right ones say
"confirmed by you". See `maid feedback` in [docs/USAGE.md](../../docs/USAGE.md#maid-feedback).

## Decompiled C as evidence

`maid_export_decompiled.py` goes the other way: it writes Ghidra's decompiled C for every
function to JSON, and `maid run BINARY --decompiled export.json` stores each function's C as a
`func.decompile` evidence record. Function tasks then see the C next to the disassembly and the
control-flow view, and a claim may quote it; the validator checks those quotes like any other.
maid never starts Ghidra itself (no subprocesses in the maid package), so the decompiler stays optional.

```
python3 integrations/ghidra/maid_decompile.py ./prog --out /tmp/prog.decomp.json
maid run ./prog --decompiled /tmp/prog.decomp.json
```

`maid_decompile.py` finds `analyzeHeadless` through `--ghidra DIR`, `$GHIDRA_INSTALL_DIR` or PATH,
imports the file into a throwaway project, runs the export, and checks the result. It exits 2
when Ghidra or Java is missing and 3 when Ghidra fails, times out or exports no function, with
Ghidra's last log lines; it writes the export only on success. It is the only place in maid that
starts Ghidra, and you run it yourself; it is outside the `maid` package. Tested with Ghidra 11.0.3
on OpenJDK 21: the hand-graded combo binary takes 18 s and exports all 42 functions. The same
by hand:

```
analyzeHeadless /tmp/ghproj p -import ./prog -scriptPath integrations/ghidra \
    -postScript maid_export_decompiled.py /tmp/prog.decomp.json
```

Function tasks read the pseudo-C first: it is pinned ahead of the disassembly (5,000 characters at
most), with a note that the C is for reading and the disassembly for citing. A small model reads C
better than assembly; rule 5d still makes a claim that cites the C alone for an address or string
a hypothesis.

Headless import, for scripting or checking:

```
analyzeHeadless /tmp/ghproj p -import ./prog -scriptPath integrations/ghidra \
    -postScript maid_import.py maid-out/report.json
```

Ghidra rebases position-independent images (a PIE to 0x100000); the report carries maid's
image base, and the import moves every address by the difference.

Inside a region that holds several functions (a `.plt` of stubs), the list narrows to the
claims that name the stub under the cursor, by address or name. Headless, the script refuses a
claim ID that is not in the report; `maid feedback import` skips a bad line (and says which)
and applies the rest.

Status: `maid_mark.py` ran headless in Ghidra 11.0.3 (JDK 17) on the stripped test program:
77 claims over 16 functions, the PIE rebase handled, the verdict line correct, and the import
refused without the terminal code. The export and import scripts run in Ghidra 11.0.3 headless (with JDK 17: set `JAVA_HOME`). On the test
program the export gives 8 functions and maid imports the 7 it also finds (the eighth is the
PLT, a region in maid); the import comments 11 locations at the rebased addresses and applies a
proposed name. On curl: 163 functions exported in 33 s, all 163 imported, run complete, no
rejected claim.

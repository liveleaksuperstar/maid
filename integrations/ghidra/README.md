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

## Decompiled C as evidence

`maid_export_decompiled.py` goes the other way: it writes Ghidra's decompiled C for every
function to JSON, and `maid run BINARY --decompiled export.json` stores each function's C as a
`func.decompile` evidence record. Function tasks then see the C next to the disassembly and the
control-flow view, and a claim may quote it; the validator checks those quotes like any other.
maid never starts Ghidra itself (no subprocesses in maid), so the decompiler stays optional.

```
analyzeHeadless /tmp/ghproj p -import ./prog -scriptPath integrations/ghidra \
    -postScript maid_export_decompiled.py /tmp/prog.decomp.json
maid run ./prog --decompiled /tmp/prog.decomp.json
```

Headless import, for scripting or checking:

```
analyzeHeadless /tmp/ghproj p -import ./prog -scriptPath integrations/ghidra \
    -postScript maid_import.py maid-out/report.json
```

Ghidra rebases position-independent images (a PIE to 0x100000); the report carries maid's
image base, and the import moves every address by the difference.

Status: both scripts run in Ghidra 11.0.3 headless (with JDK 17: set `JAVA_HOME`). On the test
program the export gives 8 functions and maid imports the 7 it also finds (the eighth is the
PLT, a region in maid); the import comments 11 locations at the rebased addresses and applies a
proposed name. On curl: 163 functions exported in 33 s, all 163 imported, run complete, no
rejected claim.

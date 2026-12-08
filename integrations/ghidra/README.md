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

Status: written against the Ghidra 11 scripting API, not yet run inside Ghidra.

---
name: dissect-binary
description: Reverse engineer a PE, ELF or Mach-O x86/x86-64 binary with maid, citing every finding to tool output. Use when asked to analyse, triage, reverse, or explain a compiled binary, a crackme, or a malware sample.
---

# Dissect a binary with maid

Every statement about the binary must be backed by maid evidence and pass `maid_validate`.

1. `maid_open` the file. Never run the target.
2. For a full pass, call `maid_dissect` (add `"model": "openai"` to use the local Qwen model),
   then `maid_report`. Check `coverage.complete`; if it is false, read `maid_board` and the
   `maid_thread` of each blocked task before summarising.
3. For a focused question, gather evidence with `maid_tool`:
   `bin.info`, `imports.list`, `func.list`, `strings.find`, `disasm.range` (start/end as 0x hex),
   `xrefs.to`, `data.read`.
4. Before stating a finding, build a claim
   `{"claim", "kind", "confidence", "cites": [{"ev", "addr", "quote"}]}` with quotes copied
   exactly from the evidence and run `maid_validate`. Only report claims that come back `ok`,
   and show their citations.
5. Say plainly what is unverified. A cited claim can still be wrong; `identity` claims need a
   signature hit or two code records, otherwise they are hypotheses.

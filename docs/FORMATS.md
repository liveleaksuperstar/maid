# Supported formats and limits

## Formats

| Format | Kinds | Notes |
|---|---|---|
| ELF | executables, shared libraries, relocatable objects (`.o`) | 32- and 64-bit; PLT and GOT names; `.eh_frame` function ranges; relocations in objects, section-relative ones included; DWARF is never needed |
| PE | EXE and DLL, PE32 and PE32+ | imports (IAT), exports, `.pdata` function ranges, COFF symbol tables when present, resources and overlay |
| Mach-O | executables, dylibs, objects; fat (universal) files | `LC_FUNCTION_STARTS`, stubs, bindings; the x86 slice of a fat file |
| COFF | `.obj` from MSVC, clang-cl and mingw | symbols and relocations, like ELF objects |
| Go | any of the above, stripped | function names recovered from pclntab (Go 1.2, 1.16, 1.18, 1.20+) |

Architectures: **x86 and x86-64 only**. ARM and MIPS binaries, Java class files and APK/DEX are
refused with a message.

Calling conventions for argument tracking: System V (rdi, rsi, rdx, rcx, r8, r9) for ELF and
Mach-O; Microsoft x64 (rcx, rdx, r8, r9) for PE32+ and COFF; on i386, stack arguments.

C++ names in the Itanium (GCC, Clang) and MSVC schemes are demangled in the report by maid's
own pure-Python demanglers. Claims keep the exact mangled names, so they can be cited.

## Size limit and inflated files

maid loads at most 256 MiB of a file. A larger file is read in 1 MiB blocks first:

- every run of one byte value of 8 MiB or more is recorded as padding;
- the file is cut at the first padding run after which only padding and at most 32 MiB of
  other content remain, and never inside the image its headers describe (the PE section
  table, the ELF section headers);
- the content after the cut is kept as islands, listed by `file.layout` with entropy and magic,
  so an embedded executable after the padding is still found;
- a section that runs into the padding is clipped at the cut;
- the sha256 is of the whole file, so the sample keeps its identity.

A file whose real content is over the limit is still refused. Triage reports the padding as a
fact, and says the file was probably inflated when padding is most of it.

## Limits

- **Function boundaries.** Without unwind data or symbols, maid can split a function at an
  aligned block after padding. Every byte is still covered and verified.
- **Indirect calls.** Function-pointer tables and C++ virtual calls get likely callees as
  hypotheses, not call-graph edges. Virtual-call candidates are not narrowed by type.
- **Structures.** Field offsets are read from pointer arguments along each function's
  straight-line start, and pooled across functions that hand the same pointer on (x86-64).
- **No decompiler of its own.** `--decompiled` imports a Ghidra export as extra evidence; maid
  never runs a decompiler.
- **Static by default.** The target is never executed or uploaded while the risky-or-unknown
  switch is on (the default). With `--no-risky`, an x86-64 ELF you marked trusted, and that no
  malware signal matches, can be run confined and traced on Linux ([TRACE.md](TRACE.md)); PE and
  Mach-O are never run. Separately, `maid run --emulate` interprets decode loops in maid's own
  Python model of x86 (no system calls, capped), after you confirm it on the terminal
  ([TOOLS.md](TOOLS.md)).
- **Mach-O objects** resolve external calls only.

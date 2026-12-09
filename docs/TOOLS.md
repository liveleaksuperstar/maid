# Evidence tools

Every claim cites the output of these tools. Each call is stored as an evidence record
(`ev:` + 12 hex digits) with the text shown to the model and a structured result. Workers
call them through roles.py, a model calls them by name with arguments checked against a
schema, and MCP clients call them with `maid_tool`. Addresses are `0x` hex strings.

| Tool | Arguments | Output |
|---|---|---|
| `bin.info` | none | format, architecture, file type, sha256, entry point, size, and every section with address, size, flags and entropy |
| `file.layout` | none | size on disk and bytes loaded, runs of padding, islands of content after the padding (entropy, magic), sections cut at the padding, the PE overlay, and every PE resource (type/name/language, offset, size, entropy, magic) |
| `imports.list` | none | imported functions with their PLT stub or import slot, and exports, with totals |
| `func.list` | none | the inventory: every function (start, end, size, section, how it was found) and every non-function region, with totals |
| `junk.view` | `start`, `end` | the functions in a range, one line each with instruction count, share of arithmetic, share of large immediates and whether it touches imports or strings, then a summary line and the callers outside the range |
| `lib.view` | `start`, `end` | the Go runtime and standard-library functions in a range, by their pclntab names: functions per package, one line per function (at most 400), a summary line, and the program's own functions that call into them |
| `strings.find` | `section`, `page` | printable strings with addresses, paged |
| `disasm.range` | `start`, `end` | disassembly, paged. Calls, references and jumps are annotated with names (`<sub_401000>`, `<strcmp@plt>`, `<sig:AES_SBOX>`), strings, function-pointer tables and virtual-call candidates |
| `cfg.view` | `addr` | the function containing addr as basic blocks, each ending in its branch condition ("if (eax != 0) goto B3 at 0x... else B2 at 0x..."), switch tables included |
| `xrefs.to` | `addr` | every instruction that calls, jumps to or references addr, with the function it is in |
| `sig.match` | `start`, `end` (optional) | known-algorithm constants found in the file or the range: AES (S-boxes, T-table, round constants, S-box built at run time), DES, SM4, Twofish, Camellia, Blowfish, ChaCha/Salsa, TEA/XTEA, RC5/RC6, SHA-1/256/512, SHA-3, BLAKE2, MD5, CRC-32/64, Adler-32, SipHash, xxHash, Murmur, CityHash, FNV, djb2, sdbm, Base64, UPX. High-entropy tables are also found XOR-masked with a 1-, 2- or 4-byte key (`AES_SBOX_XOR`, key in the description) |
| `vm.handlers` | `addr` (an interpreter's dispatch jump) | the fetch, the dispatch table and case count, the bytecode pointer register, and for each handler the opcodes it serves and its instructions up to the first jump or return (64 handlers at most) |
| `flow.trace` | `addr` (a call to an input source) | the hops of the input read there: the source and the instruction that set its buffer, each call that receives it, and any sink it reaches, with the lines to cite. Straight-line, register and stack-slot tracking, 64-bit only |
| `crypto.keys` | `start`, `end` | data a function loads that could be key material or ciphertext (not code, a string, a pointer table or a known constant table): address, section, the loading instruction, 32 bytes in file order and their entropy. Gathered for functions that use a cipher's constants, or have RC4's shape (a 256-entry table swapped in a loop: then strings count too, and the callers' set-up is read when the function loads nothing itself) |
| `crypto.try` | `alg` (xor, rc4, tea, xtea, aes-ecb, aes-cbc, chacha20), `key`, `key_len`, `data`, `data_len`, `iv` (optional), `order` (le/be) | decrypts bytes of the file with a pure-Python reference cipher inside maid's process and reports the printable ratio, the first 64 bytes, and the text when it is printable. The sample is never run |
| `payload.scan` | none | tries to decode every place file.layout says a payload may sit (PE resources without a file magic, the overlay, islands after padding, high-entropy blobs at the addresses code points into): a repeating XOR key of 1-64 bytes read off the plaintext every linker writes at the start of a PE, rolling XOR, base64, zlib. A result is kept only when it is a file (a PE whose e_lfanew points at `PE\0\0`, ELF, ZIP, ...): its method, key, size and sha256, the inner file's format, sections and imports read by maid's own loader, and the URLs, hosts and IP addresses in it. Gathered by triage. Pure Python; `maid payload` writes the files |
| `config.extract` | none | decodes the published config layouts of three families (configx.py): Lumma's base64 strings whose first 32 decoded bytes XOR the rest, and its table of 0x80-byte ChaCha20 slots (key, then nonce, counter carried from slot to slot); AgentTesla's .NET string table (`byte ^ (index & 0xff) ^ 0xaa`, at any start, split by the IL's accessor calls); Emotet's XOR block (key dword, length XOR key, IPv4 and port entries) and, only with `--emulate`, its one-function-per-C2 builders. Each line: family, kind (c2, url, email, smtp, telegram, table), the value, the address of its encoded bytes and how it was decoded. Gathered by triage |
| `decode.emulate` | `addr` | **only when the user ran `maid run --emulate`.** Interprets the function holding `addr` in emulate.py, maid's Python model of x86, on a copy of the file's bytes: from each direct caller's argument set-up to the instruction after the call, and from the entry to each loop's exit. Reports each run's end (reached, or why it stopped) and the bytes it wrote, as text when printable. No system call, interrupt, port, CPUID or RDTSC is modelled (each stops the run), nor a call into an import or through a pointer; only the file's sections and a fake stack are memory; instruction, write, depth and time caps. In a Go binary a stand-in goroutine passes the stack checks and Go's allocator, memmove and float helpers are computed by maid, so strings a Go obfuscator builds are reported from the memory the run allocated (as UTF-8 text when they are). A run whose set-up wrote 64 KiB or more and that stopped on the caps runs once more with the long caps; a decoded executable is reported by sha256 and its headers. Gathered for functions with a decode loop |
| `data.read` | `addr`, `size` (1 to 256) | a hex and ASCII dump, headed with the object's name, and the names of any pointers in it |

Records written by maid itself, not callable by a model:

| Record | Written by | Content |
|---|---|---|
| `rules.proven` | worker | the claims the rules proved for a task, so the model can cite what it builds on |
| `note.write` | verifier | a task's approved claims, cited by callers and the rollup |
| `func.decompile` | `--decompiled` | a decompiler's C for one function (Ghidra export) |
| `kb.match` | func gather, when a knowledge base exists | knowledge-base entries this function matches, with both similarity scores; written only when both views reach 0.75 (an abstention writes nothing). Also lists the analyst's verdicts on matching functions (`analyst marked WRONG on a matching function in <sha>: ...`, `maid feedback`); a claim naming a KB label the analyst marked wrong there is not offered. A record with only verdict lines does not back an identity claim |

## Magic values in file.layout

`MZ+PE` (an MZ header whose `e_lfanew` points to a PE signature), `MZ`, `ELF`, `ZIP`, `GZIP`,
`7Z`, `RAR`, `CAB`, `PNG`, or `-` for none of these.

## Dynamic evidence (sandbox)

Records from a sandbox run, written by `maid sandbox ingest` (docs/SANDBOX.md), never by a model:
`dyn.run` (one per run: environment, result, whether patched, sources), `dyn.api` (up to 64 API
calls of one thread, caller addresses rebased into the static image), `dyn.fs`, `dyn.reg`,
`dyn.proc`, `dyn.net`, `dyn.memdump` and `dyn.tripwire`. Each carries its source (`guest`,
`sinkhole`, `host`, `vmi`, `tap`) and is derived from its `dyn.run`. Validator rules D1 to D3
apply to claims that cite them.

# MCP server and Claude Code plugin

`maid mcp` speaks MCP (JSON-RPC over stdio). Any MCP client can drive it. With Claude Code:

```bash
pip install -e .            # so `maid` is on PATH
claude mcp add maid -- maid mcp
```

The repository is also a Claude Code plugin (`.claude-plugin/plugin.json`, `.mcp.json` and the
`dissect-binary` skill in `skills/`). Workspaces, one per opened binary, live in `$MAID_HOME`
(default `~/.cache/maid`).

Results that carry text from the sample are fenced as data (`<<<SAMPLE DATA ...>>>`), and JSON
results carry a second content item saying the same, because the client is a model that the
sample's strings may try to steer. `maid_dissect` accepts only endpoints on this machine unless
the user has run `maid grant remote-endpoint` (see [USAGE.md](USAGE.md#maid-grant-maid-audit)).

Limits, because the client may have read the sample: `workers` is 1 to 16 per role, `timeout`
at most a week and `model_wait` an hour; `disasm.range` and `junk.view` cover at most 64 KiB per
call; at most four binaries stay open (the least recently used idle one is closed, and a fifth
is refused while all four are running); a dissection without `resume` never deletes an earlier
run but starts a new workspace (`<sha>-2.db`, ...), and reopening a binary picks its latest. Set
`MAID_ROOTS` (folders separated by `:`) to let `maid_open` read only inside them. Large JSON
results are cut inside their lists, so they always parse.

## Tools

Every tool except `maid_open` takes an optional `binary`: a sha256 prefix of a binary opened
earlier. Without it, the last binary opened is used.

| Tool | Arguments | Returns |
|---|---|---|
| `maid_open` | `path` | format, architecture, sections, sha256. Opens a PE, ELF, Mach-O or COFF object read-only; inflated files are cut at their padding |
| `maid_tool` | `tool`, `args` | runs one evidence tool (see [TOOLS.md](TOOLS.md)); returns evidence IDs with previews to cite |
| `maid_evidence` | `ev` | one evidence record in full |
| `maid_validate` | `claim` | checks a claim with maid's citation rules: `{"claim", "kind", "confidence", "cites": [{"ev", "addr", "quote"}]}` |
| `maid_dissect` | `model`, `provider`, `judge_provider`, `effort`, `endpoint`, `model_name`, `workers`, `timeout`, `judge`, `judge_endpoint`, `judge_model_name`, `fallback_endpoint`, `fallback_model_name`, `model_wait`, `risky`, `trace_runs`, `trace_evidence`, `resume`, `retry_blocked`, `wait` | starts the whole kanban loop in the background and returns its workspace; `risky` is the risky-or-unknown-software switch, on unless the client sends `false`, and even then the binary runs (confined, to check claims) only if the user marked this exact file trusted in a terminal (`maid trust add`, which no MCP tool can do) and no malware signal matches (docs/TRACE.md); with `wait`, blocks until it ends and returns status, time and coverage. `provider` anthropic or openai sends the evidence to that company: the MCP server never prompts, so the user grants it first in a terminal (`maid grant remote-endpoint --for https://api.anthropic.com`, or `https://api.openai.com/v1`); keys come from the server's environment only |
| `maid_board` | `limit` | tasks per state, coverage, and the dissection's progress or result |
| `maid_thread` | `task` | one task's thread |
| `maid_report` | `section`, `page` | the cited Markdown report. A report longer than one page comes as its opening, its summary sections and a table of every section with its size; then any section by name, page by page (50,000 characters a page). Nothing is cut without a note saying so |
| `maid_story` | `section`, `page` | the run told as a timeline from the entry point, each step a verified claim with its citations and tags; paged like the report |
| `maid_diff` | `old`, `new` | two opened, dissected binaries compared: matched functions and only what changed, cited on each side |
| `maid_close` | | closes an opened binary and frees its memory; its workspace stays |
| `maid_claims` | `task` | the run's claims with their IDs (`c:...`), whether the report keeps them, and the analyst's verdict if any |
| `maid_propose_verdict` | `claim`, `verdict`, `why`, `correction`, `name` | queues a verdict on one claim (right or wrong; with wrong, a correction or the function's real name) as pending. It changes nothing: the user applies it on a terminal with `maid feedback accept` (see [USAGE.md](USAGE.md#maid-feedback)). At most 200 wait at once |

A client model can work two ways. It can call `maid_dissect` and read `maid_report`. Or it can
do the analysis itself with `maid_tool` and `maid_evidence`, and check each of its own
statements with `maid_validate`, so its claims meet the same citation rules as maid's.

Claims use the same kinds as maid's own: `identity` (needs a `sig.match` record or two code
records), `behavior`, `data`, `relation` and `hypothesis`.

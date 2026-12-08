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

## Tools

Every tool except `maid_open` takes an optional `binary`: a sha256 prefix of a binary opened
earlier. Without it, the last binary opened is used.

| Tool | Arguments | Returns |
|---|---|---|
| `maid_open` | `path` | format, architecture, sections, sha256. Opens a PE, ELF, Mach-O or COFF object read-only; inflated files are cut at their padding |
| `maid_tool` | `tool`, `args` | runs one evidence tool (see [TOOLS.md](TOOLS.md)); returns evidence IDs with previews to cite |
| `maid_evidence` | `ev` | one evidence record in full |
| `maid_validate` | `claim` | checks a claim with maid's citation rules: `{"claim", "kind", "confidence", "cites": [{"ev", "addr", "quote"}]}` |
| `maid_dissect` | `model`, `endpoint`, `model_name`, `workers`, `timeout`, `judge`, `judge_endpoint`, `judge_model_name`, `fallback_endpoint`, `fallback_model_name`, `model_wait`, `resume`, `retry_blocked` | runs the whole kanban loop; returns status, time and coverage |
| `maid_board` | `limit` | tasks per state and coverage |
| `maid_thread` | `task` | one task's thread |
| `maid_report` | | the cited Markdown report |

A client model can work two ways. It can call `maid_dissect` and read `maid_report`. Or it can
do the analysis itself with `maid_tool` and `maid_evidence`, and check each of its own
statements with `maid_validate`, so its claims meet the same citation rules as maid's.

Claims use the same kinds as maid's own: `identity` (needs a `sig.match` record or two code
records), `behavior`, `data`, `relation` and `hypothesis`.

#!/bin/bash
# mem: 2
# Arm A of the head-to-head (PROTOCOL.md): Ghidra + a hosted frontier model, the same good workflow
# as arm B, held to the same token budget per binary. PAID: it refuses to start unless SPEND_OK=yes
# and a key is in $KEY_ENV. Only the seventeen bench programs' decompiled C leaves the machine.
# Needs job-rebuild-v1-9b.sh to have run (Ghidra exports and maid's token use). Not queued: Heather
# decides when to spend. Rough cost at Claude Sonnet 5.5 list prices: the 9B job's tokens per binary
# times 17 binaries; `h2h.py cost` on the 9B job's output gives the token count to price first.
set -u
REPO=${REBUILD_REPO:-${W:-$HOME}/rebuild}
O=${E:-$HOME/Downloads/CLAUDEHOME/maid-eval}/rebuild-v1
PY=${PY:-python3}
API=${API:-anthropic}                       # anthropic | openai
MODEL=${MODEL:-claude-sonnet-5-5}
ENDPOINT=${A_ENDPOINT:-https://api.anthropic.com/v1}
KEY_ENV=${KEY_ENV:-ANTHROPIC_API_KEY}
B=$REPO/bench/rebuild
[ "${SPEND_OK:-}" = yes ] || { echo "arm A costs money: set SPEND_OK=yes to run it"; exit 1; }
[ -n "${!KEY_ENV:-}" ] || { echo "no API key in \$$KEY_ENV"; exit 1; }
P=${PROGS:-"dates huffman lru csvstat stackvm utf8 bigfact glob ledger maze roman bracket jo xxhsum cmark xq astyle"}
for p in $P; do
  [ -s "$O/A/$p/claims.jsonl" ] || [ ! -s "$O/ghidra/$p.json" ] && continue
  bud=$($PY "$B/h2h.py" budget --runs "$O/maid" --program "$p")
  [ "${bud:-0}" -gt 0 ] || continue
  $PY "$B/baseline.py" describe --ghidra "$O/ghidra/$p.json" --endpoint "$ENDPOINT" --api "$API" --model-name "$MODEL" \
      --key-env "$KEY_ENV" --allow-remote --arm A --workflow good --token-budget "$bud" --program "$p" \
      --functions-from "$O/maid/$p/report.json" --out "$O/A/$p" > "$O/A-$p.log" 2>&1
done
$PY "$B/h2h.py" cost --arm "C=$O/maid/{p}" --arm "B=$O/B/{p}" --arm "A=$O/A/{p}"
echo "remake the blind sheets with arm A: move $O/blind aside and rerun step 6 of job-rebuild-v1-9b.sh"

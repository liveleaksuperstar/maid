# timeout: 43200
# mem: 5
# Cross-family judge test (thread "Judge the 9B with a different model family"). No new claims: the
# graded banks are replayed with only the judge swapped, so every arm rules on the same claims.
# Arms, each served in turn on :8081 with the runner's `serve` (as job 87):
#   gemma4   - Gemma 4 E4B instruct Q4_0 (Google)       $JM/gemma-4-E4B-it-Q4_0.gguf
#   granite4 - Granite 4.0 H-Tiny Q4_K_M (IBM)          $JM/granite-4.0-h-tiny-Q4_K_M.gguf
#   qwen9b   - the stock Qwen3.5-9B (the self-judge baseline, today's code), $QWEN9B_GGUF
# Banks: hb9-* / hb4-* (held-out, 9B and 4B claims) in banks/ beside this file, plus the five graded combo
# banks in the repo. Every arm uses --judge-votes 3, so each claim gets a vote share (a graded score).
# Needs: maid at feat/cross-family-judge (or main once landed), the held-out builds
# ($E/heldout/build from bench/heldout/build.sh), the models from fetch-judges.sh (no network here).
# Resumable: a finished replay file is skipped; a model that is missing or will not serve is skipped.
# RAM: replay is small; llama-server on the GPU as for every 9B job.
here=$(cd "$(dirname "$0")" && pwd)
R=${MAID_REPO:-$HOME/Downloads/CLAUDEHOME/maid}
JM=${JUDGE_MODELS:-$HOME/models/judges}
Q9=${QWEN9B_GGUF:-$(ls $HOME/models/*[Qq]wen3.5-9[Bb]*Q4_K_M*.gguf 2>/dev/null | head -1)}
O=$E/judgefamily; HB=${HELDOUT_BUILD:-$E/heldout/build}; B=$R/bench/accuracy
mkdir -p $O
[ -f $HB/rle.strip ] || (cd $R && bench/heldout/build.sh $HB > $O/heldout-build.log 2>&1) || true
replay() {  # arm bank-jsonl bank-db binary
  o=$O/$1/$(basename "$2" .jsonl).jsonl
  [ -s "$o" ] && return 0
  [ -f "$4" ] || { log "judgefamily $1: missing $4"; return 0; }
  $PY -m maid accuracy replay "$2" --db "$3" --binary "$4" --model openai --endpoint http://127.0.0.1:8081/v1 \
      --judge-votes 3 --out "$o.part" > "${o%.jsonl}.log" 2>&1 && mv "$o.part" "$o"
}
for arm in gemma4 granite4 qwen9b; do
  case $arm in
    gemma4) g=$JM/gemma-4-E4B-it-Q4_0.gguf;;
    granite4) g=$JM/granite-4.0-h-tiny-Q4_K_M.gguf;;
    qwen9b) g=$Q9;;
  esac
  [ -n "$g" ] && [ -f "$g" ] || { log "judgefamily $arm: no model ($g), skipped"; continue; }
  mkdir -p $O/$arm
  serve "$g" || { log "judgefamily $arm: server did not start, skipped"; continue; }
  curl -sf http://127.0.0.1:8081/v1/models > /dev/null || { log "judgefamily $arm: no answer on :8081, skipped"; continue; }
  for p in kvstore rle beacon tok; do
    replay $arm $here/banks/hb9-$p.jsonl $here/banks/hb9-$p.db $HB/$p.strip
    replay $arm $here/banks/hb4-$p.jsonl $here/banks/hb4-$p.db $HB/$p.strip
  done
  for bank in combo-9b-20261209-size combo-4b-20261209-size combo-4b-20261208 combo-4b-20261208-pr27 combo-4b-20261208-iter2; do
    replay $arm $B/$bank.jsonl $B/$bank.db $B/combo.strip
  done
  log "judgefamily $arm: $(ls $O/$arm/*.jsonl 2>/dev/null | wc -l) of 13 banks replayed"
done
(cd $R && $PY bench/judgefamily/compare.py $O --json $O/compare.json > $O/compare.md 2>&1) || true
stage judgefamily $O/compare.md $O/compare.json
stage_dir judgefamily-replays $O

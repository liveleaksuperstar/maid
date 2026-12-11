#!/bin/bash
# timeout: 172800
# mem: 5
# Rebuild-and-compare bench, first round, all local (no paid API, nothing leaves the machine):
# twelve held-out programs (progs/) and five real open-source tools (cmark, xxhsum, jo, astyle, xq).
# Runs inside the PC queue runner (serve, log, stage, $M9, $E, $PY), or alone with a 9B server
# already on $ENDPOINT. Needs: a checkout of maid with bench/rebuild at $REPO, gcc, and the prebuilt
# binaries tarball beside this file (so every machine reads the same bytes; no rustc/go needed).
# Optional: Ghidra (GHIDRA_HOME, for the code, report+code and baseline arms; skipped without it).
# Resumable: every step skips what it already wrote. Run as an ordinary user, never as root.
#  1. unpack binaries, write cases (the originals' outputs, run with no network) and the key
#  2. Ghidra export of each .strip (before the model server, so the JVM and the server never share RAM)
#  3. maid on each .strip with the 9B; claim sheets
#  4. arm B: Ghidra's C + the same 9B, good workflow, held to maid's token use (PROTOCOL.md)
#  5. rebuild with the 9B as the rewriter: arms none, source, report, then code, report+code, baseline
#  6. compare, score, coverage, blind head-to-head sheets, cost, keep-score calibration
set -u
here=$(cd "$(dirname "$0")" && pwd)
REPO=${REBUILD_REPO:-${W:-$HOME}/rebuild}
O=${E:-$HOME/Downloads/CLAUDEHOME/maid-eval}/rebuild-v1
PY=${PY:-python3}
ENDPOINT=${ENDPOINT:-http://127.0.0.1:8081/v1}
GH=${GHIDRA_HOME:-$HOME/ghidra}
command -v log > /dev/null || log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$O/job.log"; }
command -v stage > /dev/null || stage() { :; }
B=$REPO/bench/rebuild
[ -f "$B/rebuild.py" ] || { log "rebuild-v1: no bench/rebuild in $REPO"; exit 1; }
[ "$(id -u)" = 0 ] && { log "rebuild-v1: refusing to run as root"; exit 1; }
mkdir -p "$O"
cd "$REPO"

# 1
[ -s "$B/build/xq.strip" ] || tar xzf "$here/rebuild-v1-binaries.tar.gz" -C "$B"
(cd "$B/build" && sha256sum -c --quiet SHA256SUMS) || { log "rebuild-v1: binaries differ from the tarball's list"; exit 1; }
P=${PROGS:-"dates huffman lru csvstat stackvm utf8 bigfact glob ledger maze roman bracket jo xxhsum cmark xq astyle"}
todo=$(for p in $P; do [ -s "$B/build/cases/$p.jsonl" ] || echo $p; done)
[ -z "$todo" ] || $PY "$B/rebuild.py" cases --programs $todo > "$O/cases.log" 2>&1
$PY "$B/rebuild.py" key > /dev/null
big() { case $1 in cmark|xq|astyle|bracket|roman) echo 21600;; *) echo 7200;; esac; }

# 2
HAVE_GH=0
if [ -x "$GH/support/analyzeHeadless" ]; then
  HAVE_GH=1; mkdir -p "$O/ghidra"
  for p in $P; do
    [ -s "$O/ghidra/$p.json" ] && continue
    MAXMEM=2G "$GH/support/analyzeHeadless" "$O/ghidra/proj" "rb_$p" -import "$B/build/$p.strip" -overwrite \
      -scriptPath "$REPO/integrations/ghidra" -postScript maid_export_decompiled.py "$O/ghidra/$p.json" \
      -deleteProject > "$O/ghidra/$p.log" 2>&1 || log "rebuild-v1: ghidra failed on $p"
  done
else
  log "rebuild-v1: no Ghidra at $GH: the code, report+code and baseline arms are skipped"
fi

# 3
if command -v serve > /dev/null; then serve "$M9" || exit 1; fi
curl -sf "$ENDPOINT/models" > /dev/null 2>&1 || { sleep 60; curl -sf "$ENDPOINT/models" > /dev/null 2>&1; } \
  || { log "rebuild-v1: model server at $ENDPOINT did not answer"; exit 1; }
mkdir -p "$O/maid"
for p in $P; do
  r=$O/maid/$p
  [ -s "$r/claims.jsonl" ] && continue
  $PY -m maid eval "$B/build/$p.strip" "$B/build/$p.full" --out "$r" --resume --model openai --endpoint "$ENDPOINT" \
      --timeout "$(big $p)" > "$r.log" 2>&1
  [ $? = 3 ] && { log "rebuild-v1: $p model never answered (rerun)"; continue; }
  $PY -m maid accuracy sheet --db "$r/maid.db" --out "$r/claims.jsonl" --size 400 >> "$r.log" 2>&1
done

# 4  arm B (PROTOCOL.md): Ghidra + the same 9B, good workflow, held to the tokens maid used per binary
if [ $HAVE_GH = 1 ]; then
  mkdir -p "$O/B" "$O/B0"
  for p in $P; do
    [ -s "$O/B/$p/claims.jsonl" ] || [ ! -s "$O/ghidra/$p.json" ] && continue
    bud=$($PY "$B/h2h.py" budget --runs "$O/maid" --program "$p")
    [ "${bud:-0}" -gt 0 ] || { log "rebuild-v1: no maid usage for $p, arm B skipped"; continue; }
    $PY "$B/baseline.py" describe --ghidra "$O/ghidra/$p.json" --endpoint "$ENDPOINT" --out "$O/B/$p" --arm B \
        --workflow good --token-budget "$bud" --program "$p" --functions-from "$O/maid/$p/report.json" > "$O/B/$p.log" 2>&1
    if [ "${B0:-0}" = 1 ] && [ ! -s "$O/B0/$p/claims.jsonl" ]; then
      $PY "$B/baseline.py" describe --ghidra "$O/ghidra/$p.json" --endpoint "$ENDPOINT" --out "$O/B0/$p" --arm B0 \
          --workflow simple --token-budget "$bud" --program "$p" --functions-from "$O/maid/$p/report.json" > "$O/B0/$p.log" 2>&1
    fi
  done
fi

# 5  (16K context: about 26,000 characters of material plus 5,000 tokens of answer)
ARMS="none source report"
[ $HAVE_GH = 1 ] && ARMS="$ARMS code report+code baseline"
for arm in $ARMS; do
  $PY "$B/rebuild.py" rebuild --arm "$arm" --programs $P --runs "$O/maid" --code "$O/ghidra/{p}.json" \
      --baseline "$O/B/{p}/report.md" --endpoint "$ENDPOINT" --out "$O/rebuilt" \
      --prompt-chars 26000 --max-tokens 5000 > "$O/rebuild-$arm.log" 2>&1 || log "rebuild-v1: arm $arm stopped"
done

# 6
$PY "$B/rebuild.py" selftest > "$O/selftest.txt" 2>&1
for arm in $ARMS; do
  [ -d "$O/rebuilt/$arm" ] && $PY "$B/rebuild.py" compare --rebuilt "$O/rebuilt/$arm" > "$O/compare-$arm.log" 2>&1
done
$PY "$B/rebuild.py" score $(for a in $ARMS; do [ -s "$O/rebuilt/$a/scores.json" ] && echo "$O/rebuilt/$a"; done) \
    > "$O/score.txt" 2>&1
for p in $P; do $PY "$B/rebuild.py" coverage --run "$O/maid/$p" --prog "$p" --compact; done > "$O/coverage.jsonl" 2>/dev/null
# head-to-head sheets: C = maid, B = Ghidra + 9B (arm A joins when its paid job has run)
ARMSPEC="--arm C=$O/maid/{p}/claims.jsonl --summary C=$O/maid/{p}"
[ $HAVE_GH = 1 ] && ARMSPEC="$ARMSPEC --arm B=$O/B/{p}/claims.jsonl --summary B=$O/B/{p}/summary.md"
[ -d "$O/A" ] && ARMSPEC="$ARMSPEC --arm A=$O/A/{p}/claims.jsonl --summary A=$O/A/{p}/summary.md"
[ -s "$O/blind/key.json" ] || $PY "$B/blind.py" make $ARMSPEC --programs $P --out "$O/blind" > "$O/blind.log" 2>&1
$PY "$B/h2h.py" cost --arm "C=$O/maid/{p}" --arm "B=$O/B/{p}" > "$O/cost.txt" 2>&1
# calibration of maid's keep score against labels from the debug builds
for p in $P; do
  r=$O/maid/$p
  [ -s "$r/claims.jsonl" ] || continue
  [ -s "$r/replayed.jsonl" ] || $PY -m maid accuracy replay "$r/claims.jsonl" --db "$r/maid.db" \
      --model heuristic --calibration "$REPO/bench/accuracy/calibration-4b-combo.json" --binary "$B/build/$p.strip" --out "$r/replayed.jsonl" > "$r/replay.log" 2>&1
  dbg=""; [ -s "$B/build/$p.dbg" ] && dbg="--dbg $B/build/$p.dbg"
  [ -s "$r/labelled.jsonl" ] || $PY "$B/calib.py" label --sheet "$r/replayed.jsonl" --full "$B/build/$p.full" $dbg \
      --db "$r/maid.db" --program "$p" --out "$r/labelled.jsonl" >> "$O/calib-label.log" 2>&1
done
$PY "$B/calib.py" report "$O"/maid/*/labelled.jsonl --calibration "$REPO/bench/accuracy/calibration-4b-combo.json" \
    --blind "$O/blind" --json "$O/calib.json" > "$O/calib.txt" 2>&1
log "rebuild-v1: done (score.txt, coverage.jsonl, blind/ to grade)"
stage rebuild-v1 "$O/score.txt" "$O/selftest.txt" "$O/cost.txt" "$O/calib.txt" "$O/blind/behaviour-to-grade.jsonl" "$O/coverage.jsonl" "$O"/compare-*.log "$O/blind/claims-to-grade.jsonl" \
    "$O/blind/facets-to-grade.jsonl" "$O/blind/key.json"
# upload for grading: maid/<p>/{claims.jsonl,maid.db,report.json}, B/<p>/, rebuilt/*/*/{main.*,log.json}, rebuilt/*/scores.json

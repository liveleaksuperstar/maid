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
#  4. baseline: Ghidra's C + the same 9B, one function at a time, no maid
#  5. rebuild with the 9B as the rewriter: arms none, source, report, then code, report+code, baseline
#  6. compare, score, coverage, blind grading sheets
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

# 4
if [ $HAVE_GH = 1 ]; then
  for p in $P; do
    [ -s "$O/baseline/$p/claims.jsonl" ] || [ ! -s "$O/ghidra/$p.json" ] && continue
    $PY "$B/baseline.py" describe --ghidra "$O/ghidra/$p.json" --endpoint "$ENDPOINT" --out "$O/baseline/$p" \
        --program "$p" --functions-from "$O/maid/$p/report.json" > "$O/baseline/$p.log" 2>&1
  done
fi

# 5  (16K context: about 26,000 characters of material plus 5,000 tokens of answer)
ARMS="none source report"
[ $HAVE_GH = 1 ] && ARMS="$ARMS code report+code baseline"
for arm in $ARMS; do
  $PY "$B/rebuild.py" rebuild --arm "$arm" --programs $P --runs "$O/maid" --code "$O/ghidra/{p}.json" \
      --baseline "$O/baseline/{p}/report.md" --endpoint "$ENDPOINT" --out "$O/rebuilt" \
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
if [ $HAVE_GH = 1 ]; then
  $PY "$B/blind.py" make --arm "maid=$O/maid/{p}/claims.jsonl" --arm "baseline=$O/baseline/{p}/claims.jsonl" \
      --programs $P --out "$O/blind" > "$O/blind.log" 2>&1
else
  $PY "$B/blind.py" make --arm "maid=$O/maid/{p}/claims.jsonl" --programs $P --out "$O/blind" > "$O/blind.log" 2>&1
fi
log "rebuild-v1: done (score.txt, coverage.jsonl, blind/ to grade)"
stage rebuild-v1 "$O/score.txt" "$O/selftest.txt" "$O/coverage.jsonl" "$O"/compare-*.log "$O/blind/claims-to-grade.jsonl" \
    "$O/blind/facets-to-grade.jsonl" "$O/blind/key.json"
# upload for grading: maid/<p>/{claims.jsonl,maid.db,report.json}, baseline/<p>/, rebuilt/*/*/{main.*,log.json}, rebuilt/*/scores.json

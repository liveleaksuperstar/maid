#!/usr/bin/env bash
# Unattended checks of the second review's fixes (docs/DECISIONS.md, "Second review fixes"), for
# a machine with the toolchains and, optionally, a model server. Resumable: a step that finished
# leaves a marker and is skipped next time. Everything goes to $OUT; summary.txt has one line per
# step. No step needs a person or a Claude session.
#
#   bench/checks/checks.sh                    # rules-only steps, plus model steps if a server answers
#   MAID_ENDPOINT=http://127.0.0.1:8080/v1 MAID_MODEL=qwen3.5-9b bench/checks/checks.sh
#   OUT=~/Downloads/CLAUDEHOME/maid-eval/fable-checks bench/checks/checks.sh
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${OUT:-$HOME/Downloads/CLAUDEHOME/maid-eval/fable-checks}"
ENDPOINT="${MAID_ENDPOINT:-http://127.0.0.1:8080/v1}"
MODEL="${MAID_MODEL:-qwen3.5-9b}"
PY="${PYTHON:-python}"
mkdir -p "$OUT"
export MAID_KB="$OUT/kb.sqlite"
SUMMARY="$OUT/summary.txt"

note() { echo "$(date -Is) $*" | tee -a "$SUMMARY"; }
step() {  # step NAME COMMAND...: run once, log to $OUT/NAME.log, mark done
  local name="$1"; shift
  if [ -e "$OUT/$name.done" ]; then note "$name: done before, skipped"; return 0; fi
  local t0=$SECONDS
  if "$@" > "$OUT/$name.log" 2>&1; then
    touch "$OUT/$name.done"; note "$name: ok in $((SECONDS - t0))s"
  else
    note "$name: FAILED (exit $?) in $((SECONDS - t0))s, see $name.log"
  fi
}
counts() { "$PY" "$HERE/counts.py" "$1/maid.db" >> "$SUMMARY" 2>&1; }

note "checks at $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null) on $(hostname)"
step tests env MAID_SLOW=1 "$PY" -m pytest -q "$ROOT/tests"
step tests-clang env MAID_TEST_CC=clang "$PY" -m pytest -q "$ROOT/tests/test_fable_review.py" "$ROOT/tests/test_chunks_libcode.py"
# each probe builds on its own: a machine without rustc still runs the C and C++ steps
step build-cxx sh -c "cd '$OUT' && g++ -O2 -static '$HERE/cxx_probe.cpp' -o cxx_probe && strip -o cxx_probe.strip cxx_probe"
step build-long sh -c "cd '$OUT' && cc -O1 -fno-inline '$HERE/long_probe.c' -o long_probe"
RUST=0
if command -v rustc > /dev/null; then
  step build-rust sh -c "cd '$OUT' && rustc -O '$HERE/rust_probe.rs' -o rust_probe && strip -o rust_probe.strip rust_probe"
  [ -e "$OUT/build-rust.done" ] && RUST=1
else
  note "rust steps skipped: rustc is not installed (the C and C++ steps still run; kb pack skips its Rust pack)"
fi
if [ "$RUST" = 1 ]; then
  step rules-rust-nokb sh -c "rm -rf '$OUT/rust-nokb' && MAID_KB='$OUT/none.sqlite' maid run '$OUT/rust_probe.strip' --out '$OUT/rust-nokb' --quiet"
  [ -e "$OUT/rules-rust-nokb.done" ] && counts "$OUT/rust-nokb"
fi
step kb-pack maid kb pack all
if [ "$RUST" = 1 ]; then
  step rules-rust sh -c "rm -rf '$OUT/rust' && maid run '$OUT/rust_probe.strip' --out '$OUT/rust' --quiet"
  [ -e "$OUT/rules-rust.done" ] && counts "$OUT/rust"
fi
[ -e "$OUT/build-cxx.done" ] && step rules-cxx sh -c "rm -rf '$OUT/cxx' && maid run '$OUT/cxx_probe.strip' --out '$OUT/cxx' --quiet"
[ -e "$OUT/rules-cxx.done" ] && counts "$OUT/cxx"

if curl -sf -m 5 "$ENDPOINT/models" > /dev/null; then
  # each model run is capped (MODEL_TIMEOUT seconds, default 1200) so one binary never holds the GPU
  # for hours; a capped run still counts: summary.txt shows how far it got
  M=(--model openai --endpoint "$ENDPOINT" --model-name "$MODEL" --timeout "${MODEL_TIMEOUT:-1200}")
  [ -e "$OUT/build-long.done" ] && step model-long sh -c "rm -rf '$OUT/m-long' && { maid run '$OUT/long_probe' --out '$OUT/m-long' --quiet ${M[*]}; [ -e '$OUT/m-long/maid.db' ]; }"
  [ -e "$OUT/model-long.done" ] && counts "$OUT/m-long"
  if [ "$RUST" = 1 ]; then
    step model-rust sh -c "rm -rf '$OUT/m-rust' && { maid run '$OUT/rust_probe.strip' --out '$OUT/m-rust' --quiet ${M[*]}; [ -e '$OUT/m-rust/maid.db' ]; }"
    [ -e "$OUT/model-rust.done" ] && counts "$OUT/m-rust"
  fi
  step model-ls sh -c "rm -rf '$OUT/m-ls' && { maid run /bin/ls --out '$OUT/m-ls' --quiet ${M[*]}; [ -e '$OUT/m-ls/maid.db' ]; }"
  [ -e "$OUT/model-ls.done" ] && counts "$OUT/m-ls"
else
  note "no model server at $ENDPOINT: model steps skipped (start one with maid serve, then run again)"
fi
note "finished; results in $OUT"

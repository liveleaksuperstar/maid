#!/usr/bin/env bash
# One command from nothing to your own fine-tuned model: generate programs with answer keys, let
# the untuned model analyse them, grade its claims, build the data, train, export and measure
# (docs/FINETUNE.md, "Your own model"). Everything it makes stays in OUT, on your machine.
#
#   bench/finetune/train-own.sh MODEL OUT --llama-cpp DIR [--programs N] [--sources FILE]...
#       [--gguf BASE.gguf] [--quant Q4_K_M] [--no-eval] [-- train.py args]
#
#   MODEL      a Hugging Face id or checkpoint folder (Qwen/Qwen3.5-4B, Qwen/Qwen3.5-9B, ...)
#   OUT        everything: programs/, corpus/ (your projects), data/, run/, gguf/, compare.md
#   --programs self-play programs to generate (default 60; 120 or more for a real run)
#   --sources  your own projects, in bench/corpus/sources.json's format (repeatable); fetched with
#              git into OUT/src (the only step that needs the network), then built several ways
#   --gguf     the untuned model as a GGUF for the data runs (default: converted from MODEL into
#              OUT/gguf, the same file the tuned model is compared against)
#
# Needs: maid installed (pip install -e .), gcc or clang, llama.cpp built (llama-server,
# llama-quantize) and a December 2026 or newer checkout for the converter, and the training
# packages (docs/FINETUNE.md, step 0). Every step resumes, so after a crash or power cut run the
# same command again.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
[ $# -ge 2 ] || { sed -n '2,21p' "$0"; exit 2; }
model=$1 out=$2; shift 2
llama=${LLAMA_CPP:-} n=60 gguf= quant=Q4_K_M eval=--eval sources=() files=() extra=()
while [ $# -gt 0 ]; do
  case $1 in
    --llama-cpp) llama=$2; shift 2 ;;
    --programs) n=$2; shift 2 ;;
    --sources) files+=("$(realpath "$2")"); sources+=(--sources "$(realpath "$2")"); shift 2 ;;
    --gguf) gguf=$2; shift 2 ;;
    --quant) quant=$2; shift 2 ;;
    --no-eval) eval=; shift ;;
    --) shift; extra=("$@"); break ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
[ -n "$llama" ] || { echo "give --llama-cpp DIR (a built llama.cpp checkout)" >&2; exit 2; }
py=${PYTHON:-python3}
port=${PORT:-8091}
mkdir -p "$out"
out=$(realpath "$out")
if git -C "$out" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "refusing: $out is inside a git work tree; keep training output out of repositories" >&2
  exit 2
fi
name=$(basename "$model" | tr '[:upper:]' '[:lower:]')
log() { echo "[train-own] $*" >&2; }

# 1. the untuned model as a GGUF: it writes the claims the data is made from
if [ -z "$gguf" ]; then
  gguf="$out/gguf/$name-control-$quant.gguf"
  [ -s "$gguf" ] || "$py" "$here/export.py" --model "$model" --out "$out/gguf" --llama-cpp "$llama" \
      --quant "$quant" --control --name "$name-maid"
fi

# 2. programs with answer keys: generated, and your own projects
corpora=("$out/programs")
[ -e "$out/programs/.done" ] || {
  "$py" "$root/bench/selfplay/selfplay.py" gen --out "$out/programs" --n "$n" --builds 2 --cc "${CC_LIST:-gcc,clang}"
  touch "$out/programs/.done"; }
if [ ${#sources[@]} -gt 0 ]; then
  corpora+=("$out/corpus")
  [ -e "$out/corpus/.done" ] || {
    names=$("$py" -c 'import json,sys; print(",".join(x["name"] for f in sys.argv[1:] for x in json.load(open(f))["sources"]))' \
        "${files[@]}")
    "$py" "$root/bench/corpus/corpus.py" fetch --src "$out/src" "${sources[@]}" --only "$names"
    "$py" "$root/bench/corpus/corpus.py" build --src "$out/src" --out "$out/corpus" "${sources[@]}" --only "$names" --builds 2
    touch "$out/corpus/.done"; }
fi

# 3. the untuned model analyses every build (recorded), the grader checks its claims
# maid serve: the context, slot and memory settings maid's runs expect, with its memory cap. It uses
# the llama-server on PATH; another binary needs your `maid grant memory-limits` (its own process
# group, so stopping it stops llama-server too)
pid=
stop() { [ -z "$pid" ] || { kill -- -"$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; pid=; }; }
trap stop EXIT
for c in "${corpora[@]}"; do
  [ -e "$c/.graded" ] && continue
  if [ -z "$pid" ]; then
    setsid ${MAID:-maid} serve "$gguf" --port "$port" ${SERVE_ARGS:-} > "$out/server-data.log" 2>&1 &
    pid=$!
    for _ in $(seq 300); do
      curl -sf "http://127.0.0.1:$port/health" >/dev/null && break
      kill -0 "$pid" 2>/dev/null || break
      sleep 2
    done
    curl -sf "http://127.0.0.1:$port/health" >/dev/null || { echo "maid serve did not start: $out/server-data.log" >&2; exit 1; }
  fi
  "$py" "$root/bench/selfplay/selfplay.py" run "$c" --record --accept-partial -- --model openai \
      --endpoint "http://127.0.0.1:$port/v1" --timeout "${RUN_TIMEOUT:-1800}"
  if [ -z "$(find "$c" -path '*/record/*' -type f -print -quit)" ]; then
    echo "no model replies were recorded in $c: see $out/server-data.log (delete $c/*/runs to run again)" >&2
    exit 1
  fi
  "$py" "$root/bench/selfplay/selfplay.py" grade "$c"
  touch "$c/.graded"
done
stop

# 4. data: judge examples and the model's own claims with the false ones taken out
[ -s "$out/data/train.jsonl" ] || "$py" "$here/data.py" "${corpora[@]}" --out "$out/data"
[ -s "$out/data/train.jsonl" ] || { echo "no training examples: the grader decided none of the model's claims" \
    "(more --programs, or see $out/data)" >&2; exit 1; }

# 5. train, export the tuned GGUF next to the control, judge both
"$here/retrain.sh" "$model" "$out/data" "$out" --llama-cpp "$llama" --quant "$quant" $eval \
    ${extra[@]+-- "${extra[@]}"}
log "done: $out/gguf/$name-maid-$quant.gguf (serve it with: maid serve $out/gguf/$name-maid-$quant.gguf)"

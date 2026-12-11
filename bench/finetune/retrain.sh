#!/usr/bin/env bash
# One command: fine-tune any Hugging Face causal LM on maid's data, export it, and judge it against
# its own untuned control (docs/FINETUNE.md, "Another base model").
#
#   bench/finetune/retrain.sh MODEL DATA OUT [--llama-cpp DIR] [--quant Q4_K_M] [--eval] [-- train.py args]
#
#   MODEL  a checkpoint folder or a Hugging Face id (Qwen/Qwen3.5-4B, meta-llama/Llama-3.2-3B-Instruct, ...)
#   DATA   a data.py folder (train.jsonl, test.jsonl): plain chats, no tokenizer baked in, so the same
#          folder trains any model
#   OUT    run folder: OUT/run (adapter, checkpoints, train_log.jsonl), OUT/gguf (tuned + control GGUF),
#          OUT/judge-{tuned,control}.json and OUT/compare.md with --eval
#
# Every step resumes: training continues after its last step-N checkpoint, export skips GGUFs that
# exist, evaluation skips JSON that exists. So after a crash or power cut, run the same command again.
# --eval starts llama-server (from --llama-cpp, port $PORT, default 8091) for each GGUF in turn.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[ $# -ge 3 ] || { sed -n '2,16p' "$0"; exit 2; }
model=$1 data=$2 out=$3; shift 3
llama=${LLAMA_CPP:-} quant=Q4_K_M eval=0 extra=()
while [ $# -gt 0 ]; do
  case $1 in
    --llama-cpp) llama=$2; shift 2 ;;
    --quant) quant=$2; shift 2 ;;
    --eval) eval=1; shift ;;
    --) shift; extra=("$@"); break ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
py=${PYTHON:-python3}
mkdir -p "$out"
[ -s "$data/train.jsonl" ] || { echo "$data/train.jsonl missing: build it with bench/finetune/data.py" >&2; exit 2; }

if [ ! -f "$out/run/adapter/adapter_model.safetensors" ]; then
  "$py" "$here/train.py" --model "$model" --data "$data" --out "$out/run" ${extra[@]+"${extra[@]}"}
fi
[ -n "$llama" ] || { echo "adapter: $out/run/adapter (give --llama-cpp to export a GGUF)"; exit 0; }

name=$(basename "$model" | tr '[:upper:]' '[:lower:]')
"$py" "$here/export.py" --model "$model" --adapter "$out/run/adapter" --out "$out/gguf" \
    --llama-cpp "$llama" --quant "$quant" --control --name "$name-maid"
[ $eval = 1 ] || exit 0

port=${PORT:-8091}
server=$(ls "$llama"/build/bin/llama-server 2>/dev/null || command -v llama-server)
for which in maid control; do
  j="$out/judge-$([ $which = maid ] && echo tuned || echo control).json"
  [ -s "$j" ] && continue
  "$server" -m "$out/gguf/$name-$which-$quant.gguf" --port "$port" -c "${CTX:-12288}" -ngl 99 \
      --jinja > "$out/server-$which.log" 2>&1 &
  pid=$!
  trap 'kill $pid 2>/dev/null || true' EXIT
  for _ in $(seq 300); do curl -sf "http://127.0.0.1:$port/health" >/dev/null && break; sleep 2; done
  "$py" "$here/evaluate.py" judge --endpoint "http://127.0.0.1:$port/v1" --model-name "$name" --data "$data" \
      --label "$([ $which = maid ] && echo tuned || echo control)" --json "$j.part"
  mv "$j.part" "$j"
  kill $pid; wait $pid 2>/dev/null || true
done
"$py" "$here/evaluate.py" compare "$out/judge-control.json" "$out/judge-tuned.json" | tee "$out/compare.md"

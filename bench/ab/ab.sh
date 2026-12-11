#!/usr/bin/env bash
# A/B arms for the changes that need a model to measure (docs/DECISIONS.md, "Accuracy work after the
# third review"): the abstaining judge, reason-first, both together, a second model as an abstaining
# judge, computed values for the writer, and judge disputes kept out of the ledger. One run per arm
# and program, each recorded (--record-dir) so the gate can be replayed on it later without a model.
# Resumable: a finished step leaves a marker. Nothing here needs a person or a Claude session; the
# grading afterwards does (docs/ACCURACY.md, bench/heldout/README.md).
#
#   MAID_ENDPOINT=http://127.0.0.1:8080/v1 MAID_MODEL=qwen3.5-9b bench/ab/ab.sh
#   ARMS="base abstain" SETS="heldout" bench/ab/ab.sh           # fewer arms or sets
#   JUDGE_ENDPOINT=http://127.0.0.1:8081/v1 JUDGE_MODEL=qwen3.5-4b bench/ab/ab.sh   # adds judge4b-abstain
#   SEEDS="1 2" bench/ab/ab.sh                                    # a second seed per arm (writer variance)
#   ARMS="base large" MAID_MODEL=NAME MAID_ENDPOINT=http://HOST:8000/v1 bench/ab/ab.sh   # a large-context model
#
# Sets: combo (bench/accuracy, in-sample), heldout (bench/heldout/build), obf (the obfuscated held-out
# builds, OBF_DIR, default bench/obfuscated/build; variants in OBF_VARIANTS). Build them first with
# bench/heldout/build.sh and bench/obfuscated/build.sh.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${OUT:-$HOME/Downloads/CLAUDEHOME/maid-eval/ab}"
ENDPOINT="${MAID_ENDPOINT:-http://127.0.0.1:8080/v1}"
MODEL="${MAID_MODEL:-qwen3.5-9b}"
PY="${PYTHON:-python}"
ARMS="${ARMS:-base abstain reason reason-abstain values ledger-off}"
SETS="${SETS:-combo heldout}"
SEEDS="${SEEDS:-1}"
OBF_DIR="${OBF_DIR:-$ROOT/bench/obfuscated/build}"
OBF_VARIANTS="${OBF_VARIANTS:-plain all}"
[ -n "${JUDGE_ENDPOINT:-}" ] && ARMS="$ARMS judge4b-abstain"
mkdir -p "$OUT"
SUMMARY="$OUT/summary.txt"
note() { echo "$(date -Is) $*" | tee -a "$SUMMARY"; }

flags() {  # the one thing each arm changes
  case "$1" in
    base) echo "--judge-abstain off" ;;
    abstain) echo "--judge-abstain on" ;;
    reason) echo "--judge-abstain off --reason-first" ;;
    reason-abstain) echo "--judge-abstain on --reason-first" ;;
    values) echo "--judge-abstain off --values on" ;;
    ledger-off) echo "--judge-abstain off --ledger-disputes off" ;;
    large) echo "--judge-abstain off --limits large" ;;  # not in the default arms: needs 64K tokens of context
    judge4b-abstain) echo "--judge-abstain on --judge-endpoint $JUDGE_ENDPOINT --judge-model-name ${JUDGE_MODEL:-qwen3.5-4b}" ;;
    *) echo "unknown arm $1" >&2; return 1 ;;
  esac
}

programs() {  # lines of: name stripped unstripped
  case "$1" in
    combo) echo "combo $ROOT/bench/accuracy/combo.strip $ROOT/bench/accuracy/combo.full" ;;
    heldout) for p in kvstore rle beacon tok; do
               echo "$p $ROOT/bench/heldout/build/$p.strip $ROOT/bench/heldout/build/$p.full"; done ;;
    obf) for v in $OBF_VARIANTS; do for p in kvstore rle beacon tok; do
           echo "$p-$v $OBF_DIR/$p-$v.strip $OBF_DIR/$p-$v.full"; done; done ;;
    *) echo "unknown set $1" >&2; return 1 ;;
  esac
}

note "A/B at $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null) on $(hostname): arms [$ARMS] sets [$SETS] seeds [$SEEDS] model $MODEL"
for seed in $SEEDS; do for arm in $ARMS; do
  f="$(flags "$arm")" || continue
  for set in $SETS; do
    programs "$set" | while read -r name strip full; do
      d="$OUT/s$seed/$arm/$name"
      if [ -e "$d/done" ]; then continue; fi
      if [ ! -e "$strip" ]; then note "$arm/$name: $strip is missing (build the set first), skipped"; continue; fi
      rm -rf "$d"; mkdir -p "$d"
      t0=$SECONDS
      # shellcheck disable=SC2086
      if "$PY" -m maid eval "$strip" "$full" --out "$d" --model openai --endpoint "$ENDPOINT" --model-name "$MODEL" \
            --model-seed "$seed" --record-dir "$d/rec" $f > "$d/eval.log" 2>&1 \
         && "$PY" -m maid accuracy sheet --db "$d/maid.db" --out "$d/claims.jsonl" --size 400 \
            $(for b in "$ROOT"/bench/accuracy/*.jsonl; do [ "$set" = combo ] && printf -- '--known %s ' "$b"; done) \
            >> "$d/eval.log" 2>&1; then
        touch "$d/done"
        note "s$seed $arm/$name: ok in $((SECONDS - t0))s, $(grep -c . "$d/claims.jsonl") claims to grade"
      else
        note "s$seed $arm/$name: FAILED in $((SECONDS - t0))s, see $d/eval.log"
      fi
    done
  done
done; done
note "done. Grade each claims.jsonl (\"true\": null rows) with the arm hidden, then for two arms:"
note "  maid accuracy score A.jsonl ; maid accuracy compare A.jsonl --other B.jsonl"

#!/bin/sh
# Build the held-out bench: four programs maid's rules, notes and prompts were never written
# against. Each gets a .full (with symbols, the grader's answer key) and a .strip (what maid reads).
# Usage: bench/heldout/build.sh [OUTDIR]   (default: bench/heldout/build, which git ignores)
set -e
cd "$(dirname "$0")"
out=${1:-build}
mkdir -p "$out"
for n in kvstore rle beacon tok; do
  ${CC:-gcc} -O1 -fno-inline -w -o "$out/$n.full" $n.c
  cp "$out/$n.full" "$out/$n.strip" && strip "$out/$n.strip"
done
${CC:-gcc} --version | head -1 > "$out/COMPILER"
echo "built in $out with $(cat "$out/COMPILER")"

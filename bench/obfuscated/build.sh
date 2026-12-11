#!/bin/sh
# Build the obfuscated held-out bench: bench/heldout's four programs, five ways each, with clang and
# the OLLVM-style pass plugin in Obf.cpp. Needs clang and LLVM development headers of the same major
# version (Ubuntu: llvm-18-dev). Writes OUTDIR/<prog>-<variant>.full (answer key) and .strip.
#   plain  no obfuscation: the same-compiler control (bench/heldout's own baseline is gcc)
#   sub    instruction substitution: add/sub/and/or/xor as mixed boolean-arithmetic
#   bcf    bogus control flow: every block behind an opaque predicate, x*(x+1) & 1 == 0
#   fla    control-flow flattening: one dispatcher, a state variable with random block ids
#   all    sub + bcf + fla
# Usage: bench/obfuscated/build.sh [OUTDIR]   (default bench/obfuscated/build)
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/build}
cfg=${LLVM_CONFIG:-llvm-config-18}
mkdir -p "$out"
clang++ -shared -fPIC -O2 $($cfg --cxxflags) "$here/Obf.cpp" -o "$out/obf.so" $($cfg --ldflags)
for n in kvstore rle beacon tok; do
  src="$here/../heldout/$n.c"
  ${CC:-clang} -O1 -fno-inline -w -o "$out/$n-plain.full" "$src"
  MAID_OBF_SUBST=1 ${CC:-clang} -O1 -fno-inline -w -fpass-plugin="$out/obf.so" -o "$out/$n-sub.full" "$src"
  MAID_OBF_BOGUS=1 ${CC:-clang} -O1 -fno-inline -w -fpass-plugin="$out/obf.so" -o "$out/$n-bcf.full" "$src"
  MAID_OBF_FLATTEN=1 ${CC:-clang} -O1 -fno-inline -w -fpass-plugin="$out/obf.so" -o "$out/$n-fla.full" "$src"
  MAID_OBF_SUBST=1 MAID_OBF_BOGUS=1 MAID_OBF_FLATTEN=1 ${CC:-clang} -O1 -fno-inline -w \
      -fpass-plugin="$out/obf.so" -o "$out/$n-all.full" "$src"
done
for f in "$out"/*.full; do cp "$f" "${f%.full}.strip" && strip "${f%.full}.strip"; done
${CC:-clang} --version | head -1 > "$out/COMPILER"
echo "built in $out with $(cat "$out/COMPILER")"

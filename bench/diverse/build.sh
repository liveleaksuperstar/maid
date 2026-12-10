#!/bin/sh
# Build the diverse held-out bench: ten small programs in C (four optimisation levels), C++, Rust and
# Go, as ELF and as 64-bit and 32-bit Windows PE. Each gets NAME.full (symbols: the grader's answer
# key) and NAME.strip (what maid reads). The PE pair needs zig (pip install ziglang) for its bundled
# MinGW; Rust and Go need their toolchains. Prebuilt binaries are published with each results round
# so a machine that only runs maid needs none of them.
# Usage: bench/diverse/build.sh [OUTDIR]   (default: bench/diverse/build, which git ignores)
set -e
cd "$(dirname "$0")"
out=${1:-build}
mkdir -p "$out"
CC=${CC:-gcc}; CXX=${CXX:-g++}; ZIG=${ZIG:-python3 -m ziglang}
elf() { cp "$out/$1.full" "$out/$1.strip" && strip "$out/$1.strip"; }
$CC -O2 -w -o "$out/ini.full" ini.c && elf ini
$CC -Os -w -o "$out/b64.full" b64.c && elf b64
$CC -O0 -w -o "$out/sched.full" sched.c && elf sched
$CC -O3 -w -o "$out/bits.full" bits.c && elf bits
$CXX -O1 -w -fno-inline -o "$out/shapes.full" shapes.cpp && elf shapes
$CXX -O2 -w -o "$out/wordfreq.full" wordfreq.cpp && elf wordfreq
rustc --edition 2021 -C opt-level=1 -C panic=abort -C debuginfo=0 -C link-arg=-lc -o "$out/ring.full" ring.rs && elf ring
(GOFLAGS=-trimpath CGO_ENABLED=0 go build -o "$out/luhn.full" luhn.go) && \
  (GOFLAGS=-trimpath CGO_ENABLED=0 go build -ldflags="-s -w" -o "$out/luhn.strip" luhn.go)
$ZIG cc -target x86_64-windows-gnu -O1 -fno-inline -w -o "$out/serial.full.exe" serial.c
$ZIG cc -target x86_64-windows-gnu -O1 -fno-inline -w -s -o "$out/serial.strip.exe" serial.c
$ZIG cc -target x86-windows-gnu -O1 -fno-inline -w -o "$out/unlz.full.exe" unlz.c
$ZIG cc -target x86-windows-gnu -O1 -fno-inline -w -s -o "$out/unlz.strip.exe" unlz.c
find "$out" -name "*.pdb" -delete; find "$out" -name "*.rcgu.o" -delete
{ $CC --version | head -1; $CXX --version | head -1; rustc --version; go version; echo "zig $($ZIG version)"; } > "$out/COMPILERS"
echo "built in $out"; cat "$out/COMPILERS"

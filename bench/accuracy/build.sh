#!/bin/sh
# Rebuild combo.full / combo.strip from tests/fixtures: each fixture's main renamed to main_<name>,
# drv.c calls them all. The committed binaries were built with gcc 16.2.1 -O1 -fno-inline; another
# compiler gives a different binary, and the graded bank's claims are about the committed one.
set -e
cd "$(dirname "$0")"
src=../../tests/fixtures
for n in anti crypto fields flow globals hashes inject sample shared switch vm; do
  gcc -O1 -fno-inline -Dmain=main_$n -c -o $n.o $src/$n.c
done
gcc -O1 -fno-inline -w -o combo.full drv.c anti.o crypto.o fields.o flow.o globals.o hashes.o inject.o sample.o shared.o switch.o vm.o -lm
cp combo.full combo.strip && strip combo.strip
rm -f *.o

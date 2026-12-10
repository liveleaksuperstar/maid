"""Reproduce the opcode result: build tests/fixtures/vm.c 20 ways, check 14 opcode claims on each.
Usage: python opcode260.py /path/to/maid-checkout   (feat/symbolic-checks merged with feat/jump-tables)"""
import collections, itertools, os, subprocess, sys, tempfile
root = sys.argv[1]
sys.path.insert(0, os.path.join(root, "src"))
from maid.binary import Binary
from maid.vm import interpreters
from maid.claimcheck import Checker
SRC = os.path.join(root, "tests", "fixtures", "vm.c")
CL = [("Opcode 0x03 multiplies the accumulator by 3.", True), ("Opcode 0x04 doubles the accumulator.", False),
      ("Opcode 0x06 negates the accumulator.", False), ("Opcode 0x01 increments the accumulator.", False),
      ("Opcode 0x02 decrements the accumulator.", False), ("Opcode 0x08 halves the accumulator.", None),
      ("Opcode 0x07 triples the accumulator.", False), ("Opcode 0x05 negates the accumulator.", False),
      ("Opcode 0x04 advances the instruction pointer by 1 byte.", True),
      ("Opcode 0x06 advances the instruction pointer by 2 bytes.", True),
      ("Opcode 0x07 advances the instruction pointer by 2 bytes.", False),
      ("Opcode 0x02 advances the bytecode pointer by 2 bytes.", True),
      ("Opcode 0x08 advances the instruction pointer by 1 byte.", True),
      ("Opcode 0x05 advances the instruction pointer by 3 bytes.", False)]
tot, out = collections.Counter(), tempfile.mkdtemp()
for cc, opt, m in itertools.product(["gcc", "clang"], ["-O0", "-O1", "-O2", "-O3", "-Os"], [[], ["-m32"]]):
    exe = os.path.join(out, f"vm.{cc}{opt}{''.join(m)}")
    subprocess.run([cc, opt, *m, "-w", "-o", exe, SRC], check=True)
    b = Binary(exe); it = interpreters(b)[0]; ck = Checker(b)
    t = {"id": 1, "kind": "vm", "payload": {"dispatch": hex(it.dispatch), "func": it.func}}
    row = []
    for c, truth in CL:
        r = ck.check({"claim": c}, t).result
        k = "ungraded" if truth is None else ("right" if r != "unknown" and (r == "proved") == truth
                                              else ("unknown" if r == "unknown" else "WRONG"))
        tot[k] += 1; row.append(r[0] if k != "WRONG" else "X")
    print(f"{os.path.basename(exe):22s}", "".join(row))
print(dict(tot))

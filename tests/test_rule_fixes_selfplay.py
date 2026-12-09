"""Rule bugs the self-play grader found (PR 37): the interpreter's opcode bias, and an XOR-loop
false positive on index arithmetic."""

import os
import shutil
import subprocess

import pytest
from conftest import CC

from maid import vm
from maid.binary import Binary
from maid.tools import Tools
from maid.evidence import EvidenceStore
from maid.db import connect

# Lowest opcode 3: compilers subtract 3 (gcc `sub eax, 3`, clang `add`/`dec` forms) before the
# bounds check, so table entry i handles opcode i + 3.
VM_SRC = r"""
__attribute__((noinline)) int run(const unsigned char *pc) {
    int acc = 0, sp = 0, st[16];
    for (;;) {
        switch (*pc++) {
        case 3: acc += pc[0]; pc++; break;
        case 4: acc -= pc[0]; pc++; break;
        case 5: acc *= 3; break;
        case 6: st[sp++ & 15] = acc; break;
        case 7: acc = st[--sp & 15]; break;
        case 8: acc ^= pc[0]; pc++; break;
        case 9: acc = -acc; break;
        case 10: acc >>= 1; break;
        case 11: return acc;
        default: return -1;
        }
    }
}
const unsigned char prog[] = {3, 5, 5, 8, 0x55, 11};
int main(void) { return run(prog); }
"""

REVERSE_SRC = r"""
__attribute__((noinline)) void rev(char *s, unsigned long len) {
    for (unsigned long i = 0; i < len / 2; i++) { char t = s[i]; s[i] = s[len - 1 - i]; s[len - 1 - i] = t; }
}
__attribute__((noinline)) void dec(unsigned char *b, unsigned long n, unsigned char k) {
    for (unsigned long i = 0; i < n; i++) b[i] ^= k;
}
__attribute__((noinline)) unsigned dec_sum(unsigned char *b, unsigned long n, unsigned char k) {
    unsigned sum = 0;
    for (unsigned long i = 0; i < n; i++) { sum += b[i]; b[i] ^= k; }
    return sum;
}
int main(int c, char **v) {
    rev(v[0], c); dec((unsigned char *)v[0], c, 0x5a);
    return v[0][0] + dec_sum((unsigned char *)v[0], c, 0x33);
}
"""


def _build(tmp_path, src, opt):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    c = tmp_path / "p.c"
    c.write_text(src)
    exe = str(tmp_path / ("p" + opt))
    subprocess.run([CC, opt, "-w", "-o", exe, str(c)], check=True)
    return exe


def test_bias_of_the_fetch():
    class I:
        def __init__(self, text):
            self.text = text
    assert vm._bias([I("lea rsi, [rdi+0x1]"), I("sub eax, 0x3"), I("cmp al, 0xc")], "eax") == 3
    assert vm._bias([I("dec r8d"), I("cmp r8d, 0xd")], "r8d") == 1
    assert vm._bias([I("add eax, -0x2"), I("cmp eax, 0x9")], "eax") == 2
    assert vm._bias([I("lea ecx, [rax-0x4]"), I("cmp ecx, 0x7")], "eax") == 4
    assert vm._bias([I("sub ecx, 0x3"), I("cmp eax, 0x9")], "eax") == 0  # another register


@pytest.mark.parametrize("opt", ["-O1", "-O2", "-Os"])
def test_vm_handlers_are_labelled_with_the_real_opcode(tmp_path, opt):
    exe = _build(tmp_path, VM_SRC, opt)
    b = Binary(exe)
    its = vm.interpreters(b)
    if not its:
        pytest.skip(f"{CC} {opt} did not emit a jump table here")
    it = its[0]
    t = Tools(b, EvidenceStore(connect(str(tmp_path / "db")), b.sha256))
    body = t.store.get(t.vm_handlers(it.dispatch))["text"]
    # opcode 5 triples (lea r, [r+r*2]) and opcode 9 negates: their lines carry those operations
    lines = {ln.split(" -> ")[0]: ln for ln in body.splitlines() if ln.startswith("opcode ")}
    five = next(ln for k, ln in lines.items() if "0x05" in k)
    nine = next(ln for k, ln in lines.items() if "0x09" in k)
    assert "*2]" in five or "imul" in five, body
    assert "neg " in nine, body


@pytest.mark.parametrize("opt", ["-O1", "-O2"])
def test_xor_loop_rule_needs_the_xor_on_the_stored_byte(tmp_path, opt):
    from maid import anti
    exe = _build(tmp_path, REVERSE_SRC, opt)
    b = Binary(exe)
    syms = {n: (a, s) for a, (n, s) in b.symbols.items()}
    t = Tools(b, EvidenceStore(connect(str(tmp_path / "db")), b.sha256))

    def loops(name):
        a, s = syms[name]
        return anti.decrypt_loops([t.store.get(e) for e in t.disasm_range(a, a + s)])
    assert not loops("rev")
    assert loops("dec")
    assert loops("dec_sum")  # the byte is copied before the XOR (review follow-up)

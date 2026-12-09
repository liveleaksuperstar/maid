"""Switch tables and computed-goto dispatch, for gcc and clang from -O0 to -Os (docs/JUMPTABLES.md)."""

import os
import shutil
import subprocess

import pytest

from maid.binary import Binary
from maid.cfg import build

HERE = os.path.dirname(__file__)
SRC = os.path.join(HERE, "fixtures", "jumptables.c")
FUNCS = ("calls", "biased", "chars", "wide", "nested", "interp", "threaded", "fall")
MODES = {"pie": [], "nopie": ["-fno-pic", "-no-pie"], "m32": ["-m32"], "m32nopie": ["-m32", "-fno-pic", "-no-pie"]}


def compile_(tmp_path, cc, opt, mode, src=SRC, extra=()):
    if shutil.which(cc) is None:
        pytest.skip(f"{cc} not available")
    exe = str(tmp_path / f"jt.{cc}{opt}.{mode}")
    r = subprocess.run([cc, opt, *MODES[mode], *extra, "-w", "-o", exe, src], capture_output=True)
    if r.returncode:
        pytest.skip("cannot build this target")
    return exe


def _reachable(blocks):
    idx = {bl.start: bl for bl in blocks}
    seen, todo = set(), [blocks[0].start]
    while todo:
        a = todo.pop()
        if a in seen or a not in idx:
            continue
        seen.add(a)
        todo += idx[a].succs
    return seen


@pytest.mark.parametrize("cc", ["gcc", "clang"])
@pytest.mark.parametrize("opt", ["-O0", "-O1", "-O2", "-O3", "-Os"])
@pytest.mark.parametrize("mode", list(MODES))
def test_every_dispatch_jump_is_resolved(tmp_path, cc, opt, mode):
    b = Binary(compile_(tmp_path, cc, opt, mode))
    details = b.jump_table_details()
    for name in FUNCS:
        lo, (_, size) = next((a, v) for a, v in b.symbols.items() if v[0] == name)
        ijumps = [i for i in b.decode(lo, lo + size) if i.flow == "ijump"]
        if name != "threaded":  # gcc 16 at -O0 compiles switches as compare chains: no table to find
            assert ijumps or (cc, opt) == ("gcc", "-O0"), name
        else:
            assert ijumps, name  # a computed goto is always an indirect jump
        for j in ijumps:
            t = details.get(j.addr)
            assert t is not None and t.status == "resolved" and t.kind == "switch", (name, hex(j.addr), j.text)
            assert all(lo <= x < lo + size for x in t.targets), name
        blocks = build(b, lo, lo + size)
        live = _reachable(blocks)
        calls = [(bl.start, i) for bl in blocks for i in bl.insns if i.flow == "call"]
        assert all(s in live for s, _ in calls), f"{name}: a call sits in a block the CFG cannot reach"
    from maid.vm import interpreters
    with_table = {n for n in ("interp", "threaded") if any(  # gcc 16 -O0: interp is a compare chain
        i.flow == "ijump" for a, (m, size) in b.symbols.items() if m == n for i in b.decode(a, a + size))}
    assert {i.func for i in interpreters(b)} == with_table


@pytest.mark.parametrize("cc", ["gcc", "clang"])
@pytest.mark.parametrize("opt", ["-O0", "-O2", "-Os"])
@pytest.mark.parametrize("mode", ["nopie", "m32nopie"])
def test_entries_match_the_linkers_relocations(tmp_path, cc, opt, mode):
    """Absolute tables keep a relocation per entry with --emit-relocs: each target must be its value."""
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection

    exe = compile_(tmp_path, cc, opt, mode, extra=("-Wl,-q",))
    rel: dict[int, int] = {}
    with open(exe, "rb") as f:
        e = ELFFile(f)
        for sec in e.iter_sections():
            if not isinstance(sec, RelocationSection) or sec.name.endswith((".text", ".eh_frame")):
                continue
            symtab = e.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                rel[r["r_offset"]] = symtab.get_symbol(r["r_info_sym"])["st_value"] + (r["r_addend"] if sec.is_RELA()
                                                                                       else 0)
    b = Binary(exe)
    width = b.bitness // 8 if b.bitness == 32 else None
    tables = b.jump_table_details()
    ijumps = [i for f, (n, size) in b.symbols.items() if n in FUNCS for i in b.decode(f, f + size)
              if i.flow == "ijump"]
    assert ijumps and {i.addr for i in ijumps} <= set(tables)
    for t in tables.values():
        for k, x in enumerate(t.targets):
            ok = []
            for w in ((width,) if width else (8, 4)):
                slot = t.table + k * w
                if slot in rel:
                    # REL (i386) entries hold the linked value; RELA (x86-64) ones are S + A
                    v = rel[slot] if b.bitness == 64 else int.from_bytes(b.read(slot, 4), "little")
                    ok.append(v & ((1 << (8 * w)) - 1) == x)
            assert any(ok), (hex(t.jump), k, hex(x))


TAIL = """
#define N __attribute__((noinline))
N int a0(int x){return x+1;} N int a1(int x){return x*7;} N int a2(int x){return x-3;} N int a3(int x){return x^9;}
N int a4(int x){return x<<1;}
static int (*const tbl[])(int) = {a0,a1,a2,a3,a4};
N int disp(unsigned i, int x) { if (i > 4) return 0; return tbl[i](x); }
int main(int c, char **v){ return disp(c, c); }
"""


@pytest.mark.parametrize("cc", ["gcc", "clang"])
@pytest.mark.parametrize("mode", ["pie", "nopie", "m32"])
def test_a_tail_call_through_a_function_table_is_not_a_switch(tmp_path, cc, mode):
    src = tmp_path / "tail.c"
    src.write_text(TAIL)
    b = Binary(compile_(tmp_path, cc, "-O2", mode, src=str(src)))
    funcs = {n: a for a, (n, _) in b.symbols.items()}
    wanted = {funcs[f"a{k}"] for k in range(5)}
    for t in b.jump_table_details().values():
        if t.kind == "calls":
            assert set(t.targets) == wanted
        else:  # clang 23 turns the table into a switch whose cases tail-jump to a0..a4: that is one
            hops = {next(i.target for i in b.decode(x, x + 64) if i.flow in ("jump", "call", "ret")) for x in t.targets}
            assert hops == wanted, [hex(x) for x in t.targets]
    assert not wanted & {x for _, ts in b.jump_tables().values() for x in ts}  # never hidden as cases
    from maid.inventory import inventory
    starts = {i.lo for i in inventory(b) if i.kind == "func"}
    assert {funcs[f"a{k}"] for k in range(5)} <= starts


def test_stripped_binary_matches_the_symbolised_one(tmp_path):
    exe = compile_(tmp_path, "clang", "-O2", "m32")
    stripped = str(tmp_path / "stripped")
    if shutil.which("strip") is None or subprocess.run(["strip", "-o", stripped, exe]).returncode:
        pytest.skip("strip not available")
    a, s = Binary(exe).jump_table_details(), Binary(stripped).jump_table_details()
    assert {k: (v.targets, v.status) for k, v in a.items()} == {k: (v.targets, v.status) for k, v in s.items()}


def test_a_global_index_is_not_read_from_the_file(tmp_path):
    """`switch (mode)` on a global: the value in .data is only the initial one, so it must stay unknown
    and the bounds check give the cases, not the initial value give one case."""
    src = tmp_path / "g.c"
    src.write_text("""
#define N __attribute__((noinline))
volatile int sink; int mode = 2;
N void h(int x){sink=x;}
N int f(void){ switch (mode) { case 0: h(1); break; case 1: h(2); break; case 2: h(3); break; case 3: h(4); break;
  case 4: h(5); break; case 5: h(6); break; } return 0; }
int main(void){ return f(); }
""")
    b = Binary(compile_(tmp_path, "gcc", "-O2", "pie", src=str(src)))
    (t,) = b.jump_table_details().values()
    assert t.status == "resolved" and len(t.targets) == 6

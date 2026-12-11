"""Functions too long for one prompt, read in parts (review C1).

The prompt holds PROMPT_BUDGET_CHARS of evidence, the function's own pages at most PIN_SHARE of
it (agent.py): about two 64-instruction disassembly pages. A longer function used to be shown
in part, and one kept claim graded all of it "interpreted": `main` of /bin/ls was shown 192 of its
1,647 instructions. Now a function of more than LONG instructions is split into chunk tasks of
at most PART instructions each, cut at basic-block starts (a block's first instruction is where
the control-flow graph enters it), so each part is read whole. The function's own task then
waits for its parts and explains the function from their verified notes, as a module task does
for its member functions. Its share shown is the parts' (report.py).

Only runs with a model are chunked: the rules read every instruction whatever the length.
"""

from __future__ import annotations

PART = 128  # two disassembly pages (tools.PAGE_INSNS): what the default prompt shows of a function in full
LONG = 160  # longer than this, a function is read in parts
# Both are the defaults of a setting (limits.py: part_insns, and long_insns derived from it): a
# model with more context reads longer parts, and a function that fits one of them is not split.
MAX_PARTS = 24  # past this, the parts grow instead: one function never floods the board


def plan(b, lo: int, hi: int, part: int = PART, long: int | None = None) -> list[tuple[int, int]]:
    """The parts [(lo, hi)] of the function at [lo, hi), in address order and covering it; []
    when it fits one prompt or cannot be decoded. part: instructions a part holds at most; long:
    the length past which a function is split (a part and a quarter unless given)."""
    insns = [i for i in b.decode(lo, hi) if not i.pad]
    if len(insns) <= (long if long is not None else part * 5 // 4):
        return []
    size = max(part, -(-len(insns) // MAX_PARTS))
    starts = {lo}
    for k, ins in enumerate(insns):
        if ins.flow in ("jump", "cjump") and ins.target is not None and lo <= ins.target < hi:
            starts.add(ins.target)
        if ins.flow in ("cjump", "jump", "ret", "ijump") and k + 1 < len(insns):
            starts.add(insns[k + 1].addr)
    cuts = [lo]
    count = 0
    last_block = None  # the latest block start since the last cut, where a cut is clean
    for k, ins in enumerate(insns):
        if ins.addr in starts and ins.addr != cuts[-1]:
            last_block = (ins.addr, k)
        count += 1
        if count > size:
            if last_block and last_block[0] > cuts[-1]:  # cut at the last block start in this part
                cuts.append(last_block[0])
                count = k - last_block[1] + 1
            else:  # one block longer than a part: cut it at an instruction
                cuts.append(ins.addr)
                count = 1
            last_block = None
    if len(insns) - sum(1 for i in insns if i.addr < cuts[-1]) < 16 and len(cuts) > 1:
        cuts.pop()  # a tail of a few instructions joins the part before it
    bounds = cuts + [hi]
    return [(bounds[k], bounds[k + 1]) for k in range(len(cuts))]

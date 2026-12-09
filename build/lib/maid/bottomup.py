"""Bottom-up summaries: leaves first, then modules, then the whole program.

Three pieces, all computed by code from the linear sweep:

  heights   the call graph over the inventory's functions, its strongly connected components
            (recursion) collapsed, and each function's height: 0 for a leaf, 1 + the highest
            callee otherwise. The coordinator ranks func tasks by height, so callees are explained
            before their callers and a caller's prompt carries its callees' verified notes.

  modules   consecutive functions grouped the way a linker lays out object files: compilers
            emit one translation unit's functions together, and calls between near neighbours
            mark them as one unit (the "local function affinity" idea of CodeCut). A boundary
            between two neighbours with no nearby call across it is a cut. Pieces are merged
            when tiny and split at their weakest boundary when large.

  levels    modules summarised in groups of FAN, then those groups, until at most FAN remain:
            the rollup reads a handful of cited module summaries instead of thousands of notes
            that would not fit in a small model's context.

ranked() picks the notes worth carrying upward: identities and behaviours before names
(hypotheses) before relations; boilerplate ("makes no direct calls") last.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Iterable

WINDOW = 8  # neighbours on each side whose calls count towards a boundary's affinity
MIN_MODULE = 3
MAX_MODULE = 16
FAN = 12  # summaries one module task (or the rollup) reads
MIN_FUNCS = 24  # below this the rollup reads every function's notes directly


def call_edges(sweep: dict, funcs: list[tuple[int, int]]) -> dict[int, set[int]]:
    """Caller start -> callee starts, among the given (lo, hi) functions; self-calls dropped."""
    funcs = sorted(funcs)
    los = [f[0] for f in funcs]
    starts = set(los)
    out: dict[int, set[int]] = {lo: set() for lo in los}
    for insns in sweep.values():
        for ins in insns:
            if ins.flow != "call" or ins.target is None or ins.target not in starts:
                continue
            i = bisect_right(los, ins.addr) - 1
            if i < 0 or ins.addr >= funcs[i][1]:
                continue
            if funcs[i][0] != ins.target:
                out[funcs[i][0]].add(ins.target)
    return out


def heights(edges: dict[int, set[int]]) -> dict[int, int]:
    """Height of every node: 0 for a leaf; a recursive group shares one height. Iterative Tarjan,
    which emits each component after every component it reaches, so callees come first."""
    index: dict[int, int] = {}
    low: dict[int, int] = {}
    on: set[int] = set()
    stack: list[int] = []
    comp: dict[int, int] = {}
    comps: list[list[int]] = []
    n = 0
    for root in edges:
        if root in index:
            continue
        work = [(root, iter(sorted(edges.get(root, ()))))]
        index[root] = low[root] = n
        n += 1
        stack.append(root)
        on.add(root)
        while work:
            v, it = work[-1]
            pushed = False
            for w in it:
                if w not in index:
                    index[w] = low[w] = n
                    n += 1
                    stack.append(w)
                    on.add(w)
                    work.append((w, iter(sorted(edges.get(w, ())))))
                    pushed = True
                    break
                if w in on:
                    low[v] = min(low[v], index[w])
            if pushed:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[v])
            if low[v] == index[v]:
                group = []
                while True:
                    w = stack.pop()
                    on.discard(w)
                    comp[w] = len(comps)
                    group.append(w)
                    if w == v:
                        break
                comps.append(group)
    h = [0] * len(comps)
    for ci, group in enumerate(comps):  # callees' components were emitted earlier
        best = -1
        for v in group:
            for w in edges.get(v, ()):
                if comp[w] != ci:
                    best = max(best, h[comp[w]])
        h[ci] = best + 1
    return {v: h[comp[v]] for v in comp}


def modules(los: list[int], edges: dict[int, set[int]], lo_size: int | None = None,
            hi_size: int | None = None) -> list[list[int]]:
    """Consecutive functions (by address) grouped into modules; returns lists of starts."""
    lo_size, hi_size = lo_size or MIN_MODULE, hi_size or MAX_MODULE
    los = sorted(los)
    if not los:
        return []
    pos = {lo: i for i, lo in enumerate(los)}
    # affinity of the boundary after position k: calls that cross it between near neighbours
    aff = [0.0] * max(0, len(los) - 1)
    for a, callees in edges.items():
        if a not in pos:
            continue
        for b in callees:
            if b not in pos:
                continue
            i, j = sorted((pos[a], pos[b]))
            d = j - i
            if 0 < d <= WINDOW:
                for k in range(i, j):
                    aff[k] += 1.0 / d
    pieces, cur = [], [0]
    for k in range(len(los) - 1):
        if aff[k] == 0:
            pieces.append(cur)
            cur = []
        cur.append(k + 1)
    pieces.append(cur)
    merged: list[list[int]] = []  # tiny pieces join their neighbour
    for p in pieces:
        if merged and (len(p) < lo_size or len(merged[-1]) < lo_size) and len(merged[-1]) + len(p) <= hi_size:
            merged[-1] += p
        else:
            merged.append(p)
    out: list[list[int]] = []
    todo = merged[::-1]
    while todo:  # large pieces split at their weakest inner boundary
        p = todo.pop()
        if len(p) <= hi_size:
            out.append(p)
            continue
        inner = range(p[0] + lo_size - 1, p[-1] - lo_size + 1) or range(p[0], p[-1])
        k = min(inner, key=lambda k: (aff[k], abs(k - (p[0] + p[-1]) // 2)))
        cut = k + 1 - p[0]
        todo += [p[cut:], p[:cut]]
    return [[los[i] for i in p] for p in out]


def chunks(items: list, fan: int | None = None) -> list[list]:
    """Consecutive items, fan at a time: one level of modules of modules."""
    fan = fan or FAN
    return [items[i:i + fan] for i in range(0, len(items), fan)]


_RANK = {"identity": 0, "behavior": 1, "hypothesis": 2, "data": 3, "relation": 4}
# Facts the rules state about every function: true and citable, but they say how the code is
# wired, not what it is for. They stay in the function's notes and are not carried upward.
MECHANICAL = re.compile(r" it goes to 0x| treats \w+ as a pointer to a structure| with its \w+ in \w+\.|"
                        r" makes no direct calls| is probably the runtime stub | is alignment padding|"
                        r" is zero-filled| holds \d+ instructions that no discovered")


def rank(text: str) -> tuple[int, int]:
    """Sort key for a note's text ("... [kind=K; cites ...]"): what it says before how it is wired."""
    kind = text.rsplit("[kind=", 1)[-1].split(";")[0] if "[kind=" in text else "relation"
    return (1 if MECHANICAL.search(text) else 0, _RANK.get(kind, 5))


def salient(text: str) -> bool:
    """Worth carrying up a level: an identity or a behaviour that is not a mechanical restatement."""
    r = rank(text)
    return r[0] == 0 and r[1] <= 1


def ranked(store, groups, cap: int) -> list[str]:
    """The best cap notes. groups is a list of ev_id lists (one per member): within a rank the
    members take turns, so one busy member does not crowd out the others."""
    if groups and isinstance(groups[0], str):
        groups = [groups]
    keyed = []
    seen: set[str] = set()
    for gi, g in enumerate(groups):
        for pos, e in enumerate(dict.fromkeys(g)):
            if e in seen:
                continue
            seen.add(e)
            r = store.get(e)
            if r is not None:
                keyed.append(((*rank(r["text"]), pos, gi), e))
    keyed.sort(key=lambda k: k[0])
    return [e for _, e in keyed[:cap]]

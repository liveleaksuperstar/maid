"""How many wrong claims the code-side gate catches: mutations of claims that are true.

`maid judgebench` plants false claims for the judge. Nothing did the same for the validator, and its
loosest rules were found by hand (docs/REVIEW-3.md, F5 and F6). This takes the rules' own accepted
claims of a finished run, which are read off the code, changes one fact in each (an address, a called
function, a string, a name, which address goes with which callee, a count), and asks the validator
again with the same citations. A mutant that still passes is a false claim the gate would keep.

    maid gatebench --db RUN.db [--binary FILE] [--json]

Each kind's catch rate is printed with the survivors, so a new rule can be judged by what it stops
and a loosened one shows up as survivors. Not every mutant is false in a way citations can show
(a changed count is caught only where a rule reads counts), which is why the rate is per kind.
"""

from __future__ import annotations

import random
import re
import sqlite3

from . import accuracy
from .db import get_meta
from .evidence import EvidenceStore
from .validator import HEX_RE, STR_RE, SUB_RE, TICK_RE, Validator

KINDS = ("address", "callee", "string", "name", "pairing", "count")
PAIR_RE = re.compile(r"(sub_[0-9a-f]+|\w+@plt) at (0x[0-9a-f]+)")
COUNT_RE = re.compile(r"\b(\d+)( cases| distinct targets| instructions| entries| references)\b")


def mutants(claim: dict, pool: dict[str, list[str]], rng: random.Random, cited: str = "") -> list[tuple[str, dict]]:
    """[(kind, mutated claim)]: the claim with one fact changed and its citations kept. cited: the text
    of the records the claim cites; a replacement name is drawn from outside it, or the mutant could be
    true ("imports `puts`" for "imports `getenv`", both in the import list)."""
    text = claim["claim"]
    out: list[tuple[str, str]] = []
    hexes = HEX_RE.findall(text)
    if hexes:
        h = rng.choice(hexes)
        out.append(("address", text.replace(h, f"{int(h, 16) + 0x1000000:#x}", 1)))
    subs = ["sub_" + s for s in SUB_RE.findall(text)]
    others = [s for s in pool["subs"] if s not in subs]
    if len(subs) >= 2 and others:  # the first is the function the claim is about; change one it names
        out.append(("callee", text.replace(subs[-1], rng.choice(others), 1)))
    lits = [s for s in STR_RE.findall(text) if len(s) >= 4]
    if lits:
        s = rng.choice(lits)
        out.append(("string", text.replace(f'"{s}"', f'"{s[:-1]}{"x" if s[-1] != "x" else "y"}"', 1)))
    ticks = TICK_RE.findall(text)
    names = [n for n in pool["names"] if n not in ticks and n not in cited]
    if ticks and names:
        out.append(("name", text.replace(f"`{ticks[0]}`", f"`{rng.choice(names)}`", 1)))
    pairs = PAIR_RE.findall(text)
    if len(pairs) >= 2 and pairs[0][1] != pairs[1][1] and pairs[0][0] != pairs[1][0]:
        (a, x), (b, y) = pairs[0], pairs[1]
        out.append(("pairing", text.replace(f"{a} at {x}", f"{a} at \0", 1).replace(f"{b} at {y}", f"{b} at {x}", 1)
                    .replace("\0", y)))
    m = COUNT_RE.search(text)
    if m:
        out.append(("count", text[:m.start(1)] + str(int(m.group(1)) + 2) + text[m.end(1):]))
    return [(kind, dict(claim, claim=t)) for kind, t in out if t != text]


EXTRA_NAMES = ("connect", "fopen", "CreateRemoteThread", "memcpy", "socket", "VirtualAlloc", "execve", "recv")


def run(con: sqlite3.Connection, known_names: set[str] | None = None, seed: int = 1, limit: int = 2000,
        checker=None) -> dict:
    """{kind: {"mutants", "caught", "survivors": [text, ...]}} for the run's accepted rule claims.
    checker: a claimcheck.Checker for the run's binary; a mutant the validator passes then goes to the
    symbolic checks, as a model's claim would in review, and one they refute counts as caught."""
    import json
    store = EvidenceStore(con, get_meta(con, "sha256") or "")
    tasks = {}
    for t in con.execute("SELECT * FROM tasks"):
        d = dict(t)
        d["payload"] = json.loads(d.get("payload") or "{}")
        tasks[d["id"]] = d
    validator = Validator(store, known_names)
    rows = [r for r in accuracy.bank(con, rules=True) if r.get("by") == "rules"]
    rng = random.Random(seed)
    rng.shuffle(rows)
    pool = {"subs": sorted({"sub_" + s for r in rows for s in SUB_RE.findall(r["claim"]["claim"])}),
            "names": sorted({n for r in rows for n in TICK_RE.findall(r["claim"]["claim"])} | set(EXTRA_NAMES))}
    out = {k: {"mutants": 0, "caught": 0, "survivors": []} for k in KINDS}
    for r in rows[:limit]:
        if not validator.check(r["claim"]).ok:
            continue  # only claims the gate accepts today are worth mutating
        cited = "\n".join((store.get(c["ev"]) or {}).get("text", "") for c in r["claim"]["cites"])
        for kind, m in mutants(r["claim"], pool, rng, cited):
            o = out[kind]
            o["mutants"] += 1
            v = validator.check(m)
            refuted = False
            if v.ok and checker is not None:
                try:
                    refuted = checker.check(v.claim, tasks.get(r["task"]) or {"id": r["task"]}).result == "refuted"
                except Exception:  # noqa: BLE001 - a checker error is not a catch
                    refuted = False
            if v.ok and not refuted:
                if len(o["survivors"]) < 20:
                    o["survivors"].append(m["claim"])
            else:
                o["caught"] += 1
    return out


def table(res: dict) -> str:
    lines = ["| mutation | mutants | caught | rate |", "|---|---|---|---|"]
    for k in KINDS:
        o = res[k]
        rate = f"{100 * o['caught'] / o['mutants']:.0f}%" if o["mutants"] else "-"
        lines.append(f"| {k} | {o['mutants']} | {o['caught']} | {rate} |")
    return "\n".join(lines)

# Mark one of maid's claims right or wrong, or correct it, from inside Ghidra.
#
# Put the cursor in a function that maid's report covers and run Tools > maid > Mark claim. Pick
# the claim, say whether it is right, and why; with "wrong" you may write what is true instead and
# give the function's real name. The answer is appended to a verdict file beside the report
# (report.json -> report.verdicts.jsonl). Then, in a terminal:
#
#   maid feedback import --db maid-out/maid.db maid-out/report.verdicts.jsonl
#
# maid shows the verdicts and asks for a code typed on that terminal before it changes the run,
# the report or its knowledge base. This script only writes the file: it reads the report (never
# the comments in the listing, which quote the sample) and records what you choose in its dialogs.
#
# Headless (to script or test it):
#   analyzeHeadless <project_dir> <project> -process <binary> -noanalysis \
#       -scriptPath <maid>/integrations/ghidra \
#       -postScript maid_mark.py <report.json> <claim id> right|wrong "<why>" ["<correction>"] ["<name>"]
#
# @category maid
# @menupath Tools.maid.Mark claim
# @runtime Jython

import json
import os
import time

from ghidra.program.model.symbol import SourceType

VERDICTS = ["right", "wrong", "wrong, and I will say what is true"]


def report_path(args):
    if args:
        return args[0]
    saved = currentProgram.getOptions("maid").getString("report", None)
    if saved and os.path.exists(saved):
        return saved
    return askFile("maid report.json (the one you imported)", "Use").getAbsolutePath()


def verdict_path(path):
    base = path[:-5] if path.endswith(".json") else path
    return base + ".verdicts.jsonl"


def all_claims(report):
    """(task, claim) for every claim with an ID, kept and struck (not the analyst's own corrections)."""
    for t in report["tasks"]:
        for c in (t.get("claims") or []) + (t.get("disputed") or []):
            if c.get("id") and "/" not in c["id"]:
                yield t, c


def claims_at(report, delta):
    """The claims about the cursor's function: the task that starts there; else, inside a task that
    covers more (a .plt region holding many stubs), only its claims that name this stub's address
    or name, or all of them when none does."""
    f = getFunctionContaining(currentAddress)
    where = (f.getEntryPoint() if f is not None else currentAddress).getOffset() - delta
    exact, inside = [], []
    for t, c in all_claims(report):
        lo, hi = t.get("lo"), t.get("hi")
        if lo == where:
            exact.append((t, c))
        elif lo is not None and hi is not None and lo <= where < hi:
            inside.append((t, c))
    if exact:
        return f, exact
    marks = ["%#x" % where]
    if f is not None:
        marks.append(f.getName())
    named = [(t, c) for t, c in inside if any(m in c["claim"] for m in marks)]
    return f, named or inside


def optional(question, default=" "):
    """A free-text answer; empty when left blank (some Ghidra versions refuse a blank answer)."""
    try:
        return (askString("maid", question, default) or "").strip()
    except Exception:  # noqa: BLE001 - IllegalArgumentException on a blank answer
        return ""


def main():
    args = list(getScriptArgs())
    path = report_path(args[:1])
    with open(path) as fh:
        report = json.load(fh)
    sha = report["binary"]["sha256"]
    actual = currentProgram.getExecutableSHA256()
    if actual and sha and actual.lower() != sha.lower():
        print("maid: the report is for a different binary (sha256 mismatch); nothing recorded")
        return
    theirs = report["binary"].get("image_base")
    delta = currentProgram.getImageBase().getOffset() - int(theirs, 16) if theirs else 0
    func = None
    if len(args) >= 4:  # headless: report, claim, verdict, why[, correction[, name]]
        cid, verdict, why = args[1], args[2], args[3]
        correction = args[4] if len(args) > 4 else ""
        name = args[5] if len(args) > 5 else ""
        if verdict not in ("right", "wrong"):
            print("maid: the verdict must be right or wrong")
            return
        if cid not in [c["id"] for _, c in all_claims(report)]:
            print("maid: %s is not a claim in this report; nothing recorded" % cid)
            return
    else:
        func, found = claims_at(report, delta)
        if not found:
            popup("maid has no claims with an ID for this function. Import a report from this maid version first.")
            return
        labels = []
        for t, c in found:
            state = "" if c in (t.get("claims") or []) else " (struck)"
            labels.append("%s%s  %s" % (c["id"], state, c["claim"][:160]))
        pick = askChoice("maid", "Which claim?", labels, labels[0])
        cid = found[labels.index(pick)][1]["id"]
        answer = askChoice("maid", "Is it right?", VERDICTS, VERDICTS[0])
        verdict = "right" if answer == "right" else "wrong"
        why = optional("Why? (optional; what is wrong, or how you checked)")
        correction = name = ""
        if answer == VERDICTS[2]:
            correction = optional("What is true instead? (one sentence)")
        if askYesNo("maid", "Do you know this function's real name? maid keeps it for later runs."):
            name = optional("The function's name", func.getName() if func is not None else " ")
    rec = {"v": 1, "sha256": sha, "claim": cid, "verdict": verdict, "why": why, "correction": correction or None,
           "name": name or None, "by": "ghidra", "time": time.strftime("%Y-%m-%dT%H:%M:%S")}
    out = verdict_path(path)
    with open(out, "a") as fh:
        fh.write(json.dumps(rec) + "\n")
    if func is not None:
        createBookmark(func.getEntryPoint(), "maid", "verdict %s: %s" % (verdict, cid))
        if name and func.getName() != name:
            func.setName(name, SourceType.USER_DEFINED)
    print("maid: recorded %s on %s in %s; apply with: maid feedback import --db <run>/maid.db %s"
          % (verdict, cid, out, out))


main()

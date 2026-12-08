# Import a maid report into Ghidra: verified claims become plate comments, proposed names
# become function labels (marked as maid hypotheses), and each comment keeps its citations
# and the claim's ID ({c:...}), which Tools > maid > Mark claim (maid_mark.py) uses.
#
# Run from Ghidra's Script Manager (Jython 2.7) or PyGhidra (Python 3). It asks for maid's
# report.json. It only reads the report and writes comments/labels in the open program.
# Headless:
#   analyzeHeadless <project_dir> <project> -import <binary> \
#       -scriptPath <maid>/integrations/ghidra -postScript maid_import.py <report.json>
#
# maid's addresses are the file's own (ELF p_vaddr, PE ImageBase + RVA); Ghidra rebases
# position-independent images (to 0x100000 for a PIE), so each address is moved by the
# difference between Ghidra's image base and the report's.
#
# @category maid
# @menupath Tools.maid.Import report
# @runtime Jython

import json
import re

from ghidra.program.model.listing import CodeUnit
from ghidra.program.model.symbol import SourceType

NAME_RE = re.compile(r"(?:named|name it|is likely|probably) `([A-Za-z_][A-Za-z0-9_]*)`")


def addr(value):
    return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value)


def main():
    args = getScriptArgs()
    path = args[0] if args else askFile("maid report.json", "Import").getAbsolutePath()
    with open(path) as fh:
        report = json.load(fh)
    expected = report["binary"]["sha256"]
    actual = currentProgram.getExecutableSHA256()
    if actual and expected and actual.lower() != expected.lower():
        if isRunningHeadless():
            print("maid: report is for a different binary (sha256 mismatch); nothing imported")
            return
        if not askYesNo("maid", "This report is for a different binary (sha256 mismatch). Import anyway?"):
            return
    theirs = report["binary"].get("image_base")
    delta = currentProgram.getImageBase().getOffset() - int(theirs, 16) if theirs else 0
    # Tools > maid > Mark claim reads the report again from here (the path only; never the comments)
    currentProgram.getOptions("maid").setString("report", path)
    listing = currentProgram.getListing()
    fm = currentProgram.getFunctionManager()
    commented = renamed = 0
    for task in report["tasks"]:
        if task["kind"] not in ("func", "region") or task["lo"] is None or not task["claims"]:
            continue
        a = addr(task["lo"] + delta)
        lines = ["maid (verified claims):"]
        for c in task["claims"]:
            cites = ", ".join(ci["ev"] + ("@" + ci["addr"] if ci.get("addr") else "") for ci in c["cites"])
            seen = "; confirmed by you" if c.get("analyst") == "right" else ""
            lines.append("- %s [%s; %s%s] {%s}" % (c["claim"], c["kind"], cites, seen, c.get("id", "")))
            m = NAME_RE.search(c["claim"])
            f = fm.getFunctionAt(a)
            if m and f is not None and f.getName().startswith(("FUN_", "sub_")):
                f.setName(m.group(1), SourceType.ANALYSIS)
                renamed += 1
        for c in task.get("disputed") or []:
            if c.get("analyst") == "wrong":
                lines.append("- (marked wrong by you) %s {%s}" % (c["claim"], c.get("id", "")))
        cu = listing.getCodeUnitAt(a)
        if cu is not None:
            cu.setComment(CodeUnit.PLATE_COMMENT, "\n".join(lines))
            commented += 1
    print("maid: commented %d locations, renamed %d functions" % (commented, renamed))


main()

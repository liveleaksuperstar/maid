# Export Ghidra's decompiled C for every function, for `maid run --decompiled FILE`.
#
# GUI: Script Manager -> maid -> Export decompiled C, pick the output file.
# Headless (after auto-analysis):
#   analyzeHeadless <project_dir> <project> -import <binary> \
#       -scriptPath <maid>/integrations/ghidra -postScript maid_export_decompiled.py <out.json>
#
# Addresses are written as RVAs (entry minus the image base) because Ghidra rebases
# position-independent images; maid maps them back with its own image base.
#
# @category maid
# @menupath Tools.maid.Export decompiled C
# @runtime Jython

import json

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

TIMEOUT_S = 60


def main():
    args = getScriptArgs()
    path = args[0] if args else askFile("maid decompiled export", "Save").getAbsolutePath()
    iface = DecompInterface()
    iface.openProgram(currentProgram)
    monitor = ConsoleTaskMonitor()
    base = currentProgram.getImageBase().getOffset()
    out = []
    for f in currentProgram.getFunctionManager().getFunctions(True):
        if f.isThunk() or f.isExternal():
            continue
        res = iface.decompileFunction(f, TIMEOUT_S, monitor)
        if res is None or not res.decompileCompleted():
            continue
        out.append({
            "rva": "0x%x" % (f.getEntryPoint().getOffset() - base),
            "name": f.getName(),
            "c": res.getDecompiledFunction().getC(),
        })
    doc = {
        "tool": "Ghidra " + str(getGhidraVersion()),
        "sha256": currentProgram.getExecutableSHA256(),
        "functions": out,
    }
    with open(path, "w") as fh:
        json.dump(doc, fh)
    print("maid: exported %d functions to %s" % (len(out), path))


main()

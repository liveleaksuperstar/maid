"""Summarise one maid run for checks.sh: tasks by kind, blocked, share shown, grades. Prints one
JSON line."""
import json
import sqlite3
import sys

from maid.report import collect

con = sqlite3.connect(sys.argv[1])
con.row_factory = sqlite3.Row
kinds = dict(con.execute("SELECT kind, COUNT(*) FROM tasks GROUP BY kind").fetchall())
blocked = con.execute("SELECT COUNT(*) FROM tasks WHERE state='blocked'").fetchone()[0]
data = collect(con)
funcs = [t for t in data["tasks"] if t["kind"] == "func"]
grades = {}
for t in funcs:
    grades[t["grade"]] = grades.get(t["grade"], 0) + 1
part = [round(t["shown"], 3) for t in funcs if t.get("shown") is not None and t["shown"] < 1]
chunked = [t for t in funcs if t.get("chunks")]
status = (con.execute("SELECT v FROM meta WHERE k='status'").fetchone() or ["?"])[0]
done = dict(con.execute("SELECT kind, COUNT(*) FROM tasks WHERE state='done' GROUP BY kind").fetchall())
print(json.dumps({"status": status, "func_done": f"{done.get('func', 0)}/{kinds.get('func', 0)}", "tasks": kinds, "blocked": blocked, "func_grades": grades,
                  "funcs_shown_in_part": len(part), "lowest_share": min(part) if part else None,
                  "chunked_funcs": len(chunked),
                  "chunked_shares": [t.get("shown") for t in chunked]}))

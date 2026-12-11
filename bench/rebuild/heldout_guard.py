"""Refuse to fit anything on claims about a held-out program (bench/finetune/heldout.py)."""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "finetune"))
import heldout


def refuse(path: str) -> None:
    with open(path) as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            p = str(r.get("program") or "")
            if p in heldout.PROGRAMS or heldout.project_hit(p):
                raise SystemExit(f"{path}: claims about {p}, a held-out program: never fit on these")

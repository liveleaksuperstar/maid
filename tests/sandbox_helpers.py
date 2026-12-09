"""Shared helpers for the sandbox tests: build drills, fake terminals, bundles."""

import os
import shutil
import subprocess

import pytest

from maidhost import drills

CC = os.environ.get("MAID_TEST_CC", "gcc")


class Typist:
    """A terminal that types back whatever code it is shown (the user saying yes)."""

    def __init__(self):
        self.prompts = []

    def ask(self, prompt):
        self.prompts.append(prompt)
        return prompt.split("Type ")[1].split(" ")[0]


class Refuser:
    def __init__(self):
        self.prompts = []

    def ask(self, prompt):
        self.prompts.append(prompt)
        return "no"


def build_drill(name, out_dir):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    out = os.path.join(str(out_dir), name)
    if not os.path.exists(out):
        cmd = drills.build_cmd(name, out, CC)
        cmd.remove("-static")  # tests do not need static builds
        subprocess.run(cmd, check=True)
    return out

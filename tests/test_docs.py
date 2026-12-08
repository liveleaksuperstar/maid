"""The docs keep up with the code: every command, tool, MCP tool and module is documented."""

import pathlib
import re

from maid.mcp_server import Server
from maid.tools import TOOL_SPECS

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


def test_every_command_is_in_the_usage_guide():
    usage = (DOCS / "USAGE.md").read_text()
    cli = (ROOT / "src" / "maid" / "cli.py").read_text()
    for cmd in re.findall(r'sub\.add_parser\("(\w+)"', cli):
        assert f"## maid {cmd}" in usage or f"maid {cmd}" in usage, cmd
    for opt in set(re.findall(r'add_argument\("(--[a-z-]+)"', cli)):
        assert opt in usage, f"{opt} is not in docs/USAGE.md"


def test_every_evidence_tool_is_documented():
    tools = (DOCS / "TOOLS.md").read_text()
    for name in TOOL_SPECS:
        assert f"`{name}`" in tools, name


def test_every_mcp_tool_and_argument_is_documented():
    mcp = (DOCS / "MCP.md").read_text()
    for name, (_, schema, _) in Server().tools.items():
        assert f"`{name}`" in mcp, name
        for arg in schema["properties"]:
            assert f"`{arg}`" in mcp or arg == "binary", f"{name}.{arg}"


def test_every_module_is_in_the_architecture_doc():
    arch = (DOCS / "ARCHITECTURE.md").read_text()
    for f in (ROOT / "src" / "maid").glob("*.py"):
        if f.name not in ("__init__.py", "__main__.py"):
            assert f.name in arch, f.name

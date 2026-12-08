"""One spelling table for import variants, shared by flow, capabilities and anti-analysis (T1, Q5)."""

import pytest

from maid import anti, flow
from maid.capabilities import capability_of
from maid.names import candidates, lookup, strip_decoration


@pytest.mark.parametrize("name,table,want", [
    ("__strcpy_chk", flow.SINKS, "strcpy"),
    ("__memcpy_chk@plt", flow.SINKS, "memcpy"),
    ("__sprintf_chk", flow.SINKS, "sprintf"),
    ("__vsprintf_chk", flow.SINKS, "vsprintf"),
    ("__fprintf_chk", flow.SINKS, "fprintf"),
    ("__printf_chk", flow.SINKS, "printf"),
    ("_strcpy_s", flow.SINKS, "strcpy"),
    ("fopen64", flow.SINKS, "fopen"),
    ("fwrite_unlocked", flow.SINKS, "fwrite"),
    ("__imp_CreateFileW", flow.SINKS, "CreateFileW"),
    ("__read_chk", flow.SOURCES, "read"),
    ("__fread_chk", flow.SOURCES, "fread"),
    ("fread_unlocked", flow.SOURCES, "fread"),
    ("__fgets_chk", flow.SOURCES, "fgets"),
    ("__recv_chk", flow.SOURCES, "recv"),
    ("getenv@GLIBC_2.2.5", flow.SOURCES, "getenv"),
    ("_Sleep@4", anti._KNOWN, "Sleep"),
    ("GetTickCount64", anti._KNOWN, "GetTickCount64"),
    ("kernel32!IsDebuggerPresent", anti._KNOWN, "IsDebuggerPresent"),
])
def test_variant_spellings_find_their_rule(name, table, want):
    assert lookup(name, table) == want


@pytest.mark.parametrize("name,cap", [
    ("CreateProcessW", "running other programs"),
    ("__imp_CreateProcessA", "running other programs"),
    ("_DeleteFileW@4", "deleting files"),
])
def test_capabilities_use_the_same_spellings(name, cap):
    assert capability_of(name) == cap


def test_unrelated_names_do_not_match():
    assert lookup("strcpy_helper", flow.SINKS) is None
    assert lookup("systemd_notify", flow.SINKS) is None
    assert lookup("Wsend", flow.SINKS) is None
    assert lookup("", flow.SINKS) is None


def test_decoration_is_stripped():
    assert strip_decoration("__imp_GetProcAddress") == "GetProcAddress"
    assert strip_decoration("__isoc99_sscanf@plt") == "sscanf"
    assert candidates("ShellExecuteExW")[:2] == ["ShellExecuteExW", "ShellExecuteEx"]

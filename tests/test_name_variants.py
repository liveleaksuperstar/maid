"""docs/REVIEW.md Q5: one table of spelled variants, checked against every rule table."""

import pytest

from maid import anti, capabilities, flow, specialists
from maid.names import lookup

VARIANTS = [  # (spelling, plain name)
    ("__memcpy_chk", "memcpy"), ("__strcpy_chk", "strcpy"), ("_strcpy_s", "strcpy"), ("fopen64", "fopen"),
    ("__isoc99_sscanf", "sscanf"), ("CreateProcessW", "CreateProcess"), ("CreateProcessA", "CreateProcess"),
    ("__imp_VirtualAlloc", "VirtualAlloc"), ("_Sleep@4", "Sleep"), ("socket@GLIBC_2.2.5", "socket"),
    ("fgets_unlocked", "fgets"), ("ShellExecuteExW", "ShellExecuteEx"),
]


@pytest.mark.parametrize("spelled,plain", VARIANTS)
def test_lookup_finds_the_plain_name(spelled, plain):
    assert lookup(spelled, {plain}) == plain


def test_every_rule_table_sees_through_the_spelling():
    assert capabilities.capability_of("CreateProcessW") == capabilities.capability_of("CreateProcess")
    assert capabilities.capability_of("__imp_VirtualAlloc") is not None
    assert capabilities.capability_of("socket@GLIBC_2.2.5") is not None
    assert flow.lookup("__strcpy_chk", flow.SINKS) == "strcpy"
    assert flow.lookup("__read_chk", flow.SOURCES) == "read"
    assert flow.lookup("fgets_unlocked", flow.SOURCES) == "fgets"
    known = getattr(anti, "_KNOWN")
    assert lookup("IsDebuggerPresent", known) and lookup("__imp_IsDebuggerPresent", known)
    for note, domain in [("`run` calls __strcpy_chk@plt at 0x1200.", "vuln"),
                         ("`run` calls `__isoc99_sscanf@plt` at 0x1200.", "vuln"),
                         ("`main` calls CreateProcessW@iat at 0x401200.", "vuln"),
                         ("`main` calls __imp_WSAStartup@iat at 0x401200.", "net"),
                         ("`f` calls BCryptEncrypt@iat at 0x401200.", "crypto")]:
        assert specialists.matches(domain, note), (note, domain)
    assert not specialists.matches("vuln", "`main` calls my_strcpy_helper@plt at 0x1200.")

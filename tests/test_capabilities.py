from maid.capabilities import capability_of, normalize


def test_import_names_normalise_across_formats():
    assert normalize("socket@GLIBC_2.2.5") == "socket"
    assert normalize("__imp_CreateProcessW") == "CreateProcess"
    assert normalize("_VirtualAllocEx@20") == "VirtualAllocEx"
    assert capability_of("WriteProcessMemory") == "writing into other processes"
    assert capability_of("InternetOpenUrlA") == "network communication"
    assert capability_of("RegSetValueExW") == "registry access"
    assert capability_of("printf") is None
    assert capability_of("") is None

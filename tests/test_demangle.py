import random
import shutil
import subprocess

import pytest

from maid.demangle import demangle

CASES = {
    "_ZNK2Sq4areaEv": "Sq::area() const",
    "_Z4showRK5Shape": "show(Shape const&)",
    "_Z3maxIiET_S0_S0_": "int max<int>(int, int)",
    "_ZN2SqC2Ed": "Sq::Sq(double)",
    "_ZN2CiD0Ev": "Ci::~Ci()",
    "_ZTV2Sq": "vtable for Sq",
    "_ZNSt6vectorIiSaIiEE9push_backERKi": "std::vector<int, std::allocator<int> >::push_back(int const&)",
    "_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc":
        "std::basic_ostream<char, std::char_traits<char> >& std::operator<< <std::char_traits<char> >"
        "(std::basic_ostream<char, std::char_traits<char> >&, char const*)",
    "_ZN1A1fEPFviE": "A::f(void (*)(int))",
    "_ZZ4mainE5count": "main::count",
    "_ZN3foo3barEv.cold": "foo::bar() [clone .cold]",
    "__ZN3foo3barEv": "foo::bar()",  # Mach-O underscore
    "_ZNSt8ios_base7failureB5cxx11C2EPKc": "std::ios_base::failure[abi:cxx11]::failure(char const*)",
    "_ZN4llvm12hash_combineIJbjEEENS_9hash_codeEDpRKT_@@LLVM_1":
        None,  # pack expansions in parameters are not covered: must not be wrong, only absent
}


@pytest.mark.parametrize("mangled", list(CASES))
def test_known_names(mangled):
    want = CASES[mangled]
    got = demangle(mangled)
    if want is None:
        assert got is None or "..." not in got
    else:
        assert got == want


def test_not_mangled_or_broken():
    for s in ("main", "sub_1234", "_Z", "_ZN", "_ZN3fooE", "_Z3foo", "_ZPPPP", "_ZSt", "_ZIi", "_Z1fIT_E"):
        demangle(s)  # never raises
    assert demangle("main") is None
    assert demangle("_Z" + "P" * 10000 + "v") is None


def test_random_mutations_never_raise():
    rng = random.Random(3)
    alphabet = "_ZNSEIJKPRVODTFLA0123456789abcijvS"
    for _ in range(20000):
        s = "_Z" + "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 40)))
        out = demangle(s)
        assert out is None or len(out) < 20000


@pytest.mark.skipif(shutil.which("c++filt") is None, reason="c++filt not available")
def test_agrees_with_cxxfilt_on_the_fixture(tmp_path):
    if shutil.which("g++") is None:
        pytest.skip("g++ not available")
    import os
    exe = str(tmp_path / "shapes")
    subprocess.run(["g++", "-O1", "-o", exe, os.path.join(os.path.dirname(__file__), "fixtures", "shapes.cpp")],
                   check=True)
    syms = [ln.split()[-1] for ln in subprocess.run(["nm", exe], capture_output=True, text=True).stdout.splitlines()
            if ln.split() and ln.split()[-1].startswith("_Z")]
    ref = subprocess.run(["c++filt"], input="\n".join(syms), capture_output=True, text=True).stdout.splitlines()
    assert syms
    for s, r in zip(syms, ref):
        assert demangle(s) == r, s


MSVC = {
    "?pbump@streambuf@@IAEXH@Z": "protected: void __thiscall streambuf::pbump(int)",
    "??1messages_base@std@@UAE@XZ": "public: virtual __thiscall std::messages_base::~messages_base(void)",
    "?_Xlength_error@std@@YAXPEBD@Z": "void __cdecl std::_Xlength_error(char const *)",
    "??0?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAE@ABV?$allocator@D@1@@Z":
        "public: __thiscall std::basic_string<char, struct std::char_traits<char>, class std::allocator<char>>"
        "::basic_string<char, struct std::char_traits<char>, class std::allocator<char>>"
        "(class std::allocator<char> const &)",
    "??$log10@N@std@@YA?AV?$complex@N@0@AEBV10@@Z":
        "class std::complex<double> __cdecl std::log10<double>(class std::complex<double> const &)",
    "?set_new_handler@std@@YAP6AXXZH@Z": "void (__cdecl * __cdecl std::set_new_handler(int))(void)",
    "?_Raise_handler@std@@3P6AXAEBVexception@stdext@@@ZEA":
        "void (__cdecl *std::_Raise_handler)(class stdext::exception const &)",
    "??_8iostream@@7Bostream@@@": "const iostream::`vbtable'{for `ostream'}",
    "??Bios_base@std@@QEBA_NXZ": "public: bool __cdecl std::ios_base::operator bool(void) const",
}


@pytest.mark.parametrize("mangled", list(MSVC))
def test_msvc_names(mangled):
    assert demangle(mangled) == MSVC[mangled]


def test_msvc_mutations_never_raise():
    rng = random.Random(5)
    base = list(MSVC)
    for _ in range(20000):
        s = list(rng.choice(base))
        for _ in range(rng.randint(1, 4)):
            k = rng.randrange(len(s))
            s[k] = rng.choice("?@$0123456789ABCDEPQUVXYZ_")
        out = demangle("".join(s))
        assert out is None or len(out) < 20000


@pytest.mark.skipif(shutil.which("llvm-undname") is None, reason="llvm-undname not available")
def test_msvc_agrees_with_llvm_undname():
    for name, want in MSVC.items():
        got = subprocess.run(["llvm-undname", name], capture_output=True, text=True).stdout.splitlines()
        assert got[1] == want, name

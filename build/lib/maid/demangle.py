"""A small Itanium C++ ABI demangler in pure Python (GCC/Clang names, as on ELF and Mach-O).

maid keeps every parser of untrusted input in Python, so it does not hand symbol names to
c++filt. This covers the common grammar: nested and template names, constructors and
destructors, operators, builtin, qualified, pointer, reference, function and array types,
substitutions, template parameters and integer literals. Anything else returns None and the
caller keeps the mangled name, which is still exact.
"""

from __future__ import annotations

BUILTIN = {
    "v": "void", "w": "wchar_t", "b": "bool", "c": "char", "a": "signed char", "h": "unsigned char",
    "s": "short", "t": "unsigned short", "i": "int", "j": "unsigned int", "l": "long",
    "m": "unsigned long", "x": "long long", "y": "unsigned long long", "n": "__int128",
    "o": "unsigned __int128", "f": "float", "d": "double", "e": "long double", "g": "__float128",
    "z": "...",
}
BUILTIN_D = {"Di": "char32_t", "Ds": "char16_t", "Du": "char8_t", "Dn": "decltype(nullptr)",
             "Da": "auto", "Dc": "decltype(auto)", "Df": "decimal32", "Dd": "decimal64", "De": "decimal128"}
OPERATORS = {
    "nw": "new", "na": "new[]", "dl": "delete", "da": "delete[]", "ps": "+", "ng": "-", "ad": "&",
    "de": "*", "co": "~", "pl": "+", "mi": "-", "ml": "*", "dv": "/", "rm": "%", "an": "&", "or": "|",
    "eo": "^", "aS": "=", "pL": "+=", "mI": "-=", "mL": "*=", "dV": "/=", "rM": "%=", "aN": "&=",
    "oR": "|=", "eO": "^=", "ls": "<<", "rs": ">>", "lS": "<<=", "rS": ">>=", "eq": "==", "ne": "!=",
    "lt": "<", "gt": ">", "le": "<=", "ge": ">=", "ss": "<=>", "nt": "!", "aa": "&&", "oo": "||",
    "pp": "++", "mm": "--", "cm": ",", "pm": "->*", "pt": "->", "cl": "()", "ix": "[]", "qu": "?",
}
_TR = "std::char_traits<char>"
STD_SUBS = {
    "St": "std", "Sa": "std::allocator", "Sb": "std::basic_string",
    "Ss": f"std::basic_string<char, {_TR}, std::allocator<char> >",
    "Si": f"std::basic_istream<char, {_TR} >", "So": f"std::basic_ostream<char, {_TR} >",
    "Sd": f"std::basic_iostream<char, {_TR} >",
}
MAX_LEN = 4096
MAX_OUT = 16384


class _Fail(Exception):
    pass


class _T:
    """A type being printed: text before the declarator and after it (for function and array types)."""

    __slots__ = ("left", "right", "func")

    def __init__(self, left: str, right: str = "", func: bool = False):
        self.left, self.right, self.func = left, right, func
        if len(left) + len(right) > MAX_OUT:  # substitutions can double the text at every step
            raise _Fail

    def __str__(self) -> str:
        if self.func:  # a bare function type: void (int)
            return self.left[:-1] + self.right[1:]
        return self.left + self.right

    def wrap(self, op: str) -> "_T":
        if op in ("&", "&&") and not self.right and self.left.endswith("&"):
            return _T(self.left if op == "&&" else self.left.rstrip("&") + "&")  # reference collapsing
        if self.func:  # pointer or reference to function: void (*)(int)
            return _T(self.left + op, self.right)
        if self.right.startswith(" ["):  # pointer to array: int (*) [4]
            return _T(self.left + " (" + op, ")" + self.right)
        if self.right:
            return _T(self.left + op, self.right)
        return _T(self.left + op)


class _P:
    def __init__(self, s: str):
        self.s, self.i = s, 0
        self.subs: list[_T] = []
        self.targs: list[_T] = []
        self.depth = 0

    def peek(self, n: int = 1) -> str:
        return self.s[self.i:self.i + n]

    def take(self, n: int = 1) -> str:
        if self.i + n > len(self.s):
            raise _Fail
        out = self.s[self.i:self.i + n]
        self.i += n
        return out

    def eat(self, c: str) -> bool:
        if self.s.startswith(c, self.i):
            self.i += len(c)
            return True
        return False

    def number(self) -> int:
        j = self.i
        while j < len(self.s) and self.s[j].isdigit():
            j += 1
        if j == self.i:
            raise _Fail
        v, self.i = int(self.s[self.i:j]), j
        return v

    def seq_id(self, end: str) -> int:
        """S_ is 0, S0_ is 1, SA_ is 11 (base 36 digits, plus one)."""
        if self.eat(end):
            return 0
        v = 0
        while not self.eat(end):
            c = self.take()
            if c.isdigit():
                v = v * 36 + int(c)
            elif c.isupper():
                v = v * 36 + ord(c) - 55
            else:
                raise _Fail
        return v + 1

    # ------------------------------------------------------------------ names
    def source_name(self) -> str:
        n = self.number()
        name = self.take(n)
        return "(anonymous namespace)" if name.startswith("_GLOBAL__N") else name

    def unqualified(self, prev: str) -> tuple[str, bool]:
        """One name component; second value is True for constructors, destructors and conversions."""
        name, special = self._unqualified(prev)
        while self.peek() == "B" and self.peek(2)[1:].isdigit():
            self.take()
            name += f"[abi:{self.source_name()}]"
        return name, special

    def _unqualified(self, prev: str) -> tuple[str, bool]:
        c = self.peek()
        if c.isdigit():
            return self.source_name(), False
        if c == "C" and self.peek(2)[1:] in ("1", "2", "3", "4", "5", "I"):
            self.take(2)
            return _base(prev), True
        if c == "D" and self.peek(2)[1:] in ("0", "1", "2", "4", "5"):
            self.take(2)
            return "~" + _base(prev), True
        if self.peek(2) == "cv":
            self.take(2)
            return "operator " + str(self.type()), True
        if self.peek(2) == "li":
            self.take(2)
            return 'operator"" ' + self.source_name(), False
        op = OPERATORS.get(self.peek(2))
        if op:
            self.take(2)
            return "operator" + (" " if op[0].isalpha() else "") + op, False
        if c == "L":  # internal linkage marker
            self.take()
            return self.source_name(), False
        if self.peek(2) == "Ul":  # lambda closure type
            self.take(2)
            params = []
            while self.peek() != "E":
                params.append(self.type())
            self.take()
            n = self.seq_id("_")
            return f"{{lambda({_params(params)})#{n + 1}}}", False
        if c == "U" and self.peek(2) == "Ut":  # unnamed type
            self.take(2)
            n = self.seq_id("_")
            return f"{{unnamed type#{n + 1}}}", False
        raise _Fail

    def template_args(self) -> list[_T]:
        if not self.eat("I"):
            raise _Fail
        args = []
        while not self.eat("E"):
            args.append(self.template_arg())
        return args

    def template_arg(self) -> _T:
        if self.eat("L"):
            return _T(self.literal())
        if self.peek() == "J":  # argument pack
            self.take()
            items = []
            while not self.eat("E"):
                items.append(str(self.template_arg()))
            return _T(", ".join(items))
        if self.peek() == "X":
            raise _Fail  # expressions: not covered
        return self.type()

    def literal(self) -> str:
        if self.peek(2) == "_Z":
            self.take(2)
            out = self.encoding()
            self.eat("E")
            return out
        t = self.type()
        neg = self.eat("n")
        j = self.i
        while j < len(self.s) and self.s[j] != "E":
            j += 1
        val, self.i = self.s[self.i:j], j + 1
        ts = str(t)
        if ts == "bool":
            return "true" if val == "1" else "false"
        val = ("-" if neg else "") + val
        suffix = {"int": "", "unsigned int": "u", "long": "l", "unsigned long": "ul",
                  "long long": "ll", "unsigned long long": "ull"}
        if ts in suffix:
            return val + suffix[ts]
        return f"({ts}){val}"

    def name(self) -> tuple[str, bool, list[_T] | None, str]:
        """(qualified name, is ctor/dtor/conversion, template args of the last component, cv of `this`)."""
        if self.eat("N"):
            cv = self.cv()
            ref = "&" if self.eat("R") else "&&" if self.eat("O") else ""
            parts: list[str] = []
            special, targs = False, None
            while not self.eat("E"):
                targs = None
                if self.peek() == "S" and self.peek(2) != "St":
                    if parts:
                        raise _Fail
                    parts.append(str(self.substitution()))
                    continue
                if self.eat("St"):
                    parts.append("std")
                    continue
                if self.peek() == "T":
                    parts.append(str(self.template_param()))
                    self.subs.append(_T("::".join(parts)))
                    continue
                if self.peek() == "I":
                    targs = self.template_args()
                    parts[-1] += (" " if parts[-1].endswith("<") else "") + _targs(targs)
                else:
                    comp, special = self.unqualified(parts[-1] if parts else "")
                    parts.append(comp)
                if self.peek() != "E":
                    self.subs.append(_T("::".join(parts)))
            if not parts:
                raise _Fail
            return "::".join(parts), special, targs, " ".join(x for x in (cv, ref) if x)
        if self.eat("Z"):  # local name: function::name
            outer = self.encoding(top=False)
            if not self.eat("E"):
                raise _Fail
            if self.eat("s"):
                inner = "string literal"
            else:
                inner, _, _, _ = self.name()
            if self.eat("_"):
                self.number() if self.peek().isdigit() else None
                self.eat("_")
            return f"{outer}::{inner}", False, None, ""
        std = self.eat("St")
        if self.peek() == "S":
            base = str(self.substitution())
        else:
            base, special = self.unqualified("")
            base = ("std::" if std else "") + base
            if self.peek() == "I":
                self.subs.append(_T(base))
        if self.peek() == "I":
            targs = self.template_args()
            return base + (" " if base.endswith("<") else "") + _targs(targs), False, targs, ""
        return base, False, None, ""

    def substitution(self) -> _T:
        two = self.peek(2)
        if two in STD_SUBS and two != "St":
            self.take(2)
            return _T(STD_SUBS[two])
        if not self.eat("S"):
            raise _Fail
        k = self.seq_id("_")
        if k >= len(self.subs):
            raise _Fail
        return self.subs[k]

    def template_param(self) -> _T:
        if not self.eat("T"):
            raise _Fail
        k = self.seq_id("_")
        if k >= len(self.targs):
            raise _Fail
        return self.targs[k]

    def cv(self) -> str:
        out = []
        if self.eat("r"):
            out.append("restrict")
        if self.eat("V"):
            out.append("volatile")
        if self.eat("K"):
            out.append("const")
        return " ".join(reversed(out))

    # ------------------------------------------------------------------ types
    def type(self) -> _T:
        self.depth += 1
        if self.depth > 64:
            raise _Fail
        try:
            return self._type()
        finally:
            self.depth -= 1

    def _type(self) -> _T:
        c = self.peek()
        if not c:
            raise _Fail
        if c in BUILTIN:
            self.take()
            return _T(BUILTIN[c])
        if self.peek(2) == "DF":  # _FloatN
            self.take(2)
            n = self.number()
            if not self.eat("_"):
                raise _Fail
            return _T(f"_Float{n}")
        if c == "D" and self.peek(2) in BUILTIN_D:
            return _T(BUILTIN_D[self.take(2)])
        if c == "u":
            self.take()
            return _T(self.source_name())
        if c in "rVK":
            cv = self.cv()
            t = self.type()
            out = _T(f"{t.left} {cv}", t.right) if not t.right else _T(t.left, t.right + " " + cv, t.func)
            self.subs.append(out)
            return out
        if c in "PRO":
            self.take()
            t = self.type()
            op = {"P": "*", "R": "&", "O": "&&"}[c]
            out = t.wrap(op)
            self.subs.append(out)
            return out
        if c == "F":
            self.take()
            self.eat("Y")
            ret = self.type()
            params = []
            while self.peek() != "E" and self.peek(2) not in ("RE", "OE"):
                params.append(self.type())
            ref = " &" if self.eat("R") else " &&" if self.eat("O") else ""
            if not self.eat("E"):
                raise _Fail
            out = _T(f"{ret} (", f")({_params(params)}){ref}", func=True)
            self.subs.append(out)
            return out
        if c == "A":
            self.take()
            n = str(self.number()) if self.peek().isdigit() else ""
            if not self.eat("_"):
                raise _Fail
            t = self.type()
            out = _T(t.left, f" [{n}]" + t.right)
            self.subs.append(out)
            return out
        if c == "T":
            t = self.template_param()
            self.subs.append(t)
            if self.peek() == "I":
                args = self.template_args()
                t = _T(str(t) + _targs(args))
                self.subs.append(t)
            return t
        if c == "S" and self.peek(2) != "St":
            two = self.peek(2)
            t = self.substitution()
            if self.peek() == "I":
                args = self.template_args()
                t = _T(str(t) + _targs(args))
                self.subs.append(t)
            return t
        if self.peek(2) == "Dp":  # pack expansion
            self.take(2)
            t = self.type()
            self.subs.append(t)
            return t
        if c == "N" or c == "Z" or c.isdigit() or self.peek(2) == "St":
            n, _, _, _ = self.name()
            out = _T(n)
            self.subs.append(out)
            return out
        raise _Fail

    # ------------------------------------------------------------------ encoding
    def encoding(self, top: bool = True) -> str:
        if self.peek() in ("T", "G"):
            return self.special()
        saved = self.targs
        name, special, targs, cv = self.name()
        if targs is not None:
            self.targs = targs
        if self.i >= len(self.s) or self.peek() == "E":
            self.targs = saved if targs is None else self.targs
            return name
        ret = ""
        if targs is not None and not special:
            ret = str(self.type()) + " "
            if not top:
                ret = ""  # c++filt leaves the return type out of an enclosing function's name
        params = []
        while self.i < len(self.s) and self.peek() != "E" and self.peek() != ".":
            params.append(self.type())
        if not params:
            raise _Fail
        return f"{ret}{name}({_params(params)})" + (" " + cv if cv else "")

    def special(self) -> str:
        two = self.take(2)
        table = {"TV": "vtable for ", "TT": "VTT for ", "TI": "typeinfo for ", "TS": "typeinfo name for "}
        if two in table:
            return table[two] + str(self.type())
        if two == "GT":
            self.take()
            return "transaction clone for " + self.encoding()
        if two == "GV":
            return "guard variable for " + self.name()[0]
        if two in ("Th", "Tv"):
            while self.peek() != "_":
                self.take()
            self.take()
            if two == "Tv":
                while self.peek() != "_":
                    self.take()
                self.take()
            return ("non-virtual thunk to " if two == "Th" else "virtual thunk to ") + self.encoding()
        raise _Fail


def _base(prev: str) -> str:
    """Class name for a constructor: the last component without its template arguments."""
    while prev.endswith("]") and "[abi:" in prev:
        prev = prev[:prev.rindex("[abi:")]
    depth, j = 0, len(prev)
    while j > 0:
        j -= 1
        if prev[j] == ">":
            depth += 1
        elif prev[j] == "<":
            depth -= 1
            if depth == 0:
                return _base(prev[:j])
        elif prev[j] == ":" and depth == 0:
            return prev[j + 1:]
    if not prev:
        raise _Fail
    return prev


def _targs(args: list[_T]) -> str:
    s = ", ".join(str(a) for a in args if str(a))  # an empty pack prints nothing
    tight = bool(args) and not str(args[-1])  # c++filt prints `>>` after a trailing empty pack
    return f"<{s}{' ' if s.endswith('>') and not tight else ''}>"


def _params(params: list[_T]) -> str:
    if len(params) == 1 and str(params[0]) == "void":
        return ""
    return ", ".join(str(p) for p in params)


def demangle(sym: str) -> str | None:
    """The readable form of a mangled C++ name (Itanium or MSVC), or None if not one or not covered."""
    if sym.startswith("?"):
        from .msvc_demangle import demangle as msvc

        return msvc(sym)
    base, _, suffix = sym.partition("@")
    mangled = base[1:] if base.startswith("__Z") else base  # Mach-O adds an underscore
    if not mangled.startswith("_Z") or len(mangled) > MAX_LEN:
        return None
    clone = ""
    if "." in mangled:  # gcc clones: foo.isra.0, foo.cold
        mangled, _, rest = mangled.partition(".")
        if not rest or rest.endswith("."):
            return None
        clone = f" [clone .{rest}]"
    p = _P(mangled)
    p.i = 2
    try:
        out = p.encoding()
        if p.i != len(mangled):
            return None
    except (_Fail, ValueError, IndexError, RecursionError):
        return None
    return out + clone + (f"@{suffix}" if suffix else "")

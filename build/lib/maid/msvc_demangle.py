"""A small Microsoft Visual C++ name demangler in pure Python (PE imports and symbols).

Output follows llvm-undname's style. It covers functions (global, member, static, virtual),
variables, vftables, operators, templates, back-references, pointers and references,
function pointers and integer template arguments. Anything else returns None, and the caller
keeps the decorated name, which is exact.
"""

from __future__ import annotations

PRIMITIVE = {
    "C": "signed char", "D": "char", "E": "unsigned char", "F": "short", "G": "unsigned short",
    "H": "int", "I": "unsigned int", "J": "long", "K": "unsigned long", "M": "float", "N": "double",
    "O": "long double", "X": "void", "Z": "...",
}
PRIMITIVE_EXT = {"_J": "__int64", "_K": "unsigned __int64", "_N": "bool", "_W": "wchar_t", "_S": "char16_t",
                 "_U": "char32_t", "_Q": "char8_t", "_M": "__float128"}
CALLCONV = {"A": "__cdecl", "B": "__cdecl", "C": "__pascal", "E": "__thiscall", "G": "__stdcall",
            "I": "__fastcall", "Q": "__vectorcall", "S": "__swift_1"}
OPERATORS = {
    "0": None, "1": None, "2": "operator new", "3": "operator delete", "4": "operator=", "5": "operator>>",
    "6": "operator<<", "7": "operator!", "8": "operator==", "9": "operator!=", "A": "operator[]",
    "B": None, "C": "operator->", "D": "operator*", "E": "operator++", "F": "operator--", "G": "operator-",
    "H": "operator+", "I": "operator&", "J": "operator->*", "K": "operator/", "L": "operator%",
    "M": "operator<", "N": "operator<=", "O": "operator>", "P": "operator>=", "Q": "operator,",
    "R": "operator()", "S": "operator~", "T": "operator^", "U": "operator|", "V": "operator&&",
    "W": "operator||", "X": "operator*=", "Y": "operator+=", "Z": "operator-=",
}
OPERATORS_U = {
    "0": "operator/=", "1": "operator%=", "2": "operator>>=", "3": "operator<<=", "4": "operator&=",
    "5": "operator|=", "6": "operator^=", "7": "`vftable'", "8": "`vbtable'", "9": "`vcall'",
    "A": "`typeof'", "B": "`local static guard'", "D": "`vbase dtor'", "E": "`vector deleting dtor'",
    "F": "`default ctor closure'", "G": "`scalar deleting dtor'", "H": "`vector ctor iterator'",
    "I": "`vector dtor iterator'", "J": "`vector vbase ctor iterator'", "U": "operator new[]",
    "V": "operator delete[]",
}
ACCESS = {  # letter -> (access, kind) where kind is "", "static", "virtual"
    **{c: ("private", k) for c, k in zip("ABCDEF", ("", "", "static", "static", "virtual", "virtual"))},
    **{c: ("protected", k) for c, k in zip("IJKLMN", ("", "", "static", "static", "virtual", "virtual"))},
    **{c: ("public", k) for c, k in zip("QRSTUV", ("", "", "static", "static", "virtual", "virtual"))},
}
_D = "\1"
MAX_LEN = 4096
MAX_OUT = 16384


class _Fail(Exception):
    pass


class _P:
    def __init__(self, s: str):
        self.s, self.i = s, 0
        self.names: list[str] = []  # name back-references 0-9
        self.types: list[str] = []  # parameter back-references 0-9
        self.depth = 0

    def peek(self, n: int = 1) -> str:
        return self.s[self.i:self.i + n]

    def take(self, n: int = 1) -> str:
        if self.i + n > len(self.s):
            raise _Fail
        out = self.s[self.i:self.i + n]
        self.i += n
        return out

    def eat(self, t: str) -> bool:
        if self.s.startswith(t, self.i):
            self.i += len(t)
            return True
        return False

    def number(self) -> int:
        neg = self.eat("?")
        c = self.take()
        if c.isdigit():
            v = int(c) + 1
        else:
            v = 0
            while c != "@":
                if not "A" <= c <= "P":
                    raise _Fail
                v = v * 16 + ord(c) - ord("A")
                c = self.take()
        return -v if neg else v

    def _remember(self, name: str) -> None:
        if len(self.names) < 10 and name not in self.names:
            self.names.append(name)

    # ------------------------------------------------------------------ names
    def simple(self) -> str:
        j = self.s.find("@", self.i)
        if j < 0 or j == self.i:
            raise _Fail
        out, self.i = self.s[self.i:j], j + 1
        self._remember(out)
        return out

    def template_name(self, remember: bool = True) -> str:
        """?$name@args@ (the caller has eaten ?$)."""
        saved_n, saved_t = self.names, self.types
        self.names, self.types = [], []
        try:
            if self.eat("?"):
                base = self.operator_name()
            else:
                base = self.simple()
            args = []
            while not self.eat("@"):
                args.append(self.template_arg())
        finally:
            self.names, self.types = saved_n, saved_t
        out = f"{base}<{', '.join(a for a in args if a)}>"
        if remember:
            self._remember(out)
        return out

    def template_arg(self) -> str:
        if self.eat("$0"):
            return str(self.number())
        if self.eat("$$V") or self.eat("$$Z"):
            return ""
        if self.peek(2) in ("$1", "$E"):
            self.take(2)
            return "&" + self.symbol_name_only()
        return self.type()

    def symbol_name_only(self) -> str:
        if not self.eat("?"):
            raise _Fail
        name = self.full_name()
        self.encoding(name)  # consume its type
        return name

    def operator_name(self, top: bool = False) -> str:
        """After `?` in name position: ?0 ctor, ?1 dtor, ?_X extended, ?$ template."""
        if self.eat("$"):
            return self.template_name(remember=not top)  # a templated symbol's own name is not memorised
        c = self.take()
        if c == "_":
            c2 = self.take()
            if c2 in OPERATORS_U:
                return OPERATORS_U[c2]
            if c2 == "_":
                raise _Fail
            raise _Fail
        if c in ("0", "1"):
            return "\0ctor" if c == "0" else "\0dtor"
        if c == "B":
            return "\0conv"
        op = OPERATORS.get(c)
        if op is None:
            raise _Fail
        return op

    def scope_part(self) -> str:
        c = self.peek()
        if c.isdigit():
            self.take()
            k = int(c)
            if k >= len(self.names):
                raise _Fail
            return self.names[k]
        if self.eat("?$"):
            return self.template_name()
        if self.eat("?A"):  # anonymous namespace: ?A0x1234abcd@
            j = self.s.find("@", self.i)
            if j < 0:
                raise _Fail
            self.i = j + 1
            self._remember("`anonymous namespace'")
            return "`anonymous namespace'"
        if c == "?":  # ?1? local scope numbering or nested symbol: not covered
            raise _Fail
        return self.simple()

    def full_name(self, top: bool = False) -> str:
        """First component (maybe an operator), then scopes until @, joined innermost-last."""
        if self.peek() == "?":
            self.take()
            first = self.operator_name(top)
        elif self.peek().isdigit():
            first = self.scope_part()
        else:
            first = self.simple()
        scopes = []
        while not self.eat("@"):
            scopes.append(self.scope_part())
        scopes.reverse()
        cls = scopes[-1] if scopes else ""
        if first == "\0ctor":
            first = cls
        elif first == "\0dtor":
            first = "~" + cls
        return "::".join(scopes + [first])

    # ------------------------------------------------------------------ types
    def type(self, param: bool = False) -> str:
        self.depth += 1
        if self.depth > 64:
            raise _Fail
        start = self.i
        try:
            if param and self.peek().isdigit():
                k = int(self.take())
                if k >= len(self.types):
                    raise _Fail
                return self.types[k]
            out = self._type()
            if len(out) > MAX_OUT:
                raise _Fail
            if param and self.i - start > 1 and len(self.types) < 10:
                self.types.append(out)
            return out
        finally:
            self.depth -= 1

    def _type(self) -> str:
        c = self.peek()
        if not c:
            raise _Fail
        if c in PRIMITIVE:
            self.take()
            return PRIMITIVE[c]
        if self.peek(2) in PRIMITIVE_EXT:
            return PRIMITIVE_EXT[self.take(2)]
        if self.eat("$$T"):
            return "std::nullptr_t"
        if c in "TUV" or (c == "W" and self.peek(2) == "W4"):
            kw = {"T": "union", "U": "struct", "V": "class", "W": "enum"}[c]
            self.take(2 if c == "W" else 1)
            return f"{kw} {self.full_name()}"
        if c in "PQRSA" or self.peek(3) == "$$Q":
            ref = "&&" if self.eat("$$Q") else "&" if self.peek() == "A" else "*"
            if ref != "&&":
                ptr_cv = {"P": "", "Q": "const", "R": "volatile", "S": "const volatile", "A": ""}[self.take()]
            else:
                ptr_cv = ""
            if self.eat("6"):  # pointer to function
                cc = CALLCONV.get(self.take())
                if cc is None:
                    raise _Fail
                ret = self.return_type().replace(_D, "")
                params = self.params().replace(_D, "")
                self.eat("Z")
                # _D marks where a declarator goes: int (__cdecl *name)(int)
                return f"{ret} ({cc} {ref}{ptr_cv}{_D})({params})"
            quals = ""
            while self.peek() in ("E", "I", "F"):
                quals += {"E": "", "I": " __restrict", "F": " __unaligned"}[self.take()]
            cv = {"A": "", "B": " const", "C": " volatile", "D": " const volatile"}.get(self.take())
            if cv is None:
                raise _Fail
            if self.peek() == "Y":  # pointer to array
                raise _Fail
            inner = self.type()
            if not (cv and inner.endswith(cv.strip())):  # a const pointer already says const
                inner += cv
            sep = "" if inner.endswith(("*", "&")) else " "
            return f"{inner}{sep}{ref}{ptr_cv}{quals}"
        if c == "?":  # a cv-qualified class value: ?B means const
            self.take()
            cv = {"A": "", "B": " const", "C": " volatile", "D": " const volatile"}.get(self.take())
            if cv is None:
                raise _Fail
            return self.type() + cv
        raise _Fail

    def return_type(self) -> str:
        if self.eat("@"):
            return ""
        if self.peek() == "?":
            self.take()
            cv = {"A": "", "B": " const", "C": " volatile", "D": " const volatile"}.get(self.take())
            if cv is None:
                raise _Fail
            return self.type() + cv
        return self.type()

    def params(self) -> str:
        if self.eat("X"):
            return "void"
        out = []
        while not (self.peek() in ("@", "Z") or not self.peek()):
            out.append(self.type(param=True))
        if not self.eat("@"):
            if not self.peek() == "Z":
                raise _Fail
        return ", ".join(out)

    # ------------------------------------------------------------------ symbols
    def encoding(self, name: str) -> str:
        c = self.take()
        if c in "01234":  # variable
            t = self.type()
            quals = ""
            while self.peek() in ("E", "I", "F"):
                self.take()
            cv = {"A": "", "B": " const", "C": " volatile", "D": " const volatile"}.get(self.take())
            if cv is None:
                raise _Fail
            access = {"0": "private: static ", "1": "protected: static ", "2": "public: static "}.get(c, "")
            if _D in t:
                return f"{access}{t.replace(_D, name, 1)}"
            if cv and t.endswith(cv.strip()):
                cv = ""
            if t.endswith(("*", "&")):
                return f"{access}{t}{cv.strip()}{' ' if cv else ''}{name}"
            return f"{access}{t}{cv}{quals} {name}"
        if c == "6" or c == "7":  # vftable / vbtable
            cv = {"A": "", "B": "const "}.get(self.take(), None)
            if cv is None:
                raise _Fail
            fors = []
            while not self.eat("@"):
                fors.append(self.full_name())
            return f"{cv}{name}" + "".join(f"{{for `{n}'}}" for n in fors)
        if c == "Y" or c == "Z":
            prefix, member = "", False
        elif c in ACCESS:
            access, kind = ACCESS[c]
            prefix = f"{access}: " + (f"{kind} " if kind else "")
            member = kind != "static"
        else:
            raise _Fail
        this_cv = ""
        if member:
            while self.peek() in ("E", "I", "F"):
                q = self.take()
                this_cv += {"E": "", "I": " __restrict", "F": " __unaligned"}[q]
            cv = {"A": "", "B": " const", "C": " volatile", "D": " const volatile"}.get(self.take())
            if cv is None:
                raise _Fail
            this_cv = cv + this_cv
        cc = CALLCONV.get(self.take())
        if cc is None:
            raise _Fail
        if "\0conv" in name:
            ret = self.return_type()
            name = name.replace("\0conv", f"operator {ret}")
        else:
            ret = self.return_type()
        params = self.params()
        if not self.eat("Z"):
            raise _Fail
        params = params.replace(_D, "")
        if _D in ret:  # returns a function pointer: int (__cdecl * __cdecl f(void))(int)
            return prefix + ret.replace(_D, f" {cc} {name}({params}){this_cv}", 1)
        head = f"{prefix}{ret + ' ' if ret else ''}{cc} {name}({params}){this_cv}"
        return head


def demangle(sym: str) -> str | None:
    """The readable form of an MSVC-decorated name, or None if it is not one or not covered."""
    base, sep, suffix = sym.partition("@@@")  # never part of a valid name; keep simple
    if not sym.startswith("?") or len(sym) > MAX_LEN:
        return None
    p = _P(sym)
    p.take()
    try:
        name = p.full_name(top=True)
        out = p.encoding(name)
        if p.i != len(sym):
            return None
    except (_Fail, ValueError, IndexError, RecursionError):
        return None
    out = out.replace(_D, "")
    if "\0" in out or len(out) > MAX_OUT:
        return None
    return out

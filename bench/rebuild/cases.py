"""Input generators for the rebuild bench: one function per program, seeded, so every machine
writes the same cases. A case is {"id", "kind", "args", "stdin"} (stdin is text, written as UTF-8, or
bytes); kind is "normal", "edge" or
"error" (the scorer reports each separately). Expected outputs are never written here: they come
from running the original build (rebuild.py cases), so the key is the program, not a guess.

Cases stay small (stdin under 8 KiB) so a rebuilt program's output can be compared whole.
"""

from __future__ import annotations

import random
import string

N = 40  # cases per program; error and edge cases are a fixed part of that


def _case(cases, kind, stdin, args=()):
    cases.append({"id": f"{len(cases):03d}", "kind": kind, "args": list(args), "stdin": stdin})


def csvstat(r: random.Random):
    c = []
    def num():
        v = r.choice([r.randint(-500, 500), r.randint(0, 99999)])
        return str(v) if r.random() < 0.5 else f"{v}.{r.randint(0, 99):0{r.choice([1, 2])}d}"
    def field():
        x = r.random()
        if x < 0.6: return num()
        if x < 0.75: return r.choice(["n/a", "", "abc", "1.234", "--3", "+7", "1.2.3", "-"])
        return '"' + r.choice(["a,b", 'say ""hi""', "12", "x;y"]) + '"'
    for _ in range(N - 8):
        delim = r.choice([",", ",", ";", "|"])
        rows = [delim.join(field() if delim == "," else field().replace(",", delim)
                           for _ in range(r.randint(1, 5))) for _ in range(r.randint(1, 12))]
        args = []
        if r.random() < 0.4:
            args.append("-H"); rows.insert(0, delim.join(r.choice(["id", "price", "qty", "name"]) for _ in range(3)))
        if delim != ",": args += ["-d", delim]
        _case(c, "normal", "\n".join(rows) + "\n", args)
    _case(c, "edge", "")
    _case(c, "edge", "\n\n\n")
    _case(c, "edge", "1,2,3\n4\n5,6,7,8\n")
    _case(c, "edge", ",".join(str(i) for i in range(20)) + "\n")   # more than 16 columns
    _case(c, "error", 'a,"open\n')
    _case(c, "error", "1\n", ["-d"])
    _case(c, "error", "1\n", ["-x"])
    _case(c, "edge", "-0.5,0.05,99999999999\n")
    return c


def huffman(r: random.Random):
    c = []
    for _ in range(N - 6):
        alpha = r.choice([string.ascii_lowercase[:r.randint(2, 26)], "ab", string.printable, "\x00\x01\xff"])
        weights = [r.random() ** 3 for _ in alpha]
        _case(c, "normal", "".join(r.choices(alpha, weights, k=r.randint(1, 600))))
    _case(c, "error", "")
    _case(c, "edge", "a")
    _case(c, "edge", "aaaa")
    _case(c, "edge", "ab")
    _case(c, "edge", "".join(chr(i) for i in range(128)))
    _case(c, "edge", "abcd" * 50)
    return c


def _date(r):
    y = r.choice([r.randint(1, 9999), r.randint(1890, 2100), 1600, 1900, 2000, 2024, 1])
    m = r.randint(1, 12)
    d = r.randint(1, 28 if r.random() < 0.8 else 31)
    return f"{y:04d}-{m:02d}-{d:02d}"


def dates(r: random.Random):
    c = []
    for _ in range(N - 4):
        lines = []
        for _ in range(r.randint(1, 10)):
            k = r.choice(["dow", "diff", "add", "week", "week"])
            if k == "diff": lines.append(f"diff {_date(r)} {_date(r)}")
            elif k == "add": lines.append(f"add {_date(r)} {r.randint(-400000, 400000) if r.random() < .3 else r.randint(-60, 60)}")
            else: lines.append(f"{k} {_date(r)}")
            if r.random() < 0.1:
                lines.append(r.choice(["dow 2023-02-29", "dow 2024-02-29", "week 0000-01-01", "add 2020-01-01 x",
                                       "foo 2020-01-01", "dow", "diff 2020-01-01", "dow 2020-1-1", "dow 10000-01-01"]))
        _case(c, "normal", "\n".join(lines) + "\n")
    _case(c, "edge", "week 2004-12-31\nweek 2005-01-01\nweek 2008-12-29\nweek 2010-01-03\nweek 9999-12-31\nweek 0001-01-01\n")
    _case(c, "edge", "add 9999-12-31 1\nadd 0001-01-01 -1\nadd 0001-01-01 3652058\ndiff 0001-01-01 9999-12-31\n")
    _case(c, "error", "".join(f"dow x{i}\n" for i in range(120)))
    _case(c, "edge", "")
    return c


def _vm_prog(r):
    """Mostly well-formed straight-line programs (the stack depth is tracked so binary operators
    have operands), with some random ones that fail early."""
    if r.random() < 0.25:
        ops = []
        for _ in range(r.randint(1, 30)):
            op = r.choice([1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 14, 15, 10, 11, 12])
            ops.append(op)
            if op in (1, 10, 11): ops.append(r.randint(0, 40) if op != 1 else r.randint(0, 255))
            if op == 13: ops += [r.randint(0, 255), r.randint(0, 255)]
        return ops
    ops, depth = [], 0
    for _ in range(r.randint(2, 40)):
        if depth < 2 or r.random() < 0.3:
            if r.random() < 0.3: ops += [13, r.randint(0, 255), r.randint(0, 255)]
            else: ops += [1, r.choice([0, 1, 2, 3, 7, 10, 255, r.randint(0, 255)])]
            depth += 1
        else:
            op = r.choice([2, 3, 4, 5, 14, 15, 6, 7, 8, 9])
            ops.append(op)
            depth += {6: 1, 7: 0, 8: -1, 9: -1}.get(op, -1)
    ops += [9] * depth + ([12] if r.random() < 0.5 else [])
    return ops


def stackvm(r: random.Random):
    c = []
    hexs = lambda b: " ".join(f"{x:02x}" for x in b)
    for _ in range(N - 12):
        _case(c, "normal", hexs(_vm_prog(r)) + "\n")
    imin = "0d 80 00 0d 01 00 04 0d 01 00 04 "      # 0x8000 * 0x100 * 0x100 wraps to INT32_MIN
    _case(c, "edge", imin + "06 01 00 01 01 03 05 09 01 00 01 01 03 0e 09")
    _case(c, "error", "01")
    _case(c, "error", "01 02 0d 01")
    # count down from 5 (a loop), factorial-ish, overflow, deep stack
    _case(c, "edge", "01 05 06 09 01 01 03 06 0b 0d 0a 02 0c")
    _case(c, "edge", "0d 7f ff 0d 7f ff 04 06 04 09")
    _case(c, "edge", "01 00 0d 80 00 03 06 06 04 04 01 01 03 09 0c")
    _case(c, "error", "01 00 01 00 05")
    _case(c, "error", "0a 00")
    _case(c, "error", " ".join(["01 01"] * 70))
    _case(c, "error", "01 0g")
    _case(c, "error", "01 0")
    _case(c, "error", "ff")
    return c


def glob(r: random.Random):
    c = []
    words = ["main.c", "Main.C", "util.h", "README", "a", "", "x[1]", "star*", "q?", "test_01.py", "tEst.Py",
             "back\\slash", "]", "-dash", "abcabcabc", "zz"]
    pats = ["*.c", "*.[ch]", "?", "*", "", "t*", "*_??.py", "[!a-m]*", "[]]", "*\\*", "q\\?", "[a-c]*c",
            "*abc*abc", "[A-Z]*", "*.[!c]", "[-a]*", "*[0-9]*", "a*b*c", "**z", "x\\[1]"]
    for _ in range(N - 6):
        lines = r.sample(words, r.randint(1, len(words)))
        opts = "".join(o for o in "icv" if r.random() < 0.3)
        args = ([f"-{opts}"] if opts else []) + [r.choice(pats)]
        _case(c, "normal", "\n".join(lines) + "\n", args)
    _case(c, "error", "a\n", ["[abc"])
    _case(c, "error", "a\n", ["abc\\"])
    _case(c, "error", "a\n", [])
    _case(c, "error", "a\n", ["-z", "a"])
    _case(c, "edge", "", ["-c", "*"])
    _case(c, "edge", "a\n", ["-", "a"])
    return c


def bigfact(r: random.Random):
    c = []
    digits = lambda k: str(r.randint(1, 9)) + "".join(r.choice(string.digits) for _ in range(k - 1))
    for _ in range(N - 4):
        lines = []
        for _ in range(r.randint(1, 4)):
            k = r.choice(["fact", "digits", "add", "mul"])
            if k in ("fact", "digits"): lines.append(f"{k} {r.choice([r.randint(0, 400), r.randint(0, 30)])}")
            else: lines.append(f"{k} {digits(r.randint(1, 120))} {digits(r.randint(1, 120))}")
        _case(c, "normal", "\n".join(lines) + "\n")
    _case(c, "edge", "fact 0\nfact 1\nfact 400\nadd 0 0\nmul 0 12345\nadd 9999 1\nmul 99999999 99999999\n")
    _case(c, "edge", f"mul {'9' * 500} {'9' * 500}\nadd {'9' * 900} 1\n")
    _case(c, "error", "fact 401\nfact -1\nadd 1\nmul a 2\nsub 1 2\nfact 3x\n")
    _case(c, "error", f"mul {'9' * 600} {'9' * 600}\nadd {'1' * 901} 1\n")
    return c


def lru(r: random.Random):
    c = []
    for _ in range(N - 5):
        cap = r.choice([1, 2, 3, 5, 8, 50])
        keys = r.randint(2, 20)
        lines = []
        for _ in range(r.randint(1, 60)):
            k = r.randint(-3, keys)
            lines.append(r.choice([f"get {k}", f"put {k} {r.randint(-99, 999)}", f"put {k} {r.randint(0, 9)}",
                                   f"del {k}", "dump"] + (["junk", "get"] if r.random() < 0.05 else [])))
        _case(c, "normal", "\n".join(lines) + "\n", [str(cap)])
    _case(c, "edge", "".join(f"put {i * 1031} {i}\n" for i in range(5)) + "get 0\nget 4124\ndump\n", ["3"])
    _case(c, "edge", "", ["1"])
    _case(c, "error", "get 1\n", [])
    _case(c, "error", "get 1\n", ["0"])
    _case(c, "error", "get 1\n", ["1001"])
    return c


def utf8(r: random.Random):
    c = []
    pool = "abcXYZ \n\t.é€𝄞日本語ñøЖ🙂"
    for _ in range(N - 10):
        s = "".join(r.choice(pool) for _ in range(r.randint(0, 80)))
        args = [a for a in ("-u", "-x") if r.random() < 0.4]
        _case(c, "normal", s, args)
    for bad in [b"\xc0\xaf", b"ok\xe0\x80\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"abc\xe2\x82",
                b"\x80", b"x\xc3(", b"\xf8\x88\x80\x80\x80"]:
        _case(c, "error", bad)
    _case(c, "edge", "\U0010FFFF�\x00\n", ["-x"])
    _case(c, "error", "a", ["-q"])
    return c


def maze(r: random.Random):
    c = []
    for _ in range(N - 7):
        h, w = r.randint(3, 14), r.randint(3, 30)
        g = [["#" if r.random() < r.choice([0.15, 0.3, 0.4]) else "." for _ in range(w)] for _ in range(h)]
        s, e = (r.randrange(h), r.randrange(w)), (r.randrange(h), r.randrange(w))
        while e == s: e = (r.randrange(h), r.randrange(w))
        g[s[0]][s[1]], g[e[0]][e[1]] = "S", "E"
        rows = ["".join(row) for row in g]
        if r.random() < 0.2: rows[r.randrange(h)] = rows[r.randrange(h)][: r.randint(1, w)]   # ragged rows
        _case(c, "normal", "\n".join(rows) + "\n", ["-d"] if r.random() < 0.35 else [])
    _case(c, "edge", "S#\n#E\n", ["-d"])
    _case(c, "edge", "SE\n")
    _case(c, "error", "S..\n")
    _case(c, "error", "S.S\n..E\n")
    _case(c, "error", "S" + "." * 200 + "E\n")
    _case(c, "edge", "S\n.\n.\nE\n", ["-d"])
    _case(c, "error", "SE\n", ["-x"])
    return c


def ledger(r: random.Random):
    c = []
    names = ["cash", "bank", "sales", "rent", "loan", "owner", "fees"]
    kinds = ["asset", "asset", "income", "expense", "liability", "equity", "expense"]
    for _ in range(N - 4):
        lines = [f"open {n} {k}" for n, k in zip(names, kinds) if r.random() < 0.8]
        for _ in range(r.randint(1, 25)):
            x = r.random()
            a, b = r.choice(names + ["ghost"]), r.choice(names)
            amt = r.choice([f"{r.randint(1, 5000)}", f"{r.randint(0, 999)}.{r.randint(0, 99):02d}",
                            f"{r.randint(0, 99)}.{r.randint(0, 9)}", "0", "1.234", "-5", "abc"])
            if x < 0.6: lines.append(f"post {a} {b} {amt} memo")
            elif x < 0.75: lines.append(f"bal {a}")
            elif x < 0.85: lines.append("report")
            elif x < 0.92: lines.append(f"open {a} {r.choice(kinds + ['gadget'])}")
            else: lines.append(r.choice(["# comment", "", "post cash", "nonsense here"]))
        lines.append("report")
        _case(c, "normal", "\n".join(lines) + "\n")
    _case(c, "edge", "")
    _case(c, "edge", "open a asset\nopen b liability\npost a b 1000000000\npost a b 1000000000.01\nreport\n")
    _case(c, "error", "open a asset\nopen a asset\npost a a 5\nbal z\n")
    _case(c, "edge", "open a expense\nopen b income\npost b a 0.5\nbal a\nbal b\nreport\n")
    return c


def roman(r: random.Random):
    c = []
    def numeral(n):
        out = ""
        for v, s in [(1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"), (90, "XC"), (50, "L"),
                     (40, "XL"), (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I")]:
            while n >= v: out += s; n -= v
        return out
    for _ in range(N - 4):
        lines = []
        for _ in range(r.randint(1, 8)):
            n = r.randint(1, 3999)
            x = r.random()
            if x < 0.35: lines.append(str(n))
            elif x < 0.7: lines.append(numeral(n) if r.random() < 0.7 else numeral(n).lower())
            else: lines.append(r.choice(["IIII", "IL", "VX", "MMMM", "0", "4000", "XIIV", "abc", "  XIV  ",
                                         "IC", "CMM", "DD", "007", "-5", "MMMCMXCIX", "Ⅻ"]))
        _case(c, "normal", "\n".join(lines) + "\n", ["-s"] if r.random() < 0.4 else [])
    _case(c, "edge", "3999\n1\nMMMCMXCIX\nI\n\n", ["-s"])
    _case(c, "edge", "")
    _case(c, "error", "I\n", ["-x"])
    _case(c, "edge", "99999999999999999999\n")
    return c


def bracket(r: random.Random):
    c = []
    toks = ["(", ")", "[", "]", "{", "}", "<", ">", "a", " ", "\n", '"s(]"', '"\\""', "// )\n", "/", "x/y"]
    for _ in range(N - 8):
        depth, s = [], []
        for _ in range(r.randint(0, 60)):
            if r.random() < 0.6:
                o = r.choice("([{<")
                depth.append(o); s.append(o)
            elif depth and r.random() < 0.9:
                s.append({"(": ")", "[": "]", "{": "}", "<": ">"}[depth.pop()])
            else:
                s.append(r.choice(toks))
        if r.random() < 0.5:
            s += [{"(": ")", "[": "]", "{": "}", "<": ">"}[o] for o in reversed(depth)]
        _case(c, "normal", "".join(s), ["-a"] if r.random() < 0.3 else [])
    _case(c, "edge", "")
    _case(c, "error", ')')
    _case(c, "error", '"abc\n)')
    _case(c, "error", '("abc')
    _case(c, "edge", "a < b > c", ["-a"])
    _case(c, "edge", "(" * 40 + ")" * 40)
    _case(c, "edge", "// {\n(\"\\\\\")")
    _case(c, "error", "x", ["-q"])
    return c


# ---- real tools (bench/rebuild REAL): inputs from their documented command lines; no file arguments,
# no benchmark modes, nothing that reads the clock

def cmark(r: random.Random):
    c = []
    frags = ["# Title", "## Sub *em*", "Setext\n===", "para with **strong** and `code` and a [link](http://x.y \"t\")",
             "- item\n- item two\n  - nested", "1. one\n2. two", "> quote\n> more", "```c\nint x;\n```",
             "    indented code", "<div>html</div>", "a  \nhard break", "&amp; &copy; &#35; &bogus;", "***",
             "![img](a.png)", "auto <http://example.com>", "\"smart\" -- quotes...", "[ref]\n\n[ref]: /url",
             "line\\\nbreak", "_under_ __strong__", "| a | b |\n|---|---|", "<script>x</script>", "* * *", "text"]
    opts = [[], ["--to", "xml"], ["--to", "man"], ["--to", "commonmark"], ["--to", "latex"], ["--smart"],
            ["--sourcepos"], ["--hardbreaks"], ["--unsafe"], ["--nobreaks"], ["--to", "commonmark", "--width", "30"],
            ["--to", "html", "--safe"]]
    for _ in range(N - 4):
        doc = "\n\n".join(r.choice(frags) for _ in range(r.randint(1, 8)))
        _case(c, "normal", doc + "\n", r.choice(opts))
    _case(c, "edge", "")
    _case(c, "edge", "*" * 50 + "\n" + "[" * 30 + "\n")
    _case(c, "error", "x\n", ["--to", "bogus"])
    _case(c, "error", "x\n", ["--nonsense"])
    return c


def xxhsum(r: random.Random):
    c = []
    for _ in range(N - 6):
        data = bytes(r.randrange(256) for _ in range(r.choice([0, 1, 3, 4, 8, 15, 16, 17, 31, 32, 64, 100, 240, 241, 1000, 3000])))
        args = [r.choice(["-H0", "-H1", "-H2", "-H3", "-H32", "-H64", "-H128"])]
        if r.random() < 0.3: args.append("--tag")
        if r.random() < 0.3: args.append("--little-endian")
        _case(c, "normal", data, args + ["-"])
    _case(c, "edge", b"", ["-"])
    _case(c, "edge", b"abc", ["-H3", "--tag", "--little-endian", "-"])
    _case(c, "error", b"x", ["-H9", "-"])
    _case(c, "error", b"x", ["--nonsense"])
    _case(c, "edge", b"0123456789abcdef  missing-file\nnot a line\n", ["-c", "-"])
    _case(c, "edge", b"", ["-V"])
    return c


def jo(r: random.Random):
    c = []
    keys = ["a", "name", "n", "ok", "list[]", "list[]", "obj[x]", "obj[y]", "e", "pi"]
    vals = ["1", "-2", "3.5", "1e3", "true", "false", "null", "hello", "", "\"q\"", "0x10", "[1,2]", "{\"k\":1}",
            "007", "  spaced", "ünï"]
    for _ in range(N - 6):
        flags = [f for f in ("-p", "-B", "-e", "-n", "-D") if r.random() < 0.2]
        if r.random() < 0.25:
            args = flags + ["-a"] + [r.choice(vals) for _ in range(r.randint(0, 6))]
        else:
            args = flags + [f"{r.choice(keys)}={r.choice(vals)}" for _ in range(r.randint(1, 6))]
        _case(c, "normal", "", args)
    _case(c, "edge", "a=1\nb=two\n", [])                 # words from stdin when there are no arguments
    _case(c, "edge", "", ["-a"])
    _case(c, "edge", "", ["-d", ".", "a.b.c=1", "a.b.d=2"])
    _case(c, "error", "", ["=novalue"])
    _case(c, "error", "", ["-z"])
    _case(c, "edge", "", ["-v"])
    return c


def astyle(r: random.Random):
    c = []
    snippets = ["int main(){if(x){y();}else{z();}return 0;}", "for(int i=0;i<n;i++){a[i]=b[i]*2;}",
                "switch(c){case 1:f();break;default:g();}", "class A{public:A();int f(int*p,int &q)const;};",
                "namespace n{struct S{int x;};}", "while(x--)\n  if(y) z();\n  else w();",
                "int *p=&x; int& r=y;", "/* comment */\nvoid f(void)\n{\n\treturn;\n}", "x=a+b*c-d/e;",
                "if (a) b(); // trailing\n", "template<class T>T max(T a,T b){return a>b?a:b;}",
                "do{x++;}while(x<10);", "enum E{A,B,C};", "#include <stdio.h>\n#define X(a) ((a)+1)"]
    opts = ["--style=allman", "--style=java", "--style=kr", "--style=gnu", "--style=linux", "--style=google",
            "--style=whitesmith", "--style=pico", "--indent=spaces=2", "--indent=tab", "--indent-switches",
            "--indent-namespaces", "--pad-oper", "--pad-paren", "--unpad-paren", "--delete-empty-lines",
            "--break-blocks", "--add-braces", "--remove-braces", "--convert-tabs", "--max-code-length=40",
            "--align-pointer=type", "--align-pointer=name", "--mode=java", "--attach-return-type"]
    for _ in range(N - 4):
        code = "\n".join(r.choice(snippets) for _ in range(r.randint(1, 5))) + "\n"
        _case(c, "normal", code, r.sample(opts, r.randint(0, 3)))
    _case(c, "edge", "")
    _case(c, "edge", "{{{{\n}}}}\n", ["--style=allman"])
    _case(c, "error", "x\n", ["--style=nonesuch"])
    _case(c, "error", "x\n", ["--no-such-option"])
    return c


def xq(r: random.Random):
    c = []
    def el(depth):
        name = r.choice(["a", "b", "item", "x:y", "row"])
        attrs = "".join(f' {k}="{r.randint(0, 9)}"' for k in r.sample(["id", "n", "k"], r.randint(0, 2)))
        if depth > 3 or r.random() < 0.3:
            body = r.choice(["", "text", "1.5", "&lt;&amp;", "<![CDATA[raw<>]]>", "<!-- c -->"])
        else:
            body = "".join(el(depth + 1) for _ in range(r.randint(1, 4)))
        return f"<{name}{attrs}>{body}</{name}>"
    exprs = ["//b", "//@id", "/a/*", "count(//*)", "//item[@n>3]", "sum(//@n)", "//b/text()", "name(/*)",
             "//*[not(*)]", "string(//a)", "boolean(//row)", "//b[1]", "//comment()", "//item | //row",
             "//*[@id=//b/@id]", "concat(name(/*), '-', count(//b))", "//a[last()]", "//*[starts-with(name(), 'r')]"]
    for _ in range(N - 7):
        doc = '<?xml version="1.0"?>' * (r.random() < 0.3) + el(0)
        args = r.choice([["-p"], ["-c", r.choice(exprs)], [r.choice(exprs)], [r.choice(exprs)]])
        _case(c, "normal", doc, args)
    _case(c, "error", "<a><b></a>", ["//b"])
    _case(c, "error", "", ["//b"])
    _case(c, "error", "<a/>", ["//b["])
    _case(c, "error", "<a/>", [])
    _case(c, "edge", "<a/>", ["//b"])
    _case(c, "edge", "<a>\u00e9\u20ac</a>", ["string(/a)"])
    _case(c, "edge", "<a><b>1</b><b>2</b></a>", ["-p"])
    return c


GENERATORS = {f.__name__: f for f in (csvstat, huffman, dates, stackvm, glob, bigfact, lru, utf8, maze, ledger,
                                      roman, bracket, cmark, xxhsum, jo, astyle, xq)}


def generate(name: str, seed: int = 1) -> list[dict]:
    rng = random.Random(f"{name}:{seed}")
    cases = GENERATORS[name](rng)
    assert len(cases) == N, (name, len(cases))
    return cases

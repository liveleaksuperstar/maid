/* glob: prints the stdin lines that match a shell-style pattern.
   Usage: glob [-i] [-v] [-c] PATTERN
   *  any run of characters, ?  one character, [abc] [a-z] [!x] a class, \x  a literal x.
   -i ignores ASCII case, -v prints lines that do not match, -c prints only the count.
   Exit 0 if a line was printed (or counted), 1 if none, 2 on bad usage or a malformed pattern. */
#include <stdio.h>
#include <string.h>

static int icase;

/* @fn fold | in: c (character) | out: c lowered if case is ignored (global icase) and c is A-Z, else c | fx: none */
static int fold(int c) { return icase && c >= 'A' && c <= 'Z' ? c + 32 : c; }

/* @fn class_match | in: p (pattern just past '[') ; c (character) ; end (out pointer) | out: 1 if c is in the class, 0 if not, -1 if the class has no closing ']' | fx: writes *end = pattern just past ']' */
static int class_match(const char *p, int c, const char **end) {
    int neg = 0, hit = 0;
    if (*p == '!') { neg = 1; p++; }
    if (*p == ']') { hit |= fold(']') == fold(c); p++; }
    while (*p && *p != ']') {
        int lo = (unsigned char)*p++;
        if (lo == '\\' && *p) lo = (unsigned char)*p++;
        if (p[0] == '-' && p[1] && p[1] != ']') {
            int hi = (unsigned char)p[1];
            p += 2;
            if (hi == '\\' && *p) hi = (unsigned char)*p++;
            if (fold(c) >= fold(lo) && fold(c) <= fold(hi)) hit = 1;
        } else if (fold(lo) == fold(c)) hit = 1;
    }
    if (*p != ']') return -1;
    *end = p + 1;
    return hit ^ neg;
}

/* @fn match | in: p (pattern) ; s (text) | out: 1 if all of s matches p, 0 if not, -1 if p is malformed | fx: none (recursive on '*') */
static int match(const char *p, const char *s) {
    for (;;) {
        const char *e;
        int r;
        switch (*p) {
        case 0: return *s == 0;
        case '*':
            while (*p == '*') p++;
            if (!*p) return 1;
            for (;; s++) {
                r = match(p, s);
                if (r != 0) return r;
                if (!*s) return 0;
            }
        case '?': if (!*s) return 0; p++; s++; break;
        case '[':
            if (!*s) return 0;
            r = class_match(p + 1, (unsigned char)*s, &e);
            if (r <= 0) return r;
            p = e; s++; break;
        case '\\':
            if (!p[1]) return -1;
            p++;
            /* fall through */
        default:
            if (fold((unsigned char)*p) != fold((unsigned char)*s)) return 0;
            p++; s++;
        }
    }
}

/* @fn main | in: argv (-i, -v, -c, PATTERN) ; stdin (lines) | out: exit 0 if any line printed or counted, 1 if none, 2 on bad usage or malformed pattern | fx: prints matching (or, with -v, non-matching) lines or their count */
int main(int argc, char **argv) {
    int inv = 0, count = 0, n = 0, i = 1;
    for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
        for (const char *o = argv[i] + 1; *o; o++) {
            if (*o == 'i') icase = 1;
            else if (*o == 'v') inv = 1;
            else if (*o == 'c') count = 1;
            else { fputs("usage: glob [-icv] PATTERN\n", stderr); return 2; }
        }
    }
    if (i != argc - 1) { fputs("usage: glob [-icv] PATTERN\n", stderr); return 2; }
    char line[512];
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        int r = match(argv[i], line);
        if (r < 0) { puts("bad pattern"); return 2; }
        if (r != inv) { n++; if (!count) puts(line); }
    }
    if (count) printf("%d\n", n);
    return n ? 0 : 1;
}

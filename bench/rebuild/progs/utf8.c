/* utf8: checks and describes UTF-8 text from stdin.
   Usage: utf8 [-u] [-x]
   Default: prints "chars C bytes B lines L ascii A" and the counts of 1-, 2-, 3- and 4-byte sequences.
   -u: also writes the text with ASCII letters upper-cased, after a "---" line.
   -x: also lists each non-ASCII code point as U+XXXX with its byte offset.
   Invalid input (overlong form, surrogate, above U+10FFFF, bad or missing continuation byte)
   prints "invalid at OFFSET" and exits 1; the counts are not printed. */
#include <stdio.h>
#include <string.h>

static unsigned char buf[1 << 16];

/* @fn decode | in: p (bytes) ; n (bytes left) ; cp (out) | out: sequence length 1-4, or 0 if the bytes at p are not valid UTF-8 | fx: writes the code point to *cp */
static int decode(const unsigned char *p, size_t n, unsigned *cp) {
    unsigned c = p[0];
    int len;
    unsigned min;
    if (c < 0x80) { *cp = c; return 1; }
    if ((c & 0xE0) == 0xC0) { len = 2; c &= 0x1F; min = 0x80; }
    else if ((c & 0xF0) == 0xE0) { len = 3; c &= 0x0F; min = 0x800; }
    else if ((c & 0xF8) == 0xF0) { len = 4; c &= 0x07; min = 0x10000; }
    else return 0;
    if ((size_t)len > n) return 0;
    for (int i = 1; i < len; i++) {
        if ((p[i] & 0xC0) != 0x80) return 0;
        c = c << 6 | (p[i] & 0x3F);
    }
    if (c < min || c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) return 0;
    *cp = c;
    return len;
}

/* @fn main | in: argv (-u, -x) ; stdin (up to 64 KiB) | out: exit 0, 1 on invalid UTF-8, 2 on bad usage | fx: prints counts, optionally the code point list and the upper-cased text */
int main(int argc, char **argv) {
    int up = 0, list = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-u")) up = 1;
        else if (!strcmp(argv[i], "-x")) list = 1;
        else { fputs("usage: utf8 [-u] [-x]\n", stderr); return 2; }
    }
    size_t n = fread(buf, 1, sizeof buf, stdin);
    long chars = 0, lines = 0, ascii = 0, bylen[5] = {0};
    for (size_t i = 0; i < n;) {
        unsigned cp;
        int len = decode(buf + i, n - i, &cp);
        if (!len) { printf("invalid at %zu\n", i); return 1; }
        chars++; bylen[len]++;
        if (cp < 0x80) ascii++;
        if (cp == '\n') lines++;
        i += (size_t)len;
    }
    printf("chars %ld bytes %zu lines %ld ascii %ld\n", chars, n, lines, ascii);
    printf("seq1 %ld seq2 %ld seq3 %ld seq4 %ld\n", bylen[1], bylen[2], bylen[3], bylen[4]);
    if (list)
        for (size_t i = 0; i < n;) {
            unsigned cp;
            int len = decode(buf + i, n - i, &cp);
            if (cp >= 0x80) printf("U+%04X @%zu\n", cp, i);
            i += (size_t)len;
        }
    if (up) {
        puts("---");
        for (size_t i = 0; i < n; i++) putchar(buf[i] >= 'a' && buf[i] <= 'z' ? buf[i] - 32 : buf[i]);
    }
    return 0;
}

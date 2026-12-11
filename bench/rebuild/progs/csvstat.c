/* csvstat: per-column statistics of a CSV read from stdin.
   Usage: csvstat [-d DELIM] [-H]   (-H: first row is a header)
   Quoted fields may contain the delimiter and "" for a quote. Numbers are decimal with up to
   two fraction digits, kept as hundredths. Prints one line per column. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXCOL 16
#define MAXLINE 1024

struct col { char name[32]; long n, nonnum, sum, min, max; };
static struct col cols[MAXCOL];
static int ncols;

/* @fn parse_cents | in: s (field text) ; out (pointer to result) | out: 1 if s is a number with at most two fraction digits and optional sign, else 0 ; *out = value in hundredths | fx: writes *out */
static int parse_cents(const char *s, long *out) {
    int neg = 0, frac = -1;
    long v = 0;
    if (*s == '-' || *s == '+') neg = (*s++ == '-');
    if (!*s) return 0;
    for (; *s; s++) {
        if (*s == '.') { if (frac >= 0) return 0; frac = 0; continue; }
        if (*s < '0' || *s > '9') return 0;
        if (frac >= 0 && ++frac > 2) return 0;
        v = v * 10 + (*s - '0');
        if (v > 100000000000L) return 0;
    }
    if (frac < 0) frac = 0;
    while (frac++ < 2) v *= 10;
    *out = neg ? -v : v;
    return 1;
}

/* @fn split | in: line ; delim ; fields (array) ; max | out: number of fields, or -1 on an unterminated quote | fx: rewrites line in place (unquotes, terminates fields) ; fills fields[] with pointers into line */
static int split(char *line, char delim, char **fields, int max) {
    int n = 0;
    char *r = line, *w = line;
    while (n < max) {
        fields[n++] = w;
        if (*r == '"') {
            r++;
            for (;;) {
                if (!*r) return -1;
                if (*r == '"') { if (r[1] == '"') { *w++ = '"'; r += 2; continue; } r++; break; }
                *w++ = *r++;
            }
        }
        while (*r && *r != delim) *w++ = *r++;
        if (!*r) { *w = 0; break; }
        *w++ = 0; r++;
    }
    return n;
}

/* @fn add_value | in: c (column) ; text (field) | out: none | fx: updates the column's count, sum, min and max, or its non-number count */
static void add_value(struct col *c, const char *text) {
    long v;
    if (!parse_cents(text, &v)) { c->nonnum++; return; }
    if (c->n == 0 || v < c->min) c->min = v;
    if (c->n == 0 || v > c->max) c->max = v;
    c->sum += v;
    c->n++;
}

/* @fn print_cents | in: v (hundredths) | out: none | fx: prints v as a decimal with two fraction digits to stdout */
static void print_cents(long v) {
    if (v < 0) { putchar('-'); v = -v; }
    printf("%ld.%02ld", v / 100, v % 100);
}

/* @fn main | in: argv (-d DELIM, -H) ; stdin (CSV) | out: exit 0, 2 on bad usage, 3 on an unterminated quote (line number on stderr) | fx: reads stdin ; prints per-column name, count, non-numbers, min, max, mean to stdout */
int main(int argc, char **argv) {
    char delim = ',', line[MAXLINE], *f[MAXCOL];
    int header = 0, lineno = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-H")) header = 1;
        else if (!strcmp(argv[i], "-d") && i + 1 < argc && strlen(argv[i + 1]) == 1) delim = argv[++i][0];
        else { fprintf(stderr, "usage: csvstat [-d C] [-H]\n"); return 2; }
    }
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\r\n")] = 0;
        lineno++;
        if (!line[0]) continue;
        int n = split(line, delim, f, MAXCOL);
        if (n < 0) { fprintf(stderr, "line %d: unterminated quote\n", lineno); return 3; }
        if (n > ncols) {
            for (int i = ncols; i < n; i++) snprintf(cols[i].name, sizeof cols[i].name, "c%d", i + 1);
            ncols = n;
        }
        if (header && lineno == 1) {
            for (int i = 0; i < n; i++) snprintf(cols[i].name, sizeof cols[i].name, "%s", f[i]);
            continue;
        }
        for (int i = 0; i < n; i++) add_value(&cols[i], f[i]);
    }
    for (int i = 0; i < ncols; i++) {
        struct col *c = &cols[i];
        printf("%s n=%ld text=%ld", c->name, c->n, c->nonnum);
        if (c->n) {
            printf(" min="); print_cents(c->min);
            printf(" max="); print_cents(c->max);
            printf(" mean="); print_cents(c->sum / c->n);
        }
        putchar('\n');
    }
    return 0;
}

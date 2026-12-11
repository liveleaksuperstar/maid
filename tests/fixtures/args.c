/* Fixture for claimcheck2.py's shapes (tests/test_claimcheck2.py): call arguments, functions that return
   nothing, strings at addresses, the strings a compare call gets. Read, never run. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const unsigned char table[8] = {1, 5, 3, 6, 0x55, 0, 9, 2};
long counter;

__attribute__((noinline)) long put(const char *key, long mode) { return (long)strlen(key) * 3 + mode; }
__attribute__((noinline)) long weigh(long x, long y) { return x * 7 + y; }
__attribute__((noinline)) void scramble(unsigned char *buf, unsigned long n) {
    for (unsigned long i = 0; i < n; i++) buf[i] ^= (unsigned char)(i * 13);
}
__attribute__((noinline)) void bump(long *p) { p[1] += 1; counter++; }
__attribute__((noinline)) double area(const double *wh) { return wh[0] * wh[1]; }
__attribute__((noinline)) char *find(char *s, int c) { return strchr(s, c); }
__attribute__((noinline)) int pick(const unsigned char *t, int i) { return t[i & 7]; }

__attribute__((noinline)) long setter(const char *key) { return put(key, 1); }
__attribute__((noinline)) long getter(const char *key) { return put(key, 0) + 2; }
__attribute__((noinline)) long chain(long a) { return weigh(3, a); }
__attribute__((noinline)) long relay(long a, long b) { long r = weigh(a, b); printf("%ld\n", r); return r; }
__attribute__((noinline)) int lookup(void) { return pick(table, 4); }

__attribute__((noinline)) int command(const char *line) {
    if (strncmp(line, "sum", 3) == 0) return 1;
    if (strncmp(line, "quit", 4) == 0) return 2;
    return 0;
}

__attribute__((noinline)) long spin(const unsigned char *p) {
    long h = 0;
    for (int i = 0; i < 32; i++) h = h * 31 + p[i];
    return h;
}
__attribute__((noinline)) long thrice(long x) { return weigh(x, 1) + weigh(x, 2) + weigh(x, 3); }
__attribute__((noinline)) long readin(char *d) { return read(0, d, 300); }
__attribute__((noinline)) int is_big(long x) { return x > 1000; }
__attribute__((noinline)) double half(const double *p) { return p[1] * 0.5; }
__attribute__((noinline)) char *dupe(const char *s) { char *d = malloc(40); if (d) strncpy(d, s, 39); return d; }
__attribute__((noinline)) void drop(char *p) { free(p); }

struct rec { long key; long pad; int hits; unsigned char tag; };
__attribute__((noinline)) void fill(struct rec *r, long k) { r->key = k; r->hits += 1; r->tag = 0x78; }
__attribute__((noinline)) void setup(struct rec *r) { fill(r, 9); }
__attribute__((noinline)) long swap2(long a, long b) { return weigh(b, a); }
__attribute__((noinline)) long viastack(void) { struct rec r = {0}; fill(&r, 5); return r.key + r.hits; }

int main(int argc, char **argv) {
    char buf[64];
    double wh[2] = {2.0, 3.5};
    long st[2] = {0, 0};
    if (!fgets(buf, sizeof buf, stdin)) return 1;
    scramble((unsigned char *)buf, strlen(buf));
    bump(st);
    printf("%ld %ld %ld %ld %d %d %f %p\n", setter(buf), getter(buf), chain(argc), relay(argc, 5), lookup(),
           command(buf), area(wh), (void *)find(buf, ':'));
    char out[300];
    readin(out);
    char *d = dupe(buf);
    printf("%ld %ld %d %f %s\n", spin((unsigned char *)buf), thrice(argc), is_big(argc), half(wh), out);
    struct rec r = {0};
    setup(&r);
    printf("%ld %ld %ld\n", swap2(argc, 4), viastack(), r.key);
    drop(d);
    return argv[0][0] == 'x';
}

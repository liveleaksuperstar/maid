/* Fixture for claimcheck2.py's shapes (tests/test_claimcheck2.py): call arguments, functions that return
   nothing, strings at addresses, the strings a compare call gets. Read, never run. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

int main(int argc, char **argv) {
    char buf[64];
    double wh[2] = {2.0, 3.5};
    long st[2] = {0, 0};
    if (!fgets(buf, sizeof buf, stdin)) return 1;
    scramble((unsigned char *)buf, strlen(buf));
    bump(st);
    printf("%ld %ld %ld %ld %d %d %f %p\n", setter(buf), getter(buf), chain(argc), relay(argc, 5), lookup(),
           command(buf), area(wh), (void *)find(buf, ':'));
    return argv[0][0] == 'x';
}

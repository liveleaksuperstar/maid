/* Diverse bench 4 (C, -O3): a bitmap block allocator, a sieve, and saturating byte sums.
   Held out: never used in tests/ or to write a rule, a note or a prompt. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BLOCKS 256
static uint64_t map[BLOCKS / 64];

/* first-fit: the index of the first run of n free blocks, marked used; -1 if none */
__attribute__((noinline)) static int grab(int n) {
    int run = 0;
    for (int i = 0; i < BLOCKS; i++) {
        if (map[i >> 6] >> (i & 63) & 1) { run = 0; continue; }
        if (++run == n) {
            int start = i - n + 1;
            for (int k = start; k <= i; k++) map[k >> 6] |= 1ull << (k & 63);
            return start;
        }
    }
    return -1;
}

__attribute__((noinline)) static void release(int start, int n) {
    for (int k = start; k < start + n && k < BLOCKS; k++) map[k >> 6] &= ~(1ull << (k & 63));
}

__attribute__((noinline)) static int used(void) {
    int c = 0;
    for (int i = 0; i < BLOCKS / 64; i++) c += __builtin_popcountll(map[i]);
    return c;
}

/* primes below n (n <= 4096), odd-only sieve */
__attribute__((noinline)) static int primes_below(int n) {
    static unsigned char comp[2048];
    if (n < 3) return 0;
    memset(comp, 0, sizeof comp);
    int c = 1;                                   /* 2 */
    for (int i = 3; i < n; i += 2) {
        if (comp[i >> 1]) continue;
        c++;
        for (int j = i * i; j < n; j += 2 * i) comp[j >> 1] = 1;
    }
    return c;
}

/* out[i] = min(255, a[i] + b[i]); returns how many saturated */
__attribute__((noinline)) static int add_sat(const uint8_t *a, const uint8_t *b, uint8_t *out, int n) {
    int clipped = 0;
    for (int i = 0; i < n; i++) {
        unsigned s = a[i] + b[i];
        if (s > 255) { s = 255; clipped++; }
        out[i] = (uint8_t)s;
    }
    return clipped;
}

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 1000;
    if (n > 4096) n = 4096;
    int a = grab(10), b = grab(100), c = grab(200);     /* c fails: only 146 left */
    release(a, 10);
    int d = grab(4);                                     /* reuses the hole at 0 */
    uint8_t x[64], y[64], z[64];
    for (int i = 0; i < 64; i++) { x[i] = (uint8_t)(i * 5); y[i] = (uint8_t)(200 - i); }
    int clipped = add_sat(x, y, z, 64);
    printf("a=%d b=%d c=%d d=%d used=%d primes(%d)=%d clipped=%d z63=%u\n",
           a, b, c, d, used(), n, primes_below(n), clipped, z[63]);
    return c == -1 ? 0 : 1;
}

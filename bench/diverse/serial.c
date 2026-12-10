/* Diverse bench 5 (C, 64-bit Windows PE, -O1): checks a product key of the form XXXXX-XXXXX-CC.
   Held out: never used in tests/ or to write a rule, a note or a prompt. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char digits[] = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";      /* base 34: no I, no O */

__attribute__((noinline)) static int digit(char c) {
    if (c >= 'a' && c <= 'z') c -= 32;
    const char *p = strchr(digits, c);
    return (c && p) ? (int)(p - digits) : -1;
}

/* the 5 characters at s as a base-34 number, or -1 */
__attribute__((noinline)) static long group(const char *s) {
    long v = 0;
    for (int i = 0; i < 5; i++) {
        int d = digit(s[i]);
        if (d < 0) return -1;
        v = v * 34 + d;
    }
    return v;
}

/* two check characters: (a*31 + b*17 + 7) mod 1156, written in base 34 */
__attribute__((noinline)) static int check_of(long a, long b) {
    return (int)((a * 31 + b * 17 + 7) % 1156);
}

/* 0 valid, 1 bad shape, 2 bad character, 3 wrong check, 4 blocked */
__attribute__((noinline)) static int verify(const char *key, long *edition) {
    if (strlen(key) != 14 || key[5] != '-' || key[11] != '-') return 1;
    long a = group(key), b = group(key + 6);
    int c1 = digit(key[12]), c2 = digit(key[13]);
    if (a < 0 || b < 0 || c1 < 0 || c2 < 0) return 2;
    if (check_of(a, b) != c1 * 34 + c2) return 3;
    if (a % 1000 == 666) return 4;                /* a revoked batch */
    *edition = b % 3;                             /* 0 home, 1 pro, 2 site */
    return 0;
}

int main(int argc, char **argv) {
    static const char *names[] = {"home", "pro", "site"};
    if (argc < 2) { fprintf(stderr, "usage: %s KEY...\n", argv[0]); return 9; }
    int worst = 0;
    for (int i = 1; i < argc; i++) {
        long ed = 0;
        int rc = verify(argv[i], &ed);
        if (rc == 0) printf("%s: valid (%s)\n", argv[i], names[ed]);
        else printf("%s: rejected, reason %d\n", argv[i], rc);
        if (rc > worst) worst = rc;
    }
    return worst;
}

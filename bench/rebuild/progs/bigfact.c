/* bigfact: exact big-number arithmetic on decimal strings, one command per stdin line.
     fact N     N! for 0 <= N <= 400
     add A B    A + B      (non-negative integers, up to 900 digits)
     mul A B    A * B
     digits N   number of decimal digits of N! and the sum of those digits
   Prints the result or "error". Exit 0. */
#include <stdio.h>
#include <string.h>

#define BASE 10000
#define LIMBS 260

typedef struct { int n; unsigned int d[LIMBS]; } big;   /* little-endian base-10000 limbs */

/* @fn from_str | in: s (decimal digits) ; x (out) | out: 1 on success, 0 if s is empty, has a non-digit, or is too long | fx: writes x */
static int from_str(const char *s, big *x) {
    int len = (int)strlen(s);
    if (len == 0 || len > 900) return 0;
    for (int i = 0; i < len; i++) if (s[i] < '0' || s[i] > '9') return 0;
    x->n = 0;
    for (int end = len; end > 0; end -= 4) {
        int start = end > 4 ? end - 4 : 0, v = 0;
        for (int i = start; i < end; i++) v = v * 10 + s[i] - '0';
        x->d[x->n++] = v;
    }
    while (x->n > 1 && x->d[x->n - 1] == 0) x->n--;
    return 1;
}

/* @fn add | in: a, b | out: none | fx: writes a + b into *r */
static void add(const big *a, const big *b, big *r) {
    unsigned int carry = 0;
    int n = a->n > b->n ? a->n : b->n;
    for (int i = 0; i < n; i++) {
        unsigned int s = carry + (i < a->n ? a->d[i] : 0) + (i < b->n ? b->d[i] : 0);
        r->d[i] = s % BASE; carry = s / BASE;
    }
    r->n = n;
    if (carry) r->d[r->n++] = carry;
}

/* @fn mul | in: a, b | out: 1 on success, 0 if the product needs more than LIMBS limbs | fx: writes a * b into *r */
static int mul(const big *a, const big *b, big *r) {
    unsigned long long t[2 * LIMBS] = {0};
    if (a->n + b->n > LIMBS) return 0;
    for (int i = 0; i < a->n; i++)
        for (int j = 0; j < b->n; j++) t[i + j] += (unsigned long long)a->d[i] * b->d[j];
    unsigned long long carry = 0;
    int n = a->n + b->n;
    for (int i = 0; i < n; i++) { t[i] += carry; r->d[i] = t[i] % BASE; carry = t[i] / BASE; }
    r->n = n;
    while (r->n > 1 && r->d[r->n - 1] == 0) r->n--;
    return 1;
}

/* @fn mul_small | in: x ; k (small factor) | out: none | fx: multiplies *x by k in place, growing it */
static void mul_small(big *x, unsigned int k) {
    unsigned int carry = 0;
    for (int i = 0; i < x->n; i++) { unsigned int v = x->d[i] * k + carry; x->d[i] = v % BASE; carry = v / BASE; }
    while (carry) { x->d[x->n++] = carry % BASE; carry /= BASE; }
}

/* @fn to_str | in: x ; out (buffer) | out: number of characters written | fx: writes x's decimal digits and a terminator into out */
static int to_str(const big *x, char *out) {
    int k = sprintf(out, "%u", x->d[x->n - 1]);
    for (int i = x->n - 2; i >= 0; i--) k += sprintf(out + k, "%04u", x->d[i]);
    return k;
}

/* @fn fact | in: n | out: none | fx: writes n! into *r */
static void fact(int n, big *r) {
    r->n = 1; r->d[0] = 1;
    for (int i = 2; i <= n; i++) mul_small(r, (unsigned int)i);
}

/* @fn main | in: stdin (command lines) | out: exit 0 | fx: prints one result or "error" per line */
int main(void) {
    static char line[2048], a[1000], b[1000], cmd[8], out[LIMBS * 4 + 2];
    static big x, y, r;
    while (fgets(line, sizeof line, stdin)) {
        int k = sscanf(line, "%7s %999s %999s", cmd, a, b), n;
        char tail;
        if (k == 2 && (!strcmp(cmd, "fact") || !strcmp(cmd, "digits")) && sscanf(a, "%d%c", &n, &tail) == 1
            && n >= 0 && n <= 400) {
            fact(n, &r);
            int len = to_str(&r, out);
            if (cmd[0] == 'f') puts(out);
            else { int s = 0; for (int i = 0; i < len; i++) s += out[i] - '0'; printf("%d %d\n", len, s); }
        } else if (k == 3 && !strcmp(cmd, "add") && from_str(a, &x) && from_str(b, &y)) {
            add(&x, &y, &r); to_str(&r, out); puts(out);
        } else if (k == 3 && !strcmp(cmd, "mul") && from_str(a, &x) && from_str(b, &y) && mul(&x, &y, &r)) {
            to_str(&r, out); puts(out);
        } else puts("error");
    }
    return 0;
}

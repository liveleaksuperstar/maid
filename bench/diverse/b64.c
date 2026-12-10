/* Diverse bench 2 (C, -Os): base64 with a bitwise CRC-32 trailer.
   Held out: never used in tests/ or to write a rule, a note or a prompt. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char abc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";  /* URL-safe */

__attribute__((noinline)) static unsigned crc32_bits(const unsigned char *p, size_t n) {
    unsigned c = 0xffffffffu;
    while (n--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1)));
    }
    return ~c;
}

__attribute__((noinline)) static size_t enc(const unsigned char *in, size_t n, char *out) {
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = in[i] << 16;
        if (i + 1 < n) v |= in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        out[o++] = abc[v >> 18];
        out[o++] = abc[(v >> 12) & 63];
        if (i + 1 < n) out[o++] = abc[(v >> 6) & 63];     /* no '=' padding */
        if (i + 2 < n) out[o++] = abc[v & 63];
    }
    out[o] = 0;
    return o;
}

__attribute__((noinline)) static int val(int c) {
    const char *p = c ? strchr(abc, c) : NULL;
    return p ? (int)(p - abc) : -1;
}

/* returns the decoded length, or -1 at the first character outside the alphabet */
__attribute__((noinline)) static long dec(const char *in, unsigned char *out) {
    unsigned acc = 0;
    int bits = 0;
    long o = 0;
    for (; *in && *in != '\n'; in++) {
        int v = val(*in);
        if (v < 0) return -1;
        acc = (acc << 6) | (unsigned)v;
        bits += 6;
        if (bits >= 8) { bits -= 8; out[o++] = (unsigned char)(acc >> bits); }
    }
    return o;
}

int main(int argc, char **argv) {
    static unsigned char buf[3072];
    static char text[4200];
    if (argc == 3 && argv[1][0] == 'e') {
        size_t n = strlen(argv[2]);
        if (n > sizeof buf) n = sizeof buf;
        enc((const unsigned char *)argv[2], n, text);
        printf("%s.%08x\n", text, crc32_bits((const unsigned char *)argv[2], n));
        return 0;
    }
    if (argc == 3 && argv[1][0] == 'd') {
        char *dot = strrchr(argv[2], '.');
        if (!dot || strlen(argv[2]) >= sizeof text) return 2;
        *dot = 0;
        long n = dec(argv[2], buf);
        if (n < 0) { fputs("bad character\n", stderr); return 3; }
        if (crc32_bits(buf, (size_t)n) != (unsigned)strtoul(dot + 1, NULL, 16)) { fputs("crc mismatch\n", stderr); return 4; }
        fwrite(buf, 1, (size_t)n, stdout);
        putchar('\n');
        return 0;
    }
    fprintf(stderr, "usage: %s e TEXT | d TEXT.CRC\n", argv[0]);
    return 2;
}

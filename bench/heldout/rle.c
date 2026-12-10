/* Held-out bench program 2: run-length coding of a file, with a checksum and a hex preview.
   Never used in tests/ or to write a rule, a note or a prompt. Read statically; never run by maid. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) size_t rle_pack(const unsigned char *in, size_t n, unsigned char *out) {
    size_t o = 0;
    for (size_t i = 0; i < n;) {
        size_t run = 1;
        while (i + run < n && in[i + run] == in[i] && run < 255) run++;
        out[o++] = (unsigned char)run;      /* count, then the byte */
        out[o++] = in[i];
        i += run;
    }
    return o;
}

__attribute__((noinline)) size_t rle_unpack(const unsigned char *in, size_t n, unsigned char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; i + 1 < n; i += 2) {
        if (o + in[i] > cap) return 0;      /* would overflow the output */
        memset(out + o, in[i + 1], in[i]);
        o += in[i];
    }
    return o;
}

__attribute__((noinline)) unsigned fletcher16(const unsigned char *p, size_t n) {
    unsigned a = 0, b = 0;
    for (size_t i = 0; i < n; i++) { a = (a + p[i]) % 255; b = (b + a) % 255; }
    return (b << 8) | a;
}

__attribute__((noinline)) void preview(const unsigned char *p, size_t n) {
    for (size_t i = 0; i < n && i < 16; i++) printf("%02x%c", p[i], i % 8 == 7 ? '\n' : ' ');
    putchar('\n');
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s pack|unpack FILE\n", argv[0]); return 1; }
    FILE *f = fopen(argv[2], "rb");
    if (!f) { perror(argv[2]); return 1; }
    unsigned char *in = malloc(1 << 16), *out = malloc(1 << 17);
    size_t n = fread(in, 1, 1 << 16, f), m;
    fclose(f);
    if (argv[1][0] == 'p') m = rle_pack(in, n, out);
    else m = rle_unpack(in, n, out, 1 << 17);
    if (m == 0 && n != 0) { fputs("corrupt input\n", stderr); return 3; }
    printf("in=%zu out=%zu sum=%04x\n", n, m, fletcher16(out, m));
    preview(out, m);
    free(in); free(out);
    return 0;
}

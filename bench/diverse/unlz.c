/* Diverse bench 6 (C, 32-bit Windows PE, -O1): expands a tiny LZ77 stream held in the program.
   Held out: never used in tests/ or to write a rule, a note or a prompt. */
#include <stdio.h>
#include <string.h>

/* stream: a control byte, then 8 items, lowest bit first. bit 0: one literal byte.
   bit 1: two bytes, offset = b0 | (b1 & 0x0f) << 8 (distance back, from 1), length = (b1 >> 4) + 3. */
static const unsigned char packed[] = {
    0x60, 'a', 'b', 'r', 'a', 'c', 0x03, 0x00, 0x07, 0x10, '!',
    0x02, ' ', 0x0c, 0x80,
};

__attribute__((noinline)) static int expand(const unsigned char *in, int n, unsigned char *out, int cap) {
    int i = 0, o = 0;
    while (i < n) {
        unsigned ctl = in[i++];
        for (int bit = 0; bit < 8 && i < n; bit++, ctl >>= 1) {
            if (!(ctl & 1)) {
                if (o == cap) return -1;
                out[o++] = in[i++];
                continue;
            }
            if (i + 1 >= n) return -2;                      /* cut short */
            int off = in[i] | (in[i + 1] & 0x0f) << 8, len = (in[i + 1] >> 4) + 3;
            i += 2;
            if (off == 0 || off > o) return -3;             /* points before the start */
            if (o + len > cap) return -1;
            for (int k = 0; k < len; k++, o++) out[o] = out[o - off];   /* may overlap itself */
        }
    }
    return o;
}

__attribute__((noinline)) static unsigned adler(const unsigned char *p, int n) {
    unsigned a = 1, b = 0;
    for (int i = 0; i < n; i++) { a = (a + p[i]) % 65521; b = (b + a) % 65521; }
    return b << 16 | a;
}

int main(void) {
    unsigned char out[64];
    int n = expand(packed, (int)sizeof packed, out, (int)sizeof out - 1);
    if (n < 0) { printf("corrupt stream (%d)\n", n); return 1; }
    out[n] = 0;
    printf("%d bytes: %s\nadler=%08x\n", n, out, adler(out, n));
    return 0;
}

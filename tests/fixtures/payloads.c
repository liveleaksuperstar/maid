/* Payload decoders as loaders write them: RC4 over a C2 address and an XOR loop over a host name,
   both on constant data. Built and read statically by the tests; never run. */
#include <stddef.h>

void __attribute__((noinline)) rc4(const unsigned char *key, size_t klen, unsigned char *buf, size_t n) {
    unsigned char s[256];
    unsigned i, j = 0;
    for (i = 0; i < 256; i++)
        s[i] = (unsigned char)i;
    for (i = 0; i < 256; i++) {
        j = (j + s[i] + key[i % klen]) & 0xff;
        unsigned char t = s[i];
        s[i] = s[j];
        s[j] = t;
    }
    i = j = 0;
    for (size_t k = 0; k < n; k++) {
        i = (i + 1) & 0xff;
        j = (j + s[i]) & 0xff;
        unsigned char t = s[i];
        s[i] = s[j];
        s[j] = t;
        buf[k] ^= s[(s[i] + s[j]) & 0xff];
    }
}

void __attribute__((noinline)) xor_decode(unsigned char *p, size_t n, unsigned char k) {
    for (size_t i = 0; i < n; i++)
        p[i] ^= k;
}

unsigned char c2_key[17] = "k3y-f0r-c2-l1st!";
unsigned char c2_enc[32] = {0x6b, 0xf0, 0x17, 0x09, 0x76, 0xb8, 0xe7, 0x11, 0x66, 0xfb, 0x41, 0x1c, 0xe4, 0x12, 0xa6, 0xd6, 0x56, 0x62, 0x25, 0x54, 0x68, 0xcf, 0x56, 0x8c, 0x38, 0xa9, 0x2e, 0xdc, 0xba, 0x23, 0xe3, 0x96};
unsigned char host[19] = {0x2f, 0x2a, 0x3e, 0x3b, 0x2e, 0x3f, 0x74, 0x3f, 0x22, 0x3b, 0x37, 0x2a, 0x36, 0x3f, 0x74, 0x34, 0x3f, 0x2e, 0};

int main(void) {
    rc4(c2_key, 16, c2_enc, sizeof c2_enc);
    xor_decode(host, 18, 0x5a);
    return c2_enc[0] + host[0];
}

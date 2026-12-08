/* Uses well-known constants so signature matching has something to find. */
static const unsigned char sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
};
unsigned sub_bytes(unsigned char *s, int n) {
    unsigned acc = 0;
    for (int i = 0; i < n; i++) { s[i] = sbox[s[i]]; acc += s[i]; }
    return acc;
}
unsigned tea_round(unsigned v0, unsigned v1) {
    unsigned sum = 0;
    volatile unsigned delta = 0x9e3779b9;
    for (int i = 0; i < 32; i++) { sum += delta; v0 += ((v1 << 4) ^ (v1 >> 5)) + sum; }
    return v0;
}
int main(int argc, char **argv) {
    unsigned char buf[16] = {1, 2, 3};
    return (int)(sub_bytes(buf, argc) + tea_round(argc, 7));
}

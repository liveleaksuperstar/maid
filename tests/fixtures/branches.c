/* Ordinary branches whose taken side needs a structured input: the symbolic executor pruned both
   as opaque predicates because no sampled value reached them (docs/REVIEW-3.md, F1). */
#include <unistd.h>

__attribute__((noinline)) int high_bits(unsigned a) {
    if ((a >> 8) == 2) { sleep(7); return 1; }  /* true for 512..767 only */
    return 0;
}

__attribute__((noinline)) int grow(unsigned long n) {
    unsigned long m = n + (n >> 1) + 1;  /* a size computation that can wrap */
    if (m == 0) { sleep(9); return 1; }
    return 0;
}

int main(int argc, char **argv) { return high_bits(argc) + grow(argc); }

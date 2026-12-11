/* Hand-written shapes of compiler obfuscation, for tests/test_deobf.py. Built with plain gcc or
 * clang (no obfuscator needed), so local CI can run it.
 * - flat():    a flattened function: every block stores the next block's random id in a state
 *              variable and returns to one dispatcher, as OLLVM's -fla does.
 * - guarded(): a branch on an opaque predicate: x*(x+1) is always even, but x is read from a
 *              global the compiler cannot see, so both sides stay in the binary.
 * - mixed():   a + b written as mixed boolean-arithmetic, (a ^ b) + 2 * (a & b), repeated. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

volatile int obf_x;

__attribute__((noinline)) int flat(int n) {
    volatile unsigned st = 0x8a97d252u;
    int acc = 0, i = 0;
    for (;;) {
        switch (st) {
        case 0x8a97d252u: acc = n * 3; st = 0x33f97dadu; break;
        case 0x33f97dadu: st = i < n ? 0xc5115645u : 0x5891213fu; break;
        case 0xc5115645u: acc += i; i++; st = 0x33f97dadu; break;
        case 0x5891213fu: st = acc > 100 ? 0x1e6a0c3bu : 0x7d2b44e1u; break;
        case 0x1e6a0c3bu: sleep(7); st = 0xb8cfb0fau; break;
        case 0x7d2b44e1u: usleep(250); st = 0xb8cfb0fau; break;
        case 0xb8cfb0fau: return acc;
        default: abort();
        }
    }
}

__attribute__((noinline)) int guarded(int a) {
    int x = obf_x;
    if (((x * (x + 1)) & 1) == 0)
        return a + 1;
    puts("bogus");
    exit(9);
}

__attribute__((noinline)) unsigned mixed(unsigned a, unsigned b) {
    for (int k = 0; k < 3; k++) {
        __asm__ volatile("" : "+r"(a), "+r"(b));  /* keep the compiler from folding it back */
        a = (a ^ b) + 2 * (a & b);
    }
    return a;
}

int main(int argc, char **argv) {
    printf("%d %d %u\n", flat(argc), guarded(argc), mixed(argc, 5));
    return 0;
}

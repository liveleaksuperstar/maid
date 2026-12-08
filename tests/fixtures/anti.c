/* Environment checks and a decode loop, as loaders write them. Built and read statically; never run. */
#include <cpuid.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <time.h>
#include <unistd.h>
#include <x86intrin.h>

int in_vm(void) {
    unsigned a, b, c, d;
    __cpuid(1, a, b, c, d);
    return (c >> 31) & 1;
}

int too_slow(void) {
    unsigned long long t = __rdtsc();
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return __rdtsc() - t > 100000000ULL || ts.tv_sec == 0;
}

int traced(void) { return ptrace(PTRACE_TRACEME, 0, 0, 0) < 0; }

void __attribute__((noinline)) decode(unsigned char *buf, unsigned long n, unsigned char key) {
    for (unsigned long i = 0; i < n; i++)
        buf[i] ^= key + (unsigned char)i;
}

unsigned char blob[] = {0x37, 0x26, 0x2d, 0x2e, 0x2c, 0};

int main(void) {
    if (in_vm() || too_slow() || traced())
        exit(1);
    sleep(600);
    decode(blob, 5, 0x5f);
    return blob[0];
}

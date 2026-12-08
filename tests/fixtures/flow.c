/* Input reaching dangerous calls, for flow tasks. Built and read statically; never run. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) void run_it(const char *cmd) { system(cmd); }
__attribute__((noinline)) void handle(char *b) { run_it(b); }

int main(void) {
    char buf[256];
    ssize_t n = read(0, buf, sizeof buf - 1);
    if (n <= 0)
        return 1;
    buf[n] = 0;
    handle(buf);
    char *home = getenv("HOME");
    char dst[64];
    strcpy(dst, home);
    puts(dst);
    return 0;
}

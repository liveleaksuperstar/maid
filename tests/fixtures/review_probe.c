/* Small program for the second review's probes (docs/DECISIONS.md, "Second review fixes"). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
__attribute__((noinline)) int tally(const int *v, int n) { int s = 0; for (int i = 0; i < n; i++) s += v[i]; return s; }
__attribute__((noinline)) void nap(void) { usleep(5); }
__attribute__((noinline)) void doze(void) { sleep(5); }
__attribute__((noinline)) int quit(int x) { if (x > 3) exit(2); return 0; }
__attribute__((noinline)) int count(const char *s) { int n = 0; while (*s++) n++; return n; }
int main(int argc, char **argv) {
    int a[4] = {1, 2, 3, 4};
    if (argc > 5) { nap(); doze(); }
    quit(argc);
    printf("%d %d\n", tally(a, argc), count(argv[0]));
    return 0;
}

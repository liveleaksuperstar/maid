/* Shapes the symbolic checker reads (docs/SYMBOLIC.md): which compare argument is the caller's input,
   whether two calls write one stack buffer, the range of a switch index, the side of a threshold. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *names[] = {"alpha-command", "bravo-command", "charlie-command", "delta-command"};

__attribute__((noinline)) int find_input_first(const char *input) {  /* strcmp(input, table[i]) */
    for (int i = 0; i < 4; i++)
        if (strcmp(input, names[i]) == 0) return i;
    return -1;
}

__attribute__((noinline)) int find_input_second(const char *input) {  /* strcmp(table[i], input) */
    for (int i = 0; i < 4; i++)
        if (strcmp(names[i], input) == 0) return i;
    return -1;
}

__attribute__((noinline)) int two_buffers(int fd) {
    char line[64], home[256];
    if (read(fd, line, sizeof line - 1) <= 0) return 0;
    strcpy(home, getenv("HOME"));  /* another buffer than the one read filled */
    return puts(home) + line[0];
}

__attribute__((noinline)) int one_buffer(int fd) {
    char line[256];
    if (read(fd, line, 64) <= 0) return 0;
    strcpy(line, getenv("HOME"));  /* over what was read */
    return puts(line);
}

__attribute__((noinline)) int pick(unsigned op, int y) {  /* seven cases, 0 to 6 */
    switch (op) {
    case 0: return y + 1;
    case 1: return y * 3;
    case 2: return y - 7;
    case 3: return y ^ 5;
    case 4: return y << 2;
    case 5: return y / 3;
    case 6: return -y;
    }
    return 0;
}

__attribute__((noinline)) int too_slow(unsigned long gap) { return gap > 100000000UL; }

__attribute__((noinline)) int in_budget(unsigned long used) {
    if (used < 5000000UL) return 1;
    return 0;
}

int forward(unsigned op, int y);
long same(long x, long y);
void backoff(int tries);
void nap(void);

int main(int argc, char **argv) {
    return find_input_first(argv[0]) + find_input_second(argv[0]) + two_buffers(argc) + one_buffer(argc)
        + pick(argc, argc) + too_slow(argc) + in_budget(argc) + forward(argc, 2) + (int)same(argc, 3) + (backoff(argc), nap(), 0);
}

/* A retry back-off: the delay is 30 << tries, not the 30 the instruction before the shift loads. */
__attribute__((noinline)) void backoff(int tries) { sleep(30u << tries); }

__attribute__((noinline)) void nap(void) { sleep(600); }

/* A tail call compiles to one jump at -O2: not frame_dummy, which is the one .init_array points to. */
__attribute__((noinline)) int forward(unsigned op, int y) { return pick(op, y); }

__attribute__((noinline)) long same(long x, long y) { (void)y; return x; }

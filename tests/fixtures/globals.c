#include <stdio.h>
#include <string.h>

static int calls;
static const char *names[] = {"alpha-command", "bravo-command", "charlie-command"};
static int add(int a, int b) { return a + b; }
static int sub(int a, int b) { return a - b; }
static int (*ops[])(int, int) = {add, sub};

__attribute__((noinline)) static int dispatch(int i, int a, int b) {
    calls++;
    return ops[i & 1](a, b);
}

int main(int argc, char **argv) {
    for (int i = 0; i < 3; i++)
        if (argc > 1 && strcmp(argv[1], names[i]) == 0)
            return dispatch(i, argc, 7);
    printf("calls=%d\n", calls);
    return 0;
}

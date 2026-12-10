/* Diverse bench 3 (C, -O0): a min-heap of timed jobs with handler callbacks.
   Held out: never used in tests/ or to write a rule, a note or a prompt. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct job { unsigned due; int prio; int (*run)(struct job *); long arg; const char *name; };
static struct job heap[32];
static int count;
static long acc;

/* earlier due first; on a tie the larger prio first */
static int before(const struct job *a, const struct job *b) {
    if (a->due != b->due) return a->due < b->due;
    return a->prio > b->prio;
}

static void swap(int i, int j) { struct job t = heap[i]; heap[i] = heap[j]; heap[j] = t; }

static int push(struct job j) {
    if (count == 32) return -1;
    int i = count++;
    heap[i] = j;
    while (i > 0 && before(&heap[i], &heap[(i - 1) / 2])) { swap(i, (i - 1) / 2); i = (i - 1) / 2; }
    return 0;
}

static int pop(struct job *out) {
    if (count == 0) return 0;
    *out = heap[0];
    heap[0] = heap[--count];
    for (int i = 0;;) {
        int l = 2 * i + 1, r = l + 1, m = i;
        if (l < count && before(&heap[l], &heap[m])) m = l;
        if (r < count && before(&heap[r], &heap[m])) m = r;
        if (m == i) break;
        swap(i, m);
        i = m;
    }
    return 1;
}

static int do_add(struct job *j) { acc += j->arg; return 0; }
static int do_scale(struct job *j) { acc *= j->arg; return 0; }
/* re-queues itself 5 ticks later until its arg runs out */
static int do_repeat(struct job *j) {
    acc -= 1;
    if (j->arg <= 1) return 0;
    struct job again = *j;
    again.due += 5;
    again.arg -= 1;
    return push(again);
}
static int do_stop(struct job *j) { (void)j; return 1; }

int main(int argc, char **argv) {
    unsigned limit = argc > 1 ? (unsigned)atoi(argv[1]) : 100;
    push((struct job){10, 0, do_add, 7, "add"});
    push((struct job){10, 5, do_scale, 3, "scale"});
    push((struct job){3, 0, do_repeat, 4, "repeat"});
    push((struct job){40, 0, do_stop, 0, "stop"});
    push((struct job){25, 1, do_add, -2, "add"});
    struct job j;
    int ran = 0;
    while (pop(&j)) {
        if (j.due > limit) break;
        int rc = j.run(&j);
        ran++;
        printf("t=%u %s -> acc=%ld\n", j.due, j.name, acc);
        if (rc > 0) break;
        if (rc < 0) { fputs("queue full\n", stderr); return 2; }
    }
    printf("ran=%d left=%d acc=%ld\n", ran, count, acc);
    return 0;
}

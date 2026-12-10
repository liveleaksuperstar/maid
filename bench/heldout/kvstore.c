/* Held-out bench program 1: a small key-value store driven by lines on stdin.
   Never used in tests/ or to write a rule, a note or a prompt. Read statically; never run by maid. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SLOTS 64

struct entry { char *key; long value; unsigned hits; char used; };
static struct entry table[SLOTS];
static unsigned live;

__attribute__((noinline)) static unsigned slot_of(const char *key) {
    unsigned h = 0;
    for (const unsigned char *p = (const unsigned char *)key; *p; p++)
        h = (h ^ *p) * 2654435761u;        /* multiplicative (Knuth) mixing */
    return h >> 26;                         /* top 6 bits: 0..63 */
}

__attribute__((noinline)) static struct entry *find(const char *key, int create) {
    unsigned i = slot_of(key);
    for (unsigned n = 0; n < SLOTS; n++, i = (i + 1) & (SLOTS - 1)) {
        struct entry *e = &table[i];
        if (!e->used) {
            if (!create) return NULL;
            e->key = strdup(key);
            e->used = 1;
            live++;
            return e;
        }
        if (strcmp(e->key, key) == 0) return e;
    }
    return NULL;                            /* table full */
}

__attribute__((noinline)) static int put(const char *key, long value) {
    struct entry *e = find(key, 1);
    if (!e) return -1;
    e->value = value;
    return 0;
}

__attribute__((noinline)) static long get(const char *key, long fallback) {
    struct entry *e = find(key, 0);
    if (!e) return fallback;
    e->hits++;
    return e->value;
}

__attribute__((noinline)) static long total(void) {
    long sum = 0;
    for (int i = 0; i < SLOTS; i++)
        if (table[i].used) sum += table[i].value * (long)(table[i].hits + 1);
    return sum;
}

int main(void) {
    char line[128], key[64];
    long v;
    while (fgets(line, sizeof line, stdin)) {
        if (sscanf(line, "set %63s %ld", key, &v) == 2) {
            if (put(key, v) < 0) { fputs("store full\n", stderr); return 2; }
        } else if (sscanf(line, "get %63s", key) == 1) {
            printf("%s=%ld\n", key, get(key, -1));
        } else if (strncmp(line, "sum", 3) == 0) {
            printf("sum=%ld live=%u\n", total(), live);
        } else if (strncmp(line, "quit", 4) == 0) {
            break;
        }
    }
    return 0;
}

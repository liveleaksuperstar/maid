/* lru: a least-recently-used cache of integer keys, driven by stdin commands.
   Usage: lru CAPACITY  (1..1000)
     get K      prints the value or "miss"
     put K V    stores, evicting the least recently used key when full ("evict K" is printed)
     del K      prints "ok" or "miss"
     dump       prints keys from most to least recently used, then "end"
   At the end prints "hits H misses M evictions E". Exit 2 on bad usage; bad lines print "?". */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NB 1031
struct ent { long key, val; struct ent *prev, *next, *chain; };
static struct ent *bucket[NB], head = {0, 0, &head, &head, 0};
static int size, cap;
static long hits, misses, evictions;

/* @fn slot | in: key | out: bucket index (key mod 1031, made non-negative) | fx: none */
static unsigned slot(long key) { long m = key % NB; return (unsigned)(m < 0 ? m + NB : m); }

/* @fn find | in: key | out: the entry for key, or NULL | fx: none (walks the bucket chain) */
static struct ent *find(long key) {
    for (struct ent *e = bucket[slot(key)]; e; e = e->chain) if (e->key == key) return e;
    return NULL;
}

/* @fn unlink_ent | in: e | out: none | fx: removes e from the recency list */
static void unlink_ent(struct ent *e) { e->prev->next = e->next; e->next->prev = e->prev; }

/* @fn to_front | in: e | out: none | fx: inserts e at the most-recent end of the list */
static void to_front(struct ent *e) {
    e->next = head.next; e->prev = &head; head.next->prev = e; head.next = e;
}

/* @fn remove_ent | in: e | out: none | fx: unlinks e from the list and its bucket chain, frees it, decrements size */
static void remove_ent(struct ent *e) {
    struct ent **pp = &bucket[slot(e->key)];
    while (*pp != e) pp = &(*pp)->chain;
    *pp = e->chain;
    unlink_ent(e);
    free(e);
    size--;
}

/* @fn put | in: key ; val | out: none | fx: updates or inserts the entry and moves it to the front ; when full evicts the least recent (prints "evict K", counts it) ; allocates memory */
static void put(long key, long val) {
    struct ent *e = find(key);
    if (e) { e->val = val; unlink_ent(e); to_front(e); return; }
    if (size == cap) {
        printf("evict %ld\n", head.prev->key);
        evictions++;
        remove_ent(head.prev);
    }
    e = calloc(1, sizeof *e);
    if (!e) exit(3);
    e->key = key; e->val = val;
    e->chain = bucket[slot(key)]; bucket[slot(key)] = e;
    to_front(e);
    size++;
}

/* @fn main | in: argv[1] (capacity) ; stdin (commands) | out: exit 0, 2 on bad usage, 3 out of memory | fx: prints per-command results and the final hit/miss/eviction counts */
int main(int argc, char **argv) {
    char line[128], cmd[8];
    long k, v;
    if (argc != 2 || (cap = atoi(argv[1])) < 1 || cap > 1000) { fputs("usage: lru CAPACITY\n", stderr); return 2; }
    while (fgets(line, sizeof line, stdin)) {
        int n = sscanf(line, "%7s %ld %ld", cmd, &k, &v);
        struct ent *e;
        if (n == 2 && !strcmp(cmd, "get")) {
            if ((e = find(k))) { hits++; unlink_ent(e); to_front(e); printf("%ld\n", e->val); }
            else { misses++; puts("miss"); }
        } else if (n == 3 && !strcmp(cmd, "put")) put(k, v);
        else if (n == 2 && !strcmp(cmd, "del")) {
            if ((e = find(k))) { remove_ent(e); puts("ok"); } else puts("miss");
        } else if (n == 1 && !strcmp(cmd, "dump")) {
            for (e = head.next; e != &head; e = e->next) printf("%ld ", e->key);
            puts("end");
        } else puts("?");
    }
    printf("hits %ld misses %ld evictions %ld\n", hits, misses, evictions);
    return 0;
}

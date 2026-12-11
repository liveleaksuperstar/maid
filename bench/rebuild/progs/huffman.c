/* huffman: code lengths of a Huffman code over the bytes of stdin.
   Prints "<byte hex> <count> <bits>" for each byte present, ordered by bits then byte, then the
   total encoded size in bits. Ties are broken by the smaller lowest byte, so output is stable. */
#include <stdio.h>

struct node { unsigned long w; int left, right, low; };
static struct node t[511];
static int heap[256], hn;

/* @fn less | in: a, b (node indices) | out: nonzero if node a sorts before node b (smaller weight, then smaller lowest byte) | fx: none */
static int less(int a, int b) {
    return t[a].w < t[b].w || (t[a].w == t[b].w && t[a].low < t[b].low);
}

/* @fn push | in: i (node index) | out: none | fx: inserts i into the global min-heap (sift up) */
static void push(int i) {
    int k = hn++;
    heap[k] = i;
    while (k && less(heap[k], heap[(k - 1) / 2])) {
        int p = (k - 1) / 2, x = heap[p];
        heap[p] = heap[k]; heap[k] = x; k = p;
    }
}

/* @fn pop | in: none | out: the node index with the smallest weight | fx: removes it from the global heap (sift down) */
static int pop(void) {
    int top = heap[0], k = 0;
    heap[0] = heap[--hn];
    for (;;) {
        int l = 2 * k + 1, r = l + 1, m = k;
        if (l < hn && less(heap[l], heap[m])) m = l;
        if (r < hn && less(heap[r], heap[m])) m = r;
        if (m == k) break;
        int x = heap[m]; heap[m] = heap[k]; heap[k] = x; k = m;
    }
    return top;
}

/* @fn depth | in: n (node) ; d (current depth) ; bits (array of 256) | out: none | fx: recursively writes each leaf byte's code length into bits[] */
static void depth(int n, int d, int *bits) {
    if (t[n].left < 0) { bits[t[n].low] = d ? d : 1; return; }
    depth(t[n].left, d + 1, bits);
    depth(t[n].right, d + 1, bits);
}

/* @fn main | in: stdin (bytes) | out: exit 0, 1 if the input is empty | fx: reads all of stdin ; prints one line per present byte (hex, count, code length) sorted by length then byte, then "total <bits>" */
int main(void) {
    unsigned long cnt[256] = {0};
    int c, nodes = 0, bits[256] = {0};
    while ((c = getchar()) != EOF) cnt[c]++;
    for (int b = 0; b < 256; b++)
        if (cnt[b]) { t[nodes] = (struct node){cnt[b], -1, -1, b}; push(nodes++); }
    if (!nodes) { puts("empty"); return 1; }
    while (hn > 1) {
        int a = pop(), b = pop();
        t[nodes] = (struct node){t[a].w + t[b].w, a, b, t[a].low < t[b].low ? t[a].low : t[b].low};
        push(nodes++);
    }
    depth(pop(), 0, bits);
    unsigned long total = 0;
    for (int len = 1; len < 64; len++)
        for (int b = 0; b < 256; b++)
            if (cnt[b] && bits[b] == len) {
                printf("%02x %lu %d\n", b, cnt[b], len);
                total += cnt[b] * len;
            }
    printf("total %lu\n", total);
    return 0;
}

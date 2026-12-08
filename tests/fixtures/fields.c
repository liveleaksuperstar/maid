#include <stdio.h>
struct node { long key; struct node *next; int count; char tag; };
__attribute__((noinline)) void bump(struct node *n, long k) { n->count++; n->key = k; n->tag = 'x'; }
__attribute__((noinline)) long walk(struct node *n) { long s = 0; while (n) { s += n->key; n = n->next; } return s; }
int main(int c, char **v) { struct node a = {1, 0, 0, 0}, b = {2, &a, 0, 0}; bump(&b, c); printf("%ld\n", walk(&b)); return 0; }

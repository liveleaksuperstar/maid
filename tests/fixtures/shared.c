#include <stdio.h>
struct rec { long id; long size; int flags; int refs; };
__attribute__((noinline)) long inner(long scale, struct rec *r) { return r->size * scale + r->refs; }
__attribute__((noinline)) long outer(struct rec *r) { r->flags = 1; long v = inner(3, r); r->id = v; return v; }
int main(int c, char **v) { struct rec r = {c, 2, 0, 4}; printf("%ld\n", outer(&r)); return 0; }

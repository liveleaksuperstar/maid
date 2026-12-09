/* maid sandbox drill "hello": the end-to-end check (the role EICAR plays for Windows). It prints a
 * line, writes one small file under /tmp and exits, so the trace shows a write, an exit and the
 * marker, and maid can cite a dynamic record of it. */
#include <stdio.h>

static const char marker[] __attribute__((used)) = "MAID-DRILL-v1:hello";

int main(void) {
    FILE *f = fopen("/tmp/maid-drill-hello.txt", "w");
    if (f) { fputs("maid drill hello\n", f); fclose(f); }
    puts("{\"drill\":\"hello\",\"result\":\"ran\"}");
    return 0;
}

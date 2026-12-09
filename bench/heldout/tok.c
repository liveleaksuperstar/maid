/* Held-out bench program 4: a tokenizer and a stack calculator over a table of handlers.
   Never used in tests/ or to write a rule, a note or a prompt. Read statically; never run by maid. */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum kind { NUM, OP, END, BAD };
struct token { enum kind kind; long value; char op; };

static long stack[32];
static int depth;

__attribute__((noinline)) static const char *next(const char *s, struct token *t) {
    while (*s == ' ' || *s == '\t') s++;
    if (!*s || *s == '\n') { t->kind = END; return s; }
    if (isdigit((unsigned char)*s)) {
        long v = 0;
        while (isdigit((unsigned char)*s)) v = v * 10 + (*s++ - '0');
        t->kind = NUM; t->value = v;
        return s;
    }
    t->kind = strchr("+-*/%~", *s) ? OP : BAD;
    t->op = *s;
    return s + 1;
}

static long op_add(long a, long b) { return a + b; }
static long op_sub(long a, long b) { return a - b; }
static long op_mul(long a, long b) { return a * b; }
static long op_div(long a, long b) { return b ? a / b : 0; }
static long op_mod(long a, long b) { return b ? a % b : 0; }

static const struct { char op; long (*fn)(long, long); } binops[] = {
    {'+', op_add}, {'-', op_sub}, {'*', op_mul}, {'/', op_div}, {'%', op_mod},
};

__attribute__((noinline)) static int apply(char op) {
    if (op == '~') {                        /* unary: negate the top */
        if (depth < 1) return -1;
        stack[depth - 1] = -stack[depth - 1];
        return 0;
    }
    if (depth < 2) return -1;
    for (unsigned i = 0; i < sizeof binops / sizeof binops[0]; i++)
        if (binops[i].op == op) {
            long b = stack[--depth], a = stack[--depth];
            stack[depth++] = binops[i].fn(a, b);
            return 0;
        }
    return -2;
}

__attribute__((noinline)) static int eval(const char *line, long *out) {
    struct token t;
    depth = 0;
    for (;;) {
        line = next(line, &t);
        if (t.kind == END) break;
        if (t.kind == BAD) return -3;
        if (t.kind == NUM) {
            if (depth == 32) return -4;
            stack[depth++] = t.value;
        } else if (apply(t.op) != 0) return -1;
    }
    if (depth != 1) return -5;
    *out = stack[0];
    return 0;
}

int main(void) {
    char line[256];
    long v;
    int bad = 0;
    while (fgets(line, sizeof line, stdin)) {
        int rc = eval(line, &v);
        if (rc == 0) printf("%ld\n", v);
        else { printf("error %d\n", rc); bad++; }
    }
    return bad > 9 ? 9 : bad;
}

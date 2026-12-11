# 30 claims from the 9B on unseen programs: please check my grades

These are 30 claims maid (Qwen3.5-9B) wrote about four small programs it had never seen, drawn at random: 20 it kept (what you would read in a report) and 10 its own check struck. Each shows the original C source of the function the claim is about, and the claim. My verdicts are at the very end, so they don't sway yours. You don't need to read assembly: the source decides it.

For each one, reply with its number and **true** or **false** (a word on why helps). Even ten of them is useful: this checks whether my grading, which every accuracy number rests on, matches a person's.

Function names like `sub_1242` are addresses in the stripped program; the heading says which source function that is.


## 1. tok: sub_1194 = op_div

**Claim** (struck by maid): The function is likely a 'safe_div' or 'div_by_zero_guard' routine designed to prevent division-by-zero errors.

```c
static long op_div(long a, long b) { return b ? a / b : 0; }
```


**Your verdict (true or false):** 


## 2. kvstore: sub_14c0 = compiler start-up/shut-down code (frame_dummy, register_tm_clones, _fini): no source

**Claim** (kept by maid): sub_14c0 is an empty stub function that performs no operations other than a standard function prologue and epilogue.


**Your verdict (true or false):** 


## 3. beacon: sub_1231 = looks_sandboxed

**Claim** (struck by maid): sub_1231 checks for the presence of the environment variable 'LD_PRELOAD' to detect if the process is running under a debugger or in a controlled environment.

```c
__attribute__((noinline)) static int looks_sandboxed(void) {
    struct utsname u;
    if (uname(&u) != 0) return 1;
    if (strstr(u.nodename, "sandbox") || strstr(u.nodename, "analysis")) return 1;
    return getenv("LD_PRELOAD") != NULL;
}
```


**Your verdict (true or false):** 


## 4. kvstore: whole program

**Claim** (kept by maid): The parsed integers are used to compare the input string against the literals "get %63s" and "set %63s" using strncmp@plt, determining which command mode is active.

(whole program: see `bench/heldout/kvstore.c`)


**Your verdict (true or false):** 


## 5. kvstore: sub_1335 = main

**Claim** (struck by maid): sub_1335 acts as a command dispatcher that reads user input and branches to different handlers based on the command string.

```c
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
```


**Your verdict (true or false):** 


## 6. tok: sub_137a = eval, sub_1296 = next

**Claim** (kept by maid): sub_137a calls sub_1296 at 0x13c3 with rbx (original input) and rsp (stack pointer) as arguments.

```c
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
```

```c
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
```


**Your verdict (true or false):** 


## 7. kvstore: sub_1242 = find

**Claim** (kept by maid): Hypothesis: sub_1242 acts as a string filter or validator that collects matching strings from a predefined list.

```c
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
```


**Your verdict (true or false):** 


## 8. beacon: whole program

**Claim** (kept by maid): The flow from the call at 0x12aa reads input from an environment variable and returns it in rax without reaching a dangerous sink.

(whole program: see `bench/heldout/beacon.c`)


**Your verdict (true or false):** 


## 9. rle: sub_1684 = compiler start-up/shut-down code (frame_dummy, register_tm_clones, _fini): no source

**Claim** (kept by maid): sub_1684 is an empty stub function that performs no operations other than a standard function prologue and epilogue.


**Your verdict (true or false):** 


## 10. beacon: whole program

**Claim** (kept by maid): The function includes a stack protector check that terminates execution via __stack_chk_fail@plt if the canary is corrupted, indicating it runs in a protected environment.

(whole program: see `bench/heldout/beacon.c`)


**Your verdict (true or false):** 


## 11. rle: sub_13b2 = fletcher16

**Claim** (struck by maid): sub_13b2 iterates over a memory region starting at rdi with length rsi, accumulating a result in eax by repeatedly adding the current byte, multiplying by 0x80808081, shifting right by 0x27, and subtracting the lower byte.

```c
__attribute__((noinline)) unsigned fletcher16(const unsigned char *p, size_t n) {
    unsigned a = 0, b = 0;
    for (size_t i = 0; i < n; i++) { a = (a + p[i]) % 255; b = (b + a) % 255; }
    return (b << 8) | a;
}
```


**Your verdict (true or false):** 


## 12. kvstore: sub_14c0 = compiler start-up/shut-down code (frame_dummy, register_tm_clones, _fini): no source

**Claim** (kept by maid): sub_14c0 is not called by any other function in the binary.


**Your verdict (true or false):** 


## 13. kvstore: sub_1242 = find

**Claim** (kept by maid): sub_1242 iterates through a table of strings starting at 0x40c0, comparing each against a target string passed in rdi, and counts matches.

```c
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
```


**Your verdict (true or false):** 


## 14. rle: sub_13b2 = fletcher16

**Claim** (kept by maid): sub_13b2 iterates from rdi to rdi+rsi, accumulating a value derived from rdi.

```c
__attribute__((noinline)) unsigned fletcher16(const unsigned char *p, size_t n) {
    unsigned a = 0, b = 0;
    for (size_t i = 0; i < n; i++) { a = (a + p[i]) % 255; b = (b + a) % 255; }
    return (b << 8) | a;
}
```


**Your verdict (true or false):** 


## 15. tok: sub_118c = op_mul

**Claim** (kept by maid): sub_118c is invoked indirectly via a pointer stored at 0x3da8 in .data.rel.ro.

```c
static long op_mul(long a, long b) { return a * b; }
```


**Your verdict (true or false):** 


## 16. rle: sub_144e = preview

**Claim** (kept by maid): The loop terminates when the index rbx exceeds the length of the buffer (rbp), or when the index exceeds 15 (0xf), ensuring at most 16 bytes are printed.

```c
__attribute__((noinline)) void preview(const unsigned char *p, size_t n) {
    for (size_t i = 0; i < n && i < 16; i++) printf("%02x%c", p[i], i % 8 == 7 ? '\n' : ' ');
    putchar('\n');
}
```


**Your verdict (true or false):** 


## 17. rle: sub_14ee = main

**Claim** (kept by maid): sub_14ee prints statistics about input/output size and sum using the format string "in=%zu out=%zu sum=%04x".

```c
int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s pack|unpack FILE\n", argv[0]); return 1; }
    FILE *f = fopen(argv[2], "rb");
    if (!f) { perror(argv[2]); return 1; }
    unsigned char *in = malloc(1 << 16), *out = malloc(1 << 17);
    size_t n = fread(in, 1, 1 << 16, f), m;
    fclose(f);
    if (argv[1][0] == 'p') m = rle_pack(in, n, out);
    else m = rle_unpack(in, n, out, 1 << 17);
    if (m == 0 && n != 0) { fputs("corrupt input\n", stderr); return 3; }
    printf("in=%zu out=%zu sum=%04x\n", n, m, fletcher16(out, m));
    preview(out, m);
    free(in); free(out);
    return 0;
}
```


**Your verdict (true or false):** 


## 18. kvstore: sub_1313 = get

**Claim** (struck by maid): sub_1313 acts as a validator that checks if a string exists in a predefined list and increments a counter on success.

```c
__attribute__((noinline)) static long get(const char *key, long fallback) {
    struct entry *e = find(key, 0);
    if (!e) return fallback;
    e->hits++;
    return e->value;
}
```


**Your verdict (true or false):** 


## 19. tok: sub_1170 = compiler start-up/shut-down code (frame_dummy, register_tm_clones, _fini): no source

**Claim** (struck by maid): sub_1170 is registered in the .init_array at 0x3d70, indicating it is part of the C++ constructor initialization sequence.


**Your verdict (true or false):** 


## 20. tok: sub_10e0 = compiler start-up/shut-down code (frame_dummy, register_tm_clones, _fini): no source, sub_1170 = compiler start-up/shut-down code (frame_dummy, register_tm_clones, _fini): no source

**Claim** (struck by maid): Given its registration in .init_array and its delegation to sub_10e0, sub_1170 likely serves as a constructor stub for a global object.


**Your verdict (true or false):** 


## 21. kvstore: sub_1201 = total

**Claim** (kept by maid): sub_1201 iterates over a range of 0x608 bytes starting at 0x40c0, accumulating a sum of products where each term is the value at [rax+8] multiplied by ([rax]+1).

```c
__attribute__((noinline)) static long total(void) {
    long sum = 0;
    for (int i = 0; i < SLOTS; i++)
        if (table[i].used) sum += table[i].value * (long)(table[i].hits + 1);
    return sum;
}
```


**Your verdict (true or false):** 


## 22. beacon: sub_1210 = unroll

**Claim** (kept by maid): sub_1210 returns 0 if the input rsi is 0.

```c
__attribute__((noinline)) static void unroll(unsigned char *p, size_t n, unsigned char seed) {
    unsigned char k = seed;
    for (size_t i = 0; i < n; i++) {
        p[i] ^= k;
        k = (unsigned char)((k << 1) | (k >> 7));   /* rotate the key left by one each byte */
        k ^= (unsigned char)i;
    }
}
```


**Your verdict (true or false):** 


## 23. kvstore: sub_1201 = total

**Claim** (struck by maid): Hypothesis: sub_1201 acts as a checksum or hash calculator for a data block, computing a weighted sum based on byte offsets.

```c
__attribute__((noinline)) static long total(void) {
    long sum = 0;
    for (int i = 0; i < SLOTS; i++)
        if (table[i].used) sum += table[i].value * (long)(table[i].hits + 1);
    return sum;
}
```


**Your verdict (true or false):** 


## 24. tok: sub_1296 = next

**Claim** (struck by maid): sub_1296 returns 2 if the input string is empty or contains only whitespace, and 0 if it contains no alphanumeric or operator characters.

```c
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
```


**Your verdict (true or false):** 


## 25. beacon: sub_12f6 = check_in

**Claim** (kept by maid): sub_12f6 acts as a network beacon by sending a formatted string containing the process ID to a remote host.

```c
__attribute__((noinline)) static int check_in(const char *host, int port, const char *id) {
    struct sockaddr_in a = {0};
    char msg[96];
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1 || connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        close(fd);
        return -2;
    }
    int n = snprintf(msg, sizeof msg, "HELLO %s pid=%d\n", id, (int)getpid());
    ssize_t w = write(fd, msg, (size_t)n);
    close(fd);
    return w == n ? 0 : -3;
}
```


**Your verdict (true or false):** 


## 26. tok: sub_137a = eval

**Claim** (struck by maid): sub_137a returns 0xfffffffc (4 bytes) if the count at [0x4060] equals 0x20 (32), indicating a successful decryption or transformation.

```c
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
```


**Your verdict (true or false):** 


## 27. beacon: sub_1231 = looks_sandboxed

**Claim** (kept by maid): sub_1231 calls getenv@plt at 0x12aa with the string "LD_PRELOAD" to check for the presence of that environment variable.

```c
__attribute__((noinline)) static int looks_sandboxed(void) {
    struct utsname u;
    if (uname(&u) != 0) return 1;
    if (strstr(u.nodename, "sandbox") || strstr(u.nodename, "analysis")) return 1;
    return getenv("LD_PRELOAD") != NULL;
}
```


**Your verdict (true or false):** 


## 28. beacon: whole program

**Claim** (kept by maid): The function uses inet_pton@plt to parse the IP address argument, indicating a TCP connection to a specific host.

(whole program: see `bench/heldout/beacon.c`)


**Your verdict (true or false):** 


## 29. beacon: sub_12f1 = htons (libc, inlined copy)

**Claim** (kept by maid): sub_12f1 swaps the high and low bytes of the input argument (edi) and returns the result in eax.


**Your verdict (true or false):** 


## 30. tok: sub_11bc = apply

**Claim** (kept by maid): When a matching character is found and edx > 1, the function calls a lookup table at [0x4080] using the character as an index to retrieve a transformation function pointer.

```c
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
```


**Your verdict (true or false):** 


---

## My verdicts (read after yours)

1. true
2. true
3. true  _(a close call)_
4. false (no integers compare strings; strncmp checks sum/quit)
5. true
6. true  _(a close call)_
7. false (it is a hash-table lookup/insert)
8. true
9. true
10. false (the canary is compiler hardening, not a sign of a protected environment)
11. false (two running sums mod 255: the byte goes into the first sum (edx), not eax)  _(a close call)_
12. true
13. false (it probes for the key and returns the entry; counts nothing)
14. true
15. true
16. true
17. true
18. false (get: a table lookup that counts hits; no predefined list, no validation)
19. false (it is frame_dummy in a C program, not a C++ constructor)  _(a close call)_
20. false (it is frame_dummy in a C program, not a C++ constructor stub)  _(a close call)_
21. false (reversed: value at [rax] times (hits at [rax+8] + 1))
22. false (when rsi is 0 it returns without setting eax (void function))
23. false (it sums value*(hits+1) over the table entries; not a checksum of a block)
24. false (it sets token kinds: END (2) at end of input, NUM (0) for a number)
25. true
26. false (-4 is returned when the value stack is full (32); nothing is decrypted)
27. true
28. true
29. true
30. false (0x4080 is the value stack; the handler table is searched by operator, not indexed by the character)

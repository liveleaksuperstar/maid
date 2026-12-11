/* Windows x64 code for the symbolic checker (linked against tests/fixtures/crt.c): arguments arrive in
   rcx, rdx, r8, r9, not in the System V registers. */
void exit(int);
int puts(const char *);
int strcmp(const char *, const char *);

__attribute__((noinline)) int quit(int x) { if (x > 3) exit(2); return 0; }

__attribute__((noinline)) int pick(unsigned op, int y) {
    switch (op) {
    case 0: return y + 1;
    case 1: return y * 3;
    case 2: return y - 7;
    case 3: return y ^ 5;
    case 4: return y << 2;
    case 5: return y / 3;
    case 6: return -y;
    }
    return 0;
}

__attribute__((noinline)) int too_slow(unsigned long long gap) { return gap > 100000000ULL; }

__attribute__((noinline)) int check(const char *given) {
    if (strcmp(given, "s3cret-word") == 0) { puts("open"); return 1; }
    puts("closed");
    return 0;
}

int main(int argc, char **argv) { return quit(argc) + pick(argc, argc) + too_slow(argc) + check(argv[0]); }

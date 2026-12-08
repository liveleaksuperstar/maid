/* No system headers, so it also cross-compiles to Mach-O / PE objects on Linux. */
int puts(const char *);
int printf(const char *, ...);
int strcmp(const char *, const char *);
void exit(int);

static unsigned checksum(const char *s) {
    unsigned h = 5381;
    while (*s) h = h * 33 + (unsigned char)*s++;
    return h;
}

static int check_password(const char *pw) {
    return strcmp(pw, "hunter2-maid") == 0;
}

static void greet(const char *name) {
    printf("Hello, %s! checksum=%u\n", name, checksum(name));
}

int main(int argc, char **argv) {
    if (argc < 2) {
        puts("usage: sample <password>");
        return 1;
    }
    if (!check_password(argv[1])) {
        puts("Access denied");
        exit(2);
    }
    greet(argv[1]);
    return 0;
}

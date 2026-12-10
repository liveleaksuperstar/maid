/* maid's C library pack driver (kbpack.py): touches much of the C library so that, linked
   statically, its code is in the build. Only the library's functions go into the knowledge base. */
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void *maidpack_thread(void *p) { return (void *)((long)p + 1); }

static int maidpack_cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

int main(int argc, char **argv) {
    char buf[256], *copy = strdup(argc > 1 ? argv[1] : "x");
    long n = strtol(argc > 2 ? argv[2] : "12", NULL, 0);
    double d = strtod(argc > 3 ? argv[3] : "1.5", NULL);
    snprintf(buf, sizeof buf, "%s %ld %.3f %x %p", copy, n, sqrt(d), (unsigned)n, (void *)buf);
    for (char *p = buf; *p; p++) *p = (char)toupper((unsigned char)*p);
    qsort(argv, (size_t)argc, sizeof *argv, maidpack_cmp);
    FILE *f = fopen(argc > 1 ? argv[1] : "/nonexistent", "rb");
    if (f) { while (fgets(buf, sizeof buf, f)) n += (long)strlen(buf); fclose(f); }
    else fprintf(stderr, "open: %s\n", strerror(errno));
    struct stat st;
    if (stat(".", &st) == 0) n += st.st_size;
    pthread_t t; void *r = NULL;
    if (pthread_create(&t, NULL, maidpack_thread, (void *)n) == 0) pthread_join(t, &r);
    time_t now = time(NULL);
    char *env = getenv("HOME");
    printf("%s %ld %ld %s %s", buf, (long)r, (long)now, env ? env : "-", ctime(&now));
    void *m = calloc(16, 4); m = realloc(m, 128); memset(m, 0, 128); free(m); free(copy);
    usleep(0);
    return argc > 100 ? EXIT_FAILURE : 0;
}

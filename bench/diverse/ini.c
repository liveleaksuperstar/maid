/* Diverse bench 1 (C, -O2): an INI reader that answers "section.key" lookups.
   Held out: never used in tests/ or to write a rule, a note or a prompt. */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXENT 48
struct ent { char sect[24]; char key[24]; char val[64]; int line; };
static struct ent ents[MAXENT];
static int nents;

__attribute__((noinline)) static char *trim(char *s) {
    while (isspace((unsigned char)*s)) s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) e--;
    *e = 0;
    return s;
}

/* 0 ok, 1 skipped (blank/comment/section), -1 syntax error, -2 table full */
__attribute__((noinline)) static int feed(char *line, char *sect, int lineno) {
    char *s = trim(line);
    if (!*s || *s == ';' || *s == '#') return 1;
    if (*s == '[') {
        char *e = strchr(s, ']');
        if (!e) return -1;
        *e = 0;
        snprintf(sect, 24, "%s", trim(s + 1));
        return 1;
    }
    char *eq = strchr(s, '=');
    if (!eq || eq == s) return -1;
    if (nents == MAXENT) return -2;
    *eq = 0;
    struct ent *t = &ents[nents++];
    snprintf(t->sect, sizeof t->sect, "%s", sect);
    snprintf(t->key, sizeof t->key, "%s", trim(s));
    snprintf(t->val, sizeof t->val, "%s", trim(eq + 1));
    t->line = lineno;
    return 0;
}

/* the last definition wins, so search from the end */
__attribute__((noinline)) static const struct ent *lookup(const char *sect, const char *key) {
    for (int i = nents - 1; i >= 0; i--)
        if (!strcmp(ents[i].sect, sect) && !strcasecmp(ents[i].key, key)) return &ents[i];
    return NULL;
}

__attribute__((noinline)) static long as_number(const char *v, long fallback) {
    char *end;
    long n = strtol(v, &end, 0);
    if (end == v) return !strcasecmp(v, "yes") || !strcasecmp(v, "true") ? 1 : fallback;
    if (*end == 'k' || *end == 'K') n *= 1024;
    else if (*end == 'm' || *end == 'M') n *= 1024 * 1024;
    return n;
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s FILE section.key...\n", argv[0]); return 2; }
    FILE *f = fopen(argv[1], "r");
    if (!f) { perror(argv[1]); return 2; }
    char line[160], sect[24] = "";
    int lineno = 0, bad = 0;
    while (fgets(line, sizeof line, f)) {
        int rc = feed(line, sect, ++lineno);
        if (rc == -2) break;
        if (rc == -1) { fprintf(stderr, "%s:%d: syntax\n", argv[1], lineno); bad++; }
    }
    fclose(f);
    for (int i = 2; i < argc; i++) {
        char *dot = strchr(argv[i], '.');
        if (!dot) continue;
        *dot = 0;
        const struct ent *e = lookup(argv[i], dot + 1);
        if (e) printf("%s.%s = %s (%ld) line %d\n", argv[i], dot + 1, e->val, as_number(e->val, -1), e->line);
        else printf("%s.%s unset\n", argv[i], dot + 1);
    }
    return bad ? 1 : 0;
}

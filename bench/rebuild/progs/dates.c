/* dates: calendar arithmetic, one command per stdin line.
     dow YYYY-MM-DD          day of the week
     diff YYYY-MM-DD YYYY-MM-DD   days from the first to the second
     add YYYY-MM-DD N        date N days later (N may be negative)
     week YYYY-MM-DD         ISO 8601 week "YYYY-Www"
   Proleptic Gregorian, years 1..9999. A bad line prints "error: <reason>" and the run goes on;
   the exit status is the number of bad lines (at most 100). */
#include <stdio.h>
#include <string.h>

static const char *DAYS[] = {"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"};

/* @fn leap | in: y (year) | out: 1 if y is a Gregorian leap year, else 0 | fx: none */
static int leap(int y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }

/* @fn mdays | in: y ; m (1-12) | out: number of days in month m of year y | fx: none */
static int mdays(int y, int m) {
    static const int d[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    return m == 2 ? 28 + leap(y) : d[m - 1];
}

/* @fn to_days | in: y, m, d | out: day number counted from 0001-01-01 = 0 | fx: none */
static long to_days(int y, int m, int d) {
    long n = 365L * (y - 1) + (y - 1) / 4 - (y - 1) / 100 + (y - 1) / 400;
    for (int i = 1; i < m; i++) n += mdays(y, i);
    return n + d - 1;
}

/* @fn from_days | in: n (day number) ; y, m, d (out pointers) | out: none | fx: writes the calendar date of day n to *y, *m, *d */
static void from_days(long n, int *y, int *m, int *d) {
    int yy = (int)(n / 366) + 1;
    while (to_days(yy + 1, 1, 1) <= n) yy++;
    n -= to_days(yy, 1, 1);
    int mm = 1;
    while (n >= mdays(yy, mm)) n -= mdays(yy, mm++);
    *y = yy; *m = mm; *d = (int)n + 1;
}

/* @fn parse | in: s (text) ; y, m, d (out pointers) | out: 1 if s is a valid date YYYY-MM-DD in years 1-9999, else 0 | fx: writes *y, *m, *d */
static int parse(const char *s, int *y, int *m, int *d) {
    char tail;
    if (sscanf(s, "%4d-%2d-%2d%c", y, m, d, &tail) != 3) return 0;
    if (*y < 1 || *y > 9999 || *m < 1 || *m > 12) return 0;
    return *d >= 1 && *d <= mdays(*y, *m);
}

/* @fn iso_week | in: n (day number) ; wy (out year) | out: ISO week number 1-53 | fx: writes the ISO week-year to *wy */
static int iso_week(long n, int *wy) {
    int y, m, d;
    long thu = n - n % 7 + 3;          /* day 0 is a Monday; Thursday of n's week */
    from_days(thu, &y, &m, &d);
    *wy = y;
    return (int)((thu - to_days(y, 1, 1)) / 7) + 1;
}

/* @fn main | in: stdin (command lines) | out: exit status = number of bad lines, capped at 100 | fx: prints one result or "error: ..." line per input line */
int main(void) {
    char line[256], cmd[8], a[32], b[32];
    int bad = 0;
    while (fgets(line, sizeof line, stdin)) {
        int y, m, d, y2, m2, d2, k = sscanf(line, "%7s %31s %31s", cmd, a, b);
        const char *err = NULL;
        if (k < 2) err = "syntax";
        else if (!parse(a, &y, &m, &d)) err = "bad date";
        else if (!strcmp(cmd, "dow") && k == 2) printf("%s\n", DAYS[to_days(y, m, d) % 7]);
        else if (!strcmp(cmd, "diff") && k == 3) {
            if (!parse(b, &y2, &m2, &d2)) err = "bad date";
            else printf("%ld\n", to_days(y2, m2, d2) - to_days(y, m, d));
        } else if (!strcmp(cmd, "add") && k == 3) {
            long n;
            char tail;
            if (sscanf(b, "%ld%c", &n, &tail) != 1) err = "bad number";
            else {
                n += to_days(y, m, d);
                if (n < 0 || n >= to_days(10000, 1, 1)) err = "out of range";
                else { from_days(n, &y, &m, &d); printf("%04d-%02d-%02d\n", y, m, d); }
            }
        } else if (!strcmp(cmd, "week") && k == 2) {
            int wy, w = iso_week(to_days(y, m, d), &wy);
            printf("%04d-W%02d\n", wy, w);
        } else err = "syntax";
        if (err) { printf("error: %s\n", err); bad++; }
    }
    return bad > 100 ? 100 : bad;
}

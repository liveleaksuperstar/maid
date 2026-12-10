/* skycalc: astronomy time and angle arithmetic through ERFA (BSD-3-Clause; the IAU SOFA
 * algorithms), fetched by fetch.sh from the pinned pyerfa source release and linked statically.
 * Reads one command per line on stdin:
 *   jd  YYYY MM DD hh mm ss.s     -> two-part Julian date of a UTC calendar time, and back again
 *   era YYYY MM DD hh mm ss.s     -> Earth rotation angle and Greenwich mean sidereal time (deg)
 *   sep ra1 dec1 ra2 dec2         -> angular separation and position angle of 2 from 1 (deg in/out)
 *   pre YYYY ra dec               -> J2000 RA/Dec precessed to 1 Jan of that year (deg in/out)
 * Prints "?" for a line it cannot parse and "err N" when ERFA returns error status N. */
#include <stdio.h>
#include <string.h>
#include "erfa.h"
#include "erfam.h"

static int utc_tt(int y, int mo, int d, int h, int mi, double s, double *tt1, double *tt2,
                  double *ut1, double *ut2)
{
    double u1, u2, a1, a2;
    int j = eraDtf2d("UTC", y, mo, d, h, mi, s, &u1, &u2);
    if (j < 0) return j;
    j = eraUtctai(u1, u2, &a1, &a2);
    if (j < 0) return j;
    j = eraTaitt(a1, a2, tt1, tt2);
    if (j < 0) return j;
    *ut1 = u1; *ut2 = u2;          /* UT1 taken as UTC: no DUT1 table here */
    return 0;
}

static int cmd_jd(const char *line)
{
    int y, mo, d, h, mi, ihmsf[4], ry, rm, rd, j;
    double s, u1, u2;
    if (sscanf(line, "jd %d %d %d %d %d %lf", &y, &mo, &d, &h, &mi, &s) != 6) return -1;
    j = eraDtf2d("UTC", y, mo, d, h, mi, s, &u1, &u2);
    if (j < 0) { printf("err %d\n", j); return 0; }
    j = eraD2dtf("UTC", 1, u1, u2, &ry, &rm, &rd, ihmsf);
    if (j < 0) { printf("err %d\n", j); return 0; }
    printf("%.1f %.9f back %04d-%02d-%02d %02d:%02d:%02d.%d%s\n", u1, u2, ry, rm, rd,
           ihmsf[0], ihmsf[1], ihmsf[2], ihmsf[3], j ? " dubious" : "");
    return 0;
}

static int cmd_era(const char *line)
{
    int y, mo, d, h, mi, j;
    double s, tt1, tt2, ut1, ut2;
    if (sscanf(line, "era %d %d %d %d %d %lf", &y, &mo, &d, &h, &mi, &s) != 6) return -1;
    j = utc_tt(y, mo, d, h, mi, s, &tt1, &tt2, &ut1, &ut2);
    if (j < 0) { printf("err %d\n", j); return 0; }
    printf("era %.6f gmst %.6f\n", eraEra00(ut1, ut2) * ERFA_DR2D,
           eraGmst06(ut1, ut2, tt1, tt2) * ERFA_DR2D);
    return 0;
}

static int cmd_sep(const char *line)
{
    double a1, d1, a2, d2;
    if (sscanf(line, "sep %lf %lf %lf %lf", &a1, &d1, &a2, &d2) != 4) return -1;
    a1 *= ERFA_DD2R; d1 *= ERFA_DD2R; a2 *= ERFA_DD2R; d2 *= ERFA_DD2R;
    printf("sep %.6f pa %.6f\n", eraSeps(a1, d1, a2, d2) * ERFA_DR2D,
           eraAnp(eraPas(a1, d1, a2, d2)) * ERFA_DR2D);
    return 0;
}

static int cmd_pre(const char *line)
{
    int y;
    double ra, dec, d1, d2, rbp[3][3], p[3], q[3];
    if (sscanf(line, "pre %d %lf %lf", &y, &ra, &dec) != 3) return -1;
    if (eraCal2jd(y, 1, 1, &d1, &d2) != 0) { printf("err year\n"); return 0; }
    eraPmat06(d1, d2, rbp);              /* bias-precession matrix, GCRS to mean of date */
    eraS2c(ra * ERFA_DD2R, dec * ERFA_DD2R, p);
    eraRxp(rbp, p, q);
    eraC2s(q, &ra, &dec);
    printf("%.6f %.6f\n", eraAnp(ra) * ERFA_DR2D, dec * ERFA_DR2D);
    return 0;
}

int main(void)
{
    char line[256];
    int bad = 0, r;
    while (fgets(line, sizeof line, stdin)) {
        r = -1;
        if (!strncmp(line, "jd ", 3)) r = cmd_jd(line);
        else if (!strncmp(line, "era ", 4)) r = cmd_era(line);
        else if (!strncmp(line, "sep ", 4)) r = cmd_sep(line);
        else if (!strncmp(line, "pre ", 4)) r = cmd_pre(line);
        if (r < 0) { printf("?\n"); bad++; }
    }
    return bad ? 1 : 0;
}

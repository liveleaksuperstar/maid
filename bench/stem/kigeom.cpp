// kigeom: a command-line driver over KiCad's kimath geometry (SEG, trigo, EDA_ANGLE).
// Reads one command per line on stdin and prints one answer per line:
//   seg  ax ay bx by cx cy dx dy   -> intersection point (or "none"), distance, collide at 10
//   near ax ay bx by px py         -> nearest point on segment AB to P, and P's side of the line
//   rot  x y cx cy deg             -> P rotated about C by deg degrees
//   arc  sx sy mx my ex ey         -> centre of the arc through start, mid, end (or "straight")
//   hit  px py ax ay bx by dist    -> does P lie within dist of segment AB
// Only this file is maid's; the geometry is KiCad's (libs/kimath, GPL-3.0-or-later), fetched by
// fetch.sh at a pinned commit and linked statically.
#include <cstdio>
#include <cstring>
#include <geometry/seg.h>
#include <geometry/eda_angle.h>
#include <trigo.h>

// kimath's util.cpp needs wxWidgets only for these two logging hooks.
void kimathLogDebug( const char*, ... ) {}
void kimathLogOverflow( double, const char* ) {}

static int doSeg( const char* line )
{
    int ax, ay, bx, by, cx, cy, dx, dy;
    if( sscanf( line, "seg %d %d %d %d %d %d %d %d", &ax, &ay, &bx, &by, &cx, &cy, &dx, &dy ) != 8 )
        return -1;
    SEG s1( VECTOR2I( ax, ay ), VECTOR2I( bx, by ) );
    SEG s2( VECTOR2I( cx, cy ), VECTOR2I( dx, dy ) );
    OPT_VECTOR2I ip = s1.Intersect( s2 );
    if( ip )
        printf( "at %d %d", ip->x, ip->y );
    else
        printf( "none" );
    int actual = 0;
    bool col = s1.Collide( s2, 10, &actual );
    printf( " dist %d collide %d actual %d\n", s1.Distance( s2 ), col ? 1 : 0, actual );
    return 0;
}

static int doNear( const char* line )
{
    int ax, ay, bx, by, px, py;
    if( sscanf( line, "near %d %d %d %d %d %d", &ax, &ay, &bx, &by, &px, &py ) != 6 )
        return -1;
    SEG s( VECTOR2I( ax, ay ), VECTOR2I( bx, by ) );
    VECTOR2I n = s.NearestPoint( VECTOR2I( px, py ) );
    int side = s.Side( VECTOR2I( px, py ) );
    printf( "%d %d side %d\n", n.x, n.y, side );
    return 0;
}

static int doRot( const char* line )
{
    int x, y, cx, cy;
    double deg;
    if( sscanf( line, "rot %d %d %d %d %lf", &x, &y, &cx, &cy, &deg ) != 5 )
        return -1;
    RotatePoint( &x, &y, cx, cy, EDA_ANGLE( deg, DEGREES_T ) );
    printf( "%d %d\n", x, y );
    return 0;
}

static int doArc( const char* line )
{
    int sx, sy, mx, my, ex, ey;
    if( sscanf( line, "arc %d %d %d %d %d %d", &sx, &sy, &mx, &my, &ex, &ey ) != 6 )
        return -1;
    VECTOR2I s( sx, sy ), m( mx, my ), e( ex, ey );
    if( IsStraightArc( s, m, e ) )
    {
        printf( "straight\n" );
        return 0;
    }
    VECTOR2I c = CalcArcCenter( s, m, e );
    printf( "%d %d\n", c.x, c.y );
    return 0;
}

static int doHit( const char* line )
{
    int px, py, ax, ay, bx, by, dist;
    if( sscanf( line, "hit %d %d %d %d %d %d %d", &px, &py, &ax, &ay, &bx, &by, &dist ) != 7 )
        return -1;
    bool h = TestSegmentHit( VECTOR2I( px, py ), VECTOR2I( ax, ay ), VECTOR2I( bx, by ), dist );
    printf( "%s\n", h ? "hit" : "miss" );
    return 0;
}

int main()
{
    char line[256];
    int bad = 0;
    while( fgets( line, sizeof line, stdin ) )
    {
        int r = -1;
        if( !strncmp( line, "seg ", 4 ) )       r = doSeg( line );
        else if( !strncmp( line, "near ", 5 ) ) r = doNear( line );
        else if( !strncmp( line, "rot ", 4 ) )  r = doRot( line );
        else if( !strncmp( line, "arc ", 4 ) )  r = doArc( line );
        else if( !strncmp( line, "hit ", 4 ) )  r = doHit( line );
        if( r < 0 )
        {
            printf( "?\n" );
            bad++;
        }
    }
    return bad ? 1 : 0;
}

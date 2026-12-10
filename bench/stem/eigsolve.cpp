// eigsolve: dense linear algebra through Eigen (MPL-2.0, header-only, fetched by fetch.sh at a
// pinned commit). Reads from stdin: n, then an n x n matrix row by row, then an n-vector b.
// Prints: the solution of A x = b by partial-pivot LU, the determinant, the relative residual,
// the least-squares solution by Householder QR, and whether A is symmetric positive definite
// (by Cholesky). Exit status: 0 solved, 1 bad input, 2 singular or not finite.
#include <cmath>
#include <cstdio>
#include <Eigen/Dense>

using Eigen::MatrixXd;
using Eigen::VectorXd;

static bool readInput( MatrixXd& a, VectorXd& b )
{
    int n = 0;
    if( scanf( "%d", &n ) != 1 || n < 1 || n > 64 )
        return false;
    a.resize( n, n );
    b.resize( n );
    for( int i = 0; i < n; i++ )
        for( int j = 0; j < n; j++ )
            if( scanf( "%lf", &a( i, j ) ) != 1 )
                return false;
    for( int i = 0; i < n; i++ )
        if( scanf( "%lf", &b( i ) ) != 1 )
            return false;
    return true;
}

static void printVec( const char* label, const VectorXd& v )
{
    printf( "%s", label );
    for( Eigen::Index i = 0; i < v.size(); i++ )
        printf( " %.6g", v( i ) );
    printf( "\n" );
}

int main()
{
    MatrixXd a;
    VectorXd b;
    if( !readInput( a, b ) )
    {
        fprintf( stderr, "bad input\n" );
        return 1;
    }
    Eigen::PartialPivLU<MatrixXd> lu( a );
    double det = lu.determinant();
    printf( "det %.6g\n", det );
    if( det == 0.0 || !std::isfinite( det ) )
    {
        fprintf( stderr, "singular\n" );
        return 2;
    }
    VectorXd x = lu.solve( b );
    printVec( "x", x );
    double rel = ( a * x - b ).norm() / b.norm();
    printf( "residual %.3g\n", rel );
    VectorXd xq = a.householderQr().solve( b );
    printVec( "qr", xq );
    bool sym = a.isApprox( a.transpose() );
    Eigen::LLT<MatrixXd> llt( a );
    printf( "spd %d\n", ( sym && llt.info() == Eigen::Success ) ? 1 : 0 );
    return 0;
}

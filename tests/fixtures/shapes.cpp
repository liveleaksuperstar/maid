#include <cstdio>
struct Shape { virtual double area() const = 0; virtual const char *name() const = 0; virtual ~Shape() {} };
struct Sq : Shape { double s; Sq(double s) : s(s) {} double area() const override { return s * s; } const char *name() const override { return "square"; } };
struct Ci : Shape { double r; Ci(double r) : r(r) {} double area() const override { return 3.14159 * r * r; } const char *name() const override { return "circle"; } };
__attribute__((noinline)) void show(const Shape &x) { std::printf("%s %f\n", x.name(), x.area()); }
int main(int argc, char **) { Sq a(argc); Ci b(2); show(a); show(b); return 0; }

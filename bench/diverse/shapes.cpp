// Diverse bench 7 (C++, -O1, no STL containers): shapes behind a virtual interface, kept in a
// hand-rolled growing array. Held out: never used in tests/ or to write a rule, a note or a prompt.
#include <cstdio>
#include <cstdlib>
#include <cstring>

struct Shape {
    virtual ~Shape() {}
    virtual double area() const = 0;
    virtual const char *name() const = 0;
    virtual bool scale(double k) = 0;          // false when the result would be degenerate
    int id = 0;
};

struct Rect : Shape {
    double w, h;
    Rect(double w_, double h_) : w(w_), h(h_) {}
    double area() const override { return w * h; }
    const char *name() const override { return w == h ? "square" : "rect"; }
    bool scale(double k) override { if (k <= 0) return false; w *= k; h *= k; return true; }
};

struct Circle : Shape {
    double r;
    explicit Circle(double r_) : r(r_) {}
    double area() const override { return 3.14159265358979 * r * r; }
    const char *name() const override { return "circle"; }
    bool scale(double k) override { if (k <= 0) return false; r *= k; return true; }
};

struct Tri : Shape {
    double a, b, c;
    Tri(double a_, double b_, double c_) : a(a_), b(b_), c(c_) {}
    double area() const override {                // Heron, without sqrt from libm: Newton steps
        double s = (a + b + c) / 2, q = s * (s - a) * (s - b) * (s - c);
        if (q <= 0) return 0;
        double x = q;
        for (int i = 0; i < 40; i++) x = (x + q / x) / 2;
        return x;
    }
    const char *name() const override { return "triangle"; }
    bool scale(double k) override { if (k <= 0) return false; a *= k; b *= k; c *= k; return true; }
};

class Bag {
    Shape **items = nullptr;
    int n = 0, cap = 0, next_id = 1;
public:
    ~Bag() { for (int i = 0; i < n; i++) delete items[i]; free(items); }
    __attribute__((noinline)) int add(Shape *s) {
        if (n == cap) {
            cap = cap ? cap * 2 : 4;
            items = static_cast<Shape **>(realloc(items, sizeof(Shape *) * cap));
            if (!items) abort();
        }
        s->id = next_id++;
        items[n++] = s;
        return s->id;
    }
    __attribute__((noinline)) bool drop(int id) {          // keeps order
        for (int i = 0; i < n; i++)
            if (items[i]->id == id) {
                delete items[i];
                memmove(items + i, items + i + 1, sizeof(Shape *) * (n - i - 1));
                n--;
                return true;
            }
        return false;
    }
    __attribute__((noinline)) double total() const {
        double t = 0;
        for (int i = 0; i < n; i++) t += items[i]->area();
        return t;
    }
    __attribute__((noinline)) const Shape *largest() const {
        const Shape *best = nullptr;
        for (int i = 0; i < n; i++)
            if (!best || items[i]->area() > best->area()) best = items[i];
        return best;
    }
    __attribute__((noinline)) int scale_all(double k) {    // how many refused
        int refused = 0;
        for (int i = 0; i < n; i++) refused += !items[i]->scale(k);
        return refused;
    }
};

int main(int argc, char **argv) {
    double k = argc > 1 ? atof(argv[1]) : 2.0;
    Bag bag;
    bag.add(new Rect(3, 4));
    int c = bag.add(new Circle(1));
    bag.add(new Tri(3, 4, 5));
    bag.add(new Rect(2, 2));
    bag.add(new Circle(0.5));
    printf("total=%.3f\n", bag.total());
    bag.drop(c);
    int refused = bag.scale_all(k);
    const Shape *big = bag.largest();
    printf("after: total=%.3f refused=%d largest=#%d %s\n", bag.total(), refused, big ? big->id : 0, big ? big->name() : "-");
    return refused ? 1 : 0;
}

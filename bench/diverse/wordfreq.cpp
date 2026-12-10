// Diverse bench 8 (C++, -O2, STL and exceptions): word counts from stdin, top N, with options.
// Held out: never used in tests/ or to write a rule, a note or a prompt.
#include <algorithm>
#include <cstdio>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

struct Options { int top = 5; size_t min_len = 1; bool fold = true; };

__attribute__((noinline)) static Options parse(int argc, char **argv) {
    Options o;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "-c") o.fold = false;
        else if (a.rfind("-n", 0) == 0) o.top = std::stoi(a.substr(2));         // throws on "-nx"
        else if (a.rfind("-m", 0) == 0) o.min_len = (size_t)std::stoul(a.substr(2));
        else throw std::invalid_argument("unknown option " + a);
    }
    if (o.top < 1 || o.top > 1000) throw std::out_of_range("top must be 1..1000");
    return o;
}

__attribute__((noinline)) static bool next_word(FILE *f, bool fold, std::string &w) {
    w.clear();
    int c;
    while ((c = fgetc(f)) != EOF) {
        bool letter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '\'';
        if (!letter) { if (!w.empty()) return true; continue; }
        if (fold && c >= 'A' && c <= 'Z') c += 32;
        w.push_back((char)c);
    }
    return !w.empty();
}

__attribute__((noinline)) static std::vector<std::pair<std::string, int>> top_of(const std::map<std::string, int> &m, int n) {
    std::vector<std::pair<std::string, int>> v(m.begin(), m.end());
    std::sort(v.begin(), v.end(), [](const auto &a, const auto &b) {
        return a.second != b.second ? a.second > b.second : a.first < b.first;   // count down, then a-z
    });
    if ((int)v.size() > n) v.resize(n);
    return v;
}

int main(int argc, char **argv) {
    Options o;
    try {
        o = parse(argc, argv);
    } catch (const std::exception &e) {
        fprintf(stderr, "wordfreq: %s\nusage: wordfreq [-c] [-nN] [-mLEN] < text\n", e.what());
        return 2;
    }
    std::map<std::string, int> counts;
    std::string w;
    long total = 0, skipped = 0;
    while (next_word(stdin, o.fold, w)) {
        if (w.size() < o.min_len) { skipped++; continue; }
        counts[w]++;
        total++;
    }
    for (const auto &p : top_of(counts, o.top)) printf("%6d %s\n", p.second, p.first.c_str());
    printf("words=%ld distinct=%zu skipped=%ld\n", total, counts.size(), skipped);
    return total ? 0 : 1;
}

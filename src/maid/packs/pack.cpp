// maid's C++ library pack driver (kbpack.py): touches much of libstdc++ (and, linked statically,
// glibc) so its code is in the build. Only the library's functions go into the knowledge base.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

static int maidpack_work(int argc, char **argv) {
    std::vector<std::string> v(argv, argv + argc);
    std::map<std::string, int> m;
    std::unordered_map<std::string, double> u;
    for (auto &s : v) { m[s] += (int)s.size(); u.emplace(s, std::stod("1" + s.substr(0, 0))); }
    std::sort(v.begin(), v.end());
    std::ostringstream os;
    for (auto &kv : m) os << kv.first << '=' << std::hex << kv.second << '\n';
    std::ifstream in(argc > 1 ? argv[1] : "/nonexistent");
    std::string line, all;
    while (std::getline(in, line)) all += line;
    auto sp = std::make_shared<std::vector<int>>(10, 1);
    std::unique_ptr<int[]> up(new int[4]());
    std::mutex mu;
    int total = 0;
    std::thread t([&] { std::lock_guard<std::mutex> g(mu); total += (int)sp->size(); });
    t.join();
    std::function<int(int)> f = [&](int x) { return x + up[0]; };
    try {
        if (argc > 100) throw std::runtime_error("too many");
        total += f(std::stoi(argc > 2 ? argv[2] : "7"));
    } catch (const std::exception &e) {
        std::cerr << e.what() << std::endl;
    }
    auto now = std::chrono::steady_clock::now().time_since_epoch().count();
    std::cout << os.str() << all.size() << ' ' << total << ' ' << (now > 0) << std::endl;
    std::printf("%d %s\n", (int)u.size(), v.empty() ? "" : v[0].c_str());
    return total;
}

int main(int argc, char **argv) { return maidpack_work(argc, argv) > 1000; }

// xq: XPath queries over XML from stdin, on the pugixml library (the real code under test; this
// driver is the only part written for maid's bench).
//   xq EXPR        prints each match: an element as its path and text, an attribute as name=value,
//                  a string/number/boolean result as its value
//   xq -c EXPR     prints the number of matches
//   xq -p          prints the document re-indented
// Exit 0 with matches, 1 with none, 2 on a bad expression or usage, 3 on malformed XML (offset and
// reason printed).
#include <cstdio>
#include <cstring>
#include <iostream>
#include <iterator>
#include <string>
#include "pugixml.hpp"

static std::string path_of(pugi::xml_node n) {
    std::string p;
    for (; n && n.type() == pugi::node_element; n = n.parent()) p = "/" + std::string(n.name()) + p;
    return p;
}

int main(int argc, char **argv) {
    bool count = false, pretty = false;
    int i = 1;
    for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
        if (!std::strcmp(argv[i], "-c")) count = true;
        else if (!std::strcmp(argv[i], "-p")) pretty = true;
        else { std::fputs("usage: xq [-c] EXPR | xq -p\n", stderr); return 2; }
    }
    if (pretty ? i != argc : i != argc - 1) { std::fputs("usage: xq [-c] EXPR | xq -p\n", stderr); return 2; }
    std::string text((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
    pugi::xml_document doc;
    pugi::xml_parse_result r = doc.load_buffer(text.data(), text.size());
    if (!r) { std::printf("bad xml at %ld: %s\n", (long)r.offset, r.description()); return 3; }
    if (pretty) { doc.save(std::cout, "  "); return 0; }
    pugi::xpath_query q(argv[i]);
    if (!q) { std::printf("bad xpath at %ld: %s\n", (long)q.result().offset, q.result().description()); return 2; }
    if (q.return_type() != pugi::xpath_type_node_set) {
        if (q.return_type() == pugi::xpath_type_number) std::printf("%g\n", q.evaluate_number(doc));
        else if (q.return_type() == pugi::xpath_type_boolean) std::puts(q.evaluate_boolean(doc) ? "true" : "false");
        else std::puts(q.evaluate_string(doc).c_str());
        return 0;
    }
    pugi::xpath_node_set s = q.evaluate_node_set(doc);
    if (count) { std::printf("%zu\n", s.size()); return s.empty() ? 1 : 0; }
    for (auto &x : s) {
        if (x.attribute()) std::printf("%s=%s\n", x.attribute().name(), x.attribute().value());
        else if (x.node().type() == pugi::node_element) std::printf("%s %s\n", path_of(x.node()).c_str(), x.node().text().get());
        else std::printf("%s\n", x.node().value());
    }
    return s.empty() ? 1 : 0;
}

// maze: shortest path through a grid maze read from stdin.
// The grid uses '#' for walls, '.' or ' ' for open cells, one 'S' and one 'E'. Moves are up, down,
// left, right; with -d also the four diagonals (a diagonal may not cut between two walls).
// Prints the step count and the grid with the path marked by '*', or "no path" (exit 1).
// Exit 2 on a malformed grid (missing or repeated S/E, a line wider than 200, more than 200 lines).
#include <cstdio>
#include <cstring>
#include <deque>
#include <string>
#include <vector>

class Grid {
public:
    std::vector<std::string> rows;
    int sr = -1, sc = -1, er = -1, ec = -1;

    // @fn Grid::load | in: stdin (grid lines) | out: empty string if the grid is well-formed, else the reason | fx: fills rows, records S and E positions
    std::string load() {
        char line[256];
        while (std::fgets(line, sizeof line, stdin)) {
            line[std::strcspn(line, "\r\n")] = 0;
            if (std::strlen(line) > 200) return "line too wide";
            if (rows.size() == 200) return "too many lines";
            for (int c = 0; line[c]; c++) {
                if (line[c] == 'S') { if (sr >= 0) return "two starts"; sr = (int)rows.size(); sc = c; }
                if (line[c] == 'E') { if (er >= 0) return "two ends"; er = (int)rows.size(); ec = c; }
            }
            rows.push_back(line);
        }
        if (sr < 0) return "no start";
        if (er < 0) return "no end";
        return "";
    }
    // @fn Grid::open | in: r, c | out: true if (r, c) is inside the grid and not a wall (cells past a short row's end are walls) | fx: none
    bool open(int r, int c) const {
        return r >= 0 && r < (int)rows.size() && c >= 0 && c < (int)rows[r].size() && rows[r][c] != '#';
    }
};

// @fn solve | in: g (grid) ; diag (allow diagonal moves) | out: number of steps from S to E, or -1 | fx: marks the cells of one shortest path with '*' in g.rows (not S or E); breadth-first, neighbours tried in a fixed order
static int solve(Grid &g, bool diag) {
    static const int dr[] = {-1, 1, 0, 0, -1, -1, 1, 1}, dc[] = {0, 0, -1, 1, -1, 1, -1, 1};
    int H = (int)g.rows.size(), W = 201, nd = diag ? 8 : 4;
    std::vector<int> prev(H * W, -2);
    std::deque<int> q;
    prev[g.sr * W + g.sc] = -1;
    q.push_back(g.sr * W + g.sc);
    while (!q.empty()) {
        int cur = q.front(); q.pop_front();
        int r = cur / W, c = cur % W;
        if (r == g.er && c == g.ec) break;
        for (int k = 0; k < nd; k++) {
            int nr = r + dr[k], nc = c + dc[k];
            if (!g.open(nr, nc) || prev[nr * W + nc] != -2) continue;
            if (k >= 4 && !g.open(r, nc) && !g.open(nr, c)) continue;
            prev[nr * W + nc] = cur;
            q.push_back(nr * W + nc);
        }
    }
    int at = g.er * W + g.ec;
    if (prev[at] == -2) return -1;
    int steps = 0;
    for (at = prev[at]; at >= 0 && prev[at] >= 0; at = prev[at], steps++) g.rows[at / W][at % W] = '*';
    return steps + 1;
}

// @fn main | in: argv (-d) ; stdin (grid) | out: exit 0, 1 if no path, 2 on a malformed grid or bad usage | fx: prints "steps N" and the marked grid, or "no path", or "bad grid: <reason>"
int main(int argc, char **argv) {
    bool diag = false;
    for (int i = 1; i < argc; i++) {
        if (!std::strcmp(argv[i], "-d")) diag = true;
        else { std::fputs("usage: maze [-d]\n", stderr); return 2; }
    }
    Grid g;
    std::string why = g.load();
    if (!why.empty()) { std::printf("bad grid: %s\n", why.c_str()); return 2; }
    int n = solve(g, diag);
    if (n < 0) { std::puts("no path"); return 1; }
    std::printf("steps %d\n", n);
    for (auto &r : g.rows) std::puts(r.c_str());
    return 0;
}

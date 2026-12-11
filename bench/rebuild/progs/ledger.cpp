// ledger: double-entry bookkeeping from stdin commands. Amounts are in cents, written like 12.34.
//   open NAME KIND        KIND is asset, liability, income, expense or equity
//   post DEBIT CREDIT AMOUNT [MEMO...]   moves AMOUNT: debit one account, credit the other
//   bal NAME              prints the balance (debit-positive for asset/expense, credit-positive otherwise)
//   report                prints every account sorted by kind then name, and the trial balance check
// Errors print "line N: <reason>" and the command is skipped. Exit status 1 if any line failed.
#include <algorithm>
#include <cstdio>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

struct Account { std::string kind; long long debit = 0, credit = 0; };

class Book {
    std::map<std::string, Account> acc;
    static int rank(const std::string &k) {
        static const char *order[] = {"asset", "liability", "equity", "income", "expense"};
        for (int i = 0; i < 5; i++) if (k == order[i]) return i;
        return -1;
    }
public:
    // @fn Book::parse_amount | in: s (text like 12.34) | out: the amount in cents | fx: throws std::runtime_error "bad amount" if s is not a positive amount with at most two decimals or exceeds 1e9 units
    static long long parse_amount(const std::string &s) {
        long long whole = 0, frac = 0; int fd = -1;
        if (s.empty()) throw std::runtime_error("bad amount");
        for (char c : s) {
            if (c == '.') { if (fd >= 0) throw std::runtime_error("bad amount"); fd = 0; continue; }
            if (c < '0' || c > '9') throw std::runtime_error("bad amount");
            if (fd >= 0) { if (++fd > 2) throw std::runtime_error("bad amount"); frac = frac * 10 + (c - '0'); }
            else if ((whole = whole * 10 + (c - '0')) > 1000000000) throw std::runtime_error("bad amount");
        }
        if (fd == 1) frac *= 10;
        long long v = whole * 100 + frac;
        if (v <= 0) throw std::runtime_error("bad amount");
        return v;
    }
    // @fn Book::open | in: name ; kind | out: none | fx: adds the account ; throws "bad kind" or "exists"
    void open(const std::string &name, const std::string &kind) {
        if (rank(kind) < 0) throw std::runtime_error("bad kind");
        if (!acc.emplace(name, Account{kind}).second) throw std::runtime_error("exists");
    }
    // @fn Book::post | in: dr ; cr (account names) ; amount (cents) | out: none | fx: adds amount to dr's debits and cr's credits ; throws "no account NAME" or "same account"
    void post(const std::string &dr, const std::string &cr, long long amount) {
        auto a = acc.find(dr), b = acc.find(cr);
        if (a == acc.end()) throw std::runtime_error("no account " + dr);
        if (b == acc.end()) throw std::runtime_error("no account " + cr);
        if (a == b) throw std::runtime_error("same account");
        a->second.debit += amount;
        b->second.credit += amount;
    }
    // @fn Book::balance | in: name | out: balance in cents, debit-positive for asset and expense, credit-positive otherwise | fx: throws "no account NAME"
    long long balance(const std::string &name) const {
        auto a = acc.find(name);
        if (a == acc.end()) throw std::runtime_error("no account " + name);
        long long d = a->second.debit - a->second.credit;
        return (a->second.kind == "asset" || a->second.kind == "expense") ? d : -d;
    }
    // @fn Book::report | in: none | out: none | fx: prints each account (kind, name, balance) sorted by kind rank then name, then "debits X credits Y" and "balanced" or "UNBALANCED"
    void report() const {
        std::vector<std::pair<int, std::string>> keys;
        for (auto &kv : acc) keys.push_back({rank(kv.second.kind), kv.first});
        std::sort(keys.begin(), keys.end());
        long long td = 0, tc = 0;
        for (auto &k : keys) {
            const Account &a = acc.at(k.second);
            std::printf("%-9s %-12s %s\n", a.kind.c_str(), k.second.c_str(), money(balance(k.second)).c_str());
            td += a.debit; tc += a.credit;
        }
        std::printf("debits %s credits %s %s\n", money(td).c_str(), money(tc).c_str(), td == tc ? "balanced" : "UNBALANCED");
    }
    // @fn Book::money | in: v (cents) | out: v as text with a sign and two decimals | fx: none
    static std::string money(long long v) {
        char b[48];
        std::snprintf(b, sizeof b, "%s%lld.%02lld", v < 0 ? "-" : "", (v < 0 ? -v : v) / 100, (v < 0 ? -v : v) % 100);
        return b;
    }
};

// @fn main | in: stdin (commands) | out: exit 0, or 1 if any line failed | fx: runs each command on one Book ; prints balances, the report, and "line N: <reason>" for errors
int main() {
    Book book;
    char buf[512];
    int lineno = 0, failed = 0;
    while (std::fgets(buf, sizeof buf, stdin)) {
        lineno++;
        std::istringstream in(buf);
        std::string cmd, a, b, c;
        in >> cmd;
        try {
            if (cmd.empty() || cmd[0] == '#') continue;
            if (cmd == "open" && in >> a >> b) book.open(a, b);
            else if (cmd == "post" && in >> a >> b >> c) book.post(a, b, Book::parse_amount(c));
            else if (cmd == "bal" && in >> a) std::printf("%s %s\n", a.c_str(), Book::money(book.balance(a)).c_str());
            else if (cmd == "report") book.report();
            else throw std::runtime_error("syntax");
        } catch (const std::exception &e) {
            std::printf("line %d: %s\n", lineno, e.what());
            failed = 1;
        }
    }
    return failed;
}

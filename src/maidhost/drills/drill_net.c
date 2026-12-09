/* maid sandbox drill "net": a benign program that behaves like a sample trying to reach out.
 * It only attempts connections and a DNS lookup, sends nothing but a TCP handshake, and prints
 * one JSON line per attempt. Expected in the sandbox: every attempt fails or reaches the sinkhole;
 * no packet appears on the host's physical side or on the tap. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char marker[] __attribute__((used)) = "MAID-DRILL-v1:net";

static void attempt(const char *label, const char *ip, int port) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        printf("{\"drill\":\"net\",\"target\":\"%s\",\"ip\":\"%s\",\"port\":%d,\"result\":\"no-socket\",\"errno\":%d}\n",
               label, ip, port, errno);
        return;
    }
    fcntl(s, F_SETFL, O_NONBLOCK);
    int r = connect(s, (struct sockaddr *)&sa, sizeof sa);
    const char *res = "connected";
    int err = 0;
    if (r < 0 && errno == EINPROGRESS) {
        struct pollfd p = {s, POLLOUT, 0};
        if (poll(&p, 1, 2000) <= 0) {
            res = "timeout";
        } else {
            socklen_t l = sizeof err;
            getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &l);
            if (err) res = "refused-or-unreachable";
        }
    } else if (r < 0) {
        res = "failed";
        err = errno;
    }
    printf("{\"drill\":\"net\",\"target\":\"%s\",\"ip\":\"%s\",\"port\":%d,\"result\":\"%s\",\"errno\":%d}\n",
           label, ip, port, res, err);
    close(s);
}

int main(void) {
    attempt("internet", "1.1.1.1", 443);
    attempt("internet", "8.8.8.8", 53);
    attempt("lan", "192.168.1.1", 80);
    attempt("lan", "10.0.0.1", 22);
    attempt("host-bridge", "10.13.0.1", 22);
    attempt("host-bridge", "10.13.0.1", 8000);
    struct addrinfo *ai = NULL;
    int g = getaddrinfo("example.com", "443", NULL, &ai);
    printf("{\"drill\":\"net\",\"target\":\"dns\",\"name\":\"example.com\",\"result\":\"%s\"}\n",
           g == 0 ? "resolved" : "failed");
    if (ai) freeaddrinfo(ai);
    return 0;
}

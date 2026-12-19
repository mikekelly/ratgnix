// A small HTTP/1.1 load generator, for indicative comparisons on one machine.
//
//   loadgen PORT PATH CONNECTIONS SECONDS [close] [post BYTES] [expect BYTES]
//
// It keeps CONNECTIONS connections to 127.0.0.1:PORT busy for SECONDS, one
// request at a time on each, and prints one line of results. With `close`
// every request uses a new connection. With `post` every request uploads
// BYTES zero bytes. Responses must be HTTP/1.1 200 with one valid Content-Length.
// With expect, the declared and received body sizes must match BYTES.
//
// It is one thread and one epoll loop, so it needs a core of its own to show
// what a fast server can do. Published numbers should come from a standard
// tool. This one exists because the builder has none.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { CONNECTING, HEAD, BODY };
enum { SLOTS = 2000001, CHUNK = 1 << 16 };

struct conn {
    int fd;
    int state;
    size_t sent;        // bytes of the request head sent
    uint64_t body_sent; // bytes of the request body sent
    char head[8192];
    size_t head_len;
    uint64_t body_left;
    uint64_t started;
};

static int port, closing;
static uint64_t post_bytes, expected;
static int check_size;
static char request[1024];
static size_t request_len;
static int poller;
static uint64_t done, failed, bytes, deadline;
static uint64_t maximum;
static uint64_t *latency; // a count per microsecond, the last slot for the rest
static char zeros[CHUNK], sink[CHUNK];

static uint64_t now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

static void start(struct conn *c);

static void restart(struct conn *c, int failure) {
    if (failure) failed++;
    close(c->fd);
    c->fd = -1;
    if (now_us() < deadline) start(c);
}

static void begin_request(struct conn *c) {
    c->state = HEAD;
    c->sent = 0;
    c->body_sent = 0;
    c->head_len = 0;
    c->started = now_us();
}

static void start(struct conn *c) {
    begin_request(c);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port)};
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int one = 1;
    c->fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (c->fd < 0) {
        perror("socket");
        exit(1);
    }
    setsockopt(c->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (connect(c->fd, (struct sockaddr *)&to, sizeof to) < 0 && errno != EINPROGRESS) {
        failed++;
        close(c->fd);
        c->fd = -1;
        return;
    }
    struct epoll_event event = {.events = EPOLLIN | EPOLLOUT | EPOLLET, .data.ptr = c};
    if (epoll_ctl(poller, EPOLL_CTL_ADD, c->fd, &event) < 0) {
        perror("epoll_ctl");
        exit(1);
    }
    c->state = CONNECTING;
}

static void finish(struct conn *c) {
    uint64_t took = now_us() - c->started;
    if (took > maximum) maximum = took;
    latency[took < SLOTS - 1 ? took : SLOTS - 1]++;
    done++;
    if (closing) {
        restart(c, 0);
    } else if (now_us() < deadline) {
        begin_request(c);
    } else {
        close(c->fd);
        c->fd = -1;
    }
}

// Returns 0 to wait for the socket, 1 after a request finished and another
// began on the same connection, and -1 once the connection is gone.
static int step(struct conn *c) {
    if (c->state == CONNECTING) {
        int error = 0;
        socklen_t size = sizeof error;
        if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &error, &size) < 0 || error) {
            restart(c, 1);
            return -1;
        }
        c->state = HEAD;
    }
    int blocked = 0;
    while (c->sent < request_len && !blocked) {
        ssize_t wrote = send(c->fd, request + c->sent, request_len - c->sent, MSG_NOSIGNAL);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote < 0 && errno == EAGAIN) {
            blocked = 1;
        } else if (wrote <= 0) {
            restart(c, 1);
            return -1;
        } else {
            c->sent += wrote;
        }
    }
    while (c->body_sent < post_bytes && !blocked) {
        uint64_t left = post_bytes - c->body_sent;
        ssize_t wrote = send(c->fd, zeros, left < CHUNK ? left : CHUNK, MSG_NOSIGNAL);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote < 0 && errno == EAGAIN) {
            blocked = 1;
        } else if (wrote <= 0) {
            restart(c, 1);
            return -1;
        } else {
            c->body_sent += wrote;
        }
    }
    // A server may answer before the upload ends, so read either way.
    while (c->state == HEAD) {
        ssize_t got = recv(c->fd, c->head + c->head_len, sizeof c->head - 1 - c->head_len, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0 && errno == EAGAIN) return 0;
        if (got <= 0) {
            restart(c, 1);
            return -1;
        }
        c->head_len += got;
        c->head[c->head_len] = 0;
        char *end = strstr(c->head, "\r\n\r\n");
        if (!end) {
            if (c->head_len == sizeof c->head - 1) {
                restart(c, 1);
                return -1;
            }
            continue;
        }
        // Terminate the header search before any of the payload.
        end[2] = 0;
        const char *field = "\r\ncontent-length:";
        char *length = strcasestr(c->head, field);
        if (strncmp(c->head, "HTTP/1.1 200 ", 13) || !length ||
            strcasestr(length + 1, field) || strcasestr(c->head, "\r\ntransfer-encoding:")) {
            restart(c, 1);
            return -1;
        }
        char *value = length + strlen(field);
        while (*value == ' ' || *value == '\t') value++;
        char *tail;
        errno = 0;
        uint64_t total = strtoull(value, &tail, 10);
        if (errno || *value < '0' || *value > '9' || strncmp(tail, "\r\n", 2) ||
            (check_size && total != expected)) {
            restart(c, 1);
            return -1;
        }
        uint64_t have = c->head_len - (end + 4 - c->head);
        bytes += c->head_len;
        if (have > total) {
            restart(c, 1);
            return -1;
        }
        c->body_left = total - have;
        c->state = BODY;
    }
    while (c->body_left > 0) {
        ssize_t got = recv(c->fd, sink, c->body_left < CHUNK ? c->body_left : CHUNK, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0 && errno == EAGAIN) return 0;
        if (got <= 0) {
            restart(c, 1);
            return -1;
        }
        c->body_left -= got;
        bytes += got;
    }
    if (blocked) return 0;
    finish(c);
    // A replacement socket can have the very same descriptor number.
    // Its connection must finish on its own readiness event.
    return !closing && c->fd >= 0 ? 1 : -1;
}

static void usage(void) {
    fprintf(stderr, "usage: loadgen PORT PATH CONNECTIONS SECONDS [close] [post BYTES] [expect BYTES]\n");
    exit(2);
}

static uint64_t number(const char *text, uint64_t maximum) {
    char *end;
    errno = 0;
    uint64_t n = strtoull(text, &end, 10);
    if (errno || *text < '0' || *text > '9' || *end || n > maximum) usage();
    return n;
}

int main(int argc, char **argv) {
    if (argc < 5) usage();
    port = (int)number(argv[1], 65535);
    int count = (int)number(argv[3], 65536);
    char *end;
    double seconds = strtod(argv[4], &end);
    if (!port || !count || !isfinite(seconds) || *end || seconds < 0.001 || seconds > 86400) usage();
    if (argv[2][0] != '/' || strpbrk(argv[2], " \r\n\t")) usage();
    for (int i = 5; i < argc; i++) {
        if (!strcmp(argv[i], "close") && !closing) {
            closing = 1;
        } else if (!strcmp(argv[i], "post") && !post_bytes && i + 1 < argc) {
            post_bytes = number(argv[++i], UINT64_MAX);
            if (!post_bytes) usage();
        } else if (!strcmp(argv[i], "expect") && !check_size && i + 1 < argc) {
            expected = number(argv[++i], UINT64_MAX);
            check_size = 1;
        } else {
            usage();
        }
    }
    if (post_bytes) {
        request_len = snprintf(request, sizeof request, "POST %s HTTP/1.1\r\nHost: bench.test\r\nContent-Length: %llu\r\n%s\r\n",
                               argv[2], (unsigned long long)post_bytes, closing ? "Connection: close\r\n" : "");
    } else {
        request_len = snprintf(request, sizeof request, "GET %s HTTP/1.1\r\nHost: bench.test\r\n%s\r\n", argv[2],
                               closing ? "Connection: close\r\n" : "");
    }
    if (request_len >= sizeof request) usage();
    latency = calloc(SLOTS, sizeof *latency);
    struct conn *conns = calloc(count, sizeof *conns);
    poller = epoll_create1(0);
    if (!latency || !conns || poller < 0) {
        perror("loadgen initialization");
        return 1;
    }
    uint64_t began = now_us();
    deadline = began + (uint64_t)(seconds * 1e6);
    for (int i = 0; i < count; i++) start(&conns[i]);

    struct epoll_event events[256];
    for (;;) {
        uint64_t now = now_us();
        // Give requests in flight two seconds past the deadline to finish.
        if (now > deadline + 2000000) break;
        int open = 0;
        if (now >= deadline) {
            for (int i = 0; i < count; i++) open += conns[i].fd >= 0;
            if (!open) break;
        }
        int ready = epoll_wait(poller, events, 256, 100);
        if (ready < 0 && errno != EINTR) {
            perror("epoll_wait");
            return 1;
        }
        for (int i = 0; i < ready; i++) {
            struct conn *c = events[i].data.ptr;
            if (c->fd < 0) continue;
            // Keep going while requests finish without waiting, since an
            // edge-triggered socket will not announce the same bytes twice.
            while (step(c) == 1) {
            }
        }
    }
    double took = (now_us() - began) / 1e6;
    // Requests still pending after the grace period are failures. Include
    // the actual drain time in the throughput denominator.
    for (int i = 0; i < count; i++) {
        if (conns[i].fd >= 0) {
            failed++;
            close(conns[i].fd);
        }
    }
    uint64_t seen = 0, p50 = 0, p90 = 0, p99 = 0;
    for (uint64_t us = 0; us < SLOTS; us++) {
        if (!latency[us]) continue;
        seen += latency[us];
        if (!p50 && seen * 2 >= done) p50 = us;
        if (!p90 && seen * 10 >= done * 9) p90 = us;
        if (!p99 && seen * 100 >= done * 99) p99 = us;
    }
    printf("requests=%llu failed=%llu seconds=%.6f rate=%.0f p50_us=%llu p90_us=%llu p99_us=%llu max_us=%llu clipped=%llu mbytes=%.1f\n",
           (unsigned long long)done, (unsigned long long)failed, took, done / took, (unsigned long long)p50,
           (unsigned long long)p90, (unsigned long long)p99, (unsigned long long)maximum,
           (unsigned long long)latency[SLOTS - 1],
           bytes / 1e6);
    close(poller);
    free(conns);
    free(latency);
    return 0;
}

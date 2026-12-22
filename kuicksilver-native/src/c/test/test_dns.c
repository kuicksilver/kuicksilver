/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* ksl_dns_query: arguments checked before any lookup, answers bounded by cap, and on Linux a real exchange with a DNS server
 * on 127.0.0.1 that this test runs. KSL_LIVE_DNS=1 also asks the system's resolver for cloudflare.com's HTTPS records. */
#define _GNU_SOURCE 1 /* clock_gettime under -std=c11 on glibc */
#include "test_common.h"

#if (defined(__linux__) && !defined(__ANDROID__)) || defined(__APPLE__)
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <poll.h>

/* a response to `a.example HTTPS IN` with one record `1 . alpn=h3`; its ID is copied from the query */
static const uint8_t CANNED[] = {0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01,
                                 'a',  0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',  0x00, 0x00, 0x41, 0x00,
                                 0x01, 0xc0, 0x0c, 0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0a,
                                 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x03, 0x02, 'h',  '3'};

/* ---------- the query over TCP (a truncated answer on Linux), with servers on 127.0.0.1 ---------- */
int ksl_dns_tcp_query_for_test(const uint16_t *ports, int count, const uint8_t *query, size_t query_len, int timeout_ms,
                               uint8_t *buf, size_t *len); /* ksl_dns.c, KSL_TEST only */

enum {
    TCP_ANSWER,
    TCP_PIECES,    /* the answer byte by byte */
    TCP_SILENT,    /* the query is taken, nothing comes back, the connection stays */
    TCP_DRIP,      /* a length of 65535, then a byte every few ms for as long as the connection stays */
    TCP_CUT,       /* the length, half of the message, a close */
    TCP_NOTHING,   /* a close at once */
    TCP_OTHER_ID,  /* the answer to another query */
    TCP_NO_ANSWER, /* a query back (QR clear) */
    TCP_SHORT,     /* a message shorter than its header */
    TCP_SERVFAIL,
    TCP_NXDOMAIN,
    TCP_NODATA,
    TCP_LARGEST /* 65535 bytes */
};
typedef struct {
    int fd, mode;
    int release
        [2];     /* closed by the test once the query has returned: until then a silent server holds its connection */
    int gave_up; /* the server let go on its own first */
    int asked;   /* connections with a whole query */
    uint16_t port;
    pthread_t t;
} tcp_dns;

/* until the test lets go, the client closes (watch >= 0), or 10 s */
static void tcp_dns_hold(tcp_dns *d, int watch) {
    struct pollfd p[2] = {{d->release[0], POLLIN, 0}, {watch, POLLIN, 0}};
    if (poll(p, watch >= 0 ? 2 : 1, 10000) <= 0)
        d->gave_up = 1;
}
static int read_all(int fd, uint8_t *p, size_t n) {
    for (size_t at = 0; at < n;) {
        ssize_t r = recv(fd, p + at, n - at, 0);
        if (r <= 0)
            return 0;
        at += (size_t)r;
    }
    return 1;
}
static void send_some(int fd, const uint8_t *p, size_t n) {
#ifdef MSG_NOSIGNAL
    (void)!send(fd, p, n, MSG_NOSIGNAL);
#else
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
    (void)!send(fd, p, n, 0);
#endif
}
static void *tcp_dns_run(void *arg) {
    tcp_dns *d = arg;
    struct pollfd p[2] = {{d->fd, POLLIN, 0}, {d->release[0], POLLIN, 0}};
    if (poll(p, 2, 10000) <= 0 || !(p[0].revents & POLLIN))
        return NULL; /* never asked */
    int c = accept(d->fd, NULL, NULL);
    if (c < 0)
        return NULL;
    uint8_t q[2 + 512];
    static uint8_t largest[2 + 65535];
    uint8_t a[2 + sizeof CANNED] = {0, sizeof CANNED};
    if (d->mode != TCP_NOTHING && read_all(c, q, 2) && read_all(c, q + 2, (size_t)q[0] << 8 | q[1])) {
        d->asked++;
        memcpy(a + 2, CANNED, sizeof CANNED);
        memcpy(a + 2, q + 2, 2);
        size_t n = sizeof a;
        switch (d->mode) {
        case TCP_SILENT:
            tcp_dns_hold(d, -1);
            n = 0;
            break;
        case TCP_PIECES:
            for (size_t i = 0; i < n; i++)
                send_some(c, a + i, 1);
            n = 0;
            break;
        case TCP_DRIP: {
            uint8_t l[2] = {0xff, 0xff};
            send_some(c, l, 2);
            struct pollfd r = {d->release[0], POLLIN, 0};
            int i = 0;
            for (; i < 2000 && poll(&r, 1, 5) == 0; i++)
                send_some(c, a + 2, 1);
            d->gave_up = i == 2000;
            n = 0;
            break;
        }
        case TCP_CUT:
            n /= 2;
            break;
        case TCP_OTHER_ID:
            a[3] ^= 1;
            break;
        case TCP_NO_ANSWER:
            a[4] &= 0x7f;
            break;
        case TCP_SHORT:
            a[1] = 11;
            n = 2 + 11;
            break;
        case TCP_SERVFAIL:
            a[5] |= 2;
            break;
        case TCP_NXDOMAIN:
            a[5] |= 3;
            a[9] = 0;
            break;
        case TCP_NODATA:
            a[9] = 0;
            break;
        case TCP_LARGEST:
            memcpy(largest, a, sizeof a);
            largest[0] = largest[1] = 0xff;
            largest[sizeof largest - 1] = 0x5a;
            for (size_t at = 0; at < sizeof largest;) {
                ssize_t w = send(c, largest + at, sizeof largest - at, 0);
                if (w <= 0)
                    break;
                at += (size_t)w;
            }
            n = 0;
            break;
        default:
            break;
        }
        if (n)
            send_some(c, a, n);
    }
    close(c);
    return NULL;
}
/* a listener on 127.0.0.1 at `port` (0: any free one) that serves one connection as `mode` says */
static int tcp_dns_start(tcp_dns *d, int mode, uint16_t port) {
    memset(d, 0, sizeof *d);
    d->mode = mode;
    d->fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof a;
    if (d->fd < 0 || bind(d->fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(d->fd, 4) != 0 ||
        getsockname(d->fd, (struct sockaddr *)&a, &al) != 0 || pipe(d->release) != 0) {
        if (d->fd >= 0)
            close(d->fd);
        return -1;
    }
    d->port = ntohs(a.sin_port);
    if (pthread_create(&d->t, NULL, tcp_dns_run, d) == 0)
        return 0;
    close(d->fd);
    close(d->release[0]);
    close(d->release[1]);
    return -1;
}
static void tcp_dns_stop(tcp_dns *d) {
    close(d->release[1]); /* the server's poll sees the end of the pipe */
    pthread_join(d->t, NULL);
    close(d->release[0]);
    close(d->fd);
}
/* the query CANNED answers, with an ID of its own */
static const uint8_t QUERY_A[] = {0x31, 0x32, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 'a',
                                  0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',  0x00, 0x00, 0x41, 0x00, 0x01};
static uint8_t tcp_buf[65535];

/* the outcome of one query over TCP to servers of these modes (-1: a port that refuses connections), each asked `asked` times */
static int tcp_query(const int *modes, int count, int timeout_ms, size_t *len, int *asked, int *gave_up) {
    tcp_dns d[3];
    uint16_t ports[3];
    int refuses[3] = {-1, -1, -1};
    for (int i = 0; i < count; i++) {
        if (modes[i] < 0) { /* bound and not listening: a connection is refused, and nobody else gets the port */
            struct sockaddr_in a;
            memset(&a, 0, sizeof a);
            a.sin_family = AF_INET;
            a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            socklen_t al = sizeof a;
            refuses[i] = socket(AF_INET, SOCK_STREAM, 0);
            CHECK(bind(refuses[i], (struct sockaddr *)&a, sizeof a) == 0 &&
                      getsockname(refuses[i], (struct sockaddr *)&a, &al) == 0,
                  "a port that refuses");
            ports[i] = ntohs(a.sin_port);
        } else {
            CHECK(tcp_dns_start(&d[i], modes[i], 0) == 0, "a DNS server over TCP");
            ports[i] = d[i].port;
        }
    }
    *len = 0;
    int r = ksl_dns_tcp_query_for_test(ports, count, QUERY_A, sizeof QUERY_A, timeout_ms, tcp_buf, len);
    *gave_up = 0;
    for (int i = 0; i < count; i++) {
        asked[i] = 0;
        if (modes[i] < 0)
            close(refuses[i]);
        else {
            tcp_dns_stop(&d[i]);
            asked[i] = d[i].asked;
            *gave_up |= d[i].gave_up;
        }
    }
    return r;
}
static int is_the_answer(size_t len) {
    return len == sizeof CANNED && tcp_buf[0] == 0x31 && tcp_buf[1] == 0x32 &&
           !memcmp(tcp_buf + 2, CANNED + 2, sizeof CANNED - 2);
}

static void dns_tcp_answers(void) {
    size_t len;
    int asked[3], gave_up;
    for (int mode = TCP_ANSWER; mode <= TCP_PIECES; mode++) {
        CHECK(tcp_query(&mode, 1, 5000, &len, asked, &gave_up) == KSL_OK && is_the_answer(len),
              "dns_tcp_answers: whole, and in pieces");
    }
    int mode = TCP_LARGEST;
    CHECK(tcp_query(&mode, 1, 5000, &len, asked, &gave_up) == KSL_OK && len == 65535 && tcp_buf[65534] == 0x5a,
          "dns_tcp_answers: the largest message");
    mode = TCP_NXDOMAIN;
    CHECK(tcp_query(&mode, 1, 5000, &len, asked, &gave_up) == KSL_DNS_NOT_FOUND && len == 0,
          "dns_tcp_answers: NXDOMAIN");
    mode = TCP_NODATA;
    CHECK(tcp_query(&mode, 1, 5000, &len, asked, &gave_up) == KSL_DNS_NOT_FOUND && len == 0, "dns_tcp_answers: NODATA");
}

/* the bound of the call holds over TCP: it returns while the server still holds the connection, and still sends */
static void negative_dns_tcp_wait_is_bounded(void) {
    size_t len;
    int asked[3], gave_up;
    static const int held[] = {TCP_SILENT, TCP_DRIP};
    for (int i = 0; i < 2; i++) {
        int r = tcp_query(&held[i], 1, 300, &len, asked, &gave_up);
        CHECK(r == KSL_ERROR && len == 0, "negative_dns_tcp_wait_is_bounded: no answer is an error");
        CHECK(asked[0] == 1 && !gave_up, "negative_dns_tcp_wait_is_bounded: the call ends first, not the server");
    }
    /* each server has its share of the time: silent ones before it leave the last its turn */
    static const int last[] = {TCP_SILENT, TCP_DRIP, TCP_ANSWER};
    int r = tcp_query(last, 3, 3000, &len, asked, &gave_up);
    CHECK(r == KSL_OK && is_the_answer(len) && asked[0] == 1 && asked[1] == 1 && asked[2] == 1 && !gave_up,
          "negative_dns_tcp_wait_is_bounded: the next server is still asked");
}

/* what is no answer to the query is not taken for one, alone or before a server that answers */
static void negative_dns_tcp_other_messages(void) {
    static const int bad[] = {-1, TCP_CUT, TCP_NOTHING, TCP_OTHER_ID, TCP_NO_ANSWER, TCP_SHORT, TCP_SERVFAIL};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        size_t len;
        int asked[3], gave_up, two[2] = {bad[i], TCP_ANSWER};
        CHECK(tcp_query(two, 1, 5000, &len, asked, &gave_up) == KSL_ERROR && len == 0,
              "negative_dns_tcp_other_messages: an error alone");
        CHECK(tcp_query(two, 2, 5000, &len, asked, &gave_up) == KSL_OK && is_the_answer(len),
              "negative_dns_tcp_other_messages: the next server answers");
    }
    uint16_t port = 1;
    size_t len = 0;
    uint8_t q[513] = {0};
    CHECK(ksl_dns_tcp_query_for_test(&port, 1, q, 11, 1000, tcp_buf, &len) == KSL_ERROR &&
              ksl_dns_tcp_query_for_test(&port, 1, q, sizeof q, 1000, tcp_buf, &len) == KSL_ERROR &&
              ksl_dns_tcp_query_for_test(&port, 0, QUERY_A, sizeof QUERY_A, 1000, tcp_buf, &len) == KSL_ERROR,
          "negative_dns_tcp_other_messages: no query, one over 512 bytes, no server");
}
#endif

#if defined(__linux__) && !defined(__ANDROID__)
typedef struct {
    int fd;
    int answer; /* 0 silent, 1 the answer, 2 a truncated one with no record, 3 a truncated one with it */
    uint16_t id;
} fake_dns;

static void *fake_dns_run(void *arg) {
    fake_dns *f = arg;
    uint8_t q[512];
    struct sockaddr_in from;
    socklen_t fl = sizeof from;
    struct pollfd p = {f->fd, POLLIN, 0};
    if (poll(&p, 1, 5000) <= 0)
        return NULL;
    ssize_t n = recvfrom(f->fd, q, sizeof q, 0, (struct sockaddr *)&from, &fl);
    if (n < 12 || !f->answer)
        return NULL; /* a silent server: the query times out */
    uint8_t r[sizeof CANNED];
    memcpy(r, CANNED, sizeof r);
    r[0] = q[0];
    r[1] = q[1];
    f->id = (uint16_t)(q[0] << 8 | q[1]);
    if (f->answer >= 2)
        r[2] |= 0x02; /* TC */
    if (f->answer == 2)
        r[7] = 0;
    sendto(f->fd, r, f->answer == 2 ? 27 : sizeof r, 0, (struct sockaddr *)&from, fl);
    return NULL;
}

/* binds the fake server on a free port of 127.0.0.1 and writes its KSL_UDP_ADDR_LEN address */
static int fake_dns_start(fake_dns *f, pthread_t *t, uint8_t addr[KSL_UDP_ADDR_LEN]) {
    f->fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (f->fd < 0)
        return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof a;
    if (bind(f->fd, (struct sockaddr *)&a, sizeof a) != 0 || getsockname(f->fd, (struct sockaddr *)&a, &al) != 0) {
        close(f->fd);
        return -1;
    }
    memset(addr, 0, KSL_UDP_ADDR_LEN);
    addr[0] = 4;
    memcpy(addr + 2, &a.sin_port, 2);
    memcpy(addr + 4, &a.sin_addr, 4);
    return pthread_create(t, NULL, fake_dns_run, f);
}

static void dns_query_fake_server_linux(void) {
    fake_dns f = {-1, 1, 0};
    pthread_t t;
    uint8_t addr[KSL_UDP_ADDR_LEN];
    CHECK(fake_dns_start(&f, &t, addr) == 0, "fake DNS server started");
    uint8_t out[1024];
    size_t len = 0;
    int r = ksl_dns_query("a.example", 65, addr, 2000, out, sizeof out, &len);
    pthread_join(t, NULL);
    close(f.fd);
    CHECK(r == KSL_OK, "the fake server's answer");
    CHECK(len == sizeof CANNED + 1 && out[0] == KSL_DNS_MESSAGE, "the whole message, after the kind byte");
    CHECK(len >= 3 && (uint16_t)(out[1] << 8 | out[2]) == f.id, "the answer's ID is the query's");
    CHECK(len == sizeof CANNED + 1 && !memcmp(out + 3, CANNED + 2, sizeof CANNED - 2), "the answer as sent");
}

static void dns_query_small_cap_fails_cleanly(void) {
    fake_dns f = {-1, 1, 0};
    pthread_t t;
    uint8_t addr[KSL_UDP_ADDR_LEN];
    CHECK(fake_dns_start(&f, &t, addr) == 0, "fake DNS server started");
    uint8_t out[40 + 8];
    memset(out, 0xa5, sizeof out);
    size_t len = 7;
    int r = ksl_dns_query("a.example", 65, addr, 2000, out, 40, &len); /* the answer is 49 bytes */
    pthread_join(t, NULL);
    close(f.fd);
    CHECK(r == KSL_ERROR && len == 0, "an answer larger than cap is an error");
    int untouched = 1;
    for (size_t i = 40; i < sizeof out; i++)
        untouched &= out[i] == 0xa5;
    CHECK(untouched, "nothing written past cap");
}

static void dns_query_timeout_bounded(void) {
    fake_dns f = {-1, 0, 0};
    pthread_t t;
    uint8_t addr[KSL_UDP_ADDR_LEN];
    CHECK(fake_dns_start(&f, &t, addr) == 0, "fake DNS server started");
    uint8_t out[512];
    size_t len = 0;
    /* 200 ms asked of one server: below 2 s per server ksl_dns_query makes one try of 1 s (res_nquery counts in whole seconds), so
       the call returns after about a second. The time is measured: a timeout that was ignored (glibc's default is 5 s and two
       tries) fails here, and so does a refusal that never waited */
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int r = ksl_dns_query("a.example", 65, addr, 200, out, sizeof out, &len);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long elapsed_ms = (long)(t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    pthread_join(t, NULL);
    close(f.fd);
    CHECK(r == KSL_ERROR, "a server that never answers is an error");
    CHECK(elapsed_ms < 2500, "negative: the query ended within its bound (one try of 1 s)");
    CHECK(elapsed_ms >= 150, "and it did wait for an answer");
}

/* A truncated answer over UDP is asked again over TCP (RFC 2181 section 9), within the call's bound. Both servers are on one port */
static int truncated_query(int udp_answer, int tcp_mode, uint8_t *out, size_t cap, size_t *len, int *gave_up) {
    for (int tries = 0; tries < 20; tries++) {
        fake_dns f = {-1, udp_answer, 0};
        tcp_dns d;
        pthread_t t;
        uint8_t addr[KSL_UDP_ADDR_LEN];
        CHECK(fake_dns_start(&f, &t, addr) == 0, "fake DNS server started");
        int both = tcp_dns_start(&d, tcp_mode, (uint16_t)(addr[2] << 8 | addr[3])) == 0;
        int r = ksl_dns_query("a.example", 65, addr, 1000, out, cap,
                              len); /* with one server only, to end the UDP one's wait */
        pthread_join(t, NULL);
        close(f.fd);
        if (!both)
            continue; /* the port was taken over TCP */
        tcp_dns_stop(&d);
        *gave_up = d.gave_up;
        return r;
    }
    CHECK(0, "no port free over both UDP and TCP");
    return KSL_ERROR;
}
static void dns_query_truncated_answer(void) {
    uint8_t out[1024];
    size_t len = 0;
    int gave_up = 0;
    for (int answer = 2; answer <= 3; answer++) {
        CHECK(truncated_query(answer, TCP_ANSWER, out, sizeof out, &len, &gave_up) == KSL_OK &&
                  len == sizeof CANNED + 1 && !(out[3] & 0x02) && !memcmp(out + 3, CANNED + 2, sizeof CANNED - 2),
              "dns_query_truncated_answer: the whole answer over TCP");
        CHECK(truncated_query(answer, TCP_SILENT, out, sizeof out, &len, &gave_up) == KSL_ERROR && len == 0 && !gave_up,
              "dns_query_truncated_answer: the call ends before a server that holds the connection");
        CHECK(truncated_query(answer, TCP_NOTHING, out, sizeof out, &len, &gave_up) == KSL_ERROR && len == 0,
              "dns_query_truncated_answer: never the truncated one");
    }
    CHECK(truncated_query(3, TCP_ANSWER, out, 40, &len, &gave_up) == KSL_ERROR && len == 0,
          "dns_query_truncated_answer: an answer larger than cap is an error");
}
static void dns_query_use_vc(void) {
    tcp_dns d;
    uint8_t out[1024], addr[KSL_UDP_ADDR_LEN] = {4, 0, 0, 0, 127, 0, 0, 1};
    size_t len = 0;
    setenv("RES_OPTIONS", "use-vc", 1);
    CHECK(tcp_dns_start(&d, TCP_ANSWER, 0) == 0, "a DNS server over TCP");
    addr[2] = (uint8_t)(d.port >> 8), addr[3] = (uint8_t)d.port;
    int r = ksl_dns_query("a.example", 65, addr, 2000, out, sizeof out, &len);
    tcp_dns_stop(&d);
    CHECK(r == KSL_OK && len == sizeof CANNED + 1, "dns_query_use_vc: asked over TCP only");
    CHECK(tcp_dns_start(&d, TCP_SILENT, 0) == 0, "a DNS server over TCP");
    addr[2] = (uint8_t)(d.port >> 8), addr[3] = (uint8_t)d.port;
    r = ksl_dns_query("a.example", 65, addr, 200, out, sizeof out, &len);
    tcp_dns_stop(&d);
    CHECK(r == KSL_ERROR && d.asked == 1 && !d.gave_up, "dns_query_use_vc: within the bound");
    unsetenv("RES_OPTIONS");
}
/* A resolver state that could not be set up (no descriptor left to read resolv.conf with) is released without closing one that is
   not its own. Must be the first lookup of the process: glibc keeps the configuration it read */
static void dns_query_without_a_descriptor_left(void) {
    int placeholder =
        fcntl(0, F_GETFD) == -1 ? open("/dev/null", O_RDONLY) : -1; /* descriptor 0, when the run has none */
    struct rlimit old, none;
    CHECK(getrlimit(RLIMIT_NOFILE, &old) == 0, "getrlimit");
    none = old;
    none.rlim_cur = 0;
    uint8_t out[512];
    size_t len = 0;
    CHECK(setrlimit(RLIMIT_NOFILE, &none) == 0, "no descriptor can be opened");
    int r = ksl_dns_query("a.example", 65, NULL, 1000, out, sizeof out, &len);
    setrlimit(RLIMIT_NOFILE, &old);
    CHECK(r == KSL_ERROR && len == 0, "dns_query_without_a_descriptor_left: an error");
    CHECK(fcntl(0, F_GETFD) != -1, "dns_query_without_a_descriptor_left: descriptor 0 is still open");
    if (placeholder >= 0)
        close(placeholder);
}
#endif

static void dns_query_invalid_name(void) {
    char long_name[300];
    memset(long_name, 'a', sizeof long_name - 1);
    long_name[sizeof long_name - 1] = 0;
    char long_label[80];
    memset(long_label, 'b', 70);
    memcpy(long_label + 70, ".example", 9);
    const char *bad[] = {"", "a..example", ".example", "a b.example", "a\x01.example", long_name, long_label, NULL};
    uint8_t out[64];
    size_t len = 5;
    for (int i = 0; bad[i]; i++) {
        len = 5;
        CHECK(ksl_dns_query(bad[i], 65, NULL, 1000, out, sizeof out, &len) == KSL_ERROR && len == 0,
              "a bad name is refused before a lookup");
    }
    CHECK(ksl_dns_query(NULL, 65, NULL, 1000, out, sizeof out, &len) == KSL_ERROR, "no name");
#if !defined(__ANDROID__)
    CHECK(ksl_dns_query("a.example", 65, NULL, 0, out, sizeof out, &len) == KSL_ERROR, "no time to ask");
    CHECK(ksl_dns_query("a.example", 65, NULL, 1000, NULL, 64, &len) == KSL_ERROR, "no buffer");
    CHECK(ksl_dns_query("a.example", 65, NULL, 1000, out, sizeof out, NULL) == KSL_ERROR, "no length");
#endif
}

static void dns_query_server_where_not_supported(void) {
#if defined(__APPLE__) || defined(_WIN32)
    uint8_t addr[KSL_UDP_ADDR_LEN] = {6}; /* an IPv6 server on port 0: neither platform takes it */
    uint8_t out[64];
    size_t len = 0;
    CHECK(ksl_dns_query("a.example", 65, addr, 1000, out, sizeof out, &len) == KSL_DNS_NOT_SUPPORTED,
          "a server the platform cannot be told to ask");
#endif
}

static void dns_query_live(void) {
    const char *live = getenv("KSL_LIVE_DNS");
    if (!live || strcmp(live, "1") != 0)
        return;
    static uint8_t out[65536 + 1];
    size_t len = 0;
    int r = ksl_dns_query("cloudflare.com", 65, NULL, 5000, out, sizeof out, &len);
    CHECK(r == KSL_OK && len > 1 && (out[0] == KSL_DNS_MESSAGE || out[0] == KSL_DNS_RECORDS),
          "cloudflare.com has HTTPS records");
    int h3 = 0;
    for (size_t i = 0; i + 3 <= len; i++)
        h3 |= out[i] == 2 && out[i + 1] == 'h' && out[i + 2] == '3';
    CHECK(h3, "and they offer h3");
    printf("dns live: %d, %zu bytes (kind %d)\n", r, len, len ? out[0] : 0);
}

#if defined(__APPLE__)
int ksl_dns_apple_cname_then_record_for_test(int *done_after_cname, int *records); /* ksl_dns.c, KSL_TEST only */

/* kDNSServiceFlagsReturnIntermediates hands out a CNAME first, in a batch of its own: the query must go on to the records */
static void dns_apple_cname_does_not_end_the_query(void) {
    int done_after_cname = -1, records = -1;
    int r = ksl_dns_apple_cname_then_record_for_test(&done_after_cname, &records);
    CHECK(done_after_cname == 0, "a CNAME alone does not end the query");
    CHECK(r == KSL_OK && records == 1, "the record after the CNAME is the answer");
}
#endif

void run_dns(void) {
    SECTION("dns");
#if defined(__linux__) && !defined(__ANDROID__)
    dns_query_without_a_descriptor_left(); /* first */
#endif
#if (defined(__linux__) && !defined(__ANDROID__)) || defined(__APPLE__)
    dns_tcp_answers();
    negative_dns_tcp_wait_is_bounded();
    negative_dns_tcp_other_messages();
#endif
    dns_query_invalid_name();
    dns_query_server_where_not_supported();
#if defined(__APPLE__)
    dns_apple_cname_does_not_end_the_query();
#endif
#if defined(__linux__) && !defined(__ANDROID__)
    dns_query_fake_server_linux();
    dns_query_small_cap_fails_cleanly();
    dns_query_timeout_bounded();
    dns_query_truncated_answer();
    dns_query_use_vc();
#endif
    dns_query_live();
    END();
}

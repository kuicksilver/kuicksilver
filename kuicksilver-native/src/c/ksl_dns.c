/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* ksl_dns_query: one record type of one name from the operating system's resolver (HTTPS records, RFC 9460). Linux asks
 * res_nquery (libresolv) and returns the whole DNS message; Apple asks DNSServiceQueryRecord (libSystem) and Windows
 * DnsQuery_W (dnsapi), which hand out records, not messages, so those come back as a list. Android has no public call for
 * it below API 29 and Kotlin asks DnsResolver there: KSL_DNS_NOT_SUPPORTED. No state, no threads: the call blocks its caller
 * for at most about timeout_ms (Linux and Apple; Windows takes no timeout, the caller stops waiting instead). */
#if defined(__linux__) && !defined(__ANDROID__)
#define _GNU_SOURCE /* res_ninit and struct __res_state in glibc's resolv.h */
#endif
#include "ksl.h"
#include <string.h>
#include <limits.h>

/* a name the resolvers may be given: 1..253 printable ASCII bytes without spaces, labels of 1..63 bytes; checked before any call */
static int dns_name_ok(const char *name, size_t *out_len) {
    if (!name)
        return 0;
    size_t n = 0, label = 0;
    for (; n < 254 && name[n]; n++) {
        unsigned char c = (unsigned char)name[n];
        if (c <= 0x20 || c >= 0x7f)
            return 0;
        if (c == '.') {
            if (label == 0)
                return 0;
            label = 0;
        } else if (++label > 63)
            return 0;
    }
    if (n == 0 || n > 253 || name[n])
        return 0;
    if (out_len)
        *out_len = n;
    return 1;
}

#if defined(__APPLE__) || defined(_WIN32)
/* the list form: ttl:4 BE | owner length:1 | owner (presentation form, no final dot) | rdata length:2 BE | rdata */
static int dns_append(uint8_t *out, size_t cap, size_t *at, uint32_t ttl, const char *owner, size_t owner_len,
                      const uint8_t *rd, size_t rdlen) {
    if (owner_len > 255 || rdlen > 65535)
        return KSL_ERROR;
    size_t need = 4 + 1 + owner_len + 2 + rdlen;
    if (*at > cap || need > cap - *at)
        return KSL_ERROR;
    uint8_t *p = out + *at;
    p[0] = (uint8_t)(ttl >> 24);
    p[1] = (uint8_t)(ttl >> 16);
    p[2] = (uint8_t)(ttl >> 8);
    p[3] = (uint8_t)ttl;
    p[4] = (uint8_t)owner_len;
    if (owner_len)
        memcpy(p + 5, owner, owner_len);
    p[5 + owner_len] = (uint8_t)(rdlen >> 8);
    p[6 + owner_len] = (uint8_t)rdlen;
    if (rdlen)
        memcpy(p + 7 + owner_len, rd, rdlen);
    *at += need;
    return KSL_OK;
}
#endif

#if (defined(__linux__) && !defined(__ANDROID__)) || defined(__APPLE__)
#include <time.h>

static int64_t dns_now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

#endif

/* One query over TCP to each server in turn: what Linux needs for a truncated answer (below); a macOS test build has it too, so
   that its tests run there. */
#if (defined(__linux__) && !defined(__ANDROID__)) || (defined(__APPLE__) && defined(KSL_TEST))
#include <sys/socket.h>
#include <netinet/in.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#define DNS_HEADER 12
#define DNS_MAX_MESSAGE 65535

typedef struct {
    struct sockaddr_storage addr;
    socklen_t len;
} dns_server;

/* 1 when fd is ready for `events` (or failed, which the next call on it tells) before `until`, 0 when it is not */
static int dns_wait(int fd, short events, int64_t until) {
    for (;;) {
        int64_t left = until - dns_now_ms();
        if (left <= 0)
            return 0;
        struct pollfd p = {fd, events, 0};
        int n = poll(&p, 1, left > INT_MAX ? INT_MAX : (int)left);
        if (n > 0)
            return 1;
        if (n < 0 && errno != EINTR)
            return 0;
    }
}

/* writes or reads all n bytes of p before `until`, however many pieces they take: 1, or 0 when the time ran out, the peer closed
   or the socket failed */
static int dns_tcp_all(int fd, int writing, uint8_t *p, size_t n, int64_t until) {
#ifdef MSG_NOSIGNAL
    int flags = writing ? MSG_NOSIGNAL : 0; /* a closed connection is EPIPE, not SIGPIPE */
#else
    int flags = 0; /* SO_NOSIGPIPE on the socket */
#endif
    size_t at = 0;
    while (at < n) {
        if (!dns_wait(fd, writing ? POLLOUT : POLLIN, until))
            return 0;
        ssize_t r = writing ? send(fd, p + at, n - at, flags) : recv(fd, p + at, n - at, 0);
        if (r > 0)
            at += (size_t)r;
        else if (r == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK))
            return 0;
    }
    return 1;
}

static int dns_tcp_socket(int family) {
#ifdef __linux__
    return socket(family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
#else
    int fd = socket(family, SOCK_STREAM, 0), on = 1;
    if (fd >= 0 && (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0 || fcntl(fd, F_SETFL, O_NONBLOCK) != 0 ||
                    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on) != 0)) {
        close(fd);
        return -1;
    }
    return fd;
#endif
}

/* One exchange over TCP (RFC 1035 section 4.2.2: each message after its length in two bytes, sent together with it as RFC 7766
   section 8 asks) with one server, every wait in it ending by `until`. framed: the length and the query. buf holds
   DNS_MAX_MESSAGE bytes. The answer's length, or 0: none came in time, or it is no answer to this query. */
static size_t dns_tcp_exchange(const dns_server *s, uint8_t *framed, size_t framed_len, uint8_t *buf, int64_t until) {
    size_t n = 0;
    uint8_t length[2];
    int fd = dns_tcp_socket(s->addr.ss_family), err = 0;
    if (fd < 0)
        return 0;
    if (connect(fd, (const struct sockaddr *)&s->addr, s->len) != 0) {
        socklen_t l = sizeof err;
        if ((errno != EINPROGRESS && errno != EINTR) || !dns_wait(fd, POLLOUT, until) ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l) != 0 || err != 0)
            goto done;
    }
    if (!dns_tcp_all(fd, 1, framed, framed_len, until) || !dns_tcp_all(fd, 0, length, 2, until))
        goto done;
    n = (size_t)length[0] << 8 | length[1];
    if (n < DNS_HEADER || !dns_tcp_all(fd, 0, buf, n, until) || memcmp(buf, framed + 2, 2) != 0 || !(buf[2] & 0x80))
        n = 0; /* cut short, another query's ID, or no response */
done:
    close(fd);
    return n;
}

/* Asks the servers over TCP in turn until one answers for the name, all of it before `deadline` (dns_now_ms): each server gets an
   equal part of what is left, so one that takes the connection and stays silent leaves the next its time. KSL_OK with the message
   in buf and its length in *len, KSL_DNS_NOT_FOUND, or KSL_ERROR. */
static int dns_tcp_query(const dns_server *servers, int count, const uint8_t *query, size_t query_len, uint8_t *buf,
                         int64_t deadline, size_t *len) {
    uint8_t framed[2 + 512];
    if (query_len < DNS_HEADER || query_len > sizeof framed - 2)
        return KSL_ERROR;
    framed[0] = (uint8_t)(query_len >> 8);
    framed[1] = (uint8_t)query_len;
    memcpy(framed + 2, query, query_len);
    for (int i = 0; i < count; i++) {
        int64_t now = dns_now_ms();
        if (now >= deadline)
            break;
        size_t n = dns_tcp_exchange(&servers[i], framed, 2 + query_len, buf, now + (deadline - now) / (count - i));
        int rcode = n ? buf[3] & 0x0f : -1;
        if (rcode == 3 || (rcode == 0 && buf[6] == 0 && buf[7] == 0))
            return KSL_DNS_NOT_FOUND; /* NXDOMAIN, or no answer record: as res_nquery's HOST_NOT_FOUND and NO_DATA */
        if (rcode == 0) {
            *len = n;
            return KSL_OK;
        }
    }
    return KSL_ERROR;
}
#ifdef KSL_TEST
/* dns_tcp_query against servers on 127.0.0.1 at these ports, within timeout_ms */
int ksl_dns_tcp_query_for_test(const uint16_t *ports, int count, const uint8_t *query, size_t query_len, int timeout_ms,
                               uint8_t *buf, size_t *len) {
    dns_server s[3];
    memset(s, 0, sizeof s);
    for (int i = 0; i < count && i < 3; i++) {
        struct sockaddr_in *a = (struct sockaddr_in *)&s[i].addr;
        a->sin_family = AF_INET;
        a->sin_port = htons(ports[i]);
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        s[i].len = sizeof *a;
    }
    return dns_tcp_query(s, count, query, query_len, buf, dns_now_ms() + timeout_ms, len);
}
#endif
#endif

#if defined(__linux__) && !defined(__ANDROID__)
#include <arpa/nameser.h>
#include <resolv.h>
#include <netdb.h>
#include <stdlib.h>

/* the nameservers of st as socket addresses: an IPv6 one is in the extension with its place in nsaddr_list left at family 0, the
   layout glibc's own __res_get_nsaddr reads */
static int dns_servers(const struct __res_state *st, dns_server out[MAXNS]) {
    int n = 0;
    memset(out, 0, MAXNS * sizeof *out);
    for (int i = 0; i < st->nscount && i < MAXNS; i++) {
        const struct sockaddr_in6 *v6 = st->_u._ext.nsaddrs[i];
        if (st->nsaddr_list[i].sin_family == AF_INET) {
            memcpy(&out[n].addr, &st->nsaddr_list[i], sizeof st->nsaddr_list[i]);
            out[n++].len = sizeof st->nsaddr_list[i];
        } else if (st->nsaddr_list[i].sin_family == 0 && v6 != NULL) {
            memcpy(&out[n].addr, v6, sizeof *v6);
            out[n++].len = sizeof *v6;
        }
    }
    return n;
}

#ifdef KSL_TEST
/* what a test's lookups get from res_ninit whatever the glibc: a failure that leaves the state as it was (glibc 2.26 and later, when
   resolv.conf cannot be opened), or RES_ options as resolv.conf sets them (those glibc read stay the process's until the file changes) */
int ksl_test_dns_init_fails;
unsigned long ksl_test_dns_options;
static int dns_init(struct __res_state *st) {
    if (ksl_test_dns_init_fails || res_ninit(st) != 0)
        return -1;
    st->options |= ksl_test_dns_options;
    return 0;
}
#else
#define dns_init res_ninit
#endif

int ksl_dns_query(const char *name, uint16_t type, const uint8_t *server, int timeout_ms, uint8_t *out, size_t cap,
                  size_t *len) {
    if (len)
        *len = 0;
    if (!dns_name_ok(name, NULL) || !out || !len || cap < 1 + 12 || timeout_ms <= 0)
        return KSL_ERROR;
    if (server && server[0] != 4)
        return KSL_DNS_NOT_SUPPORTED; /* an IPv6 server would need the glibc-private _u._ext */
    struct __res_state st;
    memset(&st, 0, sizeof st);
    if (dns_init(&st) != 0)
        return KSL_ERROR; /* nothing to release: res_nclose would close the socket st names, and in this zeroed state that is 0 */
    int64_t started = dns_now_ms();
    if (server) {
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        memcpy(&a.sin_port, server + 2, 2);
        memcpy(&a.sin_addr, server + 4, 4); /* KSL_UDP_ADDR_LEN: family, port BE, address */
        st.nsaddr_list[0] = a;
        st.nscount = 1;
    }
    /* Every configured nameserver is kept: with the first one down a lookup must still reach the next. The wait per
       server and try is set from the budget. glibc's send_dg (res_send.c, 2.39) is called with the server index k and
       waits seconds = retrans << k, divided by nscount for k > 0, at least 1; the tries repeat the same servers. One try
       thus takes T = r + sum(k = 1..n-1) max(1, (r << k) / n), at most n * r for n <= 3 (glibc's MAXNS: r, r + r,
       r + 2r/3 + 4r/3), so two tries of r = secs / (2n) stay within secs. Below 2 s per server one try of r = secs / n,
       at least 1 s: the bound is max(timeout, n seconds). */
    int secs = timeout_ms / 1000;
    if (secs < 1)
        secs = 1;
    int servers = st.nscount < 1 ? 1 : st.nscount;
    if (secs >= 2 * servers) {
        st.retry = 2;
        st.retrans = secs / (2 * servers) < 1 ? 1 : secs / (2 * servers);
    } else {
        st.retry = 1;
        st.retrans = secs / servers < 1 ? 1 : secs / servers;
    }
    /* glibc reads a UDP answer into the caller's buffer without MSG_TRUNC: one longer than the buffer comes back cut to
       its size with the cut length, indistinguishable from an answer of exactly that size. The query therefore gets a
       buffer of the largest DNS message, and an answer longer than cap is then seen whole and refused. */
    size_t room = cap - 1;
    uint8_t *buf = malloc(NS_MAXMSG);
    if (!buf) {
        res_nclose(&st);
        return KSL_ERROR;
    }
    /* res_nquery bounds only its UDP waits, so it asks over UDP only (RES_IGNTC); TCP, for a truncated answer and with `options
       use-vc`, is asked here, within what is left of the call's bound. */
    int over_tcp = (st.options & RES_USEVC) != 0, r = KSL_ERROR; /* no answer in time, or a refusal */
    size_t n = 0;
    memset(buf, 0, NS_HFIXEDSZ);
    if (!over_tcp) {
        st.options |= RES_IGNTC;
        int m = res_nquery(&st, name, C_IN, type, buf, NS_MAXMSG);
        /* RFC 2181 section 9: a response with TC set is ignored and the query asked again over TCP, also one without a record,
           which res_nquery reports as NO_DATA with the message left in buf */
        over_tcp = (buf[2] & 0x82) == 0x82;
        if (m >= 0) {
            n = (size_t)m;
            r = KSL_OK;
        } else if (st.res_h_errno == HOST_NOT_FOUND || st.res_h_errno == NO_DATA)
            r = KSL_DNS_NOT_FOUND;
    }
    if (over_tcp) {
        r = KSL_ERROR;
        uint8_t query[512];
        int q = res_nmkquery(&st, QUERY, name, C_IN, type, NULL, 0, NULL, query, sizeof query);
        dns_server to[MAXNS];
        int64_t bound = servers * 1000 > timeout_ms ? servers * 1000 : timeout_ms;
        if (q >= 0)
            r = dns_tcp_query(to, dns_servers(&st, to), query, (size_t)q, buf, started + bound, &n);
    }
    res_nclose(&st);
    if (r == KSL_OK && n > room)
        r = KSL_ERROR; /* longer than cap; or than the buffer: res_nquery reports the full length of a cut answer */
    if (r == KSL_OK) {
        memcpy(out + 1, buf, n);
        out[0] = KSL_DNS_MESSAGE;
        *len = n + 1;
    }
    free(buf);
    return r;
}

#elif defined(__APPLE__)
#include <dns_sd.h>
#include <poll.h>
#include <errno.h>

typedef struct {
    uint16_t type;
    uint8_t *out;
    size_t cap, at;
    int result, done, records;
} dns_acc;

static void DNSSD_API dns_on_record(DNSServiceRef ref, DNSServiceFlags flags, uint32_t ifi, DNSServiceErrorType err,
                                    const char *fullname, uint16_t rrtype, uint16_t rrclass, uint16_t rdlen,
                                    const void *rdata, uint32_t ttl, void *ctx) {
    (void)ref;
    (void)ifi;
    (void)rrclass;
    dns_acc *a = ctx;
    if (err == kDNSServiceErr_NoSuchRecord || err == kDNSServiceErr_NoSuchName) {
        if (a->result == KSL_OK && !a->records)
            a->result = KSL_DNS_NOT_FOUND; /* a negative answer, delivered with ReturnIntermediates */
    } else if (err != kDNSServiceErr_NoError) {
        a->result = KSL_ERROR;
    } else if ((flags & kDNSServiceFlagsAdd) && rrtype == a->type && a->result != KSL_ERROR) {
        size_t olen = 0;
        while (fullname && olen < 256 && fullname[olen])
            olen++;
        if (olen > 1 && fullname[olen - 1] == '.')
            olen--; /* mDNSResponder names end in a dot */
        if (dns_append(a->out, a->cap, &a->at, ttl, fullname, olen, rdata, rdlen) != KSL_OK)
            a->result = KSL_ERROR;
        else {
            a->records++;
            a->result = KSL_OK;
        }
    }
    /* a batch ends without MoreComing; ReturnIntermediates also hands out the CNAMEs of the chain, in batches of their
       own: only an answer of our type, an error or a negative answer ends the query */
    if (!(flags & kDNSServiceFlagsMoreComing) && (err != kDNSServiceErr_NoError || rrtype == a->type || a->records > 0))
        a->done = 1;
}

#ifdef KSL_TEST
/* the callback sequence of a CDN name (a CNAME, then the HTTPS record) without the network: done after the CNAME, records */
int ksl_dns_apple_cname_then_record_for_test(int *done_after_cname, int *records) {
    uint8_t out[256];
    static const uint8_t cname[] = {3, 'c', 'd', 'n', 0}, rd[] = {0, 1, 0, 0, 1, 0, 3, 2, 'h', '3'};
    dns_acc a = {65, out, sizeof out, 1, KSL_OK, 0, 0};
    dns_on_record(NULL, kDNSServiceFlagsAdd, 0, kDNSServiceErr_NoError, "a.example.", 5, kDNSServiceClass_IN,
                  sizeof cname, cname, 30, &a);
    *done_after_cname = a.done;
    dns_on_record(NULL, kDNSServiceFlagsAdd, 0, kDNSServiceErr_NoError, "cdn.", 65, kDNSServiceClass_IN, sizeof rd, rd,
                  300, &a);
    *records = a.done ? a.records : -1;
    return a.result;
}
#endif

int ksl_dns_query(const char *name, uint16_t type, const uint8_t *server, int timeout_ms, uint8_t *out, size_t cap,
                  size_t *len) {
    if (len)
        *len = 0;
    if (!dns_name_ok(name, NULL) || !out || !len || cap < 1 || timeout_ms <= 0)
        return KSL_ERROR;
    if (server)
        return KSL_DNS_NOT_SUPPORTED;              /* mDNSResponder asks the system's resolvers only */
    dns_acc a = {type, out, cap, 1, KSL_OK, 0, 0}; /* out[0] holds the kind */
    DNSServiceRef ref = NULL;
    if (DNSServiceQueryRecord(&ref, kDNSServiceFlagsReturnIntermediates, 0, name, type, kDNSServiceClass_IN,
                              dns_on_record, &a) != kDNSServiceErr_NoError)
        return KSL_ERROR;
    int fd = DNSServiceRefSockFD(ref);
    int64_t deadline = dns_now_ms() + timeout_ms;
    int r = KSL_OK;
    while (!a.done) {
        int64_t left = deadline - dns_now_ms();
        if (left <= 0 || fd < 0) {
            r = KSL_ERROR;
            break;
        }
        struct pollfd p = {fd, POLLIN, 0};
        int n = poll(&p, 1, (int)left);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            r = KSL_ERROR;
            break;
        } /* the deadline passed (or poll failed) */
        if (DNSServiceProcessResult(ref) != kDNSServiceErr_NoError) {
            r = KSL_ERROR;
            break;
        }
    }
    DNSServiceRefDeallocate(ref);
    if (r != KSL_OK)
        return r;
    if (a.result != KSL_OK)
        return a.result;
    out[0] = KSL_DNS_RECORDS;
    *len = a.at;
    return KSL_OK;
}

#elif defined(_WIN32)
#include <winsock2.h>
#include <windows.h>
#include <windns.h>

int ksl_dns_query(const char *name, uint16_t type, const uint8_t *server, int timeout_ms, uint8_t *out, size_t cap,
                  size_t *len) {
    if (len)
        *len = 0;
    size_t nlen = 0;
    if (!dns_name_ok(name, &nlen) || !out || !len || cap < 1 || timeout_ms <= 0)
        return KSL_ERROR;
    /* DnsQuery_W takes IPv4 servers on port 53 only */
    if (server && (server[0] != 4 || server[2] != 0 || server[3] != 53))
        return KSL_DNS_NOT_SUPPORTED;
    WCHAR wname[256];
    for (size_t i = 0; i <= nlen; i++)
        wname[i] = (WCHAR)(unsigned char)name[i]; /* ASCII, checked above; the loop copies the NUL */
    IP4_ARRAY servers;
    memset(&servers, 0, sizeof servers);
    if (server) {
        servers.AddrCount = 1;
        memcpy(&servers.AddrArray[0], server + 4, 4);
    }
    PDNS_RECORD rec = NULL; /* DnsQuery_W fills it with DNS_RECORDW entries whatever UNICODE says */
    /* without DNS_QUERY_PARSE_ALL_RECORDS an HTTPS record comes as its raw RDATA on Windows 10 and 11 alike */
    DNS_STATUS s = DnsQuery_W(wname, type, DNS_QUERY_STANDARD, server ? &servers : NULL, &rec, NULL);
    if (s == DNS_ERROR_RCODE_NAME_ERROR || s == DNS_INFO_NO_RECORDS) {
        if (rec)
            DnsRecordListFree(rec, DnsFreeRecordList);
        return KSL_DNS_NOT_FOUND;
    }
    if (s != 0) {
        if (rec)
            DnsRecordListFree(rec, DnsFreeRecordList);
        return KSL_ERROR;
    }
    size_t at = 1;
    int r = KSL_OK, records = 0;
    for (PDNS_RECORDW p = (PDNS_RECORDW)rec; p && r == KSL_OK; p = p->pNext) {
        if (p->wType != type || p->Flags.S.Section != DnsSectionAnswer)
            continue;
        char owner[256];
        size_t olen = 0;
        for (const WCHAR *w = p->pName; w && *w && olen < sizeof owner; w++)
            owner[olen++] = *w < 0x80 ? (char)*w : '?';
        if (olen > 1 && owner[olen - 1] == '.')
            olen--;
        r = dns_append(out, cap, &at, p->dwTtl, owner, olen, (const uint8_t *)&p->Data, p->wDataLength);
        records++;
    }
    DnsRecordListFree(rec, DnsFreeRecordList);
    if (r != KSL_OK)
        return r;
    if (!records)
        return KSL_DNS_NOT_FOUND;
    out[0] = KSL_DNS_RECORDS;
    *len = at;
    (void)timeout_ms;
    return KSL_OK;
}

#else /* Android (DnsResolver from Kotlin), and anything else */
int ksl_dns_query(const char *name, uint16_t type, const uint8_t *server, int timeout_ms, uint8_t *out, size_t cap,
                  size_t *len) {
    (void)name;
    (void)type;
    (void)server;
    (void)timeout_ms;
    (void)out;
    (void)cap;
    (void)dns_name_ok;
    if (len)
        *len = 0;
    return KSL_DNS_NOT_SUPPORTED;
}
#endif

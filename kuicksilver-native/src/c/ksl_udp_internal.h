/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Private to the ksl_udp*.c translation units (accelerated UDP, ADR-0006): the socket object and the address helpers.
 * Not part of the ABI. Include it first: it sets _GNU_SOURCE before any system header. */
#ifndef KSL_UDP_INTERNAL_H
#define KSL_UDP_INTERNAL_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1 /* pipe2, recvmmsg-era socket flags, clock_gettime */
#endif
#ifndef __APPLE_USE_RFC_3542
/* clang-format off */
#define __APPLE_USE_RFC_3542 1 /* Darwin: IPV6_RECVPKTINFO and the RFC 3542 IPV6_PKTINFO (not RFC 2292's), as msquic datapath_kqueue.c */
/* clang-format on */
#endif
#include "ksl_internal.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

#if defined(__linux__) || defined(__APPLE__)
/* clang-format off */
#define KSL_UDP_ACCEL 1 /* Linux: GSO, GRO, ECN, DF probe mode; Apple: the same socket without GSO/GRO, DF through IP_DONTFRAG */
/* clang-format on */
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <netinet/ip.h>
#include <arpa/inet.h>
#ifdef __APPLE__
#include <ifaddrs.h>
#include <net/if.h>
#endif
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>
#ifdef __linux__
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#endif
#ifndef IPV6_DONTFRAG
#define IPV6_DONTFRAG 62
#endif
#if defined(__linux__) && !defined(IPV6_AUTOFLOWLABEL)
#define IPV6_AUTOFLOWLABEL 70 /* Linux 3.17 (with net.ipv6.auto_flowlabels); older C libraries lack the name */
#endif
#ifdef __linux__
#include <linux/errqueue.h>
#endif

#define GRO_MAX 65535
#define PTB_RING 16       /* Packet Too Big messages kept between two ksl_udp_take_ptb calls */
#define UNREACH_RING 8    /* ICMP unreachable entries kept between two ksl_udp_take_unreachable calls */
#define ERRQUEUE_BATCH 16 /* error-queue messages read per drain */
#define GSO_SEGMENTS 64
/* the most UDP payload one IP datagram carries, which a GSO send must not exceed: IPv4 65535 - 20 (IP header) - 8 (UDP header)
   (Linux __ip_append_data answers EMSGSIZE above it), IPv6 65535 - 8 (the payload length counts the UDP header) */
#define GSO_JOIN_MAX(addr) ((addr)[0] == 4 ? 65507u : 65527u)

struct ksl_udp {
    int fd;
    /* KSL_UDP_SPLIT: the AF_INET socket on 0.0.0.0 beside the IPV6_V6ONLY one (fd) on the same port, which IPv4 traffic uses;
       -1 otherwise */
    int fd4;
    int rx_next; /* receiver thread only, a split socket: the descriptor its next read tries first (0 fd, 1 fd4), in turn */
    int v6only_needed; /* ksl_udp_open only: the IPv6 socket bind_socket makes is a split's IPv6 half, IPV6_V6ONLY must take */
    int family;
    int dual;
    int wake[2]; /* dual: AF_INET6 on :: with IPV6_V6ONLY off, IPv4 peers as v4-mapped addresses */
    uint32_t requested, granted;
    uint16_t gso_max;
    uint16_t batch;
    int gso_on, tos_cmsg_on, eperm_retried;
    int pktinfo; /* KSL_UDP_PKTINFO granted: destinations read from IP_PKTINFO / IPV6_PKTINFO (IP_RECVDSTADDR), sources written the same way */
    /* receiver thread only, telling an IPv4 destination that is an address of this host from a subnet-directed broadcast one: Linux
       reads ipi_spec_dst next to ipi_addr (the IP_PKTINFO cmsg arrives on a dual-stack socket too, v4_spec); Darwin, whose
       ipi_spec_dst is not filled on receive, checks against the interfaces' IPv4 addresses and broadcast addresses, read at most once a
       second and kept for 10 s (tables that grow with the host's addresses; the receiver's) */
    int v4_spec;
    uint8_t (*if_addr)[4], (*if_bcast)[4];
    int if_n_addr, if_n_bcast, if_cap_addr, if_cap_bcast;
    int64_t ifs_at;
    uint32_t last_errno;
    char last_msg[KSL_MSG];
    pthread_mutex_t err_mu; /* err_mu guards the pair; initialised in ksl_udp_open */
    uint8_t local[KSL_UDP_ADDR_LEN];
    /* GRO scratch: one received message and the segments of it not yet handed out */
    /* two scratch buffers: the receiver thread owns scratch (GRO train), the sender thread owns tx (joined GSO run) — they never share */
    uint8_t *scratch;
    uint8_t *tx;
    uint32_t pend_off, pend_len, pend_seg;
    uint8_t pend_addr[KSL_UDP_ADDR_LEN];
    uint8_t pend_dst[KSL_UDP_ADDR_LEN];
    uint8_t pend_ecn;
    int closed,
        in_recv; /* atomics: closed with KSL_ALOAD and the exchange in ksl_udp_shutdown, in_recv with __atomic_* */
    uint32_t sends, recvs, gso_fallbacks, polls,
        waits;           /* KSL_COUNT / KSL_RELAXED; waits: before each poll (KSL_UDP_GET_WAITS) */
    uint64_t link_local; /* datagrams dropped for their link-local source (KSL_UDP_GET_LINK_LOCAL), an atomic */
    /* ICMP hints (ADR-0006): recverr is on with DF on Linux; the receiver fills the Packet Too Big ring, ksl_udp_take_ptb empties it
       (ptb_mu); the sender counts EMSGSIZE (atomics) */
    int recverr;
    int autoflowlabel; /* IPV6_AUTOFLOWLABEL was set on the socket (RFC 9000 section 9.7) */
    pthread_mutex_t ptb_mu;
    struct ksl_ptb {
        uint8_t quote[KSL_UDP_PTB_QUOTE];
        uint32_t quote_len, mtu;
        uint8_t dst[KSL_UDP_ADDR_LEN];
    } ptb[PTB_RING];
    uint32_t ptb_head, ptb_count, ptb_dropped, errqueue_reads;
    /* ICMP port or host unreachable for a datagram we sent (ptb_mu): a ring, oldest first, as the Packet Too Big one; a full ring
       keeps the older entries */
    struct {
        uint8_t quote[KSL_UDP_PTB_QUOTE];
        uint32_t quote_len, kind;
        uint8_t dst[KSL_UDP_ADDR_LEN];
    } unreach[UNREACH_RING];
    uint32_t unreach_head, unreach_count;
    uint64_t emsgsize;
    uint32_t emsgsize_last;
    /* datagrams sends lost because the kernel refused them (ksl_udp_refused), and the errno of the latest (0: EMSGSIZE); atomics */
    uint64_t refused;
    uint32_t refused_errno;
    /* sender clones (ksl_udp_sender): base is the socket a clone sends on (NULL on the socket ksl_udp_open made); refs, on that
       socket, counts its owner and its clones not yet closed (__atomic): the last ksl_udp_close of the group closes fd and wake */
    struct ksl_udp *base;
    int refs;
#ifdef KSL_TEST
    /* error injection, test builds only: the next fail_gso_times GSO sends (fail_send_times other sends) fail with that errno; bit i
       of fail_recv_mask: the read i reads from now fails with fail_next_recv; with recv_refused every recvmsg fails, that of the
       error queue too (a policy) */
    int fail_next_gso, fail_gso_times, fail_next_send, fail_send_times, fail_next_recv, recv_refused;
    uint32_t fail_recv_mask;
#endif
};
/* the socket this object sends on is shut down: its own shutdown, or for a clone the socket's */
static inline int ksl_udp_down(const ksl_udp *u) {
    return KSL_ALOAD(u->closed) || (u->base && KSL_ALOAD(u->base->closed));
}

#ifdef KSL_TEST
/* called by ksl_udp_recv once the receiver is counted in in_recv (tests: a receiver that takes long to leave) */
extern void (*ksl_test_udp_recv_entered)(void);
#ifdef __APPLE__
/* the interfaces read_ifs sees instead of getifaddrs' (tests: an address form this host does not have) */
extern struct ifaddrs *ksl_test_udp_ifs;
#endif
#endif

void ksl_udp_push_ptb(ksl_udp *u, const uint8_t *quote, uint32_t len, const uint8_t dst[KSL_UDP_ADDR_LEN],
                      uint32_t mtu); /* ksl_udp.c */
void ksl_udp_note_unreachable(ksl_udp *u, const uint8_t dst[KSL_UDP_ADDR_LEN], const uint8_t *quote, uint32_t quote_len,
                              uint32_t kind); /* ksl_udp.c */

/* strerror is not thread-safe; strerror_r is the XSI one (int) or, with _GNU_SOURCE on glibc and on bionic from API 23, the GNU one
   (char *, maybe not buf): _Generic picks the matching reader, NULL when the XSI call failed */
static inline const char *ksl_sr_gnu(char *r, char *buf) {
    (void)buf;
    return r;
}
static inline const char *ksl_sr_xsi(int r, char *buf) {
    return r == 0 ? buf : NULL;
}
#define ksl_strerror_r(e, buf, n)                                                                                      \
    _Generic(strerror_r((e), (buf), (n)), char *: ksl_sr_gnu, default: ksl_sr_xsi)(strerror_r((e), (buf), (n)), (buf))
static inline void ksl_errtext(int e, char *buf, size_t n) {
    char t[128];
    const char *s = ksl_strerror_r(e, t, sizeof t);
    if (s)
        snprintf(buf, n, "%s", s);
    else
        snprintf(buf, n, "errno %d", e);
}
/* the sender and the receiver thread both record errors and ksl_udp_get reads them: err_mu keeps errno and text one error's (the
   text is formatted outside it, so the lock is held for a copy of KSL_MSG bytes) */
static inline void err_lock(ksl_udp *u) {
    pthread_mutex_lock(&u->err_mu);
}
static inline void err_unlock(ksl_udp *u) {
    pthread_mutex_unlock(&u->err_mu);
}
static inline void set_err(ksl_udp *u, int e, const char *what) {
    char t[128], m[KSL_MSG];
    ksl_errtext(e, t, sizeof t);
    snprintf(m, sizeof m, "%s: %s", what, t);
    err_lock(u);
    u->last_errno = (uint32_t)e;
    memcpy(u->last_msg, m, KSL_MSG);
    err_unlock(u);
}

/* Every errno Linux sets on a socket with IP_RECVERR / IPV6_RECVERR for an ICMP message (icmp_err_convert, icmpv6_err_convert, and what
   __udp4_lib_err and __udp6_lib_err give the other types): it tells of an earlier datagram, or of none when the message is forged, and
   never of the call that reports it. EACCES: ICMPv6 administratively prohibited, policy failed or reject route; EPROTO: a parameter
   problem or an unknown ICMPv6 type; ENOPROTOOPT, EOPNOTSUPP, ENONET: ICMPv4 unreachable codes 2, 5 and 8 */
static inline int icmp_errno(int e) {
#ifdef ENONET /* Darwin has none */
    if (e == ENONET)
        return 1;
#endif
    return e == ECONNREFUSED || e == EHOSTUNREACH || e == ENETUNREACH || e == EMSGSIZE || e == EHOSTDOWN ||
           e == EACCES || e == EPROTO || e == ENOPROTOOPT || e == EOPNOTSUPP;
}

static inline socklen_t to_sockaddr(const uint8_t a[KSL_UDP_ADDR_LEN], struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof *ss);
    if (a[0] == 4) {
        struct sockaddr_in *in = (struct sockaddr_in *)ss;
        in->sin_family = AF_INET;
        memcpy(&in->sin_port, a + 1, 2);
        memcpy(&in->sin_addr, a + 3, 4);
#ifdef __APPLE__
        in->sin_len = sizeof *in; /* BSD sockaddr carries its own length */
#endif
        return sizeof *in;
    }
    struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)ss;
    in6->sin6_family = AF_INET6;
    memcpy(&in6->sin6_port, a + 1, 2);
    memcpy(&in6->sin6_addr, a + 3, 16);
#ifdef __APPLE__
    in6->sin6_len = sizeof *in6;
#endif
    return sizeof *in6;
}
static inline void from_sockaddr(const struct sockaddr_storage *ss, uint8_t a[KSL_UDP_ADDR_LEN]) {
    memset(a, 0, KSL_UDP_ADDR_LEN);
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)ss;
        a[0] = 4;
        memcpy(a + 1, &in->sin_port, 2);
        memcpy(a + 3, &in->sin_addr, 4);
    } else {
        static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)ss;
        const uint8_t *p = (const uint8_t *)&in6->sin6_addr;
        if (!memcmp(p, mapped, 12)) {
            a[0] = 4;
            memcpy(a + 1, &in6->sin6_port, 2);
            memcpy(a + 3, p + 12, 4);
        } /* a dual-stack socket's IPv4 peer: IPv4, as ksl_udp_win.c */
        else {
            a[0] = 6;
            memcpy(a + 1, &in6->sin6_port, 2);
            memcpy(a + 3, p, 16);
        }
    }
}
/* a destination as this socket's sockaddr: IPv4 on a dual-stack socket becomes v4-mapped */
static inline socklen_t dest_sockaddr(const ksl_udp *u, const uint8_t a[KSL_UDP_ADDR_LEN],
                                      struct sockaddr_storage *ss) {
    if (!u->dual || a[0] != 4)
        return to_sockaddr(a, ss);
    uint8_t m[KSL_UDP_ADDR_LEN] = {6};
    m[1] = a[1];
    m[2] = a[2];
    m[13] = 0xff;
    m[14] = 0xff;
    memcpy(m + 15, a + 3, 4);
    return to_sockaddr(m, ss);
}
#endif /* __linux__ || __APPLE__ */
#endif

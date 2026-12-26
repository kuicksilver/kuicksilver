/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Accelerated UDP, sending (ADR-0006): batched sendmsg, runs of equal datagrams joined with UDP_SEGMENT (GSO), the ECN mark
 * as a per-message cmsg, and the fallbacks when the kernel refuses either. Apple has no GSO: gso_on stays 0 and every datagram is its own sendmsg. */
#include "ksl_udp_internal.h"

#ifdef KSL_UDP_ACCEL
/* the source of a slot to send with: its srcs entry when PKTINFO is granted and the entry names an address of the destination's family */
static const uint8_t *source_of(const ksl_udp *u, const uint8_t *srcs, uint32_t i, const uint8_t *addr) {
    if (!srcs || !u->pktinfo)
        return NULL;
    const uint8_t *s = srcs + i * KSL_UDP_ADDR_LEN;
    return s[0] == addr[0] ? s : NULL;
}
/* both slots leave from the same source (a GSO run must not mix them) */
static int same_source(const uint8_t *a, const uint8_t *b) {
    return a == b || (a && b && !memcmp(a + 3, b + 3, 16)) || (!a && !b);
}
static int send_one(ksl_udp *u, const uint8_t *buf, uint32_t len, const uint8_t *addr, const uint8_t *src, uint8_t ecn,
                    uint16_t gso_size, int *errnum) {
    struct sockaddr_storage ss;
    socklen_t sl = dest_sockaddr(u, addr, &ss);
    struct iovec iov = {(void *)buf, len};
    /* CMSG_NXTHDR reads the next header's length: zeroed, or garbage there answers NULL and a later cmsg would be lost */
    union {
        struct cmsghdr align;
        uint8_t b[CMSG_SPACE(sizeof(uint16_t)) + CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(struct in6_pktinfo))];
    } cb;
    uint8_t *cbuf = cb.b;
    memset(&cb, 0, sizeof cb);
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_name = &ss;
    m.msg_namelen = sl;
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = cbuf;
    m.msg_controllen = sizeof cb.b;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    size_t used = 0;
#ifndef __linux__
    (void)gso_size; /* no UDP_SEGMENT: callers never join a run */
#else
    if (gso_size) {
        c->cmsg_level = SOL_UDP;
        c->cmsg_type = UDP_SEGMENT;
        c->cmsg_len = CMSG_LEN(sizeof(uint16_t));
        memcpy(CMSG_DATA(c), &gso_size, sizeof gso_size);
        used += CMSG_SPACE(sizeof(uint16_t));
        c = CMSG_NXTHDR(&m, c);
    }
#endif
    /* the level follows the destination: Linux ignores IPV6_TCLASS for a v4-mapped peer of a dual-stack socket, IP_TOS works on both */
    if (ecn && u->tos_cmsg_on && c) {
        int tos = ecn & 3;
        c->cmsg_level = addr[0] == 4 ? IPPROTO_IP : IPPROTO_IPV6;
        c->cmsg_type = addr[0] == 4 ? IP_TOS : IPV6_TCLASS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &tos, sizeof tos);
        used += CMSG_SPACE(sizeof(int));
        c = CMSG_NXTHDR(&m, c);
    }
    /* the source (KSL_UDP_PKTINFO): IPv4, on a dual-stack socket too, as IP_PKTINFO with ipi_spec_dst (and ipi_addr, which Darwin reads)
       set and no interface (the kernel routes from that address); IPv6 as IPV6_PKTINFO. As msquic datapath_epoll.c CxPlatSocketSendInternal
       and datapath_kqueue.c, quinn-udp unix.rs prepare_msg, quic-go sys_conn_oob.go packetInfo.OOB */
    if (src && c) {
        if (addr[0] == 4) {
            struct in_pktinfo pi;
            memset(&pi, 0, sizeof pi);
            memcpy(&pi.ipi_spec_dst, src + 3, 4);
            memcpy(&pi.ipi_addr, src + 3, 4);
            c->cmsg_level = IPPROTO_IP;
            c->cmsg_type = IP_PKTINFO;
            c->cmsg_len = CMSG_LEN(sizeof pi);
            memcpy(CMSG_DATA(c), &pi, sizeof pi);
            used += CMSG_SPACE(sizeof pi);
        } else {
            struct in6_pktinfo pi;
            memset(&pi, 0, sizeof pi);
            memcpy(&pi.ipi6_addr, src + 3, 16);
            c->cmsg_level = IPPROTO_IPV6;
            c->cmsg_type = IPV6_PKTINFO;
            c->cmsg_len = CMSG_LEN(sizeof pi);
            memcpy(CMSG_DATA(c), &pi, sizeof pi);
            used += CMSG_SPACE(sizeof pi);
        }
    }
    m.msg_controllen = used;
    if (!used)
        m.msg_control = NULL;
    KSL_COUNT(u->sends);
#ifdef KSL_TEST
    if (u->fail_gso_times && gso_size) {
        u->fail_gso_times--;
        *errnum = u->fail_next_gso;
        return -1;
    }
    if (u->fail_send_times && !gso_size) {
        u->fail_send_times--;
        *errnum = u->fail_next_send;
        return -1;
    }
#ifndef __linux__ /* ksl_udp_as_linux_for_test: what the kernel does with UDP_SEGMENT, one datagram per segment */
    if (gso_size) {
        for (uint32_t off = 0; off < len; off += gso_size) {
            iov.iov_base = (void *)(buf + off);
            iov.iov_len = len - off < gso_size ? len - off : gso_size;
            if (sendmsg(u->fd4 >= 0 && addr[0] == 4 ? u->fd4 : u->fd, &m, 0) < 0) {
                *errnum = errno;
                return -1;
            }
        }
        return 0;
    }
#endif
#endif
    /* a split socket (KSL_UDP_SPLIT): IPv4 through its AF_INET descriptor, IPv6 through the IPV6_V6ONLY one */
    ssize_t r = sendmsg(u->fd4 >= 0 && addr[0] == 4 ? u->fd4 : u->fd, &m, 0);
    if (r < 0) {
        *errnum = errno;
        return -1;
    }
    return 0;
}

static void gso_off(ksl_udp *u) {
    u->gso_on = 0;
    u->granted &= ~(uint32_t)KSL_UDP_GSO;
    KSL_COUNT(u->gso_fallbacks);
}
/* errors a destination causes (port 0, a link-local IPv6 address without its scope id, a family the socket cannot reach): that datagram
   cannot leave, the socket and its options are fine */
static int dest_error(int e) {
    return e == EINVAL || e == EAFNOSUPPORT || e == EADDRNOTAVAIL || e == EDESTADDRREQ;
}
/* the kernel's queue is full (EAGAIN; ENOBUFS when Darwin's interface queue or Linux's qdisc is): stop, the caller sends the rest later */
static int backpressure(int e) {
    return e == EAGAIN || e == EWOULDBLOCK || e == ENOBUFS;
}
/* a signal arrived before sendmsg sent anything (POSIX: EINTR only when no data was transmitted): the same send goes again */
/* this datagram is lost on the wire: the socket lives, loss detection repairs it */
/* an ICMP error about an earlier datagram that the kernel reports on this send (sk_err with IP_RECVERR), not this datagram's fault.
   EMSGSIZE too: a Packet Too Big, real or forged, sets sk_err = EMSGSIZE, and the next send of any size answers it once; a send this
   datagram really cannot make (larger than the MTU the kernel knows) answers EMSGSIZE again on the retry. That retry costs one more
   system call per genuine local EMSGSIZE (rare: DPLPMTUD probes above the kernel's MTU), on purpose: it is what tells the two apart */
static int pending_icmp(const ksl_udp *u, int e) {
    return u->recverr && icmp_errno(e);
}
static void count_emsgsize(ksl_udp *u, uint32_t len) {
    __atomic_add_fetch(&u->emsgsize, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&u->emsgsize_last, len, __ATOMIC_RELAXED);
}
static int slot_lost(int e) {
    return dest_error(e) || e == EMSGSIZE || e == EPERM || e == EACCES || e == ENETUNREACH || e == EHOSTUNREACH ||
           e == ENETDOWN || e == EHOSTDOWN || e == ENOMEM || e == ECONNREFUSED;
}

/* the kernel refused this datagram for good (never backpressure, which leaves it to the caller) */
static void count_refused(ksl_udp *u, int e) {
    __atomic_store_n(&u->refused_errno, e == EMSGSIZE ? 0 : (uint32_t)e, __ATOMIC_RELAXED);
    __atomic_add_fetch(&u->refused, 1, __ATOMIC_RELAXED);
}

int ksl_udp_send(ksl_udp *u, uint8_t *const *bufs, const uint32_t *lens, const uint8_t *addrs, const uint8_t *ecn,
                 uint32_t n, uint32_t *sent) {
    return ksl_udp_send_src(u, bufs, lens, addrs, NULL, ecn, n, sent);
}
int ksl_udp_send_src(ksl_udp *u, uint8_t *const *bufs, const uint32_t *lens, const uint8_t *addrs, const uint8_t *srcs,
                     const uint8_t *ecn, uint32_t n, uint32_t *sent) {
    if (!u || KSL_ALOAD(u->closed)) {
        if (sent)
            *sent = 0;
        return KSL_ERROR;
    }
    /* a sender clone whose socket was shut down: a socket error, EPIPE, which Linux and Darwin give a send on a socket shut down
       for writing (as WSAESHUTDOWN is Winsock's, ksl_udp_win.c): the error every SocketDefunct classifier reads as a lost socket */
    if (u->base && KSL_ALOAD(u->base->closed)) {
        set_err(u, EPIPE, "sendmsg");
        if (sent)
            *sent = 0;
        return KSL_ERROR;
    }
    *sent = 0;
    uint32_t i = 0;
    int icmp_retried = 0;
    int gso_probe =
        0; /* a GSO send failed with EINVAL: the first datagram of that run, sent alone, tells GSO's fault from the destination's */
    uint32_t solo_to = 0; /* the slots before this one go one by one: a run whose GSO send met a transient error */
    while (i < n) {
        /* a run of equal-size datagrams to one address with one mark leaves in a single sendmsg when GSO is on */
        uint32_t run = 1;
        /* a run starts only with two equal lengths: a larger first datagram (a PMTU probe) would set gso_size for every segment behind it,
           which a narrower link answers with EINVAL; the last segment of a run may be shorter (kernel rule) */
        if (u->gso_on && !gso_probe && i >= solo_to && i + 1 < n && lens[i + 1] == lens[i])
            while (i + run < n && run < u->gso_max && lens[i + run] <= lens[i] &&
                   !memcmp(addrs + (i + run) * KSL_UDP_ADDR_LEN, addrs + i * KSL_UDP_ADDR_LEN, KSL_UDP_ADDR_LEN) &&
                   ecn[i + run] == ecn[i] &&
                   same_source(source_of(u, srcs, i + run, addrs + (i + run) * KSL_UDP_ADDR_LEN),
                               source_of(u, srcs, i, addrs + i * KSL_UDP_ADDR_LEN))) {
                run++;
                if (lens[i + run - 1] < lens[i])
                    break;
            }
        const uint8_t *src = source_of(u, srcs, i, addrs + i * KSL_UDP_ADDR_LEN);
        if (run > 1 && lens[i] > 0) {
            uint8_t *joined = u->tx;
            size_t total = 0, cap = GSO_JOIN_MAX(addrs + i * KSL_UDP_ADDR_LEN);
            for (uint32_t k = 0; k < run; k++) {
                if (total + lens[i + k] > cap) {
                    run = k;
                    break;
                }
                memcpy(joined + total, bufs[i + k], lens[i + k]);
                total += lens[i + k];
            }
            int e = 0;
            if (run > 1 && send_one(u, joined, (uint32_t)total, addrs + i * KSL_UDP_ADDR_LEN, src, ecn[i],
                                    (uint16_t)lens[i], &e) == 0) {
                i += run;
                *sent += run;
                continue;
            }
            if (run > 1) {
                if (backpressure(e))
                    return KSL_OK;
                if (e == EINTR)
                    continue; /* the run again, unchanged */
                /* the segment size, not GSO itself, was refused (a link narrower than the path MTU estimate): a shorter run would be
                   refused the same way, so this one goes one by one and GSO stays for the next, as ksl_udp_win.c. EMSGSIZE may also be
                   sk_err of an ICMP message (pending_icmp): the same then, at the cost of one run without GSO */
                if ((e == EINVAL || e == EMSGSIZE) && lens[i] > 1200) {
                    solo_to = i + run;
                } else if (pending_icmp(u, e)) {
                    /* sk_err of an ICMP message about another datagram (a forged PTB included), which this send cleared: one datagram
                       goes alone, the rest as a run again */
                } else if (e == EINVAL)
                    gso_probe = 1; /* GSO, the TOS cmsg or the destination: decided by the single send below */
                else if (e == EIO || e == ENOTSUP || e == EOPNOTSUPP)
                    gso_off(
                        u); /* GSO itself refused (with IP_RECVERR, EOPNOTSUPP is taken for an ICMP message's above) */
                else if (e == EPERM && !u->eperm_retried)
                    u->eperm_retried = 1;
                else /* the destination, the interface or memory (EPERM again, EACCES, ENETDOWN, ENOMEM, ...) says nothing about GSO:
                        this run goes one by one, GSO stays for the next, as ksl_udp_win.c */
                    solo_to = i + run;
            }
            /* fall through: the segments go one by one */
        }
        int e = 0;
        if (send_one(u, bufs[i], lens[i], addrs + i * KSL_UDP_ADDR_LEN, src, ecn[i], 0, &e) == 0) {
            if (gso_probe)
                gso_off(u);
            gso_probe = 0;
            i++;
            (*sent)++;
            u->eperm_retried = 0;
            icmp_retried = 0;
            continue;
        }
        if (backpressure(e))
            return KSL_OK;
        if (e == EINTR)
            continue;
        if (e == EINVAL && u->tos_cmsg_on &&
            ecn[i]) { /* the TOS cmsg or the destination: the same datagram without the mark decides */
            if (send_one(u, bufs[i], lens[i], addrs + i * KSL_UDP_ADDR_LEN, src, 0, 0, &e) == 0) {
                u->tos_cmsg_on = 0;
                u->granted &= ~(uint32_t)KSL_UDP_ECN;
                gso_probe = 0;
                i++;
                (*sent)++;
                u->eperm_retried = 0;
                icmp_retried = 0;
                continue;
            } /* the kernel rejected the TOS cmsg: never send it again */
            if (backpressure(e))
                return KSL_OK;
            if (e == EINTR)
                continue; /* undecided: the datagram goes again with its mark */
        }
        gso_probe = 0; /* the datagram failed alone too: GSO was not the cause */
        if (e == EPERM && !u->eperm_retried) {
            u->eperm_retried = 1;
            continue;
        } /* a filter hiccup: one retry, then the datagram is given up like any other transient error */
        /* sk_err from an ICMP message about another datagram is reported (and cleared) by this send: the datagram goes once more */
        if (pending_icmp(u, e) && !icmp_retried) {
            icmp_retried = 1;
            continue;
        }
        /* larger than the path MTU the kernel knows: a DPLPMTUD hint (ksl_udp_emsgsize). With IP_RECVERR only once the retry failed
           the same way, so a forged ICMP's sk_err never counts */
        if (e == EMSGSIZE)
            count_emsgsize(u, lens[i]);
        /* met twice, an errno an ICMP message can set is still no error of the socket: a second message came in between, or the
           destination is refused (EACCES) */
        if (slot_lost(e) || pending_icmp(u, e)) {
            count_refused(u, e);
            i++;
            (*sent)++;
            icmp_retried = 0;
            continue;
        }
        set_err(u, e, "sendmsg");
        return KSL_ERROR;
    }
    return KSL_OK;
}

#elif !defined(_WIN32) /* neither Linux, Apple nor Windows (ksl_udp_win.c): the portable DatagramIo does the work */
int ksl_udp_send(ksl_udp *u, uint8_t *const *bufs, const uint32_t *lens, const uint8_t *addrs, const uint8_t *ecn,
                 uint32_t n, uint32_t *sent) {
    (void)u;
    (void)bufs;
    (void)lens;
    (void)addrs;
    (void)ecn;
    (void)n;
    if (sent)
        *sent = 0;
    return KSL_ERROR;
}
int ksl_udp_send_src(ksl_udp *u, uint8_t *const *bufs, const uint32_t *lens, const uint8_t *addrs, const uint8_t *srcs,
                     const uint8_t *ecn, uint32_t n, uint32_t *sent) {
    (void)srcs;
    return ksl_udp_send(u, bufs, lens, addrs, ecn, n, sent);
}
#endif

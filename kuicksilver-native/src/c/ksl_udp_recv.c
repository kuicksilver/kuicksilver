/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Accelerated UDP, receiving (ADR-0006): recvmsg (with UDP_GRO on Linux) into a scratch buffer, the segments handed out to the
 * caller's slots with their address and ECN mark; a shutdown from another thread wakes a blocked receive. */
#include "ksl_udp_internal.h"

#ifdef KSL_TEST
void (*ksl_test_udp_recv_entered)(void) = NULL;
#ifdef __APPLE__
struct ifaddrs *ksl_test_udp_ifs = NULL;
#endif
#endif

#ifdef KSL_UDP_ACCEL
/* recvmsg on one of u's descriptors */
static ssize_t recv_msg(ksl_udp *u, int fd, struct msghdr *m, int flags) {
#ifdef KSL_TEST
    int e = u->recv_refused;
#ifdef __linux__
    if (!(flags & MSG_ERRQUEUE))
#endif
    {
        if (!e && (u->fail_recv_mask & 1))
            e = u->fail_next_recv;
        u->fail_recv_mask >>= 1;
    }
    if (e) {
        errno = e;
        return -1;
    }
#else
    (void)u;
#endif
    return recvmsg(fd, m, flags);
}
static uint32_t hand_out(ksl_udp *u, uint8_t *const *bufs, const uint32_t *caps, uint32_t *lens, uint8_t *addrs,
                         uint8_t *dsts, uint8_t *ecnv, uint32_t n, uint32_t from) {
    uint32_t filled = from;
    while (u->pend_len && filled < n) {
        uint32_t seg = u->pend_seg ? u->pend_seg : u->pend_len;
        if (seg > u->pend_len)
            seg = u->pend_len;
        if (seg <= caps[filled]) {
            memcpy(bufs[filled], u->scratch + u->pend_off, seg);
            lens[filled] = seg;
            memcpy(addrs + filled * KSL_UDP_ADDR_LEN, u->pend_addr, KSL_UDP_ADDR_LEN);
            if (dsts)
                memcpy(dsts + filled * KSL_UDP_ADDR_LEN, u->pend_dst, KSL_UDP_ADDR_LEN);
            ecnv[filled] = u->pend_ecn;
            filled++;
        }
        u->pend_off += seg;
        u->pend_len -= seg;
    }
    return filled;
}
#ifdef __linux__
/* Reads at most ERRQUEUE_BATCH messages of the error queue (MSG_ERRQUEUE never blocks). Packet Too Big from an ICMP or ICMPv6 sender
   goes to the ring with the quoted start of our datagram and its destination; every other entry (port unreachable, our own local
   EMSGSIZE, other ICMP) is only taken off the queue. Without this a queued error kept POLLERR raised and the receive loop spinning.
   0 when the queue was read (empty or not), else the errno that refused the read: it never reports sk_err, so a refusal is the
   socket's own (a policy, a bad descriptor) */
static int drain_errqueue(ksl_udp *u, int fd) {
    for (int i = 0; i < ERRQUEUE_BATCH; i++) {
        uint8_t data[KSL_UDP_PTB_QUOTE];
        struct sockaddr_storage ss;
        struct iovec iov = {data, sizeof data};
        uint8_t cbuf[512];
        struct msghdr m;
        memset(&m, 0, sizeof m);
        memset(&ss, 0, sizeof ss);
        m.msg_name = &ss;
        m.msg_namelen = sizeof ss;
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        m.msg_control = cbuf;
        m.msg_controllen = sizeof cbuf;
        ssize_t r = recv_msg(u, fd, &m, MSG_ERRQUEUE | MSG_DONTWAIT);
        KSL_COUNT(u->errqueue_reads);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : errno; /* EAGAIN: the queue is empty */
        }
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
            if (!((c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVERR) ||
                  (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVERR)))
                continue;
            if (c->cmsg_len < CMSG_LEN(sizeof(struct sock_extended_err)))
                continue;
            struct sock_extended_err ee;
            memcpy(&ee, CMSG_DATA(c), sizeof ee);
            int ptb = (ee.ee_origin == SO_EE_ORIGIN_ICMP && ee.ee_type == 3 && ee.ee_code == 4) ||
                      (ee.ee_origin == SO_EE_ORIGIN_ICMP6 && ee.ee_type == 2);
            /* port or host unreachable (ICMP type 3 code 3 or 1; ICMPv6 type 1 code 4 or 3): the kernel matched the quoted
               headers to this socket; the destination is in msg_name and the quoted payload (none when only the headers were
               quoted) in data, which the caller checks against what it sent (RFC 8085 section 5.2; RFC 9298 section 3.1) */
            int port = (ee.ee_origin == SO_EE_ORIGIN_ICMP && ee.ee_type == 3 && ee.ee_code == 3) ||
                       (ee.ee_origin == SO_EE_ORIGIN_ICMP6 && ee.ee_type == 1 && ee.ee_code == 4);
            int host = (ee.ee_origin == SO_EE_ORIGIN_ICMP && ee.ee_type == 3 && ee.ee_code == 1) ||
                       (ee.ee_origin == SO_EE_ORIGIN_ICMP6 && ee.ee_type == 1 && ee.ee_code == 3);
            if ((port || host) && m.msg_namelen != 0) {
                uint8_t udst[KSL_UDP_ADDR_LEN];
                from_sockaddr(&ss, udst);
                ksl_udp_note_unreachable(u, udst, data, (uint32_t)r < sizeof data ? (uint32_t)r : (uint32_t)sizeof data,
                                         port ? KSL_UNREACH_PORT : KSL_UNREACH_HOST);
                continue;
            }
            if (!ptb || ee.ee_info < 68 || ee.ee_info > 65535 || m.msg_namelen == 0)
                continue;
            uint8_t dst[KSL_UDP_ADDR_LEN];
            from_sockaddr(&ss, dst);
            ksl_udp_push_ptb(u, data, (uint32_t)r < sizeof data ? (uint32_t)r : (uint32_t)sizeof data, dst, ee.ee_info);
        }
    }
    return 0;
}
#else
static int drain_errqueue(ksl_udp *u, int fd) {
    (void)u;
    (void)fd;
    return ENOTSUP;
} /* Apple: no error queue to read; an unconnected socket gets no ICMP */
#endif
/* nanoseconds since an arbitrary fixed point, never going back */
static int64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
/* datagrams taken in a row without filling a slot (empty, link-local source, truncated, larger than the slot) between two looks
   at the clock */
#define DROP_CHECK 64
/* the address a datagram was sent to, from IP_PKTINFO (ipi_addr: the header's destination, as quinn-udp unix.rs decode_recv and quic-go
   sys_conn_oob.go ReadPacket) or IPV6_PKTINFO (v4-mapped on a dual-stack socket: family 4); the port is the socket's. 0 when not one of them */
/* spec: set to 1 (local, ipi_spec_dst == ipi_addr, which Linux fills only for a destination that is an address of this host, RTN_LOCAL;
   a subnet-directed broadcast gets the receiving interface's address) or 2 (not local) when an IP_PKTINFO cmsg was read */
static int pktinfo_dst(const struct cmsghdr *c, uint8_t dst[KSL_UDP_ADDR_LEN], int *spec) {
    if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO &&
        c->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
        struct in_pktinfo pi;
        memcpy(&pi, CMSG_DATA(c), sizeof pi);
        memset(dst, 0, KSL_UDP_ADDR_LEN);
        dst[0] = 4;
        memcpy(dst + 3, &pi.ipi_addr, 4);
        *spec = memcmp(&pi.ipi_spec_dst, &pi.ipi_addr, 4) == 0 ? 1 : 2;
    } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO &&
               c->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
        struct in6_pktinfo pi;
        memcpy(&pi, CMSG_DATA(c), sizeof pi);
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof ss);
        ss.ss_family = AF_INET6;
        memcpy(&((struct sockaddr_in6 *)&ss)->sin6_addr, &pi.ipi6_addr, 16);
        if (*spec && IN6_IS_ADDR_V4MAPPED(&pi.ipi6_addr))
            return 1;            /* the IP_PKTINFO of the same datagram already said it */
        from_sockaddr(&ss, dst); /* unmaps */
    } else
        return 0;
    return 1;
}
#ifdef __APPLE__
/* Darwin fills no ipi_spec_dst on receive. The interfaces' IPv4 addresses and broadcast addresses are read (getifaddrs) at most once a
   second and kept for 10 s: a destination among the addresses is one to answer from, whatever interface calls it its broadcast address
   (an alias with a 255.255.255.255 netmask, or the upper one of a /31, has its own address there); one among the broadcast addresses
   alone is not, and an unseen one rereads the interfaces if a second has passed, else is unknown until then. So the receive thread
   reads the interfaces at most once a second whatever arrives (a flood of broadcasts, datagrams to many addresses), and a known
   address costs a table scan */
static int find4(uint8_t (*t)[4], int n, const uint8_t a[4]) {
    for (int k = 0; k < n; k++)
        if (!memcmp(t[k], a, 4))
            return 1;
    return 0;
}
/* appends an address to a table, which doubles when full; without memory it is left out, so a datagram to it has an unknown destination */
static void add4(uint8_t (**t)[4], int *n, int *cap, const void *a) {
    if (*n == *cap) {
        int more = *cap ? *cap * 2 : 16;
        void *p = realloc(*t, (size_t)more * sizeof **t);
        if (!p)
            return;
        *t = p;
        *cap = more;
    }
    memcpy((*t)[(*n)++], a, 4);
}
static void read_ifs(ksl_udp *u, int64_t now) {
    u->ifs_at = now;
    u->if_n_addr = u->if_n_bcast = 0;
    struct ifaddrs *ifs = NULL, *i;
#ifdef KSL_TEST
    if (ksl_test_udp_ifs)
        ifs = ksl_test_udp_ifs;
    else
#endif
        if (getifaddrs(&ifs) != 0)
        return; /* unreadable: every destination unknown until the next look */
    for (i = ifs; i; i = i->ifa_next) {
        if (!(i->ifa_flags & IFF_UP) || !i->ifa_addr || i->ifa_addr->sa_family != AF_INET)
            continue;
        add4(&u->if_addr, &u->if_n_addr, &u->if_cap_addr, &((struct sockaddr_in *)i->ifa_addr)->sin_addr);
        if ((i->ifa_flags & IFF_BROADCAST) && i->ifa_broadaddr && i->ifa_broadaddr->sa_family == AF_INET)
            add4(&u->if_bcast, &u->if_n_bcast, &u->if_cap_bcast, &((struct sockaddr_in *)i->ifa_broadaddr)->sin_addr);
    }
#ifdef KSL_TEST
    if (ifs == ksl_test_udp_ifs)
        return;
#endif
    freeifaddrs(ifs);
}
/* 1 an address of this host, 0 a broadcast address only, -1 neither, by the table as it is */
static int if_kind(ksl_udp *u, const uint8_t a[4]) {
    return find4(u->if_addr, u->if_n_addr, a) ? 1 : find4(u->if_bcast, u->if_n_bcast, a) ? 0 : -1;
}
static int v4_unicast(ksl_udp *u, const uint8_t a[4]) {
    int64_t now = now_ns(), age = now - u->ifs_at;
    if (!u->ifs_at || age > 10 * (int64_t)1000000000) {
        read_ifs(u, now);
        age = 0;
    }
    int kind = if_kind(u, a);
    if (kind >= 0)
        return kind;
    if (age < (int64_t)1000000000)
        return 0; /* unseen, and the interfaces were read within the second: unknown */
    read_ifs(u, now);
    return if_kind(u, a) == 1;
}
#endif
/* the destination as reported: unknown (all zero) when it is no address to answer from — multicast, limited or subnet-directed broadcast
   (QUIC is unicast; a reply from such a source is refused by Linux and could leave spoofed elsewhere), IPv6 link-local (no scope id in
   the address format), or an IPv4 destination this platform cannot vouch for; else the socket's port added */
static void finish_dst(ksl_udp *u, uint8_t dst[KSL_UDP_ADDR_LEN], int spec) {
    if (!dst[0])
        return;
    int bad = (dst[0] == 4 &&
               ((dst[3] & 0xf0) == 0xe0 || (dst[3] == 255 && dst[4] == 255 && dst[5] == 255 && dst[6] == 255))) ||
              (dst[0] == 6 && (dst[3] == 0xff || (dst[3] == 0xfe && (dst[4] & 0xc0) == 0x80)));
#ifdef __linux__
    if (!bad && dst[0] == 4)
        bad = !u->v4_spec || spec != 1;
#else
    (void)spec;
    if (!bad && dst[0] == 4)
        bad = !v4_unicast(u, dst + 3);
#endif
    if (bad) {
        memset(dst, 0, KSL_UDP_ADDR_LEN);
        return;
    }
    dst[1] = u->local[1];
    dst[2] = u->local[2];
}
int ksl_udp_recv(ksl_udp *u, uint8_t *const *bufs, const uint32_t *caps, uint32_t *lens, uint8_t *addrs, uint8_t *ecnv,
                 uint32_t n, uint32_t *received, int timeout_ms) {
    return ksl_udp_recv_dst(u, bufs, caps, lens, addrs, NULL, ecnv, n, received, timeout_ms);
}
int ksl_udp_recv_dst(ksl_udp *u, uint8_t *const *bufs, const uint32_t *caps, uint32_t *lens, uint8_t *addrs,
                     uint8_t *dsts, uint8_t *ecnv, uint32_t n, uint32_t *received, int timeout_ms) {
    if (u && u->base) { /* a sender clone: the socket's receiver alone reads */
        err_lock(u);
        u->last_errno = KSL_E_NOT_SUPPORTED;
        snprintf(u->last_msg, KSL_MSG, "ksl_udp_recv: a sender clone does not receive");
        err_unlock(u);
        if (received)
            *received = 0;
        return KSL_ERROR;
    }
    if (!u || KSL_ALOAD(u->closed))
        return KSL_ERROR;
    *received = 0;
    if (!n)
        return KSL_OK;
    /* counted before closed is read again: ksl_udp_shutdown sets closed and ksl_udp_close then waits while in_recv > 0 (both
       sequentially consistent), so a receiver either sees closed here and leaves, or is counted and waited for. Counted only
       after the check above, a receiver between that check and the count was invisible to the close, which freed the socket
       under it */
    __atomic_add_fetch(&u->in_recv, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&u->closed, __ATOMIC_SEQ_CST)) {
        __atomic_sub_fetch(&u->in_recv, 1, __ATOMIC_SEQ_CST);
        return KSL_ERROR;
    }
#ifdef KSL_TEST
    if (ksl_test_udp_recv_entered)
        ksl_test_udp_recv_entered();
#endif
    uint32_t filled = hand_out(u, bufs, caps, lens, addrs, dsts, ecnv, n, 0);
    int rc = KSL_OK;
    uint32_t dropped = 0, refused = 0; /* refused: reads in a row that answered an errno other than "empty" */
    /* the timeout is one deadline for the whole call, as in ksl_udp_win.c: a datagram dropped below does not restart the wait, else
       a trickle of empty datagrams (any off-path sender, spoofed or not) keeps the call from ever answering KSL_WANT_READ */
    const int64_t deadline = timeout_ms > 0 ? now_ns() + (int64_t)timeout_ms * 1000000 : 0;
    /* a split socket (KSL_UDP_SPLIT) reads both descriptors: the one it is on until it is empty (EAGAIN), then the other, and polls
       only when both are; each call starts on the other one than the last ended on, so a flood on one family delays the other by
       one call at most */
    const int fds[2] = {u->fd, u->fd4};
    const int nfd = u->fd4 >= 0 ? 2 : 1;
    int cur = nfd == 2 ? u->rx_next : 0, empty = 0;
    /* recvmsg first, poll only when the queue is empty and nothing was taken yet: one system call per datagram, not two (a sender
       whose datagrams arrive one by one, without GSO, cost a poll and a recvmsg each) */
    while (filled < n) {
        if (KSL_ALOAD(u->closed)) {
            rc = KSL_ERROR;
            break;
        }
        /* a run of datagrams that all get dropped (from a sender faster than the drain, so recvmsg never answers EAGAIN) still ends
           at the deadline; a call that may not wait (timeout 0) or already holds datagrams stops after DROP_CHECK of them. Checked
           before recvmsg: a datagram once taken is always looked at, never lost to the bound */
        if (dropped >= DROP_CHECK && timeout_ms >= 0) {
            if (filled || timeout_ms == 0 || now_ns() >= deadline) {
                if (!filled)
                    rc = KSL_WANT_READ;
                break;
            }
            dropped = 0;
        }
        struct sockaddr_storage ss;
        struct iovec iov = {u->scratch, GRO_MAX};
        union {
            struct cmsghdr align;
            uint8_t b[256];
        } cb;
        uint8_t *cbuf = cb.b; /* aligned for CMSG_DATA */
        struct msghdr m;
        memset(&m, 0, sizeof m);
        m.msg_name = &ss;
        m.msg_namelen = sizeof ss;
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        m.msg_control = cbuf;
        m.msg_controllen = sizeof cb.b;
        ssize_t r = recv_msg(u, fds[cur], &m, MSG_DONTWAIT);
        KSL_COUNT(u->recvs);
        if (r < 0 && errno == EINTR)
            continue;
        refused = r < 0 && errno != EAGAIN && errno != EWOULDBLOCK ? refused + 1 : 0;
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            empty |= 1 << cur;
            if (nfd == 2 && !(empty & (1 << (cur ^ 1)))) {
                cur ^= 1; /* the other descriptor may hold some */
                continue;
            }
            if (filled || timeout_ms == 0) {
                if (!filled)
                    rc = KSL_WANT_READ;
                break;
            }
            int wait = timeout_ms;
            /* the time left rounded up to whole milliseconds: poll's unit; rounding down would answer before the timeout */
            if (timeout_ms > 0) {
                int64_t left = deadline - now_ns();
                if (left <= 0) {
                    rc = KSL_WANT_READ;
                    break;
                }
                wait = (int)((left + 999999) / 1000000);
            }
            /* a negative descriptor (no second socket, no wake pipe) is skipped by poll */
            struct pollfd pf[3] = {{u->fd, POLLIN, 0}, {u->fd4, POLLIN, 0}, {u->wake[0], POLLIN, 0}};
            KSL_COUNT(u->waits);
            int pr = poll(pf, 3, wait);
            KSL_COUNT(u->polls);
            if (pr == 0) {
                rc = KSL_WANT_READ;
                break;
            }
            if (pr < 0) {
                if (errno == EINTR)
                    continue;
                set_err(u, errno, "poll");
                rc = KSL_ERROR;
                break;
            }
            if (pf[2].revents) {
                rc = KSL_ERROR;
                break;
            } /* closed from another thread */
            /* POLLERR: the error queue holds something; draining it is progress, and it counts toward the drop bound so a flood of
               ICMP still ends the call at its deadline */
            empty = 0;
            for (int k = 0; k < nfd; k++)
                if (pf[k].revents & POLLERR) {
                    drain_errqueue(u, fds[k]);
                    dropped++;
                }
            if (nfd == 2 && !(pf[cur].revents & POLLIN) && (pf[cur ^ 1].revents & POLLIN))
                cur ^= 1;
            continue;
        }
        if (r < 0) {
            int e = errno;
            /* an ICMP error about an earlier datagram (sk_err, which recvmsg reports once), not a broken socket: drain the queue it
               came with and go on. Without a queue to read (Apple, or a policy that refuses that read too) only an error that is gone
               at the next read is passed over; one that stays is the socket's own (EACCES), and the call must not turn on it */
            if (icmp_errno(e) && (drain_errqueue(u, fds[cur]) == 0 || refused == 1)) {
                dropped++;
                continue;
            }
            set_err(u, e, "recvmsg");
            rc = filled ? KSL_OK : KSL_ERROR;
            break;
        }
        if (m.msg_flags & MSG_TRUNC) {
            dropped++;
            continue;
        } /* bigger than the scratch: dropped whole */
        uint32_t gso = 0;
        uint8_t mark = 0;
        uint8_t dst[KSL_UDP_ADDR_LEN] = {0};
        int spec = 0;
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
            if (u->pktinfo && pktinfo_dst(c, dst, &spec))
                continue;
#ifdef __linux__
            if (c->cmsg_level == SOL_UDP && c->cmsg_type == UDP_GRO) {
                int g;
                memcpy(&g, CMSG_DATA(c), sizeof g);
                if (g > 0)
                    gso = (uint32_t)g;
            } else
#endif
                /* Darwin labels the received TOS cmsg IP_RECVTOS (one byte), Linux IP_TOS; as in msquic datapath_kqueue.c and quic-go sys_conn_helper_darwin.go */
                if ((c->cmsg_level == IPPROTO_IP && (c->cmsg_type == IP_TOS || c->cmsg_type == IP_RECVTOS)) ||
                    (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS)) {
                    int tos = 0;
                    if (c->cmsg_len >= CMSG_LEN(sizeof(int)))
                        memcpy(&tos, CMSG_DATA(c), sizeof tos);
                    else
                        tos = *(uint8_t *)CMSG_DATA(c);
                    mark = (uint8_t)(tos & 3);
                }
        }
        if (u->pktinfo)
            finish_dst(u, dst, spec);
        u->pend_off = 0;
        u->pend_len = (uint32_t)r;
        u->pend_seg = gso;
        from_sockaddr(&ss, u->pend_addr);
        memcpy(u->pend_dst, dst, KSL_UDP_ADDR_LEN);
        u->pend_ecn = mark;
        if (r == 0) {
            u->pend_len = 0;
            dropped++;
            continue;
        } /* an empty datagram carries nothing for QUIC */
        if (ss.ss_family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&((struct sockaddr_in6 *)&ss)->sin6_addr)) {
            __atomic_add_fetch(&u->link_local, gso ? ((uint32_t)r + gso - 1) / gso : 1, __ATOMIC_RELAXED);
            u->pend_len = 0;
            dropped++;
            continue;
        } /* the address format has no scope id: no reply could reach a link-local peer */
        uint32_t before = filled;
        filled = hand_out(u, bufs, caps, lens, addrs, dsts, ecnv, n, filled);
        if (filled > before)
            dropped = 0;
        else
            dropped++; /* a datagram whose every segment was larger than its slot: one drop */
    }
    if (nfd == 2)
        u->rx_next = cur ^ 1;
    *received = filled;
    __atomic_sub_fetch(&u->in_recv, 1, __ATOMIC_SEQ_CST);
    return rc;
}

/* ---- one thread waits for many sockets (ksl_udp_waiter) ---- */
struct ksl_udp_waiter {
    int wake[2];
    struct pollfd *pf; /* the waiting thread's: the wake pipe first, then up to three per socket */
    uint32_t cap;
};
#define WAIT_SLICE_MS                                                                                                  \
    50 /* a socket without a wake pipe (Linux, out of descriptors): its shutdown is seen within a slice */
ksl_udp_waiter *ksl_udp_waiter_new(void) {
    ksl_udp_waiter *w = calloc(1, sizeof *w);
    if (!w)
        return NULL;
    if (pipe(w->wake) != 0) {
        free(w);
        return NULL;
    }
    ksl_live_add(KSL_LIVE_WAKE, 2);
    for (int k = 0; k < 2; k++) {
        int fl = fcntl(w->wake[k], F_GETFL);
        if (fl < 0 || fcntl(w->wake[k], F_SETFL, fl | O_NONBLOCK) != 0 || fcntl(w->wake[k], F_SETFD, FD_CLOEXEC) != 0) {
            ksl_udp_waiter_free(w);
            return NULL;
        }
    }
    return w;
}
void ksl_udp_waiter_wake(ksl_udp_waiter *w) {
    if (!w)
        return;
    uint8_t b = 1;
    ssize_t r = write(w->wake[1], &b, 1); /* a full pipe is readable: the wait ends all the same */
    (void)r;
}
void ksl_udp_waiter_free(ksl_udp_waiter *w) {
    if (!w)
        return;
    ksl_live_add(KSL_LIVE_WAKE, -2);
    close(w->wake[0]);
    close(w->wake[1]);
    free(w->pf);
    free(w);
}
int ksl_udp_wait(ksl_udp_waiter *w, ksl_udp *const *us, uint32_t n, uint8_t *ready, int timeout_ms) {
    if (!w || n > KSL_UDP_WAIT_MAX || (n && (!us || !ready)))
        return KSL_ERROR;
    if (w->cap < 3 * n + 1) {
        struct pollfd *pf = realloc(w->pf, (3 * (size_t)n + 1) * sizeof *pf);
        if (!pf)
            return KSL_ERROR;
        w->pf = pf;
        w->cap = 3 * n + 1;
    }
    /* only open descriptors go in: poll refuses more entries than the process may have descriptors, whatever is in them */
    struct pollfd *pf = w->pf;
    nfds_t nf = 0;
    int count = 0, sliced = 0;
    pf[nf++] = (struct pollfd){w->wake[0], POLLIN, 0};
    for (uint32_t i = 0; i < n; i++) {
        const ksl_udp *u = us[i];
        ready[i] = !u || ksl_udp_down(u);
        if (ready[i]) {
            count++;
            continue;
        }
        pf[nf++] = (struct pollfd){u->fd, POLLIN, 0};
        if (u->fd4 >= 0)
            pf[nf++] = (struct pollfd){u->fd4, POLLIN, 0};
        if (u->wake[0] >= 0)
            pf[nf++] = (struct pollfd){u->wake[0], POLLIN, 0};
        else
            sliced = 1;
    }
    int wait = count ? 0 : timeout_ms;
    if (sliced && (wait < 0 || wait > WAIT_SLICE_MS))
        wait = WAIT_SLICE_MS;
    int r = poll(pf, nf, wait);
    if (r < 0)
        return errno == EINTR ? count : KSL_ERROR;
    if (r == 0)
        return count;
    if (pf[0].revents) {
        uint8_t d[64];
        while (read(w->wake[0], d, sizeof d) == (ssize_t)sizeof d) {
        }
    }
    const struct pollfd *p = pf + 1;
    for (uint32_t i = 0; i < n; i++) {
        ksl_udp *u = us[i];
        if (ready[i])
            continue;
        int any = p->revents;
        if (p->revents & POLLERR)
            drain_errqueue(u, u->fd);
        p++;
        if (u->fd4 >= 0) {
            any |= p->revents;
            if (p->revents & POLLERR)
                drain_errqueue(u, u->fd4);
            p++;
        }
        if (u->wake[0] >= 0)
            any |= (p++)->revents;
        if (any) {
            ready[i] = 1;
            count++;
        }
    }
    return count;
}

#elif !defined(_WIN32) /* neither Linux, Apple nor Windows (ksl_udp_win.c): the portable DatagramIo does the work */
int ksl_udp_recv(ksl_udp *u, uint8_t *const *bufs, const uint32_t *caps, uint32_t *lens, uint8_t *addrs, uint8_t *ecn,
                 uint32_t n, uint32_t *received, int timeout_ms) {
    (void)u;
    (void)bufs;
    (void)caps;
    (void)lens;
    (void)addrs;
    (void)ecn;
    (void)n;
    (void)timeout_ms;
    if (received)
        *received = 0;
    return KSL_ERROR;
}
int ksl_udp_recv_dst(ksl_udp *u, uint8_t *const *bufs, const uint32_t *caps, uint32_t *lens, uint8_t *addrs,
                     uint8_t *dsts, uint8_t *ecn, uint32_t n, uint32_t *received, int timeout_ms) {
    (void)dsts;
    return ksl_udp_recv(u, bufs, caps, lens, addrs, ecn, n, received, timeout_ms);
}
ksl_udp_waiter *ksl_udp_waiter_new(void) {
    return NULL;
}
int ksl_udp_wait(ksl_udp_waiter *w, ksl_udp *const *us, uint32_t n, uint8_t *ready, int timeout_ms) {
    (void)w;
    (void)us;
    (void)n;
    (void)ready;
    (void)timeout_ms;
    return KSL_ERROR;
}
void ksl_udp_waiter_wake(ksl_udp_waiter *w) {
    (void)w;
}
void ksl_udp_waiter_free(ksl_udp_waiter *w) {
    (void)w;
}
#endif

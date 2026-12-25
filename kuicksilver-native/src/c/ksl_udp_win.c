/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Accelerated UDP for Windows (ADR-0006): the ksl_udp_* contract of ksl.h over Winsock. WSASendMsg / WSARecvMsg (from
 * SIO_GET_EXTENSION_FUNCTION_POINTER), ECN through the IP_ECN / IPV6_ECN socket option and per-message cmsg, DF through
 * IP_DONTFRAGMENT / IPV6_DONTFRAG (+ IP_MTU_DISCOVER = PROBE where the system has it), USO (UDP_SEND_MSG_SIZE) and URO
 * (UDP_RECV_MAX_COALESCED_SIZE) only where the system answers the probe. Readiness is WSAPoll over the socket and a wake socket
 * (a loopback UDP socket connected to itself): no pipes on Windows. IPv6 sockets are dual-stack; v4-mapped peers are reported and
 * addressed as family 4. A wildcard 0.0.0.0 opens the same dual-stack socket on :: (as ksl_udp.c and NIO), so a client bound to
 * 0.0.0.0:0 reaches IPv6 servers too; without IPv6 it falls back to AF_INET. DF is IP_DONTFRAGMENT / IPV6_DONTFRAG, as msquic
 * sets it; IP_MTU_DISCOVER = PROBE is added where the system takes it (some Windows 11 builds refuse the option, msquic never
 * sets it) and WSAEMSGSIZE on a send only loses that slot, so a cached path MTU never fails the socket. REUSEPORT is never granted: SO_REUSEADDR on Windows lets another socket take the port over, so the
 * socket is bound with SO_EXCLUSIVEADDRUSE instead. Options and their order cross-checked with msquic
 * src/platform/datapath_winuser.c. The whole file is Windows-only; the other platforms live in ksl_udp*.c. */
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN 1
#endif
#if !defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0600
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600 /* WSAPoll, WSASendMsg */
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include "ksl_internal.h"
#include <stdio.h>
#include <string.h>

/* Windows SDK values the older mingw-w64 headers lack (ws2ipdef.h, ws2tcpip.h, mstcpip.h) */
#ifndef IP_ECN
#define IP_ECN 50
#endif
#ifndef IPV6_ECN
#define IPV6_ECN 50
#endif
#ifndef IP_MTU_DISCOVER
#define IP_MTU_DISCOVER 71
#endif
#ifndef IPV6_MTU_DISCOVER
#define IPV6_MTU_DISCOVER 71
#endif
#ifndef IP_PMTUDISC_PROBE
#define IP_PMTUDISC_PROBE 3
#endif
#ifndef UDP_SEND_MSG_SIZE
#define UDP_SEND_MSG_SIZE 2
#endif
#ifndef UDP_RECV_MAX_COALESCED_SIZE
#define UDP_RECV_MAX_COALESCED_SIZE 3
#endif
#ifndef UDP_COALESCED_INFO
#define UDP_COALESCED_INFO 3
#endif
#ifndef SIO_UDP_NETRESET
#define SIO_UDP_NETRESET _WSAIOW(IOC_VENDOR, 15)
#endif
#ifndef MSG_BCAST
#define MSG_BCAST 0x400
#endif
#ifndef MSG_MCAST
#define MSG_MCAST 0x800
#endif
#ifndef WSA_FLAG_NO_HANDLE_INHERIT
#define WSA_FLAG_NO_HANDLE_INHERIT 0x80
#endif

#define GRO_MAX 65535
/* the most UDP payload one IP datagram carries, which a USO send must not exceed: IPv4 65535 - 20 - 8, IPv6 65535 - 8 */
#define GSO_JOIN_MAX(addr) ((addr)[0] == 4 ? 65507u : 65527u)
#define URO_MAX (GRO_MAX - 48) /* coalesced payload never exceeds the scratch buffer (IPv6 + UDP headers off 64 KiB) */
#define GSO_SEGMENTS 64
#define WAKE_SLICE_MS 50 /* without a wake socket, a blocked receive notices a shutdown within one slice */

struct ksl_udp {
    SOCKET fd, wake;
    /* KSL_UDP_SPLIT: the AF_INET socket on 0.0.0.0 beside the IPV6_V6ONLY one (fd) on the same port, which IPv4 traffic uses;
       INVALID_SOCKET otherwise (as ksl_udp_internal.h's fd4) */
    SOCKET fd4;
    int rx_next; /* receiver thread only, a split socket: the socket its next read prefers (0 fd, 1 fd4), in turn */
    int v6only_needed; /* ksl_udp_open only: the IPv6 socket open_bound makes is a split's IPv6 half, IPV6_V6ONLY must take */
    int family;
    struct sockaddr_in wake_sa;
    LPFN_WSARECVMSG recv_msg;
    LPFN_WSASENDMSG send_msg;
    uint32_t requested, granted;
    uint16_t gso_max;
    uint16_t batch;
    int gso_on, ecn_cmsg_on, df_probe,
        dual; /* df_probe: IP_MTU_DISCOVER = PROBE taken; dual: AF_INET6 on :: for a 0.0.0.0 bind */
    int pktinfo; /* KSL_UDP_PKTINFO granted: destinations from the IP_PKTINFO / IPV6_PKTINFO cmsg, sources sent the same way */
    int ce_refused; /* Windows refused the CE codepoint in the IP_ECN / IPV6_ECN cmsg (WSAEINVAL): CE leaves unmarked, ECT stays on */
    uint32_t last_errno;
    char last_msg[KSL_MSG];
    SRWLOCK err_mu; /* err_mu guards the pair; initialised in ksl_udp_open */
    uint8_t local[KSL_UDP_ADDR_LEN];
    /* the receiver thread owns scratch (a URO train and its segments not yet handed out), the sender thread owns tx (a joined USO run) */
    uint8_t *scratch;
    uint8_t *tx;
    uint32_t pend_off, pend_len, pend_seg;
    uint8_t pend_addr[KSL_UDP_ADDR_LEN];
    uint8_t pend_dst[KSL_UDP_ADDR_LEN];
    uint8_t pend_ecn;
    int closed,
        in_recv; /* atomics: closed with KSL_ALOAD and the exchange in ksl_udp_shutdown, in_recv with __atomic_* */
    uint32_t sends, recvs, gso_fallbacks, waits; /* waits: before each WSAPoll (KSL_UDP_GET_WAITS) */
    uint64_t link_local; /* datagrams dropped for their link-local source (KSL_UDP_GET_LINK_LOCAL), an atomic */
    volatile LONG64 emsgsize;
    volatile LONG emsgsize_last; /* sends lost to WSAEMSGSIZE (ksl_udp_emsgsize) */
    volatile LONG64 refused;     /* sends lost because Winsock refused them (ksl_udp_refused) */
    volatile LONG refused_errno; /* the code of the latest, 0: WSAEMSGSIZE */
    /* sender clones (ksl_udp_sender, as ksl_udp_internal.h): base is the socket a clone sends on (NULL on the socket ksl_udp_open
       made); refs, on that socket, counts its owner and its clones not yet closed (__atomic). WSASendMsg is safe from several
       threads on one SOCKET; each clone has its own tx */
    struct ksl_udp *base;
    int refs;
#ifdef KSL_TEST
    int fail_next_gso, fail_next_send, fail_next_recv, fake_pollerr;
    uint32_t polls; /* error injection, test builds only */
#endif
};

/* the socket this object sends on is shut down: its own shutdown, or for a clone the socket's */
static int udp_down(const ksl_udp *u) {
    return KSL_ALOAD(u->closed) || (u->base && KSL_ALOAD(u->base->closed));
}
static void be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
static void be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
/* the sender and the receiver thread both record errors and ksl_udp_get reads them: err_mu keeps errno and text one error's (as in
   ksl_udp_internal.h; an SRWLOCK needs no destruction) */
static void err_lock(ksl_udp *u) {
    AcquireSRWLockExclusive(&u->err_mu);
}
static void err_unlock(ksl_udp *u) {
    ReleaseSRWLockExclusive(&u->err_mu);
}
static void set_err(ksl_udp *u, int e, const char *what) {
    char m[KSL_MSG];
    snprintf(m, sizeof m, "%s: WSA error %d", what, e);
    err_lock(u);
    u->last_errno = (uint32_t)e;
    memcpy(u->last_msg, m, KSL_MSG);
    err_unlock(u);
}

/* setsockopt for Don't Fragment: 1 when it took; a refusal that says nothing about the system's DF support (WSAENETDOWN: the
   network subsystem failed; WSAENOBUFS: no buffer space) is kept in *transient, so the open fails as that failure (it may
   pass next time) instead of reporting a socket without DF, which callers take as lasting. */
static int df_opt(SOCKET s, int level, int opt, const BOOL *v, int *transient) {
    if (setsockopt(s, level, opt, (const char *)v, sizeof *v) == 0)
        return 1;
    int e = WSAGetLastError();
    if (e == WSAENETDOWN || e == WSAENOBUFS)
        *transient = e;
    return 0;
}

#define DF_STEP "Don't Fragment setsockopt"
#ifdef KSL_TEST
static int no_df_v4_mapped_for_test; /* simulates a system refusing IP_DONTFRAGMENT on the v4-mapped half, for good */
void ksl_udp_no_df_v4_mapped_for_test(int on) {
    no_df_v4_mapped_for_test = on;
}
static int no_df_inet_for_test; /* simulates a system refusing IP_DONTFRAGMENT on an AF_INET socket, for good */
void ksl_udp_no_df_inet_for_test(int on) {
    no_df_inet_for_test = on;
}
static int
    transient_df_inet_for_test; /* simulates a transient refusal (WSAENOBUFS) of IP_DONTFRAGMENT on an AF_INET socket */
void ksl_udp_transient_df_inet_for_test(int on) {
    transient_df_inet_for_test = on;
}
static int
    no_inet_for_test; /* simulates WSASocketW(AF_INET) failing: 1 with WSAEAFNOSUPPORT, another value with that error */
void ksl_udp_no_inet_for_test(int on) {
    no_inet_for_test = on;
}
static int no_df_v6_for_test; /* simulates a system refusing IPV6_DONTFRAG on any AF_INET6 socket, for good */
void ksl_udp_no_df_v6_for_test(int on) {
    no_df_v6_for_test = on;
}
static int
    split_port_for_test; /* the port the first try of a port-0 split takes, as if Windows had given it to the IPv6 half */
void ksl_udp_split_port_for_test(int port) {
    split_port_for_test = port;
}
static int refuse_v6only_for_test; /* simulates a system refusing IPV6_V6ONLY (WSAEINVAL) on every AF_INET6 socket */
void ksl_udp_refuse_v6only_for_test(int on) {
    refuse_v6only_for_test = on;
}
static uint32_t split_retries_for_test; /* port-0 splits that gave a port up because IPv4 holds it (open_split) */
uint32_t ksl_udp_split_retries_for_test(void) {
    return __atomic_load_n(&split_retries_for_test, __ATOMIC_RELAXED);
}
#endif
/* DF on, and where the system has it PROBE: no path MTU cache drives the sizes (quic-go CVE-2024-53259). Per half the socket
   carries (v4_half: IPv4 traffic, AF_INET or v4-mapped; an AF_INET6 socket always has the IPv6 half): DF (IP_DONTFRAGMENT /
   IPV6_DONTFRAG) must take; PROBE where the system takes it, else that half is in DO mode. DF is set before bind, as msquic does;
   PROBE too (msquic never sets it), as the JDK's socket gets both, unbound, from ksl_udp_fd_df_probe. Observed on Windows
   Server 2025: a socket bound to ::1 got no DF when both halves were asked for after the bind, though one on :: got both;
   which option it refused was not reported. 0 on a transient refusal (*transient, see
   df_opt): not a verdict on DF, the open fails as that error (KslException, not a refused bind), so the caller's lack of DF is
   not permanent. Not covered by tools/c-test.sh: Winsock offers no way to make setsockopt fail so, and the mingw test binary
   runs only on a Windows host. */
static int set_df(ksl_udp *u, SOCKET fd, int v4_half, int *transient) {
    BOOL yes = TRUE;
    int probe = IP_PMTUDISC_PROBE, df = 1, p4 = 1, p6 = 1;
    u->granted &= ~(uint32_t)(KSL_UDP_DF | KSL_UDP_DF_DO); /* nothing left from a dual-stack attempt that failed */
    u->df_probe = 0;
    if (u->family == AF_INET6) {
        df = df_opt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &yes, transient);
#ifdef KSL_TEST
        if (no_df_v6_for_test)
            df = 0;
#endif
        p6 = setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, (const char *)&probe, sizeof probe) == 0;
    }
    if (v4_half) {
        int df4 = df_opt(fd, IPPROTO_IP, IP_DONTFRAGMENT, &yes, transient);
#ifdef KSL_TEST
        if ((u->family == AF_INET6 && no_df_v4_mapped_for_test) || (u->family == AF_INET && no_df_inet_for_test))
            df4 = 0;
        if (u->family == AF_INET && transient_df_inet_for_test) {
            df4 = 0;
            *transient = WSAENOBUFS;
        }
#endif
        df = df4 && df;
        p4 = setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, (const char *)&probe, sizeof probe) == 0;
    }
    if (!df && *transient)
        return 0;
    u->df_probe = p4 && p6;
    if (df) /* DF alone where PROBE is refused on a half: what msquic runs with, reported as DO */
        u->granted |= KSL_UDP_DF | (u->df_probe ? 0 : KSL_UDP_DF_DO);
    return 1;
}

static void fail(uint32_t *err, uint32_t code, char *msg, size_t msglen, const char *what, int wsa) {
    if (err)
        *err = code;
    if (msg && msglen)
        snprintf(msg, msglen, "%s: WSA error %d", what, wsa);
}

/* WSAStartup once per process (reference counted by Winsock; never undone, like the OpenSSL init). Kotlin/Native code reaches
   getaddrinfo (ktor-network's InetSocketAddress.resolveAddress) before any socket exists, and ktor-network starts Winsock only
   when it creates a socket: every Winsock call before that failed with WSANOTINITIALISED (10093). The Kotlin/Native runtime
   starts it before any Kotlin code runs (an eager property in kuicksilver-native's mingwMain, `who` 1); ksl_init (2) and
   ksl_udp_open (3) start it too, for the JVM's dll and C callers. Never from a C constructor: in a DLL (a Kotlin/Native
   sharedLib, the JNI dll) constructors run under the loader lock, where WSAStartup must not be called.
   A host that calls WSACleanup once more than its own WSAStartup takes our reference away: ksl_udp_open then sees
   WSANOTINITIALISED, starts Winsock once more and retries (wsa_restart). */
static volatile LONG wsa_state = 0; /* 0 not started, 1 starting, 2 ready, 3 failed */
static volatile LONG wsa_first = 0; /* who started it first */
int ksl_win_sockets_start(int who) {
    LONG s = InterlockedCompareExchange(&wsa_state, 1, 0);
    if (s == 0) {
        WSADATA d;
        LONG r = WSAStartup(MAKEWORD(2, 2), &d) == 0 ? 2 : 3;
        if (r == 2)
            InterlockedCompareExchange(&wsa_first, (LONG)who, 0);
        InterlockedExchange(&wsa_state, r);
        return r == 2;
    }
    while ((s = InterlockedCompareExchange(&wsa_state, 1, 1)) == 1)
        Sleep(0);
    return s == 2;
}
int ksl_win_sockets_started_by(void) {
    return (int)InterlockedCompareExchange(&wsa_first, 0, 0);
}
int ksl_win_sockets_init(void) {
    return ksl_win_sockets_start(2);
} /* ksl_init */
/* our reference was cleaned up by the host: forget the once-state and start again (other threads wait in ksl_win_sockets_start) */
static int wsa_restart(void) {
    InterlockedCompareExchange(&wsa_state, 0, 2);
    return ksl_win_sockets_start(3);
}
static int wsa_ready(void) {
    return ksl_win_sockets_start(3);
}

static int is_wildcard(const uint8_t *a) {
    for (int i = 3; i < (a[0] == 4 ? 7 : 19); i++)
        if (a[i])
            return 0;
    return 1;
}
#ifdef KSL_TEST
static int no_ipv6_for_test; /* simulates a host without IPv6: WSASocketW(AF_INET6) fails */
void ksl_udp_no_ipv6_for_test(int on) {
    no_ipv6_for_test = on;
}
#endif
static int is_mapped(const uint8_t *a16) {
    static const uint8_t pre[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return memcmp(a16, pre, 12) == 0;
}
/* the 20-byte address as this socket's sockaddr: family 4 on an IPv6 (dual-stack) socket becomes v4-mapped; -1 when the socket cannot reach that family */
static int to_sockaddr(const ksl_udp *u, const uint8_t a[KSL_UDP_ADDR_LEN], struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof *ss);
    if (u->family == AF_INET ||
        (u->fd4 != INVALID_SOCKET && a[0] == 4)) { /* a split socket's IPv4 goes through its AF_INET one */
        if (a[0] != 4)
            return -1;
        struct sockaddr_in *in = (struct sockaddr_in *)ss;
        in->sin_family = AF_INET;
        memcpy(&in->sin_port, a + 1, 2);
        memcpy(&in->sin_addr, a + 3, 4);
        return (int)sizeof *in;
    }
    struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)ss;
    in6->sin6_family = AF_INET6;
    memcpy(&in6->sin6_port, a + 1, 2);
    if (a[0] == 4) {
        uint8_t *p = (uint8_t *)&in6->sin6_addr;
        p[10] = 0xff;
        p[11] = 0xff;
        memcpy(p + 12, a + 3, 4);
    } else
        memcpy(&in6->sin6_addr, a + 3, 16);
    return (int)sizeof *in6;
}
static void from_sockaddr(const struct sockaddr_storage *ss, uint8_t a[KSL_UDP_ADDR_LEN]) {
    memset(a, 0, KSL_UDP_ADDR_LEN);
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)ss;
        a[0] = 4;
        memcpy(a + 1, &in->sin_port, 2);
        memcpy(a + 3, &in->sin_addr, 4);
        return;
    }
    const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)ss;
    const uint8_t *p = (const uint8_t *)&in6->sin6_addr;
    if (is_mapped(p)) {
        a[0] = 4;
        memcpy(a + 1, &in6->sin6_port, 2);
        memcpy(a + 3, p + 12, 4);
        return;
    }
    a[0] = 6;
    memcpy(a + 1, &in6->sin6_port, 2);
    memcpy(a + 3, p, 16);
}

/* a UDP socket on 127.0.0.1 connected to itself: shutdown sends it one byte, WSAPoll sees it; connected, it takes datagrams
   from itself only, and bound with SO_EXCLUSIVEADDRUSE, so no other local process can fake a wake-up */
static SOCKET open_wake(struct sockaddr_in *sa) {
    SOCKET w = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (w == INVALID_SOCKET)
        return w;
    memset(sa, 0, sizeof *sa);
    sa->sin_family = AF_INET;
    sa->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int sl = (int)sizeof *sa;
    u_long nb = 1;
    BOOL yes = TRUE;
    /* exclusive, as the data socket: a local process binding the port with SO_REUSEADDR could otherwise share it */
    if (setsockopt(w, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&yes, sizeof yes) != 0 ||
        bind(w, (struct sockaddr *)sa, sl) != 0 || getsockname(w, (struct sockaddr *)sa, &sl) != 0 ||
        connect(w, (struct sockaddr *)sa, sl) != 0 || ioctlsocket(w, FIONBIO, &nb) != 0) {
        closesocket(w);
        return INVALID_SOCKET;
    }
    return w;
}

/* IPV6_V6ONLY on [fd]: 0 when set, SOCKET_ERROR with the WSA error otherwise */
static int set_v6only(SOCKET fd, BOOL on) {
#ifdef KSL_TEST
    if (refuse_v6only_for_test) {
        WSASetLastError(WSAEINVAL);
        return SOCKET_ERROR;
    }
#endif
    return setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&on, sizeof on);
}
/* socket, the options bind needs first, bind: INVALID_SOCKET with the WSA error and the failed step. dual: AF_INET6 on :: with
   IPV6_V6ONLY off for a 0.0.0.0 request */
static SOCKET open_bound(ksl_udp *u, const uint8_t addr[KSL_UDP_ADDR_LEN], int dual, int *wsa, const char **step) {
    u->family = dual || addr[0] == 6 ? AF_INET6 : AF_INET;
    u->dual = dual;
    *step = "WSASocketW";
#ifdef KSL_TEST
    if ((u->family == AF_INET6 && no_ipv6_for_test) || (u->family == AF_INET && no_inet_for_test)) {
        *wsa = u->family == AF_INET && no_inet_for_test != 1 ? no_inet_for_test : WSAEAFNOSUPPORT;
        return INVALID_SOCKET;
    }
#endif
    /* overlapped, as socket() makes it: a synchronous socket handle serialises its operations, so a send waited for the receiving
       thread's WSAPoll to return (up to a whole receive slice per send) */
    SOCKET fd =
        WSASocketW(u->family, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (fd == INVALID_SOCKET && WSAGetLastError() == WSANOTINITIALISED && wsa_restart())
        fd = WSASocketW(u->family, SOCK_DGRAM, IPPROTO_UDP, NULL, 0,
                        WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT); /* once */
    if (fd == INVALID_SOCKET) {
        *wsa = WSAGetLastError();
        return fd;
    }
    GUID rg = WSAID_WSARECVMSG, sg = WSAID_WSASENDMSG;
    DWORD got = 0;
    if (WSAIoctl(fd, SIO_GET_EXTENSION_FUNCTION_POINTER, &rg, sizeof rg, &u->recv_msg, sizeof u->recv_msg, &got, NULL,
                 NULL) != 0 ||
        WSAIoctl(fd, SIO_GET_EXTENSION_FUNCTION_POINTER, &sg, sizeof sg, &u->send_msg, sizeof u->send_msg, &got, NULL,
                 NULL) != 0 ||
        !u->recv_msg || !u->send_msg) {
        *wsa = WSAGetLastError();
        *step = "WSARecvMsg/WSASendMsg";
        closesocket(fd);
        return INVALID_SOCKET;
    }
    BOOL yes = TRUE, no = FALSE;
    setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&yes,
               sizeof yes); /* nobody binds over this port (msquic does the same) */
    /* every IPv6 socket is dual-stack here, but the IPv6 half of a split (open_split), which must not take IPv4 */
    int v6only_off = u->family == AF_INET6 && !u->v6only_needed && set_v6only(fd, no) == 0;
    if (u->family == AF_INET6 && !v6only_off && (dual || (u->v6only_needed && set_v6only(fd, yes) != 0))) {
        *wsa = WSAGetLastError();
        *step = "IPV6_V6ONLY";
        closesocket(fd);
        return INVALID_SOCKET;
    }
    /* the IPv4 half: an AF_INET socket, or an AF_INET6 one that takes v4-mapped traffic (on ::, or on a v4-mapped address); one bound
       to another IPv6 address (::1) carries IPv6 alone, as ksl_udp.c counts it */
    int v4_half = u->family == AF_INET || (v6only_off && (dual || is_wildcard(addr) || is_mapped(addr + 3)));
    int transient = 0;
    if ((u->requested & KSL_UDP_DF) && !set_df(u, fd, v4_half, &transient)) {
        *wsa = transient;
        *step = DF_STEP;
        closesocket(fd);
        return INVALID_SOCKET;
    }
    uint8_t any6[KSL_UDP_ADDR_LEN] = {6};
    any6[1] = addr[1];
    any6[2] = addr[2]; /* :: on the requested port (0.0.0.0:P binds P) */
    struct sockaddr_storage ss;
    int sl = to_sockaddr(u, dual ? any6 : addr, &ss);
    if (bind(fd, (struct sockaddr *)&ss, sl) != 0) {
        *wsa = WSAGetLastError();
        *step = "bind";
        closesocket(fd);
        return INVALID_SOCKET;
    }
    return fd;
}

/* WSASocketW refused with e for a lasting reason: anything but a resource running out (WSAEMFILE, WSAENOBUFS, which may pass
   later: the open fails instead). The family missing (WSAEAFNOSUPPORT), a provider that is not there or fails
   (WSAEINVALIDPROVIDER, WSAEPROVIDERFAILEDINIT) and the like last: that family is done without, as before 0.3.0 */
static int socket_lasting(int e) {
    return e != WSAEMFILE && e != WSAENOBUFS;
}
#define NO_DF_STEP "no Don't Fragment" /* open_df: the socket got no DF for good and was closed */
static void wildcard_on(uint8_t a[KSL_UDP_ADDR_LEN], int family, uint16_t port) {
    memset(a, 0, KSL_UDP_ADDR_LEN);
    a[0] = (uint8_t)family;
    a[1] = (uint8_t)(port >> 8);
    a[2] = (uint8_t)port;
}
static uint16_t port_of_socket(SOCKET s) {
    struct sockaddr_storage ss;
    int sl = (int)sizeof ss;
    uint8_t a[KSL_UDP_ADDR_LEN];
    if (getsockname(s, (struct sockaddr *)&ss, &sl) != 0)
        return 0;
    from_sockaddr(&ss, a);
    return (uint16_t)((a[1] << 8) | a[2]);
}
/* open_bound, and with need_df a socket that got no DF (for a lasting reason: a transient one fails there) closed again,
   step NO_DF_STEP */
static SOCKET open_df(ksl_udp *u, const uint8_t addr[KSL_UDP_ADDR_LEN], int dual, int need_df, int *wsa,
                      const char **step) {
    SOCKET s = open_bound(u, addr, dual, wsa, step);
    if (s != INVALID_SOCKET && need_df && !(u->granted & KSL_UDP_DF)) {
        closesocket(s);
        *step = NO_DF_STEP;
        *wsa = 0;
        return INVALID_SOCKET;
    }
    return s;
}
/* KSL_UDP_SPLIT, as ksl_udp.c's open_split: an IPV6_V6ONLY socket on :: (u->fd), then an AF_INET one on 0.0.0.0 (u->fd4) on the
   port it got, each with DF where need_df. Port 0: a port held for IPv4 (WSAEADDRINUSE, or WSAEACCES under another socket's
   SO_EXCLUSIVEADDRUSE) is given up and another taken, up to 16 times. 0 when the IPv6 socket opened (u->fd4 INVALID_SOCKET when
   the AF_INET one got no DF for a lasting reason or IPv4 is missing, need_df only); -1 with *wsa and *step otherwise, nothing
   left open. Windows grants no SO_REUSEPORT, so no reuse group can be joined here. Afterwards u->granted holds the DF both
   took (DF when both have it, DF_DO when either is in DO mode); family AF_INET6, not dual */
static int open_split(ksl_udp *u, const uint8_t addr[KSL_UDP_ADDR_LEN], int need_df, int *wsa, const char **step) {
    uint16_t want = (uint16_t)((addr[1] << 8) | addr[2]);
    for (int tries = 0; tries < 16; tries++) {
        uint8_t a6[KSL_UDP_ADDR_LEN], a4[KSL_UDP_ADDR_LEN];
        uint16_t first = want;
#ifdef KSL_TEST
        if (!want && split_port_for_test) {
            first = (uint16_t)split_port_for_test;
            split_port_for_test = 0;
        }
#endif
        wildcard_on(a6, 6, first);
        u->granted = 0;
        u->v6only_needed = 1;
        SOCKET s6 = open_df(u, a6, 0, need_df, wsa, step);
        u->v6only_needed = 0;
        if (s6 == INVALID_SOCKET)
            return -1;
        uint32_t g6 = u->granted;
        int probe6 = u->df_probe;
        wildcard_on(a4, 4, port_of_socket(s6));
        u->granted = 0;
        SOCKET s4 = open_df(u, a4, 0, need_df, wsa, step);
        uint32_t g4 = u->granted;
        int probe4 = u->df_probe, e = *wsa;
        u->family = AF_INET6;
        u->dual = 0;
        if (s4 == INVALID_SOCKET && strcmp(*step, "bind") == 0 && (e == WSAEADDRINUSE || e == WSAEACCES) && !want) {
            closesocket(s6); /* that port is held for IPv4: another one */
#ifdef KSL_TEST
            __atomic_add_fetch(&split_retries_for_test, 1, __ATOMIC_RELAXED);
#endif
            continue;
        }
        if (s4 == INVALID_SOCKET && (!need_df || (strcmp(*step, NO_DF_STEP) != 0 &&
                                                  !(strcmp(*step, "WSASocketW") == 0 && socket_lasting(e))))) {
            closesocket(s6);
            *wsa = e;
            return -1;
        }
        u->fd = s6;
        u->fd4 = s4;
        uint32_t df = s4 == INVALID_SOCKET ? g6 : g6 & g4;
        u->granted = ((g6 | (s4 == INVALID_SOCKET ? 0 : g4)) & KSL_UDP_DF_DO) | (df & KSL_UDP_DF);
        if (!(u->granted & KSL_UDP_DF))
            u->granted &= ~(uint32_t)KSL_UDP_DF_DO;
        u->df_probe = probe6 && (s4 == INVALID_SOCKET || probe4);
        return 0;
    }
    *step = "bind";
    *wsa = WSAEADDRINUSE;
    return -1;
}
/* the options of one socket of the object (v4_half: it carries IPv4; wildcard: a wildcard was asked): the flags it took of ECN,
   GSO, GRO and PKTINFO; on a split socket ksl_udp_open grants what both took */
static uint32_t sock_options(SOCKET s, int family, int v4_half, int flags, int wildcard) {
    BOOL yes = TRUE, no = FALSE;
    uint32_t g = 0;
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    DWORD ret = 0;
    WSAIoctl(s, SIO_UDP_CONNRESET, &no, sizeof no, NULL, 0, &ret, NULL,
             NULL); /* an ICMP unreachable must not fail the next receive */
    WSAIoctl(s, SIO_UDP_NETRESET, &no, sizeof no, NULL, 0, &ret, NULL, NULL);
    int buf = 7 * 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&buf, sizeof buf);
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&buf, sizeof buf);
    if (flags &
        KSL_UDP_ECN) { /* granted only where Windows accepts the option (verified on Windows 11): marks read through the option, written per message as the IP_ECN / IPV6_ECN cmsg */
        int ok = family == AF_INET ? setsockopt(s, IPPROTO_IP, IP_ECN, (const char *)&yes, sizeof yes)
                                   : setsockopt(s, IPPROTO_IPV6, IPV6_ECN, (const char *)&yes, sizeof yes);
        if (family == AF_INET6 && v4_half && ok == 0)
            setsockopt(s, IPPROTO_IP, IP_ECN, (const char *)&yes,
                       sizeof yes); /* the v4-mapped half of a dual-stack socket */
        if (ok == 0)
            g |= KSL_UDP_ECN;
    }
    if (flags & KSL_UDP_GSO) {
        DWORD v = 0;
        int l = (int)sizeof v;
        if (getsockopt(s, IPPROTO_UDP, UDP_SEND_MSG_SIZE, (char *)&v, &l) == 0)
            g |= KSL_UDP_GSO;
    }
    if (flags & KSL_UDP_GRO) {
        DWORD v = URO_MAX;
        if (setsockopt(s, IPPROTO_UDP, UDP_RECV_MAX_COALESCED_SIZE, (const char *)&v, sizeof v) == 0)
            g |= KSL_UDP_GRO;
    }
    /* destinations on a wildcard bind (RFC 9000 section 9: replies leave from the address a datagram arrived on): IP_PKTINFO and, on an
       IPv6 (dual-stack) socket, IPV6_PKTINFO as well, as msquic datapath_winuser.c (CxPlatSocketCreateUdp) sets both */
    if ((flags & KSL_UDP_PKTINFO) && wildcard) {
        int ok = family == AF_INET6 ? setsockopt(s, IPPROTO_IPV6, IPV6_PKTINFO, (const char *)&yes, sizeof yes)
                                    : setsockopt(s, IPPROTO_IP, IP_PKTINFO, (const char *)&yes, sizeof yes);
        if (ok == 0 && family == AF_INET6 && v4_half)
            ok = setsockopt(s, IPPROTO_IP, IP_PKTINFO, (const char *)&yes,
                            sizeof yes); /* the v4-mapped half reports IN_PKTINFO */
        if (ok == 0)
            g |= KSL_UDP_PKTINFO;
    }
    return g;
}

ksl_udp *ksl_udp_open(const uint8_t addr[KSL_UDP_ADDR_LEN], int flags, uint32_t *err, char *msg, size_t msglen) {
    if (!addr || (addr[0] != 4 && addr[0] != 6)) {
        if (err)
            *err = KSL_E_BAD_ARG;
        if (msg && msglen)
            snprintf(msg, msglen, "ksl_udp: bad address");
        return NULL;
    }
    if (!wsa_ready()) {
        fail(err, KSL_E_NOT_SUPPORTED, msg, msglen, "WSAStartup", 0);
        return NULL;
    }
    ksl_udp *u = calloc(1, sizeof *u);
    if (!u) {
        if (err)
            *err = KSL_E_NO_MEMORY;
        return NULL;
    }
    InitializeSRWLock(&u->err_mu);
    u->requested = (uint32_t)flags;
    u->wake = INVALID_SOCKET;
    u->fd = u->fd4 = INVALID_SOCKET;
    /* 0.0.0.0 takes both families on one dual-stack socket on :: (ksl_udp.c does the same on Linux and Apple); without IPv6, or
       with :: refused, the requested family alone. A wildcard (0.0.0.0 or ::, whose socket is dual-stack here too) asked with
       KSL_UDP_DF whose dual-stack socket gets no DF for a lasting reason is two sockets on one port instead, as ksl_udp.c does
       (open_split; KSL_UDP_SPLIT asked goes there at once): IPV6_V6ONLY on :: and AF_INET on 0.0.0.0, each with DF; the IPv6 one
       alone where AF_INET gets none (KSL_UDP_V6_ONLY), AF_INET alone where the IPv6 one gets none (KSL_UDP_V4_ONLY), the
       dual-stack socket again without DF where neither (not used: RFC 9000 section 14). Here DF is set before bind but the
       dual-stack socket is bound before it is judged: another process may take an explicit port between its close and the next
       bind, and the open then fails with KSL_E_BIND instead of reporting no DF. A transient refusal fails the open.
       KSL_UDP_INET asked with 0.0.0.0 is that address on AF_INET, like a specific one: no IPv6 half to try or to split off */
    int wildcard = is_wildcard(addr), wsa = 0, need_df = (flags & KSL_UDP_DF) != 0;
    int inet = wildcard && addr[0] == 4 && (flags & KSL_UDP_INET), both = wildcard && !inet;
    int dual = addr[0] == 4 && both;
    const char *step = "WSASocketW";
    int no_df = both && (flags & KSL_UDP_SPLIT);
    if (!no_df) {
        u->fd = open_bound(u, addr, dual, &wsa, &step);
        if (u->fd == INVALID_SOCKET && dual && strcmp(step, DF_STEP) != 0 &&
            (strcmp(step, "WSASocketW") != 0 || socket_lasting(wsa))) /* a transient refusal is no missing IPv6 */
            u->fd = open_bound(u, addr, 0, &wsa, &step);
        else if (u->fd != INVALID_SOCKET && both && need_df && !(u->granted & KSL_UDP_DF)) {
            closesocket(u->fd); /* the dual-stack socket has no DF for good */
            u->fd = INVALID_SOCKET;
            no_df = 1;
        }
        if (u->fd != INVALID_SOCKET && inet)
            u->granted |= KSL_UDP_INET;
    }
    if (no_df) {
        if (open_split(u, addr, need_df, &wsa, &step) == 0)
            u->granted |= u->fd4 != INVALID_SOCKET ? KSL_UDP_SPLIT : KSL_UDP_V6_ONLY;
        else if (need_df &&
                 (strcmp(step, NO_DF_STEP) == 0 || (strcmp(step, "WSASocketW") == 0 && socket_lasting(wsa)))) {
            uint8_t a4[KSL_UDP_ADDR_LEN];
            wildcard_on(a4, 4, (uint16_t)((addr[1] << 8) | addr[2]));
            u->fd = open_df(u, a4, 0, 1, &wsa, &step);
            if (u->fd != INVALID_SOCKET)
                u->granted |= KSL_UDP_V4_ONLY;
            else if (strcmp(step, NO_DF_STEP) == 0 || (strcmp(step, "WSASocketW") == 0 && socket_lasting(wsa)))
                u->fd = open_bound(u, addr, dual, &wsa, &step); /* no DF anywhere for good: reported without DF */
        }
    }
    if (u->fd == INVALID_SOCKET) {
        fail(err,
             strcmp(step, "bind") == 0                                 ? KSL_E_BIND
             : strcmp(step, DF_STEP) == 0 && wsa == WSAENOBUFS         ? KSL_E_NO_MEMORY
             : strcmp(step, "WSASocketW") == 0 && !socket_lasting(wsa) ? KSL_E_NO_MEMORY
                                                                       : KSL_E_NOT_SUPPORTED,
             msg, msglen, step, wsa);
        free(u);
        return NULL;
    }
    /* the halves the first socket carries: IPv4 on AF_INET or a dual-stack one (every IPv6 socket here but a split's IPv6 half) */
    int v4_half = u->family == AF_INET || (u->fd4 == INVALID_SOCKET && !(u->granted & KSL_UDP_V6_ONLY));
    uint32_t opts = sock_options(u->fd, u->family, v4_half, flags, wildcard);
    if (u->fd4 != INVALID_SOCKET) /* a split socket has what both took */
        opts &= sock_options(u->fd4, AF_INET, 1, flags, wildcard);
    u->granted |= opts;
    u->ecn_cmsg_on = (opts & KSL_UDP_ECN) != 0;
    u->pktinfo = (opts & KSL_UDP_PKTINFO) != 0;
    if (opts & KSL_UDP_GSO) {
        u->gso_on = 1;
        u->gso_max = GSO_SEGMENTS;
    }
    u->batch = 16;
    u->wake = open_wake(&u->wake_sa); /* INVALID_SOCKET: the receive waits in slices instead */
    u->scratch = malloc(GRO_MAX);
    u->tx = malloc(GRO_MAX);
    if (!u->scratch || !u->tx) {
        if (err)
            *err = KSL_E_NO_MEMORY;
        free(u->scratch);
        free(u->tx);
        closesocket(u->fd);
        if (u->fd4 != INVALID_SOCKET)
            closesocket(u->fd4);
        if (u->wake != INVALID_SOCKET)
            closesocket(u->wake);
        free(u);
        return NULL;
    }
    struct sockaddr_storage ss;
    int sl = (int)sizeof ss;
    if (getsockname(u->fd, (struct sockaddr *)&ss, &sl) == 0) {
        if (wildcard && !u->dual && (u->fd4 != INVALID_SOCKET || (u->granted & (KSL_UDP_V6_ONLY | KSL_UDP_V4_ONLY)))) {
            uint8_t a[KSL_UDP_ADDR_LEN];
            from_sockaddr(&ss, a);
            wildcard_on(u->local, addr[0], (uint16_t)((a[1] << 8) | a[2]));
        } /* a split, or one family alone: the wildcard asked for reported, with the port */
        else if (u->dual) {
            const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)&ss;
            u->local[0] = 4;
            memcpy(u->local + 1, &in6->sin6_port, 2);
        } /* 0.0.0.0 asked: 0.0.0.0 reported, the port Windows chose */
        else if (u->family == AF_INET)
            from_sockaddr(&ss, u->local);
        else {
            const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)&ss;
            u->local[0] = 6;
            memcpy(u->local + 1, &in6->sin6_port, 2);
            memcpy(u->local + 3, &in6->sin6_addr, 16);
        } /* the socket's own family, never unmapped */
    }
    u->refs = 1;
    ksl_live_add(KSL_LIVE_UDP, 1);
    ksl_live_add(KSL_LIVE_WAKE, u->wake != INVALID_SOCKET);
    return u;
}

ksl_udp *ksl_udp_sender(ksl_udp *base, uint32_t *err, char *msg, size_t msglen) {
    ksl_udp *root = base && base->base ? base->base : base;
    if (!root || udp_down(base)) {
        if (err)
            *err = KSL_E_BAD_ARG;
        if (msg && msglen)
            snprintf(msg, msglen, "ksl_udp_sender: %s", root ? "the socket is shut down" : "no socket");
        return NULL;
    }
    ksl_udp *c = calloc(1, sizeof *c);
    if (!c || !(c->tx = malloc(GRO_MAX))) {
        free(c);
        if (err)
            *err = KSL_E_NO_MEMORY;
        if (msg && msglen)
            snprintf(msg, msglen, "ksl_udp_sender: out of memory");
        return NULL;
    }
    InitializeSRWLock(&c->err_mu);
    /* the sending state as it stands on the object cloned: a flag Windows refused there stays off here */
    c->base = root;
    c->fd = root->fd;
    c->fd4 = root->fd4;
    c->wake = INVALID_SOCKET;
    c->family = root->family;
    c->dual = root->dual;
    c->recv_msg = root->recv_msg;
    c->send_msg = root->send_msg;
    c->requested = base->requested;
    c->granted = base->granted;
    c->gso_max = base->gso_max;
    c->batch = base->batch;
    c->gso_on = base->gso_on;
    c->ecn_cmsg_on = base->ecn_cmsg_on;
    c->df_probe = base->df_probe;
    c->pktinfo = base->pktinfo;
    c->ce_refused = base->ce_refused;
    memcpy(c->local, root->local, KSL_UDP_ADDR_LEN);
    __atomic_add_fetch(&root->refs, 1, __ATOMIC_ACQ_REL);
    ksl_live_add(KSL_LIVE_UDP, 1);
    return c;
}

int ksl_udp_get(ksl_udp *u, int what, uint8_t *out, size_t cap, size_t *len) {
    if (!u || !out || !len)
        return KSL_ERROR;
    switch (what) {
    case KSL_UDP_GET_FD:
        if (cap < 4)
            return KSL_ERROR;
        be32(out, (uint32_t)u->fd);
        *len = 4;
        return KSL_OK; /* SOCKET handles fit 32 bits (documented for 32/64-bit interop) */
    case KSL_UDP_GET_FD2:
        if (cap < 4)
            return KSL_ERROR;
        be32(out, u->fd4 == INVALID_SOCKET ? 0xffffffffu : (uint32_t)u->fd4);
        *len = 4;
        return KSL_OK;
    case KSL_UDP_GET_CAPS:
        if (cap < 8)
            return KSL_ERROR;
        be32(out, u->granted);
        be16(out + 4, u->gso_on ? u->gso_max : 0);
        be16(out + 6, u->batch);
        *len = 8;
        return KSL_OK;
    case KSL_UDP_GET_LOCAL:
        if (cap < KSL_UDP_ADDR_LEN)
            return KSL_ERROR;
        memcpy(out, u->local, KSL_UDP_ADDR_LEN);
        *len = KSL_UDP_ADDR_LEN;
        return KSL_OK;
    case KSL_UDP_GET_STATS:
        if (cap < 12)
            return KSL_ERROR;
        be32(out, KSL_RELAXED(u->sends));
        be32(out + 4, KSL_RELAXED(u->recvs));
        be32(out + 8, KSL_RELAXED(u->gso_fallbacks));
        *len = 12;
        return KSL_OK;
    case KSL_UDP_GET_WAITS:
        if (cap < 4)
            return KSL_ERROR;
        be32(out, KSL_RELAXED(u->waits));
        *len = 4;
        return KSL_OK;
    case KSL_UDP_GET_LINK_LOCAL: {
        if (cap < 8)
            return KSL_ERROR;
        uint64_t n = KSL_RELAXED(u->link_local);
        be32(out, (uint32_t)(n >> 32));
        be32(out + 4, (uint32_t)n);
        *len = 8;
        return KSL_OK;
    }
    case KSL_UDP_GET_ERROR: {
        if (cap < 4)
            return KSL_ERROR;
        char msg[KSL_MSG];
        err_lock(u);
        uint32_t e = u->last_errno;
        memcpy(msg, u->last_msg, KSL_MSG);
        err_unlock(u);
        msg[KSL_MSG - 1] = 0;
        be32(out, e);
        size_t m = strlen(msg);
        if (m > cap - 4)
            m = cap - 4;
        memcpy(out + 4, msg, m);
        *len = 4 + m;
        return KSL_OK;
    }
    default:
        return KSL_ERROR;
    }
}

/* ---- sending ---- */
/* the source of a slot: its srcs entry when PKTINFO is granted and the entry names an address of the destination's family */
static const uint8_t *source_of(const ksl_udp *u, const uint8_t *srcs, uint32_t i, const uint8_t *addr) {
    if (!srcs || !u->pktinfo)
        return NULL;
    const uint8_t *s = srcs + i * KSL_UDP_ADDR_LEN;
    return s[0] == addr[0] ? s : NULL;
}
static int same_source(const uint8_t *a, const uint8_t *b) {
    return a == b || (a && b && !memcmp(a + 3, b + 3, 16)) || (!a && !b);
}
static int send_one(ksl_udp *u, const uint8_t *buf, uint32_t len, const uint8_t *addr, const uint8_t *src, uint8_t ecn,
                    uint32_t seg, int *e) {
    struct sockaddr_storage ss;
    int sl = to_sockaddr(u, addr, &ss);
    if (sl < 0) {
        *e = WSAEAFNOSUPPORT;
        return -1;
    }
    WSABUF wb;
    wb.len = len;
    wb.buf = (CHAR *)buf;
    union {
        WSACMSGHDR align;
        char b[WSA_CMSG_SPACE(sizeof(INT)) + WSA_CMSG_SPACE(sizeof(DWORD)) + WSA_CMSG_SPACE(sizeof(IN6_PKTINFO))];
    } cb;
    memset(&cb, 0, sizeof cb); /* zeroed: NXTHDR reads the next header's length */
    WSAMSG m;
    memset(&m, 0, sizeof m);
    m.name = (LPSOCKADDR)&ss;
    m.namelen = sl;
    m.lpBuffers = &wb;
    m.dwBufferCount = 1;
    m.Control.buf = cb.b;
    m.Control.len = sizeof cb.b;
    WSACMSGHDR *c = WSA_CMSG_FIRSTHDR(&m);
    ULONG used = 0;
    if (ecn && u->ecn_cmsg_on && !(ecn == 3 && u->ce_refused) &&
        c) { /* the level follows the destination: a v4-mapped peer of a dual-stack socket takes IP_ECN (as msquic) */
        INT v = ecn & 3;
        c->cmsg_level = addr[0] == 4 ? IPPROTO_IP : IPPROTO_IPV6;
        c->cmsg_type = addr[0] == 4 ? IP_ECN : IPV6_ECN;
        c->cmsg_len = WSA_CMSG_LEN(sizeof(INT));
        memcpy(WSA_CMSG_DATA(c), &v, sizeof v);
        used += WSA_CMSG_SPACE(sizeof(INT));
        c = WSA_CMSG_NXTHDR(&m, c);
    }
    if (seg && c) {
        DWORD s = seg;
        c->cmsg_level = IPPROTO_UDP;
        c->cmsg_type = UDP_SEND_MSG_SIZE;
        c->cmsg_len = WSA_CMSG_LEN(sizeof(DWORD));
        memcpy(WSA_CMSG_DATA(c), &s, sizeof s);
        used += WSA_CMSG_SPACE(sizeof(DWORD));
        c = WSA_CMSG_NXTHDR(&m, c);
    }
    /* the source (KSL_UDP_PKTINFO): IN_PKTINFO for an IPv4 destination (dual-stack too), IN6_PKTINFO for IPv6, no interface: as msquic
       datapath_winuser.c CxPlatSocketSendInline, which passes the receive's interface index where we pass 0 (the stack routes) */
    if (src && c) {
        if (addr[0] == 4) {
            IN_PKTINFO pi;
            memset(&pi, 0, sizeof pi);
            memcpy(&pi.ipi_addr, src + 3, 4);
            c->cmsg_level = IPPROTO_IP;
            c->cmsg_type = IP_PKTINFO;
            c->cmsg_len = WSA_CMSG_LEN(sizeof pi);
            memcpy(WSA_CMSG_DATA(c), &pi, sizeof pi);
            used += WSA_CMSG_SPACE(sizeof pi);
        } else {
            IN6_PKTINFO pi;
            memset(&pi, 0, sizeof pi);
            memcpy(&pi.ipi6_addr, src + 3, 16);
            c->cmsg_level = IPPROTO_IPV6;
            c->cmsg_type = IPV6_PKTINFO;
            c->cmsg_len = WSA_CMSG_LEN(sizeof pi);
            memcpy(WSA_CMSG_DATA(c), &pi, sizeof pi);
            used += WSA_CMSG_SPACE(sizeof pi);
        }
    }
    m.Control.len = used;
    if (!used)
        m.Control.buf = NULL; /* Winsock refuses a non-NULL control buffer of length 0 */
    KSL_COUNT(u->sends);
#ifdef KSL_TEST
    if (u->fail_next_gso && seg) {
        *e = u->fail_next_gso;
        u->fail_next_gso = 0;
        return -1;
    }
    if (u->fail_next_send && !seg) {
        *e = u->fail_next_send;
        u->fail_next_send = 0;
        return -1;
    }
#endif
    DWORD n = 0;
    /* a split socket (KSL_UDP_SPLIT): IPv4 through its AF_INET socket, IPv6 through the IPV6_V6ONLY one */
    if (u->send_msg(u->fd4 != INVALID_SOCKET && addr[0] == 4 ? u->fd4 : u->fd, &m, 0, &n, NULL, NULL) == SOCKET_ERROR) {
        *e = WSAGetLastError();
        return -1;
    }
    return 0;
}
static void gso_off(ksl_udp *u) {
    u->gso_on = 0;
    u->granted &= ~(uint32_t)KSL_UDP_GSO;
    KSL_COUNT(u->gso_fallbacks);
}
/* the destination's fault (port 0, link-local IPv6 without a scope id, a family the socket cannot reach): that datagram cannot leave */
static int dest_error(int e) {
    return e == WSAEINVAL || e == WSAEAFNOSUPPORT || e == WSAEADDRNOTAVAIL || e == WSAEDESTADDRREQ;
}
/* this datagram is lost on the wire: the socket lives, loss detection repairs it */
static int slot_lost(int e) {
    return dest_error(e) || e == WSAEMSGSIZE || e == WSAEACCES || e == WSAENETUNREACH || e == WSAEHOSTUNREACH ||
           e == WSAENOBUFS || e == WSAECONNRESET || e == WSAENETRESET || e == WSAECONNREFUSED || e == WSAENETDOWN;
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
    if (u->base && KSL_ALOAD(u->base->closed)) { /* a sender clone whose socket was shut down: a socket error */
        set_err(u, WSAESHUTDOWN, "WSASendMsg");
        if (sent)
            *sent = 0;
        return KSL_ERROR;
    }
    *sent = 0;
    uint32_t i = 0;
    int gso_probe =
        0; /* a USO send failed with WSAEINVAL: the first datagram of that run, sent alone, tells USO's fault from the destination's */
    uint32_t solo = 0; /* datagrams of a refused USO run still to send one by one; USO itself stays on */
    while (i < n) {
        /* the same run rule as Linux: two equal lengths start it, the last segment may be shorter, one address, one mark */
        uint32_t run = 1;
        if (u->gso_on && !gso_probe && !solo && i + 1 < n && lens[i + 1] == lens[i])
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
            size_t total = 0, cap = GSO_JOIN_MAX(addrs + i * KSL_UDP_ADDR_LEN);
            for (uint32_t k = 0; k < run; k++) {
                if (total + lens[i + k] > cap) {
                    run = k;
                    break;
                }
                memcpy(u->tx + total, bufs[i + k], lens[i + k]);
                total += lens[i + k];
            }
            int e = 0;
            if (run > 1 &&
                send_one(u, u->tx, (uint32_t)total, addrs + i * KSL_UDP_ADDR_LEN, src, ecn[i], lens[i], &e) == 0) {
                i += run;
                *sent += run;
                continue;
            }
            if (run > 1) {
                if (e == WSAEWOULDBLOCK)
                    return KSL_OK;
                if ((e == WSAEINVAL || e == WSAEMSGSIZE) && lens[i] > 1200)
                    solo = run; /* the segment size, not USO, was refused: this run one by one, USO stays */
                else if (e == WSAEINVAL)
                    gso_probe = 1; /* the USO cmsg or the destination: the first datagram alone decides */
                else if (e == WSAEOPNOTSUPP || e == WSAENOPROTOOPT || e == WSAEPROTONOSUPPORT)
                    gso_off(u); /* USO itself refused */
                else
                    solo =
                        run; /* transient (WSAENOBUFS, unreachable, WSAEACCES, a small WSAEMSGSIZE, ...): this run one by one, USO stays for the next */
            }
        }
        if (solo)
            solo--;
        int e = 0;
        if (send_one(u, bufs[i], lens[i], addrs + i * KSL_UDP_ADDR_LEN, src, ecn[i], 0, &e) == 0) {
            if (gso_probe)
                gso_off(u);
            gso_probe = 0;
            i++;
            (*sent)++;
            continue;
        }
        if (e == WSAEWOULDBLOCK)
            return KSL_OK;
        if (e == WSAEINVAL && u->ecn_cmsg_on && ecn[i] &&
            !(ecn[i] == 3 &&
              u->ce_refused)) { /* the ECN cmsg or the destination: the same datagram without the mark decides */
            if (send_one(u, bufs[i], lens[i], addrs + i * KSL_UDP_ADDR_LEN, src, 0, 0, &e) == 0) {
                /* Windows 11 refuses CE in the cmsg (a sender never sets it, RFC 9000 section 13.4.1; msquic and quic-go never send it): only
                   CE goes unmarked from now on. Before, this refusal turned ECN off for the whole socket, so every later ECT(0) left Not-ECT */
                if (ecn[i] == 3)
                    u->ce_refused = 1;
                else {
                    u->ecn_cmsg_on = 0;
                    u->granted &= ~(uint32_t)KSL_UDP_ECN;
                }
                gso_probe = 0;
                i++;
                (*sent)++;
                continue;
            }
            if (e == WSAEWOULDBLOCK)
                return KSL_OK;
        }
        gso_probe = 0;
        if (e == WSAEMSGSIZE) {
            InterlockedIncrement64(&u->emsgsize);
            InterlockedExchange(&u->emsgsize_last, (LONG)lens[i]);
        } /* a DPLPMTUD hint */
        if (slot_lost(e)) {
            InterlockedExchange(&u->refused_errno, e == WSAEMSGSIZE ? 0 : (LONG)e);
            InterlockedIncrement64(&u->refused);
            i++;
            (*sent)++;
            continue;
        }
        set_err(u, e, "WSASendMsg");
        return KSL_ERROR;
    }
    return KSL_OK;
}

/* ---- receiving ---- */
static uint32_t hand_out(ksl_udp *u, uint8_t *const *bufs, const uint32_t *caps, uint32_t *lens, uint8_t *addrs,
                         uint8_t *dsts, uint8_t *ecnv, uint32_t n, uint32_t filled) {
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
/* one received datagram (or URO train) of r bytes in scratch: the segment size from UDP_COALESCED_INFO, the ECN mark, the source;
   0 when it carries nothing for QUIC (empty, or link-local: no scope id in the address, no reply could reach it) */
static int take_datagram(ksl_udp *u, WSAMSG *m, uint32_t r, const struct sockaddr_storage *ss) {
    uint32_t seg = 0;
    uint8_t mark = 0, dst[KSL_UDP_ADDR_LEN] = {0};
    for (WSACMSGHDR *c = WSA_CMSG_FIRSTHDR(m); c; c = WSA_CMSG_NXTHDR(m, c)) {
        /* the destination (KSL_UDP_PKTINFO), as msquic datapath_winuser.c CxPlatDataPathUdpRecvComplete: IN_PKTINFO, or IN6_PKTINFO unmapped */
        if (u->pktinfo && c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO &&
            c->cmsg_len >= WSA_CMSG_LEN(sizeof(IN_PKTINFO))) {
            IN_PKTINFO pi;
            memcpy(&pi, WSA_CMSG_DATA(c), sizeof pi);
            memset(dst, 0, sizeof dst);
            dst[0] = 4;
            memcpy(dst + 3, &pi.ipi_addr, 4);
            continue;
        }
        if (u->pktinfo && c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO &&
            c->cmsg_len >= WSA_CMSG_LEN(sizeof(IN6_PKTINFO))) {
            IN6_PKTINFO pi;
            memcpy(&pi, WSA_CMSG_DATA(c), sizeof pi);
            struct sockaddr_storage d6;
            memset(&d6, 0, sizeof d6);
            d6.ss_family = AF_INET6;
            memcpy(&((struct sockaddr_in6 *)&d6)->sin6_addr, &pi.ipi6_addr, 16);
            from_sockaddr(&d6, dst);
            continue;
        }
        if (c->cmsg_level == IPPROTO_UDP && c->cmsg_type == UDP_COALESCED_INFO) {
            DWORD g;
            memcpy(&g, WSA_CMSG_DATA(c), sizeof g);
            if (g > 0)
                seg = (uint32_t)g;
        } else if ((c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_ECN) ||
                   (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_ECN)) {
            INT v = 0;
            memcpy(&v, WSA_CMSG_DATA(c), sizeof v);
            mark = (uint8_t)(v & 3);
        }
    }
    if (r == 0)
        return 0;
    if (ss->ss_family == AF_INET6) {
        const uint8_t *p = (const uint8_t *)&((const struct sockaddr_in6 *)ss)->sin6_addr;
        if (p[0] == 0xfe && (p[1] & 0xc0) == 0x80) {
            __atomic_add_fetch(&u->link_local, seg ? ((uint32_t)r + seg - 1) / seg : 1, __ATOMIC_RELAXED);
            return 0;
        }
    }
    if (dst[0]) { /* a multicast, broadcast (limited or subnet-directed: WSARecvMsg flags it MSG_BCAST) or IPv6 link-local destination is no
                       address to answer from: unknown, the route picks the source */
        if ((m->dwFlags & (MSG_BCAST | MSG_MCAST)) ||
            (dst[0] == 4 &&
             ((dst[3] & 0xf0) == 0xe0 || (dst[3] == 255 && dst[4] == 255 && dst[5] == 255 && dst[6] == 255))) ||
            (dst[0] == 6 && (dst[3] == 0xff || (dst[3] == 0xfe && (dst[4] & 0xc0) == 0x80))))
            memset(dst, 0, sizeof dst);
        else {
            dst[1] = u->local[1];
            dst[2] = u->local[2];
        }
    }
    u->pend_off = 0;
    u->pend_len = r;
    u->pend_seg = seg;
    from_sockaddr(ss, u->pend_addr);
    memcpy(u->pend_dst, dst, KSL_UDP_ADDR_LEN);
    u->pend_ecn = mark;
    return 1;
}
/* waits out the rest of this slice on the wake socket alone: an error condition that answers every poll must not spin */
static void idle_slice(ksl_udp *u, int timeout_ms, ULONGLONG deadline) {
    int w = WAKE_SLICE_MS;
    if (timeout_ms >= 0) {
        ULONGLONG now = GetTickCount64();
        w = now >= deadline ? 0 : (deadline - now < (ULONGLONG)WAKE_SLICE_MS ? (int)(deadline - now) : WAKE_SLICE_MS);
    }
    if (w <= 0)
        return;
    if (u->wake != INVALID_SOCKET) {
        WSAPOLLFD p;
        memset(&p, 0, sizeof p);
        p.fd = u->wake;
        p.events = POLLRDNORM;
        WSAPoll(&p, 1, w);
    } else
        Sleep((DWORD)w);
}
/* datagrams taken in a row without filling a slot (empty, link-local source, truncated, larger than the slot) between two looks
   at the clock */
#define DROP_CHECK 64
/* the network is down or out of buffers right now: nothing arrives this slice, the socket itself is fine */
static int recv_transient(int e) {
    return e == WSAENETDOWN || e == WSAENOBUFS;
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
    if (!u || KSL_ALOAD(u->closed)) {
        if (received)
            *received = 0;
        return KSL_ERROR;
    }
    *received = 0;
    if (!n)
        return KSL_OK;
    /* counted before closed is read again, as in ksl_udp_recv.c: ksl_udp_close then sees this receiver and waits for it */
    __atomic_add_fetch(&u->in_recv, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&u->closed, __ATOMIC_SEQ_CST)) {
        __atomic_sub_fetch(&u->in_recv, 1, __ATOMIC_SEQ_CST);
        return KSL_ERROR;
    }
    uint32_t filled = hand_out(u, bufs, caps, lens, addrs, dsts, ecnv, n, 0);
    int rc = KSL_OK;
    ULONGLONG deadline = timeout_ms < 0 ? 0 : GetTickCount64() + (ULONGLONG)timeout_ms;
    uint32_t dropped = 0;
    while (filled < n) {
        if (KSL_ALOAD(u->closed)) {
            rc = filled ? KSL_OK : KSL_ERROR;
            break;
        }
        /* a run of datagrams that all get dropped (from a sender faster than the drain, so the poll never times out) still ends at
           the deadline; a call that may not wait (timeout 0) or already holds datagrams stops after DROP_CHECK of them. Checked
           before the receive: a datagram once taken is always looked at (as in ksl_udp_recv.c) */
        if (dropped >= DROP_CHECK && timeout_ms >= 0) {
            if (filled || timeout_ms == 0 || GetTickCount64() >= deadline) {
                if (!filled)
                    rc = KSL_WANT_READ;
                break;
            }
            dropped = 0;
        }
        int wait;
        if (filled)
            wait = 0;
        else if (timeout_ms < 0)
            wait = -1;
        else {
            ULONGLONG now = GetTickCount64();
            wait = now >= deadline ? 0 : (int)(deadline - now);
        }
        /* the sockets polled, a split socket's two (KSL_UDP_SPLIT) first in the order this read prefers, then the wake socket */
        SOCKET socks[2] = {u->fd, u->fd4};
        int ns = u->fd4 != INVALID_SOCKET ? 2 : 1, first = ns == 2 ? u->rx_next : 0;
        int nf = ns + (u->wake != INVALID_SOCKET);
        if (nf == ns && (wait < 0 || wait > WAKE_SLICE_MS))
            wait = WAKE_SLICE_MS;
        WSAPOLLFD pf[3];
        memset(pf, 0, sizeof pf);
        for (int k = 0; k < ns; k++) {
            pf[k].fd = socks[(first + k) % ns];
            pf[k].events = POLLRDNORM;
        }
        pf[ns].fd = u->wake;
        pf[ns].events = POLLRDNORM;
        int pr;
        if (wait != 0) /* a zero-timeout WSAPoll does not wait: not counted, as on POSIX */
            KSL_COUNT(u->waits);
#ifdef KSL_TEST
        KSL_COUNT(u->polls);
        if (u->fake_pollerr) {
            pr = 1;
            pf[0].revents = POLLERR;
        } else
#endif
            pr = WSAPoll(pf, (ULONG)nf, wait);
        if (pr == 0) {
            if (filled)
                break;
            if (timeout_ms >= 0 && GetTickCount64() >= deadline) {
                rc = KSL_WANT_READ;
                break;
            }
            continue; /* a slice without a wake socket */
        }
        if (pr < 0) {
            int e = WSAGetLastError();
            if (e == WSAEINTR)
                continue;
            set_err(u, e, "WSAPoll");
            rc = filled ? KSL_OK : KSL_ERROR;
            break;
        }
        if (nf > ns && pf[ns].revents) {
            if (KSL_ALOAD(u->closed)) {
                rc = filled ? KSL_OK : KSL_ERROR;
                break;
            } /* shut down from another thread */
            char d[8];
            recv(u->wake, d, sizeof d, 0);
            continue; /* not ours to act on: drained */
        }
        if ((pf[0].revents | (ns == 2 ? pf[1].revents : 0)) & POLLNVAL) {
            set_err(u, WSAENOTSOCK, "WSAPoll");
            rc = filled ? KSL_OK : KSL_ERROR;
            break;
        }
        /* the socket to read: the preferred one when it is readable, else the other; a split socket's next read then prefers the
           other one (a flood on one family delays the other by one datagram at most) */
        int k = !(pf[0].revents & POLLRDNORM) && ns == 2 && (pf[1].revents & POLLRDNORM) ? 1 : 0;
        if (!(pf[k].revents & POLLRDNORM) && ns == 2 && !(pf[0].revents & (POLLERR | POLLHUP)))
            k = 1; /* neither readable: the one with the error condition */
        SOCKET rs = pf[k].fd;
        if (ns == 2)
            u->rx_next = (rs == u->fd) ? 1 : 0;
        if ((pf[k].revents & (POLLERR | POLLHUP)) && !(pf[k].revents & POLLRDNORM)) {
            /* a pending socket error (an ICMP report): reading SO_ERROR clears it; when nothing was pending, the slice idles instead of spinning */
            int soe = 0, sl = (int)sizeof soe;
            if (getsockopt(rs, SOL_SOCKET, SO_ERROR, (char *)&soe, &sl) != 0)
                soe = 0;
            if (soe == 0) {
                if (filled)
                    break;
                idle_slice(u, timeout_ms, deadline);
                if (timeout_ms >= 0 && GetTickCount64() >= deadline) {
                    rc = KSL_WANT_READ;
                    break;
                }
            }
            continue;
        }
        struct sockaddr_storage ss;
        WSABUF wb;
        wb.len = GRO_MAX;
        wb.buf = (CHAR *)u->scratch;
        union {
            WSACMSGHDR align;
            char b[256];
        } cb;
        WSAMSG m;
        memset(&m, 0, sizeof m);
        m.name = (LPSOCKADDR)&ss;
        m.namelen = sizeof ss;
        m.lpBuffers = &wb;
        m.dwBufferCount = 1;
        m.Control.buf = cb.b;
        m.Control.len = sizeof cb.b;
        DWORD r = 0;
        KSL_COUNT(u->recvs);
        int got_err = 0;
#ifdef KSL_TEST
        if (u->fail_next_recv) {
            got_err = u->fail_next_recv;
            u->fail_next_recv = 0;
        } else
#endif
            if (u->recv_msg(rs, &m, &r, NULL, NULL) == SOCKET_ERROR)
            got_err = WSAGetLastError();
        if (got_err) {
            int e = got_err;
            if (e == WSAEMSGSIZE) {
                dropped++;
                continue;
            } /* truncated, dropped whole */
            if (e == WSAEWOULDBLOCK || e == WSAEINTR || e == WSAECONNRESET || e == WSAENETRESET)
                continue;
            if (KSL_ALOAD(u->closed)) {
                rc = filled ? KSL_OK : KSL_ERROR;
                break;
            }
            if (recv_transient(e)) {
                if (filled)
                    break;
                idle_slice(u, timeout_ms, deadline);
                rc = KSL_WANT_READ;
                break;
            } /* nothing received this slice */
            set_err(u, e, "WSARecvMsg");
            rc = filled ? KSL_OK : KSL_ERROR;
            break;
        }
        if (m.dwFlags & MSG_TRUNC) {
            dropped++;
            continue;
        }
        if (!take_datagram(u, &m, (uint32_t)r, &ss)) {
            dropped++;
            continue;
        } /* empty, or from a link-local source */
        uint32_t before = filled;
        filled = hand_out(u, bufs, caps, lens, addrs, dsts, ecnv, n, filled);
        if (filled > before)
            dropped = 0;
        else
            dropped++; /* a datagram whose every segment was larger than its slot: one drop */
    }
    *received = filled;
    __atomic_sub_fetch(&u->in_recv, 1, __ATOMIC_SEQ_CST);
    return rc;
}

/* ---- one thread waits for many sockets (ksl_udp_waiter, as in ksl_udp_recv.c) ---- */
struct ksl_udp_waiter {
    SOCKET wake; /* connected to itself (open_wake) */
    struct sockaddr_in wake_sa;
    WSAPOLLFD *pf; /* the waiting thread's: the wake socket first, then up to three per socket */
    uint32_t cap;
};
ksl_udp_waiter *ksl_udp_waiter_new(void) {
    if (!ksl_win_sockets_start(3))
        return NULL;
    ksl_udp_waiter *w = calloc(1, sizeof *w);
    if (!w)
        return NULL;
    w->wake = open_wake(&w->wake_sa);
    if (w->wake == INVALID_SOCKET) {
        free(w);
        return NULL;
    }
    ksl_live_add(KSL_LIVE_WAKE, 1);
    return w;
}
void ksl_udp_waiter_wake(ksl_udp_waiter *w) {
    if (!w)
        return;
    char b = 1;
    send(w->wake, &b, 1, 0); /* a full buffer is readable: the wait ends all the same */
}
void ksl_udp_waiter_free(ksl_udp_waiter *w) {
    if (!w)
        return;
    ksl_live_add(KSL_LIVE_WAKE, -1);
    closesocket(w->wake);
    free(w->pf);
    free(w);
}
static void poll_read(WSAPOLLFD *p, SOCKET s) {
    p->fd = s;
    p->events = POLLRDNORM;
    p->revents = 0;
}
int ksl_udp_wait(ksl_udp_waiter *w, ksl_udp *const *us, uint32_t n, uint8_t *ready, int timeout_ms) {
    if (!w || n > KSL_UDP_WAIT_MAX || (n && (!us || !ready)))
        return KSL_ERROR;
    if (w->cap < 3 * n + 1) {
        WSAPOLLFD *pf = realloc(w->pf, (3 * (size_t)n + 1) * sizeof *pf);
        if (!pf)
            return KSL_ERROR;
        w->pf = pf;
        w->cap = 3 * n + 1;
    }
    WSAPOLLFD *pf = w->pf;
    ULONG nf = 0;
    int count = 0, sliced = 0;
    poll_read(&pf[nf++], w->wake);
    for (uint32_t i = 0; i < n; i++) {
        const ksl_udp *u = us[i];
        ready[i] = !u || KSL_ALOAD(u->closed) || (u->base && KSL_ALOAD(u->base->closed));
        if (ready[i]) {
            count++;
            continue;
        }
        poll_read(&pf[nf++], u->fd);
        if (u->fd4 != INVALID_SOCKET)
            poll_read(&pf[nf++], u->fd4);
        if (u->wake != INVALID_SOCKET)
            poll_read(&pf[nf++], u->wake);
        else
            sliced = 1;
    }
    int wait = count ? 0 : timeout_ms;
    if (sliced && (wait < 0 || wait > WAKE_SLICE_MS))
        wait = WAKE_SLICE_MS;
    int r = WSAPoll(pf, nf, wait);
    if (r < 0)
        return WSAGetLastError() == WSAEINTR ? count : KSL_ERROR;
    if (r == 0)
        return count;
    if (pf[0].revents) {
        char d[8];
        while (recv(w->wake, d, sizeof d, 0) > 0) {
        }
    }
    const WSAPOLLFD *p = pf + 1;
    for (uint32_t i = 0; i < n; i++) {
        const ksl_udp *u = us[i];
        if (ready[i])
            continue;
        int any = (p++)->revents;
        if (u->fd4 != INVALID_SOCKET)
            any |= (p++)->revents;
        if (u->wake != INVALID_SOCKET)
            any |= (p++)->revents;
        if (any) {
            ready[i] = 1;
            count++;
        }
    }
    return count;
}

/* ---- shutdown and close ---- */
void ksl_udp_shutdown(ksl_udp *u) {
    if (!u || __atomic_exchange_n(&u->closed, 1, __ATOMIC_SEQ_CST))
        return; /* one shutdown wins; a blocked receiver reads it with KSL_ALOAD (sequentially consistent: ksl_udp_recv_dst) */
    if (u->base)
        return; /* a sender clone: the socket and its other clones go on */
    if (u->wake != INVALID_SOCKET) {
        char b = 1;
        send(u->wake, &b, 1, 0);
    }
    if (u->fd != INVALID_SOCKET)
        shutdown(u->fd, SD_BOTH);
    if (u->fd4 != INVALID_SOCKET)
        shutdown(u->fd4, SD_BOTH);
}
/* drops one reference to the socket ksl_udp_open made; the last one closes the socket and the wake socket and frees it */
static void udp_release(ksl_udp *u) {
    if (__atomic_sub_fetch(&u->refs, 1, __ATOMIC_ACQ_REL) > 0)
        return;
    ksl_live_add(KSL_LIVE_WAKE, -(u->wake != INVALID_SOCKET));
    if (u->fd != INVALID_SOCKET)
        closesocket(u->fd);
    if (u->fd4 != INVALID_SOCKET)
        closesocket(u->fd4);
    if (u->wake != INVALID_SOCKET)
        closesocket(u->wake);
    free(u->scratch);
    free(u->tx);
    /* no stale descriptors or pointers left in the freed block: OPENSSL_cleanse, which the compiler keeps */
    OPENSSL_cleanse(u, sizeof *u);
    free(u);
}
void ksl_udp_close(ksl_udp *u) {
    if (!u)
        return;
    ksl_udp_shutdown(u);
    ksl_live_add(KSL_LIVE_UDP, -1);
    if (u->base) { /* a sender clone: its own scratch, then its reference to the socket */
        ksl_udp *root = u->base;
        free(u->tx);
        OPENSSL_cleanse(u, sizeof *u);
        free(u);
        udp_release(root);
        return;
    }
    /* a receiver still inside was woken by the shutdown and leaves the object: waited for however long that takes */
    while (__atomic_load_n(&u->in_recv, __ATOMIC_SEQ_CST) > 0)
        Sleep(1);
    udp_release(u);
}

/* Windows reports ICMP through IP_RECVERR as ICMP_ERROR_INFO without the MTU or a quote of our datagram: nothing a caller could
   validate (RFC 9000 section 14.2.1), so no Packet Too Big here; WSAEMSGSIZE on a send is the only hint */
int ksl_udp_take_ptb(ksl_udp *u, uint8_t *quote, uint32_t cap, uint32_t *quote_len, uint8_t dst[KSL_UDP_ADDR_LEN],
                     uint32_t *mtu) {
    (void)u;
    (void)quote;
    (void)cap;
    (void)quote_len;
    (void)dst;
    (void)mtu;
    return 0;
}
/* no ICMP unreachable reported per destination here either (see ksl_udp_take_ptb) */
int ksl_udp_take_unreachable(ksl_udp *u, uint8_t dst[KSL_UDP_ADDR_LEN], uint8_t *quote, uint32_t cap,
                             uint32_t *quote_len, uint32_t *kind) {
    (void)u;
    (void)dst;
    (void)quote;
    (void)cap;
    (void)quote_len;
    (void)kind;
    return 0;
}
uint64_t ksl_udp_emsgsize(ksl_udp *u, uint32_t *last_size) {
    if (!u)
        return 0;
    if (last_size)
        *last_size = (uint32_t)InterlockedCompareExchange(&u->emsgsize_last, 0, 0);
    return (uint64_t)InterlockedCompareExchange64(&u->emsgsize, 0, 0);
}
uint64_t ksl_udp_refused(ksl_udp *u, uint32_t *last_errno) {
    if (!u)
        return 0;
    if (last_errno)
        *last_errno = (uint32_t)InterlockedCompareExchange(&u->refused_errno, 0, 0);
    return (uint64_t)InterlockedCompareExchange64(&u->refused, 0, 0);
}

/* the address family of SOCKET s (AF_INET or AF_INET6), -1 when it is no IP socket. Read through SO_PROTOCOL_INFOW, which answers on
   an unbound socket: getsockname fails there with WSAEINVAL ("The socket has not been bound to an address with bind"), and the
   JDK's NioDatagramIo asks before it binds, so the JVM's portable socket got no DF from ksl on Windows at all */
static int win_fd_family(SOCKET s) {
    WSAPROTOCOL_INFOW pi;
    int l = (int)sizeof pi;
    memset(&pi, 0, sizeof pi);
    if (getsockopt(s, SOL_SOCKET, SO_PROTOCOL_INFOW, (char *)&pi, &l) != 0)
        return -1;
    return pi.iAddressFamily == AF_INET || pi.iAddressFamily == AF_INET6 ? pi.iAddressFamily : -1;
}
/* as set_df does for ksl_udp_open (from open_bound): DF on and PROBE where the system takes it, on a SOCKET ksl did not open (the
   JDK's), bound or not */
int ksl_udp_fd_df_probe(int64_t fd) {
    SOCKET s = (SOCKET)(UINT_PTR)fd;
    int yes = 1, probe = IP_PMTUDISC_PROBE, granted = 0;
    int family = fd < 0 || (uint64_t)fd > (uint64_t)UINTPTR_MAX ? -1 : win_fd_family(s);
    if (family < 0)
        return KSL_ERROR;
    /* DF always: IP_DONTFRAGMENT / IPV6_DONTFRAG first, as set_df does on each half; then PROBE where the system takes it (some Windows 11
       builds and older Windows refuse IP_MTU_DISCOVER: the DF bit alone then works as DO, a send above a cached path MTU refused) */
    int df4 = setsockopt(s, IPPROTO_IP, IP_DONTFRAGMENT, (const char *)&yes, sizeof yes) ==
              0; /* on AF_INET6: the v4-mapped half */
    if (setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, (const char *)&probe, sizeof probe) == 0)
        granted |= KSL_FD_DF_V4;
    else if (df4)
        granted |= KSL_FD_DF_V4_DO;
    if (family == AF_INET6) {
        granted |= KSL_FD_DF_INET6;
        int df6 = setsockopt(s, IPPROTO_IPV6, IPV6_DONTFRAG, (const char *)&yes, sizeof yes) == 0;
        if (setsockopt(s, IPPROTO_IPV6, IPV6_MTU_DISCOVER, (const char *)&probe, sizeof probe) == 0)
            granted |= KSL_FD_DF_V6;
        else if (df6)
            granted |= KSL_FD_DF_V6_DO;
    }
    return granted;
}
int ksl_udp_fd_v6only(int64_t fd) {
    SOCKET s = (SOCKET)(UINT_PTR)fd;
    DWORD one = 1;
    if (fd < 0 || (uint64_t)fd > (uint64_t)UINTPTR_MAX || win_fd_family(s) != AF_INET6)
        return KSL_ERROR;
    return setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&one, sizeof one) == 0;
}
int ksl_udp_fd_df_mode(int64_t fd, int family) {
    DWORD v = 0;
    int l = (int)sizeof v;
    if (fd < 0 || (family != 4 && family != 6))
        return -1;
    if (getsockopt((SOCKET)(UINT_PTR)fd, family == 6 ? IPPROTO_IPV6 : IPPROTO_IP,
                   family == 6 ? IPV6_MTU_DISCOVER : IP_MTU_DISCOVER, (char *)&v, &l) != 0)
        return -1;
    return (int)v;
}

#ifdef KSL_TEST
void ksl_udp_push_ptb_for_test(ksl_udp *u, const uint8_t *quote, uint32_t len, const uint8_t dst[KSL_UDP_ADDR_LEN],
                               uint32_t mtu) {
    (void)u;
    (void)quote;
    (void)len;
    (void)dst;
    (void)mtu;
}
uint32_t ksl_udp_ptb_dropped_for_test(ksl_udp *u) {
    (void)u;
    return 0;
}
uint32_t ksl_udp_errqueue_reads_for_test(ksl_udp *u) {
    (void)u;
    return 0;
}
int ksl_udp_recverr_for_test(ksl_udp *u) {
    (void)u;
    return 0;
}
uint32_t ksl_udp_syscalls_for_test(ksl_udp *u) {
    return KSL_RELAXED(u->sends);
}
void ksl_udp_fail_next_gso_for_test(ksl_udp *u, int err) {
    u->fail_next_gso = err;
}
void ksl_udp_fail_next_send_for_test(ksl_udp *u, int err) {
    u->fail_next_send = err;
}
void ksl_udp_set_err_for_test(ksl_udp *u, int e, const char *what) {
    set_err(u, e, what);
}
/* IP_MTU_DISCOVER of the socket's IPv4 half (3 = PROBE); -1 where the system refuses the option */
int ksl_udp_df_mode_for_test(int fd) {
    DWORD v = 0;
    int l = (int)sizeof v;
    if (getsockopt((SOCKET)(UINT_PTR)(uint32_t)fd, IPPROTO_IP, IP_MTU_DISCOVER, (char *)&v, &l) != 0)
        return -1;
    return (int)v;
}
/* the IP_DONTFRAGMENT read-back (on AF_INET6 possibly the IPV6_DONTFRAG state): 1 when set, 0 when clear, -1 when it
   cannot be read */
int ksl_udp_df_bit_for_test(int fd) {
    DWORD v = 0;
    int l = (int)sizeof v;
    if (getsockopt((SOCKET)(UINT_PTR)(uint32_t)fd, IPPROTO_IP, IP_DONTFRAGMENT, (char *)&v, &l) != 0)
        return -1;
    return v ? 1 : 0;
}
/* IPV6_DONTFRAG of an AF_INET6 socket: 1 when set, 0 when clear, -1 when it cannot be read */
int ksl_udp_df6_bit_for_test(int fd) {
    DWORD v = 0;
    int l = (int)sizeof v;
    if (getsockopt((SOCKET)(UINT_PTR)(uint32_t)fd, IPPROTO_IPV6, IPV6_DONTFRAG, (char *)&v, &l) != 0)
        return -1;
    return v ? 1 : 0;
}
int ksl_udp_df_probe_for_test(ksl_udp *u) {
    return u->df_probe;
}
static DWORD WINAPI blocked_recv(LPVOID arg) {
    ksl_udp *u = arg;
    uint8_t buf[64];
    uint8_t *bufs[1] = {buf};
    uint32_t caps[1] = {64}, lens[1], got;
    uint8_t a[KSL_UDP_ADDR_LEN], e[1];
    ksl_udp_recv(u, bufs, caps, lens, a, e, 1, &got, 5000);
    return 0;
}
int ksl_udp_has_wake_for_test(ksl_udp *u) {
    return u->wake != INVALID_SOCKET;
}
void ksl_udp_fail_next_recv_for_test(ksl_udp *u, int err) {
    u->fail_next_recv = err;
}
void ksl_udp_fake_pollerr_for_test(ksl_udp *u, int on) {
    u->fake_pollerr = on;
}
uint32_t ksl_udp_polls_for_test(ksl_udp *u) {
    return KSL_RELAXED(u->polls);
}
/* the URO splitter alone: `len` bytes of `train` as if WSARecvMsg had returned them from 127.0.0.1:port with UDP_COALESCED_INFO = seg
   (0: no cmsg) and IP_ECN = mark, handed out into n slots; leftovers stay pending for the next call (seg_len = 0, len = 0) */
uint32_t ksl_udp_split_for_test(ksl_udp *u, const uint8_t *train, uint32_t len, uint32_t seg, uint8_t mark,
                                uint16_t port, uint8_t *const *bufs, const uint32_t *caps, uint32_t *lens,
                                uint8_t *addrs, uint8_t *ecnv, uint32_t n) {
    if (len) {
        if (len > GRO_MAX)
            return 0;
        memcpy(u->scratch, train, len);
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof ss);
        struct sockaddr_in *in = (struct sockaddr_in *)&ss;
        in->sin_family = AF_INET;
        in->sin_port = htons(port);
        in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        union {
            WSACMSGHDR align;
            char b[WSA_CMSG_SPACE(sizeof(DWORD)) + WSA_CMSG_SPACE(sizeof(INT))];
        } cb;
        memset(&cb, 0, sizeof cb);
        WSAMSG m;
        memset(&m, 0, sizeof m);
        m.Control.buf = cb.b;
        m.Control.len = sizeof cb.b;
        ULONG used = 0;
        WSACMSGHDR *c = WSA_CMSG_FIRSTHDR(&m);
        if (seg) {
            DWORD g = seg;
            c->cmsg_level = IPPROTO_UDP;
            c->cmsg_type = UDP_COALESCED_INFO;
            c->cmsg_len = WSA_CMSG_LEN(sizeof(DWORD));
            memcpy(WSA_CMSG_DATA(c), &g, sizeof g);
            used += WSA_CMSG_SPACE(sizeof(DWORD));
            c = WSA_CMSG_NXTHDR(&m, c);
        }
        if (mark && c) {
            INT v = mark;
            c->cmsg_level = IPPROTO_IP;
            c->cmsg_type = IP_ECN;
            c->cmsg_len = WSA_CMSG_LEN(sizeof(INT));
            memcpy(WSA_CMSG_DATA(c), &v, sizeof v);
            used += WSA_CMSG_SPACE(sizeof(INT));
        }
        m.Control.len = used;
        if (!take_datagram(u, &m, len, &ss))
            return 0;
    }
    return hand_out(u, bufs, caps, lens, addrs, NULL, ecnv, n, 0);
}
int ksl_udp_close_wakes_for_test(ksl_udp *u) {
    HANDLE t = CreateThread(NULL, 0, blocked_recv, u, 0, NULL);
    if (!t)
        return 100000;
    Sleep(20);
    ULONGLONG t0 = GetTickCount64();
    ksl_udp_shutdown(u);
    WaitForSingleObject(t, INFINITE);
    ULONGLONG t1 = GetTickCount64();
    CloseHandle(t);
    ksl_udp_close(u);
    return (int)(t1 - t0);
}
#endif
#else
typedef int ksl_udp_win_empty_unit; /* ISO C: a translation unit declares something */
#endif /* _WIN32 */

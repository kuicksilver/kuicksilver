/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* ksl_udp_* on Windows (ksl_udp_win.c, ADR-0006): batches over WSASendMsg/WSARecvMsg, USO/URO and ECN where the system grants
 * them, DF, dual-stack, exclusive bind, the wake socket. Called from run_udp (test_udp.c) on _WIN32 only. */
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include "test_common.h"
#include <windows.h>

int ksl_udp_has_wake_for_test(ksl_udp *);
void ksl_udp_fail_next_recv_for_test(ksl_udp *, int err);
void ksl_udp_fake_pollerr_for_test(ksl_udp *, int on);
uint32_t ksl_udp_polls_for_test(ksl_udp *);
int ksl_udp_df_bit_for_test(int fd);
int ksl_udp_df6_bit_for_test(int fd);
void ksl_udp_no_df_v4_mapped_for_test(int on);
void ksl_udp_no_df_inet_for_test(int on);
void ksl_udp_no_inet_for_test(int on);
void ksl_udp_transient_df_inet_for_test(int on);
int ksl_udp_df_probe_for_test(ksl_udp *);
uint32_t ksl_udp_split_for_test(ksl_udp *, const uint8_t *train, uint32_t len, uint32_t seg, uint8_t mark,
                                uint16_t port, uint8_t *const *bufs, const uint32_t *caps, uint32_t *lens,
                                uint8_t *addrs, uint8_t *ecnv, uint32_t n);

#define W_WSAEOPNOTSUPP 10045
#define W_WSAENETUNREACH 10051
#define W_WSAENOBUFS 10055
#define W_WSAENETDOWN 10050

static void w4(uint8_t a[KSL_UDP_ADDR_LEN], uint16_t port) {
    memset(a, 0, KSL_UDP_ADDR_LEN);
    a[0] = 4;
    a[1] = (uint8_t)(port >> 8);
    a[2] = (uint8_t)port;
    a[3] = 127;
    a[6] = 1;
}
/* the build number of this Windows: RtlGetVersion, which no application manifest changes (GetVersionEx answers 9200 without one) */
static DWORD win_build(void) {
    typedef LONG(WINAPI * version_fn)(OSVERSIONINFOW *);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    version_fn get = nt ? (version_fn)(void *)GetProcAddress(nt, "RtlGetVersion") : NULL;
    OSVERSIONINFOW v;
    memset(&v, 0, sizeof v);
    v.dwOSVersionInfoSize = sizeof v;
    CHECK(get && get(&v) == 0, "RtlGetVersion");
    return v.dwBuildNumber;
}
/* wine answers a Windows build of its choice and need not have what that build has */
static int on_wine(void) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    return nt && GetProcAddress(nt, "wine_get_version") != NULL;
}
#define USO_BUILD 19041 /* Windows 10 and Windows Server, version 2004: the first with UDP_SEND_MSG_SIZE */
/* a plain Winsock socket with SO_REUSEADDR on 127.0.0.1:port: 1 when its bind is refused */
static int raw_reuseaddr_bind_fails(const uint8_t a[KSL_UDP_ADDR_LEN]) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        printf("raw socket: %d\n", WSAGetLastError());
        return 0;
    }
    BOOL yes = TRUE;
    if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof yes) != 0) {
        printf("SO_REUSEADDR: %d\n", WSAGetLastError());
        closesocket(s);
        return 0;
    }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    memcpy(&sa.sin_port, a + 1, 2);
    memcpy(&sa.sin_addr, a + 3, 4);
    int r = bind(s, (struct sockaddr *)&sa, sizeof sa);
    closesocket(s);
    return r != 0;
}
static uint16_t wport(const uint8_t a[KSL_UDP_ADDR_LEN]) {
    return (uint16_t)((a[1] << 8) | a[2]);
}
static ksl_udp *wopen(const uint8_t at[KSL_UDP_ADDR_LEN], int flags, uint8_t local[KSL_UDP_ADDR_LEN]) {
    uint32_t err = 0;
    char msg[128] = {0};
    ksl_udp *u = ksl_udp_open(at, flags, &err, msg, sizeof msg);
    if (!u) {
        printf("open: %u %s\n", err, msg);
        return NULL;
    }
    size_t n = 0;
    CHECK(ksl_udp_get(u, KSL_UDP_GET_LOCAL, local, KSL_UDP_ADDR_LEN, &n) == KSL_OK && n == KSL_UDP_ADDR_LEN,
          "local address");
    return u;
}
/* a 4-byte big-endian value of ksl_udp_get */
static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static ksl_udp *wopen_lo(int flags, uint8_t local[KSL_UDP_ADDR_LEN]) {
    uint8_t a[KSL_UDP_ADDR_LEN];
    w4(a, 0);
    return wopen(a, flags, local);
}
/* the socket of u (KSL_UDP_GET_FD), -1 when it cannot be read */
static int wfd(ksl_udp *u) {
    uint8_t fd8[4];
    size_t n = 0;
    if (ksl_udp_get(u, KSL_UDP_GET_FD, fd8, 4, &n) != KSL_OK || n != 4)
        return -1;
    return (int)rd32(fd8);
}
/* the AF_INET socket of a split u (KSL_UDP_GET_FD2), -1 when it has none */
static int wfd2(ksl_udp *u) {
    uint8_t fd8[4];
    size_t n = 0;
    if (ksl_udp_get(u, KSL_UDP_GET_FD2, fd8, 4, &n) != KSL_OK || n != 4)
        return -2;
    uint32_t v = rd32(fd8);
    return v == 0xffffffffu ? -1 : (int)v;
}
/* IPV6_V6ONLY of socket fd: 1, 0, -1 when unreadable */
static int wv6only(int fd) {
    DWORD v = 0;
    int l = (int)sizeof v;
    if (fd < 0 || getsockopt((SOCKET)(UINT_PTR)(uint32_t)fd, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&v, &l) != 0)
        return -1;
    return v ? 1 : 0;
}
/* the address family of socket fd (AF_INET or AF_INET6) through SO_PROTOCOL_INFOW, as win_fd_family reads it; -1 when unreadable */
static int wfamily(int fd) {
    WSAPROTOCOL_INFOW pi;
    int l = (int)sizeof pi;
    memset(&pi, 0, sizeof pi);
    if (fd < 0 || getsockopt((SOCKET)(UINT_PTR)(uint32_t)fd, SOL_SOCKET, SO_PROTOCOL_INFOW, (char *)&pi, &l) != 0)
        return -1;
    return pi.iAddressFamily;
}
static uint32_t wcaps(ksl_udp *u, uint16_t *gso_max) {
    uint8_t c[8];
    size_t n = 0;
    CHECK(ksl_udp_get(u, KSL_UDP_GET_CAPS, c, 8, &n) == KSL_OK && n == 8, "caps");
    if (gso_max)
        *gso_max = (uint16_t)((c[4] << 8) | c[5]);
    return ((uint32_t)c[0] << 24) | ((uint32_t)c[1] << 16) | ((uint32_t)c[2] << 8) | c[3];
}
/* n datagrams of len bytes from a to `to`, received on b (up to 64); returns the count received */
static uint32_t wping(ksl_udp *a, ksl_udp *b, const uint8_t to[KSL_UDP_ADDR_LEN], uint32_t n, uint32_t len, uint8_t ecn,
                      uint8_t *recv_ecn, uint8_t *recv_addr, uint32_t *recv_lens) {
    uint8_t *bufs[64];
    uint32_t lens[64];
    uint8_t addrs[64 * KSL_UDP_ADDR_LEN];
    uint8_t ecns[64];
    for (uint32_t i = 0; i < n; i++) {
        bufs[i] = malloc(len);
        memset(bufs[i], (int)i, len);
        lens[i] = len;
        memcpy(addrs + i * KSL_UDP_ADDR_LEN, to, KSL_UDP_ADDR_LEN);
        ecns[i] = ecn;
    }
    uint32_t sent = 0;
    CHECK(ksl_udp_send(a, bufs, lens, addrs, ecns, n, &sent) == KSL_OK && sent == n, "send batch");
    uint8_t *rb[64];
    uint32_t rc[64], rl[64], got = 0, total = 0;
    uint8_t ra[64 * KSL_UDP_ADDR_LEN], re[64];
    for (uint32_t i = 0; i < 64; i++) {
        rb[i] = malloc(1500);
        rc[i] = 1500;
    }
    for (int t = 0; t < 50 && total < n; t++) {
        int r = ksl_udp_recv(b, rb + total, rc + total, rl + total, ra + total * KSL_UDP_ADDR_LEN, re + total,
                             64 - total, &got, 200);
        if (r == KSL_WANT_READ)
            continue;
        CHECK(r == KSL_OK, "recv");
        total += got;
    }
    for (uint32_t i = 0; i < total && i < n; i++) {
        if (recv_lens)
            recv_lens[i] = rl[i];
        if (recv_ecn)
            recv_ecn[i] = re[i];
        if (recv_addr)
            memcpy(recv_addr + i * KSL_UDP_ADDR_LEN, ra + i * KSL_UDP_ADDR_LEN, KSL_UDP_ADDR_LEN);
    }
    for (uint32_t i = 0; i < n; i++)
        free(bufs[i]);
    for (uint32_t i = 0; i < 64; i++)
        free(rb[i]);
    return total;
}
static uint32_t wdrain(ksl_udp *b, uint32_t *lens, uint8_t *ecns, uint32_t max) {
    uint8_t *rb[8];
    uint32_t rc[8], rl[8], got = 0, total = 0;
    uint8_t ra[8 * KSL_UDP_ADDR_LEN], re[8];
    for (int i = 0; i < 8; i++) {
        rb[i] = malloc(1500);
        rc[i] = 1500;
    }
    for (int t = 0; t < 20; t++) {
        if (ksl_udp_recv(b, rb, rc, rl, ra, re, 8, &got, 100) != KSL_OK)
            break;
        for (uint32_t i = 0; i < got; i++) {
            if (total < max) {
                if (lens)
                    lens[total] = rl[i];
                if (ecns)
                    ecns[total] = re[i];
            }
            total++;
        }
    }
    for (int i = 0; i < 8; i++)
        free(rb[i]);
    return total;
}

static DWORD WINAPI blocked_recv_2s(LPVOID p) {
    ksl_udp *u = p;
    uint8_t b0[1500];
    uint8_t *b[1] = {b0};
    uint32_t cap[1] = {1500}, l[1], got = 0;
    uint8_t a[KSL_UDP_ADDR_LEN], e[1];
    ksl_udp_recv(u, b, cap, l, a, e, 1, &got, 2000);
    return 0;
}
struct arrival {
    ksl_udp *d;
    uint8_t to[KSL_UDP_ADDR_LEN];
    LARGE_INTEGER sent_at;
};
static DWORD WINAPI send_later(LPVOID p) {
    struct arrival *a = p;
    Sleep(30);
    uint8_t buf[64] = {0};
    uint8_t *bufs[1] = {buf};
    uint32_t lens[1] = {64}, sent = 0;
    uint8_t e[1] = {0};
    QueryPerformanceCounter(&a->sent_at);
    ksl_udp_send(a->d, bufs, lens, a->to, e, 1, &sent);
    return 0;
}
/* ms from the send to the return of a receive that was already blocked (2 s timeout) */
static int arrival_wake_ms(ksl_udp *c, ksl_udp *d, const uint8_t lc[KSL_UDP_ADDR_LEN]) {
    struct arrival a;
    a.d = d;
    memcpy(a.to, lc, KSL_UDP_ADDR_LEN);
    LARGE_INTEGER f, t0, t1;
    QueryPerformanceFrequency(&f);
    HANDLE th = CreateThread(NULL, 0, send_later, &a, 0, NULL);
    if (!th)
        return 100000;
    QueryPerformanceCounter(&t0);
    uint8_t rb0[1500];
    uint8_t *rb[1] = {rb0};
    uint32_t rc[1] = {1500}, rl[1], got = 0;
    uint8_t ra[KSL_UDP_ADDR_LEN], re[1];
    int r = ksl_udp_recv(c, rb, rc, rl, ra, re, 1, &got, 2000);
    QueryPerformanceCounter(&t1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    if (r != KSL_OK || got != 1) {
        got = 0;
        ksl_udp_recv(c, rb, rc, rl, ra, re, 1, &got, 200);
        return 5000;
    } /* never woke */
    return (int)((t1.QuadPart - a.sent_at.QuadPart) * 1000 / f.QuadPart);
}

/* ksl_udp_sender on Windows: the same cases as test_udp.c udp_sender_cases, threads from CreateThread */
#define WSENDER_THREADS 4
#define WSENDER_EACH 10000
#define WSENDER_LEN 48
#define WSENDER_WINDOW 1024
struct wsender_run {
    ksl_udp *clone;
    const uint8_t *to;
    uint8_t id;
    volatile LONG *received, *sent;
    int failed;
};
static void wsender_payload(uint8_t *p, uint8_t id, uint32_t seq) {
    p[0] = id;
    p[1] = (uint8_t)(seq >> 24);
    p[2] = (uint8_t)(seq >> 16);
    p[3] = (uint8_t)(seq >> 8);
    p[4] = (uint8_t)seq;
    for (int i = 5; i < WSENDER_LEN; i++)
        p[i] = (uint8_t)(id * 31 + seq * 7 + (uint32_t)i);
}
static DWORD WINAPI wclone_sender(LPVOID arg) {
    struct wsender_run *r = arg;
    uint8_t buf[8][WSENDER_LEN];
    uint8_t *bufs[8];
    uint32_t lens[8];
    uint8_t addrs[8 * KSL_UDP_ADDR_LEN], ecn[8] = {0};
    for (int i = 0; i < 8; i++) {
        bufs[i] = buf[i];
        lens[i] = WSENDER_LEN;
        memcpy(addrs + i * KSL_UDP_ADDR_LEN, r->to, KSL_UDP_ADDR_LEN);
    }
    uint32_t seq = 0;
    while (seq < WSENDER_EACH) {
        if (InterlockedCompareExchange(r->sent, 0, 0) - InterlockedCompareExchange(r->received, 0, 0) >=
            WSENDER_WINDOW) {
            SwitchToThread();
            continue;
        }
        uint32_t n = WSENDER_EACH - seq < 8 ? WSENDER_EACH - seq : 8;
        for (uint32_t i = 0; i < n; i++)
            wsender_payload(buf[i], r->id, seq + i);
        uint32_t sent = 0;
        if (ksl_udp_send(r->clone, bufs, lens, addrs, ecn, n, &sent) != KSL_OK) {
            r->failed = 1;
            return 0;
        }
        seq += sent;
        InterlockedExchangeAdd(r->sent, (LONG)sent);
        if (!sent)
            SwitchToThread();
    }
    return 0;
}
static int64_t wlive(int which) {
    int64_t v[KSL_LIVE_COUNT];
    ksl_live_objects(v, KSL_LIVE_COUNT);
    return v[which];
}
static int wrecv1(ksl_udp *u, int timeout_ms) {
    uint8_t buf[2048];
    uint8_t *bufs[1] = {buf};
    uint32_t caps[1] = {sizeof buf}, lens[1], got = 0;
    uint8_t ra[KSL_UDP_ADDR_LEN], re[1];
    int r = ksl_udp_recv(u, bufs, caps, lens, ra, re, 1, &got, timeout_ms);
    if (r == KSL_ERROR)
        return -1;
    return r == KSL_OK && got == 1 ? (int)lens[0] : 0;
}
static uint32_t wsend1(ksl_udp *u, const uint8_t to[KSL_UDP_ADDR_LEN], uint32_t len) {
    uint8_t buf[2048];
    memset(buf, 0x41, sizeof buf);
    uint8_t *bufs[1] = {buf};
    uint32_t lens[1] = {len}, sent = 0;
    uint8_t ecn[1] = {0};
    return ksl_udp_send(u, bufs, lens, to, ecn, 1, &sent) == KSL_OK ? sent : 0;
}
static void udp_sender_win_cases(void) {
    /* udp_sender_clones_send_concurrently */
    {
        uint8_t la[KSL_UDP_ADDR_LEN];
        ksl_udp *base = wopen_lo(KSL_UDP_ECN | KSL_UDP_GSO | KSL_UDP_GRO | KSL_UDP_DF, la);
        ksl_udp *clones[WSENDER_THREADS] = {0};
        int ok = base != NULL;
        for (int i = 0; ok && i < WSENDER_THREADS; i++)
            ok = (clones[i] = ksl_udp_sender(base, NULL, NULL, 0)) != NULL;
        CHECK(ok, "four sender clones");
        if (ok) {
            CHECK(wcaps(clones[0], NULL) == wcaps(base, NULL), "a clone has the socket's granted flags");
            volatile LONG received = 0, sent = 0;
            struct wsender_run runs[WSENDER_THREADS];
            HANDLE th[WSENDER_THREADS];
            for (int i = 0; i < WSENDER_THREADS; i++) {
                runs[i] = (struct wsender_run){clones[i], la, (uint8_t)i, &received, &sent, 0};
                th[i] = CreateThread(NULL, 0, wclone_sender, &runs[i], 0, NULL);
            }
            static uint8_t seen[WSENDER_THREADS][WSENDER_EACH];
            memset(seen, 0, sizeof seen);
            uint8_t rbuf[64][128];
            uint8_t *rb[64];
            uint32_t rc[64], rl[64];
            uint8_t ra[64 * KSL_UDP_ADDR_LEN], re[64];
            for (int i = 0; i < 64; i++) {
                rb[i] = rbuf[i];
                rc[i] = sizeof rbuf[i];
            }
            int bad = 0, dup = 0, total = 0;
            ULONGLONG deadline = GetTickCount64() + 60000;
            while (total < WSENDER_THREADS * WSENDER_EACH && GetTickCount64() < deadline) {
                uint32_t got = 0;
                int r = ksl_udp_recv(base, rb, rc, rl, ra, re, 64, &got, 200);
                if (r == KSL_WANT_READ)
                    continue;
                if (r != KSL_OK) {
                    bad++;
                    break;
                }
                for (uint32_t i = 0; i < got; i++) {
                    uint8_t expect[WSENDER_LEN];
                    uint8_t id = rb[i][0];
                    uint32_t seq =
                        (uint32_t)rb[i][1] << 24 | (uint32_t)rb[i][2] << 16 | (uint32_t)rb[i][3] << 8 | rb[i][4];
                    if (rl[i] != WSENDER_LEN || id >= WSENDER_THREADS || seq >= WSENDER_EACH) {
                        bad++;
                        continue;
                    }
                    wsender_payload(expect, id, seq);
                    if (memcmp(expect, rb[i], WSENDER_LEN))
                        bad++;
                    else if (seen[id][seq]++)
                        dup++;
                    else
                        total++;
                }
                InterlockedExchangeAdd(&received, (LONG)got);
            }
            if (total < WSENDER_THREADS * WSENDER_EACH)
                InterlockedExchange(&received, WSENDER_THREADS * WSENDER_EACH);
            int failed = 0;
            for (int i = 0; i < WSENDER_THREADS; i++) {
                if (th[i]) {
                    WaitForSingleObject(th[i], INFINITE);
                    CloseHandle(th[i]);
                } else
                    failed = 1;
                failed |= runs[i].failed;
            }
            CHECK(!failed, "every clone's sends succeeded");
            CHECK(bad == 0 && dup == 0, "every datagram intact and received once");
            CHECK(total == WSENDER_THREADS * WSENDER_EACH, "udp_sender_clones_send_concurrently: all 40 000 received");
            if (total != WSENDER_THREADS * WSENDER_EACH)
                printf("    %d of %d received (%d bad, %d duplicate)\n", total, WSENDER_THREADS * WSENDER_EACH, bad,
                       dup);
        }
        for (int i = 0; i < WSENDER_THREADS; i++)
            ksl_udp_close(clones[i]);
        ksl_udp_close(base);
    }
    /* udp_sender_outlives_base_close_order */
    {
        int64_t udp0 = wlive(KSL_LIVE_UDP), wake0 = wlive(KSL_LIVE_WAKE);
        uint8_t la[KSL_UDP_ADDR_LEN], lb[KSL_UDP_ADDR_LEN];
        ksl_udp *peer = wopen_lo(0, lb);
        ksl_udp *base = wopen_lo(0, la);
        ksl_udp *clone = base ? ksl_udp_sender(base, NULL, NULL, 0) : NULL;
        CHECK(peer && base && clone, "socket, clone and peer");
        if (peer && base && clone) {
            CHECK(wlive(KSL_LIVE_UDP) == udp0 + 3, "a clone counts as a live ksl_udp");
            CHECK(wsend1(clone, lb, 100) == 1 && wrecv1(peer, 2000) == 100, "the clone sends");
            ksl_udp_close(base);
            CHECK(wsend1(clone, lb, 8) == 0, "negative: a clone of a closed socket no longer sends");
            CHECK(wlive(KSL_LIVE_UDP) == udp0 + 2, "the closed base is no longer live");
            ksl_udp_close(clone);
        }
        base = wopen_lo(0, la);
        clone = base ? ksl_udp_sender(base, NULL, NULL, 0) : NULL;
        if (peer && base && clone) {
            ksl_udp_close(clone);
            CHECK(wsend1(base, lb, 120) == 1 && wrecv1(peer, 2000) == 120, "the socket sends after its clone closed");
            CHECK(wsend1(peer, la, 130) == 1 && wrecv1(base, 2000) == 130,
                  "the socket receives after its clone closed");
            ksl_udp_close(base);
        }
        ksl_udp_close(peer);
        CHECK(wlive(KSL_LIVE_UDP) == udp0 && wlive(KSL_LIVE_WAKE) == wake0,
              "udp_sender_outlives_base_close_order: the counters come back");
    }
    /* negative_udp_sender_cannot_receive */
    {
        uint8_t la[KSL_UDP_ADDR_LEN], lb[KSL_UDP_ADDR_LEN];
        ksl_udp *peer = wopen_lo(0, lb);
        ksl_udp *base = wopen_lo(0, la);
        ksl_udp *clone = base ? ksl_udp_sender(base, NULL, NULL, 0) : NULL;
        CHECK(peer && base && clone, "socket, clone and peer");
        if (peer && base && clone) {
            CHECK(wsend1(peer, la, 140) == 1, "a datagram for the socket");
            CHECK(wrecv1(clone, 200) == -1, "negative_udp_sender_cannot_receive: KSL_ERROR");
            uint8_t e[600];
            size_t n = 0;
            CHECK(ksl_udp_get(clone, KSL_UDP_GET_ERROR, e, sizeof e, &n) == KSL_OK && n >= 4 &&
                      ((uint32_t)e[0] << 24 | (uint32_t)e[1] << 16 | (uint32_t)e[2] << 8 | e[3]) == KSL_E_NOT_SUPPORTED,
                  "the clone's error is KSL_E_NOT_SUPPORTED");
            CHECK(wrecv1(base, 2000) == 140, "the socket still gets its datagram");
        }
        uint32_t err = 0;
        CHECK(ksl_udp_sender(NULL, &err, NULL, 0) == NULL && err == KSL_E_BAD_ARG, "negative: no clone of nothing");
        /* negative_udp_sender_after_shutdown_is_wsaeshutdown: what Winsock answers a send on a socket shut down (test_udp.c:
           EPIPE on Linux and Darwin), *sent 0 */
        if (base && clone) {
            ksl_udp_shutdown(base);
            uint8_t z[8] = {0}, ze[1] = {0}, eb[600];
            uint8_t *zb[1] = {z};
            uint32_t zl[1] = {8}, sent = 7;
            size_t en = 0;
            CHECK(ksl_udp_send(clone, zb, zl, la, ze, 1, &sent) == KSL_ERROR && sent == 0,
                  "negative_udp_sender_after_shutdown_is_wsaeshutdown: KSL_ERROR, nothing sent");
            CHECK(ksl_udp_get(clone, KSL_UDP_GET_ERROR, eb, sizeof eb, &en) == KSL_OK && en >= 4 &&
                      rd32(eb) == WSAESHUTDOWN,
                  "negative_udp_sender_after_shutdown_is_wsaeshutdown: the clone's error is WSAESHUTDOWN");
        }
        ksl_udp_close(clone);
        ksl_udp_close(base);
        ksl_udp_close(peer);
    }
}

void run_udp_win(void) {
    uint8_t la[KSL_UDP_ADDR_LEN], lb[KSL_UDP_ADDR_LEN];
    ksl_udp *a = wopen_lo(KSL_UDP_ECN | KSL_UDP_GSO | KSL_UDP_GRO | KSL_UDP_DF | KSL_UDP_REUSEPORT, la),
            *b = wopen_lo(KSL_UDP_ECN | KSL_UDP_GSO | KSL_UDP_GRO | KSL_UDP_DF, lb);
    CHECK(a && b, "udp_open on loopback (Windows)");
    if (!a || !b) {
        if (a)
            ksl_udp_close(a);
        if (b)
            ksl_udp_close(b);
        return;
    }
    uint16_t gso_max = 0;
    uint32_t caps = wcaps(a, &gso_max);
    printf("udp(win): granted ECN=%d USO=%d URO=%d DF=%d\n", !!(caps & KSL_UDP_ECN), !!(caps & KSL_UDP_GSO),
           !!(caps & KSL_UDP_GRO), !!(caps & KSL_UDP_DF));
    CHECK(caps & KSL_UDP_DF, "DF granted (IP_DONTFRAGMENT)");
    /* where the system has USO its cases run whatever was granted: a grant lost by ksl is a failure, not a case less */
    const DWORD build = win_build();
    const int uso = (build >= USO_BUILD && !on_wine()) || (caps & KSL_UDP_GSO);
    CHECK(!uso || (caps & KSL_UDP_GSO), "USO granted on a Windows that has UDP_SEND_MSG_SIZE");
    if (!uso)
        printf("SKIPPED udp(win): build %lu has no USO: udp_win_uso_transient_error_keeps_uso and "
               "udp_win_uso_refused_falls_back\n",
               (unsigned long)build);
    CHECK(!(caps & KSL_UDP_REUSEPORT), "REUSEPORT never granted on Windows (exclusive bind)");
    CHECK((caps & KSL_UDP_GSO) ? gso_max >= 2 : 1, "USO max segments when granted");
    /* udp_win_batch_send_recv: 32 datagrams of distinct lengths, each with the sender's address */
    {
        uint8_t *bufs[32];
        uint32_t lens[32];
        uint8_t addrs[32 * KSL_UDP_ADDR_LEN];
        uint8_t ecns[32];
        for (uint32_t i = 0; i < 32; i++) {
            lens[i] = 100 + i * 37;
            bufs[i] = malloc(lens[i]);
            memset(bufs[i], (int)i, lens[i]);
            memcpy(addrs + i * KSL_UDP_ADDR_LEN, lb, KSL_UDP_ADDR_LEN);
            ecns[i] = 0;
        }
        uint32_t sent = 0;
        CHECK(ksl_udp_send(a, bufs, lens, addrs, ecns, 32, &sent) == KSL_OK && sent == 32, "32 sent");
        uint8_t *rb[64];
        uint32_t rc[64], rl[64], total = 0, got;
        uint8_t ra[64 * KSL_UDP_ADDR_LEN], re[64];
        for (int i = 0; i < 64; i++) {
            rb[i] = malloc(1500);
            rc[i] = 1500;
        }
        for (int t = 0; t < 50 && total < 32; t++) {
            int r = ksl_udp_recv(b, rb + total, rc + total, rl + total, ra + total * KSL_UDP_ADDR_LEN, re + total,
                                 64 - total, &got, 200);
            if (r == KSL_WANT_READ)
                continue;
            CHECK(r == KSL_OK, "recv batch");
            total += got;
        }
        CHECK(total == 32, "32 received");
        int ok = 1;
        for (uint32_t i = 0; i < total; i++) {
            if ((rl[i] - 100) % 37 != 0 || rb[i][0] != (uint8_t)((rl[i] - 100) / 37) ||
                wport(ra + i * KSL_UDP_ADDR_LEN) != wport(la) || ra[i * KSL_UDP_ADDR_LEN] != 4)
                ok = 0;
        }
        CHECK(ok, "lengths, family-4 source address and payloads match");
        for (uint32_t i = 0; i < 32; i++)
            free(bufs[i]);
        for (int i = 0; i < 64; i++)
            free(rb[i]);
    }
    /* udp_win_uso_one_call: 8 x 1200 to one address leave in one WSASendMsg with UDP_SEND_MSG_SIZE where USO is granted; 8 arrive either way */
    {
        uint32_t rl[64];
        uint32_t before = ksl_udp_syscalls_for_test(a);
        uint32_t got = wping(a, b, lb, 8, 1200, 0, NULL, NULL, rl);
        CHECK(got == 8, "8 segments delivered");
        int ok = 1;
        for (uint32_t i = 0; i < got; i++)
            if (rl[i] != 1200)
                ok = 0;
        CHECK(ok, "segments are 1200 each");
        if (uso)
            CHECK(ksl_udp_syscalls_for_test(a) - before == 1, "one WSASendMsg for the run (USO)");
        else
            CHECK(ksl_udp_syscalls_for_test(a) - before == 8, "one WSASendMsg per datagram without USO");
    }
    /* udp_win_two_senders_not_merged: each sender's datagrams keep their own source address (threat-model 3.12) */
    {
        uint8_t lc[KSL_UDP_ADDR_LEN];
        ksl_udp *c = wopen_lo(KSL_UDP_GSO, lc);
        CHECK(c != NULL, "third socket");
        if (c) {
            uint8_t ra[64 * KSL_UDP_ADDR_LEN], rc2[64 * KSL_UDP_ADDR_LEN];
            uint32_t rl[64];
            uint32_t g1 = wping(a, b, lb, 4, 1200, 0, NULL, ra, rl), g2 = wping(c, b, lb, 4, 1200, 0, NULL, rc2, rl);
            int ok = g1 == 4 && g2 == 4;
            for (uint32_t i = 0; i < g1; i++)
                if (wport(ra + i * KSL_UDP_ADDR_LEN) != wport(la))
                    ok = 0;
            for (uint32_t i = 0; i < g2; i++)
                if (wport(rc2 + i * KSL_UDP_ADDR_LEN) != wport(lc))
                    ok = 0;
            CHECK(ok, "each sender's datagrams carry its own address");
            ksl_udp_close(c);
        }
    }
    /* udp_win_ecn_roundtrip: where ECN is granted (Windows 10 2004+ / Server 2022) the mark QUIC sends, ECT(0), is written and read
       back. CE is set by routers, never by a QUIC sender (RFC 9000 section 13.4.1, RFC 3168 section 6.1); Windows 11 refuses CE in
       the IP_ECN cmsg (WSAEINVAL) and ksl then sends it unmarked, so that leg only checks the datagram still arrives with a valid codepoint */
    if (caps & KSL_UDP_ECN) {
        uint8_t re[64];
        uint32_t got = wping(a, b, lb, 2, 100, 2, re, NULL, NULL);
        CHECK(got == 2 && re[0] == 2 && re[1] == 2, "ECT(0) arrives");
        got = wping(a, b, lb, 1, 100, 3, re, NULL, NULL);
        CHECK(got == 1 && re[0] <= 3, "a datagram sent with CE arrives");
        if (got == 1)
            printf("udp(win): CE sent over loopback arrived as codepoint %u\n", re[0]);
        /* udp_win_ce_send_keeps_ecn: a refused CE does not turn ECN off: it stays granted and the next ECT(0) datagram arrives as
         ECT(0) (it arrived Not-ECT before; KslDatagramIoTest.ecnSurvivesLoopback on Windows) */
        CHECK(wcaps(a, NULL) & KSL_UDP_ECN, "ECN still granted after a CE send");
        got = wping(a, b, lb, 1, 100, 2, re, NULL, NULL);
        CHECK(got == 1 && re[0] == 2, "ECT(0) still arrives after a CE send");
    } else
        printf("udp(win): ECN not granted by this Windows, ECN roundtrip skipped\n");
    /* udp_win_df_probe_mode: DF granted means IP_DONTFRAGMENT reads back set; where ksl took IP_MTU_DISCOVER it reads back PROBE, never
       DO; where the system refused the option (some Windows 11 builds; msquic never sets it) DF alone is what was granted */
    {
        uint8_t fd8[4];
        size_t n = 0;
        CHECK(ksl_udp_get(a, KSL_UDP_GET_FD, fd8, 4, &n) == KSL_OK && n == 4, "fd");
        int fd = (int)(((uint32_t)fd8[0] << 24) | ((uint32_t)fd8[1] << 16) | ((uint32_t)fd8[2] << 8) | fd8[3]);
        CHECK(ksl_udp_df_bit_for_test(fd) == 1, "DF granted: IP_DONTFRAGMENT reads back set");
        int mode = ksl_udp_df_mode_for_test(fd);
        printf("udp(win): PMTU probe mode %s (IP_MTU_DISCOVER reads %d)\n",
               ksl_udp_df_probe_for_test(a) ? "taken" : "refused by this Windows", mode);
        /* KSL_UDP_DF_DO exactly when a half refused PROBE (on AF_INET6: either half) */
        CHECK(((wcaps(a, NULL) & KSL_UDP_DF_DO) != 0) == !ksl_udp_df_probe_for_test(a),
              "KSL_UDP_DF_DO granted exactly when probe mode is missing on a half");
        if (ksl_udp_df_probe_for_test(a))
            CHECK(mode == 3, "IP_MTU_DISCOVER taken: it reads back PROBE (3), never DO");
        else
            CHECK(mode != 1 /* IP_PMTUDISC_DO (Windows: NOT_SET 0, DO 1, DONT 2, PROBE 3) */,
                  "IP_MTU_DISCOVER refused: whatever the system reports, it is not DO");
    }
    /* udp_win_fd_df_probe: on a SOCKET ksl did not open, left in DO as the JDK's IP_DONTFRAGMENT sets it on Windows, probe mode
       replaces it where the system takes the option */
    {
        SOCKET s4 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        CHECK(s4 != INVALID_SOCKET, "an AF_INET socket");
        int dmode = 1; /* IP_PMTUDISC_DO */
        int took_do = setsockopt(s4, IPPROTO_IP, 71 /* IP_MTU_DISCOVER */, (const char *)&dmode, sizeof dmode) == 0;
        int g = ksl_udp_fd_df_probe((int64_t)s4);
        printf("udp(win): ksl_udp_fd_df_probe granted %d (DO taken first: %d, IP_MTU_DISCOVER now %d)\n", g, took_do,
               ksl_udp_fd_df_mode((int64_t)s4, 4));
        CHECK(g >= 0, "a socket: not KSL_ERROR");
        CHECK(!(g & KSL_FD_DF_INET6), "AF_INET: one half");
        CHECK((g & KSL_FD_DF_V4) != 0 || (g & KSL_FD_DF_V4_DO) != 0,
              "DF always: probe mode, else DO (IP_DONTFRAGMENT)");
        if (g & KSL_FD_DF_V4)
            CHECK(ksl_udp_fd_df_mode((int64_t)s4, 4) == 3, "probe mode read back");
        CHECK(ksl_udp_fd_df_probe(-1) == KSL_ERROR, "no socket: KSL_ERROR");
        CHECK(ksl_udp_df_bit_for_test((int)s4) == 1, "IP_DONTFRAGMENT set");
        closesocket(s4);
    }
    /* udp_win_fd_df_probe_unbound_dual: the JDK's dual-stack channel as NioDatagramIo hands it over, AF_INET6 and not bound yet
       (getsockname refuses an unbound socket with WSAEINVAL: ksl answered KSL_ERROR and the JVM socket fell back to the JDK's
       DO-mode option, or had no DF at all below JDK 19); then the same on a bound one */
    for (int bound = 0; bound <= 1; bound++) {
        SOCKET s6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
        if (s6 == INVALID_SOCKET) {
            printf("udp(win): no IPv6 socket, fd_df_probe on AF_INET6 skipped\n");
            break;
        }
        DWORD off = 0;
        CHECK(setsockopt(s6, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof off) == 0,
              "dual-stack, as the JDK's");
        if (bound) {
            struct sockaddr_in6 any6;
            memset(&any6, 0, sizeof any6);
            any6.sin6_family = AF_INET6;
            CHECK(bind(s6, (struct sockaddr *)&any6, sizeof any6) == 0, "bound to [::]:0");
        }
        int g = ksl_udp_fd_df_probe((int64_t)s6);
        printf("udp(win): ksl_udp_fd_df_probe on an %s AF_INET6 socket granted %d\n", bound ? "bound" : "unbound", g);
        CHECK(g >= 0, "an AF_INET6 socket, bound or not: not KSL_ERROR");
        CHECK((g & KSL_FD_DF_INET6) != 0, "AF_INET6: both halves");
        CHECK((g & (KSL_FD_DF_V4 | KSL_FD_DF_V4_DO)) != 0, "the v4-mapped half has DF");
        CHECK((g & (KSL_FD_DF_V6 | KSL_FD_DF_V6_DO)) != 0, "the IPv6 half has DF");
        /* on AF_INET6 this read-back may reflect IPV6_DONTFRAG (udp_win_loopback6_df); the grant bits above are the proof */
        CHECK(ksl_udp_df_bit_for_test((int)s6) == 1, "AF_INET6: IP_DONTFRAGMENT reads back set");
        closesocket(s6);
    }
    /* udp_win_fd_df_probe_not_ip: a socket of another family is no IP socket, KSL_ERROR (AF_UNIX: Windows 10 1803 and later) */
    {
        SOCKET su = socket(AF_UNIX, SOCK_STREAM, 0);
        if (su != INVALID_SOCKET) {
            CHECK(ksl_udp_fd_df_probe((int64_t)su) == KSL_ERROR, "AF_UNIX: KSL_ERROR");
            closesocket(su);
        } else
            printf("udp(win): no AF_UNIX socket, the not-IP case skipped\n");
    }
    /* udp_win_truncated_datagram_dropped: 1400 bytes into a 1000-byte slot are dropped, not truncated */
    {
        uint8_t *bufs[1];
        uint32_t lens[1] = {1400};
        uint8_t ecns[1] = {0};
        bufs[0] = malloc(1400);
        memset(bufs[0], 7, 1400);
        uint32_t sent = 0;
        CHECK(ksl_udp_send(a, bufs, lens, lb, ecns, 1, &sent) == KSL_OK && sent == 1, "big one sent");
        uint8_t *rb[1];
        uint32_t rc[1] = {1000}, rl[1], got = 0;
        uint8_t ra[KSL_UDP_ADDR_LEN], re[1];
        rb[0] = malloc(1000);
        int r = ksl_udp_recv(b, rb, rc, rl, ra, re, 1, &got, 300);
        CHECK((r == KSL_OK && got == 0) || r == KSL_WANT_READ, "truncated datagram dropped");
        free(bufs[0]);
        free(rb[0]);
    }
    /* udp_win_uso_transient_error_keeps_uso: WSAENOBUFS on a USO send resends that run one by one and leaves USO on */
    if (uso) {
        uint32_t rl[64];
        uint32_t before = ksl_udp_syscalls_for_test(a);
        ksl_udp_fail_next_gso_for_test(a, W_WSAENOBUFS);
        CHECK(wping(a, b, lb, 6, 1000, 0, NULL, NULL, rl) == 6, "WSAENOBUFS on USO: all six delivered one by one");
        CHECK(ksl_udp_syscalls_for_test(a) - before == 7, "the refused USO call, then six single sends");
        CHECK(wcaps(a, NULL) & KSL_UDP_GSO, "USO still granted after a transient error");
        before = ksl_udp_syscalls_for_test(a);
        CHECK(wping(a, b, lb, 6, 1000, 0, NULL, NULL, rl) == 6 && ksl_udp_syscalls_for_test(a) - before == 1,
              "the next run leaves in one USO call");
    }
    /* udp_win_uso_refused_falls_back: WSAEOPNOTSUPP on a USO send turns USO off and resends every segment one by one */
    if (uso) {
        ksl_udp_fail_next_gso_for_test(a, W_WSAEOPNOTSUPP);
        uint32_t rl[64];
        CHECK(wping(a, b, lb, 6, 1000, 0, NULL, NULL, rl) == 6, "all six delivered after the fallback");
        CHECK(!(wcaps(a, NULL) & KSL_UDP_GSO), "USO withdrawn from the caps");
    }
    /* udp_win_transient_error_skips_the_slot: WSAENETUNREACH loses that datagram only */
    {
        uint8_t *bufs[2];
        uint32_t lens[2] = {100, 90};
        uint8_t addrs[2 * KSL_UDP_ADDR_LEN];
        uint8_t ecns[2] = {0, 0};
        for (int i = 0; i < 2; i++) {
            bufs[i] = malloc(100);
            memset(bufs[i], 0x60 + i, 100);
            memcpy(addrs + i * KSL_UDP_ADDR_LEN, lb, KSL_UDP_ADDR_LEN);
        }
        uint32_t sent = 0;
        uint32_t why = 0;
        uint64_t r0 = ksl_udp_refused(a, NULL);
        ksl_udp_fail_next_send_for_test(a, W_WSAENETUNREACH);
        CHECK(ksl_udp_send(a, bufs, lens, addrs, ecns, 2, &sent) == KSL_OK && sent == 2,
              "WSAENETUNREACH: the slot is given up, the socket lives");
        CHECK(ksl_udp_refused(a, &why) == r0 + 1 && why == W_WSAENETUNREACH,
              "udp_win_refused_counts_the_slot: with its Winsock code");
        CHECK(wdrain(b, NULL, NULL, 0) == 1, "the other datagram reached the wire");
        for (int i = 0; i < 2; i++)
            free(bufs[i]);
    }
    /* udp_win_bad_destination_keeps_ecn: port 0 is the destination's fault; the valid slot behind it still leaves marked */
    {
        uint8_t zero[KSL_UDP_ADDR_LEN];
        w4(zero, 0);
        uint8_t *bufs[2];
        uint32_t lens[2] = {100, 90};
        uint8_t addrs[2 * KSL_UDP_ADDR_LEN];
        uint8_t ecns[2] = {2, 2};
        uint32_t sent = 0;
        for (int i = 0; i < 2; i++) {
            bufs[i] = malloc(100);
            memset(bufs[i], 0x30 + i, 100);
        }
        memcpy(addrs, zero, KSL_UDP_ADDR_LEN);
        memcpy(addrs + KSL_UDP_ADDR_LEN, lb, KSL_UDP_ADDR_LEN);
        uint32_t before = wcaps(a, NULL) & KSL_UDP_ECN;
        CHECK(ksl_udp_send(a, bufs, lens, addrs, ecns, 2, &sent) == KSL_OK && sent == 2,
              "[port 0, valid]: the first is lost, both counted, no socket error");
        CHECK((wcaps(a, NULL) & KSL_UDP_ECN) == before, "ECN kept after an error caused by the destination");
        uint32_t rl[4];
        uint8_t re[4];
        CHECK(wdrain(b, rl, re, 4) == 1 && rl[0] == 90 && (!before || re[0] == 2),
              "the valid slot arrived once, still marked where ECN is on");
        for (int i = 0; i < 2; i++)
            free(bufs[i]);
    }
    /* udp_win_uro_split: a synthetic 3000-byte train with UDP_COALESCED_INFO = 1200 splits into 1200, 1200, 600 with the source and
       the mark on each; a second train's slot too small for its segment drops that segment only; leftovers wait for the next call */
    {
        uint8_t lc[KSL_UDP_ADDR_LEN];
        ksl_udp *c = wopen_lo(0, lc);
        CHECK(c != NULL, "socket for the splitter");
        if (c) {
            static uint8_t train[3000];
            for (int i = 0; i < 3000; i++)
                train[i] = (uint8_t)(i / 1200 + 1);
            uint8_t s0[1500], s1[1500], s2[1500];
            uint8_t *sb[3] = {s0, s1, s2};
            uint32_t sc[3] = {1500, 1500, 1500}, sl[3] = {0};
            uint8_t sa[3 * KSL_UDP_ADDR_LEN], se[3] = {0};
            uint32_t got = ksl_udp_split_for_test(c, train, 3000, 1200, 2, 4433, sb, sc, sl, sa, se, 2);
            CHECK(got == 2 && sl[0] == 1200 && sl[1] == 1200 && s0[0] == 1 && s0[1199] == 1 && s1[0] == 2 &&
                      s1[1199] == 2,
                  "two slots: the first two 1200-byte segments, in order");
            CHECK(sa[0] == 4 && wport(sa) == 4433 && sa[3] == 127 && sa[6] == 1 &&
                      wport(sa + KSL_UDP_ADDR_LEN) == 4433 && se[0] == 2 && se[1] == 2,
                  "each segment carries the source and the ECN mark");
            got = ksl_udp_split_for_test(c, NULL, 0, 0, 0, 0, sb, sc, sl, sa, se, 3);
            CHECK(got == 1 && sl[0] == 600 && s0[0] == 3 && s0[599] == 3, "the 600-byte tail waited for the next call");
            uint32_t small[3] = {1000, 1500, 1500};
            got = ksl_udp_split_for_test(c, train, 3000, 1200, 0, 4433, sb, small, sl, sa, se, 3);
            CHECK(got == 1 && sl[0] == 600 && s0[0] == 3,
                  "segments larger than the slot are dropped; the tail that fits takes it");
            got = ksl_udp_split_for_test(c, train, 1000, 0, 0, 4433, sb, sc, sl, sa, se, 3);
            CHECK(got == 1 && sl[0] == 1000, "no UDP_COALESCED_INFO: one datagram");
            ksl_udp_close(c);
        }
    }
    /* udp_win_recv_transient_error: WSAENETDOWN on a receive is a slice without data, not a socket error; the socket keeps working */
    {
        uint8_t *rb[1];
        uint8_t r0[1500];
        rb[0] = r0;
        uint32_t rc[1] = {1500}, rl[1], got = 9;
        uint8_t ra[KSL_UDP_ADDR_LEN], re[1];
        uint8_t *sb1[1] = {r0};
        uint32_t sl1[1] = {100}, sent = 0;
        uint8_t se1[1] = {0};
        memset(r0, 5, 100);
        CHECK(ksl_udp_send(a, sb1, sl1, lb, se1, 1, &sent) == KSL_OK && sent == 1,
              "one datagram pending, so the receive reaches WSARecvMsg");
        ksl_udp_fail_next_recv_for_test(b, W_WSAENETDOWN);
        int r = ksl_udp_recv(b, rb, rc, rl, ra, re, 1, &got, 200);
        CHECK(r == KSL_WANT_READ && got == 0, "WSAENETDOWN: nothing received this slice, no KSL_ERROR");
        uint32_t l2[4];
        CHECK(wdrain(b, l2, NULL, 4) == 1 && l2[0] == 100, "the pending datagram still arrives after WSAENETDOWN");
    }
    /* udp_win_pollerr_does_not_spin: a socket that keeps reporting POLLERR with no SO_ERROR pending idles the slice */
    {
        uint8_t *rb[1];
        uint8_t r0[1500];
        rb[0] = r0;
        uint32_t rc[1] = {1500}, rl[1], got = 9;
        uint8_t ra[KSL_UDP_ADDR_LEN], re[1];
        uint32_t before = ksl_udp_polls_for_test(b);
        ksl_udp_fake_pollerr_for_test(b, 1);
        int r = ksl_udp_recv(b, rb, rc, rl, ra, re, 1, &got, 200);
        ksl_udp_fake_pollerr_for_test(b, 0);
        uint32_t polls = ksl_udp_polls_for_test(b) - before;
        CHECK(r == KSL_WANT_READ && got == 0, "POLLERR without a pending error: a timeout, not KSL_ERROR");
        CHECK(polls <= 10, "POLLERR idles in 50 ms slices instead of spinning");
        if (polls > 10)
            printf("udp(win): %u polls in 200 ms\n", polls);
    }
    /* udp_win_dual_stack: an IPv6 socket on [::] takes IPv4 traffic and reports and answers the peer as family 4 */
    {
        uint8_t any6[KSL_UDP_ADDR_LEN] = {6}, l6[KSL_UDP_ADDR_LEN];
        ksl_udp *d = wopen(any6, KSL_UDP_ECN, l6);
        if (!d)
            printf("udp(win): no IPv6 stack, dual-stack case skipped\n");
        else {
            uint8_t to[KSL_UDP_ADDR_LEN];
            w4(to, wport(l6));
            uint8_t ra[64 * KSL_UDP_ADDR_LEN];
            uint32_t rl[64];
            CHECK(l6[0] == 6, "the dual-stack socket reports family 6 locally");
            CHECK(wping(a, d, to, 2, 200, 0, NULL, ra, rl) == 2 && ra[0] == 4 && wport(ra) == wport(la) &&
                      ra[3] == 127 && ra[6] == 1,
                  "v4 peer reported as 127.0.0.1, family 4");
            CHECK(wping(d, a, la, 1, 150, 0, NULL, NULL, rl) == 1 && rl[0] == 150,
                  "a family-4 destination leaves through the IPv6 socket (v4-mapped)");
            ksl_udp_close(d);
        }
    }
    /* udp_win_wildcard_port_free_on_ipv4_side: a wildcard socket (0.0.0.0 or ::, both dual-stack) never gets a port an IPv4 socket
       holds on 127.0.0.1 (Darwin handed such ports to its dual-stack socket and the IPv4 holder kept the IPv4 datagrams) */
    {
        enum { HOLD = 2000 };
        SOCKET *fds = calloc(HOLD, sizeof(SOCKET));
        uint8_t *taken = calloc(65536, 1);
        int held = 0, opened = 0, collided = 0;
        for (int i = 0; i < HOLD; i++) {
            SOCKET f = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (f == INVALID_SOCKET)
                break;
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            int l = (int)sizeof sa;
            if (bind(f, (struct sockaddr *)&sa, sizeof sa) != 0 || getsockname(f, (struct sockaddr *)&sa, &l) != 0) {
                closesocket(f);
                break;
            }
            taken[ntohs(sa.sin_port)] = 1;
            fds[held++] = f;
        }
        CHECK(held >= 1000, "held IPv4 ports on 127.0.0.1");
        uint8_t any6[KSL_UDP_ADDR_LEN] = {6}, any4[KSL_UDP_ADDR_LEN];
        w4(any4, 0);
        memset(any4 + 3, 0, 4);
        for (int i = 0; i < 128; i++) {
            uint32_t err = 0;
            char msg[128] = {0};
            ksl_udp *w = ksl_udp_open(i % 2 ? any4 : any6, 0, &err, msg, sizeof msg);
            if (!w)
                continue;
            opened++;
            uint8_t lw[KSL_UDP_ADDR_LEN];
            size_t n = 0;
            ksl_udp_get(w, KSL_UDP_GET_LOCAL, lw, KSL_UDP_ADDR_LEN, &n);
            if (taken[wport(lw)])
                collided++;
            ksl_udp_close(w);
        }
        printf("udp(win): %d wildcard opens beside %d held IPv4 ports, %d on a held port\n", opened, held, collided);
        CHECK(opened == 128 && collided == 0, "a wildcard socket's port is free on the IPv4 side too");
        for (int i = 0; i < held; i++)
            closesocket(fds[i]);
        free(fds);
        free(taken);
    }
    /* udp_win_wildcard_explicit_port_kept: 0.0.0.0:P binds port P (the dual-stack socket took :: with port 0, a random port, so a
       server on 0.0.0.0:4433 listened elsewhere) */
    {
        uint8_t lf[KSL_UDP_ADDR_LEN];
        ksl_udp *f = wopen_lo(0, lf);
        uint16_t p = f ? wport(lf) : 0;
        if (f)
            ksl_udp_close(f);
        uint8_t at4[KSL_UDP_ADDR_LEN], lw[KSL_UDP_ADDR_LEN];
        w4(at4, p);
        memset(at4 + 3, 0, 4);
        ksl_udp *w = p ? wopen(at4, 0, lw) : NULL;
        CHECK(w != NULL && wport(lw) == p, "0.0.0.0 with an explicit port binds that port");
        if (w && wport(lw) != p)
            printf("udp(win): asked 0.0.0.0:%u, got port %u\n", p, wport(lw));
        if (w) {
            uint8_t to4[KSL_UDP_ADDR_LEN];
            uint32_t rl[4];
            w4(to4, p);
            CHECK(wping(a, w, to4, 1, 100, 0, NULL, NULL, rl) == 1, "datagrams to 127.0.0.1:P arrive");
            ksl_udp_close(w);
        }
    }
    /* udp_win_wildcard_port_held_on_ipv4_refused: :: or 0.0.0.0 on a port an IPv4 socket holds on 0.0.0.0 is refused */
    {
        SOCKET f = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
        int l = (int)sizeof sa;
        CHECK(f != INVALID_SOCKET && bind(f, (struct sockaddr *)&sa, sizeof sa) == 0 &&
                  getsockname(f, (struct sockaddr *)&sa, &l) == 0,
              "an IPv4 socket on 0.0.0.0");
        uint8_t at[KSL_UDP_ADDR_LEN] = {6};
        at[1] = (uint8_t)(ntohs(sa.sin_port) >> 8);
        at[2] = (uint8_t)ntohs(sa.sin_port);
        uint32_t err = 0;
        char msg[128] = {0};
        ksl_udp *w = ksl_udp_open(at, 0, &err, msg, sizeof msg);
        CHECK(w == NULL && err == KSL_E_BIND, ":: on a port an IPv4 socket holds is refused");
        if (w)
            ksl_udp_close(w);
        uint8_t at4[KSL_UDP_ADDR_LEN];
        w4(at4, ntohs(sa.sin_port));
        memset(at4 + 3, 0, 4);
        err = 0;
        w = ksl_udp_open(at4, 0, &err, msg, sizeof msg);
        CHECK(w == NULL && err == KSL_E_BIND, "0.0.0.0 on a port an IPv4 socket holds is refused");
        if (w)
            ksl_udp_close(w);
        if (f != INVALID_SOCKET)
            closesocket(f);
    }
    /* udp_win_wildcard_dual_stack: 0.0.0.0 opens one dual-stack socket on ::, as on Linux and Apple: 0.0.0.0 and the chosen port are
       reported, IPv4 peers arrive as family 4, and IPv6 destinations are reachable (the Ktor client binds 0.0.0.0:0) */
    {
        uint8_t any4[KSL_UDP_ADDR_LEN];
        w4(any4, 0);
        memset(any4 + 3, 0, 4);
        uint8_t lw[KSL_UDP_ADDR_LEN];
        ksl_udp *w = wopen(any4, KSL_UDP_ECN | KSL_UDP_DF, lw);
        uint8_t l6[KSL_UDP_ADDR_LEN] = {6}, l6b[KSL_UDP_ADDR_LEN];
        l6[18] = 1;
        uint32_t err = 0;
        char msg[128] = {0};
        ksl_udp *s6 = ksl_udp_open(l6, KSL_UDP_ECN, &err, msg, sizeof msg);
        CHECK(w != NULL, "0.0.0.0:0 opens");
        if (w)
            CHECK(lw[0] == 4 && wport(lw) != 0 && !lw[3] && !lw[4] && !lw[5] && !lw[6],
                  "0.0.0.0 asked: 0.0.0.0 and the chosen port reported");
        if (!s6)
            printf("udp(win): no IPv6 loopback (%s), wildcard dual-stack case skipped\n", msg);
        else if (w) {
            size_t n = 0;
            ksl_udp_get(s6, KSL_UDP_GET_LOCAL, l6b, KSL_UDP_ADDR_LEN, &n);
            uint8_t to4[KSL_UDP_ADDR_LEN], to6[KSL_UDP_ADDR_LEN], ra[64 * KSL_UDP_ADDR_LEN];
            uint32_t rl[64];
            w4(to4, wport(lw));
            memcpy(to6, l6, KSL_UDP_ADDR_LEN);
            to6[1] = lw[1];
            to6[2] = lw[2];
            uint32_t c = wcaps(w, NULL);
            CHECK((c & KSL_UDP_DF) && !(c & KSL_UDP_V4_ONLY),
                  "DF granted on the dual-stack socket, not KSL_UDP_V4_ONLY");
            /* on an AF_INET6 socket this read-back may reflect IPV6_DONTFRAG (udp_win_loopback6_df), so it does not prove
               the v4-mapped half on its own; set_df's setsockopt result does */
            CHECK(ksl_udp_df_bit_for_test(wfd(w)) == 1,
                  "the dual-stack socket: IP_DONTFRAGMENT reads back set after the bind");
            CHECK(ksl_udp_df6_bit_for_test(wfd(w)) == 1,
                  "the dual-stack socket's IPv6 half reads back DF after the bind");
            CHECK(wping(a, w, to4, 1, 100, 0, NULL, ra, rl) == 1 && ra[0] == 4 && ra[3] == 127 && ra[6] == 1 &&
                      wport(ra) == wport(la),
                  "from 127.0.0.1: received, reported as family 4");
            CHECK(wping(s6, w, to6, 1, 100, 0, NULL, ra, rl) == 1 && ra[0] == 6 && ra[18] == 1 &&
                      wport(ra) == wport(l6b),
                  "from ::1: received, reported as ::1");
            CHECK(wping(w, s6, l6b, 1, 120, 0, NULL, NULL, rl) == 1 && rl[0] == 120,
                  "to ::1: an IPv6 destination is reachable from 0.0.0.0");
            CHECK(wping(w, a, la, 1, 110, 0, NULL, NULL, rl) == 1 && rl[0] == 110,
                  "to 127.0.0.1: delivered through the v4-mapped half");
            if (c & KSL_UDP_ECN) {
                uint8_t re[4];
                CHECK(wping(w, a, la, 1, 100, 2, re, NULL, NULL) == 1 && re[0] == 2, "ECT(0) on the v4-mapped half");
            }
        }
        if (w)
            ksl_udp_close(w);
        if (s6)
            ksl_udp_close(s6);
    }
    /* udp_win_wildcard_inet: 0.0.0.0 asked with KSL_UDP_INET is one AF_INET socket (also when a split was asked), its IPv6 side left
       to others; :: with the flag stays dual-stack */
    for (int k = 0; k < 2; k++) {
        uint8_t any4[KSL_UDP_ADDR_LEN], lw[KSL_UDP_ADDR_LEN], to4[KSL_UDP_ADDR_LEN];
        w4(any4, 0);
        memset(any4 + 3, 0, 4);
        ksl_udp *w = wopen(any4, KSL_UDP_INET | KSL_UDP_DF | (k ? KSL_UDP_SPLIT : 0), lw);
        CHECK(w != NULL, "udp_win_wildcard_inet: opens");
        if (!w)
            continue;
        uint32_t c = wcaps(w, NULL), rl[64];
        CHECK((c & KSL_UDP_INET) && (c & KSL_UDP_DF) && !(c & (KSL_UDP_SPLIT | KSL_UDP_V4_ONLY | KSL_UDP_V6_ONLY)) &&
                  wfamily(wfd(w)) == AF_INET && wfd2(w) == -1,
              "udp_win_wildcard_inet: one AF_INET socket with DF");
        CHECK(lw[0] == 4 && wport(lw) != 0 && !lw[3] && !lw[4] && !lw[5] && !lw[6],
              "udp_win_wildcard_inet: 0.0.0.0 and the chosen port reported");
        w4(to4, wport(lw));
        CHECK(wping(a, w, to4, 1, 100, 0, NULL, NULL, rl) == 1 && rl[0] == 100, "udp_win_wildcard_inet: IPv4 arrives");
        ksl_udp_close(w);
    }
    {
        uint8_t any6[KSL_UDP_ADDR_LEN] = {6};
        uint32_t err = 0;
        char msg[128] = {0};
        ksl_udp *w = ksl_udp_open(any6, KSL_UDP_INET, &err, msg, sizeof msg);
        if (w) {
            CHECK(!(wcaps(w, NULL) & KSL_UDP_INET) && wfamily(wfd(w)) == AF_INET6 && wv6only(wfd(w)) == 0,
                  "negative_udp_win_wildcard_inet: :: stays dual-stack");
            ksl_udp_close(w);
        } else
            printf("udp(win): no IPv6 sockets (%s), the :: case skipped\n", msg);
    }
    /* udp_win_loopback6_df: a socket on ::1 carries IPv6 alone and gets DF on it, DO exactly when probe mode is missing: DF used to
       be asked for after the bind and for the IPv4 half too, and Windows Server 2025 granted none, so no QUIC on ::1 (CI's
       ClientH3EndpointChoiceTest.anIpv6LoopbackServerIsReachedFromLoopback); then a send and a receive on it */
    {
        uint8_t l6[KSL_UDP_ADDR_LEN] = {6}, lp[KSL_UDP_ADDR_LEN], lq[KSL_UDP_ADDR_LEN];
        l6[18] = 1;
        uint32_t err = 0;
        char msg[128] = {0};
        ksl_udp *p = ksl_udp_open(l6, KSL_UDP_ECN | KSL_UDP_DF, &err, msg, sizeof msg);
        if (!p && (strncmp(msg, "WSASocketW", 10) == 0 || strncmp(msg, "bind", 4) == 0))
            printf("udp(win): no IPv6 loopback (%s), ::1 DF case skipped\n", msg);
        else if (!p) {
            printf("udp(win): ::1 open: %u %s\n", err, msg);
            CHECK(0, "::1 opens where IPv6 sockets and the loopback bind work");
        } else {
            ksl_udp *q = wopen(l6, KSL_UDP_DF, lq);
            size_t n = 0;
            CHECK(ksl_udp_get(p, KSL_UDP_GET_LOCAL, lp, KSL_UDP_ADDR_LEN, &n) == KSL_OK && n == KSL_UDP_ADDR_LEN,
                  "::1: local address");
            uint32_t c = wcaps(p, NULL);
            printf("udp(win): ::1 granted DF=%d DO=%d probe=%d\n", !!(c & KSL_UDP_DF), !!(c & KSL_UDP_DF_DO),
                   ksl_udp_df_probe_for_test(p));
            CHECK(c & KSL_UDP_DF, "DF granted on ::1");
            CHECK(((c & KSL_UDP_DF_DO) != 0) == !ksl_udp_df_probe_for_test(p),
                  "::1: KSL_UDP_DF_DO exactly when probe mode is missing");
            CHECK(ksl_udp_df6_bit_for_test(wfd(p)) == 1, "::1: IPV6_DONTFRAG reads back set after the bind");
            /* not asked for on ::1, yet Windows Server 2025 reads IP_DONTFRAGMENT back set there (CI run 45713491080);
               whether that query shares IPV6_DONTFRAG's flag or reports a default is not known, so it is reported, not
               checked, next to two controls */
            printf("udp(win): ::1 IP_DONTFRAGMENT reads %d\n", ksl_udp_df_bit_for_test(wfd(p)));
            /* the controls are shaped like the ::1 socket (IPV6_V6ONLY off, bound to [::1]:0): one with no DF option (a
               default?), one with IPV6_DONTFRAG alone (a shared flag?) */
            for (int dont = 0; dont <= 1; dont++) {
                SOCKET ctl = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
                if (ctl == INVALID_SOCKET)
                    continue;
                DWORD off = 0, on = 1;
                struct sockaddr_in6 sa;
                memset(&sa, 0, sizeof sa);
                sa.sin6_family = AF_INET6;
                sa.sin6_addr = in6addr_loopback;
                int ok = setsockopt(ctl, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof off) == 0 &&
                         (!dont || setsockopt(ctl, IPPROTO_IPV6, IPV6_DONTFRAG, (const char *)&on, sizeof on) == 0) &&
                         bind(ctl, (struct sockaddr *)&sa, sizeof sa) == 0;
                if (ok)
                    printf("udp(win): [::1] control with %s: IP_DONTFRAGMENT reads %d, IPV6_DONTFRAG %d\n",
                           dont ? "IPV6_DONTFRAG alone" : "no DF option", ksl_udp_df_bit_for_test((int)ctl),
                           ksl_udp_df6_bit_for_test((int)ctl));
                closesocket(ctl);
            }
            if (q) {
                uint32_t rl[4];
                CHECK(wping(q, p, lp, 1, 1200, 0, NULL, NULL, rl) == 1 && rl[0] == 1200,
                      "::1 with DF: 1200 bytes arrive");
                ksl_udp_close(q);
            }
            ksl_udp_close(p);
        }
    }
    /* udp_win_wildcard_without_ipv6_falls_back: WSASocketW(AF_INET6) fails (a host without IPv6): 0.0.0.0 opens AF_INET, :: fails */
    {
        ksl_udp_no_ipv6_for_test(1);
        uint8_t any4[KSL_UDP_ADDR_LEN];
        w4(any4, 0);
        memset(any4 + 3, 0, 4);
        uint32_t err = 0;
        char msg[128] = {0};
        ksl_udp *w = ksl_udp_open(any4, KSL_UDP_DF, &err, msg, sizeof msg);
        CHECK(w != NULL, "0.0.0.0 without IPv6: AF_INET");
        uint8_t any6[KSL_UDP_ADDR_LEN] = {6};
        ksl_udp *w6 = ksl_udp_open(any6, 0, &err, msg, sizeof msg);
        CHECK(w6 == NULL && err == KSL_E_NOT_SUPPORTED, ":: without IPv6: not supported");
        ksl_udp_no_ipv6_for_test(0);
        if (w) {
            uint8_t lw[KSL_UDP_ADDR_LEN], to4[KSL_UDP_ADDR_LEN];
            uint32_t rl[4];
            size_t n = 0;
            ksl_udp_get(w, KSL_UDP_GET_LOCAL, lw, KSL_UDP_ADDR_LEN, &n);
            w4(to4, wport(lw));
            CHECK(lw[0] == 4 && (wcaps(w, NULL) & KSL_UDP_DF) && !(wcaps(w, NULL) & KSL_UDP_V4_ONLY),
                  "the fallback reports family 4 and keeps DF; no IPv6 at all is not KSL_UDP_V4_ONLY");
            CHECK(wping(a, w, to4, 1, 100, 0, NULL, NULL, rl) == 1, "the fallback receives IPv4");
            ksl_udp_close(w);
        }
        if (w6)
            ksl_udp_close(w6);
    }
    /* udp_win_df_fallback_*: as test_udp.c's udp_df_fallback_*, a wildcard whose dual-stack socket gets no DF on a half for a
       lasting reason (KSL_TEST seams): two sockets on one port, IPV6_V6ONLY and AF_INET, each with DF (KSL_UDP_SPLIT); the IPv6
       one alone (KSL_UDP_V6_ONLY), AF_INET alone (KSL_UDP_V4_ONLY), or the dual-stack socket without DF where only one or neither
       family gets DF; a transient refusal or a resource running out fails the open. Seams (bit): 1 the v4-mapped half, 2 the
       IPv6 half, 4 AF_INET without DF, 8 AF_INET refused transiently, 16 WSASocketW(AF_INET) failing (WSAEAFNOSUPPORT, or the
       error in bits 5 and up). Each on port 0 and on an explicit port; another process may take an explicit port between the
       close of the dual-stack socket and a bind, which the open reports as KSL_E_BIND and the case tries again on another */
    {
        uint8_t l6[KSL_UDP_ADDR_LEN] = {6}, lp6[KSL_UDP_ADDR_LEN];
        l6[18] = 1;
        ksl_udp *p6 = wopen(l6, 0, lp6); /* an IPv6 peer on ::1; NULL without IPv6 loopback */
        struct {
            int seams, fam,
                expect; /* expect: 1 split, 2 V6_ONLY, 3 V4_ONLY, 4 dual-stack without DF, 5 fails KSL_E_NO_MEMORY */
            const char *what;
        } cases[] = {
            {1, 4, 1, "udp_win_df_fallback_splits (0.0.0.0)"},
            {1, 6, 1, "udp_win_df_fallback_splits (::)"},
            {1 | 4, 6, 2, "udp_win_df_fallback_v6_only (AF_INET without DF)"},
            {1 | 16, 4, 2, "udp_win_df_fallback_v6_only (no IPv4)"},
            {1 | 2, 4, 3, "udp_win_df_fallback_v4_only (0.0.0.0)"},
            {1 | 2, 6, 3, "udp_win_df_fallback_v4_only (::)"},
            {1 | 2 | 4, 4, 4, "udp_win_df_fallback_none"},
            {1 | 8, 4, 5, "negative_udp_win_df_fallback_transient"},
            {1 | 16 | (10024 << 5), 6, 5, "negative_udp_win_df_fallback_socket_resources (WSAEMFILE)"},
        };
        for (size_t ci = 0; ci < sizeof cases / sizeof cases[0]; ci++)
            for (int explicit_port = 0; explicit_port <= 1; explicit_port++) {
                const char *what = cases[ci].what;
                uint8_t at[KSL_UDP_ADDR_LEN], lw[KSL_UDP_ADDR_LEN];
                uint32_t err = 0, rl[4];
                char msg[128] = {0};
                ksl_udp *w = NULL;
                for (int attempt = 0; attempt < 8; attempt++) {
                    memset(at, 0, sizeof at);
                    at[0] = (uint8_t)cases[ci].fam;
                    if (explicit_port) { /* a port free on both families: the one a dual-stack socket was just given */
                        uint8_t any4[KSL_UDP_ADDR_LEN] = {4}, lt[KSL_UDP_ADDR_LEN];
                        ksl_udp *t = wopen(any4, 0, lt);
                        if (!t)
                            break;
                        at[1] = lt[1];
                        at[2] = lt[2];
                        ksl_udp_close(t);
                    }
                    int sm = cases[ci].seams;
                    ksl_udp_no_df_v4_mapped_for_test(sm & 1);
                    ksl_udp_no_df_v6_for_test((sm >> 1) & 1);
                    ksl_udp_no_df_inet_for_test((sm >> 2) & 1);
                    ksl_udp_transient_df_inet_for_test((sm >> 3) & 1);
                    ksl_udp_no_inet_for_test((sm >> 4) & 1 ? ((sm >> 5) ? (sm >> 5) : 1) : 0);
                    w = ksl_udp_open(at, KSL_UDP_DF | KSL_UDP_ECN | KSL_UDP_PKTINFO, &err, msg, sizeof msg);
                    ksl_udp_no_df_v4_mapped_for_test(0);
                    ksl_udp_no_df_v6_for_test(0);
                    ksl_udp_no_df_inet_for_test(0);
                    ksl_udp_transient_df_inet_for_test(0);
                    ksl_udp_no_inet_for_test(0);
                    if (w || err != KSL_E_BIND || !explicit_port)
                        break;
                }
                if (cases[ci].expect == 5) {
                    CHECK(w == NULL && err == KSL_E_NO_MEMORY, what);
                    if (w)
                        ksl_udp_close(w);
                    continue;
                }
                if (!w)
                    printf("udp(win): %s: open: %u %s\n", what, err, msg);
                CHECK(w != NULL, what);
                if (!w)
                    continue;
                size_t n = 0;
                CHECK(ksl_udp_get(w, KSL_UDP_GET_LOCAL, lw, KSL_UDP_ADDR_LEN, &n) == KSL_OK && lw[0] == cases[ci].fam &&
                          wport(lw) != 0 && (!explicit_port || wport(lw) == wport(at)),
                      "the wildcard asked for reported, on the port asked for");
                uint32_t c = wcaps(w, NULL);
                int f = wfd(w), f2 = wfd2(w);
                uint8_t to4[KSL_UDP_ADDR_LEN], to6[KSL_UDP_ADDR_LEN];
                w4(to4, wport(lw));
                memcpy(to6, l6, KSL_UDP_ADDR_LEN);
                to6[1] = lw[1];
                to6[2] = lw[2];
                switch (cases[ci].expect) {
                case 1:
                    CHECK((c & KSL_UDP_DF) && (c & KSL_UDP_SPLIT) && !(c & (KSL_UDP_V4_ONLY | KSL_UDP_V6_ONLY)),
                          "split: DF and KSL_UDP_SPLIT");
                    CHECK(wfamily(f) == AF_INET6 && wv6only(f) == 1 && wfamily(f2) == AF_INET,
                          "split: IPV6_V6ONLY and AF_INET (KSL_UDP_GET_FD2)");
                    CHECK(ksl_udp_df6_bit_for_test(f) == 1 && ksl_udp_df_bit_for_test(f2) == 1, "split: DF on both");
                    CHECK(wping(a, w, to4, 1, 1200, 0, NULL, NULL, rl) == 1 && rl[0] == 1200, "split: IPv4 arrives");
                    if (p6) {
                        uint8_t ra[KSL_UDP_ADDR_LEN];
                        CHECK(wping(p6, w, to6, 1, 1200, 0, NULL, ra, rl) == 1 && ra[0] == 6, "split: IPv6 arrives");
                        CHECK(wping(w, p6, lp6, 1, 100, 0, NULL, ra, rl) == 1 && wport(ra) == wport(lw),
                              "split: a reply to IPv6 from the port");
                    }
                    CHECK(wping(w, a, la, 1, 100, 0, NULL, NULL, rl) == 1, "split: a reply to IPv4");
                    break;
                case 2:
                    CHECK((c & KSL_UDP_DF) && (c & KSL_UDP_V6_ONLY) && !(c & (KSL_UDP_SPLIT | KSL_UDP_V4_ONLY)) &&
                              f2 == -1 && wv6only(f) == 1,
                          "IPv6-only alone: DF and KSL_UDP_V6_ONLY");
                    if (p6)
                        CHECK(wping(p6, w, to6, 1, 100, 0, NULL, NULL, rl) == 1, "IPv6-only alone: IPv6 arrives");
                    break;
                case 3:
                    CHECK((c & KSL_UDP_DF) && (c & KSL_UDP_V4_ONLY) && !(c & (KSL_UDP_SPLIT | KSL_UDP_V6_ONLY)) &&
                              wfamily(f) == AF_INET && ksl_udp_df_bit_for_test(f) == 1,
                          "AF_INET alone: DF and KSL_UDP_V4_ONLY");
                    CHECK(wping(a, w, to4, 1, 100, 0, NULL, NULL, rl) == 1, "AF_INET alone: IPv4 arrives");
                    break;
                default:
                    CHECK(!(c & (KSL_UDP_DF | KSL_UDP_V4_ONLY | KSL_UDP_V6_ONLY | KSL_UDP_SPLIT)) &&
                              wfamily(f) == AF_INET6 && wv6only(f) == 0,
                          "neither: the dual-stack socket again, without DF");
                    CHECK(wping(a, w, to4, 1, 100, 0, NULL, NULL, rl) == 1, "neither: IPv4 still arrives");
                }
                ksl_udp_close(w);
            }
        /* udp_win_df_fallback_split_port_retry: the first try takes a port a plain AF_INET socket holds on 0.0.0.0 (seam: its IPv6
           half binds it, as IPV6_V6ONLY lets it), which the AF_INET half cannot have: given up, another taken. Twice: a holder
           without SO_EXCLUSIVEADDRUSE (WSAEADDRINUSE) and one with it (WSAEACCES on some builds) */
        for (int exclusive = 0; exclusive <= 1; exclusive++) {
            SOCKET h = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            struct sockaddr_in hs;
            memset(&hs, 0, sizeof hs);
            hs.sin_family = AF_INET;
            int hl = (int)sizeof hs;
            BOOL yes = TRUE;
            if (h == INVALID_SOCKET ||
                (exclusive && setsockopt(h, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&yes, sizeof yes) != 0) ||
                bind(h, (struct sockaddr *)&hs, sizeof hs) != 0 || getsockname(h, (struct sockaddr *)&hs, &hl) != 0) {
                printf("udp(win): no holder socket (%d), port-retry case skipped\n", WSAGetLastError());
                if (h != INVALID_SOCKET)
                    closesocket(h);
                continue;
            }
            uint16_t held = ntohs(hs.sin_port);
            uint32_t r0 = ksl_udp_split_retries_for_test(), err = 0;
            char msg[128] = {0};
            uint8_t any6[KSL_UDP_ADDR_LEN] = {6}, lw[KSL_UDP_ADDR_LEN];
            ksl_udp_split_port_for_test(held);
            ksl_udp *w = ksl_udp_open(any6, KSL_UDP_SPLIT | KSL_UDP_DF, &err, msg, sizeof msg);
            ksl_udp_split_port_for_test(0);
            if (!w)
                printf("udp(win): port retry (exclusive holder %d): %u %s\n", exclusive, err, msg);
            size_t n = 0;
            CHECK(w && ksl_udp_get(w, KSL_UDP_GET_LOCAL, lw, KSL_UDP_ADDR_LEN, &n) == KSL_OK && wport(lw) != held &&
                      ksl_udp_split_retries_for_test() == r0 + 1 && wfd2(w) >= 0,
                  exclusive ? "udp_win_df_fallback_split_port_retry: held exclusively, given up once, another taken"
                            : "udp_win_df_fallback_split_port_retry: held, given up once, another taken");
            if (w)
                ksl_udp_close(w);
            closesocket(h);
        }
        /* udp_win_df_fallback_split_fair: a flood on one socket and one datagram on the other, each way twice (whichever socket the
           first read prefers): the lone datagram is among the first two read, as each read prefers the other socket */
        if (p6) {
            uint8_t any6[KSL_UDP_ADDR_LEN] = {6}, lw[KSL_UDP_ADDR_LEN];
            ksl_udp *w = wopen(any6, KSL_UDP_SPLIT | KSL_UDP_DF, lw);
            if (w) {
                uint8_t to4[KSL_UDP_ADDR_LEN], to6[KSL_UDP_ADDR_LEN];
                w4(to4, wport(lw));
                memcpy(to6, l6, KSL_UDP_ADDR_LEN);
                to6[1] = lw[1];
                to6[2] = lw[2];
                for (int round = 0; round < 4; round++) {
                    int flood4 = round < 2;
                    uint8_t b[100] = {0}, *bb[1] = {b}, e0[1] = {0};
                    uint32_t bl[1] = {100}, sent = 0;
                    for (int i = 0; i < 32; i++)
                        ksl_udp_send(flood4 ? a : p6, bb, bl, flood4 ? to4 : to6, e0, 1, &sent);
                    ksl_udp_send(flood4 ? p6 : a, bb, bl, flood4 ? to6 : to4, e0, 1, &sent);
                    /* both sockets hold a datagram before the reads: the order of the reads is the subject */
                    WSAPOLLFD rp[2];
                    memset(rp, 0, sizeof rp);
                    rp[0].fd = (SOCKET)(UINT_PTR)(uint32_t)wfd(w);
                    rp[1].fd = (SOCKET)(UINT_PTR)(uint32_t)wfd2(w);
                    rp[0].events = rp[1].events = POLLRDNORM;
                    for (int t = 0; t < 40 && !((rp[0].revents & POLLRDNORM) && (rp[1].revents & POLLRDNORM)); t++) {
                        rp[0].revents = rp[1].revents = 0;
                        WSAPoll(rp, 2, 50);
                    }
                    uint8_t *rb[2], r0b[128], r1b[128], ra[2 * KSL_UDP_ADDR_LEN], re[2];
                    uint32_t rc[2] = {128, 128}, rl[2], got = 0;
                    rb[0] = r0b;
                    rb[1] = r1b;
                    int seen = 0;
                    for (int call = 0; call < 2; call++) {
                        got = 0;
                        ksl_udp_recv(w, rb, rc, rl, ra, re, 1, &got, 0);
                        seen |= got && ra[0] == (flood4 ? 6 : 4);
                    }
                    CHECK(seen, flood4 ? "udp_win_df_fallback_split_fair: the IPv6 datagram among the first two read"
                                       : "udp_win_df_fallback_split_fair: the IPv4 datagram among the first two read");
                    while (ksl_udp_recv(w, rb, rc, rl, ra, re, 2, &got, 50) == KSL_OK && got) {
                    } /* the rest of the flood */
                }
                ksl_udp_close(w);
            }
        }
        if (p6)
            ksl_udp_close(p6);
    }
    /* udp_win_exclusive_bind: a second socket on a bound port is refused (SO_EXCLUSIVEADDRUSE), REUSEPORT or not */
    {
        uint32_t err = 0;
        char msg[128] = {0};
        ksl_udp *r2 = ksl_udp_open(la, KSL_UDP_REUSEPORT, &err, msg, sizeof msg);
        CHECK(r2 == NULL && err == KSL_E_BIND, "no second socket on the same port");
        if (r2)
            ksl_udp_close(r2);
        /* a foreign socket asking for SO_REUSEADDR: without SO_EXCLUSIVEADDRUSE on ours, Windows would let it bind the same port */
        CHECK(raw_reuseaddr_bind_fails(la), "a raw SO_REUSEADDR socket cannot bind the exclusive port");
    }
    /* udp_win_arrival_wakes_blocked_recv: a datagram arriving while ksl_udp_recv waits in WSAPoll ends the wait at once, not at the
       end of the slice: QUIC's request/response latency is one such wake-up per flight */
    {
        uint8_t lc[KSL_UDP_ADDR_LEN], ld[KSL_UDP_ADDR_LEN];
        ksl_udp *c = wopen_lo(KSL_UDP_ECN | KSL_UDP_GRO, lc), *d = wopen_lo(KSL_UDP_ECN | KSL_UDP_GSO, ld);
        CHECK(c && d, "sockets for the arrival test");
        if (c && d) {
            int worst = 0;
            printf("udp(win): arrival wake-ups (ms):");
            for (int i = 0; i < 5; i++) {
                int ms = arrival_wake_ms(c, d, lc);
                printf(" %d", ms);
                if (ms > worst)
                    worst = ms;
            }
            printf("\n");
            CHECK(worst <= 20, "an arriving datagram wakes a blocked recv at once, not at the end of its slice");
        }
        if (c)
            ksl_udp_close(c);
        if (d)
            ksl_udp_close(d);
    }
    /* udp_win_waits_are_counted_before_the_wait: KSL_UDP_GET_WAITS counts each WSAPoll a receive begins, before it blocks, as
       ksl_udp_recv.c counts its poll: none for a receive that does not wait, at least one for one that waits out its timeout */
    {
        uint8_t lw[KSL_UDP_ADDR_LEN], st[4], buf[64], addr[KSL_UDP_ADDR_LEN], ecn = 0;
        uint8_t *bufs[1] = {buf};
        uint32_t cap = sizeof buf, len = 0, got = 0;
        size_t n = 0;
        ksl_udp *w = wopen_lo(0, lw);
        CHECK(w != NULL, "a socket for the wait count");
        if (w) {
            CHECK(ksl_udp_get(w, KSL_UDP_GET_WAITS, st, sizeof st, &n) == KSL_OK && n == 4 && rd32(st) == 0,
                  "no wait yet");
            CHECK(ksl_udp_recv(w, bufs, &cap, &len, addr, &ecn, 1, &got, 0) == KSL_WANT_READ,
                  "a receive that does not wait");
            CHECK(ksl_udp_get(w, KSL_UDP_GET_WAITS, st, sizeof st, &n) == KSL_OK && rd32(st) == 0,
                  "no wait counted for it");
            CHECK(ksl_udp_recv(w, bufs, &cap, &len, addr, &ecn, 1, &got, 20) == KSL_WANT_READ,
                  "a receive that waits 20 ms");
            CHECK(ksl_udp_get(w, KSL_UDP_GET_WAITS, st, sizeof st, &n) == KSL_OK && rd32(st) >= 1,
                  "udp_win_waits_are_counted_before_the_wait: the WSAPoll was counted");
            ksl_udp_close(w);
        }
    }
    /* udp_win_send_while_recv_blocks: a send on a socket whose receive is blocked in WSAPoll (another thread) leaves at once; a
       socket without WSA_FLAG_OVERLAPPED is synchronous and Windows held the send until the poll returned (1992 ms of a 2 s wait) */
    {
        uint8_t lc[KSL_UDP_ADDR_LEN], ld[KSL_UDP_ADDR_LEN];
        ksl_udp *c = wopen_lo(KSL_UDP_ECN | KSL_UDP_GRO | KSL_UDP_GSO, lc), *d = wopen_lo(0, ld);
        CHECK(c && d, "sockets for the send-while-receiving test");
        if (c && d) {
            HANDLE th = CreateThread(NULL, 0, blocked_recv_2s, c, 0, NULL);
            Sleep(50);
            LARGE_INTEGER f, t0, t1;
            QueryPerformanceFrequency(&f);
            uint8_t buf[64] = {0};
            uint8_t *bufs[1] = {buf};
            uint32_t lens[1] = {64}, sent = 0;
            uint8_t e[1] = {2};
            QueryPerformanceCounter(&t0);
            int r = ksl_udp_send(c, bufs, lens, ld, e, 1, &sent);
            QueryPerformanceCounter(&t1);
            int send_ms = (int)((t1.QuadPart - t0.QuadPart) * 1000 / f.QuadPart);
            uint8_t rb0[1500];
            uint8_t *rb[1] = {rb0};
            uint32_t rc[1] = {1500}, rl[1], got = 0;
            uint8_t ra[KSL_UDP_ADDR_LEN], re[1];
            int rr = ksl_udp_recv(d, rb, rc, rl, ra, re, 1, &got, 2000);
            QueryPerformanceCounter(&t1);
            int arrive_ms = (int)((t1.QuadPart - t0.QuadPart) * 1000 / f.QuadPart);
            printf("udp(win): send while the same socket's recv blocks: send %d ms, arrival %d ms\n", send_ms,
                   arrive_ms);
            CHECK(r == KSL_OK && sent == 1 && send_ms <= 20 && rr == KSL_OK && got == 1 && arrive_ms <= 20,
                  "a send is not held up by a receive blocked on the same socket");
            ksl_udp_shutdown(c);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
        }
        if (c)
            ksl_udp_close(c);
        if (d)
            ksl_udp_close(d);
    }
    /* udp_win_close_wakes_blocked_recv: the wake socket ends a 5 s receive within 100 ms of shutdown */
    {
        uint8_t lc[KSL_UDP_ADDR_LEN];
        ksl_udp *c = wopen_lo(0, lc);
        CHECK(c != NULL, "socket for close test");
        if (c) {
            CHECK(ksl_udp_has_wake_for_test(c),
                  "the wake socket exists (else the 50 ms slice, not the wake-up, would pass the timing)");
            CHECK(ksl_udp_close_wakes_for_test(c) <= 100, "shutdown wakes a blocked recv within 100 ms");
        }
    }
    /* udp_win_shutdown_then_calls_fail_fast */
    {
        uint8_t lc[KSL_UDP_ADDR_LEN];
        ksl_udp *c = wopen_lo(0, lc);
        CHECK(c != NULL, "socket for shutdown test");
        if (c) {
            ksl_udp_shutdown(c);
            uint8_t buf[8] = {0};
            uint8_t *bufs[1] = {buf};
            uint32_t lens[1] = {8}, rc[1] = {8}, got = 0, sent = 7;
            uint8_t e[1] = {0};
            CHECK(ksl_udp_send(c, bufs, lens, lb, e, 1, &sent) == KSL_ERROR && sent == 0,
                  "send after shutdown is an error, nothing sent");
            CHECK(ksl_udp_recv(c, bufs, rc, lens, lc, e, 1, &got, 1000) == KSL_ERROR && got == 0,
                  "recv after shutdown is an error, at once");
            ksl_udp_close(c);
        }
    }
    /* negative_udp_open_v6only_refused_is_not_supported: a refused IPV6_V6ONLY is a platform failure, not a caller error: the
       open fails with KSL_E_NOT_SUPPORTED on every platform (ksl_udp.c and ksl_udp_win.c classify a failed step alike), the step
       named in the message. Only the IPv6 half of a split needs the option set (KSL_UDP_SPLIT asked goes there at once) */
    {
        uint8_t any6[KSL_UDP_ADDR_LEN] = {6};
        uint32_t err = 0;
        char msg[128] = {0};
        ksl_udp_refuse_v6only_for_test(1);
        ksl_udp *w = ksl_udp_open(any6, KSL_UDP_SPLIT, &err, msg, sizeof msg);
        ksl_udp_refuse_v6only_for_test(0);
        CHECK(w == NULL && err == KSL_E_NOT_SUPPORTED && strncmp(msg, "IPV6_V6ONLY", 11) == 0,
              "negative_udp_open_v6only_refused_is_not_supported: KSL_E_NOT_SUPPORTED, the step named");
        if (w)
            ksl_udp_close(w);
        else if (err != KSL_E_NOT_SUPPORTED)
            printf("    v6only refused: %u %s\n", err, msg);
        /* the option off is no requirement of a plain :: socket: it opens (IPv6 alone where the system keeps it on) */
        ksl_udp_refuse_v6only_for_test(1);
        w = ksl_udp_open(any6, 0, &err, msg, sizeof msg);
        ksl_udp_refuse_v6only_for_test(0);
        CHECK(w != NULL, "udp_open_v6only_refused: a :: socket without KSL_UDP_SPLIT still opens");
        if (w)
            ksl_udp_close(w);
    }
    /* udp_win_pktinfo_*: a 0.0.0.0 socket with PKTINFO learns the address a datagram was sent to and sends from a named source. Windows
       answers all of 127/8 on loopback but assigns 127.0.0.1 alone, and it is a strong-host system: WSASendMsg refuses 127.0.0.2 as an
       IN_PKTINFO source (WSAEINVAL; WSAEADDRNOTAVAIL with the interface index) and a loopback client cannot reach an interface address
       (verified in the Windows 11 VM, 2026-11-06). So no second address separates the reply's source from the route's choice here
       (Linux and macOS test that, test_udp.c udp_pktinfo_reply_from_second_address); this checks the destinations, a send from a named
       source, and that a source Windows refuses loses that slot only */
    {
        uint8_t any[KSL_UDP_ADDR_LEN], lw[KSL_UDP_ADDR_LEN], lc[KSL_UDP_ADDR_LEN];
        w4(any, 0);
        memset(any + 3, 0, 4);
        ksl_udp *w = wopen(any, KSL_UDP_PKTINFO, lw), *c = wopen_lo(0, lc);
        CHECK(w && c, "wildcard server and client");
        if (w && c) {
            CHECK(wcaps(w, NULL) & KSL_UDP_PKTINFO, "udp_win_pktinfo_granted_on_wildcard");
            uint8_t buf[64] = {0};
            uint8_t *bufs[1] = {buf};
            uint32_t lens[1] = {64}, sent = 0;
            uint8_t e[1] = {0};
            uint8_t rbuf[128];
            uint8_t *rb[1] = {rbuf};
            uint32_t rc[1] = {128}, rl[1] = {0}, got = 0;
            uint8_t from[KSL_UDP_ADDR_LEN], dst[KSL_UDP_ADDR_LEN], dst1[KSL_UDP_ADDR_LEN], re[1],
                seen[KSL_UDP_ADDR_LEN];
            for (int k = 1; k <= 2;
                 k++) { /* udp_win_pktinfo_dst: 127.0.0.1 and 127.0.0.2 reported with the socket's port */
                uint8_t to[KSL_UDP_ADDR_LEN];
                w4(to, wport(lw));
                to[6] = (uint8_t)k;
                sent = 0;
                CHECK(ksl_udp_send(c, bufs, lens, to, e, 1, &sent) == KSL_OK && sent == 1, "to 127.0.0.k");
                got = 0;
                for (int tries = 0; tries < 25 && !got; tries++)
                    ksl_udp_recv_dst(w, rb, rc, rl, from, dst, re, 1, &got, 200);
                if (!(got == 1 && dst[0] == 4 && dst[3] == 127 && dst[6] == k && wport(dst) == wport(lw)))
                    printf("udp_win_pktinfo_dst: got %u dst %u:%u.%u.%u.%u:%u\n", got, dst[0], dst[3], dst[4], dst[5],
                           dst[6], wport(dst));
                CHECK(got == 1 && dst[0] == 4 && dst[3] == 127 && dst[6] == k && wport(dst) == wport(lw),
                      "udp_win_pktinfo_dst: 127.0.0.k reported");
                if (k == 1)
                    memcpy(dst1, dst, KSL_UDP_ADDR_LEN);
            }
            /* udp_win_pktinfo_reply_from_named_source: the reply with source 127.0.0.1 (IN_PKTINFO, interface 0) arrives from it */
            sent = 0;
            CHECK(ksl_udp_send_src(w, bufs, lens, from, dst1, e, 1, &sent) == KSL_OK && sent == 1,
                  "reply sent from 127.0.0.1");
            got = 0;
            for (int tries = 0; tries < 25 && !got; tries++)
                ksl_udp_recv(c, rb, rc, rl, seen, re, 1, &got, 200);
            CHECK(got == 1 && seen[3] == 127 && seen[6] == 1 && wport(seen) == wport(lw),
                  "udp_win_pktinfo_reply_from_named_source");
            /* negative_udp_win_pktinfo_refused_source: 127.0.0.2 as source is refused: that slot is lost, the next one leaves, no socket error */
            {
                uint8_t srcs[2 * KSL_UDP_ADDR_LEN], ad[2 * KSL_UDP_ADDR_LEN];
                memcpy(srcs, dst, KSL_UDP_ADDR_LEN);
                memcpy(srcs + KSL_UDP_ADDR_LEN, dst1, KSL_UDP_ADDR_LEN);
                memcpy(ad, from, KSL_UDP_ADDR_LEN);
                memcpy(ad + KSL_UDP_ADDR_LEN, from, KSL_UDP_ADDR_LEN);
                uint8_t b0[64], b1[64];
                memset(b0, 1, 64);
                memset(b1, 2, 64);
                uint8_t *bb[2] = {b0, b1};
                uint32_t bl[2] = {64, 64};
                uint8_t be[2] = {0, 0};
                sent = 0;
                CHECK(ksl_udp_send_src(w, bb, bl, ad, srcs, be, 2, &sent) == KSL_OK && sent == 2,
                      "negative_udp_win_pktinfo_refused_source: both slots accounted");
                got = 0;
                for (int tries = 0; tries < 10 && !got; tries++)
                    ksl_udp_recv(c, rb, rc, rl, seen, re, 1, &got, 200);
                CHECK(got == 1 && rbuf[0] == 2 && seen[6] == 1,
                      "negative_udp_win_pktinfo_refused_source: the slot with a source Windows takes arrived");
                got = 0;
                ksl_udp_recv(c, rb, rc, rl, seen, re, 1, &got, 200);
                CHECK(got == 0, "negative_udp_win_pktinfo_refused_source: the refused one never left");
            }
        }
        if (w)
            ksl_udp_close(w);
        if (c)
            ksl_udp_close(c);
    }
    ksl_udp_close(a);
    ksl_udp_close(b);
    udp_sender_win_cases();
    /* udp_win_host_cleanup_restarts_winsock: a host that calls WSACleanup more often than WSAStartup took ksl's reference; the next
       open sees WSANOTINITIALISED, starts Winsock once more and succeeds (last: it ends every socket of the process) */
    {
        int cleaned = 0;
        while (cleaned < 32 && WSACleanup() == 0)
            cleaned++;
        CHECK(cleaned >= 1 && WSACleanup() == SOCKET_ERROR && WSAGetLastError() == WSANOTINITIALISED,
              "Winsock fully cleaned up by the 'host'");
        uint8_t lc[KSL_UDP_ADDR_LEN];
        ksl_udp *c = wopen_lo(0, lc);
        CHECK(c != NULL, "ksl_udp_open restarts Winsock after the host's WSACleanup");
        if (c)
            ksl_udp_close(c);
    }
}
#else
typedef int test_udp_win_empty_unit; /* ISO C: a translation unit declares something */
#endif

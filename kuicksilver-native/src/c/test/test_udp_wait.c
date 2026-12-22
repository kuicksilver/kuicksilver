/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* ksl_udp_waiter: one thread waits for many sockets. On every platform: each wait here has something to end it before it begins. */
#include "test_common.h"

#define N 5
#define LONG_MS 20000 /* a wait that must end for its reason; running into this fails the check of what it answers */

static void lo(uint8_t a[KSL_UDP_ADDR_LEN]) {
    memset(a, 0, KSL_UDP_ADDR_LEN);
    a[0] = 4;
    a[3] = 127;
    a[6] = 1;
}
static int send_one(ksl_udp *from, const uint8_t to[KSL_UDP_ADDR_LEN], uint8_t v) {
    uint8_t b[1] = {v};
    uint8_t *bufs[1] = {b};
    uint32_t len = 1, sent = 0;
    uint8_t ecn = 0;
    return ksl_udp_send(from, bufs, &len, to, &ecn, 1, &sent) == KSL_OK && sent == 1;
}
static int recv_one(ksl_udp *u) {
    uint8_t b[16];
    uint8_t *bufs[1] = {b};
    uint32_t cap = sizeof b, len = 0, got = 0;
    uint8_t addr[KSL_UDP_ADDR_LEN], ecn;
    return ksl_udp_recv(u, bufs, &cap, &len, addr, &ecn, 1, &got, 0) == KSL_OK && got == 1 ? b[0] : -1;
}

void run_udp_wait(void) {
    ksl_udp *u[N + 1] = {0}, *us[N];
    uint8_t at[N][KSL_UDP_ADDR_LEN], ready[N];
    uint8_t a[KSL_UDP_ADDR_LEN];
    size_t len;
    lo(a);
    int64_t live0[KSL_LIVE_COUNT], live1[KSL_LIVE_COUNT];
    ksl_live_objects(live0, KSL_LIVE_COUNT);
    ksl_udp_waiter *w = ksl_udp_waiter_new();
    CHECK(w != NULL, "a waiter opens");
    if (!w)
        return;
    for (int i = 0; i <= N; i++) {
        uint32_t err = 0;
        char msg[128] = {0};
        u[i] = ksl_udp_open(a, 0, &err, msg, sizeof msg);
        CHECK(u[i] != NULL, msg);
        if (!u[i])
            return;
        if (i < N) {
            us[i] = u[i];
            CHECK(ksl_udp_get(u[i], KSL_UDP_GET_LOCAL, at[i], sizeof at[i], &len) == KSL_OK, "the socket's address");
        }
    }
    ksl_udp *out = u[N];

    memset(ready, 9, sizeof ready);
    CHECK(ksl_udp_wait(w, us, N, ready, 0) == 0 && !ready[0] && !ready[N - 1], "nothing queued: none ready");
    CHECK(ksl_udp_wait(w, us, N, ready, 1) == 0, "a timeout answers 0");

    CHECK(send_one(out, at[1], 11) && send_one(out, at[4], 14), "sent to two of them");
    int seen = 0;
    while (seen != 3) { /* the two may arrive one after the other */
        int r = ksl_udp_wait(w, us, N, ready, LONG_MS);
        CHECK(r >= 1 && !ready[0] && !ready[2] && !ready[3], "the ones written to are ready, no other");
        if (r < 1)
            break;
        seen |= (ready[1] ? 1 : 0) | (ready[4] ? 2 : 0);
    }
    CHECK(ksl_udp_wait(w, us, N, ready, LONG_MS) == 2, "a wait takes no datagram: still ready");
    CHECK(recv_one(us[1]) == 11 && recv_one(us[4]) == 14, "each is read from its socket");
    CHECK(ksl_udp_wait(w, us, N, ready, 0) == 0, "read: not ready again");

    ksl_udp_waiter_wake(w);
    ksl_udp_waiter_wake(w);
    CHECK(ksl_udp_wait(w, us, N, ready, LONG_MS) == 0, "a wake before the wait ends it");
    CHECK(ksl_udp_wait(w, us, N, ready, 0) == 0, "and is used up");
    for (int i = 0; i < 70000; i++) /* more than a pipe or a socket buffer holds */
        ksl_udp_waiter_wake(w);
    CHECK(ksl_udp_wait(w, us, N, ready, LONG_MS) == 0, "any number of wakes ends one wait");
    CHECK(send_one(out, at[0], 10), "sent");
    int r = 0;
    for (int i = 0; i < 1000 && r == 0; i++) /* a full wake pipe is drained a part at a time at worst */
        r = ksl_udp_wait(w, us, N, ready, LONG_MS);
    CHECK(r == 1 && ready[0], "a datagram is seen after them");
    CHECK(recv_one(us[0]) == 10, "and read");
    ksl_udp_waiter_wake(w);
    CHECK(ksl_udp_wait(w, NULL, 0, NULL, LONG_MS) == 0, "no sockets: the wake alone");

    ksl_udp *with_null[2] = {us[0], NULL};
    CHECK(ksl_udp_wait(w, with_null, 2, ready, LONG_MS) == 1 && !ready[0] && ready[1], "a NULL entry is ready at once");
    ksl_udp_shutdown(us[2]);
    CHECK(ksl_udp_wait(w, us, N, ready, LONG_MS) == 1 && ready[2] && !ready[1], "a socket shut down is ready at once");
    CHECK(send_one(out, at[3], 13), "sent");
    for (int i = 0; i < 1000 && !ready[3]; i++)
        ksl_udp_wait(w, us, N, ready, 0);
    CHECK(ready[2] && ready[3], "with the ones that have datagrams");

    /* negative: bad arguments */
    ksl_udp *many[KSL_UDP_WAIT_MAX + 1] = {0};
    uint8_t flags[KSL_UDP_WAIT_MAX + 1];
    CHECK(ksl_udp_wait(NULL, us, N, ready, 0) == KSL_ERROR, "no waiter");
    CHECK(ksl_udp_wait(w, NULL, N, ready, 0) == KSL_ERROR && ksl_udp_wait(w, us, N, NULL, 0) == KSL_ERROR, "no arrays");
    CHECK(ksl_udp_wait(w, many, KSL_UDP_WAIT_MAX + 1, flags, 0) == KSL_ERROR, "more than a wait takes");
    CHECK(ksl_udp_wait(w, many, KSL_UDP_WAIT_MAX, flags, 0) == KSL_UDP_WAIT_MAX, "as many as it takes");
    ksl_udp_waiter_wake(NULL);
    ksl_udp_waiter_free(NULL);

    for (int i = 0; i <= N; i++)
        ksl_udp_close(u[i]);
    ksl_udp_waiter_free(w);
    ksl_live_objects(live1, KSL_LIVE_COUNT);
    CHECK(live1[KSL_LIVE_WAKE] == live0[KSL_LIVE_WAKE] && live1[KSL_LIVE_UDP] == live0[KSL_LIVE_UDP],
          "every descriptor given back");
}

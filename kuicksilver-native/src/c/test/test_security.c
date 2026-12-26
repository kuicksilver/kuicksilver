/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Findings of the 0.2.0 security review: framing bounds, keylog buffer growth, native session ticket keys. */
#define _POSIX_C_SOURCE 200809L /* setenv, unsetenv, strdup under -std=c11 with glibc */
#define _DARWIN_C_SOURCE        /* O_NOFOLLOW (test_files.h), which _POSIX_C_SOURCE hides on macOS */
#include "test_common.h"
#include "test_files.h"
#include "ksl_internal.h"
#include <limits.h>
void ksl_secret_move(void *dst, void *old, size_t used, size_t old_cap); /* ksl_ctx.c */

/* review finding 10: a 32-bit length field near 2^32 must not wrap the bounds check (32-bit size_t, armeabi-v7a). The same
   arithmetic is checked here with SIZE_MAX-sized values, which wrap on any size_t. */
static void test_span_fits_never_wraps(void) {
    SECTION("negative_frameLengthDoesNotWrap");
    CHECK(ksl_span_fits(4, 12, 16), "a span that fits");
    CHECK(ksl_span_fits(16, 0, 16), "an empty span at the end fits");
    CHECK(!ksl_span_fits(4, 13, 16), "one byte too long");
    CHECK(!ksl_span_fits(8, SIZE_MAX - 3, 16), "negative: off + n wraps to a small value");
    CHECK(!ksl_span_fits(4, SIZE_MAX, 16), "negative: n = SIZE_MAX");
    CHECK(!ksl_span_fits(17, 0, 16), "negative: off past the end");
    /* a framed chain whose length field claims 0xffffffff bytes is refused, not parsed */
    uint8_t framed[8] = {0xff, 0xff, 0xff, 0xff, 0x30, 0x03, 0x02, 0x01};
    ksl_ctx *c = ksl_ctx_new(KSL_CLIENT);
    CHECK(ksl_ctx_set_roots(c, framed, sizeof framed) == KSL_ERROR, "negative: a huge frame length is refused");
    ksl_ctx_free(c);
    END();
}

/* The blocks of one session's keylog buffer as they are given back to the allocator, by free or realloc: the sanitizer runtimes call a
   hook at the start of every free, while the block still holds what it held. */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define KEYLOG_FREES_SEEN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define KEYLOG_FREES_SEEN 1
#endif
#endif
#ifdef KEYLOG_FREES_SEEN
#include <sanitizer/allocator_interface.h>
static ksl_ssl *keylog_of; /* the session watched */
static int keylog_frees, keylog_dirty;
static void on_malloc(const volatile void *p, size_t n) {
    (void)p;
    (void)n;
}
static void on_free(const volatile void *p) { /* allocates nothing: it runs inside free */
    if (!keylog_of || !p || p != (const volatile void *)keylog_of->keylog)
        return;
    keylog_frees++;
    for (size_t i = 0; i < keylog_of->keylog_cap; i++)
        if (((const volatile char *)p)[i]) {
            keylog_dirty++;
            return;
        }
}
#endif

/* review finding 11: the keylog buffer holds TLS secrets; growing it must leave no copy behind in the freed block (realloc did) */
static void test_secret_buffer_growth_wipes_old_block(void) {
    SECTION("negative_keylogGrowthLeavesNoCopy");
    char old[64];
    memset(old, 'S', sizeof old);
    char *grown = malloc(128);
    CHECK(grown != NULL, "allocated");
    ksl_secret_move(grown, old, 40, sizeof old);
    CHECK(!memcmp(grown, "SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSS", 40), "the used bytes are copied");
    int clean = 1;
    for (size_t i = 0; i < sizeof old; i++)
        clean &= old[i] == 0;
    CHECK(clean, "negative: the old block (all of its capacity) is zeroed before it is freed");
    free(grown);
    /* a real handshake: every keylog line survives several growth steps */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ctx_set_option(sc, KSL_OPT_KEYLOG, 1);
    ksl_ssl *c = ksl_ssl_new(cc, KSL_MODE_QUIC), *s = ksl_ssl_new(sc, KSL_MODE_QUIC);
    ksl_ssl_set(c, KSL_SET_SNI, (const uint8_t *)"server.test", 11);
    ksl_ssl_set(c, KSL_SET_VERIFY_NAME, (const uint8_t *)"server.test", 11);
    ksl_quic_set_transport_params(c, TP, sizeof TP);
    ksl_quic_set_transport_params(s, TP, sizeof TP);
    side cs = {0}, ss = {0};
#ifdef KEYLOG_FREES_SEEN
    static int hooked;
    if (!hooked)
        hooked = __sanitizer_install_malloc_and_free_hooks(on_malloc, on_free) != 0;
    CHECK(hooked, "the allocator's hooks are installed");
    keylog_frees = keylog_dirty = 0;
    keylog_of = s;
#endif
    pump(c, s, &cs, &ss, 50, NULL, NULL);
#ifdef KEYLOG_FREES_SEEN
    keylog_of = NULL;
    CHECK(keylog_frees >= 1, "the buffer grew during the handshake");
    CHECK(keylog_dirty == 0,
          "negative: every block it grew out of was zeroed, all of its capacity, before it was freed");
#else
    printf("SKIPPED keylog growth: freed blocks not seen without a sanitizer runtime\n");
#endif
    CHECK(cs.done && ss.done, "handshake completes");
    char log[4096];
    size_t n = 0;
    CHECK(ksl_ssl_get(s, KSL_GET_KEYLOG, (uint8_t *)log, sizeof log - 1, &n) == KSL_OK, "keylog read");
    log[n] = 0;
    int lines = 0;
    for (size_t i = 0; i < n; i++)
        lines += log[i] == '\n';
    CHECK(lines >= 4 && strstr(log, "SERVER_TRAFFIC_SECRET_0 ") && strstr(log, "CLIENT_HANDSHAKE_TRAFFIC_SECRET "),
          "every secret line is kept across growth");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

/* --- review finding 1: session ticket keys generated, rotated and kept in ksl --- */
extern int64_t (*ksl_ticket_clock)(void);
static int64_t fake_now;
static int64_t fake_clock(void) {
    return fake_now;
}

static void tpump(ksl_ssl *c, ksl_ssl *s, int *done) {
    ksl_ssl *who[2] = {c, s}, *peer[2] = {s, c};
    done[0] = done[1] = 0;
    for (int round = 0; round < 40; round++) {
        int progressed = 0;
        for (int k = 0; k < 2; k++) {
            if (ksl_drive(who[k]) == KSL_ERROR)
                return;
            ksl_event ev;
            while (ksl_quic_next_event(who[k], &ev)) {
                progressed = 1;
                if (ev.type == KSL_EV_CRYPTO_SEND)
                    ksl_quic_provide(peer[k], ev.level, ev.buf, ev.len);
                else if (ev.type == KSL_EV_KEY)
                    ksl_key_free(ev.key);
                else if (ev.type == KSL_EV_HANDSHAKE_DONE)
                    done[k] = 1;
            }
        }
        if (!progressed && round > 3)
            return;
    }
}
static ksl_ssl *tclient(ksl_ctx *c) {
    ksl_ssl *s = ksl_ssl_new(c, KSL_MODE_QUIC);
    ksl_ssl_set(s, KSL_SET_SNI, (const uint8_t *)"server.test", 11);
    ksl_ssl_set(s, KSL_SET_VERIFY_NAME, (const uint8_t *)"server.test", 11);
    ksl_quic_set_transport_params(s, TP, sizeof TP);
    return s;
}
static ksl_ctx *ticket_server(int how, int id_or_rotate) { /* how: 0 default keys, 1 registered keys */
    ksl_ctx *c = server_ctx("server");
    int rc = how == 0 ? ksl_ctx_use_default_ticket_keys(c, (uint32_t)id_or_rotate)
                      : ksl_ctx_use_ticket_keys(c, id_or_rotate);
    if (rc != KSL_OK)
        printf("ticket keys rejected\n");
    ksl_ctx_set_option(c, KSL_OPT_NUM_TICKETS, 2);
    ksl_ctx_freeze(c);
    return c;
}
/* a full handshake against `first`, then a resumption attempt against `second`; returns 1 when the session was reused */
static int resumes_across(ksl_ctx *first, ksl_ctx *second) {
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    int done[2], reused = 0;
    ksl_ssl *c = tclient(cc), *s = ksl_ssl_new(first, KSL_MODE_QUIC);
    ksl_quic_set_transport_params(s, TP, sizeof TP);
    tpump(c, s, done);
    ksl_session *sess = done[0] && done[1] ? ksl_ssl_get1_session(c) : NULL;
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    if (sess) {
        c = tclient(cc);
        s = ksl_ssl_new(second, KSL_MODE_QUIC);
        ksl_quic_set_transport_params(s, TP, sizeof TP);
        ksl_ssl_set_session(c, sess);
        tpump(c, s, done);
        uint8_t b = 0;
        size_t n;
        ksl_ssl_get(c, KSL_GET_SESSION_REUSED, &b, 1, &n);
        reused = done[0] && done[1] && b == 1;
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_session_free(sess);
    } else
        printf("no session from the first handshake\n");
    ksl_ctx_free(cc);
    return reused;
}
static int key_eq(const uint8_t *a, const uint8_t *b) {
    return !memcmp(a, b, 80);
}

/* a full handshake against `server`: its session (ticket), or NULL */
static ksl_session *ticket_from(ksl_ctx *cc, ksl_ctx *server) {
    int done[2];
    ksl_ssl *c = tclient(cc), *s = ksl_ssl_new(server, KSL_MODE_QUIC);
    ksl_quic_set_transport_params(s, TP, sizeof TP);
    tpump(c, s, done);
    ksl_session *sess = done[0] && done[1] ? ksl_ssl_get1_session(c) : NULL;
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    return sess;
}
static int resumes_with(ksl_ctx *cc, ksl_session *sess, ksl_ctx *server) {
    int done[2];
    uint8_t b = 0;
    size_t n;
    ksl_ssl *c = tclient(cc), *s = ksl_ssl_new(server, KSL_MODE_QUIC);
    ksl_quic_set_transport_params(s, TP, sizeof TP);
    ksl_ssl_set_session(c, sess);
    tpump(c, s, done);
    ksl_ssl_get(c, KSL_GET_SESSION_REUSED, &b, 1, &n);
    int reused = done[0] && done[1] && b == 1;
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    return reused;
}
size_t ksl_ctx_ticket_keys_for_test(ksl_ctx *c, uint8_t *out, size_t max); /* ksl_tickets.c */
static void test_default_ticket_keys_rotate_in_ksl(void) {
    SECTION("tickets_default_keys_generated_and_rotated_in_ksl");
    int64_t (*saved)(void) = ksl_ticket_clock;
    ksl_ticket_clock = fake_clock;
    fake_now = 1000000;
    ksl_ctx *a = ticket_server(0, 100), *b = ticket_server(0, 100), *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    uint8_t ka[160], kb[160], kn[160];
    size_t na = ksl_ctx_ticket_keys_for_test(a, ka, 2), nb = ksl_ctx_ticket_keys_for_test(b, kb, 2);
    CHECK(na >= 1 && nb == na && key_eq(ka, kb), "contexts made together share the current key");
    CHECK(resumes_across(a, b), "a ticket of one context resumes on another with the process keys");
    ksl_session *t0 = ticket_from(cc, a);
    uint8_t k0[80];
    memcpy(k0, ka, 80);
    fake_now += 99;
    ksl_ctx *same = ticket_server(0, 100);
    CHECK(ksl_ctx_ticket_keys_for_test(same, kn, 2) >= 1 && key_eq(kn, k0), "no rotation before the period ends");
    fake_now += 1;
    ksl_ctx *r1 = ticket_server(0, 100);
    CHECK(ksl_ctx_ticket_keys_for_test(r1, kn, 2) == 2 && !key_eq(kn, k0) && key_eq(kn + 80, k0),
          "rotation: a new current key, the old one kept as previous");
    CHECK(ksl_ctx_ticket_keys_for_test(a, ka, 2) == 2 && key_eq(ka, kn) && key_eq(ka + 80, k0),
          "a context made before the rotation rotates with the process keys");
    CHECK(t0 && resumes_with(cc, t0, r1), "a ticket under the previous key still resumes after one rotation");
    uint8_t k1[80];
    memcpy(k1, kn, 80);
    fake_now += 100;
    ksl_ctx *r2 = ticket_server(0, 100);
    CHECK(ksl_ctx_ticket_keys_for_test(r2, kn, 2) == 2 && key_eq(kn + 80, k1) && !key_eq(kn, k0) &&
              !key_eq(kn + 80, k0),
          "two rotations drop the first key");
    CHECK(t0 && !resumes_with(cc, t0, r2), "negative: a ticket two rotations old does not resume");
    uint8_t k2[80];
    memcpy(k2, kn, 80);
    fake_now -= 1000;
    ksl_ctx *back = ticket_server(0, 100);
    CHECK(ksl_ctx_ticket_keys_for_test(back, kn, 2) == 2 && !key_eq(kn, k2) && key_eq(kn + 80, k2),
          "a clock step back by more than a period rotates");
    ksl_ctx *bad = server_ctx("server");
    CHECK(ksl_ctx_use_default_ticket_keys(bad, 0) == KSL_ERROR, "negative: a zero period is refused");
    ksl_ctx_freeze(bad);
    CHECK(ksl_ctx_use_default_ticket_keys(bad, 100) == KSL_ERROR, "negative: a frozen context is refused");
    ksl_session_free(t0);
    ksl_ctx *all[] = {a, b, same, r1, r2, back, bad, cc};
    for (size_t i = 0; i < sizeof all / sizeof *all; i++)
        ksl_ctx_free(all[i]);
    ksl_ticket_clock = saved;
    END();
}
/* A server shares one context between its connections for as long as it runs: the process keys must rotate under it, not stay
   the snapshot of the moment it was built (RFC 9846 section 4.7.1 leaves the rotation to the server; ours is SessionTicketConfig.rotateEvery). */
static void test_default_ticket_keys_rotate_under_a_long_lived_context(void) {
    SECTION("tickets_default_keys_rotate_under_a_shared_context");
    int64_t (*saved)(void) = ksl_ticket_clock;
    ksl_ticket_clock = fake_clock;
    fake_now += 30 * 86400; /* the first use below rotates */
    ksl_ctx *a = ticket_server(0, 100), *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    ksl_session *t0 = ticket_from(cc, a);
    fake_now += 100;
    ksl_session *t1 = ticket_from(cc, a); /* issued after one rotation, by the same context */
    CHECK(t0 && t1, "tickets issued");
    fake_now += 100; /* a second rotation: t0's key is gone, t1's is the previous one */
    CHECK(t0 && !resumes_with(cc, t0, a),
          "negative: a ticket two rotations old does not resume, even on the context that issued it");
    CHECK(t1 && resumes_with(cc, t1, a),
          "a ticket issued after a rotation was encrypted with the new key: one rotation later it still resumes");
    ksl_session_free(t0);
    ksl_session_free(t1);
    ksl_ctx_free(a);
    ksl_ctx_free(cc);
    ksl_ticket_clock = saved;
    END();
}
static void test_registered_ticket_keys(void) {
    SECTION("tickets_explicit_keys_registered_once");
    uint8_t k[160];
    for (int i = 0; i < 160; i++)
        k[i] = (uint8_t)(i * 7 + 1);
    int id = ksl_ticket_keys_register(k, 2), again = ksl_ticket_keys_register(k, 2),
        one = ksl_ticket_keys_register(k, 1);
    CHECK(id > 0 && again == id, "the same keys get the same id");
    CHECK(one > 0 && one != id, "other keys (here: only the first) get another id");
    CHECK(ksl_ticket_keys_register(k, 0) == KSL_ERROR && ksl_ticket_keys_register(NULL, 1) == KSL_ERROR &&
              ksl_ticket_keys_register(k, 65) == KSL_ERROR,
          "negative: empty, null or more than 64 keys refused");
    /* a wiped or partly filled array: a zero block of the name, the AES key or the HMAC key, in either entry */
    ksl_ctx *direct = server_ctx("server");
    for (int block = 0; block < 10; block++) {
        uint8_t z[160];
        memcpy(z, k, sizeof z);
        memset(z + block * 16, 0, 16);
        CHECK(ksl_ticket_keys_register(z, 2) == KSL_ERROR, "negative: a key with a block of zeros is not registered");
        CHECK(ksl_ctx_set_ticket_keys(direct, z, 2) == KSL_ERROR && !direct->ticket_keys,
              "negative: nor given to a context");
    }
    uint8_t twins[160];
    memcpy(twins, k, sizeof twins);
    memcpy(twins + 80, k, 16);
    CHECK(ksl_ticket_keys_register(twins, 2) == KSL_ERROR, "negative: two keys with one name are not registered");
    CHECK(ksl_ctx_set_ticket_keys(direct, twins, 2) == KSL_ERROR && !direct->ticket_keys,
          "negative: nor given to a context");
    uint8_t zeros[80] = {0};
    CHECK(ksl_ticket_keys_register(zeros, 1) == KSL_ERROR, "negative: a key of zeros is not registered");
    CHECK(ksl_key_lb(zeros) == NULL, "negative: nor is it a QUIC-LB key");
    ksl_ctx_free(direct);
    ksl_ctx *a = ticket_server(1, id), *b = ticket_server(1, id);
    CHECK(a->ticket_key_count == 2 && !memcmp(a->ticket_keys, k, 160), "the context holds its own copy of the set");
    CHECK(resumes_across(a, b), "two servers with the same explicit keys resume each other's tickets");
    ksl_ctx *c1 = ticket_server(1, one);
    ksl_ctx *bad = server_ctx("server");
    uint8_t other[80];
    for (int i = 0; i < 80; i++)
        other[i] = (uint8_t)(255 - i);
    ksl_ctx *o = ticket_server(1, ksl_ticket_keys_register(other, 1));
    CHECK(!resumes_across(a, o), "negative: other keys do not resume");
    CHECK(resumes_across(c1, a), "a ticket of the current key resumes where it is the first of two");
    CHECK(ksl_ctx_use_ticket_keys(bad, 0) == KSL_ERROR && ksl_ctx_use_ticket_keys(bad, 999999) == KSL_ERROR,
          "negative: unknown ids refused");
    ksl_ctx_free(a);
    ksl_ctx_free(b);
    ksl_ctx_free(c1);
    ksl_ctx_free(o);
    ksl_ctx_free(bad);
    END();
}
#ifndef _WIN32
#include <pthread.h>
static uint8_t seen[8][80];
static void *make_ctx(void *arg) {
    ksl_ctx *c = ticket_server(0, 7 * 86400);
    uint8_t k[160];
    if (ksl_ctx_ticket_keys_for_test(c, k, 2) >= 1)
        memcpy(seen[(intptr_t)arg], k, 80);
    ksl_ctx_free(c);
    return NULL;
}
static void test_default_keys_concurrent_first_use(void) {
    SECTION("tickets_concurrent_contexts_agree_on_one_key");
    int64_t (*saved)(void) = ksl_ticket_clock;
    ksl_ticket_clock = fake_clock;
    fake_now += 30 * 86400; /* the next use rotates */
    pthread_t t[8];
    for (intptr_t i = 0; i < 8; i++)
        pthread_create(&t[i], NULL, make_ctx, (void *)i);
    for (int i = 0; i < 8; i++)
        pthread_join(t[i], NULL);
    int same = 1;
    for (int i = 1; i < 8; i++)
        same &= key_eq(seen[0], seen[i]);
    CHECK(same, "servers created at the same moment encrypt with one current key");
    ksl_ticket_clock = saved;
    END();
}
/* One frozen server context shared by several threads, as a server shares it between its connections (P.3): full handshakes
   and resumptions at once while the process keys rotate under them (the write lock), and each session's keylog holds only its
   own connection's lines. The ticket clock moves one second per 50 full handshakes over all threads, so the keys (period 1 s)
   rotate about ten times during the run; a ticket is normally resumed long before a second rotation, and one that was not (its
   thread descheduled meanwhile; the clock says so) counts as an expected expiry, not a failure. Run under ASan/UBSan by
   tools/c-test.sh. */
#define SHARE_THREADS 8
#define SHARE_ROUNDS 60
static ksl_ctx *share_server, *share_client;
static int64_t share_ticks, share_base;
static int64_t share_clock(void) {
    return share_base + __atomic_load_n(&share_ticks, __ATOMIC_SEQ_CST) / 50;
}
typedef struct {
    int handshakes, resumed, aged, keylog_ok, failures;
    uint8_t key_names[SHARE_ROUNDS][16]; /* of the key each ticket was encrypted with (RFC 5077 section 4) */
    int tickets;
} share_result;
static int by_name(const void *a, const void *b) {
    return memcmp(a, b, 16);
}
static int random_of(const char *log, size_t n,
                     char out[65]) { /* the client_random of the first line ("LABEL <random> <secret>") */
    const char *sp = memchr(log, ' ', n);
    if (!sp || (size_t)(sp - log) + 65 > n)
        return 0;
    memcpy(out, sp + 1, 64);
    out[64] = 0;
    return 1;
}
static int keylog_only(ksl_ssl *s, const char *random) { /* every line of s's keylog names `random` */
    char log[8192];
    size_t n = 0;
    if (ksl_ssl_get(s, KSL_GET_KEYLOG, (uint8_t *)log, sizeof log - 1, &n) != KSL_OK || n == 0)
        return 0;
    log[n] = 0;
    int lines = 0;
    for (char *l = log; *l;) {
        char *nl = strchr(l, '\n');
        if (!nl)
            break;
        *nl = 0;
        char *sp = strchr(l, ' ');
        if (!sp || strncmp(sp + 1, random, 64) != 0)
            return 0;
        lines++;
        l = nl + 1;
    }
    return lines >= 4;
}
static void *share_worker(void *arg) {
    share_result *r = arg;
    int done[2];
    for (int i = 0; i < SHARE_ROUNDS; i++) {
        /* the ticket clock before the ticket can exist: if two rotations pass from here, its key may legitimately be gone */
        int64_t issued = share_clock();
        ksl_ssl *c = tclient(share_client), *s = ksl_ssl_new(share_server, KSL_MODE_QUIC);
        ksl_quic_set_transport_params(s, TP, sizeof TP);
        tpump(c, s, done);
        ksl_session *sess = NULL;
        if (done[0] && done[1]) {
            r->handshakes++;
            __atomic_add_fetch(&share_ticks, 1, __ATOMIC_SEQ_CST);
            char clog[8192], random[65];
            size_t n = 0;
            if (ksl_ssl_get(c, KSL_GET_KEYLOG, (uint8_t *)clog, sizeof clog, &n) == KSL_OK &&
                random_of(clog, n, random) && keylog_only(s, random))
                r->keylog_ok++;
            sess = ksl_ssl_get1_session(c);
            const unsigned char *ticket = NULL;
            size_t tl = 0;
            if (sess)
                SSL_SESSION_get0_ticket((SSL_SESSION *)sess, &ticket, &tl);
            if (ticket && tl > 16)
                memcpy(r->key_names[r->tickets++], ticket, 16);
        } else
            r->failures++;
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        if (!sess) {
            r->failures++;
            continue;
        }
        c = tclient(share_client);
        s = ksl_ssl_new(share_server, KSL_MODE_QUIC);
        ksl_quic_set_transport_params(s, TP, sizeof TP);
        ksl_ssl_set_session(c, sess);
        tpump(c, s, done);
        uint8_t b = 0;
        size_t bn;
        ksl_ssl_get(c, KSL_GET_SESSION_REUSED, &b, 1, &bn);
        if (done[0] && done[1] && b == 1)
            r->resumed++;
        else if (done[0] && done[1] && share_clock() - issued >= 2)
            r->aged++; /* this thread was descheduled across two rotations */
        else
            r->failures++;
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_session_free(sess);
    }
    return NULL;
}
static void test_shared_context_concurrent_handshakes(void) {
    SECTION("ctx_shared_between_threads_handshakes_resumptions_rotation");
    int64_t (*saved)(void) = ksl_ticket_clock;
    share_base = fake_now + 30 * 86400;
    share_ticks = 0;
    ksl_ticket_clock = share_clock;
    share_server = server_ctx("server");
    ksl_ctx_use_default_ticket_keys(share_server, 1); /* rotates every (ticket clock) second while the threads run */
    ksl_ctx_set_option(share_server, KSL_OPT_NUM_TICKETS, 2);
    ksl_ctx_set_option(share_server, KSL_OPT_KEYLOG, 1);
    ksl_ctx_freeze(share_server);
    share_client = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    ksl_ctx_set_option(share_client, KSL_OPT_KEYLOG, 1);
    ksl_ctx_freeze(share_client);
    pthread_t t[SHARE_THREADS];
    static share_result res[SHARE_THREADS];
    static uint8_t names[SHARE_THREADS * SHARE_ROUNDS][16];
    memset(res, 0, sizeof res);
    for (int i = 0; i < SHARE_THREADS; i++)
        pthread_create(&t[i], NULL, share_worker, &res[i]);
    int hs = 0, resumed = 0, aged = 0, keylog = 0, thread_failures = 0, tickets = 0;
    for (int i = 0; i < SHARE_THREADS; i++) {
        pthread_join(t[i], NULL);
        hs += res[i].handshakes;
        resumed += res[i].resumed;
        aged += res[i].aged;
        keylog += res[i].keylog_ok;
        thread_failures += res[i].failures;
        memcpy(names[tickets], res[i].key_names, (size_t)res[i].tickets * 16);
        tickets += res[i].tickets;
    }
    qsort(names, (size_t)tickets, 16, by_name);
    int keys = tickets > 0;
    for (int i = 1; i < tickets; i++)
        keys += memcmp(names[i - 1], names[i], 16) != 0;
    int64_t seconds = share_clock() - share_base;
    int all = SHARE_THREADS * SHARE_ROUNDS;
    if (thread_failures || aged)
        printf("handshakes %d, resumed %d, aged %d, keylogs %d, failures %d of %d\n", hs, resumed, aged, keylog,
               thread_failures, all);
    CHECK(hs == all, "every full handshake on the shared context completes");
    CHECK(resumed + aged == all,
          "every ticket resumes on the same shared context while the keys rotate, unless two rotations passed");
    CHECK(aged <= all / 20, "tickets that aged past two rotations stay rare (a thread descheduled for 100 handshakes)");
    CHECK(keylog == all, "each session's keylog holds only its own connection's secrets");
    CHECK(tickets == all && seconds >= 5, "a ticket of every handshake, over several periods of the ticket clock");
    CHECK(keys >= 5, "the keys rotated several times during the run: the tickets name them");
    CHECK(keys <= seconds + 1, "no more than one new key a period of the clock");
    if (keys < 5 || keys > seconds + 1)
        printf("%d keys in %lld periods\n", keys, (long long)seconds);
    ksl_ticket_clock = saved;
    ksl_ctx_free(share_server);
    ksl_ctx_free(share_client);
    END();
}
#else
static void test_default_keys_concurrent_first_use(void) {
}
static void test_shared_context_concurrent_handshakes(void) {
}
#endif

/* --- review finding 12: the system CA bundle is parsed once and shared, reloaded when it changes --- */
#include <openssl/pem.h>
void ksl_trust_paths_for_test(const char *const *files, const char *const *dirs);
X509_STORE *ksl_system_store_for_test(void);
static int write_pem(const char *path, const char *const *names, int n) {
    FILE *f = fopen_private(path);
    if (!f)
        return 0;
    for (int i = 0; i < n; i++) {
        char p[256];
        snprintf(p, sizeof p, TESTDATA "%s.der", names[i]);
        size_t l;
        uint8_t *d = read_file(p, &l);
        const unsigned char *q = d;
        X509 *x = d2i_X509(NULL, &q, (long)l);
        free(d);
        if (!x) {
            fclose(f);
            return 0;
        }
        PEM_write_X509(f, x);
        X509_free(x);
    }
    fclose(f);
    return 1;
}
static int verifies_server(ksl_ctx *cc) { /* a QUIC handshake against the test server: the store holds test-ca */
    ksl_ctx *sc = server_ctx("server");
    ksl_ctx_freeze(sc);
    ksl_ssl *c = tclient(cc), *s = ksl_ssl_new(sc, KSL_MODE_QUIC);
    int done[2];
    ksl_quic_set_transport_params(s, TP, sizeof TP);
    tpump(c, s, done);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(sc);
    return done[0] && done[1];
}
static ksl_ctx *platform_client(void) {
    ksl_ctx *c = ksl_ctx_new(KSL_CLIENT);
    ksl_ctx_set_alpn(c, ALPN_H3, sizeof ALPN_H3);
    if (ksl_ctx_set_roots(c, NULL, 0) != KSL_OK) {
        ksl_ctx_free(c);
        return NULL;
    }
    ksl_ctx_set_option(c, KSL_OPT_VERIFY_MODE, KSL_VERIFY_OPENSSL);
    return c;
}
/* the number of objects in a store: X509_STORE_get1_objects (a copy; X509_STORE_get0_objects is deprecated in OpenSSL 4.0) */
static int store_objects(X509_STORE *st) {
    STACK_OF(X509_OBJECT) *objs = X509_STORE_get1_objects(st);
    int n = objs ? sk_X509_OBJECT_num(objs) : -1;
    sk_X509_OBJECT_pop_free(objs, X509_OBJECT_free);
    return n;
}
static void test_system_store_parsed_once(void) {
    SECTION("trust_system_store_shared_and_reloaded_on_change");
    const char *of = getenv("SSL_CERT_FILE"), *od = getenv("SSL_CERT_DIR");
    char *sf = of ? strdup(of) : NULL, *sd = od ? strdup(od) : NULL;
#ifdef _WIN32
    _putenv_s("SSL_CERT_FILE", "");
    _putenv_s("SSL_CERT_DIR", "");
#else
    unsetenv("SSL_CERT_FILE");
    unsetenv("SSL_CERT_DIR");
#endif
    static const char *const files[] = {"ksl-trust-cache-test.pem", NULL};
    static const char *const dirs[] = {NULL};
    const char *ca[] = {"test-ca"}, *both[] = {"other-ca", "test-ca"};
    CHECK(write_pem(files[0], ca, 1), "bundle written");
    ksl_trust_paths_for_test(files, dirs);
    ksl_ctx *a = platform_client(), *b = platform_client();
    CHECK(a && b, "system store loads from the bundle");
    if (a && b) {
        X509_STORE *shared = ksl_system_store_for_test();
        CHECK(shared && SSL_CTX_get_cert_store(a->ctx) == shared && SSL_CTX_get_cert_store(b->ctx) == shared,
              "both contexts share one parsed store");
        CHECK(verifies_server(a) && verifies_server(b), "the shared store verifies the server");
        int before = store_objects(shared);
        blob extra = chain_of(1, "other-ca");
        CHECK(ksl_ctx_set_roots(b, extra.buf, extra.len) == KSL_OK,
              "explicit roots on a context that used the shared store");
        free(extra.buf);
        CHECK(SSL_CTX_get_cert_store(b->ctx) != shared && store_objects(shared) == before,
              "negative: explicit roots never land in the shared store");
        CHECK(write_pem(files[0], both, 2), "bundle rewritten (a CA update)");
        ksl_ctx *c = platform_client();
        X509_STORE *now = ksl_system_store_for_test();
        CHECK(c && now != shared && store_objects(now) == 2, "a changed bundle is parsed again for new contexts");
        CHECK(verifies_server(a), "a context keeps the store it was built with");
        ksl_ctx_free(c);
        remove(files[0]);
        ksl_ctx *gone = platform_client();
        CHECK(gone == NULL, "negative: a bundle that disappeared is reported, not served from the cache");
    }
    ksl_ctx_free(a);
    ksl_ctx_free(b);
    ksl_trust_paths_for_test(NULL, NULL);
#ifdef _WIN32
    _putenv_s("SSL_CERT_FILE", sf ? sf : "");
    _putenv_s("SSL_CERT_DIR", sd ? sd : "");
#else
    if (sf)
        setenv("SSL_CERT_FILE", sf, 1);
    if (sd)
        setenv("SSL_CERT_DIR", sd, 1);
#endif
    free(sf);
    free(sd);
    END();
}

/* System-OpenSSL range: 3.5 and newer 3.x by default, 4.x refused until KSL_SYSTEM_OPENSSL_MAX_MAJOR is raised (ksl_internal.h). */
static void test_system_openssl_range(void) {
    SECTION("system OpenSSL version range");
    CHECK(KSL_SYSTEM_OPENSSL_DEFAULT_MAX_MAJOR == 3, "negative_systemOpenSslDefaultCeilingIsMajor3");
    unsigned d = KSL_SYSTEM_OPENSSL_DEFAULT_MAX_MAJOR;
    CHECK(ksl_system_openssl_version_ok(0x30500000UL, d), "3.5.0 accepted");
    CHECK(ksl_system_openssl_version_ok(0x30600000UL, d), "3.6.0 accepted");
    CHECK(!ksl_system_openssl_version_ok(0x30000020UL, d), "negative_system3_0Refused");
    CHECK(!ksl_system_openssl_version_ok(0x304FFFF0UL, d), "negative_system3_4Refused");
    CHECK(!ksl_system_openssl_version_ok(0x40000000UL, d), "negative_system4_0RefusedByDefault");
    CHECK(!ksl_system_openssl_version_ok(0x40100000UL, d), "negative_system4_1RefusedByDefault");
    CHECK(ksl_system_openssl_version_ok(0x40100000UL, 4), "4.1 accepted once the ceiling is 4");
    CHECK(!ksl_system_openssl_version_ok(0x50000000UL, 4), "negative_system5_0RefusedWithCeiling4");
    END();
}

/* one framed entry (uint32 BE length || bytes): der, then extra (may be NULL) inside the same entry; length field is dl + el + delta */
static size_t frame_entry(uint8_t *out, const uint8_t *der, size_t dl, const uint8_t *extra, size_t el, int delta) {
    size_t l = (size_t)((long)(dl + el) + delta);
    out[0] = (uint8_t)(l >> 24);
    out[1] = (uint8_t)(l >> 16);
    out[2] = (uint8_t)(l >> 8);
    out[3] = (uint8_t)l;
    memcpy(out + 4, der, dl);
    if (el)
        memcpy(out + 4 + dl, extra, el);
    return 4 + l;
}
static int parses(const uint8_t *framed, size_t len, int *count) {
    STACK_OF(X509) *sk = NULL;
    int ok = ksl_parse_chain(framed, len, &sk);
    *count = ok ? sk_X509_num(sk) : -1;
    sk_X509_pop_free(sk, X509_free);
    return ok;
}
/* a framed certificate list (identity chains, roots, verify_chain, the OCSP chain): each entry is exactly one DER certificate
   (RFC 5280 section 4.1: a Certificate is one SEQUENCE). Bytes after the certificate inside an entry refuse the list, as the CRL
   list (ksl_ocsp.c), ksl_pkey_new and an issuer candidate (ksl_ssl.c) already refuse them; they were skipped before 0.3.0 */
static void test_chain_entry_is_one_certificate(void) {
    SECTION("negative_chainEntryTrailingBytes");
    size_t sl, cl, kl;
    uint8_t *srv = read_file(TESTDATA "server.der", &sl), *ca = read_file(TESTDATA "test-ca.der", &cl);
    uint8_t *key = key_of("server", &kl);
    uint8_t *f = malloc(2 * (4 + sl + cl + 8));
    const uint8_t zero[1] = {0}, eoc[2] = {0, 0};
    int n = 0;
    size_t len = frame_entry(f, srv, sl, NULL, 0, 0);
    CHECK(parses(f, len, &n) && n == 1, "chain_entry_exact: one certificate, one entry");
    len += frame_entry(f + len, ca, cl, NULL, 0, 0);
    CHECK(parses(f, len, &n) && n == 2, "chain_entry_exact: two entries, two certificates");
    len = frame_entry(f, srv, sl, zero, 1, 0);
    CHECK(!parses(f, len, &n), "negative_chainEntryTrailingBytes: a zero byte after the certificate");
    len = frame_entry(f, srv, sl, eoc, 2, 0);
    CHECK(!parses(f, len, &n), "negative_chainEntryTrailingBytes: an end-of-contents pair after the certificate");
    len = frame_entry(f, srv, sl, ca, cl, 0);
    CHECK(!parses(f, len, &n), "negative_chainEntryTrailingBytes: a second whole certificate inside one entry");
    len = frame_entry(f, srv, sl, NULL, 0, 0);
    len += frame_entry(f + len, ca, cl, zero, 1, 0);
    CHECK(!parses(f, len, &n), "negative_chainEntryTrailingBytes: a good entry, then one with a trailing byte");
    len = frame_entry(f, srv, sl - 1, NULL, 0, 0);
    CHECK(!parses(f, len, &n), "negative: a truncated certificate");
    /* the public entry points that take the framing */
    size_t bad = frame_entry(f, srv, sl, zero, 1, 0);
    ksl_ctx *c = ksl_ctx_new(KSL_CLIENT);
    CHECK(ksl_ctx_set_roots(c, f, bad) == KSL_ERROR, "negative_chainEntryTrailingBytes: ksl_ctx_set_roots refuses it");
    uint32_t packed = 0;
    char why[KSL_MSG] = {0};
    ksl_ctx_last_error(c, &packed, why, sizeof why);
    CHECK(packed == KSL_E_BAD_ARG && strstr(why, "not exactly one DER certificate") != NULL,
          "negative_chainEntryTrailingBytes: the roots error says an entry is not exactly one certificate");
    ksl_ctx_free(c);
    ksl_ctx *s = ksl_ctx_new(KSL_SERVER);
    CHECK(ksl_ctx_set_identity(s, f, bad, key, kl) == KSL_ERROR,
          "negative_chainEntryTrailingBytes: ksl_ctx_set_identity refuses it");
    memset(why, 0, sizeof why);
    ksl_ctx_last_error(s, &packed, why, sizeof why);
    CHECK(packed == KSL_E_BAD_ARG && strstr(why, "not exactly one DER certificate") != NULL,
          "negative_chainEntryTrailingBytes: the chain error says an entry is not exactly one certificate");
    size_t good = frame_entry(f, srv, sl, NULL, 0, 0);
    CHECK(ksl_ctx_set_identity(s, f, good, key, kl) == KSL_OK,
          "chain_entry_exact: the same chain without the byte is taken");
    ksl_ctx_free(s);
    free(f);
    free(srv);
    free(ca);
    free(key);
    END();
}

void run_security(void) {
    test_system_openssl_range();
    test_span_fits_never_wraps();
    test_chain_entry_is_one_certificate();
    test_secret_buffer_growth_wipes_old_block();
    test_default_ticket_keys_rotate_in_ksl();
    test_default_ticket_keys_rotate_under_a_long_lived_context();
    test_registered_ticket_keys();
    test_default_keys_concurrent_first_use();
    test_shared_context_concurrent_handshakes();
    test_system_store_parsed_once();
}

/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* TLS over TCP through memory: echo, close_notify, truncation, TLS 1.2 profile, tickets, key update, exporter, SNI pause. */
#include "test_common.h"
#include "ksl_internal.h" /* tests may poke the SSL_CTX to simulate misbehaving peers */

static ksl_ssl *tcp_client(ksl_ctx *c, const char *sni) {
    ksl_ssl *s = ksl_ssl_new(c, KSL_MODE_TCP);
    if (sni)
        ksl_ssl_set(s, KSL_SET_SNI, (const uint8_t *)sni, strlen(sni));
    ksl_ssl_set(s, KSL_SET_VERIFY_NAME, (const uint8_t *)"server.test", sizeof "server.test" - 1);
    return s;
}
/* moves all pending ciphertext from a to b */
static size_t shuttle(ksl_ssl *a, ksl_ssl *b) {
    uint8_t buf[4096];
    size_t total = 0, n, used;
    while (ksl_tcp_drain(a, buf, sizeof buf, &n) == KSL_OK && n) {
        size_t off = 0;
        while (off < n) {
            if (ksl_tcp_feed(b, buf + off, n - off, &used) != KSL_OK || !used)
                break;
            off += used;
        }
        total += n;
    }
    return total;
}
static int tcp_pump(ksl_ssl *c, ksl_ssl *s, int (*on_want)(ksl_ssl *, int, void *), void *arg) {
    int rc = KSL_WANT_READ;
    for (int i = 0; i < 60; i++) {
        int r = ksl_drive(c);
        if ((r == KSL_WANT_VERIFY || r == KSL_WANT_SNI) && on_want && !on_want(c, r, arg))
            return r;
        shuttle(c, s);
        int r2 = ksl_drive(s);
        if ((r2 == KSL_WANT_VERIFY || r2 == KSL_WANT_SNI) && on_want && !on_want(s, r2, arg))
            return r2;
        shuttle(s, c);
        if (r == KSL_ERROR || r2 == KSL_ERROR) {
            if (r2 == KSL_ERROR)
                ksl_drive(c);
            return KSL_ERROR;
        } /* let the client consume the server's alert */
        if (c->done && s->done) {
            rc = KSL_OK;
            ksl_drive(c);
            shuttle(c, s);
            ksl_drive(s);
            shuttle(s, c);
            return rc;
        }
    }
    return rc;
}
/* The message of a session's last error */
static int last_message_has(ksl_ssl *s, const char *part) {
    uint32_t c;
    int a;
    char m[256];
    ksl_ssl_last_error(s, &c, &a, m, sizeof m);
    return strstr(m, part) != NULL;
}
static int echo_bytes(ksl_ssl *c, ksl_ssl *s, size_t total) {
    uint8_t *data = malloc(total), *back = malloc(total);
    for (size_t i = 0; i < total; i++)
        data[i] = (uint8_t)(i * 7);
    size_t sent = 0, got = 0, n;
    for (int i = 0; i < 100000 && got < total; i++) {
        if (sent < total && ksl_tcp_write(c, data + sent, total - sent > 16384 ? 16384 : total - sent, &n) == KSL_OK)
            sent += n;
        shuttle(c, s);
        uint8_t buf[16384];
        size_t r;
        while (ksl_tcp_read(s, buf, sizeof buf, &r) == KSL_OK && r) {
            size_t w = 0;
            while (w < r) {
                size_t k;
                if (ksl_tcp_write(s, buf + w, r - w, &k) != KSL_OK)
                    break;
                w += k;
            }
        }
        shuttle(s, c);
        while (ksl_tcp_read(c, back + got, total - got, &r) == KSL_OK && r)
            got += r;
    }
    int ok = got == total && !memcmp(data, back, total);
    free(data);
    free(back);
    return ok;
}

static void test_echo(void) {
    SECTION("tcp_handshake_tls13_echo_1mb");
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake");
    uint8_t v[2];
    size_t n;
    CHECK(ksl_ssl_get(c, KSL_GET_VERSION, v, 2, &n) == KSL_OK && v[1] == 0x04, "TLS 1.3");
    CHECK(echo_bytes(c, s, 1 << 20), "1 MiB echoed through both directions");
    uint8_t cb[2][32];
    CHECK(ksl_ssl_get(c, KSL_GET_CHANNEL_BINDING, cb[0], 32, &n) == KSL_OK &&
              ksl_ssl_get(s, KSL_GET_CHANNEL_BINDING, cb[1], 32, &n) == KSL_OK && !memcmp(cb[0], cb[1], 32),
          "tls-exporter channel binding matches");
    CHECK(ksl_ssl_key_update(c, 1) == KSL_OK && echo_bytes(c, s, 1000) && ksl_ssl_key_update(s, 0) == KSL_OK &&
              echo_bytes(c, s, 1000),
          "key update in both directions keeps the stream intact");
    /* close_notify: client shuts down, server reads EOF, server answers */
    int r = ksl_tcp_shutdown(c);
    shuttle(c, s);
    uint8_t buf[16];
    CHECK(r == KSL_WANT_READ && ksl_tcp_read(s, buf, sizeof buf, &n) == KSL_EOF,
          "server sees KSL_EOF after close_notify");
    ksl_tcp_shutdown(s);
    shuttle(s, c);
    CHECK(ksl_tcp_shutdown(c) == KSL_OK, "client shutdown completes after the peer's close_notify");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

static void test_truncation(void) {
    SECTION("tcp_truncated_without_close_notify_is_error");
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake");
    (void)BIO_shutdown_wr(
        c->net); /* the transport ends without close_notify: the network side of the pair is closed for writing */
    BIO_set_mem_eof_return(c->net, 0);
    uint8_t buf[16];
    size_t n;
    int r = ksl_tcp_read(c, buf, sizeof buf, &n);
    CHECK(r != KSL_EOF, "a bare transport EOF is never reported as a clean KSL_EOF");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

static void test_tls12(void) {
    SECTION("tcp_tls12_profile_and_ems");
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake with EMS");
    uint8_t v[2];
    size_t n;
    CHECK(ksl_ssl_get(c, KSL_GET_VERSION, v, 2, &n) == KSL_OK && v[1] == 0x03, "version 1.2");
    uint8_t ems;
    CHECK(ksl_ssl_get(c, KSL_GET_EMS, &ems, 1, &n) == KSL_OK && ems == 1, "extended master secret used");
    CHECK((SSL_CTX_get_options(cc->ctx) & SSL_OP_NO_RENEGOTIATION) &&
              (SSL_CTX_get_options(cc->ctx) & SSL_OP_NO_COMPRESSION),
          "renegotiation and compression disabled");
    CHECK(echo_bytes(c, s, 5000), "data over TLS 1.2 ECDHE+AEAD");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* negative: a client without EMS. The server refuses it before Finished, so that OpenSSL sends handshake_failure (RFC 9846
       section 6.1 / RFC 5246 section 7.2: an error alert, not a bare transport end; RFC 7627 section 5.2, RFC 9325 section 3.5) */
    SSL_CTX_set_options(cc->ctx, SSL_OP_NO_EXTENDED_MASTER_SECRET);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    int r = tcp_pump(c, s, NULL, NULL), alert = 0;
    CHECK(r == KSL_ERROR && last_code(s, &alert) == KSL_E_EMS_REQUIRED,
          "negative: the server refuses a TLS 1.2 client without EMS (KSL_E_EMS_REQUIRED)");
    CHECK(alert == SSL_AD_HANDSHAKE_FAILURE, "the server sent handshake_failure");
    last_code(c, &alert);
    CHECK(alert == (SSL_AD_HANDSHAKE_FAILURE | 0x100) && !c->done,
          "the client received handshake_failure before the handshake completed");
    uint8_t cb[32];
    CHECK(ksl_ssl_get(c, KSL_GET_CHANNEL_BINDING, cb, 32, &n) == KSL_ERROR,
          "negative: channel binding unavailable without EMS");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* negative: a server without EMS (one that does not refuse a client without it: ksl's check removed) */
    SSL_CTX_clear_options(cc->ctx, SSL_OP_NO_EXTENDED_MASTER_SECRET);
    ksl_ctx *legacy = server_ctx("server");
    ksl_ctx_set_option(legacy, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    SSL_CTX_set_options(legacy->ctx, SSL_OP_NO_EXTENDED_MASTER_SECRET);
    SSL_CTX_set_tlsext_servername_callback(legacy->ctx, NULL);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(legacy, KSL_MODE_TCP);
    r = tcp_pump(c, s, NULL, NULL);
    CHECK(r == KSL_ERROR && last_code(c, &alert) == KSL_E_EMS_REQUIRED,
          "negative: the client refuses a TLS 1.2 server without EMS (KSL_E_EMS_REQUIRED)");
    CHECK(alert == SSL_AD_HANDSHAKE_FAILURE && !c->done, "the client sent handshake_failure before its Finished");
    last_code(s, &alert);
    CHECK(alert == (SSL_AD_HANDSHAKE_FAILURE | 0x100) && !s->done, "the server received handshake_failure");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* the same with a client that verifies nothing (KSL_VERIFY_NONE): OpenSSL ignores a failed verification then, so the refusal
       must still come before the client's Finished */
    ksl_ctx *none = client_ctx(NULL, KSL_VERIFY_NONE);
    ksl_ctx_set_option(none, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(none, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    c = ksl_ssl_new(none, KSL_MODE_TCP);
    s = ksl_ssl_new(legacy, KSL_MODE_TCP);
    r = tcp_pump(c, s, NULL, NULL);
    CHECK(r == KSL_ERROR && last_code(c, &alert) == KSL_E_EMS_REQUIRED,
          "negative: a client without verification refuses a TLS 1.2 server without EMS");
    CHECK(alert == SSL_AD_HANDSHAKE_FAILURE && !c->done, "it sent handshake_failure before its Finished");
    last_code(s, &alert);
    CHECK(alert == (SSL_AD_HANDSHAKE_FAILURE | 0x100) && !s->done, "the server received handshake_failure");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = ksl_ssl_new(none, KSL_MODE_TCP);
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && echo_bytes(c, s, 1000),
          "control: the client without verification accepts a server with EMS (an untrusted certificate)");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(none);
    ksl_ctx_free(legacy);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

/* RFC 9113 section 9.2.1: "An endpoint MUST treat a TLS renegotiation as a connection error (Section 5.4.1) of type PROTOCOL_ERROR".
   OpenSSL refuses every renegotiation itself (SSL_OP_NO_RENEGOTIATION: a no_renegotiation warning) and the session goes on, so
   ksl reports the attempt (KSL_GET_RENEGOTIATION) for the caller to decide; a read that refused one stops there (KSL_OK with
   nothing read), so that nothing the peer sent after it is read before the caller looked. */
static int renegotiation_seen(ksl_ssl *s) {
    uint8_t b = 0xff;
    size_t n = 0;
    return ksl_ssl_get(s, KSL_GET_RENEGOTIATION, &b, 1, &n) == KSL_OK && n == 1 ? b : -1;
}
static void test_renegotiation_attempt_reported(void) {
    SECTION("tcp_tls12_renegotiation_attempt_reported");
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    uint8_t r[64];
    size_t n;
    /* a server's HelloRequest on an established session */
    {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake");
        CHECK(echo_bytes(c, s, 100) && renegotiation_seen(c) == 0 && renegotiation_seen(s) == 0,
              "control: no renegotiation reported on an ordinary session");
        CHECK(ksl_tcp_write(s, (const uint8_t *)"before", 6, &n) == KSL_OK, "data before the HelloRequest");
        SSL_clear_options(s->ssl, SSL_OP_NO_RENEGOTIATION);
        CHECK(SSL_renegotiate(s->ssl) == 1, "the server asks for renegotiation");
        (void)SSL_do_handshake(s->ssl);
        ERR_clear_error();
        CHECK(ksl_tcp_write(s, (const uint8_t *)"after", 5, &n) == KSL_OK, "data after the HelloRequest");
        shuttle(s, c);
        CHECK(ksl_tcp_read(c, r, sizeof r, &n) == KSL_OK && n == 6 && !memcmp(r, "before", 6) &&
                  renegotiation_seen(c) == 0,
              "the data before the HelloRequest is read first, no renegotiation yet");
        CHECK(ksl_tcp_read(c, r, sizeof r, &n) == KSL_OK && n == 0,
              "the read that refused the HelloRequest stops there (nothing read)");
        CHECK(renegotiation_seen(c) == 1, "the client reports the server's renegotiation attempt");
        CHECK(SSL_get_options(c->ssl) & SSL_OP_NO_RENEGOTIATION, "renegotiation stays refused");
        uint8_t out[256];
        CHECK(ksl_tcp_drain(c, out, sizeof out, &n) == KSL_OK && n > 0,
              "the no_renegotiation warning waits in the pair");
        CHECK(ksl_tcp_read(c, r, sizeof r, &n) == KSL_OK && n == 5 && !memcmp(r, "after", 5),
              "the session goes on: the data after it is read next");
        CHECK(renegotiation_seen(c) == 1, "the report stays");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    /* a client's renegotiation ClientHello on an established session */
    {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake");
        SSL_clear_options(c->ssl, SSL_OP_NO_RENEGOTIATION);
        CHECK(SSL_renegotiate(c->ssl) == 1, "the client asks for renegotiation");
        (void)SSL_do_handshake(c->ssl);
        ERR_clear_error();
        shuttle(c, s);
        CHECK(renegotiation_seen(s) == 0, "nothing reported before the server reads");
        CHECK(ksl_tcp_read(s, r, sizeof r, &n) == KSL_OK && n == 0 && renegotiation_seen(s) == 1,
              "the server reports the client's renegotiation attempt");
        CHECK(renegotiation_seen(c) == 0, "negative: a renegotiation of our own is not the peer's");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    /* negative: a HelloRequest during the handshake asks for nothing (RFC 5246 section 7.4.1.1: the client ignores it; OpenSSL
       skips it): a plaintext one fed to the client ahead of the server's first flight is not reported (the s->done gate) */
    {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(ksl_drive(c) == KSL_WANT_READ, "the client's ClientHello");
        shuttle(c, s);
        static const uint8_t hello_request[] = {0x16, 0x03, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00};
        size_t used = 0;
        CHECK(ksl_tcp_feed(c, hello_request, sizeof hello_request, &used) == KSL_OK && used == sizeof hello_request,
              "a HelloRequest record ahead of the ServerHello");
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "the handshake completes past it");
        CHECK(renegotiation_seen(c) == 0, "negative: a HelloRequest during the handshake is not reported");
        CHECK(echo_bytes(c, s, 100) && renegotiation_seen(c) == 0, "nor later");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    /* TLS 1.3 has no renegotiation (RFC 9846 section 4.2.2): its post-handshake messages, KeyUpdate both ways and
       NewSessionTicket, are not reported */
    cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    sc = server_ctx("server");
    {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && echo_bytes(c, s, 100) && renegotiation_seen(c) == 0,
              "TLS 1.3: no renegotiation reported");
        CHECK(ksl_ssl_key_update(c, 1) == KSL_OK && echo_bytes(c, s, 100) && ksl_ssl_key_update(s, 1) == KSL_OK &&
                  echo_bytes(c, s, 100),
              "TLS 1.3: KeyUpdates both ways, update_requested");
        CHECK(ksl_ssl_new_session_ticket(s) == KSL_OK && echo_bytes(c, s, 100), "TLS 1.3: a NewSessionTicket");
        CHECK(renegotiation_seen(c) == 0 && renegotiation_seen(s) == 0,
              "negative: TLS 1.3 KeyUpdate and NewSessionTicket are not reported");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

/* Answers a paused verification with a rejection (unknown_ca), as Kotlin's verifier does for an untrusted chain */
static int reject_chain(ksl_ssl *s, int rc, void *a) {
    (void)a;
    return rc != KSL_WANT_VERIFY || ksl_ssl_verify_resume(s, 0, 48) == KSL_OK;
}

/* The records one side wrote: type and fragment length of each, in order */
typedef struct {
    uint8_t wire[16384];
    size_t len;
} wire_log;
static int wire_records(const wire_log *w, uint8_t *types, size_t *lens, int max) {
    int n = 0;
    for (size_t off = 0; off + 5 <= w->len && n < max; n++) {
        types[n] = w->wire[off];
        lens[n] = (size_t)w->wire[off + 3] << 8 | w->wire[off + 4];
        off += 5 + lens[n];
        if (off > w->len)
            return -1;
    }
    return n;
}
/* moves all pending ciphertext from a to b, logging it */
static void shuttle_logged(ksl_ssl *a, ksl_ssl *b, wire_log *w) {
    uint8_t buf[4096];
    size_t n, used;
    while (ksl_tcp_drain(a, buf, sizeof buf, &n) == KSL_OK && n) {
        if (w->len + n <= sizeof w->wire) {
            memcpy(w->wire + w->len, buf, n);
            w->len += n;
        }
        for (size_t off = 0; off < n; off += used)
            if (ksl_tcp_feed(b, buf + off, n - off, &used) != KSL_OK || !used)
                break;
    }
}
/* Runs a handshake one side refuses (a paused client verification is rejected with unknown_ca), logging what each side wrote */
static int refused_handshake(ksl_ssl *c, ksl_ssl *s, wire_log *wc, wire_log *ws) {
    for (int i = 0; i < 60; i++) {
        int r = ksl_drive(c);
        if (r == KSL_WANT_VERIFY && ksl_ssl_verify_resume(c, 0, 48) == KSL_OK)
            r = ksl_drive(c);
        shuttle_logged(c, s, wc);
        int r2 = ksl_drive(s);
        shuttle_logged(s, c, ws);
        if (r == KSL_ERROR || r2 == KSL_ERROR) {
            ksl_drive(r == KSL_ERROR ? s : c); /* the peer reads the alert */
            return KSL_ERROR;
        }
    }
    return KSL_WANT_READ;
}
/* Runs a handshake both sides complete, logging what each side wrote */
static int logged_handshake(ksl_ssl *c, ksl_ssl *s, wire_log *wc, wire_log *ws) {
    for (int i = 0; i < 60; i++) {
        int r = ksl_drive(c);
        shuttle_logged(c, s, wc);
        int r2 = ksl_drive(s);
        shuttle_logged(s, c, ws);
        if (r == KSL_ERROR || r2 == KSL_ERROR)
            return KSL_ERROR;
        if (c->done && s->done) {
            ksl_drive(c);
            shuttle_logged(c, s, wc);
            ksl_drive(s);
            shuttle_logged(s, c, ws);
            return KSL_OK;
        }
    }
    return KSL_WANT_READ;
}
static int records_of_type(const wire_log *w, uint8_t type) {
    uint8_t types[64];
    size_t lens[64];
    int n = wire_records(w, types, lens, 64), k = 0;
    for (int i = 0; i < n; i++)
        k += types[i] == type;
    return n < 0 ? -1 : k;
}
static void test_client_alert_after_server_hello_is_encrypted(void) {
    SECTION("tcp_client_alert_after_server_hello_is_encrypted");
    /* RFC 9846 appendix A.1: "clients may send alerts that derive from post-ServerHello messages in the clear or with the early data
       keys. If clients need to send such alerts, they SHOULD first rekey to the handshake keys if possible." In middlebox
       compatibility mode OpenSSL 3.5 moved the client to its handshake key only right before its second flight, and the alert for a
       refused certificate went out in the clear: a JDK server, already reading under that key, failed with "Insufficient buffer
       remaining for AEAD cipher fragment (2)" instead of reporting the alert. Every alert the client sends after the ServerHello
       is protected under the client handshake key, and the server decrypts it: for every TLS 1.3 suite ksl negotiates, under the
       OpenSSL verifier and a rejected pause, and for a name mismatch. */
    static const char *const suites[] = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
                                         "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_CCM_SHA256"};
    static const char *const cases[] = {"an untrusted chain", "an untrusted chain refused at the pause",
                                        "a trusted chain for another name"};
    for (size_t i = 0; i < sizeof suites / sizeof suites[0]; i++)
        for (int how = 0; how < 3; how++) {
            ksl_ctx *cc = client_ctx("test-ca", how == 1 ? KSL_VERIFY_PAUSE : KSL_VERIFY_OPENSSL),
                    *sc = server_ctx(how == 2 ? "server" : "server-other-ca");
            ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_3);
            ksl_ctx_set_ciphers(cc, suites[i], NULL);
            ksl_ctx_set_ciphers(sc, suites[i], NULL);
            ksl_ssl *c = ksl_ssl_new(cc, KSL_MODE_TCP), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
            const char *name = how == 2 ? "other.test" : "server.test";
            ksl_ssl_set(c, KSL_SET_SNI, (const uint8_t *)name, strlen(name));
            ksl_ssl_set(c, KSL_SET_VERIFY_NAME, (const uint8_t *)name, strlen(name));
            static wire_log wc, ws;
            wc.len = ws.len = 0;
            int r = refused_handshake(c, s, &wc, &ws), sent = 0, got = 0;
            last_code(c, &sent);
            last_code(s, &got);
            uint8_t types[16];
            size_t lens[16];
            int n = wire_records(&wc, types, lens, 16);
            char what[200];
            snprintf(what, sizeof what, "%s, %s: the client's alert is protected under its handshake key", suites[i],
                     cases[how]);
            CHECK(r == KSL_ERROR && n == 2 && types[0] == 22 && types[1] == 23 && lens[1] == 2 + 1 + 16, what);
            snprintf(what, sizeof what, "%s, %s: the server decrypted the alert", suites[i], cases[how]);
            CHECK(sent != 0 && got == (sent | 0x100), what);
            ksl_ssl_free(c);
            ksl_ssl_free(s);
            ksl_ctx_free(cc);
            ksl_ctx_free(sc);
        }
    /* the server side: its alert for a refused client certificate is protected (its keys are in use from its ServerHello); the
       client's hello has no compatibility session ID any more */
    {
        ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
        blob ch = chain_of(1, "client-other-ca");
        size_t kl;
        uint8_t *k = key_of("client-other-ca", &kl);
        ksl_ctx_set_identity(cc, ch.buf, ch.len, k, kl);
        free(ch.buf);
        free(k);
        blob roots = chain_of(1, "test-ca");
        ksl_ctx_set_roots(sc, roots.buf, roots.len);
        free(roots.buf);
        ksl_ctx_set_option(sc, KSL_OPT_CLIENT_CERT, KSL_CLIENT_CERT_REQUIRED);
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        static wire_log wc, ws;
        wc.len = ws.len = 0;
        int r = refused_handshake(c, s, &wc, &ws), sent = 0, got = 0;
        last_code(s, &sent);
        last_code(c, &got);
        uint8_t types[16];
        size_t lens[16];
        int n = wire_records(&ws, types, lens, 16), plain = 0;
        for (int k2 = 1; k2 < n; k2++)
            plain += types[k2] == 21;
        CHECK(r == KSL_ERROR && n >= 3 && types[0] == 22 && plain == 0 && types[n - 1] == 23 && sent != 0 &&
                  got == (sent | 0x100),
              "the server's alert for a refused client certificate is protected, and the client reads it");
        n = wire_records(&wc, types, lens, 16);
        CHECK(n >= 1 && types[0] == 22 && wc.len > 5 + 4 + 2 + 32 && wc.wire[5 + 4 + 2 + 32] == 0,
              "a ksl client sends an empty legacy_session_id (no compatibility mode)");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_ctx_free(cc);
        ksl_ctx_free(sc);
    }
    /* after a HelloRetryRequest (the server takes only P-384): no dummy change_cipher_spec before the second ClientHello
       (appendix E.4 places one there only in compatibility mode), and the alert after the second ServerHello is protected */
    for (int refuse = 0; refuse < 2; refuse++) {
        ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL),
                *sc = server_ctx(refuse ? "server-other-ca" : "server");
        ksl_ctx_set_groups(sc, "secp384r1");
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        static wire_log wc, ws;
        wc.len = ws.len = 0;
        int r = refuse ? refused_handshake(c, s, &wc, &ws) : logged_handshake(c, s, &wc, &ws), sent = 0, got = 0;
        uint8_t types[16];
        size_t lens[16];
        int n = wire_records(&wc, types, lens, 16);
        if (refuse) {
            last_code(c, &sent);
            last_code(s, &got);
            CHECK(r == KSL_ERROR && n == 3 && types[0] == 22 && types[1] == 22 && types[2] == 23 &&
                      lens[2] == 2 + 1 + 16 && sent != 0 && got == (sent | 0x100),
                  "negative: after a HelloRetryRequest the client's alert is protected, and the server reads it");
        } else
            CHECK(r == KSL_OK && SSL_get_negotiated_group(c->ssl) == NID_secp384r1 && n >= 3 && types[0] == 22 &&
                      types[1] == 22 && records_of_type(&wc, 20) == 0,
                  "negative: after a HelloRetryRequest the client sends no change_cipher_spec");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_ctx_free(cc);
        ksl_ctx_free(sc);
    }
    /* a resumed TLS 1.3 handshake: an empty session ID and no change_cipher_spec either */
    {
        uint8_t keys[80];
        for (int i = 0; i < 80; i++)
            keys[i] = (uint8_t)(i * 13 + 1);
        ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
        ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, 1);
        ksl_ctx_set_ticket_keys(sc, keys, 1);
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        uint8_t buf[16], reused = 0;
        size_t n;
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "the first handshake");
        ksl_tcp_read(c, buf, sizeof buf, &n); /* takes the NewSessionTicket */
        ksl_session *sess = ksl_ssl_get1_session(c);
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        c = tcp_client(cc, "server.test");
        s = ksl_ssl_new(sc, KSL_MODE_TCP);
        static wire_log wc, ws;
        wc.len = ws.len = 0;
        int r = ksl_ssl_set_session(c, sess) == KSL_OK ? logged_handshake(c, s, &wc, &ws) : KSL_ERROR;
        ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n);
        CHECK(r == KSL_OK && reused == 1 && wc.len > 5 + 4 + 2 + 32 && wc.wire[5 + 4 + 2 + 32] == 0 &&
                  records_of_type(&wc, 20) == 0,
              "negative: a resumed handshake has an empty session ID and no change_cipher_spec");
        ksl_session_free(sess);
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_ctx_free(cc);
        ksl_ctx_free(sc);
    }
    /* a client in compatibility mode (most stacks) is still served: the server answers its session ID with change_cipher_spec
       (appendix E.4: "if the client sends a non-empty session ID, the server MUST send the change_cipher_spec") */
    {
        ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
        SSL_CTX_set_options(cc->ctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        static wire_log wc, ws;
        wc.len = ws.len = 0;
        int r = logged_handshake(c, s, &wc, &ws);
        uint8_t types[16];
        size_t lens[16];
        int n = wire_records(&ws, types, lens, 16);
        CHECK(r == KSL_OK && wc.len > 5 + 4 + 2 + 32 && wc.wire[5 + 4 + 2 + 32] == 32 && n >= 2 && types[0] == 22 &&
                  types[1] == 20 && lens[1] == 1,
              "a client in compatibility mode is served: change_cipher_spec right after the ServerHello");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_ctx_free(cc);
        ksl_ctx_free(sc);
    }
    /* negative control: TLS 1.2 has no key before ChangeCipherSpec, its alert stays in the clear (RFC 5246 section 7.2) */
    {
        ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server-other-ca");
        ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
        ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
        ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        static wire_log wc, ws;
        wc.len = ws.len = 0;
        int r = refused_handshake(c, s, &wc, &ws), got = 0;
        last_code(s, &got);
        uint8_t types[16];
        size_t lens[16];
        int n = wire_records(&wc, types, lens, 16);
        CHECK(r == KSL_ERROR && n == 2 && types[1] == 21 && lens[1] == 2 && got == (48 | 0x100),
              "negative: a TLS 1.2 alert before ChangeCipherSpec stays in the clear");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_ctx_free(cc);
        ksl_ctx_free(sc);
    }
    END();
}
static void test_client_verification_still_refuses(void) {
    SECTION("tcp_client_verification_still_refuses_bad_chains");
    /* A client SSL is always SSL_VERIFY_PEER and ksl_cert_verify_cb accepts every chain only under KSL_VERIFY_NONE (its guard reads
       the client context's verify mode, which cannot change once the context is frozen). With verification configured, a chain
       from another CA still fails the handshake with unknown_ca, in TLS 1.3 and TLS 1.2, under the OpenSSL verifier and under a
       paused verification that is rejected; also for a context that was set to KSL_VERIFY_NONE before. */
    for (int v = 0; v < 2; v++) {
        int version = v ? KSL_TLS1_2 : KSL_TLS1_3, alert = 0;
        struct {
            int mode, none_first;
        } cases[] = {{KSL_VERIFY_OPENSSL, 0}, {KSL_VERIFY_OPENSSL, 1}, {KSL_VERIFY_PAUSE, 0}};
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            ksl_ctx *cc = client_ctx("test-ca", cases[i].none_first ? KSL_VERIFY_NONE : cases[i].mode),
                    *sc = server_ctx("server-other-ca");
            if (cases[i].none_first)
                ksl_ctx_set_option(cc, KSL_OPT_VERIFY_MODE, cases[i].mode);
            ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, version);
            ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, version);
            ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
            ksl_ctx_freeze(cc);
            CHECK(ksl_ctx_set_option(cc, KSL_OPT_VERIFY_MODE, KSL_VERIFY_NONE) == KSL_ERROR,
                  "negative: a frozen context cannot switch verification off");
            ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
            int r = tcp_pump(c, s, cases[i].mode == KSL_VERIFY_PAUSE ? reject_chain : NULL, NULL);
            last_code(c, &alert);
            CHECK(r == KSL_ERROR && !c->done && alert == 48,
                  "negative: a chain from another CA fails the handshake with unknown_ca");
            last_code(s, &alert);
            CHECK(!s->done && alert == (48 | 0x100), "the server received unknown_ca");
            ksl_ssl_free(c);
            ksl_ssl_free(s);
            ksl_ctx_free(cc);
            ksl_ctx_free(sc);
        }
        /* a session keeps the verify mode of its creation: an unfrozen context switched to KSL_VERIFY_NONE afterwards cannot turn
           verification off for it */
        ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server-other-ca");
        ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, version);
        ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, version);
        ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(ksl_ctx_set_option(cc, KSL_OPT_VERIFY_MODE, KSL_VERIFY_NONE) == KSL_OK,
              "the unfrozen context switches to KSL_VERIFY_NONE");
        int r = tcp_pump(c, s, NULL, NULL);
        last_code(c, &alert);
        CHECK(r == KSL_ERROR && !c->done && alert == 48,
              "negative: the session made before still verifies: unknown_ca");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_ctx_free(cc);
        ksl_ctx_free(sc);
    }
    /* a session is stamped with the verify mode it was made under: one made without verification does not resume on a context that
       verifies (a resumption carries no Certificate to check), one made with verification does */
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 11 + 3);
    ksl_ctx *none = client_ctx(NULL, KSL_VERIFY_NONE), *verifying = client_ctx("test-ca", KSL_VERIFY_OPENSSL),
            *sc = server_ctx("server");
    ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, 1);
    ksl_ctx_set_ticket_keys(sc, keys, 1);
    ksl_session *unverified = NULL, *verified = NULL;
    uint8_t buf[16];
    size_t n;
    for (int k = 0; k < 2; k++) {
        ksl_ssl *c = tcp_client(k ? verifying : none, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "a full handshake that leaves a ticket");
        ksl_tcp_read(c, buf, sizeof buf, &n);
        if (k)
            verified = ksl_ssl_get1_session(c);
        else
            unverified = ksl_ssl_get1_session(c);
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    ksl_ssl *c = tcp_client(verifying, "server.test");
    CHECK(unverified && ksl_ssl_set_session(c, unverified) == KSL_ERROR && last_code(c, NULL) == KSL_E_BAD_ARG,
          "negative: a session made without verification is refused where verification is on");
    CHECK(verified && ksl_ssl_set_session(c, verified) == KSL_OK,
          "control: a session made with verification is accepted");
    ksl_ssl_free(c);
    c = tcp_client(none, "server.test");
    CHECK(ksl_ssl_set_session(c, unverified) == KSL_OK && ksl_ssl_set_session(c, verified) == KSL_OK,
          "control: a context without verification takes either");
    ksl_ssl_free(c);
    ksl_session_free(unverified);
    ksl_session_free(verified);
    ksl_ctx_free(none);
    ksl_ctx_free(verifying);
    ksl_ctx_free(sc);
    /* a session handed out again keeps the stamp it got first (review 2026-10-28 T-N1): a TLS 1.2 resumption hands out the very
       SSL_SESSION that was set, so a client without verification resuming a verified ticket must not turn that shared object into
       one made without verification for every other holder of it (nor write its ex data while another thread reads it) */
    none = client_ctx(NULL, KSL_VERIFY_NONE);
    verifying = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    sc = server_ctx("server");
    for (int k = 0; k < 2; k++) {
        ksl_ctx_set_option(k ? verifying : none, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
        ksl_ctx_set_option(k ? verifying : none, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    }
    /* a server that renews no ticket on resumption, so the client's OpenSSL keeps the session it set (ksl servers renew every
       one: here OpenSSL's own ticket handling replaces ksl's callbacks) */
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, 1);
    static const uint8_t h3_hq[] = {2, 'h', '3', 10, 'h', 'q', '-', 'i', 'n', 't', 'e', 'r', 'o', 'p'},
                         hq[] = {10, 'h', 'q', '-', 'i', 'n', 't', 'e', 'r', 'o', 'p'};
    ksl_ctx_set_alpn(sc, h3_hq, sizeof h3_hq);
    ksl_ctx_set_alpn(none, hq, sizeof hq);
    SSL_CTX_set_session_ticket_cb(sc->ctx, NULL, NULL, NULL);
    SSL_CTX_set_tlsext_ticket_key_evp_cb(sc->ctx, NULL);
    c = tcp_client(verifying, "server.test");
    ksl_ssl *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2: a verified full handshake");
    verified = ksl_ssl_get1_session(c);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(none, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(verified && ksl_ssl_set_session(c, verified) == KSL_OK && tcp_pump(c, s, NULL, NULL) == KSL_OK &&
              SSL_session_reused(c->ssl),
          "TLS 1.2: a client without verification resumes it");
    ksl_session *again = ksl_ssl_get1_session(c);
    CHECK(again == verified, "TLS 1.2: the resumed session is the object that was set");
    /* nor its ALPN (own_alpn gives the negotiated protocol only to tickets of this connection): this resumption negotiated
       hq-interop, the session still names h3, the protocol of the connection that made it */
    {
        unsigned char a[16];
        size_t n = 0;
        const unsigned char *sa = NULL;
        size_t sl = 0;
        ksl_ssl_get(c, KSL_GET_ALPN, a, sizeof a, &n);
        SSL_SESSION_get0_alpn_selected((SSL_SESSION *)again, &sa, &sl);
        CHECK(n == 10 && !memcmp(a, "hq-interop", 10) && sl == 2 && !memcmp(sa, "h3", 2),
              "TLS 1.2: the shared session keeps its own connection's ALPN");
    }
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(verifying, "server.test");
    CHECK(ksl_ssl_set_session(c, verified) == KSL_OK,
          "negative: the verified session handed out again by that client still resumes where verification is on");
    ksl_ssl_free(c);
    ksl_session_free(again);
    ksl_session_free(verified);
    ksl_ctx_free(none);
    ksl_ctx_free(verifying);
    ksl_ctx_free(sc);
    END();
}

static void test_resumption(void) {
    SECTION("tcp_resumption_and_ticket_key_rotation");
    uint8_t keys[160];
    for (int i = 0; i < 160; i++)
        keys[i] = (uint8_t)(i * 13 + 1);
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, 1);
    ksl_ctx_set_ticket_keys(sc, keys, 1);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "first handshake");
    uint8_t buf[16];
    size_t n;
    ksl_tcp_read(c, buf, sizeof buf, &n); /* consume the NewSessionTicket */
    ksl_session *sess = ksl_ssl_get1_session(c);
    CHECK(sess != NULL, "ticket received: a resumable session handle");
    ksl_session *again = ksl_ssl_get1_session(c);
    CHECK(again == sess, "the same session while it does not change");
    ksl_session_free(again);
    uint8_t der[4096];
    size_t dl;
    CHECK(ksl_ssl_get(c, 3 /* KSL_GET_SESSION of ABI 3 */, der, sizeof der, &dl) == KSL_ERROR,
          "negative: no getter serializes the session out of ksl (review I-2)");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* rotate: new current key, old key kept as previous */
    uint8_t rotated[160];
    memcpy(rotated, keys + 80, 80);
    memcpy(rotated + 80, keys, 80);
    for (int i = 0; i < 80; i++)
        rotated[i] = (uint8_t)(i * 29 + 7);
    ksl_ctx *sc2 = server_ctx("server");
    ksl_ctx_set_option(sc2, KSL_OPT_NUM_TICKETS, 1);
    ksl_ctx_set_ticket_keys(sc2, rotated, 2);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc2, KSL_MODE_TCP);
    CHECK(ksl_ssl_set_session(c, sess) == KSL_OK && tcp_pump(c, s, NULL, NULL) == KSL_OK, "second handshake");
    uint8_t reused;
    CHECK(ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK && reused == 1,
          "resumed with the previous ticket key");
    CHECK(ksl_ssl_get_peer_chain(c, KSL_CHAIN_PRESENTED, -1, NULL, 0, NULL) == 1 &&
              ksl_ssl_get_peer_chain(c, KSL_CHAIN_VALIDATED, -1, NULL, 0, NULL) == 1,
          "resumed handshake: the peer leaf from the session is exposed through both selectors");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* negative: unknown key name -> full handshake */
    uint8_t other[80];
    for (int i = 0; i < 80; i++)
        other[i] = (uint8_t)(200 - i);
    ksl_ctx *sc3 = server_ctx("server");
    ksl_ctx_set_ticket_keys(sc3, other, 1);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc3, KSL_MODE_TCP);
    ksl_ssl_set_session(c, sess);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake with an unknown ticket key");
    CHECK(ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK && reused == 0,
          "negative: ticket under an unknown key is not resumed");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_session_free(sess);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    ksl_ctx_free(sc2);
    ksl_ctx_free(sc3);
    END();
}

/* A TCP client's sessions from a server that does not acknowledge server_name (RFC 6066 section 3: "MAY"): OpenSSL's client records
   a session's name only from the acknowledgment, so ksl names it after the SNI it sent (own_hostname), for the TLS 1.3 tickets kept
   by new_session_cb as for a TLS 1.2 session; without the name the session was refused under its own name and offered without one. */
static ksl_session *client_session_after(ksl_ssl *c);
static void test_session_of_server_without_sni_ack(void) {
    SECTION("tcp_session_of_a_server_that_did_not_acknowledge_sni_resumes");
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 11 + 5);
    for (int v = 0; v < 2; v++) {
        const char *ver = v ? "TLS 1.2" : "TLS 1.3";
        ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
        if (v) {
            ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
            ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
            ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
        }
        ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, 1);
        ksl_ctx_set_ticket_keys(sc, keys, 1);
        {
            /* the server context's SSL_CTX, without the callback: OpenSSL then never acknowledges the name */
            ksl_ssl *probe = ksl_ssl_new(sc, KSL_MODE_TCP);
            SSL_CTX_set_tlsext_servername_callback(SSL_get_SSL_CTX(ksl_ssl_raw_for_test(probe)), NULL);
            ksl_ssl_free(probe);
        }
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, ver);
        ksl_session *sess = v ? ksl_ssl_get1_session(c) : client_session_after(c);
        const char *name = sess ? SSL_SESSION_get0_hostname((SSL_SESSION *)sess) : NULL;
        CHECK(name != NULL && strcmp(name, "server.test") == 0, "the session is named after the SNI the client sent");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        c = tcp_client(cc, "server.test");
        s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(sess != NULL && ksl_ssl_set_session(c, sess) == KSL_OK && tcp_pump(c, s, NULL, NULL) == KSL_OK,
              "a fresh client resumes it under that name");
        uint8_t re = 0;
        size_t n;
        CHECK(ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &re, 1, &n) == KSL_OK && re == 1, "the server resumed it");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        c = tcp_client(cc, NULL);
        CHECK(sess != NULL && ksl_ssl_set_session(c, sess) == KSL_ERROR, "negative: not offered without a name");
        ksl_ssl_free(c);
        ksl_session_free(sess);
        ksl_ctx_free(cc);
        ksl_ctx_free(sc);
    }
    END();
}

typedef struct {
    ksl_ctx *override;
    int alert;
    int saw_sni;
    char sni[64];
} sni_arg;
static int on_sni(ksl_ssl *s, int rc, void *a) {
    sni_arg *x = a;
    if (rc != KSL_WANT_SNI)
        return 1;
    ksl_client_hello ch;
    if (ksl_ssl_client_hello(s, &ch) == KSL_OK && ch.sni) {
        x->saw_sni = 1;
        memcpy(x->sni, ch.sni, ch.sni_len);
        x->sni[ch.sni_len] = 0;
    }
    return ksl_ssl_sni_resume(s, x->override, x->alert) == KSL_OK;
}
static void test_sni_pause(void) {
    SECTION("tcp_sni_pause_override_and_unrecognized_name");
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server-other-ca"),
            *proxy = server_ctx("server");
    ksl_ctx_set_option(sc, KSL_OPT_SNI_PAUSE, 1);
    /* override: the default identity (other CA) would fail; the selector swaps in the trusted one */
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    sni_arg a = {proxy, 0, 0, {0}};
    CHECK(tcp_pump(c, s, on_sni, &a) == KSL_OK && a.saw_sni && !strcmp(a.sni, "server.test"),
          "selector saw the SNI and its override identity was used");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* unrecognized_name (112) */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    sni_arg b = {NULL, 112, 0, {0}};
    int r = tcp_pump(c, s, on_sni, &b);
    int alert = 0;
    last_code(c, &alert);
    CHECK(r == KSL_ERROR && alert == (112 | 0x100), "client receives alert unrecognized_name(112)");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* no SNI: default identity is used (here it is the untrusted one, so the client rejects it with unknown_ca) */
    c = tcp_client(cc, NULL);
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    sni_arg d = {NULL, 0, 0, {0}};
    r = tcp_pump(c, s, on_sni, &d);
    last_code(c, &alert);
    CHECK(!d.saw_sni && r == KSL_ERROR && alert == 48,
          "without SNI the default identity is offered (client: unknown_ca)");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* missing_extension (RFC 9846 section 9.2), sent once TLS 1.3 is chosen: before that OpenSSL would map it to handshake_failure */
    c = tcp_client(cc, NULL);
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    sni_arg e = {NULL, 109, 0, {0}};
    r = tcp_pump(c, s, on_sni, &e);
    last_code(c, &alert);
    CHECK(r == KSL_ERROR && alert == (109 | 0x100), "client receives alert missing_extension(109)");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    ksl_ctx_free(proxy);
    END();
}

static void test_no_early_data_over_tcp(void) {
    SECTION("tcp_never_accepts_or_offers_early_data");
    /* openssl/openssl#33836: a TLS 1.3 server that accepted early data keeps reading under the early-data record layer with
       plaintext alerts allowed (statem_srvr.c, set_plain_alerts after its Finished), so an on-path attacker can inject an
       unauthenticated alert for the whole early-data stage. ksl uses 0-RTT on QUIC only (no TLS records there): a TCP session
       takes the context's max_early_data, which ksl never sets (0), and nothing calls SSL_read_early_data, so OpenSSL's
       final_early_data rejects every early_data offer and the window never opens. This holds the first condition, also on a
       context with KSL_OPT_EARLY_DATA on (the QUIC knob) and through an SNI override, and checks that the server's tickets offer
       no early data either. */
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 7 + 3);
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server"), *paused = server_ctx("server"),
            *ov = server_ctx("server");
    CHECK(ksl_ctx_set_option(sc, KSL_OPT_EARLY_DATA, 1) == KSL_OK &&
              ksl_ctx_set_option(paused, KSL_OPT_EARLY_DATA, 1) == KSL_OK &&
              ksl_ctx_set_option(ov, KSL_OPT_EARLY_DATA, 1) == KSL_OK,
          "early data on in the server contexts (the QUIC option)");
    ksl_ctx_set_option(paused, KSL_OPT_SNI_PAUSE, 1);
    ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, 1);
    ksl_ctx_set_ticket_keys(sc, keys, 1);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(SSL_get_max_early_data(s->ssl) == 0, "a TCP server session accepts no early data");
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake");
    uint8_t buf[16];
    size_t n;
    ksl_tcp_read(c, buf, sizeof buf, &n); /* consume the NewSessionTicket */
    SSL_SESSION *sess = SSL_get_session(c->ssl);
    CHECK(sess && SSL_SESSION_get_max_early_data(sess) == 0, "its ticket offers the client no early data");
    CHECK(SSL_get_early_data_status(s->ssl) != SSL_EARLY_DATA_ACCEPTED, "no early data accepted");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* an SNI override copies its settings onto the session (ksl_ctx_apply_to_ssl): the TCP branch keeps 0 as well */
    sni_arg a = {ov, 0, 0, {0}};
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(paused, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, on_sni, &a) == KSL_OK && a.saw_sni, "handshake through an SNI override");
    CHECK(SSL_get_max_early_data(s->ssl) == 0, "a TCP session under an override with early data on accepts none");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    ksl_ctx_free(paused);
    ksl_ctx_free(ov);
    END();
}

static void test_sni_override_alpn(void) {
    SECTION("tcp_sni_override_leaves_base_ctx_alpn");
    /* the override's ALPN list must not be written into the frozen base context other connections share */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server-other-ca"),
            *proxy = server_ctx("server");
    static const uint8_t two[] = {2, 'h', '3', 2, 'x', '1'};
    ksl_ctx_set_alpn(proxy, two, sizeof two);
    ksl_ctx_set_option(sc, KSL_OPT_SNI_PAUSE, 1);
    ksl_ctx_freeze(sc);
    ksl_ctx_freeze(proxy);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    sni_arg a = {proxy, 0, 0, {0}};
    CHECK(tcp_pump(c, s, on_sni, &a) == KSL_OK, "handshake with the override identity");
    uint8_t alpn[16];
    size_t n;
    CHECK(ksl_ssl_get(c, KSL_GET_ALPN, alpn, sizeof alpn, &n) == KSL_OK && n == 2 && !memcmp(alpn, "h3", 2),
          "h3 selected from the override's list");
    CHECK(sc->alpn_len == sizeof ALPN_H3 && !memcmp(sc->alpn, ALPN_H3, sizeof ALPN_H3),
          "the base context's ALPN list is unchanged");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* negative: an override must be a server context. A client context's settings (its verify mode among them: a client one under
       KSL_VERIFY_NONE accepts every chain) would otherwise judge the server's client certificates */
    ksl_ctx *client_role = client_ctx(NULL, KSL_VERIFY_NONE);
    ksl_ctx_freeze(client_role);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    int rc = KSL_OK;
    for (int i = 0; i < 10 && (rc = ksl_drive(s)) != KSL_WANT_SNI; i++) {
        ksl_drive(c);
        shuttle(c, s);
    }
    CHECK(rc == KSL_WANT_SNI && ksl_ssl_sni_resume(s, client_role, 0) == KSL_ERROR &&
              last_code(s, NULL) == KSL_E_BAD_ARG,
          "negative: a client-role context is refused as an SNI override");
    CHECK(ksl_ssl_sni_resume(s, proxy, 0) == KSL_OK && tcp_pump(c, s, NULL, NULL) == KSL_OK,
          "control: a server override still works after the refusal");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(client_role);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    ksl_ctx_free(proxy);
    END();
}

/* KSL_OPT_ALPN_POLICY over TCP: the handshake with a client offering [offer] (NULL: no ALPN), the server context's [policy]; the alert
   the server sent (0 when the handshake completed). With [hrr], the server takes only P-384, so the client's second ClientHello comes
   after a HelloRetryRequest, and [drop] removes the client's ALPN from that second one (RFC 9846 section 4.2.2 forbids it). */
static void client_hello_count_cb(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl,
                                  void *arg);
static int alpn_dropped;
static void drop_alpn_after_first_hello(int write_p, int version, int content_type, const void *buf, size_t len,
                                        SSL *ssl, void *arg) {
    (void)version;
    (void)arg;
    const uint8_t *m = buf;
    if (write_p && content_type == SSL3_RT_HANDSHAKE && len >= 4 && m[0] == SSL3_MT_CLIENT_HELLO && !alpn_dropped) {
        alpn_dropped = 1;
        SSL_set_alpn_protos(ssl, NULL, 0); /* the second ClientHello carries no ALPN */
    }
}
/* override_policy < 0: no SNI pause; else the server pauses and resumes with an override context of that policy (the base one is
   [policy]); with [hrr] both take only P-384 */
static int alpn_policy_alert_with(const uint8_t *offer, size_t offer_len, int policy, int override_policy, int hrr,
                                  int drop) {
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server"), *oc = NULL;
    static const uint8_t x1[] = {2, 'x', '1'};
    ksl_ctx_set_alpn(sc, x1, sizeof x1);
    if (offer)
        ksl_ctx_set_alpn(cc, offer, offer_len);
    else
        SSL_CTX_set_alpn_protos(cc->ctx, NULL, 0);
    if (policy)
        ksl_ctx_set_option(sc, KSL_OPT_ALPN_POLICY, policy);
    if (hrr)
        ksl_ctx_set_groups(sc, "secp384r1");
    if (override_policy >= 0) {
        oc = server_ctx("server");
        ksl_ctx_set_alpn(oc, x1, sizeof x1);
        if (override_policy)
            ksl_ctx_set_option(oc, KSL_OPT_ALPN_POLICY, override_policy);
        if (hrr) {
            ksl_ctx_set_groups(
                oc, "secp384r1"); /* what ksl_ctx_apply_to_ssl gives the session once the override is applied */
        }
        ksl_ctx_set_option(sc, KSL_OPT_SNI_PAUSE, 1);
        ksl_ctx_freeze(oc);
    }
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    alpn_dropped = 0;
    int hellos = 0;
    if (drop)
        ksl_ssl_msg_observer_for_test(c, drop_alpn_after_first_hello, NULL);
    ksl_ssl_msg_observer_for_test(s, client_hello_count_cb, &hellos);
    sni_arg a = {oc, 0, 0, {0}};
    int rc = tcp_pump(c, s, oc ? on_sni : NULL, &a), sent = 0;
    if (rc != KSL_OK)
        last_code(s, &sent);
    if (hrr && hellos != 2)
        sent = -1; /* no HelloRetryRequest: the case was not run */
    if (oc && !a.saw_sni)
        sent = -2; /* the override was never applied */
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    if (oc)
        ksl_ctx_free(oc);
    return sent < 0 ? sent : rc == KSL_OK ? 0 : sent;
}
static int alpn_policy_alert(const uint8_t *offer, size_t offer_len, int policy, int hrr, int drop) {
    return alpn_policy_alert_with(offer, offer_len, policy, -1, hrr, drop);
}
/* RFC 9846 section 4.2.2: the ClientHello after a HelloRetryRequest names the same server; the identity was chosen for the first name */
static void rename_after_first_hello(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl,
                                     void *arg) {
    (void)version;
    int *renamed = arg;
    const uint8_t *m = buf;
    if (write_p && content_type == SSL3_RT_HANDSHAKE && len >= 4 && m[0] == SSL3_MT_CLIENT_HELLO && !*renamed)
        *renamed = SSL_set_tlsext_host_name(ssl, "other.test") == 1;
}
static void test_second_hello_other_name(void) {
    for (int rename = 0; rename < 2; rename++) {
        SECTION(rename ? "negative_tcp_second_client_hello_with_another_name" : "tcp_second_client_hello_same_name");
        ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
        ksl_ctx_set_groups(sc, "secp384r1");
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        int hellos = 0, renamed = 0, alert = 0;
        if (rename)
            ksl_ssl_msg_observer_for_test(c, rename_after_first_hello, &renamed);
        ksl_ssl_msg_observer_for_test(s, client_hello_count_cb, &hellos);
        int rc = tcp_pump(c, s, NULL, NULL);
        if (rc != KSL_OK)
            last_code(s, &alert);
        CHECK(hellos == 2 && renamed == rename, "a HelloRetryRequest was sent");
        CHECK(rename ? rc != KSL_OK && alert == SSL_AD_ILLEGAL_PARAMETER : rc == KSL_OK,
              "refused only with another name");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_ctx_free(cc);
        ksl_ctx_free(sc);
        END();
    }
}
static void test_alpn_policy(void) {
    SECTION("tcp_alpn_policy");
    static const uint8_t x1[] = {2, 'x', '1'}, zz[] = {2, 'z', 'z'};
    CHECK(alpn_policy_alert(NULL, 0, KSL_ALPN_POLICY_REQUIRED, 0, 0) == SSL_AD_NO_APPLICATION_PROTOCOL,
          "negative: REQUIRED, a ClientHello without ALPN gets no_application_protocol");
    CHECK(alpn_policy_alert(x1, sizeof x1, KSL_ALPN_POLICY_REQUIRED, 0, 0) == 0,
          "REQUIRED, a client offering x1 completes");
    CHECK(alpn_policy_alert(zz, sizeof zz, KSL_ALPN_POLICY_REQUIRED, 0, 0) == SSL_AD_NO_APPLICATION_PROTOCOL,
          "REQUIRED, an offer without overlap: OpenSSL's no_application_protocol");
    CHECK(alpn_policy_alert(NULL, 0, KSL_ALPN_POLICY_OPEN, 0, 0) == 0,
          "control: OPEN, a client without ALPN completes");
    CHECK(alpn_policy_alert(x1, sizeof x1, KSL_ALPN_POLICY_REFUSE, 0, 0) == SSL_AD_NO_APPLICATION_PROTOCOL,
          "negative: REFUSE, even a client offering a served protocol gets no_application_protocol");
    CHECK(alpn_policy_alert(NULL, 0, KSL_ALPN_POLICY_REFUSE, 0, 0) == SSL_AD_NO_APPLICATION_PROTOCOL,
          "negative: REFUSE, a client without ALPN too");
    /* a client that offers ALPN in its first ClientHello and drops it from the second after a HelloRetryRequest: OpenSSL does not
       compare the two (OPEN completes without ALPN); the policy is applied to the second ClientHello as to any */
    CHECK(alpn_policy_alert(x1, sizeof x1, KSL_ALPN_POLICY_OPEN, 1, 1) == 0,
          "control: OPEN, ALPN dropped after a HelloRetryRequest completes (OpenSSL compares nothing)");
    CHECK(alpn_policy_alert(x1, sizeof x1, KSL_ALPN_POLICY_REQUIRED, 1, 1) == SSL_AD_NO_APPLICATION_PROTOCOL,
          "negative: REQUIRED, ALPN dropped after a HelloRetryRequest gets no_application_protocol");
    CHECK(alpn_policy_alert(x1, sizeof x1, KSL_ALPN_POLICY_REQUIRED, 1, 0) == 0,
          "control: REQUIRED, ALPN kept after a HelloRetryRequest completes");
    /* the SNI override's policy is the one in effect once it is applied, whatever the base context's, also for a second
       ClientHello after a HelloRetryRequest (the override takes only P-384 too) */
    CHECK(alpn_policy_alert_with(NULL, 0, KSL_ALPN_POLICY_OPEN, KSL_ALPN_POLICY_REQUIRED, 0, 0) ==
              SSL_AD_NO_APPLICATION_PROTOCOL,
          "negative: base OPEN, override REQUIRED: a client without ALPN gets no_application_protocol");
    CHECK(alpn_policy_alert_with(NULL, 0, KSL_ALPN_POLICY_REQUIRED, KSL_ALPN_POLICY_OPEN, 0, 0) == 0,
          "base REQUIRED, override OPEN: a client without ALPN completes");
    CHECK(alpn_policy_alert_with(x1, sizeof x1, KSL_ALPN_POLICY_OPEN, KSL_ALPN_POLICY_REFUSE, 0, 0) ==
              SSL_AD_NO_APPLICATION_PROTOCOL,
          "negative: base OPEN, override REFUSE: a client offering x1 gets no_application_protocol");
    CHECK(alpn_policy_alert_with(x1, sizeof x1, KSL_ALPN_POLICY_OPEN, KSL_ALPN_POLICY_REQUIRED, 1, 1) ==
              SSL_AD_NO_APPLICATION_PROTOCOL,
          "negative: override REQUIRED, ALPN dropped after a HelloRetryRequest gets no_application_protocol");
    CHECK(alpn_policy_alert_with(x1, sizeof x1, KSL_ALPN_POLICY_REQUIRED, KSL_ALPN_POLICY_OPEN, 1, 1) == 0,
          "control: base REQUIRED, override OPEN, ALPN dropped after a HelloRetryRequest completes");
    CHECK(alpn_policy_alert_with(x1, sizeof x1, KSL_ALPN_POLICY_OPEN, KSL_ALPN_POLICY_REQUIRED, 1, 0) == 0,
          "control: override REQUIRED, ALPN kept after a HelloRetryRequest completes");
    /* the last line: a handshake that completes without a protocol under a context that requires one fails (the policy is
       switched on after the ClientHello was checked, as a path past ksl_client_hello_cb would) */
    {
        ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
        SSL_CTX_set_alpn_protos(cc->ctx, NULL, 0);
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        ksl_drive(c);
        shuttle(c, s);
        int r = ksl_drive(s); /* the ClientHello passed, the server's flight is out */
        sc->alpn_policy = KSL_ALPN_POLICY_REQUIRED;
        CHECK(r == KSL_WANT_READ && tcp_pump(c, s, NULL, NULL) == KSL_ERROR && !s->done &&
                  last_message_has(s, "no application protocol negotiated where one is required"),
              "negative: completion without ALPN under a context that requires it fails");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_ctx_free(cc);
        ksl_ctx_free(sc);
    }
    {
        ksl_ctx *c = client_ctx(NULL, KSL_VERIFY_NONE);
        CHECK(ksl_ctx_set_option(c, KSL_OPT_ALPN_POLICY, KSL_ALPN_POLICY_REQUIRED) == KSL_ERROR,
              "negative: the ALPN policy is server-only");
        ksl_ctx *s = server_ctx("server");
        CHECK(ksl_ctx_set_option(s, KSL_OPT_ALPN_POLICY, 3) == KSL_ERROR, "negative: an unknown policy is refused");
        ksl_ctx_free(c);
        ksl_ctx_free(s);
    }
    END();
}
/* The client's first flight [in] (one record holding the ClientHello) with the data of its ALPN extension replaced by [ext] (the
   record, handshake, extensions and extension lengths adjusted); the new length, 0 without an ALPN extension */
static size_t with_alpn_ext(const uint8_t *in, size_t in_len, const uint8_t *ext, size_t ext_len, uint8_t *out,
                            size_t cap) {
#define U16AT(b, i) ((size_t)(b)[i] << 8 | (b)[(i) + 1])
    size_t o = 5 + 4 + 2 + 32;
    if (in_len < o + 1)
        return 0;
    o += 1 + in[o];
    o += 2 + U16AT(in, o);
    o += 1 + in[o];
    size_t exts = o, end = o + 2 + U16AT(in, o);
    for (o += 2; o + 4 <= end && end <= in_len;) {
        size_t t = U16AT(in, o), l = U16AT(in, o + 2);
        if (t == TLSEXT_TYPE_application_layer_protocol_negotiation) {
            size_t n = in_len - l + ext_len;
            if (n > cap)
                return 0;
            memcpy(out, in, o + 2);
            out[o + 2] = (uint8_t)(ext_len >> 8);
            out[o + 3] = (uint8_t)ext_len;
            memcpy(out + o + 4, ext, ext_len);
            memcpy(out + o + 4 + ext_len, in + o + 4 + l, in_len - (o + 4 + l));
            size_t rec = n - 5, hs = rec - 4, ex = U16AT(in, exts) - l + ext_len;
            out[3] = (uint8_t)(rec >> 8);
            out[4] = (uint8_t)rec;
            out[6] = (uint8_t)(hs >> 16);
            out[7] = (uint8_t)(hs >> 8);
            out[8] = (uint8_t)hs;
            out[exts] = (uint8_t)(ex >> 8);
            out[exts + 1] = (uint8_t)ex;
            return n;
        }
        o += 4 + l;
    }
    return 0;
#undef U16AT
}
/* RFC 7301 section 3.1: a present ALPN extension that is malformed (an empty list, an empty name, a length that does not add up) gets
   decode_error (50) before any SNI decision or ALPN policy could answer it with another alert, in both modes */
static void test_malformed_alpn_is_decode_error(void) {
    SECTION("negative_malformed_alpn_extension_is_decode_error");
    static const struct {
        const char *ext;
        size_t len;
        const char *what;
    } cases[] = {
        {"", 0, "an empty extension"},
        {"\x00", 1, "one byte"},
        {"\x00\x00", 2, "an empty list"},
        {"\x00\x01\x00", 3, "an empty name"},
        {"\x00\x05\x02x1", 5, "a list length past the end"},
        {"\x00\x03\x05x1", 5, "a name past the end"},
        {"\x00\x04\x02x1", 5, "a list length short of the end"},
        {"\xff\xff\xff\xff\xff", 5, "0xff bytes"},
        {"\x00\x03\x02x1", 5, "control: a well-formed list"},
    };
    static const uint8_t x1[] = {2, 'x', '1'};
    for (int policy = KSL_ALPN_POLICY_OPEN; policy <= KSL_ALPN_POLICY_REFUSE; policy++)
        for (size_t k = 0; k < sizeof cases / sizeof cases[0]; k++) {
            int control = k == sizeof cases / sizeof cases[0] - 1;
            ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
            ksl_ctx_set_alpn(cc, x1, sizeof x1);
            ksl_ctx_set_alpn(sc, x1, sizeof x1);
            if (policy)
                ksl_ctx_set_option(sc, KSL_OPT_ALPN_POLICY, policy);
            ksl_ctx_set_option(sc, KSL_OPT_SNI_PAUSE, 1);
            ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
            uint8_t flight[4096], patched[4096];
            size_t n = 0, m, used;
            ksl_drive(c);
            CHECK(ksl_tcp_drain(c, flight, sizeof flight, &n) == KSL_OK && n > 0, "the client's first flight");
            m = with_alpn_ext(flight, n, (const uint8_t *)cases[k].ext, cases[k].len, patched, sizeof patched);
            int fed = m && ksl_tcp_feed(s, patched, m, &used) == KSL_OK && used == m;
            int r = ksl_drive(s), sent = 0;
            last_code(s, &sent);
            char what[160];
            if (control)
                snprintf(what, sizeof what, "%s (policy %d) reaches the SNI pause", cases[k].what, policy);
            else
                snprintf(what, sizeof what, "negative: %s (policy %d) gets decode_error before the SNI pause",
                         cases[k].what, policy);
            CHECK(fed && (control ? r == KSL_WANT_SNI : r == KSL_ERROR && sent == SSL_AD_DECODE_ERROR), what);
            ksl_ssl_free(c);
            ksl_ssl_free(s);
            ksl_ctx_free(cc);
            ksl_ctx_free(sc);
        }
    END();
}

static ksl_session *client_session_after(ksl_ssl *c) {
    uint8_t buf[16];
    size_t n;
    ksl_tcp_read(c, buf, sizeof buf, &n);
    return ksl_ssl_get1_session(c);
} /* consumes a NewSessionTicket */
static void test_sni_override_settings_effective(void) {
    SECTION("tcp_sni_override_settings_effective");
    /* SSL_new copies per-connection settings out of the base SSL_CTX and SSL_set_SSL_CTX moves only the certificate and the
       session id context: every other setting of the override must be applied to the session too (review T1) */
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 3 + 1);
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    blob ch = chain_of(1, "client");
    size_t kl;
    uint8_t *k = key_of("client", &kl);
    CHECK(ksl_ctx_set_identity(cc, ch.buf, ch.len, k, kl) == KSL_OK, "client identity");
    free(ch.buf);
    free(k);
    ksl_ctx *base = server_ctx("server");
    ksl_ctx_set_ticket_keys(base, keys, 1);
    ksl_ctx_set_option(base, KSL_OPT_NUM_TICKETS, 1);
    ksl_ctx_set_option(base, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_session_context(base, (const uint8_t *)"base-ctx", 8);
    ksl_ctx_set_option(base, KSL_OPT_SNI_PAUSE, 1);
    ksl_ctx_freeze(base);
    /* the override as KslContext builds it for Pinned + clientAuth: NUM_TICKETS 0, tickets only after the pin verdict */
    ksl_ctx *ovr = server_ctx("server");
    ksl_ctx_set_ticket_keys(ovr, keys, 1);
    ksl_ctx_set_option(ovr, KSL_OPT_NUM_TICKETS, 0);
    blob r = chain_of(1, "test-ca");
    ksl_ctx_set_roots(ovr, r.buf, r.len);
    free(r.buf);
    ksl_ctx_set_option(ovr, KSL_OPT_CLIENT_CERT, KSL_CLIENT_CERT_REQUIRED);
    ksl_ctx_set_session_context(ovr, (const uint8_t *)"ovr-pinned", 10);
    CHECK(ksl_ctx_set_ciphers(ovr, "TLS_CHACHA20_POLY1305_SHA256", NULL) == KSL_OK, "override suites");
    SSL_CTX_set_options(ovr->ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_verify_depth(ovr->ctx, 7);
    ksl_ctx_freeze(ovr);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(base, KSL_MODE_TCP);
    sni_arg a = {ovr, 0, 0, {0}};
    CHECK(tcp_pump(c, s, on_sni, &a) == KSL_OK, "handshake under the override, client certificate verified by the CA");
    CHECK(SSL_get_num_tickets(s->ssl) == 0, "the override's ticket count (0) is in effect");
    CHECK(SSL_get_current_cipher(s->ssl) && SSL_CIPHER_get_id(SSL_get_current_cipher(s->ssl)) == 0x03001303,
          "the override's TLS 1.3 suites are in effect");
    CHECK((SSL_get_options(s->ssl) & SSL_OP_CIPHER_SERVER_PREFERENCE) != 0, "the override's options are in effect");
    CHECK(SSL_get_verify_depth(s->ssl) == 7, "the override's verify parameters are in effect");
    CHECK(SSL_get_min_proto_version(s->ssl) == TLS1_3_VERSION, "the override's minimum version is in effect");
    ksl_session *sess = client_session_after(c);
    CHECK(sess == NULL, "negative: no ticket before the pin verdict");
    ksl_session_free(sess);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* a TLS 1.2-only client: the base context allows 1.2, the override does not */
    ksl_ctx *cc12 = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    ksl_ctx_set_option(cc12, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc12, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ch = chain_of(1, "client");
    k = key_of("client", &kl);
    ksl_ctx_set_identity(cc12, ch.buf, ch.len, k, kl);
    free(ch.buf);
    free(k);
    c = tcp_client(cc12, "server.test");
    s = ksl_ssl_new(base, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, on_sni, &a) == KSL_ERROR, "negative: the override's TLS 1.3 floor refuses a TLS 1.2 client");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc12);
    /* a ticket for the override's session context issued without a verdict (here by an ungated context sharing keys and
       context) is never resumed under the gated override: only explicit, post-verdict tickets are */
    ksl_ctx *ungated = server_ctx("server");
    ksl_ctx_set_ticket_keys(ungated, keys, 1);
    ksl_ctx_set_option(ungated, KSL_OPT_NUM_TICKETS, 1);
    blob r2 = chain_of(1, "test-ca");
    ksl_ctx_set_roots(ungated, r2.buf, r2.len);
    free(r2.buf);
    ksl_ctx_set_option(ungated, KSL_OPT_CLIENT_CERT, KSL_CLIENT_CERT_REQUIRED);
    ksl_ctx_set_session_context(ungated, (const uint8_t *)"ovr-pinned", 10);
    ksl_ctx_freeze(ungated);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(ungated, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake with the ungated context");
    sess = client_session_after(c);
    CHECK(sess != NULL, "control: the ungated context issued a ticket");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    uint8_t reused = 9;
    size_t n;
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(base, KSL_MODE_TCP);
    ksl_ssl_set_session(c, sess);
    CHECK(tcp_pump(c, s, on_sni, &a) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 0,
          "negative: a ticket issued before any verdict does not resume under the gated override");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_session_free(sess);
    /* control: the explicit ticket (the pin verdict passed) resumes */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(base, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, on_sni, &a) == KSL_OK && ksl_ssl_new_session_ticket(s) == KSL_OK,
          "explicit ticket after the verdict");
    ksl_drive(s);
    shuttle(s, c);
    sess = client_session_after(c);
    CHECK(sess != NULL, "the explicit ticket arrived");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(base, KSL_MODE_TCP);
    ksl_ssl_set_session(c, sess);
    CHECK(tcp_pump(c, s, on_sni, &a) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 1,
          "control: the post-verdict ticket resumes");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_session_free(sess);
    ksl_ctx_free(cc);
    ksl_ctx_free(base);
    ksl_ctx_free(ovr);
    ksl_ctx_free(ungated);
    END();
}

static void test_no_tls12_ticket_without_num_tickets(void) {
    SECTION("tcp_tls12_no_ticket_when_num_tickets_zero");
    /* KSL_OPT_NUM_TICKETS 0 means tickets only through ksl_ssl_new_session_ticket (after the pin verdict); TLS 1.2 issues its
       ticket inside the handshake, before any verdict, so it must not issue one at all */
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 7 + 3);
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ctx *with = server_ctx("server"), *without = server_ctx("server");
    for (int k = 0; k < 2; k++) {
        ksl_ctx *sc = k ? without : with;
        ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
        ksl_ctx_set_ticket_keys(sc, keys, 1);
        ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, k ? 0 : 1);
    }
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(with, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake, tickets on");
    ksl_session *sess = ksl_ssl_get1_session(c);
    CHECK(sess != NULL, "control: a TLS 1.2 ticket with KSL_OPT_NUM_TICKETS 1");
    ksl_session_free(sess);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(without, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake, KSL_OPT_NUM_TICKETS 0");
    sess = ksl_ssl_get1_session(c);
    CHECK(sess == NULL, "negative: no resumable TLS 1.2 session before the verdict");
    ksl_session_free(sess);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(with);
    ksl_ctx_free(without);
    END();
}

static void test_session_context(void) {
    SECTION("tcp_session_context_binds_tickets");
    /* a ticket resumes only under the session context that issued it, even with shared ticket keys */
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 5 + 9);
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *a = server_ctx("server"), *a2 = server_ctx("server"),
            *b = server_ctx("server");
    ksl_ctx *srv[3] = {a, a2, b};
    const char *ids[3] = {"config-a", "config-a", "config-b"};
    for (int k = 0; k < 3; k++) {
        ksl_ctx_set_ticket_keys(srv[k], keys, 1);
        ksl_ctx_set_option(srv[k], KSL_OPT_NUM_TICKETS, 1);
        CHECK(ksl_ctx_set_session_context(srv[k], (const uint8_t *)ids[k], 8) == KSL_OK, "session context set");
    }
    uint8_t big[33] = {0};
    CHECK(ksl_ctx_set_session_context(b, big, 33) == KSL_ERROR, "negative: more than 32 bytes rejected");
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(a, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "first handshake under config-a");
    ksl_session *sess = ksl_ssl_get1_session(c);
    CHECK(sess != NULL, "ticket");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    uint8_t reused = 9;
    size_t n;
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(a2, KSL_MODE_TCP);
    ksl_ssl_set_session(c, sess);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 1,
          "same context: resumed");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(b, KSL_MODE_TCP);
    ksl_ssl_set_session(c, sess);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 0,
          "negative: another context runs a full handshake");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_session_free(sess);
    ksl_ctx_free(cc);
    ksl_ctx_free(a);
    ksl_ctx_free(a2);
    ksl_ctx_free(b);
    END();
}

/* Two virtual hosts behind one TCP server, as an SNI selector builds them: the same trust (so the same session context) and
   the same ticket keys (the process-wide generated ones). RFC 6066 section 3: a server "MUST NOT accept the request to resume
   the session if the server_name extension contains a different name. Instead, it proceeds with a full handshake to establish
   a new session"; RFC 9846 sections 4.3.11 and 4.7.1 leave the ticket's binding to the server, which must ensure a compatible PSK. */
typedef struct {
    ksl_ctx *a, *b;
} vhosts;
static int on_vhost(ksl_ssl *s, int rc, void *arg) {
    vhosts *v = arg;
    if (rc != KSL_WANT_SNI)
        return 1;
    ksl_client_hello ch;
    ksl_ctx *pick = NULL;
    if (ksl_ssl_client_hello(s, &ch) == KSL_OK && ch.sni) {
        if (ch.sni_len == 11 && !memcmp(ch.sni, "a.wild.test", 11))
            pick = v->a;
        else if (ch.sni_len == 11 && !memcmp(ch.sni, "SERVER.TEST", 11))
            pick = v->b; /* host names compare case-insensitively */
        else if (ch.sni_len >= 11 && ch.sni_len <= 13 && !memcmp(ch.sni, "server.test..", ch.sni_len))
            pick = v->b;
    }
    return ksl_ssl_sni_resume(s, pick, pick ? 0 : 112) == KSL_OK;
}
static int leaf_is(ksl_ssl *c, const char *name) {
    char path[256];
    snprintf(path, sizeof path, TESTDATA "%s.der", name);
    size_t l;
    uint8_t *want = read_file(path, &l);
    uint8_t got[4096];
    size_t n = 0;
    int ok = ksl_ssl_get_peer_chain(c, KSL_CHAIN_PRESENTED, 0, got, sizeof got, &n) == KSL_OK && n == l &&
             !memcmp(got, want, l);
    free(want);
    return ok;
}
static void test_ticket_bound_to_server_name(void) {
    SECTION("tcp_ticket_bound_to_server_name");
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 11 + 5);
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *base = server_ctx("server-other-ca");
    ksl_ctx *a = server_ctx("server"),
            *b = server_ctx("server-other-key"); /* both valid for the client's reference name server.test */
    /* the two names are ones the certificates also name (a: *.wild.test, b: server.test): a client resumes only under an SNI the
       session's certificate is valid for (RFC 9846 section 4.7.1, ksl_ssl_set_session) */
    ksl_ctx *srv[3] = {base, a, b};
    for (int k = 0; k < 3; k++) {
        ksl_ctx_set_ticket_keys(srv[k], keys, 1);
        ksl_ctx_set_option(srv[k], KSL_OPT_NUM_TICKETS, 1);
    }
    ksl_ctx_set_option(base, KSL_OPT_SNI_PAUSE, 1);
    for (int k = 0; k < 3; k++)
        ksl_ctx_freeze(srv[k]);
    vhosts v = {a, b};
    uint8_t reused = 9;
    size_t n;
    ksl_ssl *c = tcp_client(cc, "a.wild.test"), *s = ksl_ssl_new(base, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, on_vhost, &v) == KSL_OK && leaf_is(c, "server"), "full handshake with a.wild.test");
    ksl_session *sess = client_session_after(c);
    CHECK(sess != NULL, "a.wild.test issued a ticket");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* the ticket of a.wild.test offered with the server name server.test (b): ksl's client refuses that (RFC 9846 section 4.7.1), another client
       may do it, so the session goes in through OpenSSL directly */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(base, KSL_MODE_TCP);
    CHECK(ksl_ssl_set_session(c, sess) == KSL_ERROR,
          "ksl's client does not offer a.wild.test's ticket to server.test (b)");
    SSL_set_session(ksl_ssl_raw_for_test(c), (SSL_SESSION *)sess);
    CHECK(tcp_pump(c, s, on_vhost, &v) == KSL_OK, "handshake with server.test (b)");
    CHECK(ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK && reused == 0,
          "negative: a.wild.test's ticket does not resume under server.test (b) (RFC 6066 section 3)");
    CHECK(ksl_ssl_get(c, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK && reused == 0,
          "negative: the client sees a full handshake");
    CHECK(leaf_is(c, "server-other-key"), "server.test (b)'s certificate is presented");
    ksl_session *sess_b = client_session_after(c);
    CHECK(sess_b != NULL, "the full handshake issued server.test (b) its own ticket");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* controls: each ticket resumes under its own name (case-insensitively) */
    c = tcp_client(cc, "a.wild.test");
    s = ksl_ssl_new(base, KSL_MODE_TCP);
    ksl_ssl_set_session(c, sess);
    CHECK(tcp_pump(c, s, on_vhost, &v) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 1,
          "control: a.wild.test's ticket resumes under a.wild.test");
    ksl_session *renewed = client_session_after(c);
    CHECK(renewed != NULL, "the resumption renewed the ticket");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "a.wild.test");
    s = ksl_ssl_new(base, KSL_MODE_TCP);
    ksl_ssl_set_session(c, renewed);
    CHECK(tcp_pump(c, s, on_vhost, &v) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 1,
          "control: the renewed ticket keeps the name and resumes");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "SERVER.TEST");
    s = ksl_ssl_new(base, KSL_MODE_TCP);
    ksl_ssl_set_session(c, sess_b);
    CHECK(tcp_pump(c, s, on_vhost, &v) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 1,
          "control: server.test (b)'s ticket resumes under SERVER.TEST");
    ksl_session *dotted = client_session_after(c);
    CHECK(dotted != NULL, "the resumption renewed server.test (b)'s ticket");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* one final dot names the same host (the selector is asked for the same name); a second one does not. The tickets go in
       through OpenSSL directly: ksl's client normalizes no name here */
    c = tcp_client(cc, "server.test.");
    s = ksl_ssl_new(base, KSL_MODE_TCP);
    SSL_set_session(ksl_ssl_raw_for_test(c), (SSL_SESSION *)dotted);
    CHECK(tcp_pump(c, s, on_vhost, &v) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 1,
          "control: server.test (b)'s ticket resumes under server.test.");
    ksl_session_free(dotted);
    dotted = client_session_after(c);
    CHECK(dotted != NULL, "the resumption renewed the ticket again");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "server.test..");
    s = ksl_ssl_new(base, KSL_MODE_TCP);
    SSL_set_session(ksl_ssl_raw_for_test(c), (SSL_SESSION *)dotted);
    CHECK(tcp_pump(c, s, on_vhost, &v) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 0,
          "negative: server.test (b)'s ticket does not resume under a name with two final dots");
    ksl_session_free(dotted);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* no server name at all is a different name too */
    c = tcp_client(cc, NULL);
    s = ksl_ssl_new(a, KSL_MODE_TCP);
    CHECK(ksl_ssl_set_session(c, sess) == KSL_ERROR, "ksl's client does not offer a.wild.test's ticket without SNI");
    SSL_set_session(ksl_ssl_raw_for_test(c), (SSL_SESSION *)sess);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 0,
          "negative: a.wild.test's ticket does not resume without SNI");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_session_free(sess);
    ksl_session_free(sess_b);
    ksl_session_free(renewed);
    for (int k = 0; k < 3; k++)
        ksl_ctx_free(srv[k]);
    ksl_ctx_free(cc);
    END();
}

static void test_keyless_server_no_tickets(void) {
    SECTION("tcp_server_without_ticket_keys_issues_and_accepts_none");
    /* RFC 9846 section 4.7.1: a server may send no ticket. A context without ticket keys must not fall back to OpenSSL's own random
       keys for its SSL_CTX: it issues no ticket and resumes none */
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 17 + 2);
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *keyless = server_ctx("server"),
            *keyed = server_ctx("server");
    ksl_ctx_set_option(keyless, KSL_OPT_NUM_TICKETS, 1);
    ksl_ctx_set_option(keyed, KSL_OPT_NUM_TICKETS, 1);
    ksl_ctx_set_ticket_keys(keyed, keys, 1);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(keyless, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake with the keyless context");
    ksl_session *sess = client_session_after(c);
    CHECK(sess == NULL, "negative: no ticket without ticket keys");
    ksl_session_free(sess);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(keyless, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && ksl_ssl_new_session_ticket(s) == KSL_OK,
          "an explicit ticket request without keys");
    ksl_drive(s);
    shuttle(s, c);
    sess = client_session_after(c);
    CHECK(sess == NULL, "negative: still no ticket");
    ksl_session_free(sess);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(keyed, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake with the keyed context");
    sess = client_session_after(c);
    CHECK(sess != NULL, "control: the keyed context issues a ticket");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    uint8_t reused = 9;
    size_t n;
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(keyless, KSL_MODE_TCP);
    ksl_ssl_set_session(c, sess);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 0,
          "negative: the keyless context resumes no ticket");
    ksl_session *after = client_session_after(c);
    CHECK(after == NULL, "negative: nor renews it");
    ksl_session_free(after);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_session_free(sess);
    /* a keyed SNI override under a keyless base: its keys are the ones in use (OpenSSL takes the callback from the base context) */
    ksl_ctx *base = server_ctx("server-other-ca");
    ksl_ctx_set_option(base, KSL_OPT_SNI_PAUSE, 1);
    ksl_ctx_freeze(base);
    ksl_ctx_freeze(keyed);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(base, KSL_MODE_TCP);
    sni_arg a = {keyed, 0, 0, {0}};
    CHECK(tcp_pump(c, s, on_sni, &a) == KSL_OK, "handshake under the keyed override");
    sess = client_session_after(c);
    CHECK(sess != NULL, "the override issued a ticket");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(keyed, KSL_MODE_TCP);
    ksl_ssl_set_session(c, sess);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 1,
          "the override's ticket is sealed with the override's keys");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_session_free(sess);
    ksl_ctx_free(cc);
    ksl_ctx_free(keyless);
    ksl_ctx_free(keyed);
    ksl_ctx_free(base);
    END();
}

/* What the client saw of one extension in the server's hello messages (ServerHello; in TLS 1.3 EncryptedExtensions), from a
   message callback on the client: -1 none, else the length of the extension's data. */
typedef struct {
    unsigned type;
    int in_server_hello, in_encrypted_extensions;
} ext_seen;
static int find_ext(const uint8_t *p, size_t len, unsigned type) { /* p: the extensions block with its 2-byte length */
    if (len < 2)
        return -1;
    size_t total = ((size_t)p[0] << 8) | p[1], off = 2;
    if (total + 2 > len)
        return -1;
    while (off + 4 <= total + 2) {
        unsigned t = ((unsigned)p[off] << 8) | p[off + 1];
        size_t l = ((size_t)p[off + 2] << 8) | p[off + 3];
        if (off + 4 + l > total + 2)
            return -1;
        if (t == type)
            return (int)l;
        off += 4 + l;
    }
    return -1;
}
static void server_ext_cb(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl,
                          void *arg) {
    (void)version;
    (void)ssl;
    ext_seen *e = arg;
    const uint8_t *m = buf;
    if (write_p || content_type != SSL3_RT_HANDSHAKE || len < 4)
        return;
    if (m[0] == SSL3_MT_SERVER_HELLO && len >= 4 + 2 + 32 + 1) {
        size_t off = 4 + 2 + 32;
        off += 1 + m[off];
        off += 2 + 1; /* session id, cipher suite, compression */
        if (off <= len)
            e->in_server_hello = find_ext(m + off, len - off, e->type);
    } else if (m[0] == SSL3_MT_ENCRYPTED_EXTENSIONS)
        e->in_encrypted_extensions = find_ext(m + 4, len - 4, e->type);
}
static void watch_server_ext(ksl_ssl *c, ext_seen *e, unsigned type) {
    e->type = type;
    e->in_server_hello = e->in_encrypted_extensions = -1;
    ksl_ssl_msg_observer_for_test(c, server_ext_cb,
                                  e); /* next to ksl's own message callback (a client's ServerHello check) */
}

static void test_server_acknowledges_server_name(void) {
    SECTION("tcp_server_acknowledges_server_name");
    /* RFC 6066 section 3: a server that used the server_name extension "SHALL include an extension of type 'server_name' in the
       (extended) server hello. The 'extension_data' field of this extension SHALL be empty"; in TLS 1.3 it travels in
       EncryptedExtensions (RFC 9846 section 4.3). "When resuming a session, the server MUST NOT include a server_name extension in
       the server hello" (TLS 1.2; TLS 1.3 negotiates the name in every handshake). */
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 11 + 5);
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ext_seen e;
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, 1);
    ksl_ctx_set_ticket_keys(sc, keys, 1);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    watch_server_ext(c, &e, TLSEXT_TYPE_server_name);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake with SNI");
    CHECK(e.in_encrypted_extensions == 0 && e.in_server_hello == -1,
          "TLS 1.3: an empty server_name in EncryptedExtensions");
    ksl_session *sess = client_session_after(c);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    watch_server_ext(c, &e, TLSEXT_TYPE_server_name);
    ksl_ssl_set_session(c, sess);
    uint8_t reused = 0;
    size_t n;
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && ksl_ssl_get(c, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 1,
          "TLS 1.3 resumption");
    CHECK(e.in_encrypted_extensions == 0, "TLS 1.3 resumption: server_name acknowledged again");
    ksl_session_free(sess);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, NULL);
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    watch_server_ext(c, &e, TLSEXT_TYPE_server_name);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake without SNI");
    CHECK(e.in_encrypted_extensions == -1 && e.in_server_hello == -1,
          "negative: no server_name answers a ClientHello without one");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* TLS 1.2: in the ServerHello, and not on a resumption */
    ksl_ctx *cc12 = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    ksl_ctx_set_option(cc12, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc12, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    c = tcp_client(cc12, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    watch_server_ext(c, &e, TLSEXT_TYPE_server_name);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake with SNI");
    CHECK(e.in_server_hello == 0, "TLS 1.2: an empty server_name in the ServerHello");
    sess = ksl_ssl_get1_session(c);
    CHECK(sess != NULL, "a TLS 1.2 ticket");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc12, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    watch_server_ext(c, &e, TLSEXT_TYPE_server_name);
    ksl_ssl_set_session(c, sess);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && ksl_ssl_get(c, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
              reused == 1,
          "TLS 1.2 resumption");
    CHECK(e.in_server_hello == -1, "negative: a resumed TLS 1.2 session gets no server_name");
    ksl_session_free(sess);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* an SNI override's context acknowledges too (OpenSSL reads the callback from the session's current context) */
    ksl_ctx *base = server_ctx("server-other-ca"), *proxy = server_ctx("server");
    ksl_ctx_set_option(base, KSL_OPT_SNI_PAUSE, 1);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(base, KSL_MODE_TCP);
    watch_server_ext(c, &e, TLSEXT_TYPE_server_name);
    sni_arg a = {proxy, 0, 0, {0}};
    CHECK(tcp_pump(c, s, on_sni, &a) == KSL_OK, "handshake under the SNI override");
    CHECK(e.in_encrypted_extensions == 0, "the override acknowledges server_name");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(cc12);
    ksl_ctx_free(sc);
    ksl_ctx_free(base);
    ksl_ctx_free(proxy);
    END();
}

/* What a session's peer saw of KeyUpdates: how many, how many with request_update = update_requested */
typedef struct {
    int updates, requested;
} key_updates;
static void key_update_kind_cb(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl,
                               void *arg) {
    (void)version;
    (void)ssl;
    const uint8_t *m = buf;
    key_updates *k = arg;
    if (!write_p && content_type == SSL3_RT_HANDSHAKE && len >= 5 && m[0] == SSL3_MT_KEY_UPDATE) {
        k->updates++;
        if (m[4] == SSL_KEY_UPDATE_REQUESTED)
            k->requested++;
    }
}
/* Counts the KeyUpdate messages a session received (message callback on the receiving side) */
static void key_update_cb(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl,
                          void *arg) {
    (void)version;
    (void)ssl;
    const uint8_t *m = buf;
    if (!write_p && content_type == SSL3_RT_HANDSHAKE && len >= 5 && m[0] == SSL3_MT_KEY_UPDATE) {
        int *n = arg;
        (*n)++;
    }
}
static int write_all(ksl_ssl *c, ksl_ssl *s, size_t total) { /* client -> server only, the server reads and discards */
    uint8_t chunk[16384] = {0}, buf[16384];
    size_t sent = 0, n, got = 0, r;
    for (int i = 0; i < 100000 && got < total; i++) {
        if (sent < total &&
            ksl_tcp_write(c, chunk, total - sent > sizeof chunk ? sizeof chunk : total - sent, &n) == KSL_OK)
            sent += n;
        shuttle(c, s);
        while (ksl_tcp_read(s, buf, sizeof buf, &r) == KSL_OK && r)
            got += r;
        shuttle(s, c);
    }
    return got == total;
}
/* Puts the session in init while its first application record is being written, so that the automatic KeyUpdate after the write is
   refused (SSL_R_STILL_IN_INIT). OpenSSL 3.5 leaves no session in init after a successful write, and SSL_key_update refuses during
   one (the record is pending): the state is forced with libssl's internal ossl_statem_set_in_init (a TLS SSL is its SSL_CONNECTION). */
void ossl_statem_set_in_init(void *connection, int init);
static void in_init_during_write_cb(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl,
                                    void *arg) {
    (void)version;
    int *done = arg;
    if (write_p && content_type == SSL3_RT_INNER_CONTENT_TYPE && len == 1 &&
        ((const uint8_t *)buf)[0] == SSL3_RT_APPLICATION_DATA && !*done) {
        *done = 1;
        ossl_statem_set_in_init(ssl, 1);
    }
}
static void test_key_update_before_record_limit(void) {
    SECTION("tcp_key_update_before_record_limit");
    /* RFC 9846 section 5.5: for AES-GCM up to 2^24.5 full-size records under a given set of keys; "Implementations MUST either close
       the connection or do a key update ... prior to reaching these limits"; OpenSSL sends KeyUpdate only on SSL_key_update. ksl
       sends one every 2^23 records it wrote under AES-GCM; here the bound is lowered to 4 records (test hook). */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    int updates = 0;
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    ksl_ssl_msg_observer_for_test(s, key_update_cb, &updates);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    CHECK(write_all(c, s, 1 << 20) && updates == 0, "control: 64 records under the default bound, no KeyUpdate");
    ksl_tcp_set_key_update_records_for_test(c, 4);
    CHECK(write_all(c, s, 16384 * 3) && updates == 0, "3 records: below the lowered bound");
    CHECK(write_all(c, s, 16384 * 2) && updates == 1, "a KeyUpdate once 4 records were written");
    CHECK(write_all(c, s, 16384 * 5) && updates == 2, "and again after 4 more, the stream intact");
    CHECK(echo_bytes(c, s, 100000), "both directions still work after the updates");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* a refused automatic KeyUpdate leaves no error behind the write that succeeded (nothing reads one then, but the session's last
       error must stay the last failure's) */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    int injected = 0;
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    ksl_ssl_msg_observer_for_test(c, in_init_during_write_cb, &injected);
    ksl_tcp_set_key_update_records_for_test(c, 1);
    uint8_t one = 1;
    size_t wn;
    CHECK(ksl_tcp_write(c, &one, 1, &wn) == KSL_OK && wn == 1 && injected,
          "a write whose automatic KeyUpdate is refused (the session is in init)");
    CHECK(last_code(c, NULL) == 0 && !last_message_has(c, "key update"),
          "negative: the successful write left no error behind");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* TLS 1.2 has no KeyUpdate: the writes go on (nothing is sent, nothing fails) */
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake");
    ksl_tcp_set_key_update_records_for_test(c, 4);
    CHECK(write_all(c, s, 16384 * 10), "TLS 1.2: the writes past the bound succeed");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

static int record_limit_near(ksl_ssl *s) {
    uint8_t is_near = 0xff; /* not "near": a macro of windows.h */
    size_t len = 0;
    return ksl_ssl_get(s, KSL_GET_RECORD_LIMIT_NEAR, &is_near, 1, &len) == KSL_OK && len == 1 ? is_near : -1;
}
static void test_record_limit_near(void) {
    SECTION("tcp_record_limit_near");
    /* RFC 9325 section 4.4: "When a sender is approaching CL": the session says so once 7/8 of the records are written and no
       KeyUpdate can replace the keys (TLS 1.2), so that its owner winds it down before ksl_tcp_write ends it at the limit. */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    for (int tls12 = 1; tls12 >= 0; tls12--) {
        ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, tls12 ? KSL_TLS1_2 : KSL_TLS1_3);
        ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, tls12 ? KSL_TLS1_2 : KSL_TLS1_3);
        for (int client = 1; client >= 0; client--) {
            ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
            ksl_ssl *w = client ? c : s, *peer = client ? s : c;
            CHECK(record_limit_near(w) == 0, "not before the handshake");
            CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && record_limit_near(w) == 0, "nor right after it");
            ksl_tcp_set_record_limit_for_test(w, 800);
            int first = -1, ok = 1;
            uint8_t b = 7, r[16];
            size_t n;
            for (int k = 0; k < 790 && ok; k++) {
                if (first < 0 && record_limit_near(w) == 1)
                    first = k;
                ok = ksl_tcp_write(w, &b, 1, &n) == KSL_OK && shuttle(w, peer) > 0 &&
                     ksl_tcp_read(peer, r, sizeof r, &n) == KSL_OK && n == 1;
            }
            CHECK(ok, "the records before the limit go out");
            if (tls12)
                CHECK(first >= 690 && first <= 700, "TLS 1.2: near from 7/8 of the limit on");
            else
                CHECK(first < 0, "TLS 1.3: a KeyUpdate starts the count over, so never");
            CHECK(record_limit_near(peer) == 0, "the other direction has keys and a count of its own");
            ksl_ssl_free(c);
            ksl_ssl_free(s);
        }
    }
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ctx_set_ciphers(cc, NULL, "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305");
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && write_all(c, s, 1 << 20) && record_limit_near(c) == 0,
          "ChaCha20-Poly1305 has no limit to come near");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

/* Counts the ClientHellos a server received (message callback) */
static void client_hello_count_cb(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl,
                                  void *arg) {
    (void)version;
    (void)ssl;
    const uint8_t *m = buf;
    if (!write_p && content_type == SSL3_RT_HANDSHAKE && len >= 4 && m[0] == SSL3_MT_CLIENT_HELLO) {
        int *n = arg;
        (*n)++;
    }
}
/* After one side aborted: what the other side reads, and the alert it got */
static int read_after_abort(ksl_ssl *peer, int *alert) {
    uint8_t buf[256];
    size_t n;
    int r = KSL_OK;
    for (int i = 0; i < 10 && r == KSL_OK; i++)
        r = ksl_tcp_read(peer, buf, sizeof buf, &n);
    last_code(peer, alert);
    return r;
}
static void test_abort_sends_an_alert(void) {
    SECTION("tcp_abort_sends_internal_error");
    /* RFC 9846 section 6.1: "Each party MUST send a 'close_notify' alert before closing its write side of the connection, unless it
       has already sent some error alert"; for a session whose application failed ksl_tcp_abort sends internal_error (80) where OpenSSL
       4.1 can: a TLS 1.3 server (a NewSessionTicket whose construction ksl fails) and a TLS 1.2 client (a renegotiation
       ClientHello whose construction ksl fails, so none is sent). The other two roles have no alert to send, and end with the
       close_notify ksl_tcp_shutdown still sends after the abort. */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    int alert = 0, hellos = 0;
    uint8_t out[512];
    size_t n;
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(ksl_tcp_abort(s) == KSL_ERROR, "negative: no abort before the handshake completed");
    ksl_ssl_free(s);
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && echo_bytes(c, s, 1000), "TLS 1.3 handshake and data");
    CHECK(ksl_tcp_abort(s) == KSL_OK, "a TLS 1.3 server aborts with an alert");
    CHECK(shuttle(s, c) > 0 && read_after_abort(c, &alert) == KSL_ERROR && alert == (SSL_AD_INTERNAL_ERROR | 0x100),
          "the client receives internal_error, not a clean end");
    CHECK(ksl_tcp_write(s, out, 1, &n) == KSL_ERROR && ksl_tcp_shutdown(s) == KSL_ERROR,
          "the aborted session takes no more data and sends no close_notify");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* TLS 1.3 client: OpenSSL has no way to send an alert there; the abort sends nothing, and close_notify can follow it */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    uint32_t code;
    CHECK(ksl_tcp_abort(c) == KSL_ERROR && (code = last_code(c, NULL)) == KSL_E_NOT_SUPPORTED,
          "a TLS 1.3 client: no alert (KSL_E_NOT_SUPPORTED)");
    CHECK(ksl_tcp_drain(c, out, sizeof out, &n) == KSL_OK && n == 0, "the abort alone sends nothing");
    CHECK(ksl_tcp_write(c, out, 1, &n) == KSL_ERROR && ksl_tcp_read(c, out, sizeof out, &n) == KSL_ERROR,
          "negative: the aborted session takes and gives no more data");
    CHECK(ksl_tcp_shutdown(c) == KSL_WANT_READ && last_code(c, NULL) == KSL_E_NOT_SUPPORTED,
          "close_notify is queued, and the session keeps the error that ended it");
    CHECK(shuttle(c, s) > 0 && ksl_tcp_read(s, out, sizeof out, &n) == KSL_EOF, "the server receives close_notify");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* TLS 1.2 */
    ksl_ctx *cc12 = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    ksl_ctx_set_option(cc12, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc12, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    c = tcp_client(cc12, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    ksl_ssl_msg_observer_for_test(s, client_hello_count_cb, &hellos);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && echo_bytes(c, s, 1000) && hellos == 1, "TLS 1.2 handshake and data");
    CHECK(ksl_tcp_abort(c) == KSL_OK, "a TLS 1.2 client aborts with an alert");
    CHECK(shuttle(c, s) > 0 && read_after_abort(s, &alert) == KSL_ERROR && alert == (SSL_AD_INTERNAL_ERROR | 0x100),
          "the server receives internal_error");
    CHECK(hellos == 1, "negative: no renegotiation ClientHello left the client");
    CHECK((SSL_get_options(ksl_ssl_raw_for_test(c)) & SSL_OP_NO_RENEGOTIATION) != 0,
          "renegotiation is refused again on the aborted session");
    /* the extension that fails the ClientHello is never sent; its type is from the Private Use range all the same (RFC 9846 section
       11: "Values with the first byte 255 (decimal) are reserved for Private Use") */
    int outside = 0, inside = 0;
    for (unsigned t = 0; t <= 0xffff; t++)
        if (SSL_CTX_has_client_custom_ext(cc12->ctx, t)) {
            if (t >> 8 == 0xff)
                inside++;
            else
                outside++;
        }
    CHECK(inside == 1 && outside == 0, "the client's custom extension type has the first byte 255");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc12, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake");
    CHECK(ksl_tcp_abort(s) == KSL_ERROR && last_code(s, NULL) == KSL_E_NOT_SUPPORTED,
          "a TLS 1.2 server: no alert (KSL_E_NOT_SUPPORTED)");
    CHECK(ksl_tcp_drain(s, out, sizeof out, &n) == KSL_OK && n == 0, "the abort alone sends nothing");
    CHECK(ksl_tcp_write(s, out, 1, &n) == KSL_ERROR && ksl_tcp_shutdown(s) == KSL_WANT_READ && shuttle(s, c) > 0 &&
              ksl_tcp_read(c, out, sizeof out, &n) == KSL_EOF,
          "no more data leaves the server, close_notify does");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(cc12);
    ksl_ctx_free(sc);
    END();
}

static void test_abort_with_a_chosen_alert(void) {
    SECTION("tcp_abort_with_sends_the_alert_asked_for");
    /* RFC 9846 section 6.2: "Whenever an implementation encounters a fatal error condition, it SHOULD send an appropriate fatal
       alert": a peer refused after its handshake completed (a pin, a reloaded client CA) gets the certificate's alert. The alert
       does not depend on what tickets the server issues: with keys, without any, after tickets already sent, and with
       KSL_OPT_NUM_TICKETS 0 before the verdict, as a server that pins its clients runs. */
    static const int alerts[] = {SSL_AD_BAD_CERTIFICATE, SSL_AD_UNKNOWN_CA, SSL_AD_HANDSHAKE_FAILURE,
                                 SSL_AD_INTERNAL_ERROR};
    uint8_t keys[80] = {5, [16] = 4, [32] = 1, [48] = 2, [64] = 3}, out[512];
    size_t n;
    int alert = 0;
    for (int kind = 0; kind < 3; kind++)
        for (size_t a = 0; a < sizeof alerts / sizeof *alerts; a++) {
            ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
            if (kind)
                ksl_ctx_set_ticket_keys(sc, keys, 1);
            ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, kind == 2 ? 2 : 0);
            ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
            CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && echo_bytes(c, s, 100), "TLS 1.3 handshake and data");
            CHECK(ksl_tcp_abort_with(s, alerts[a]) == KSL_OK, "the server aborts with the alert asked for");
            size_t sent = 0, k;
            uint8_t held[2048];
            while (ksl_tcp_drain(s, held + sent, sizeof held - sent, &k) == KSL_OK && k)
                sent += k;
            CHECK(sent > 0 && sent < 64, "one alert record leaves, no part of a ticket");
            size_t used;
            CHECK(ksl_tcp_feed(c, held, sent, &used) == KSL_OK && read_after_abort(c, &alert) == KSL_ERROR &&
                      alert == (alerts[a] | 0x100),
                  "the client receives it, not a clean end");
            CHECK(ksl_tcp_write(s, out, 1, &n) == KSL_ERROR && ksl_tcp_shutdown(s) == KSL_ERROR,
                  "the aborted session takes no more data and sends no close_notify");
            ksl_ssl_free(c);
            ksl_ssl_free(s);
            ksl_ctx_free(cc);
            ksl_ctx_free(sc);
        }
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake");
    CHECK(ksl_tcp_abort_with(c, SSL_AD_BAD_CERTIFICATE) == KSL_OK && shuttle(c, s) > 0 &&
              read_after_abort(s, &alert) == KSL_ERROR && alert == (SSL_AD_BAD_CERTIFICATE | 0x100),
          "a TLS 1.2 client sends it too");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    static const int refused[] = {SSL_AD_CLOSE_NOTIFY, SSL_AD_USER_CANCELLED, -1, 256};
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake");
    for (size_t i = 0; i < sizeof refused / sizeof *refused; i++)
        CHECK(ksl_tcp_abort_with(c, refused[i]) == KSL_ERROR && last_code(c, NULL) == KSL_E_BAD_ARG,
              "negative: a code that is no error alert is refused");
    CHECK(echo_bytes(c, s, 100), "and the session goes on");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}
/* Puts an extension of the type ksl_tcp_abort's callback is registered under into a client's ClientHello */
static int private_ext_add_cb(SSL *ssl, unsigned int type, unsigned int context, const unsigned char **out,
                              size_t *outlen, X509 *x, size_t chainidx, int *al, void *arg) {
    (void)ssl, (void)type, (void)context, (void)x, (void)chainidx, (void)al, (void)arg;
    *out = (const unsigned char *)"ab";
    *outlen = 2;
    return 1;
}
static void test_client_private_extension_is_ignored(void) {
    SECTION("tcp_client_private_use_extension_is_ignored");
    /* RFC 9846 section 4.2.2: "Servers MUST ignore unrecognized extensions", also one of the Private Use type ksl uses itself */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    CHECK(SSL_CTX_add_custom_ext(cc->ctx, 0xff5a, SSL_EXT_CLIENT_HELLO, private_ext_add_cb, NULL, NULL, NULL, NULL) ==
              1,
          "setup: the client sends the extension");
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && echo_bytes(c, s, 100), "the handshake completes");
    CHECK(ksl_tcp_abort_with(s, SSL_AD_BAD_CERTIFICATE) == KSL_OK, "and the server can still end with an alert");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

/* Moves from a to b as much ciphertext as b's end of the pair has room for (shuttle drops what does not fit) */
static size_t shuttle_room(ksl_ssl *a, ksl_ssl *b) {
    uint8_t buf[4096];
    size_t total = 0, n, used, room;
    while ((room = BIO_ctrl_get_write_guarantee(b->net)) > 0 &&
           ksl_tcp_drain(a, buf, room < sizeof buf ? room : sizeof buf, &n) == KSL_OK && n) {
        for (size_t off = 0; off < n; off += used)
            if (ksl_tcp_feed(b, buf + off, n - off, &used) != KSL_OK || !used)
                return total;
        total += n;
    }
    return total;
}
/* Reads at peer what the aborted session sent, moving it over as the reads make room: the bytes before the alert, then the alert */
static size_t read_all_after_abort_from(ksl_ssl *aborted, ksl_ssl *peer, int *alert, int *rc) {
    uint8_t buf[16384];
    size_t n, total = 0;
    int r = KSL_OK;
    for (int i = 0; i < 100 && r != KSL_ERROR && r != KSL_EOF; i++) {
        if (aborted)
            shuttle_room(aborted, peer);
        while ((r = ksl_tcp_read(peer, buf, sizeof buf, &n)) == KSL_OK && n)
            total += n;
    }
    *rc = r;
    last_code(peer, alert);
    return total;
}
static size_t read_all_after_abort(ksl_ssl *peer, int *alert, int *rc) {
    return read_all_after_abort_from(NULL, peer, alert, rc);
}
static void test_abort_after_pending_messages(void) {
    SECTION("tcp_abort_flushes_what_is_pending");
    /* ksl_tcp_abort on a TLS 1.3 server sends its internal_error also when the connection was busy: a KeyUpdate queued and not yet
       written (SSL_new_session_ticket starts nothing while it is), or a record write the transport had no room for (OpenSSL drops
       an alert behind a pending write). Both go out first, then the alert. */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    int alert = 0, rc;
    uint8_t b = 9, out[512];
    size_t n;
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    CHECK(ksl_ssl_key_update(s, 0) == KSL_OK, "a KeyUpdate is queued, nothing written after it");
    CHECK(ksl_tcp_abort(s) == KSL_OK, "the server still aborts with an alert");
    CHECK(shuttle(s, c) > 0 && read_all_after_abort(c, &alert, &rc) == 0 && rc == KSL_ERROR &&
              alert == (SSL_AD_INTERNAL_ERROR | 0x100),
          "the client receives the KeyUpdate, then internal_error");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* the automatic KeyUpdate (the record bound, lowered to 1 by the test hook) is queued after a write and goes out ahead of the next one */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    key_updates k = {0, 0};
    ksl_ssl_msg_observer_for_test(c, key_update_kind_cb, &k);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    ksl_tcp_set_key_update_records_for_test(s, 1);
    CHECK(ksl_tcp_write(s, &b, 1, &n) == KSL_OK && n == 1 && ksl_tcp_abort(s) == KSL_OK,
          "a write that queued the automatic KeyUpdate, then the abort");
    CHECK(shuttle(s, c) > 0 && read_all_after_abort(c, &alert, &rc) == 1 && alert == (SSL_AD_INTERNAL_ERROR | 0x100) &&
              k.updates == 1,
          "the client receives the byte, the KeyUpdate, then internal_error");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* a record the transport had no room for: the BIO pair holds one full record, the next stays pending in OpenSSL */
    static uint8_t big[16384];
    for (size_t i = 0; i < sizeof big; i++)
        big[i] = (uint8_t)(i * 3);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    CHECK(ksl_tcp_write(s, big, sizeof big, &n) == KSL_OK && n == sizeof big, "one record fills the pair");
    CHECK(ksl_tcp_write(s, big, sizeof big, &n) == KSL_WANT_WRITE && n == 0, "the next one is pending");
    CHECK(ksl_tcp_abort(s) == KSL_ERROR && last_code(s, NULL) == KSL_E_NOT_SUPPORTED && last_message_has(s, "pending"),
          "negative: no room for the pending record: no alert, and the error names the cause");
    CHECK(ksl_tcp_shutdown(s) == KSL_ERROR, "negative: nor close_notify, which would hide the record that is missing");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    CHECK(ksl_tcp_write(s, big, sizeof big, &n) == KSL_OK && ksl_tcp_write(s, big, sizeof big, &n) == KSL_WANT_WRITE,
          "a pending record");
    uint8_t held[17 * 1024];
    size_t held_n = 0, k2;
    while (held_n < sizeof held && ksl_tcp_drain(s, held + held_n, sizeof held - held_n, &k2) == KSL_OK && k2)
        held_n += k2; /* the transport took what the pair held */
    CHECK(held_n > 0 && ksl_tcp_abort(s) == KSL_OK, "the pending record goes out, then the alert");
    size_t used;
    for (size_t off = 0; off < held_n; off += used)
        if (ksl_tcp_feed(c, held + off, held_n - off, &used) != KSL_OK || !used)
            break;
    CHECK(read_all_after_abort_from(s, c, &alert, &rc) == 2 * sizeof big && rc == KSL_ERROR &&
              alert == (SSL_AD_INTERNAL_ERROR | 0x100),
          "the client receives both records, then internal_error");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* the bytes ksl keeps for a write that is not yet a record (review 2026-10-28 NIT-3): a KeyUpdate queued while the pair is full
       goes out first when the transport takes more, so the next write stays plaintext behind it; the abort sends the KeyUpdate,
       that write as a record, then the alert. This pins the behaviour the corrected comment describes; it passed before the
       NIT-3 change too (which changed the comment, the copy on a retry of another length and the malloc case, below). */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    key_updates ku = {0, 0};
    ksl_ssl_msg_observer_for_test(c, key_update_kind_cb, &ku);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    CHECK(ksl_tcp_write(s, big, sizeof big, &n) == KSL_OK && ksl_ssl_key_update(s, 0) == KSL_OK,
          "a record fills the pair, a KeyUpdate is queued");
    CHECK(ksl_tcp_write(s, big, sizeof big, &n) == KSL_WANT_WRITE && n == 0,
          "the next write waits behind the KeyUpdate");
    held_n = 0;
    while (held_n < sizeof held && ksl_tcp_drain(s, held + held_n, sizeof held - held_n, &k2) == KSL_OK && k2)
        held_n += k2;
    CHECK(held_n > 0 && ksl_tcp_abort(s) == KSL_OK, "the KeyUpdate and the write go out, then the alert");
    for (size_t off = 0; off < held_n; off += used)
        if (ksl_tcp_feed(c, held + off, held_n - off, &used) != KSL_OK || !used)
            break;
    CHECK(read_all_after_abort_from(s, c, &alert, &rc) == 2 * sizeof big && rc == KSL_ERROR &&
              alert == (SSL_AD_INTERNAL_ERROR | 0x100) && ku.updates == 1,
          "the client receives the record, the KeyUpdate, the write, then internal_error");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* a retry with a longer length replaces the copy: the abort completes what OpenSSL holds, and its alert follows */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    size_t accepted = 0;
    int w;
    while ((w = ksl_tcp_write(s, big, 100, &n)) == KSL_OK && accepted < (1u << 20))
        accepted += n; /* 100-byte records until the pair is full */
    CHECK(w == KSL_WANT_WRITE && accepted > 0 && s->pending_write_len == 100, "a 100-byte write is pending");
    CHECK(ksl_tcp_write(s, big, 200, &n) == KSL_WANT_WRITE && s->pending_write_len == 200,
          "its retry with 200 bytes, still no room, replaces the copy");
    held_n = 0;
    while (held_n < sizeof held && ksl_tcp_drain(s, held + held_n, sizeof held - held_n, &k2) == KSL_OK && k2)
        held_n += k2;
    CHECK(held_n > 0 && ksl_tcp_abort(s) == KSL_OK, "the pending write goes out, then the alert");
    for (size_t off = 0; off < held_n; off += used)
        if (ksl_tcp_feed(c, held + off, held_n - off, &used) != KSL_OK || !used)
            break;
    CHECK(read_all_after_abort_from(s, c, &alert, &rc) >= accepted + 100 && rc == KSL_ERROR &&
              alert == (SSL_AD_INTERNAL_ERROR | 0x100),
          "the client receives the writes, then internal_error");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* a pending write is retried from another buffer holding the same bytes (the JNI layer copies each call's bytes) */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    uint8_t *copy = malloc(sizeof big);
    memcpy(copy, big, sizeof big);
    CHECK(ksl_tcp_write(s, big, sizeof big, &n) == KSL_OK && ksl_tcp_write(s, big, sizeof big, &n) == KSL_WANT_WRITE,
          "a pending record");
    shuttle(s, c);
    CHECK(ksl_tcp_write(s, copy, sizeof big, &n) == KSL_OK && n == sizeof big, "its retry from a copy completes it");
    uint8_t got[16384];
    size_t total = 0, r;
    int same = 1;
    for (int i = 0; i < 10 && total < 2 * sizeof big; i++) {
        shuttle_room(s, c);
        while (ksl_tcp_read(c, got, sizeof got, &r) == KSL_OK && r) {
            for (size_t j = 0; j < r; j++)
                same = same && got[j] == big[(total + j) % sizeof big];
            total += r;
        }
    }
    CHECK(total == 2 * sizeof big && same, "the client reads both records intact");
    free(copy);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* a write longer than one record takes one record: what is left of it is never pending inside OpenSSL */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    uint8_t *large = calloc(1, 3 * sizeof big);
    CHECK(ksl_tcp_write(s, large, 3 * sizeof big, &n) == KSL_OK && n == sizeof big, "a 48 KiB write takes 16 KiB");
    free(large);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* TLS 1.2 client: a received record read in part (OpenSSL starts no renegotiation while received bytes are unprocessed),
       and two records of which the first was read: the abort still sends internal_error */
    ksl_ctx *cc12 = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    ksl_ctx_set_option(cc12, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc12, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    for (int unread = 0; unread < 2; unread++) {
        int hellos = 0;
        c = tcp_client(cc12, "server.test");
        s = ksl_ssl_new(sc, KSL_MODE_TCP);
        ksl_ssl_msg_observer_for_test(s, client_hello_count_cb, &hellos);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake");
        uint8_t hundred[100] = {0}, part[16];
        CHECK(ksl_tcp_write(s, hundred, sizeof hundred, &n) == KSL_OK &&
                  (!unread || ksl_tcp_write(s, hundred, sizeof hundred, &n) == KSL_OK),
              "the server sends 100 bytes (and 100 more)");
        shuttle(s, c);
        CHECK(ksl_tcp_read(c, part, sizeof part, &n) == KSL_OK && n == sizeof part, "the client reads 16 of them");
        CHECK(ksl_tcp_abort(c) == KSL_OK, "the TLS 1.2 client aborts with an alert");
        CHECK(shuttle(c, s) > 0 && read_after_abort(s, &alert) == KSL_ERROR &&
                  alert == (SSL_AD_INTERNAL_ERROR | 0x100) && hellos == 1,
              "the server receives internal_error, no ClientHello");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    /* a record that arrived in part: OpenSSL keeps its first bytes in the record layer, and while any are there it starts no
       renegotiation (ssl3_renegotiate_check) and has no other message a TLS 1.2 client could fail: no alert, and the error says why */
    c = tcp_client(cc12, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake");
    {
        uint8_t hundred[100] = {0}, wire[256], part[16];
        size_t w = 0, used;
        CHECK(ksl_tcp_write(s, hundred, sizeof hundred, &n) == KSL_OK &&
                  ksl_tcp_drain(s, wire, sizeof wire, &w) == KSL_OK && w > 20,
              "a 100-byte record");
        CHECK(ksl_tcp_feed(c, wire, 20, &used) == KSL_OK && used == 20 &&
                  ksl_tcp_read(c, part, sizeof part, &n) == KSL_WANT_READ,
              "its first 20 bytes reached the client");
        CHECK(ksl_tcp_abort(c) == KSL_ERROR && last_code(c, NULL) == KSL_E_NOT_SUPPORTED &&
                  last_message_has(c, "incomplete"),
              "negative: no alert behind an incomplete record, and the error names the cause");
        CHECK(ksl_tcp_drain(c, out, sizeof out, &n) == KSL_OK && n == 0, "nothing left the client");
        CHECK(ksl_tcp_shutdown(c) == KSL_WANT_READ && shuttle(c, s) > 0 &&
                  ksl_tcp_read(s, part, sizeof part, &n) == KSL_EOF,
              "close_notify can: the server receives it, and no ClientHello");
    }
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc12);
    /* a KeyUpdate the pair has no room for, under a TLS 1.3 client, which has no alert: it goes out first, then close_notify */
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_3);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    ku.updates = 0;
    ksl_ssl_msg_observer_for_test(s, key_update_kind_cb, &ku);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    CHECK(ksl_tcp_write(c, big, sizeof big, &n) == KSL_OK, "a record");
    size_t room = BIO_ctrl_get_write_guarantee(SSL_get_wbio(ksl_ssl_raw_for_test(c)));
    CHECK(room > 27 && ksl_tcp_write(c, big, room - 27, &n) == KSL_OK && ksl_ssl_key_update(c, 0) == KSL_OK,
          "a second one leaves 5 bytes of the pair (22 are the record's own), a KeyUpdate is queued");
    CHECK(ksl_tcp_abort(c) == KSL_ERROR, "no alert");
    CHECK(ksl_tcp_shutdown(c) == KSL_WANT_WRITE, "no room for the KeyUpdate yet");
    held_n = 0;
    while (held_n < sizeof held && ksl_tcp_drain(c, held + held_n, sizeof held - held_n, &k2) == KSL_OK && k2)
        held_n += k2;
    CHECK(held_n > 0 && ksl_tcp_shutdown(c) == KSL_WANT_READ, "the KeyUpdate goes out, then close_notify");
    for (size_t off = 0; off < held_n; off += used)
        if (ksl_tcp_feed(s, held + off, held_n - off, &used) != KSL_OK || !used)
            break;
    CHECK(read_all_after_abort_from(c, s, &alert, &rc) == sizeof big + room - 27 && rc == KSL_EOF && ku.updates == 1,
          "the server receives the records, the KeyUpdate, then close_notify");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

static void test_record_limits_per_cipher(void) {
    SECTION("tcp_record_limits_per_cipher");
    /* RFC 9846 section 5.5: "For AES-GCM, up to 2^24.5 full-size records (about 24 million) may be encrypted under a given set of
       keys ... For ChaCha20/Poly1305, the record sequence number would wrap before the safety limit is reached"; for AES-CCM
       (CCM_8 alike) RFC 9147 appendix B.1 derives the same margin at "q <= 2^23". The automatic KeyUpdate comes well before the
       limit of the negotiated AEAD: 2^23 records for AES-GCM, 2^22 for AES-CCM, none for ChaCha20-Poly1305 */
    struct {
        const char *suite;
        uint64_t update_at, limit;
    } want[] = {
        {"TLS_AES_128_GCM_SHA256", UINT64_C(1) << 23, UINT64_C(23726566)},
        {"TLS_AES_256_GCM_SHA384", UINT64_C(1) << 23, UINT64_C(23726566)},
        {"TLS_CHACHA20_POLY1305_SHA256", UINT64_MAX, UINT64_MAX},
        {"TLS_AES_128_CCM_SHA256", UINT64_C(1) << 22, UINT64_C(1) << 23},
    }; /* TLS_AES_128_CCM_8_SHA256 (64-bit strength in OpenSSL) is below OpenSSL's default security level: never negotiated */
    for (size_t i = 0; i < sizeof want / sizeof want[0]; i++) {
        ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
        ksl_ctx_set_ciphers(cc, want[i].suite, NULL);
        ksl_ctx_set_ciphers(sc, want[i].suite, NULL);
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        uint64_t at = 0, limit = 0;
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && echo_bytes(c, s, 100), want[i].suite);
        ksl_tcp_record_bounds_for_test(c, &at, &limit);
        CHECK(at == want[i].update_at && limit == want[i].limit && (at < limit || limit == UINT64_MAX),
              "the KeyUpdate point and the record limit of the suite");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_ctx_free(cc);
        ksl_ctx_free(sc);
    }
    /* a session whose KeyUpdates do not go out ends before its keys reach the limit (here 4 records, test hook): with internal_error
       where an alert can be sent (a TLS 1.3 server), else with close_notify, the last record the limit allows (a TLS 1.3 client) */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    uint8_t b = 3, r[16], out[64];
    size_t n;
    int alert = 0, rc;
    for (int server = 1; server >= 0; server--) {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
        ksl_ssl *w = server ? s : c, *peer = server ? c : s;
        ksl_tcp_set_key_update_records_for_test(w, UINT64_MAX);
        ksl_tcp_set_record_limit_for_test(w, 4);
        int ok = 1;
        for (int k = 0; k < 3; k++) {
            ok = ok && ksl_tcp_write(w, &b, 1, &n) == KSL_OK;
            shuttle(w, peer);
            ok = ok && ksl_tcp_read(peer, r, sizeof r, &n) == KSL_OK && n == 1;
        }
        CHECK(ok, "three records under the keys");
        CHECK(ksl_tcp_write(w, &b, 1, &n) == KSL_ERROR && last_message_has(w, "record limit"),
              "negative: the fourth would reach the limit: the session ends");
        CHECK(ksl_tcp_abort(w) == KSL_ERROR && last_message_has(w, "record limit"),
              "an abort of the ended session keeps the error that ended it");
        if (server)
            CHECK(shuttle(w, peer) > 0 && read_all_after_abort(peer, &alert, &rc) == 0 &&
                      alert == (SSL_AD_INTERNAL_ERROR | 0x100),
                  "the client receives internal_error");
        else
            CHECK(ksl_tcp_drain(w, out, sizeof out, &n) == KSL_OK && n == 0 && ksl_tcp_shutdown(w) == KSL_WANT_READ &&
                      w->records_sent <= w->record_limit && shuttle(w, peer) > 0 &&
                      ksl_tcp_read(peer, r, sizeof r, &n) == KSL_EOF,
                  "the client sends close_notify and nothing past the limit");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    /* RFC 9325 section 4.4: "When a sender is approaching CL, the implementation SHOULD initiate a new handshake ... it is RECOMMENDED
       that the same limit of 2^24.5 records is used for both versions" (AES-GCM). TLS 1.2 has no KeyUpdate and ksl allows no
       renegotiation: the connection ends before its keys reach the limit, with internal_error where an alert can be sent (a TLS 1.2
       client). ChaCha20-Poly1305 has no limit. */
    struct {
        const char *list;
        uint64_t limit;
    } want12[] = {
        {"ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256", UINT64_C(23726566)},
        {"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384", UINT64_C(23726566)},
        {"ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305", UINT64_MAX},
    };
    for (size_t i = 0; i < sizeof want12 / sizeof want12[0]; i++) {
        cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
        sc = server_ctx("server");
        ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
        ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
        ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
        ksl_ctx_set_ciphers(cc, NULL, want12[i].list);
        ksl_ctx_set_ciphers(sc, NULL, want12[i].list);
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        uint64_t at = 0, limit = 0;
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && echo_bytes(c, s, 100), want12[i].list);
        ksl_tcp_record_bounds_for_test(c, &at, &limit);
        CHECK(at == UINT64_MAX && limit == want12[i].limit, "TLS 1.2: no KeyUpdate, the record limit of the suite");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_ctx_free(cc);
        ksl_ctx_free(sc);
    }
    cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    sc = server_ctx("server");
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    for (int client = 1; client >= 0; client--) {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake");
        ksl_ssl *w = client ? c : s, *peer = client ? s : c;
        ksl_tcp_set_record_limit_for_test(w, 4);
        int ok = 1;
        for (int k = 0; k < 3; k++) {
            ok = ok && ksl_tcp_write(w, &b, 1, &n) == KSL_OK;
            shuttle(w, peer);
            ok = ok && ksl_tcp_read(peer, r, sizeof r, &n) == KSL_OK && n == 1;
        }
        CHECK(ok, "TLS 1.2: three records under the keys");
        CHECK(ksl_tcp_write(w, &b, 1, &n) == KSL_ERROR && last_message_has(w, "record limit"),
              "negative: TLS 1.2: the fourth would reach the limit: the session ends");
        if (client)
            CHECK(shuttle(w, peer) > 0 && read_after_abort(peer, &alert) == KSL_ERROR &&
                      alert == (SSL_AD_INTERNAL_ERROR | 0x100),
                  "the server receives internal_error");
        else
            CHECK(ksl_tcp_drain(w, out, sizeof out, &n) == KSL_OK && n == 0 && ksl_tcp_shutdown(w) == KSL_WANT_READ &&
                      w->records_sent <= w->record_limit && shuttle(w, peer) > 0 &&
                      ksl_tcp_read(peer, r, sizeof r, &n) == KSL_EOF,
                  "the server sends close_notify and nothing past the limit");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    /* every record counts toward the limit, not only the application data ksl_tcp_write sends (review: NIT-7, RFC 9846 section
       5.5): a TLS 1.2 server that asks for renegotiation again and again, ignoring the answers (here they are dropped), makes the
       client answer each HelloRequest with a no_renegotiation alert, under the same keys. With a limit of 6 records the client's
       session ends before its keys reach it; before, those alerts went uncounted for ever. */
    cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    sc = server_ctx("server");
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake");
        ksl_tcp_set_record_limit_for_test(c, 6);
        SSL_clear_options(s->ssl, SSL_OP_NO_RENEGOTIATION);
        int rounds = 0, ended = 0;
        for (; rounds < 50 && !ended; rounds++) {
            if (SSL_renegotiate(s->ssl) != 1)
                ERR_clear_error();
            (void)SSL_do_handshake(s->ssl);
            ERR_clear_error();
            shuttle(s, c);
            if (ksl_tcp_read(c, r, sizeof r, &n) == KSL_ERROR)
                ended = 1;
            {
                uint8_t sink[4096];
                size_t k;
                while (ksl_tcp_drain(c, sink, sizeof sink, &k) == KSL_OK && k) {
                }
            } /* the alerts go nowhere */
        }
        CHECK(ended && last_message_has(c, "record limit"),
              "negative: the client's no_renegotiation alerts count: the session ends at the limit");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    /* a read must not write past the limit either (review M1): 40 HelloRequests fed at once. With OpenSSL's SSL_MODE_AUTO_RETRY
       one SSL_read_ex went through all of them, an alert for each. Each read now stops at the HelloRequest it refused (KSL_OK,
       nothing read; KSL_GET_RENEGOTIATION), and the reads that follow, without a drain, end the session at the limit */
    {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake");
        uint64_t start = c->records_sent;
        ksl_tcp_set_record_limit_for_test(c, 6);
        SSL_clear_options(s->ssl, SSL_OP_NO_RENEGOTIATION);
        for (int k = 0; k < 40; k++) {
            if (SSL_renegotiate(s->ssl) != 1)
                ERR_clear_error();
            (void)SSL_do_handshake(s->ssl);
            ERR_clear_error();
            shuttle(s, c);
        }
        int rc = KSL_OK, reads = 0;
        while (rc == KSL_OK && reads < 40) {
            rc = ksl_tcp_read(c, r, sizeof r, &n);
            reads++;
            if (rc == KSL_OK && n)
                break; /* no application data was sent */
        }
        CHECK(rc == KSL_ERROR && last_message_has(c, "record limit"),
              "negative: the reads of 40 HelloRequests end at the limit");
        CHECK(c->records_sent <= start + 6, "no record written past the limit by any read");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    /* the records under the application keys count from the key switch, not from the end of the handshake (review S-a): a
       TLS 1.2 side's own Finished, a TLS 1.3 server's tickets written in the same handshake call */
    {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.2 handshake");
        CHECK(c->records_sent == 1 && s->records_sent == 1,
              "TLS 1.2: each side's Finished is the first record under its new keys");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    sc = server_ctx("server");
    ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, 2);
    {
        uint8_t tk[80];
        for (int i = 0; i < 80; i++)
            tk[i] = (uint8_t)(i * 5 + 1);
        ksl_ctx_set_ticket_keys(sc, tk, 1);
    }
    {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
        CHECK(s->records_sent == 2, "TLS 1.3: the server's two tickets count");
        CHECK(c->records_sent == 0, "TLS 1.3: the client's Finished is under the handshake keys");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

/* Moves a's pending ciphertext to b with the legacy_version of the first record's hello (bytes 9-10: record header 5, handshake
   header 4) set to v */
static void shuttle_patched(ksl_ssl *a, ksl_ssl *b, uint16_t v) {
    uint8_t buf[16384];
    size_t n = 0, got, used;
    while (n < sizeof buf && ksl_tcp_drain(a, buf + n, sizeof buf - n, &got) == KSL_OK && got)
        n += got;
    if (n > 10 && buf[0] == 22) {
        buf[9] = (uint8_t)(v >> 8);
        buf[10] = (uint8_t)v;
    }
    for (size_t off = 0; off < n; off += used)
        if (ksl_tcp_feed(b, buf + off, n - off, &used) != KSL_OK || !used)
            break;
}
static void test_legacy_version_must_be_0303(void) {
    SECTION("tcp_legacy_version_must_be_0303");
    /* RFC 9846 section 4.2.2: "A server which receives a legacy_version value not equal to 0x0303 MUST abort the handshake with a
       protocol_version alert"; section 4.2.3: "A client which receives a TLS 1.3 Server Hello with a legacy_version value not equal
       to 0x0303 MUST abort the handshake with a protocol_version alert". OpenSSL 3.5 tolerates 0x0301 and 0x0302 on both sides. */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    int alert = 0;
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    ksl_drive(c);
    shuttle_patched(c, s, 0x0302);
    CHECK(ksl_drive(s) == KSL_ERROR && (last_code(s, &alert), alert) == SSL_AD_PROTOCOL_VERSION,
          "negative: the server refuses a ClientHello with legacy_version 0x0302 (protocol_version)");
    shuttle(s, c);
    ksl_drive(c);
    last_code(c, &alert);
    CHECK(alert == (SSL_AD_PROTOCOL_VERSION | 0x100), "the client received protocol_version");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    ksl_drive(c);
    shuttle(c, s);
    ksl_drive(s);
    shuttle_patched(s, c, 0x0301);
    CHECK(ksl_drive(c) == KSL_ERROR && (last_code(c, &alert), alert) == SSL_AD_PROTOCOL_VERSION,
          "negative: the client refuses a TLS 1.3 ServerHello with legacy_version 0x0301 (protocol_version)");
    shuttle(c, s);
    ksl_drive(s);
    last_code(s, &alert);
    CHECK(alert == (SSL_AD_PROTOCOL_VERSION | 0x100), "the server received protocol_version");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    ksl_drive(c);
    shuttle_patched(c, s, 0x0303);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "control: 0x0303 passes the same path");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

static int send_one(ksl_ssl *c, ksl_ssl *s) { /* one byte client -> server: carries any pending KeyUpdate */
    uint8_t b = 7, r[16];
    size_t n;
    if (ksl_tcp_write(c, &b, 1, &n) != KSL_OK)
        return 0;
    shuttle(c, s);
    return ksl_tcp_read(s, r, sizeof r, &n) == KSL_OK && n == 1;
}
/* The lines a session collects for its key log wait in native memory until the caller drains them (KSL_GET_KEYLOG). Every key
   update adds one, so what a caller leaves undrained is bounded (KSL_KEYLOG_MAX): past it no line is added until the next drain. */
static void test_keylog_bounded(void) {
    SECTION("tcp_keylog_lines_bounded_until_drained");
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ctx_set_option(sc, KSL_OPT_KEYLOG, 1);
    ksl_ctx_set_option(cc, KSL_OPT_KEYLOG, 1);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake");
    char *log = malloc(KSL_KEYLOG_MAX + 1);
    size_t n = 0;
    CHECK(ksl_ssl_get(s, KSL_GET_KEYLOG, (uint8_t *)log, KSL_KEYLOG_MAX, &n) == KSL_OK && n > 0 && s->keylog_len == 0,
          "the handshake's lines are drained");
    int ok = 1;
    for (int i = 0; ok && i < 1000; i++)
        ok = ksl_ssl_key_update(c, 0) == KSL_OK && send_one(c, s);
    CHECK(ok, "1000 key updates of the client, each read by the server");
    CHECK(s->keylog_len > 0 && s->keylog_len <= KSL_KEYLOG_MAX && s->keylog_cap <= 2 * KSL_KEYLOG_MAX,
          "negative: the server's undrained lines stay within the bound");
    CHECK(c->keylog_len > 0 && c->keylog_len <= KSL_KEYLOG_MAX && c->keylog_cap <= 2 * KSL_KEYLOG_MAX,
          "negative: and the client's");
    CHECK(ksl_ssl_get(s, KSL_GET_KEYLOG, (uint8_t *)log, KSL_KEYLOG_MAX, &n) == KSL_OK && n > 0 &&
              n <= KSL_KEYLOG_MAX && s->keylog_len == 0,
          "a drain takes them all");
    log[n] = 0;
    CHECK(strncmp(log, "CLIENT_TRAFFIC_SECRET_N ", 24) == 0 && log[n - 1] == '\n',
          "whole lines, from the first update on (OpenSSL's label for every later secret)");
    CHECK(ksl_ssl_key_update(c, 0) == KSL_OK && send_one(c, s) &&
              ksl_ssl_get(s, KSL_GET_KEYLOG, (uint8_t *)log, KSL_KEYLOG_MAX, &n) == KSL_OK && n > 0,
          "after a drain the lines are collected again");
    CHECK(echo_bytes(c, s, 5000), "the stream is intact");
    free(log);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}
static void test_key_update_request_waits_for_the_peer(void) {
    SECTION("tcp_second_update_requested_waits_for_the_peer");
    /* RFC 9846 section 4.7.3: "Until receiving a subsequent KeyUpdate from the peer, the sender MUST NOT send another KeyUpdate with
       request_update set to update_requested"; OpenSSL tracks no outstanding request: ksl sends update_not_requested meanwhile */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    key_updates k = {0, 0};
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    ksl_ssl_msg_observer_for_test(s, key_update_kind_cb, &k);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake");
    CHECK(ksl_ssl_key_update(c, 1) == KSL_OK && send_one(c, s), "a requested key update");
    CHECK(ksl_ssl_key_update(c, 1) == KSL_OK && send_one(c, s),
          "a second one before the server's answer reached the client");
    CHECK(k.updates == 2 && k.requested == 1, "negative: only the first asked the server to update");
    shuttle(s, c);
    uint8_t r[16];
    size_t n;
    ksl_tcp_read(c, r, sizeof r, &n); /* the server's answer */
    CHECK(ksl_ssl_key_update(c, 1) == KSL_OK && send_one(c, s) && k.updates == 3 && k.requested == 2,
          "after the answer the client may ask again");
    CHECK(echo_bytes(c, s, 5000), "the stream is intact");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* "Note that implementations may receive an arbitrary number of messages between sending a KeyUpdate with request_update set
       to update_requested and receiving the peer's KeyUpdate, including unrelated KeyUpdates, because those messages may already be
       in flight": a KeyUpdate of the server's that had arrived before the client's request left is not the answer to it */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    k.updates = k.requested = 0;
    ksl_ssl_msg_observer_for_test(s, key_update_kind_cb, &k);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake");
    uint8_t b = 5;
    CHECK(ksl_ssl_key_update(s, 0) == KSL_OK && ksl_tcp_write(s, &b, 1, &n) == KSL_OK,
          "the server updates its key on its own");
    shuttle(s, c); /* its KeyUpdate is at the client, not yet read */
    CHECK(ksl_ssl_key_update(c, 1) == KSL_OK && send_one(c, s) && k.requested == 1,
          "the client's update_requested crosses it");
    ksl_tcp_read(c, r, sizeof r, &n); /* the client reads the server's earlier KeyUpdate */
    CHECK(ksl_ssl_key_update(c, 1) == KSL_OK && send_one(c, s) && k.updates == 2 && k.requested == 1,
          "negative: the crossing KeyUpdate is no answer: the next request goes out as update_not_requested");
    CHECK(ksl_tcp_write(s, &b, 1, &n) == KSL_OK, "the server answers the request ahead of its next write");
    shuttle(s, c);
    ksl_tcp_read(c, r, sizeof r, &n);
    CHECK(ksl_ssl_key_update(c, 1) == KSL_OK && send_one(c, s) && k.updates == 3 && k.requested == 2,
          "after the answer the client may ask again");
    CHECK(echo_bytes(c, s, 5000), "the stream is intact");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}
static void test_key_update_epoch_is_bounded(void) {
    SECTION("tcp_key_update_epoch_is_bounded");
    /* RFC 9846 section 4.7.3: "sending implementations MUST NOT allow the epoch -- and hence the number of key updates -- to exceed
       2^48-1"; "receiving implementations MUST NOT enforce this rule"; "If a sending implementation receives a KeyUpdate with
       request_update set to update_requested, it MUST NOT send its own KeyUpdate if that would cause it to exceed these limits and
       SHOULD instead ignore the update_requested flag. This may result in an eventual need to terminate the connection when the
       limits in Section 5.5 are reached." The bound is the number of KeyUpdates sent; lowered here by the test hook. */
    CHECK(KSL_MAX_KEY_UPDATES == (UINT64_C(1) << 48) - 1, "the bound is 2^48-1 updates");
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    key_updates k = {0, 0};
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    ksl_ssl_msg_observer_for_test(s, key_update_kind_cb, &k);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake");
    ksl_ssl_set_key_update_limit_for_test(c, 3);
    ksl_ssl_set_key_update_limit_for_test(s, 1);
    for (int i = 0; i < 3; i++)
        CHECK(ksl_ssl_key_update(c, 0) == KSL_OK && send_one(c, s), "a key update up to the bound");
    CHECK(
        k.updates == 3,
        "three KeyUpdates reached the server: the server, bounded at 1 itself, does not enforce the bound on what it receives");
    CHECK(ksl_ssl_key_update(c, 0) == KSL_ERROR && last_message_has(c, "2^48-1"),
          "negative: no fourth key update, and the error says why");
    ksl_tcp_set_key_update_records_for_test(c, 1);
    CHECK(send_one(c, s) && send_one(c, s) && k.updates == 3,
          "negative: no automatic KeyUpdate either; the data goes on under the last keys");
    CHECK(echo_bytes(c, s, 5000), "the stream is intact both ways");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* a peer's update_requested at the bound: the flag is ignored, the connection goes on */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    key_updates kc = {0, 0};
    ksl_ssl_msg_observer_for_test(c, key_update_kind_cb, &kc);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake");
    ksl_ssl_set_key_update_limit_for_test(c, 1);
    k.updates = k.requested = 0;
    ksl_ssl_msg_observer_for_test(s, key_update_kind_cb, &k);
    uint8_t b = 1, r[16];
    size_t n;
    CHECK(ksl_ssl_key_update(s, 1) == KSL_OK && ksl_tcp_write(s, &b, 1, &n) == KSL_OK, "the server asks for an update");
    shuttle(s, c);
    ksl_tcp_read(c, r, sizeof r, &n);
    CHECK(send_one(c, s) && kc.updates == 1 && k.updates == 1, "the client answers with its one allowed KeyUpdate");
    shuttle(s, c);
    ksl_tcp_read(c, r, sizeof r, &n); /* the server's next request may follow its answer */
    CHECK(ksl_ssl_key_update(s, 1) == KSL_OK && ksl_tcp_write(s, &b, 1, &n) == KSL_OK, "the server asks again");
    shuttle(s, c);
    CHECK(ksl_tcp_read(c, r, sizeof r, &n) == KSL_OK && n == 1 && kc.updates == 2,
          "the client reads the request and the byte");
    CHECK(send_one(c, s) && k.updates == 1,
          "negative: no KeyUpdate past the client's bound, the update_requested flag ignored");
    CHECK(echo_bytes(c, s, 5000), "the connection goes on both ways");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    /* past the bound the keys stay in use until their record limit (4 records here, test hook); then the session ends, a server with
       internal_error */
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "handshake");
    ksl_ssl_set_key_update_limit_for_test(s, 1);
    ksl_tcp_set_key_update_records_for_test(s, 2);
    ksl_tcp_set_record_limit_for_test(s, 4);
    int ok = 1;
    for (int i = 0; i < 5; i++) {
        ok = ok && ksl_tcp_write(s, &b, 1, &n) == KSL_OK;
        shuttle(s, c);
        ok = ok && ksl_tcp_read(c, r, sizeof r, &n) == KSL_OK && n == 1;
    }
    CHECK(ok, "two records, the one allowed KeyUpdate, three records under its keys");
    int alert = 0, rc;
    CHECK(ksl_tcp_write(s, &b, 1, &n) == KSL_ERROR && last_message_has(s, "record limit"),
          "negative: the fourth record would reach the keys' limit: the session ends");
    CHECK(shuttle(s, c) > 0 && read_all_after_abort(c, &alert, &rc) == 0 && alert == (SSL_AD_INTERNAL_ERROR | 0x100),
          "the client receives internal_error");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

static void test_read_waiting_for_room_says_so(void) {
    SECTION("tcp_read_waiting_for_room_says_so");
    /* A read that has to write first (here the rest of a KeyUpdate whose write found the pair full: OpenSSL is in a handshake
       state until it is out) stops with records fed and unread. It answers KSL_OK with nothing read, not KSL_WANT_READ, which
       callers take for "feed more": the caller drains and reads again, and the records already fed come out without more input
       from the transport (review 2026-11-04 N2). */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    uint8_t big[16384] = {0}, r[64];
    size_t n;
    (void)ksl_tcp_read(c, r, sizeof r, &n); /* the tickets */
    size_t room0 = BIO_ctrl_get_write_guarantee(SSL_get_wbio(c->ssl));
    CHECK(ksl_tcp_write(c, big, sizeof big, &n) == KSL_OK, "a full record into the client's pair");
    size_t room = BIO_ctrl_get_write_guarantee(SSL_get_wbio(c->ssl)), overhead = room0 - room - sizeof big;
    CHECK(room > overhead + 5 && ksl_tcp_write(c, big, room - overhead - 5, &n) == KSL_OK,
          "setup: a record that leaves 5 bytes");
    uint8_t b = 9;
    CHECK(ksl_ssl_key_update(c, 0) == KSL_OK && ksl_tcp_write(c, &b, 1, &n) == KSL_WANT_WRITE,
          "the KeyUpdate ahead of the next write finds no room");
    CHECK(ksl_tcp_write(s, &b, 1, &n) == KSL_OK && shuttle(s, c) > 0, "the server sends a byte");
    int rc = ksl_tcp_read(c, r, sizeof r, &n);
    CHECK(rc == KSL_OK && n == 0,
          "negative: the read waits for room to finish the KeyUpdate, and says so (not KSL_WANT_READ)");
    uint8_t sink[4096];
    while (ksl_tcp_drain(c, sink, sizeof sink, &n) == KSL_OK && n) {
    }
    rc = ksl_tcp_read(c, r, sizeof r, &n);
    CHECK(rc == KSL_OK && n == 1 && r[0] == 9, "after a drain, the byte already fed is read without more input");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

static void test_shutdown_without_room_says_so(void) {
    SECTION("tcp_shutdown_without_room_says_so");
    /* RFC 9846 section 6.1: the owner may end the transport's write side only after close_notify left. A shutdown whose
       close_notify finds no room in the pair has not sent it: KSL_WANT_WRITE, not the KSL_WANT_READ of a queued close_notify
       (map_error answered that for both). After a drain the next call writes it, and the peer reads its end. */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    uint8_t big[16384] = {0}, r[16384];
    size_t n;
    (void)ksl_tcp_read(c, r, sizeof r, &n); /* the tickets */
    size_t room0 = BIO_ctrl_get_write_guarantee(SSL_get_wbio(c->ssl));
    CHECK(ksl_tcp_write(c, big, sizeof big, &n) == KSL_OK, "a full record into the client's pair");
    size_t room = BIO_ctrl_get_write_guarantee(SSL_get_wbio(c->ssl)), overhead = room0 - room - sizeof big;
    CHECK(room > overhead + 5 && ksl_tcp_write(c, big, room - overhead - 5, &n) == KSL_OK,
          "setup: a record that leaves 5 bytes, less than a close_notify record takes");
    CHECK(ksl_tcp_shutdown(c) == KSL_WANT_WRITE, "negative: close_notify without room is not sent, and says so");
    /* the server's pair takes about one record at a time: it reads as the client's pair drains into it */
    int rc = KSL_WANT_READ;
    size_t got = 0;
    for (int i = 0; i < 16; i++) {
        shuttle(c, s);
        while ((rc = ksl_tcp_read(s, r, sizeof r, &n)) == KSL_OK && n)
            got += n;
    }
    CHECK(got == sizeof big + room - overhead - 5 && rc == KSL_WANT_READ,
          "the server reads every byte, and no end yet");
    CHECK(ksl_tcp_shutdown(c) == KSL_WANT_READ, "after a drain the next call sends it");
    shuttle(c, s);
    rc = ksl_tcp_read(s, r, sizeof r, &n);
    CHECK(rc == KSL_EOF, "then the close_notify");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

static int handshake_plaintext(ksl_ssl *s) {
    uint8_t b = 9;
    size_t n = 0;
    CHECK(ksl_ssl_get(s, KSL_GET_HANDSHAKE_PLAINTEXT, &b, 1, &n) == KSL_OK && n == 1, "one byte");
    return b;
}
/* A handshake of [version], a HelloRetryRequest in it with [hrr], stopped after [turns] drives (client first, what each wrote handed
   over): '1' or '0' for the side that drove last. Where '1', the plaintext records a caller writes then (user_canceled, close_notify)
   are what the peer ends on: 'x' when they are not. */
static char plaintext_after(int version, int hrr, int turns) {
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, version);
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    if (hrr)
        ksl_ctx_set_groups(sc, "secp384r1");
    ksl_ssl *side[2] = {tcp_client(cc, "server.test"), ksl_ssl_new(sc, KSL_MODE_TCP)};
    for (int i = 0; i < turns; i++) {
        CHECK(ksl_drive(side[i % 2]) != KSL_ERROR, "the handshake goes on");
        shuttle(side[i % 2], side[1 - i % 2]);
    }
    ksl_ssl *us = side[(turns + 1) % 2], *peer = side[turns % 2];
    char answer = (char)('0' + handshake_plaintext(us));
    if (answer == '1') {
        static const uint8_t end[] = {21, 3, 3, 0, 2, 1, 90, 21, 3, 3, 0, 2, 1, 0};
        size_t used = 0;
        int rc = KSL_OK;
        CHECK(ksl_tcp_feed(peer, end, sizeof end, &used) == KSL_OK && used == sizeof end, "fed");
        for (int i = 0; i < 3 && (rc == KSL_OK || rc == KSL_WANT_READ); i++)
            rc = ksl_drive(peer);
        /* close_notify ends it, not a failure: a peer still in plaintext itself can then say its own */
        if (rc != KSL_EOF)
            answer = 'x';
    }
    ksl_ssl_free(side[0]);
    ksl_ssl_free(side[1]);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    return answer;
}
static void test_handshake_plaintext_stage(void) {
    SECTION("tcp_handshake_plaintext_stage");
    /* RFC 9846 section 6.1: a caller that gives a handshake up owes the peer close_notify, and OpenSSL sends none during a handshake.
       KSL_GET_HANDSHAKE_PLAINTEXT says when the caller may write it itself; each answer of 1 is tried on the peer. */
    static const struct {
        int version, hrr;
        const char *stages; /* before the first drive, then after each */
    } cases[] = {
        /* ClientHello; the server's flight; the client's (its ChangeCipherSpec); the server's last */
        {KSL_TLS1_2, 0, "11100"},
        /* ClientHello; ServerHello to Finished; the client is done; the server too */
        {KSL_TLS1_3, 0, "11000"},
        /* ClientHello; HelloRetryRequest; the second ClientHello; the server's flight; the client is done; the server too */
        {KSL_TLS1_3, 1, "1111000"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char got[16] = {0};
        for (int t = 0; cases[i].stages[t]; t++)
            got[t] = plaintext_after(cases[i].version, cases[i].hrr, t);
        if (strcmp(got, cases[i].stages))
            printf("TLS %x, retry %d: %s, expected %s\n", (unsigned)cases[i].version, cases[i].hrr, got,
                   cases[i].stages);
        CHECK(!strcmp(got, cases[i].stages), "the stages in which the handshake is unprotected");
    }
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    ksl_ssl *quic = ksl_ssl_new(cc, KSL_MODE_QUIC);
    CHECK(quic && handshake_plaintext(quic) == 0, "negative: never for QUIC, which has no records");
    ksl_ssl_free(quic);
    ksl_ctx_free(cc);
    END();
}

static void test_shutdown_sends_what_is_queued_first(void) {
    SECTION("tcp_shutdown_sends_what_is_queued_first");
    /* RFC 9846 section 6.1: "Each party MUST send a "close_notify" alert before closing its write side of the connection, unless it
       has already sent some error alert". Also while a post-handshake message is queued and nothing was written since: a
       KeyUpdate the caller asked for (0, 1: with update_requested), the automatic one of the record bound (2), a server's ticket
       (3). OpenSSL refuses to shut down in that state, so ksl sends the message first, then the close_notify. */
    for (int role = 0; role < 2; role++)
        for (int kind = 0; kind < 4; kind++) {
            if (kind == 3 && role == 0)
                continue;
            ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
            ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
            CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
            ksl_ssl *me = role ? s : c, *peer = role ? c : s;
            uint8_t b = 9, r[64];
            size_t n, want = 0;
            (void)ksl_tcp_read(c, r, sizeof r, &n); /* the tickets */
            if (kind < 2)
                CHECK(ksl_ssl_key_update(me, kind) == KSL_OK, "a KeyUpdate is queued");
            else if (kind == 2) {
                ksl_tcp_set_key_update_records_for_test(me, 1);
                CHECK(ksl_tcp_write(me, &b, 1, &n) == KSL_OK, "the last write reaches the KeyUpdate point");
                want = 1;
            } else
                CHECK(ksl_ssl_new_session_ticket(me) == KSL_OK, "a ticket is queued");
            CHECK(SSL_in_init(me->ssl), "setup: the message is still to be sent");
            CHECK(ksl_tcp_shutdown(me) == KSL_WANT_READ, "close_notify is queued behind it");
            CHECK(shuttle(me, peer) > 0, "both leave");
            for (size_t i = 0; i < want; i++)
                CHECK(ksl_tcp_read(peer, r, sizeof r, &n) == KSL_OK && n == 1 && r[0] == 9, "the peer reads the data");
            CHECK(ksl_tcp_read(peer, r, sizeof r, &n) == KSL_EOF, "and then a clean end");
            CHECK(ksl_tcp_shutdown(peer) == KSL_OK, "the peer answers with its own");
            shuttle(peer, me);
            CHECK(ksl_tcp_read(me, r, sizeof r, &n) == KSL_EOF && ksl_tcp_shutdown(me) == KSL_OK,
                  "and both alerts are exchanged");
            ksl_ssl_free(c);
            ksl_ssl_free(s);
            ksl_ctx_free(cc);
            ksl_ctx_free(sc);
        }
    /* no room in the pair for the queued message: KSL_WANT_WRITE, and the call after a drain sends both */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "TLS 1.3 handshake");
    uint8_t big[16384] = {0}, r[16384];
    size_t n;
    (void)ksl_tcp_read(c, r, sizeof r, &n);
    size_t room0 = BIO_ctrl_get_write_guarantee(SSL_get_wbio(c->ssl));
    CHECK(ksl_tcp_write(c, big, sizeof big, &n) == KSL_OK, "a full record into the client's pair");
    size_t room = BIO_ctrl_get_write_guarantee(SSL_get_wbio(c->ssl)), overhead = room0 - room - sizeof big;
    CHECK(room > overhead + 5 && ksl_tcp_write(c, big, room - overhead - 5, &n) == KSL_OK,
          "setup: a record that leaves 5 bytes");
    CHECK(ksl_ssl_key_update(c, 0) == KSL_OK && ksl_tcp_shutdown(c) == KSL_WANT_WRITE &&
              ksl_tcp_shutdown(c) == KSL_WANT_WRITE,
          "negative: without room nothing is sent, and every call says so");
    int rc = KSL_WANT_READ;
    for (int i = 0; i < 16; i++) {
        shuttle(c, s);
        while ((rc = ksl_tcp_read(s, r, sizeof r, &n)) == KSL_OK && n) {
        }
    }
    CHECK(rc == KSL_WANT_READ && ksl_tcp_shutdown(c) == KSL_WANT_READ, "after a drain the next call sends both");
    shuttle(c, s);
    CHECK(ksl_tcp_read(s, r, sizeof r, &n) == KSL_EOF, "and the peer reads the end");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

static void test_client_keeps_every_ticket(void) {
    SECTION("tcp_client_keeps_every_ticket");
    /* RFC 9846 appendix C.4: "Servers that issue tickets SHOULD offer at least as many tickets as the number of connections that a
       client might use; for example, a web browser using HTTP/1.1 [RFC9112] might open six connections to a server". Six tickets
       that arrive in one read are all handed out by ksl_ssl_get1_session, oldest first, and each resumes a connection of its own. */
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 5 + 9);
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, 6);
    ksl_ctx_set_ticket_keys(sc, keys, 1);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK, "full handshake");
    uint8_t buf[16];
    size_t n;
    ksl_tcp_read(c, buf, sizeof buf, &n); /* the six NewSessionTickets in one read */
    ksl_session *ts[6];
    int distinct = 1;
    for (int i = 0; i < 6; i++) {
        ts[i] = ksl_ssl_get1_session(c);
        for (int j = 0; j < i; j++)
            distinct = distinct && ts[i] && ts[i] != ts[j];
    }
    ksl_session *t7 = ksl_ssl_get1_session(c);
    CHECK(ts[0] && distinct, "six tickets, one after the other");
    CHECK(t7 == ts[5], "then the current session again");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    uint8_t reused;
    for (int i = 0; i < 6; i++) {
        c = tcp_client(cc, "server.test");
        s = ksl_ssl_new(sc, KSL_MODE_TCP);
        ksl_ssl_set_session(c, ts[i]);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK &&
                  ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK && reused == 1,
              "each ticket resumes");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    for (int i = 0; i < 6; i++)
        ksl_session_free(ts[i]);
    ksl_session_free(t7);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

#define TLS12_CLIENT_PROFILE_FOR_TEST                                                                                  \
    "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-CHACHA20-POLY1305"
#define TLS12_SERVER_PROFILE_FOR_TEST                                                                                  \
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
static void test_default_versions_and_tls12_profile(void) {
    SECTION("tcp_default_versions_and_tls12_profile");
    /* RFC 9852 section 4 (TLS 1.3 by default), RFC 9846 section 4.2.3 and App. E.5 (TLS 1.0 and 1.1 "MUST NOT be negotiated for any
       reason"), RFC 10015 sections 2-4 (no static RSA, no FFDH or FFDHE in TLS 1.2) */
    int roles[2] = {KSL_CLIENT, KSL_SERVER};
    for (int i = 0; i < 2; i++) {
        ksl_ctx *c = ksl_ctx_new(roles[i]);
        /* RFC 9852 section 4: a client "SHOULD specify just the minimum version": its top is open (0, OpenSSL's highest) */
        long top = roles[i] == KSL_CLIENT ? 0 : TLS1_3_VERSION;
        CHECK(SSL_CTX_get_min_proto_version(c->ctx) == TLS1_3_VERSION && SSL_CTX_get_max_proto_version(c->ctx) == top,
              roles[i] == KSL_CLIENT ? "a new client context sets TLS 1.3 as its floor and no top"
                                     : "a new server context speaks TLS 1.3 only");
        CHECK(ksl_ctx_set_option(c, KSL_OPT_MIN_VERSION, TLS1_1_VERSION) == KSL_ERROR &&
                  ksl_ctx_set_option(c, KSL_OPT_MIN_VERSION, TLS1_VERSION) == KSL_ERROR,
              "negative: TLS 1.0 and 1.1 refused as minimum");
        CHECK(ksl_ctx_set_option(c, KSL_OPT_MAX_VERSION, TLS1_1_VERSION) == KSL_ERROR &&
                  ksl_ctx_set_option(c, KSL_OPT_MIN_VERSION, 0) == KSL_ERROR,
              "negative: TLS 1.1 as maximum, or no bound at all, refused");
        CHECK(SSL_CTX_get_min_proto_version(c->ctx) == TLS1_3_VERSION, "the refused values changed nothing");
        CHECK(ksl_ctx_set_option(c, KSL_OPT_MIN_VERSION, KSL_TLS1_2) == KSL_OK &&
                  SSL_CTX_get_min_proto_version(c->ctx) == TLS1_2_VERSION &&
                  SSL_CTX_get_max_proto_version(c->ctx) == top,
              "TLS 1.2 as the floor, the top unchanged");
        STACK_OF(SSL_CIPHER) *sk = SSL_CTX_get_ciphers(c->ctx);
        int tls12 = 0, ok = 1;
        for (int k = 0; k < sk_SSL_CIPHER_num(sk); k++) {
            const SSL_CIPHER *ci = sk_SSL_CIPHER_value(sk, k);
            if (SSL_CIPHER_get_kx_nid(ci) == NID_kx_any)
                continue; /* a TLS 1.3 suite */
            tls12++;
            int auth = SSL_CIPHER_get_auth_nid(ci);
            ok = ok && SSL_CIPHER_get_kx_nid(ci) == NID_kx_ecdhe && (auth == NID_auth_rsa || auth == NID_auth_ecdsa) &&
                 SSL_CIPHER_is_aead(ci);
        }
        CHECK(
            tls12 == 6 && ok,
            "the TLS 1.2 suites: six, all ECDHE with RSA or ECDSA and AEAD (no static RSA, no FFDHE, no static (EC)DH)");
        /* RFC 10015 sections 2-4: "Clients MUST NOT offer and servers MUST NOT select" non-ephemeral FFDH, FFDHE or RSA cipher suites in
           TLS 1.2; RFC 9325 section 4.1: no NULL encryption, nothing below 112 bits. ksl_ctx_set_ciphers holds a TLS 1.2 list to the
           profile too: ECDHE, authenticated with RSA or ECDSA, an AEAD of at least 128 bits */
        const char *refused[] = {"AES128-GCM-SHA256",       "DHE-RSA-AES128-GCM-SHA256",
                                 "ECDHE-RSA-AES128-SHA256", "ECDHE-ECDSA-AES128-CCM8",
                                 "AECDH-AES128-SHA",        "ECDHE-RSA-AES128-GCM-SHA256:AES256-GCM-SHA384",
                                 "PSK-AES128-GCM-SHA256"};
        int all_refused = 1;
        for (size_t k = 0; k < sizeof refused / sizeof refused[0]; k++)
            all_refused = all_refused && ksl_ctx_set_ciphers(c, NULL, refused[k]) == KSL_ERROR;
        CHECK(
            all_refused,
            "negative: static RSA, FFDHE, CBC, CCM_8 (64-bit), anonymous and PSK TLS 1.2 lists are refused, also as part of a list");
        STACK_OF(SSL_CIPHER) *after = SSL_CTX_get_ciphers(c->ctx);
        int still = 0;
        for (int k = 0; k < sk_SSL_CIPHER_num(after); k++)
            if (SSL_CIPHER_get_kx_nid(sk_SSL_CIPHER_value(after, k)) != NID_kx_any)
                still++;
        CHECK(still == 6 && !strcmp(c->list12, roles[i] == KSL_SERVER ? TLS12_SERVER_PROFILE_FOR_TEST
                                                                      : TLS12_CLIENT_PROFILE_FOR_TEST),
              "the refused lists changed nothing");
        CHECK(ksl_ctx_set_ciphers(c, NULL, "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-CCM") == KSL_OK,
              "control: ECDHE with an AEAD is accepted");
        ksl_ctx_free(c);
    }
    END();
}

/* RFC 9846 section 4.7.1: every resumption renews the ticket, so the chain of renewals is bounded by the full handshake it started from
   (7 days), by the leaf's notAfter, and by the leaf itself: a ticket issued under another certificate (a reloaded identity) resumes
   nothing. The ticket clock is moved forward instead of waiting; OpenSSL's own ticket-age checks keep the real clock. */
static int resumed_with(ksl_ctx *cc, ksl_ctx *sc, ksl_session **sess) {
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    uint8_t reused = 0;
    size_t n;
    if (*sess)
        ksl_ssl_set_session(c, *sess);
    int ok = tcp_pump(c, s, NULL, NULL) == KSL_OK && ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK;
    ksl_session *next = client_session_after(c);
    if (*sess)
        ksl_session_free(*sess);
    *sess = next;
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    return ok ? reused : -1;
}
static void test_resumption_bounded(void) {
    SECTION("tcp_resumption_bounded_by_authentication_time_notafter_and_leaf");
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 11 + 5);
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server"),
            *reloaded = server_ctx("server-other-key");
    ksl_ctx *sets[2] = {sc, reloaded};
    for (int i = 0; i < 2; i++) {
        ksl_ctx_set_option(sets[i], KSL_OPT_NUM_TICKETS, 1);
        ksl_ctx_set_ticket_keys(sets[i], keys, 1);
    }
    ksl_session *sess = NULL;
    const int64_t day = 24 * 3600;
    ksl_test_ticket_clock_skew = 0;
    CHECK(resumed_with(cc, sc, &sess) == 0 && sess, "full handshake, ticket received");
    int chain = 1;
    for (int d = 2; d <= 6; d += 2) {
        ksl_test_ticket_clock_skew = d * day;
        chain &= resumed_with(cc, sc, &sess) == 1;
    }
    CHECK(chain, "renewed tickets resume within 7 days of the full handshake");
    ksl_test_ticket_clock_skew = 7 * day + 60;
    CHECK(resumed_with(cc, sc, &sess) == 0,
          "negative: past 7 days from the full handshake a renewed ticket is refused: full handshake");
    ksl_test_ticket_clock_skew = 8 * day;
    CHECK(resumed_with(cc, sc, &sess) == 1, "control: the ticket of that new full handshake resumes");
    /* a ticket under the old leaf meets a reloaded identity (another certificate, same ticket keys) */
    CHECK(resumed_with(cc, reloaded, &sess) == 0,
          "negative: a ticket issued under another leaf certificate is not resumed");
    CHECK(resumed_with(cc, reloaded, &sess) == 1, "control: a ticket of the new identity resumes under it");
    /* notAfter (2126 for the test certificates): with the 7-day bound out of the way, a ticket past the leaf's notAfter is refused */
    reloaded->auth_timeout = INT64_MAX / 4;
    ksl_test_ticket_clock_skew = 8 * day + 1;
    CHECK(resumed_with(cc, reloaded, &sess) == 1, "control: resumes before notAfter");
    ksl_test_ticket_clock_skew = (int64_t)101 * 366 * day;
    CHECK(resumed_with(cc, reloaded, &sess) == 0, "negative: past the leaf's notAfter a ticket is refused");
    ksl_test_ticket_clock_skew = 0;
    if (sess)
        ksl_session_free(sess);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    ksl_ctx_free(reloaded);
    END();
}

/* The lifetime a ticket announces is cut to what is left of the authentication window and of the leaf, a connection with no time
   left gets no ticket (and keeps working), and an authentication time a little ahead of our clock (another node) is accepted. */
static unsigned long hint_of(ksl_session *s) {
    return s ? SSL_SESSION_get_ticket_lifetime_hint((const SSL_SESSION *)s) : 0;
}
static int has_ticket(ksl_session *s) {
    return s && SSL_SESSION_has_ticket((const SSL_SESSION *)s);
}
static void test_ticket_lifetime_clamped(void) {
    SECTION("tcp_ticket_lifetime_clamped_to_authentication_and_notafter");
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 7 + 3);
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, 1);
    ksl_ctx_set_ticket_keys(sc, keys, 1);
    ksl_ctx_set_option(sc, KSL_OPT_TICKET_LIFETIME, 7 * 24 * 3600);
    ksl_session *sess = NULL;
    const int64_t day = 24 * 3600, now = (int64_t)time(NULL);
    ksl_test_ticket_clock_skew = 0;
    CHECK(resumed_with(cc, sc, &sess) == 0 && has_ticket(sess) && hint_of(sess) > 6 * day,
          "full handshake: a ticket for (almost) 7 days");
    ksl_test_ticket_clock_skew = 6 * day;
    CHECK(resumed_with(cc, sc, &sess) == 1 && has_ticket(sess) && hint_of(sess) <= (unsigned long)day,
          "a renewal 6 days in lives at most the day left");
    /* the leaf's notAfter: 100 s left */
    sc->auth_timeout = INT64_MAX / 4;
    ksl_test_ticket_clock_skew = sc->leaf_not_after - now - 100;
    ksl_session_free(sess);
    sess = NULL;
    CHECK(resumed_with(cc, sc, &sess) == 0 && has_ticket(sess) && hint_of(sess) <= 100,
          "a ticket ends with the leaf's notAfter");
    ksl_test_ticket_clock_skew = sc->leaf_not_after - now + 10;
    ksl_session_free(sess);
    sess = NULL;
    int r = resumed_with(cc, sc, &sess);
    CHECK(r == 0 && !has_ticket(sess), "past notAfter: the handshake completes and no ticket is issued");
    /* a ticket from a node whose clock is 30 s ahead resumes here; 120 s ahead does not */
    sc->auth_timeout = 0;
    if (sess)
        ksl_session_free(sess);
    sess = NULL;
    ksl_test_ticket_clock_skew = 30;
    resumed_with(cc, sc, &sess);
    ksl_test_ticket_clock_skew = 0;
    CHECK(resumed_with(cc, sc, &sess) == 1, "an authentication time 30 s ahead is accepted");
    ksl_session_free(sess);
    sess = NULL;
    ksl_test_ticket_clock_skew = 120;
    resumed_with(cc, sc, &sess);
    ksl_test_ticket_clock_skew = 0;
    CHECK(resumed_with(cc, sc, &sess) == 0, "negative: an authentication time 120 s ahead is refused");
    if (sess)
        ksl_session_free(sess);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

/* RFC 9846 section 4.7.1 ("the lifetime of the peer's certificate, the likelihood of intervening revocation"): a server's session
   that authenticated a client is resumed no longer than a full handshake would accept that client. The ticket ends with the client
   leaf's notAfter and with the earliest nextUpdate of the server's CRLs; a ticket that carries a later bound (issued by a build
   without this one, sharing the keys) is refused when it is offered. The server's own leaf is taken out of the way. */
static int64_t not_after_of(const char *name) {
    size_t l;
    char path[256];
    snprintf(path, sizeof path, TESTDATA "%s.der", name);
    uint8_t *d = read_file(path, &l);
    const unsigned char *p = d;
    X509 *x = d ? d2i_X509(NULL, &p, (long)l) : NULL;
    int days = 0, secs = 0;
    int64_t at = 0;
    if (x && ASN1_TIME_diff(&days, &secs, NULL, X509_get0_notAfter(x)) == 1)
        at = (int64_t)time(NULL) + (int64_t)days * 86400 + secs;
    X509_free(x);
    free(d);
    return at;
}
static ksl_ctx *mtls_server(const uint8_t *keys, const char *crl) {
    ksl_ctx *sc = server_ctx("server");
    ksl_ctx_set_option(sc, KSL_OPT_NUM_TICKETS, 1);
    ksl_ctx_set_ticket_keys(sc, keys, 1);
    blob r = chain_of(1, "test-ca");
    ksl_ctx_set_roots(sc, r.buf, r.len);
    free(r.buf);
    if (crl) {
        blob l = chain_of(1, crl);
        CHECK(ksl_ctx_set_crls(sc, l.buf, l.len) == KSL_OK, "CRL accepted");
        free(l.buf);
    }
    ksl_ctx_set_option(sc, KSL_OPT_CLIENT_CERT, KSL_CLIENT_CERT_REQUIRED);
    ksl_ctx_set_session_context(sc, (const uint8_t *)"mtls", 4);
    sc->auth_timeout = INT64_MAX / 4;
    sc->leaf_not_after = INT64_MAX / 4;
    return sc;
}
static void test_write_waiting_for_the_peer_says_so(void) {
    SECTION("tcp_write_waiting_for_the_peer_says_so");
    /* RFC 9846 section 5.1: "Handshake messages MAY be coalesced into a single TLSPlaintext record or fragmented across several
       records". While a post-handshake message has arrived only in part OpenSSL writes nothing before its rest: the write answers
       KSL_WANT_READ, and KSL_WANT_WRITE only when the pair has no room, so the caller waits for the peer in the first case and
       drains in the second. The message is a NewSessionTicket longer than the server's records (512 bytes): it carries the
       client's certificate. */
    uint8_t keys[80] = {7, [16] = 4, [32] = 1, [48] = 2, [64] = 3}, b = 9;
    size_t n;
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = mtls_server(keys, NULL);
    blob ch = chain_of(1, "client");
    size_t kl;
    uint8_t *k = key_of("client", &kl);
    CHECK(ksl_ctx_set_identity(cc, ch.buf, ch.len, k, kl) == KSL_OK, "client identity");
    free(ch.buf);
    free(k);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && echo_bytes(c, s, 100), "TLS 1.3 handshake with a client certificate");
    CHECK(SSL_set_max_send_fragment(ksl_ssl_raw_for_test(s), 512) == 1 && ksl_ssl_new_session_ticket(s) == KSL_OK &&
              ksl_tcp_write(s, &b, 1, &n) == KSL_OK,
          "a NewSessionTicket in records of 512 bytes, then a byte");
    uint8_t wire[8192], r[64];
    size_t len = 0, used;
    while (len < sizeof wire && ksl_tcp_drain(s, wire + len, sizeof wire - len, &n) == KSL_OK && n)
        len += n;
    size_t first = 5 + ((size_t)wire[3] << 8 | wire[4]);
    CHECK(len > first, "setup: the message takes more than one record");
    CHECK(ksl_tcp_feed(c, wire, first, &used) == KSL_OK && used == first &&
              ksl_tcp_read(c, r, sizeof r, &n) == KSL_WANT_READ,
          "the client read the first record");
    CHECK(ksl_tcp_write(c, &b, 1, &n) == KSL_WANT_READ && n == 0,
          "negative: the write waits for the peer, not for room");
    CHECK(ksl_tcp_drain(c, r, sizeof r, &n) == KSL_OK && n == 0, "nothing was written");
    CHECK(ksl_tcp_feed(c, wire + first, len - first, &used) == KSL_OK && used == len - first &&
              ksl_tcp_write(c, &b, 1, &n) == KSL_OK && n == 1,
          "with the rest of the message the write goes out");
    CHECK(shuttle(c, s) > 0 && ksl_tcp_read(s, r, sizeof r, &n) == KSL_OK && n == 1 && r[0] == 9,
          "and the server reads it");
    /* an abort meets the same wait: nothing goes out before the message's rest, and the error names that, not the pair's room */
    CHECK(ksl_tcp_read(c, r, sizeof r, &n) == KSL_OK && n == 1, "the client reads the byte behind the ticket");
    CHECK(ksl_ssl_new_session_ticket(s) == KSL_OK && ksl_tcp_write(s, &b, 1, &n) == KSL_OK, "another ticket");
    len = 0;
    while (len < sizeof wire && ksl_tcp_drain(s, wire + len, sizeof wire - len, &n) == KSL_OK && n)
        len += n;
    first = 5 + ((size_t)wire[3] << 8 | wire[4]);
    CHECK(len > first && ksl_tcp_feed(c, wire, first, &used) == KSL_OK && used == first &&
              ksl_tcp_read(c, r, sizeof r, &n) == KSL_WANT_READ,
          "the client read its first record");
    CHECK(ksl_tcp_abort(c) == KSL_ERROR && last_message_has(c, "a handshake message of the peer is incomplete"),
          "no alert can follow, and the error says what is missing");
    CHECK(ksl_tcp_shutdown(c) == KSL_WANT_PEER && ksl_tcp_drain(c, r, sizeof r, &n) == KSL_OK && n == 0,
          "nor close_notify before it");
    CHECK(ksl_tcp_feed(c, wire + first, len - first, &used) == KSL_OK && used == len - first &&
              ksl_tcp_shutdown(c) == KSL_WANT_READ,
          "with the rest of the message close_notify goes out");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}
/* The first record of a NewSessionTicket longer than the server's records (512 bytes) goes to the client; the rest stays in rest */
static size_t half_a_ticket(ksl_ssl *c, ksl_ssl *s, uint8_t *rest, size_t cap) {
    uint8_t wire[8192], r[64];
    size_t len = 0, n, used;
    if (ksl_ssl_new_session_ticket(s) != KSL_OK || ksl_tcp_write(s, NULL, 0, &n) != KSL_OK)
        return 0;
    while (len < sizeof wire && ksl_tcp_drain(s, wire + len, sizeof wire - len, &n) == KSL_OK && n)
        len += n;
    size_t first = 5 + ((size_t)wire[3] << 8 | wire[4]);
    if (len <= first || len - first > cap || ksl_tcp_feed(c, wire, first, &used) != KSL_OK || used != first ||
        ksl_tcp_read(c, r, sizeof r, &n) != KSL_WANT_READ)
        return 0;
    memcpy(rest, wire + first, len - first);
    return len - first;
}
static void test_shutdown_waiting_for_the_peer_says_so(void) {
    SECTION("tcp_shutdown_waiting_for_the_peer_says_so");
    /* While a handshake message of the peer has arrived only in part (RFC 9846 section 5.1: "fragmented across several records")
       OpenSSL sends nothing, a close_notify neither: the shutdown answers KSL_WANT_PEER, the session goes on, and the call after
       the message's rest sends it. A close_notify sent before the message began is not asked for again. */
    uint8_t keys[80] = {7, [16] = 4, [32] = 1, [48] = 2, [64] = 3}, r[64], rest[8192];
    size_t n, used;
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = mtls_server(keys, NULL);
    blob ch = chain_of(1, "client");
    size_t kl;
    uint8_t *k = key_of("client", &kl);
    CHECK(ksl_ctx_set_identity(cc, ch.buf, ch.len, k, kl) == KSL_OK, "client identity");
    free(ch.buf);
    free(k);
    for (int sent = 0; sent < 2; sent++) {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && echo_bytes(c, s, 100), "TLS 1.3 handshake");
        CHECK(SSL_set_max_send_fragment(ksl_ssl_raw_for_test(s), 512) == 1, "setup: records of 512 bytes");
        if (sent)
            CHECK(ksl_tcp_shutdown(c) == KSL_WANT_READ, "close_notify goes out first");
        size_t left = half_a_ticket(c, s, rest, sizeof rest);
        CHECK(left > 0, "setup: the client read the first record of a ticket");
        if (sent) {
            CHECK(ksl_tcp_shutdown(c) == KSL_WANT_READ, "sent already: only the peer's is awaited");
            CHECK(ksl_tcp_feed(c, rest, left, &used) == KSL_OK && used == left && ksl_tcp_shutdown(c) == KSL_WANT_READ,
                  "and still so with the rest of the ticket");
        } else {
            CHECK(ksl_tcp_shutdown(c) == KSL_WANT_PEER && ksl_tcp_shutdown(c) == KSL_WANT_PEER,
                  "negative: close_notify waits for the peer's message, and every call says so");
            CHECK(ksl_tcp_drain(c, r, sizeof r, &n) == KSL_OK && n == 0, "nothing was sent");
            CHECK(ksl_tcp_feed(c, rest, left, &used) == KSL_OK && used == left && ksl_tcp_shutdown(c) == KSL_WANT_READ,
                  "with the rest of the message close_notify goes out");
        }
        CHECK(shuttle(c, s) > 0 && ksl_tcp_read(s, r, sizeof r, &n) == KSL_EOF, "and the server reads a clean end");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}
static void test_resumption_bounded_by_the_client_certificate(void) {
    SECTION("tcp_resumption_bounded_by_the_client_leaf_and_the_crls");
    uint8_t keys[80];
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 13 + 9);
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    blob ch = chain_of(1, "client");
    size_t kl;
    uint8_t *k = key_of("client", &kl);
    CHECK(ksl_ctx_set_identity(cc, ch.buf, ch.len, k, kl) == KSL_OK, "client identity");
    free(ch.buf);
    free(k);
    const int64_t now = (int64_t)time(NULL), client_na = not_after_of("client");
    CHECK(client_na > now, "the client fixture's notAfter is read");
    /* the client leaf's notAfter */
    ksl_ctx *sc = mtls_server(keys, NULL);
    ksl_session *sess = NULL;
    ksl_test_ticket_clock_skew = client_na - now - 100;
    CHECK(resumed_with(cc, sc, &sess) == 0 && has_ticket(sess) && hint_of(sess) <= 100,
          "a ticket of a session with a client certificate ends with that certificate's notAfter");
    CHECK(resumed_with(cc, sc, &sess) == 1, "control: it resumes before that");
    ksl_test_ticket_clock_skew = client_na - now + 10;
    CHECK(resumed_with(cc, sc, &sess) == 0, "negative: past the client leaf's notAfter the session is not resumed");
    CHECK(!has_ticket(sess), "and the full handshake there leaves no ticket");
    if (sess)
        ksl_session_free(sess);
    sess = NULL;
    ksl_ctx_free(sc);
    /* the CRLs: the earliest nextUpdate is kept when they are set, and bounds the same way */
    sc = mtls_server(keys, "revocation/crl-root");
    size_t cl;
    uint8_t *cd = read_file(TESTDATA "revocation/crl-root.der", &cl);
    const unsigned char *cp = cd;
    X509_CRL *crl = cd ? d2i_X509_CRL(NULL, &cp, (long)cl) : NULL;
    int days = 0, secs = 0;
    CHECK(crl && ASN1_TIME_diff(&days, &secs, NULL, X509_CRL_get0_nextUpdate(crl)) == 1,
          "the CRL fixture's nextUpdate is read");
    int64_t crl_nu = (int64_t)time(NULL) + (int64_t)days * 86400 + secs;
    X509_CRL_free(crl);
    free(cd);
    CHECK(sc->crl_next_update >= crl_nu - 2 && sc->crl_next_update <= crl_nu + 2,
          "the context keeps the earliest nextUpdate of its CRLs");
    /* the fixture's nextUpdate lies past the client leaf's notAfter: the bound is moved to see it act. First a ticket whose own
       bound is later than the context's is now (issued before the CRLs changed, or by a build without the bound that shares
       the keys): it is refused when it is offered */
    ksl_test_ticket_clock_skew = 0;
    CHECK(resumed_with(cc, sc, &sess) == 0 && has_ticket(sess), "a ticket under the fixture's far nextUpdate");
    sc->crl_next_update = now + 24 * 3600;
    ksl_test_ticket_clock_skew = 24 * 3600 + 10;
    CHECK(resumed_with(cc, sc, &sess) == 0, "negative: offered past the context's nextUpdate, it is refused");
    if (sess)
        ksl_session_free(sess);
    sess = NULL;
    ksl_test_ticket_clock_skew = 0;
    CHECK(resumed_with(cc, sc, &sess) == 0 && has_ticket(sess) && hint_of(sess) <= 24 * 3600,
          "a ticket of a session with a client certificate ends with the CRLs' nextUpdate");
    CHECK(resumed_with(cc, sc, &sess) == 1, "control: it resumes before that");
    ksl_test_ticket_clock_skew = 24 * 3600 + 10;
    CHECK(resumed_with(cc, sc, &sess) == 0, "negative: past the CRLs' nextUpdate the session is not resumed");
    ksl_test_ticket_clock_skew = 0;
    if (sess)
        ksl_session_free(sess);
    sess = NULL;
    /* control: a session without a client certificate is not bounded by the CRLs (nothing was checked against them) */
    ksl_ctx *anon = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    ksl_ctx_set_option(sc, KSL_OPT_CLIENT_CERT, KSL_CLIENT_CERT_OPTIONAL);
    CHECK(resumed_with(anon, sc, &sess) == 0 && has_ticket(sess), "a client without a certificate gets its ticket");
    ksl_test_ticket_clock_skew = 24 * 3600 + 10;
    CHECK(resumed_with(anon, sc, &sess) == 1, "control: and resumes past the CRLs' nextUpdate");
    ksl_test_ticket_clock_skew = 0;
    if (sess)
        ksl_session_free(sess);
    ksl_ctx_free(anon);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

/* The cipher suite a TLS 1.2 handshake of a client offering client_list (NULL: its own list) with server sc settled on; NULL when it
   failed, with the alert the server sent in *alert. The client's list is set on its SSL_CTX directly, past ksl's profile check, to
   play a peer that offers what ksl never would. */
static const char *tls12_suite_with(ksl_ctx *sc, const char *client_list, int *alert) {
    ksl_ctx *cc = client_ctx(NULL, KSL_VERIFY_NONE);
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    const char *name = NULL;
    *alert = 0;
    if (!client_list || SSL_CTX_set_cipher_list(cc->ctx, client_list) == 1) {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        if (tcp_pump(c, s, NULL, NULL) == KSL_OK && SSL_version(s->ssl) == TLS1_2_VERSION)
            name =
                SSL_CIPHER_get_name(SSL_get_current_cipher(s->ssl)); /* OpenSSL's static table: outlives the session */
        else
            last_code(s, alert);
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    ERR_clear_error();
    ksl_ctx_free(cc);
    return name;
}
static int same(const char *a, const char *b) {
    return a && b && !strcmp(a, b);
}
static void test_tls12_server_suite_choice(void) {
    SECTION("tcp_tls12_server_suite_choice");
    /* RFC 9325 section 4.2.1: "Servers MUST prefer this cipher suite [TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256] over weaker cipher suites
       whenever it is proposed, even if it is not the first proposal. Clients are of course free to offer stronger cipher suites, e.g.,
       using AES-256; when they do, the server SHOULD prefer the stronger cipher suite unless there are compelling reasons (e.g.,
       seriously degraded performance) to choose otherwise." */
    ksl_ctx *ec = server_ctx("server"), *rsa = ksl_ctx_new(KSL_SERVER);
    blob ch = chain_of(1, "weak/leaf-rsa2048");
    size_t kl;
    uint8_t *k = key_of("weak/leaf-rsa2048", &kl);
    CHECK(ksl_ctx_set_identity(rsa, ch.buf, ch.len, k, kl) == KSL_OK, "an RSA 2048 identity");
    free(ch.buf);
    free(k);
    ksl_ctx_set_option(ec, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(rsa, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    int alert;
    CHECK(same(tls12_suite_with(ec, "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384", &alert),
               "ECDHE-ECDSA-AES256-GCM-SHA384"),
          "AES-256 offered after AES-128: the server prefers the stronger suite");
    CHECK(same(tls12_suite_with(rsa, NULL, &alert), "ECDHE-RSA-AES256-GCM-SHA384"),
          "ksl's own client list against an RSA server: AES-256");
    CHECK(same(tls12_suite_with(rsa, "ECDHE-RSA-AES128-GCM-SHA256", &alert), "ECDHE-RSA-AES128-GCM-SHA256"),
          "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 alone is accepted");
    CHECK(same(tls12_suite_with(
                   ec, "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384",
                   &alert),
               "ECDHE-ECDSA-CHACHA20-POLY1305"),
          "a client that puts ChaCha20-Poly1305 first (no AES hardware) keeps it");
    /* RFC 9325 sections 4.1 and 4.2, RFC 10015 sections 2-4: no static RSA, no CBC, no SHA-1 MAC; the server refuses a client that offers
       nothing else (handshake_failure, no shared suite) */
    const char *refused[] = {"AES128-GCM-SHA256:AES256-GCM-SHA384", "ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384",
                             "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA", "AES128-SHA"};
    int all = 1;
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++)
        all = all && tls12_suite_with(rsa, refused[i], &alert) == NULL && alert == SSL_AD_HANDSHAKE_FAILURE;
    CHECK(all,
          "negative: a TLS 1.2 client offering only static RSA, CBC or SHA-1 suites is refused with handshake_failure");
    /* TLS 1.3 keeps the client's order (the suites are all AEAD; RFC 9325 section 4.3 states no server preference). The server's
       TLS 1.3 list puts AES-128 first, so a server order leaking into TLS 1.3 would answer this AES-256-first client with AES-128 */
    ksl_ctx *cc = client_ctx(NULL, KSL_VERIFY_NONE);
    ksl_ctx_set_ciphers(cc, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256", NULL);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(ec, KSL_MODE_TCP);
    CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK && SSL_version(s->ssl) == TLS1_3_VERSION &&
              same(SSL_CIPHER_get_name(SSL_get_current_cipher(s->ssl)), "TLS_AES_256_GCM_SHA384"),
          "TLS 1.3 takes the client's first suite, not the server's");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    /* RFC 9325 section 4.2.1: "Clients SHOULD include TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 as the first proposal to any server." */
    cc = ksl_ctx_new(KSL_CLIENT);
    STACK_OF(SSL_CIPHER) *sk = SSL_CTX_get_ciphers(cc->ctx);
    const char *first = NULL;
    for (int i = 0; i < sk_SSL_CIPHER_num(sk) && !first; i++)
        if (SSL_CIPHER_get_kx_nid(sk_SSL_CIPHER_value(sk, i)) != NID_kx_any)
            first = SSL_CIPHER_get_name(sk_SSL_CIPHER_value(sk, i));
    CHECK(same(first, "ECDHE-RSA-AES128-GCM-SHA256"),
          "a client's first TLS 1.2 suite is TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
    ksl_ctx_free(cc);
    ksl_ctx_free(ec);
    ksl_ctx_free(rsa);
    END();
}

/* The security-level check of the presented chain runs over TCP too, in TLS 1.3 and TLS 1.2, before the pause (T.5). */
static int count_pause(ksl_ssl *s, int rc, void *a) {
    if (rc != KSL_WANT_VERIFY)
        return 1;
    (*(int *)a)++;
    return ksl_ssl_verify_resume(s, 1, 0) == KSL_OK;
}
static void test_weak_chain_refused_before_pause(void) {
    SECTION("tcp_weak_chain_refused_before_the_pause");
    for (int v = 0; v < 2; v++) {
        int version = v ? KSL_TLS1_2 : KSL_TLS1_3;
        for (int weak = 0; weak < 2; weak++) {
            const char *leaf = weak ? "weak/leaf-rsa1024" : "weak/leaf-rsa2048";
            ksl_ctx *sc = ksl_ctx_new(KSL_SERVER), *cc = client_ctx(NULL, KSL_VERIFY_PAUSE);
            CHECK(ksl_ctx_set_ciphers(
                      sc, NULL, "@SECLEVEL=0:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256") == KSL_OK,
                  "test server at security level 0");
            blob ch = chain_of(1, leaf);
            size_t kl;
            uint8_t *k = key_of(leaf, &kl);
            CHECK(ksl_ctx_set_identity(sc, ch.buf, ch.len, k, kl) == KSL_OK, "weak identity loads at level 0");
            free(ch.buf);
            free(k);
            ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
            ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, version);
            ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, version);
            ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
            int pauses = 0, alert = 0;
            int r = tcp_pump(c, s, count_pause, &pauses);
            last_code(c, &alert);
            uint32_t code;
            int raw;
            char m[256];
            ksl_ssl_last_error(c, &code, &raw, m, sizeof m);
            if (weak)
                CHECK(r == KSL_ERROR && !c->done && alert == 42 && (raw >> 16) == X509_V_ERR_EE_KEY_TOO_SMALL &&
                          pauses == 0,
                      version == KSL_TLS1_3
                          ? "negative: TLS 1.3 over TCP: a 1024-bit leaf -> bad_certificate before the pause"
                          : "negative: TLS 1.2 over TCP: a 1024-bit leaf -> bad_certificate before the pause");
            else
                CHECK(c->done && s->done && pauses == 1, version == KSL_TLS1_3
                                                             ? "TLS 1.3 over TCP: a 2048-bit leaf reaches the pause"
                                                             : "TLS 1.2 over TCP: a 2048-bit leaf reaches the pause");
            ksl_ssl_free(c);
            ksl_ssl_free(s);
            ksl_ctx_free(cc);
            ksl_ctx_free(sc);
        }
    }
    END();
}
/* A pump that also records every byte each side sent: [0] the client's, [1] the server's; [rewrite] may change the server's
   first flight before the client reads it (NULL: unchanged). */
typedef struct {
    uint8_t *buf;
    size_t len, cap;
} capture;
static void capture_add(capture *k, const uint8_t *b, size_t n) {
    if (k->len + n > k->cap) {
        k->cap = (k->len + n) * 2;
        k->buf = realloc(k->buf, k->cap);
    }
    memcpy(k->buf + k->len, b, n);
    k->len += n;
}
static void shuttle_captured(ksl_ssl *a, ksl_ssl *b, capture *k, size_t (*rewrite)(uint8_t *, size_t)) {
    uint8_t buf[1 << 16];
    size_t n = 0, got;
    while (n < sizeof buf && ksl_tcp_drain(a, buf + n, sizeof buf - n, &got) == KSL_OK && got)
        n += got;
    if (!n)
        return;
    if (rewrite && k->len == 0)
        n = rewrite(buf, n);
    capture_add(k, buf, n);
    size_t off = 0, used;
    while (off < n && ksl_tcp_feed(b, buf + off, n - off, &used) == KSL_OK && used)
        off += used;
}
static int tcp_pump_captured(ksl_ssl *c, ksl_ssl *s, capture k[2], size_t (*rewrite)(uint8_t *, size_t)) {
    for (int i = 0; i < 60; i++) {
        int r = ksl_drive(c);
        shuttle_captured(c, s, &k[0], NULL);
        int r2 = ksl_drive(s);
        shuttle_captured(s, c, &k[1], rewrite);
        if (r == KSL_ERROR || r2 == KSL_ERROR) {
            if (r2 == KSL_ERROR)
                ksl_drive(c);
            return KSL_ERROR;
        }
        if (c->done && s->done) {
            ksl_drive(c);
            shuttle_captured(c, s, &k[0], NULL);
            ksl_drive(s);
            shuttle_captured(s, c, &k[1], NULL);
            return KSL_OK;
        }
    }
    return KSL_WANT_READ;
}
/* The explicit nonces (the first 8 bytes of each protected TLS 1.2 record, AES-GCM) of the records in k after its
   change_cipher_spec, at most max of them; returns how many. */
static int explicit_nonces(const capture *k, uint64_t *out, int max) {
    size_t p = 0;
    int after_ccs = 0, n = 0;
    while (p + 5 <= k->len && n < max) {
        uint8_t type = k->buf[p];
        size_t len = ((size_t)k->buf[p + 3] << 8) | k->buf[p + 4];
        if (p + 5 + len > k->len)
            break;
        if (after_ccs && len >= 8) {
            uint64_t v = 0;
            for (int i = 0; i < 8; i++)
                v = (v << 8) | k->buf[p + 5 + i];
            out[n++] = v;
        }
        if (type == 20)
            after_ccs = 1;
        p += 5 + len;
    }
    return n;
}
/* One TLS 1.2 connection with [suite]: the explicit nonces of records 0, 1, 2 (the Finished and two application records) of
   the client (v[0]) and the server (v[1]); 0 when the handshake or a record failed. */
static int tls12_gcm_nonces(const char *suite, uint64_t v[2][3]) {
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    int ok = ksl_ctx_set_ciphers(cc, NULL, suite) == KSL_OK;
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    capture k[2] = {{0}, {0}};
    ok = ok && tcp_pump_captured(c, s, k, NULL) == KSL_OK;
    for (int i = 0; ok && i < 2; i++) {
        size_t n;
        uint8_t b[3] = {1, 2, 3};
        ok = ksl_tcp_write(c, b, sizeof b, &n) == KSL_OK && ksl_tcp_write(s, b, sizeof b, &n) == KSL_OK;
        shuttle_captured(c, s, &k[0], NULL);
        shuttle_captured(s, c, &k[1], NULL);
    }
    for (int side = 0; ok && side < 2; side++)
        ok = explicit_nonces(&k[side], v[side], 3) == 3;
    free(k[0].buf);
    free(k[1].buf);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    return ok;
}
static int nonces_are_the_sequence(uint64_t v[2][3]) {
    return v[0][0] == 0 && v[0][1] == 1 && v[0][2] == 2 && v[1][0] == 0 && v[1][1] == 1 && v[1][2] == 2;
}
/* Whether the nonce test holds a build to the sequence number (1) or, a system OpenSSL without the patch outside strict mode
   ([strict] "1": KSL_TEST_STRICT_GCM_NONCE), to nonces that count up by one per record (0). A bundled build is always held to
   the sequence: an unpatched one fails. */
static int gcm_nonce_held_to_the_sequence(int system_openssl, int sequence, const char *strict) {
    return !system_openssl || sequence || (strict && strcmp(strict, "1") == 0);
}
static void test_tls12_gcm_nonce_policy(void) {
    SECTION("tcp_tls12_gcm_nonce_policy");
    /* the decision of tcp_tls12_gcm_nonce_is_the_sequence_number for every kind of build, as the system-OpenSSL mode is
       built and run in Docker only (tools/ci/system-openssl.sh) */
    CHECK(gcm_nonce_held_to_the_sequence(0, 0, NULL) && gcm_nonce_held_to_the_sequence(0, 0, "0"),
          "negative: a bundled OpenSSL without the patch is held to the sequence number, so it fails");
    CHECK(gcm_nonce_held_to_the_sequence(0, 1, NULL), "a bundled OpenSSL with the patch: held to the sequence number");
    CHECK(gcm_nonce_held_to_the_sequence(1, 1, NULL), "a system OpenSSL that has the fix: held to the sequence number");
    CHECK(!gcm_nonce_held_to_the_sequence(1, 0, NULL) && !gcm_nonce_held_to_the_sequence(1, 0, "0"),
          "a system OpenSSL without the patch: held to the documented behaviour (counting up by one), reported");
    CHECK(gcm_nonce_held_to_the_sequence(1, 0, "1"),
          "negative: KSL_TEST_STRICT_GCM_NONCE=1 fails it like a bundled build");
    END();
}
static void test_tls12_gcm_nonce_is_the_sequence_number(void) {
    SECTION("tcp_tls12_gcm_nonce_is_the_sequence_number");
    /* RFC 9325 section 7.2.1 (RECOMMENDED): "TLS 1.2 implementations use the 64-bit sequence number to populate the
       nonce_explicit part of the GCM nonce". OpenSSL 4.1 starts the invocation field at random; the bundled OpenSSL
       carries patch 8 (openssl-4.1.1-tls12-gcm-nonce-sequence.patch), so records 0 (Finished), 1 and 2 (application data)
       of each side carry the nonces 0, 1, 2, for both AES-GCM suites, and a second connection starts at 0 again (a new
       key). A bundled build without the patch fails here. A system OpenSSL (KSL_SYSTEM_OPENSSL) has no patch: a probe
       connection tells which library this is, and an unpatched one is reported and held to what RFC 5288 section 3 and
       the documentation (docs/spec/rfc/9325.md, docs/stability.md) promise for it, nonces unique per key that count up
       by one per record; KSL_TEST_STRICT_GCM_NONCE=1 makes it fail as a bundled build does. */
    const char *suites[] = {"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384"};
    uint64_t probe[2][3] = {{9, 9, 9}, {9, 9, 9}};
    CHECK(tls12_gcm_nonces(suites[0], probe), "probe: a TLS 1.2 AES-GCM connection with three records each way");
    int sequence = nonces_are_the_sequence(probe), system_openssl = 0;
#ifdef KSL_SYSTEM_OPENSSL
    system_openssl = 1;
#endif
    int lenient = !gcm_nonce_held_to_the_sequence(system_openssl, sequence, getenv("KSL_TEST_STRICT_GCM_NONCE"));
    if (system_openssl && !sequence)
        printf(
            "  NOTE: system OpenSSL %s starts the TLS 1.2 AES-GCM nonce at random: RFC 9325 section 7.2.1 is met only "
            "with the bundled OpenSSL (patch 8)%s\n",
            OpenSSL_version(OPENSSL_VERSION), lenient ? "" : "; KSL_TEST_STRICT_GCM_NONCE=1: failing");
    for (int round = 0; round < 4; round++) {
        uint64_t v[2][3] = {{9, 9, 9}, {9, 9, 9}};
        CHECK(tls12_gcm_nonces(suites[round % 2], v), "a TLS 1.2 AES-GCM connection with three records each way");
        if (!lenient) {
            CHECK(v[0][0] == 0 && v[0][1] == 1 && v[0][2] == 2,
                  "the client's records 0, 1, 2 carry the nonces 0, 1, 2");
            CHECK(v[1][0] == 0 && v[1][1] == 1 && v[1][2] == 2,
                  "the server's records 0, 1, 2 carry the nonces 0, 1, 2");
        } else {
            CHECK(v[0][1] == v[0][0] + 1 && v[0][2] == v[0][1] + 1 && v[1][1] == v[1][0] + 1 && v[1][2] == v[1][1] + 1,
                  "system OpenSSL without the patch: the nonces count up by one per record (unique per key, RFC 5288)");
        }
    }
    END();
}

/* The server's first flight with the renegotiation_info extension (0xff01) taken out of its ServerHello: a server
   without RFC 5746. The record, handshake and extensions lengths are fixed up. */
static size_t strip_server_ri(uint8_t *b, size_t n) {
    if (n < 5 + 4 + 2 + 32 + 1 || b[0] != 22 || b[5] != 2)
        return n;
    size_t p = 5 + 4 + 2 + 32;
    p += 1 + b[p]; /* session_id */
    p += 2 + 1;    /* cipher_suite, compression_method */
    size_t ext_at = p;
    size_t ext_len = ((size_t)b[p] << 8) | b[p + 1];
    p += 2;
    size_t end = p + ext_len;
    while (p + 4 <= end) {
        size_t type = ((size_t)b[p] << 8) | b[p + 1], len = ((size_t)b[p + 2] << 8) | b[p + 3];
        if (type == 0xff01) {
            size_t cut = 4 + len;
            memmove(b + p, b + p + cut, n - p - cut);
            n -= cut;
            size_t rec = (((size_t)b[3] << 8) | b[4]) - cut;
            b[3] = (uint8_t)(rec >> 8), b[4] = (uint8_t)rec;
            size_t hs = (((size_t)b[6] << 16) | ((size_t)b[7] << 8) | b[8]) - cut;
            b[6] = (uint8_t)(hs >> 16), b[7] = (uint8_t)(hs >> 8), b[8] = (uint8_t)hs;
            ext_len -= cut;
            b[ext_at] = (uint8_t)(ext_len >> 8), b[ext_at + 1] = (uint8_t)ext_len;
            return n;
        }
        p += 4 + len;
    }
    return n;
}
/* Whether the client's first record (its ClientHello) carries the extension of [type]. */
static int client_hello_has(const capture *k, size_t type) {
    const uint8_t *b = k->buf;
    if (k->len < 5 + 4 + 2 + 32 + 1 || b[0] != 22 || b[5] != 1)
        return 0;
    size_t p = 5 + 4 + 2 + 32;
    p += 1 + b[p];
    p += 2 + (((size_t)b[p] << 8) | b[p + 1]);
    p += 1 + b[p];
    size_t end = p + 2 + (((size_t)b[p] << 8) | b[p + 1]);
    for (p += 2; p + 4 <= end && p + 4 <= k->len;) {
        size_t t = ((size_t)b[p] << 8) | b[p + 1], len = ((size_t)b[p + 2] << 8) | b[p + 3];
        if (t == type)
            return 1;
        p += 4 + len;
    }
    return 0;
}
static void test_tls12_client_requires_renegotiation_info(void) {
    SECTION("tcp_tls12_client_requires_renegotiation_info");
    /* RFC 9325 section 3.5: "TLS 1.2 clients and servers MUST implement the renegotiation_info extension, as defined in
       [RFC5746]". A client that may negotiate TLS 1.2 offers it in its ClientHello (0xff01); RFC 5746 section 4.1 allows a
       client to refuse a server without it, and ksl's clients do (SSL_OP_LEGACY_SERVER_CONNECT cleared): handshake_failure
       (40) when its ServerHello comes without it. */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    capture k[2] = {{0}, {0}};
    CHECK(tcp_pump_captured(c, s, k, NULL) == KSL_OK, "control: a TLS 1.2 server with the extension is served");
    CHECK(client_hello_has(&k[0], 0xff01),
          "the ClientHello of a client that allows TLS 1.2 carries renegotiation_info");
    free(k[0].buf);
    free(k[1].buf);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    c = tcp_client(cc, "server.test");
    s = ksl_ssl_new(sc, KSL_MODE_TCP);
    capture k2[2] = {{0}, {0}};
    int rc = tcp_pump_captured(c, s, k2, strip_server_ri), alert = 0;
    last_code(c, &alert);
    CHECK(rc == KSL_ERROR && alert == SSL_AD_HANDSHAKE_FAILURE && !c->done,
          "negative: a ServerHello without renegotiation_info: the client sends handshake_failure (40)");
    free(k2[0].buf);
    free(k2[1].buf);
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    END();
}

/* The pins of [names]' certificates (NULL: a digest of no certificate) as ksl_ctx_set_pins takes them */
static size_t pins_of(uint8_t *out, int n, const char *const *names) {
    for (int i = 0; i < n; i++) {
        memset(out + 32 * i, 0xa5, 32);
        if (names[i]) {
            blob b = chain_of(1, names[i]);
            CHECK(ksl_spki_sha256(b.buf + 4, b.len - 4, out + 32 * i) == KSL_OK, "the pin of a test certificate");
            free(b.buf);
        }
    }
    return 32u * (size_t)n;
}
static void identity_of(ksl_ctx *c, const char *leaf, const char *above) {
    blob ch = above ? chain_of(2, leaf, above) : chain_of(1, leaf);
    size_t kl;
    uint8_t *k = key_of(leaf, &kl);
    CHECK(ksl_ctx_set_identity(c, ch.buf, ch.len, k, kl) == KSL_OK, "a test identity");
    free(ch.buf);
    free(k);
}
static void versions(ksl_ctx *cc, ksl_ctx *sc, int tls12) {
    ksl_ctx_set_option(cc, KSL_OPT_MIN_VERSION, tls12 ? KSL_TLS1_2 : KSL_TLS1_3);
    if (tls12)
        ksl_ctx_set_option(cc, KSL_OPT_MAX_VERSION, KSL_TLS1_2);
    ksl_ctx_set_option(sc, KSL_OPT_MIN_VERSION, tls12 ? KSL_TLS1_2 : KSL_TLS1_3);
}
static int verify_error_of(ksl_ssl *s) {
    uint32_t code;
    int a;
    char m[256];
    ksl_ssl_last_error(s, &code, &a, m, sizeof m);
    return a >> 16;
}
/* The path a client builds below: server-via-intermediate, intermediate, test-ca; a server: client, test-ca */
#define PINNED_LEAF "" /* the leaf judged */
typedef struct {
    const char *what;
    int n;
    const char *names[2];
    int leaf, chain; /* passes under KSL_PINS_LEAF, under KSL_PINS_CHAIN */
} pin_case;
static const pin_case pin_cases[] = {
    {"the leaf's pin", 1, {PINNED_LEAF}, 1, 1},
    {"a backup pin and the leaf's", 2, {NULL, PINNED_LEAF}, 1, 1},
    {"the intermediate's pin", 1, {"intermediate"}, 0, 1},
    {"the root's pin, which the peer does not send", 1, {"test-ca"}, 0, 1},
    {"another certificate's pin", 1, {"server"}, 0, 0},
    {"no certificate's pins", 2, {NULL, NULL}, 0, 0},
};
/* RFC 9846 section 6.2, RFC 5246 section 7.2.2: a peer refused for its pins reads bad_certificate and completes no handshake,
   whichever side judges and under both versions; the same cases say which chains pass, as TrustConfig.Pinned's Kotlin check does */
static void test_pins_judged_with_the_certificate(void) {
    SECTION("tcp_pins_judged_with_the_certificate");
    for (int tls12 = 0; tls12 < 2; tls12++)
        for (int server_judges = 0; server_judges < 2; server_judges++)
            for (size_t i = 0; i < sizeof pin_cases / sizeof pin_cases[0]; i++)
                for (int scope = KSL_PINS_LEAF; scope <= KSL_PINS_CHAIN; scope++)
                    for (int generic = 0; generic < 2; generic++) {
                        const pin_case *x = &pin_cases[i];
                        const char *leaf = server_judges ? "client" : "server-via-intermediate", *names[2];
                        int above = 0; /* the intermediate is on the client's path only */
                        for (int k = 0; k < x->n; k++) {
                            names[k] = x->names[k] && !*x->names[k] ? leaf : x->names[k];
                            above |= names[k] && !strcmp(names[k], "intermediate");
                        }
                        ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = ksl_ctx_new(KSL_SERVER);
                        ksl_ctx_set_alpn(sc, ALPN_H3, sizeof ALPN_H3);
                        versions(cc, sc, tls12);
                        identity_of(sc, server_judges ? "server" : leaf, server_judges ? NULL : "intermediate");
                        if (server_judges) {
                            identity_of(cc, leaf, NULL);
                            blob r = chain_of(1, "test-ca");
                            ksl_ctx_set_roots(sc, r.buf, r.len);
                            free(r.buf);
                            ksl_ctx_set_option(sc, KSL_OPT_CLIENT_CERT, KSL_CLIENT_CERT_REQUIRED);
                        }
                        uint8_t pins[64];
                        size_t len = pins_of(pins, x->n, names);
                        ksl_ctx *judge = server_judges ? sc : cc;
                        CHECK(ksl_ctx_set_pins(judge, pins, len, scope) == KSL_OK, "pins taken");
                        if (generic)
                            ksl_ctx_set_option(judge, KSL_OPT_GENERIC_ALERTS, 1);
                        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
                        ksl_ssl *who = server_judges ? s : c, *peer = server_judges ? c : s;
                        int r = tcp_pump(c, s, NULL, NULL), sent = 0, got = 0,
                            passes = scope == KSL_PINS_LEAF ? x->leaf : x->chain && !(above && server_judges);
                        uint32_t code = last_code(who, &sent);
                        last_code(peer, &got);
                        char what[200];
                        snprintf(what, sizeof what, "TLS 1.%d, %s judges, %s, %s%s", tls12 ? 2 : 3,
                                 server_judges ? "the server" : "the client", x->what,
                                 scope == KSL_PINS_LEAF ? "leaf" : "chain", generic ? ", generic alerts" : "");
                        int ok = passes ? r == KSL_OK && c->done && s->done
                                        : r == KSL_ERROR && code == KSL_E_PIN_MISMATCH && !who->done &&
                                              (tls12 || !server_judges ? !peer->done : 1) &&
                                              sent == (generic ? SSL_AD_HANDSHAKE_FAILURE : SSL_AD_BAD_CERTIFICATE) &&
                                              got == (sent | 0x100) && verify_error_of(who) == X509_V_ERR_CERT_REJECTED;
                        CHECK(ok, what);
                        if (!ok)
                            printf("  %s: r=%d code=%x sent=%d got=%d done=%d/%d\n", what, r, code, sent, got, c->done,
                                   s->done);
                        CHECK(ksl_ssl_get_peer_chain(who, KSL_CHAIN_VALIDATED, -1, NULL, 0, NULL) ==
                                  (server_judges ? 2 : 3),
                              "the chain judged stays readable, refused or not");
                        ksl_ssl_free(c);
                        ksl_ssl_free(s);
                        ksl_ctx_free(cc);
                        ksl_ctx_free(sc);
                    }
    /* a pin never stands in for trust or for the name (AND, ADR-0011) */
    for (int name = 0; name < 2; name++) {
        ksl_ctx *cc = client_ctx(name ? "test-ca" : "other-ca", KSL_VERIFY_OPENSSL), *sc = server_ctx("server");
        uint8_t pins[32];
        const char *const leaf[] = {"server"};
        ksl_ctx_set_pins(cc, pins, pins_of(pins, 1, leaf), KSL_PINS_CHAIN);
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        if (name)
            ksl_ssl_set(c, KSL_SET_VERIFY_NAME, (const uint8_t *)"other.test", sizeof "other.test" - 1);
        int r = tcp_pump(c, s, NULL, NULL), sent = 0;
        uint32_t code = last_code(c, &sent);
        CHECK(r == KSL_ERROR && !c->done && code != KSL_E_PIN_MISMATCH &&
                  verify_error_of(c) ==
                      (name ? X509_V_ERR_HOSTNAME_MISMATCH : X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY),
              name ? "negative: a pinned leaf for another name is refused for its name"
                   : "negative: a pinned leaf of an untrusted CA is refused for its issuer");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
        ksl_ctx_free(cc);
        ksl_ctx_free(sc);
    }
    /* what the setter refuses */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
    uint8_t pins[64] = {0};
    CHECK(ksl_ctx_set_pins(cc, NULL, 32, KSL_PINS_LEAF) == KSL_ERROR &&
              ksl_ctx_set_pins(cc, pins, 0, KSL_PINS_LEAF) == KSL_ERROR &&
              ksl_ctx_set_pins(cc, pins, 33, KSL_PINS_LEAF) == KSL_ERROR &&
              ksl_ctx_set_pins(cc, pins, 32, 0) == KSL_ERROR && ksl_ctx_set_pins(cc, pins, 32, 3) == KSL_ERROR,
          "negative: no pins, a cut digest, an unknown scope");
    CHECK(ksl_ctx_set_pins(cc, pins, 64, KSL_PINS_CHAIN) == KSL_OK && ksl_ctx_freeze(cc) == KSL_OK &&
              ksl_ctx_set_pins(cc, pins, 32, KSL_PINS_LEAF) == KSL_ERROR,
          "negative: a frozen context keeps its pins");
    ksl_ctx_free(cc);
    END();
}

/* A server that verifies its clients against [root], with [pin]'s leaf pinned when given */
static ksl_ctx *client_auth_ctx(const char *root, const char *pin) {
    ksl_ctx *c = server_ctx("server");
    blob r = chain_of(1, root);
    ksl_ctx_set_roots(c, r.buf, r.len);
    free(r.buf);
    ksl_ctx_set_option(c, KSL_OPT_CLIENT_CERT, KSL_CLIENT_CERT_REQUIRED);
    if (pin) {
        uint8_t p[32];
        ksl_ctx_set_pins(c, p, pins_of(p, 1, &pin), KSL_PINS_LEAF);
    }
    return c;
}
/* Runs a handshake up to the server's first flight, tells the server that its client CA is [now], and goes on */
static int replaced_midway(ksl_ssl *c, ksl_ssl *s, ksl_ctx *now) {
    ksl_drive(c);
    shuttle(c, s);
    ksl_drive(s);
    if (ksl_ssl_set_client_ca(s, now) != KSL_OK)
        return KSL_WANT_READ;
    shuttle(s, c);
    return tcp_pump(c, s, NULL, NULL);
}
/* RFC 9846 section 6.2, RFC 5246 section 7.2.2: a client CA replaced while the client's flight was on its way decides with the
   certificate, so the client reads why it was refused, a TLS 1.2 one too */
static void test_client_ca_replaced_during_the_handshake(void) {
    SECTION("tcp_client_ca_replaced_during_the_handshake");
    static const struct {
        const char *what, *from, *root, *pin;
        int alert, x509; /* 0: passes; the client sends its root too */
        uint32_t code;
    } cases[] = {
        {"the same CA", "test-ca", "test-ca", NULL, 0, 0, 0},
        {"another CA", "test-ca", "other-ca", NULL, SSL_AD_UNKNOWN_CA, X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN, 0},
        {"the CA before it did not have the client's", "other-ca", "test-ca", NULL, SSL_AD_UNKNOWN_CA,
         X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN, 0},
        {"the same CA, the client's pin", "test-ca", "test-ca", "client", 0, 0, 0},
        {"the same CA, another pin", "test-ca", "test-ca", "server", SSL_AD_BAD_CERTIFICATE, X509_V_ERR_CERT_REJECTED,
         KSL_E_PIN_MISMATCH},
    };
    for (int tls12 = 0; tls12 < 2; tls12++)
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = client_auth_ctx(cases[i].from, NULL),
                    *now = client_auth_ctx(cases[i].root, cases[i].pin);
            identity_of(cc, "client", NULL);
            versions(cc, sc, tls12);
            ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
            int r = replaced_midway(c, s, now), sent = 0, got = 0;
            uint32_t code = last_code(s, &sent);
            last_code(c, &got);
            char what[200];
            snprintf(what, sizeof what, "%sTLS 1.%d: %s", cases[i].alert ? "negative: " : "", tls12 ? 2 : 3,
                     cases[i].what);
            int ok = !cases[i].alert ? r == KSL_OK && c->done && s->done
                                     : r == KSL_ERROR && !s->done && sent == cases[i].alert && got == (sent | 0x100) &&
                                           verify_error_of(s) == cases[i].x509 &&
                                           (cases[i].code == 0 || code == cases[i].code) && !(tls12 && c->done);
            CHECK(ok, what);
            if (!ok)
                printf("  %s: r=%d code=%x sent=%d got=%d done=%d/%d\n", what, r, code, sent, got, c->done, s->done);
            ksl_ssl_free(c);
            ksl_ssl_free(s);
            ksl_ctx_free(cc);
            ksl_ctx_free(sc);
            ksl_ctx_free(now);
        }
    /* replaced again: the last one decides; taken away: the session's own alone */
    ksl_ctx *cc = client_ctx("test-ca", KSL_VERIFY_OPENSSL), *sc = client_auth_ctx("test-ca", NULL),
            *other = client_auth_ctx("other-ca", NULL), *same = client_auth_ctx("test-ca", NULL);
    identity_of(cc, "client", NULL);
    for (int i = 0; i < 2; i++) {
        ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
        CHECK(ksl_ssl_set_client_ca(s, other) == KSL_OK, "a first replacement");
        CHECK(replaced_midway(c, s, i ? same : NULL) == KSL_OK,
              i ? "the last replacement decides" : "NULL takes it away");
        ksl_ssl_free(c);
        ksl_ssl_free(s);
    }
    /* a ticket from before runs a full handshake, whose certificate passes both. Every ticket here is offered once: one that was
       used resumes nothing whatever the CA, so the refusal and its control each take a fresh one */
    uint8_t keys[80], buf[16], reused = 9;
    for (int i = 0; i < 80; i++)
        keys[i] = (uint8_t)(i * 7 + 3);
    size_t n;
    for (int k = 0; k < 4; k++) {
        int tls12 = k / 2, replaced = k % 2 == 0;
        ksl_ctx *tc = client_auth_ctx("test-ca", NULL), *rc = client_ctx("test-ca", KSL_VERIFY_OPENSSL);
        identity_of(rc, "client", NULL);
        versions(rc, tc, tls12);
        ksl_ctx_set_option(tc, KSL_OPT_NUM_TICKETS, 1);
        ksl_ctx_set_ticket_keys(tc, keys, 1);
        ksl_session *sess = NULL;
        for (int offered = 0; offered < 2; offered++) {
            ksl_ssl *c = tcp_client(rc, "server.test"), *s = ksl_ssl_new(tc, KSL_MODE_TCP);
            if (offered)
                CHECK(ksl_ssl_set_session(c, sess) == KSL_OK, "a ticket never used is offered");
            if (offered && replaced)
                CHECK(ksl_ssl_set_client_ca(s, same) == KSL_OK, "the CA replaced");
            CHECK(tcp_pump(c, s, NULL, NULL) == KSL_OK &&
                      ksl_ssl_get(s, KSL_GET_SESSION_REUSED, &reused, 1, &n) == KSL_OK &&
                      reused == (offered && !replaced),
                  !offered   ? "a full handshake for the ticket"
                  : replaced ? "negative: a ticket under a replaced CA resumes nothing"
                             : "control: the ticket resumes under the CA it was issued under");
            if (!offered) {
                ksl_tcp_read(c, buf, sizeof buf, &n);
                sess = ksl_ssl_get1_session(c);
                CHECK(sess != NULL, "a ticket");
            }
            ksl_ssl_free(c);
            ksl_ssl_free(s);
        }
        ksl_session_free(sess);
        ksl_ctx_free(tc);
        ksl_ctx_free(rc);
    }
    /* a server's business only */
    ksl_ssl *c = tcp_client(cc, "server.test"), *s = ksl_ssl_new(sc, KSL_MODE_TCP);
    CHECK(ksl_ssl_set_client_ca(c, same) == KSL_ERROR && last_code(c, NULL) == KSL_E_BAD_ARG &&
              ksl_ssl_set_client_ca(s, cc) == KSL_ERROR && last_code(s, NULL) == KSL_E_BAD_ARG,
          "negative: a client session, a client context");
    ksl_ssl_free(c);
    ksl_ssl_free(s);
    ksl_ctx_free(cc);
    ksl_ctx_free(sc);
    ksl_ctx_free(other);
    ksl_ctx_free(same);
    END();
}

void run_tcp(void) {
    test_weak_chain_refused_before_pause();
    test_echo();
    test_truncation();
    test_tls12();
    test_renegotiation_attempt_reported();
    test_client_verification_still_refuses();
    test_client_alert_after_server_hello_is_encrypted();
    test_pins_judged_with_the_certificate();
    test_client_ca_replaced_during_the_handshake();
    test_resumption();
    test_session_of_server_without_sni_ack();
    test_no_early_data_over_tcp();
    test_resumption_bounded();
    test_ticket_lifetime_clamped();
    test_resumption_bounded_by_the_client_certificate();
    test_sni_pause();
    test_sni_override_alpn();
    test_second_hello_other_name();
    test_alpn_policy();
    test_malformed_alpn_is_decode_error();
    test_sni_override_settings_effective();
    test_no_tls12_ticket_without_num_tickets();
    test_session_context();
    test_ticket_bound_to_server_name();
    test_keyless_server_no_tickets();
    test_server_acknowledges_server_name();
    test_key_update_before_record_limit();
    test_record_limit_near();
    test_abort_sends_an_alert();
    test_abort_with_a_chosen_alert();
    test_client_private_extension_is_ignored();
    test_abort_after_pending_messages();
    test_record_limits_per_cipher();
    test_legacy_version_must_be_0303();
    test_key_update_request_waits_for_the_peer();
    test_keylog_bounded();
    test_key_update_epoch_is_bounded();
    test_read_waiting_for_room_says_so();
    test_write_waiting_for_the_peer_says_so();
    test_shutdown_without_room_says_so();
    test_shutdown_sends_what_is_queued_first();
    test_shutdown_waiting_for_the_peer_says_so();
    test_handshake_plaintext_stage();
    test_client_keeps_every_ticket();
    test_default_versions_and_tls12_profile();
    test_tls12_server_suite_choice();
    test_tls12_gcm_nonce_policy();
    test_tls12_gcm_nonce_is_the_sequence_number();
    test_tls12_client_requires_renegotiation_info();
}

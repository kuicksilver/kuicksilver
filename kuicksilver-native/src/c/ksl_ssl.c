/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Sessions: lifecycle, names, getters, pause/resume, drive loop shared by QUIC and TCP modes. */
#include "ksl_internal.h"

extern const OSSL_DISPATCH ksl_quic_dispatch[];

ksl_ssl *ksl_ssl_new(ksl_ctx *c, int mode) {
    ksl_ssl *s = calloc(1, sizeof *s);
    if (!s)
        return NULL;
    s->owner = c;
    s->verify_mode = c->verify_mode;
    s->mode = mode;
    s->rcd_level = -1;
    s->quic_version = 0x00000001u;
    s->ocsp_status = -1;
    s->ssl = SSL_new(c->ctx);
    if (!s->ssl) {
        free(s);
        return NULL;
    }
    SSL_set_ex_data(s->ssl, 1, s);
    if (c->role == KSL_CLIENT)
        SSL_set_connect_state(s->ssl);
    else
        SSL_set_accept_state(s->ssl);
    if (mode == KSL_MODE_QUIC) {
        if (!SSL_set_quic_tls_cbs(s->ssl, ksl_quic_dispatch, s)) {
            SSL_free(s->ssl);
            free(s);
            return NULL;
        }
        /* max_early_data 0xffffffff (RFC 9001 section 4.6.1) on every server session, so each ticket it issues allows 0-RTT */
        if (c->role == KSL_SERVER && c->early_data && !SSL_set_quic_tls_early_data_enabled(s->ssl, 1)) {
            SSL_free(s->ssl);
            free(s);
            return NULL;
        }
    } else {
        BIO *internal = NULL;
        if (!BIO_new_bio_pair(&internal, 0, &s->net, 0)) {
            SSL_free(s->ssl);
            free(s);
            return NULL;
        }
        SSL_set_bio(s->ssl, internal, internal);
        /* a write left pending is retried from another buffer holding the same bytes: the JNI layer copies each call's bytes, and
           ksl_tcp_abort retries from its own copy */
        SSL_set_mode(s->ssl, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        /* one SSL_read_ex handles at most one record that is not application data: with auto-retry it went through every record
           fed, answering each (a HelloRequest draws an alert) past the record limit before ksl could look (ksl_tcp_read) */
        SSL_clear_mode(s->ssl, SSL_MODE_AUTO_RETRY);
    }
    if (!ksl_ech_ssl_init(s)) {
        SSL_free(s->ssl);
        BIO_free(s->net);
        free(s);
        return NULL;
    }
    /* for the session's life: TCP (KeyUpdate accounting), a client (its ServerHello, and every NewSessionTicket's early_data), a
       server that asks for a client certificate (the CompressedCertificate it may get, KSL_GET_CERT_COMPRESSION) */
    if (mode == KSL_MODE_TCP || c->role == KSL_CLIENT || c->client_cert_mode != KSL_CLIENT_CERT_NONE) {
        SSL_set_msg_callback(s->ssl, ksl_msg_cb);
        SSL_set_msg_callback_arg(s->ssl, s);
    }
    ksl_live_add(KSL_LIVE_SSL, 1);
    return s;
}
void ksl_ssl_free(ksl_ssl *s) {
    if (!s)
        return;
    ksl_live_add(KSL_LIVE_SSL, -1);
    SSL_set_shutdown(s->ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN); /* keeps the session resumable */
    SSL_free(s->ssl);
    BIO_free(s->net);
    for (int i = 0; i < s->new_sessions_n; i++)
        SSL_SESSION_free(s->new_sessions[i]);
    SSL_SESSION_free(s->offered_session);
    if (s->pending_write) {
        OPENSSL_cleanse(s->pending_write, s->pending_write_len);
        free(s->pending_write);
    }
    for (int i = 0; i < KSL_NLEVELS; i++) {
        free(s->in[i].buf);
        free(s->stash[i].buf);
    }
    while (s->qh != s->qt) {
        if (s->q[s->qh].type == KSL_EV_KEY)
            ksl_key_free(s->q[s->qh].key);
        free(s->qbuf[s->qh]);
        s->qh = (s->qh + 1) % KSL_EVQ;
    }
    free(s->last_popped);
    free(s->tp);
    free(s->ocsp_staple);
    free(s->verify_host);
    free(s->verify_ip);
    sk_X509_pop_free(s->presented_chain, X509_free);
    sk_X509_pop_free(s->validated_chain, X509_free);
    X509_free(s->issuer_candidate);
    if (s->keylog) {
        OPENSSL_cleanse(s->keylog, s->keylog_cap);
        free(s->keylog);
    }
    free(s);
}
static int set_sni(ksl_ssl *s, const char *host) {
    if (!host || !*host)
        return ksl_ssl_fail(s, KSL_E_BAD_ARG, "ksl: empty SNI"), s->fatal = 0, KSL_ERROR;
    return SSL_set_tlsext_host_name(s->ssl, host) == 1
               ? KSL_OK
               : (ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: SNI rejected"), KSL_ERROR);
}
static char *dup_str(const char *s) {
    size_t n = strlen(s) + 1;
    char *d = malloc(n);
    if (d)
        memcpy(d, s, n);
    return d;
} /* portable duplicate (C11) */
static int ascii_host(const char *n) {
    for (; *n; n++)
        if ((unsigned char)*n >= 0x80 || *n == ' ')
            return 0;
    return 1;
}
static int set_verify_name(ksl_ssl *s, const char *name) {
    if (!name || !*name || !ascii_host(name)) {
        ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: verify name must be a non-empty ASCII host or IP literal");
        return KSL_ERROR;
    }
    if (s->ech_set &&
        !SSL_in_before(s->ssl)) { /* after a rejection the outer handshake is checked against the public_name */
        ksl_ssl_set_error(s, KSL_E_TOO_LATE,
                          "ksl: the verify name of an ECH session is set before the handshake starts");
        return KSL_ERROR;
    }
    if (s->ech_set) { /* ECH names a host (RFC 9849 section 6.1): an IP literal is refused before anything changes */
        X509_VERIFY_PARAM *probe = X509_VERIFY_PARAM_new();
        int ip = probe != NULL && X509_VERIFY_PARAM_set1_ip_asc(probe, name) == 1;
        X509_VERIFY_PARAM_free(probe);
        ERR_clear_error();
        if (ip || probe == NULL) {
            ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: ECH needs a host name, not an IP literal, as the verify name");
            return KSL_ERROR;
        }
    }
    X509_VERIFY_PARAM *p = SSL_get0_param(s->ssl);
    s->verify_flags = X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
    X509_VERIFY_PARAM_set_hostflags(p, s->verify_flags);
    free(s->verify_host);
    free(s->verify_ip);
    s->verify_host = s->verify_ip = NULL;
    s->verify_name_set = 0;
    /* set1_host replaces only the host list and set1_ip only the address: a previous identifier of the other type would stay and be checked too */
    X509_VERIFY_PARAM_set1_host(p, NULL, 0);
    X509_VERIFY_PARAM_set1_ip(p, NULL, 0);
    ERR_clear_error();
    if (X509_VERIFY_PARAM_set1_ip_asc(p, name) == 1) {
        s->verify_ip = dup_str(name);
        s->verify_name_set = 1;
        return KSL_OK;
    } /* IP-ID: no SNI (RFC 6066 section 3) */
    ERR_clear_error();
    if (X509_VERIFY_PARAM_set1_host(p, name, 0) != 1) {
        ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: host name rejected");
        return KSL_ERROR;
    }
    s->verify_host = dup_str(name);
    s->verify_name_set = 1;
    return KSL_OK;
}
int ksl_ssl_set(ksl_ssl *s, int what, const uint8_t *data, size_t len) {
    ERR_clear_error();
    switch (what) {
    case KSL_SET_SNI:
    case KSL_SET_VERIFY_NAME: {
        if (!data || len == 0 || len > 255 || memchr(data, 0, len)) {
            ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: name must be 1..255 bytes without NUL");
            return KSL_ERROR;
        }
        char name[256];
        memcpy(name, data, len);
        name[len] = 0;
        return what == KSL_SET_SNI ? set_sni(s, name) : set_verify_name(s, name);
    }
    case KSL_SET_ECH_CONFIG_LIST:
        return ksl_ech_set_config_list(s, data, len);
    case KSL_SET_QUIC_VERSION: {
        if (!data || len != 4) {
            ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: QUIC version is 4 bytes");
            return KSL_ERROR;
        }
        uint32_t v = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) | ((uint32_t)data[2] << 8) | data[3];
        if (v != 0x00000001u && v != 0x6b3343cfu) {
            ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: unknown QUIC version");
            return KSL_ERROR;
        }
        if (s->hs_keys) {
            ksl_ssl_set_error(s, KSL_E_TOO_LATE, "ksl: QUIC version is fixed once Handshake keys exist");
            return KSL_ERROR;
        }
        s->quic_version = v;
        return KSL_OK;
    }
    case KSL_SET_EARLY_CONTEXT:
        if (s->owner->role != KSL_SERVER) {
            ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: early context is server-only");
            return KSL_ERROR;
        }
        if (!data || len == 0 || len > sizeof s->early_ctx) {
            ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: early context is 1..64 bytes");
            return KSL_ERROR;
        }
        memcpy(s->early_ctx, data, len);
        s->early_ctx_len = len;
        return KSL_OK;
    case KSL_SET_EARLY_DATA:
        if (!data || len != 1 || s->mode != KSL_MODE_QUIC) {
            ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: early data flag is 1 byte, QUIC only");
            return KSL_ERROR;
        }
        if (s->owner->role == KSL_SERVER) {
            if (!s->owner->early_data) {
                ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED, "ksl: the context does not accept early data");
                return KSL_ERROR;
            }
            s->early_allow = data[0] != 0;
            return KSL_OK;
        }
        if (!data[0])
            return KSL_OK;
        /* the name byte for byte, as OpenSSL's client checks it once the handshake runs (tls_construct_ctos_early_data): a name
           that differs in case only would fail the handshake instead of going without 0-RTT */
        {
            SSL_SESSION *sess = SSL_get_session(s->ssl);
            const char *was = sess ? SSL_SESSION_get0_hostname(sess) : NULL,
                       *now = SSL_get_servername(s->ssl, TLSEXT_NAMETYPE_host_name);
            if (was && (!now || strcmp(was, now) != 0)) {
                ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED,
                                  "ksl: no early data under another server name than the ticket's");
                return KSL_ERROR;
            }
        }
        /* RFC 9846 section 4.2.2: after a HelloRetryRequest the second ClientHello comes without early_data. OpenSSL's QUIC TLS
           client (first seen with 3.5; the copy is kept for the pinned 4.x) keeps offering it there (its early data state
           stays SSL_EARLY_DATA_CONNECTING, so tls_construct_ctos_early_data sends it again, and the server answers
           illegal_parameter), unless the session's max_early_data is 0. The session offered is shared with other holders and threads: this connection offers a copy of its own, which ksl_msg_cb may clear. */
        {
            SSL_SESSION *own = SSL_get_session(s->ssl) ? SSL_SESSION_dup(SSL_get_session(s->ssl)) : NULL;
            int ok = own && SSL_set_session(s->ssl, own) == 1;
            SSL_SESSION_free(own);
            if (!ok) {
                ERR_clear_error();
                ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED, "ksl: no session of its own for early data");
                return KSL_ERROR;
            }
            s->early_session = own; /* OpenSSL holds it now */
        }
        if (!SSL_set_quic_tls_early_data_enabled(s->ssl, 1)) {
            ERR_clear_error();
            ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED, "ksl: the session does not allow early data");
            return KSL_ERROR;
        }
        return KSL_OK;
    case KSL_SET_ISSUER_CANDIDATE: {
        if (s->owner->role != KSL_CLIENT || !data || len == 0 || len > LONG_MAX) {
            ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: an issuer candidate is a client's DER certificate");
            return KSL_ERROR;
        }
        const unsigned char *p = data;
        X509 *x = d2i_X509(NULL, &p, (long)len);
        if (x == NULL || p != data + len) {
            X509_free(x);
            ERR_clear_error();
            ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: the issuer candidate is not one DER certificate");
            return KSL_ERROR;
        }
        X509_free(s->issuer_candidate);
        s->issuer_candidate = x;
        return KSL_OK;
    }
    case KSL_SET_OCSP_RESPONSE: {
        /* 2^24-5: the response, its status_type and its 3-byte length fill a TLS 1.2 CertificateStatus message */
        if (s->owner->role != KSL_SERVER || (len > 0 && !data) || len > (1u << 24) - 5) {
            ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: an OCSP response is server-only, 0..2^24-5 bytes");
            return KSL_ERROR;
        }
#ifdef OPENSSL_NO_OCSP
        ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED, "ksl: built without OCSP (OpenSSL no-ocsp)");
        return KSL_ERROR;
#endif
        /* before the handshake, or during the SNI pause: the identity an override brings gets its own response */
        if (SSL_in_before(s->ssl) != 1 && s->sni_pending != 1) {
            ksl_ssl_set_error(s, KSL_E_TOO_LATE,
                              "ksl: the OCSP response is set before the handshake or during the SNI pause");
            return KSL_ERROR;
        }
        uint8_t *copy = NULL;
        if (len > 0) {
            copy = malloc(len);
            if (!copy) {
                ksl_ssl_set_error(s, KSL_E_NO_MEMORY, "ksl: no memory for the OCSP response");
                return KSL_ERROR;
            }
            memcpy(copy, data, len);
        }
        free(s->ocsp_staple);
        s->ocsp_staple = copy;
        s->ocsp_staple_len = len;
        return KSL_OK;
    }
    default:
        ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: unknown setter");
        return KSL_ERROR;
    }
}
static int copy_out(uint8_t *out, size_t cap, size_t *len, const void *src, size_t n) {
    if (len)
        *len = n;
    if (n > cap)
        return KSL_ERROR;
    if (n)
        memcpy(out, src, n);
    return KSL_OK;
}
int ksl_ssl_get(ksl_ssl *s, int what, uint8_t *out, size_t cap, size_t *len) {
    ERR_clear_error();
    if (s->fatal && what != KSL_GET_VERSION && what != KSL_GET_KEYLOG && what != KSL_GET_QUIC_PENDING &&
        what != KSL_GET_ECH_STATUS && what != KSL_GET_ECH_RETRY_CONFIGS && what != KSL_GET_VERIFY_NAME) {
        ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED, "ksl: session failed");
        return KSL_ERROR;
    }
    switch (what) {
    case KSL_GET_ALPN: {
        const unsigned char *a;
        unsigned l;
        SSL_get0_alpn_selected(s->ssl, &a, &l);
        return copy_out(out, cap, len, a, l);
    }
    case KSL_GET_VERSION: {
        int v = SSL_version(s->ssl);
        uint8_t b[2] = {(uint8_t)(v >> 8), (uint8_t)v};
        return copy_out(out, cap, len, b, 2);
    }
    case KSL_GET_CHANNEL_BINDING: {
        uint8_t cb[32];
        if (SSL_version(s->ssl) < TLS1_3_VERSION && !SSL_get_extms_support(s->ssl)) {
            ksl_ssl_set_error(s, KSL_E_EMS_REQUIRED, "ksl: tls-exporter needs extended master secret");
            return KSL_ERROR;
        }
        if (SSL_export_keying_material(s->ssl, cb, 32, "EXPORTER-Channel-Binding", 24, (const unsigned char *)"", 0,
                                       1) != 1) {
            ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED, "ksl: exporter failed");
            return KSL_ERROR;
        }
        return copy_out(out, cap, len, cb, 32);
    }
    case KSL_GET_KEYLOG: {
        int rc = copy_out(out, cap, len, s->keylog, s->keylog_len);
        if (rc == KSL_OK && s->keylog) {
            OPENSSL_cleanse(s->keylog, s->keylog_len);
            s->keylog_len = 0;
        }
        return rc;
    }
    case KSL_GET_SESSION_REUSED: {
        uint8_t b = SSL_session_reused(s->ssl) ? 1 : 0;
        return copy_out(out, cap, len, &b, 1);
    }
    case KSL_GET_EMS: {
        uint8_t b = SSL_get_extms_support(s->ssl) == 1;
        return copy_out(out, cap, len, &b, 1);
    }
    case KSL_GET_QUIC_PENDING: {
        uint8_t b[4 * KSL_NLEVELS];
        for (int l = 0; l < KSL_NLEVELS; l++) {
            uint32_t v = (uint32_t)ksl_quic_pending(s, l);
            b[4 * l] = (uint8_t)(v >> 24);
            b[4 * l + 1] = (uint8_t)(v >> 16);
            b[4 * l + 2] = (uint8_t)(v >> 8);
            b[4 * l + 3] = (uint8_t)v;
        }
        return copy_out(out, cap, len, b, sizeof b);
    }
    case KSL_GET_QUIC_VERSION: {
        uint32_t v = s->quic_version;
        uint8_t b[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
        return copy_out(out, cap, len, b, 4);
    }
    case KSL_GET_EARLY_DATA: {
        int st = SSL_get_early_data_status(s->ssl);
        uint8_t b = st == SSL_EARLY_DATA_ACCEPTED ? 2 : st == SSL_EARLY_DATA_REJECTED ? 1 : 0;
        return copy_out(out, cap, len, &b, 1);
    }
    case KSL_GET_OCSP_STATUS: {
        uint8_t b[9] = {s->ocsp_status < 0 ? 0xff : (uint8_t)s->ocsp_status};
        uint64_t u = s->ocsp_status < 0 ? 0 : (uint64_t)s->ocsp_until;
        for (int i = 0; i < 8; i++)
            b[1 + i] = (uint8_t)(u >> (56 - 8 * i));
        return copy_out(out, cap, len, b, sizeof b);
    }
    case KSL_GET_GROUP: {
        /* the group of this handshake's key exchange (OpenSSL: the TLS 1.3 key share once taken, else the session's), none before the
           ServerHello. A TLS 1.2 abbreviated handshake runs no key exchange, but OpenSSL reports the group of the full handshake the
           session came from (kept in the session): none then. (TLS 1.3 psk_ke would do the same; ksl never allows it, OpenSSL's
           default without SSL_OP_ALLOW_NO_DHE_KEX.) */
        int nid = SSL_get_negotiated_group(s->ssl);
        int abbreviated = SSL_version(s->ssl) < TLS1_3_VERSION && SSL_session_reused(s->ssl);
        int id = nid && !abbreviated ? ksl_group_id_of_name(SSL_get0_group_name(s->ssl)) : 0;
        uint8_t b[2] = {(uint8_t)(id >> 8), (uint8_t)id};
        return copy_out(out, cap, len, b, id ? 2 : 0);
    }
    case KSL_GET_RENEGOTIATION: {
        uint8_t b = s->renegotiations > 0;
        return copy_out(out, cap, len, &b, 1);
    }
    case KSL_GET_RECORD_LIMIT_NEAR: {
        uint8_t b = (uint8_t)ksl_tcp_record_limit_near(s);
        return copy_out(out, cap, len, &b, 1);
    }
    case KSL_GET_ECH_STATUS: {
        uint8_t b = (uint8_t)ksl_ech_status(s);
        return copy_out(out, cap, len, &b, 1);
    }
    case KSL_GET_ECH_RETRY_CONFIGS: {
        size_t n = 0;
        int r = ksl_ech_retry_configs(s, out, cap, &n);
        if (len)
            *len = n;
        return r;
    }
    case KSL_GET_VERIFY_NAME: {
        const char *n = s->verify_ip ? s->verify_ip : ksl_verify_host(s);
        return copy_out(out, cap, len, (const uint8_t *)n, n ? strlen(n) : 0);
    }
    case KSL_GET_CERT_COMPRESSORS: {
        uint8_t b = (uint8_t)ksl_cert_compressors();
        return copy_out(out, cap, len, &b, 1);
    }
    case KSL_GET_HANDSHAKE_PLAINTEXT: {
        /* TLS 1.3 protects from the ServerHello on, TLS 1.2 from our ChangeCipherSpec (app_keys_out); SSL_WRITING: OpenSSL holds the
           rest of a record whose start is already out */
        uint8_t b = s->mode == KSL_MODE_TCP && !s->done && !s->fatal && !s->app_keys_out &&
                    !(s->server_hello && SSL_version(s->ssl) >= TLS1_3_VERSION) && SSL_want(s->ssl) != SSL_WRITING;
        return copy_out(out, cap, len, &b, 1);
    }
    case KSL_GET_CERT_COMPRESSION: {
        uint8_t b[2] = {(uint8_t)(s->peer_cert_comp >> 8), (uint8_t)s->peer_cert_comp};
        return copy_out(out, cap, len, b, 2);
    }
    default:
        ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: unknown getter");
        return KSL_ERROR;
    }
}
int ksl_ssl_get_peer_chain(ksl_ssl *s, int which, int idx, uint8_t *out, size_t cap, size_t *len) {
    STACK_OF(X509) *chain = which == KSL_CHAIN_VALIDATED ? s->validated_chain : s->presented_chain;
    X509 *single = NULL;
    if (!chain || sk_X509_num(chain) == 0)
        single = SSL_get0_peer_certificate(s->ssl); /* resumed session: only the leaf survives in the session */
    int count = chain && sk_X509_num(chain) ? sk_X509_num(chain) : (single ? 1 : 0);
    if (idx < 0)
        return count;
    if (idx >= count) {
        ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: chain index out of range");
        return KSL_ERROR;
    }
    unsigned char *der = NULL;
    int l = i2d_X509(single ? single : sk_X509_value(chain, idx), &der);
    if (l < 0)
        return KSL_ERROR;
    int rc = copy_out(out, cap, len, der, (size_t)l);
    OPENSSL_free(der);
    return rc;
}
int ksl_ssl_verify_resume(ksl_ssl *s, int accept, int alert) {
    if (s->verify_pending != 1) {
        ksl_ssl_set_error(s, KSL_E_NOT_PAUSED, "ksl: no verification is pending");
        return KSL_ERROR;
    }
    s->verify_pending = 2;
    s->verify_decision = accept;
    s->verify_alert = alert;
    return KSL_OK;
}
int ksl_ssl_export_keying_material(ksl_ssl *s, uint8_t *out, size_t out_len, const char *label, size_t label_len,
                                   const uint8_t *context, size_t context_len) {
    if (!s->done) {
        ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED, "ksl: exporter before the handshake completed");
        return KSL_ERROR;
    }
    ERR_clear_error();
    if (SSL_export_keying_material(s->ssl, out, out_len, label, label_len, context, context_len, context != NULL) !=
        1) {
        ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED, "ksl: exporter failed");
        return KSL_ERROR;
    }
    return KSL_OK;
}
/* Each session handed out carries the verify mode of the session it came from (ex data, KSL_VERIFY_* + 1), and ksl_ssl_set_session
   resumes one made without verification only where verification is off as well: a resumed handshake carries no Certificate, so
   nothing would verify the server there. KSL_VERIFY_PAUSE and KSL_VERIFY_OPENSSL both verify; Kotlin's cache key binds a ticket to
   its trust configuration besides (and re-verifies the cached chain, ksl_ctx_verify_chain). */
static CRYPTO_ONCE session_mode_once = CRYPTO_ONCE_STATIC_INIT;
static int session_mode_idx = -1;
static void session_mode_index(void) {
    session_mode_idx = SSL_SESSION_get_ex_new_index(0, NULL, NULL, NULL, NULL);
}
static int session_mode_ready(void) {
    return CRYPTO_THREAD_run_once(&session_mode_once, session_mode_index) && session_mode_idx >= 0;
}
/* A session keeps the stamp it got when it was first handed out: a TLS 1.2 resumption (or TLS 1.3 before the first ticket) hands out
   the very SSL_SESSION that was set, which other holders share. Stamping it again would let a client without verification turn a
   verified session into one made without verification for all of them, and write its ex data while another thread reads it in
   ksl_ssl_set_session (review 2026-10-28 T-N1). A new session (a ticket, a full handshake's) has no stamp yet and gets this one's. */
static void stamp_session(ksl_ssl *s, SSL_SESSION *sess) {
    if (session_mode_ready() && SSL_SESSION_get_ex_data(sess, session_mode_idx) == NULL)
        (void)SSL_SESSION_set_ex_data(sess, session_mode_idx, (void *)(intptr_t)(s->verify_mode + 1));
}
/* A session other than the one this client offered (a ticket received on this connection) takes the ALPN protocol this connection
   negotiated. RFC 8446 section 4.2.10: the parameters of 0-RTT data, ALPN among them, "are those associated with the PSK in use",
   for a ticket "those which were negotiated in the connection which established the PSK". An OpenSSL 3.5 client copies a ticket
   received on a resumed connection from the resumed session, ALPN included (statem_clnt.c, tls_process_new_session_ticket:
   ssl_session_dup), and records the negotiated protocol only in a new session (extensions_clnt.c, tls_parse_stoc_alpn); OpenSSL 4.1
   fixes it (PR 32401). Left so, the ticket of an hq-interop resumption of an h3 ticket says h3: the client offers 0-RTT for h3 and
   aborts with illegal_parameter when the server, right by the ticket's own connection, accepts it under hq-interop (extensions.c,
   final_early_data). The session offered is shared with other holders and keeps its own connection's protocol. 0 when the protocol
   cannot be set (no memory): the caller hands the session out to nobody (ksl_ssl_get1_session), so nothing writes it again while a
   holder reads it. */
static int own_alpn(ksl_ssl *s, SSL_SESSION *sess) {
    if (!s->done || sess == s->offered_session)
        return 1;
    const unsigned char *a = NULL, *had = NULL;
    unsigned al = 0;
    size_t hl = 0;
    SSL_get0_alpn_selected(s->ssl, &a, &al);
    SSL_SESSION_get0_alpn_selected(sess, &had, &hl);
    int ok = 1;
    if (al != hl || (al && memcmp(a, had, al) != 0)) {
        ERR_set_mark();
        ok = SSL_SESSION_set1_alpn_selected(sess, al ? a : NULL, al) == 1;
        ERR_pop_to_mark();
    }
    return ok;
}
/* A client's session takes the server name this connection sent when the server did not acknowledge it. RFC 9846 section 4.7.1 binds
   resumption to "the SNI value ... used in the original session", the client's; RFC 6066 section 3 leaves the acknowledgment to a
   server that used the name ("MAY"), and OpenSSL's client records the name only from it (extensions_clnt.c,
   tls_parse_stoc_server_name), so a session from a server that did not (an OpenSSL server without a servername callback: the interop
   servers of ngtcp2, quiche and msquic) had none: ksl_ssl_set_session refused it under its own name, and would have offered it
   without one. The name sent is SSL_get_servername's (TLS 1.3: the connection's, the inner one under an accepted ECH). The session
   offered is shared with other holders and named already (ksl_ssl_set_session). RFC 9846 section 4.3.11: "Clients, however, SHOULD
   store the SNI with the PSK to fulfill the requirements of Section 4.7.1". 0 when the name cannot be set (no memory): the caller hands the session out to nobody, so it is never
   named later while a holder reads it, nor offered without its name. */
static int own_hostname(ksl_ssl *s, SSL_SESSION *sess) {
    if (!s->done || sess == s->offered_session || s->owner->role != KSL_CLIENT ||
        SSL_SESSION_get0_hostname(sess) != NULL)
        return 1;
    const char *sent = SSL_get_servername(s->ssl, TLSEXT_NAMETYPE_host_name);
    if (sent == NULL)
        return 1;
    ERR_set_mark();
    int ok = SSL_SESSION_set1_hostname(sess, sent) == 1;
    ERR_pop_to_mark();
    return ok;
}
/* ksl_session is an SSL_SESSION: reference-counted, its master key cleansed by OpenSSL on the last free (never serialized to Kotlin, so the secret stays in native memory) */
ksl_session *ksl_ssl_get1_session(ksl_ssl *s) {
    ERR_clear_error();
    if (s->new_sessions_n) { /* TCP client: the tickets in the order they came (ksl_ctx.c new_session_cb), then the current session */
        SSL_SESSION *t = s->new_sessions[0];
        memmove(s->new_sessions, s->new_sessions + 1, (size_t)--s->new_sessions_n * sizeof *s->new_sessions);
        if (!own_alpn(s, t) ||
            !own_hostname(s, t)) { /* no memory: this ticket goes to nobody (own_alpn, own_hostname) */
            SSL_SESSION_free(t);
            return NULL;
        }
        stamp_session(s, t);
        ksl_live_add(KSL_LIVE_SESSION, 1);
        return (ksl_session *)t;
    }
    SSL_SESSION *sess = SSL_get1_session(s->ssl);
    if (sess && !SSL_SESSION_is_resumable(sess)) {
        SSL_SESSION_free(sess);
        sess = NULL;
    }
    if (sess && (!own_alpn(s, sess) || !own_hostname(s, sess))) { /* no memory: the session goes to nobody */
        SSL_SESSION_free(sess);
        sess = NULL;
    }
    if (sess) {
        stamp_session(s, sess);
        ksl_live_add(KSL_LIVE_SESSION, 1);
    }
    return (ksl_session *)sess;
}
/* RFC 9846 section 4.7.1: "Clients MUST only resume if the new SNI value is valid for the server certificate presented in the original
   session". The handshake checked the certificate against the verify name (KSL_SET_VERIFY_NAME), which is the SNI unless the caller
   set another one (a front or a proxy name, TlsConfig.serverName): that SNI was then never checked against the certificate, so it is
   checked here, against the session's leaf and with the verification's host flags. Without verification (KSL_VERIFY_NONE) there is
   no certificate judgment to rest on, and the check is left to the caller. */
static int sni_valid_for_session(ksl_ssl *s, SSL_SESSION *sess, const char *sni) {
    const char *vh = s->verify_ip ? NULL : ksl_verify_host(s);
    if (vh && OPENSSL_strcasecmp(vh, sni) == 0)
        return 1;
    X509 *leaf = SSL_SESSION_get0_peer(sess);
    if (leaf == NULL)
        return 0;
    return ksl_match_name(leaf, sni, NULL, s->verify_flags);
}
int ksl_ssl_set_session(ksl_ssl *s, ksl_session *session) {
    ERR_clear_error();
    if (session && s->verify_mode != KSL_VERIFY_NONE) {
        intptr_t made =
            session_mode_ready() ? (intptr_t)SSL_SESSION_get_ex_data((SSL_SESSION *)session, session_mode_idx) : 0;
        if (made == 0 || made - 1 == KSL_VERIFY_NONE) {
            ksl_ssl_set_error(s, KSL_E_BAD_ARG,
                              "ksl: a session made without verification does not resume where verification is on");
            return KSL_ERROR;
        }
    }
    /* RFC 9846 section 4.7.1: clients "SHOULD only resume if the SNI value matches the one used in the original session" (a server
       declines another name's ticket, RFC 6066 section 3, and OpenSSL's client fails a handshake that offers early data under
       another name: "inconsistent early data sni"). DNS names compare case-insensitively (RFC 4343); no name matches no name. */
    if (session) {
        const char *was = SSL_SESSION_get0_hostname((SSL_SESSION *)session),
                   *now = SSL_get_servername(s->ssl, TLSEXT_NAMETYPE_host_name);
        if ((was == NULL) != (now == NULL) || (was && OPENSSL_strcasecmp(was, now) != 0)) {
            ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: a session of another server name is not resumed");
            return KSL_ERROR;
        }
        if (now && s->verify_mode != KSL_VERIFY_NONE && !sni_valid_for_session(s, (SSL_SESSION *)session, now)) {
            ksl_ssl_set_error(s, KSL_E_BAD_ARG,
                              "ksl: a session is not resumed under a server name its certificate is not valid for");
            return KSL_ERROR;
        }
    }
    if (!session || SSL_set_session(s->ssl, (SSL_SESSION *)session) != 1) {
        ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: session rejected");
        return KSL_ERROR;
    }
    SSL_SESSION_free(s->offered_session);
    s->offered_session = (SSL_SESSION *)session;
    SSL_SESSION_up_ref(s->offered_session);
    s->early_session = NULL; /* the copy KSL_SET_EARLY_DATA made went with the session SSL_set_session replaced */
    return KSL_OK;
}
void ksl_session_free(ksl_session *session) {
    if (session)
        ksl_live_add(KSL_LIVE_SESSION, -1);
    SSL_SESSION_free((SSL_SESSION *)session);
}
int ksl_ssl_new_session_ticket(ksl_ssl *s) {
    ERR_clear_error();
    s->ticket_authorized = 1;
    if (SSL_new_session_ticket(s->ssl) != 1) {
        ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED, "ksl: ticket request failed");
        return KSL_ERROR;
    }
    return KSL_OK;
}
/* RFC 9846 section 4.7.3: "Until receiving a subsequent KeyUpdate from the peer, the sender MUST NOT send another KeyUpdate with
   request_update set to update_requested": while ours is unanswered (ksl_msg_cb clears it on the peer's next KeyUpdate) a request is
   sent as update_not_requested, which still updates our sending key. At the epoch bound no key update is sent at all; the session
   goes on under its last keys (ksl_msg_cb). */
int ksl_ssl_key_update(ksl_ssl *s, int request_peer) {
    ERR_clear_error();
    /* RFC 9001 section 6: "Endpoints MUST NOT send a TLS KeyUpdate message"; QUIC updates its packet keys itself (section 6.1) */
    if (s->mode == KSL_MODE_QUIC) {
        ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED, "ksl: no TLS KeyUpdate in QUIC (RFC 9001 section 6)");
        return KSL_ERROR;
    }
    if (s->key_updates_exhausted) {
        ksl_ssl_set_error(
            s, KSL_E_NOT_SUPPORTED,
            "ksl: no key update: the epoch reached 2^48-1 (RFC 9846 section 4.7.3); the keys stay in use until their record limit");
        return KSL_ERROR;
    }
    int requested = request_peer && !s->update_requested_pending;
    if (SSL_key_update(s->ssl, requested ? SSL_KEY_UPDATE_REQUESTED : SSL_KEY_UPDATE_NOT_REQUESTED) != 1) {
        ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED, "ksl: key update failed");
        return KSL_ERROR;
    }
    if (requested)
        s->update_requested_pending = 1;
    return KSL_OK;
}
int ksl_ssl_client_hello(ksl_ssl *s, ksl_client_hello *out) {
    if (!s->sni_pending) {
        ksl_ssl_set_error(s, KSL_E_NOT_PAUSED, "ksl: not paused at ClientHello");
        return KSL_ERROR;
    }
    memset(out, 0, sizeof *out);
    const unsigned char *p;
    size_t l;
    ksl_client_hello_sni(s->ssl, &out->sni, &out->sni_len);
    if (SSL_client_hello_get0_ext(s->ssl, TLSEXT_TYPE_application_layer_protocol_negotiation, &p, &l) == 1 && l >= 2) {
        out->alpn = p + 2;
        out->alpn_len = l - 2;
    }
    if (SSL_client_hello_get0_ext(s->ssl, TLSEXT_TYPE_signature_algorithms, &p, &l) == 1 && l >= 2) {
        out->sig_algs = p + 2;
        out->sig_algs_len = l - 2;
    }
    return KSL_OK;
}
int ksl_ssl_set_client_ca(ksl_ssl *s, ksl_ctx *now) {
    if (now && (s->owner->role != KSL_SERVER || now->role != KSL_SERVER)) {
        ERR_clear_error();
        ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: a client CA is a server context's, for a server session");
        return KSL_ERROR;
    }
    s->client_ca = now;
    return KSL_OK;
}
int ksl_ssl_sni_resume(ksl_ssl *s, ksl_ctx *override, int alert) {
    if (!s->sni_pending) {
        ksl_ssl_set_error(s, KSL_E_NOT_PAUSED, "ksl: not paused at ClientHello");
        return KSL_ERROR;
    }
    /* the override's settings become the session's (ksl_client_hello_cb, ksl_ctx_apply_to_ssl): a client context's would judge
       client certificates by a client's rules */
    if (override && override->role != KSL_SERVER) {
        ERR_clear_error();
        ksl_ssl_set_error(s, KSL_E_BAD_ARG, "ksl: an SNI override must be a server context");
        return KSL_ERROR;
    }
    s->sni_pending = 2;
    s->sni_override = override;
    s->sni_decision_alert = alert;
    return KSL_OK;
}

/* RFC 9846 section 6.1: user_canceled "MUST be followed by a "close_notify"", and a receiver reads on "until a "close_notify" is
   received": the end is that of any close_notify. SSL_get_error reports SSL_ERROR_ZERO_RETURN only while the last warning alert was
   close_notify, and in TLS 1.3 OpenSSL records user_canceled there and not the close_notify after it (ssl3_read_bytes): it answers
   SSL_ERROR_SYSCALL without an error, as for a transport that ended without one. A fatal alert sets SSL_RECEIVED_SHUTDOWN too, and
   leaves an error and its code (last_alert). */
int ksl_ssl_get_error(ksl_ssl *s, int r) {
    int e = SSL_get_error(s->ssl, r);
    if (e == SSL_ERROR_SYSCALL && !ERR_peek_error() && (SSL_get_shutdown(s->ssl) & SSL_RECEIVED_SHUTDOWN) &&
        (s->last_alert & 0xff) == 0)
        return SSL_ERROR_ZERO_RETURN;
    return e;
}

/* Drives the handshake, then post-handshake messages. The verify name rule (ADR-0011: the host name is always checked by the shared matcher, also after a platform verdict) is enforced here. */
int ksl_drive(ksl_ssl *s) {
    if (s->fatal)
        return KSL_ERROR;
    if (!s->done && s->owner->role == KSL_CLIENT && s->verify_mode != KSL_VERIFY_NONE && !s->verify_name_set)
        return ksl_ssl_fail(s, KSL_E_NO_VERIFY_NAME, "ksl: verify name not set (reference identifier is mandatory)");
    ERR_clear_error();
    int r;
    if (!s->done) {
        ksl_ech_before_handshake(s);
        r = SSL_do_handshake(s->ssl);
        /* A server with early data enabled stops at TLS_ST_EARLY_DATA once its own Finished is out (SSL_do_handshake returns 1, as for
           SSL_read_early_data over TCP); the handshake is complete only with the client's Finished: calling again re-enters it. */
        if (r == 1 && s->owner->role == KSL_SERVER && SSL_get_state(s->ssl) == TLS_ST_EARLY_DATA)
            r = SSL_do_handshake(s->ssl);
        if (r == 1) {
            s->done = 1;
            /* both sides refuse TLS 1.2 without EMS before Finished, with handshake_failure (server_name_cb, ksl_cert_verify_cb): this
               is the last line, for a handshake that reached the end without a certificate to check (a resumption) */
            if (s->mode == KSL_MODE_TCP && SSL_version(s->ssl) < TLS1_3_VERSION && !SSL_get_extms_support(s->ssl))
                return ksl_ssl_fail(s, KSL_E_EMS_REQUIRED, "ksl: TLS 1.2 without extended master secret rejected");
            /* KSL_OPT_ALPN_POLICY is decided at every ClientHello (ksl_client_hello_cb); a handshake that completes without a
               protocol under a context that requires one passed none of those checks: the last line */
            if (s->mode == KSL_MODE_TCP && s->owner->role == KSL_SERVER &&
                s->owner->alpn_policy != KSL_ALPN_POLICY_OPEN) {
                const unsigned char *a;
                unsigned al;
                SSL_get0_alpn_selected(s->ssl, &a, &al);
                if (al == 0) {
                    s->done = 0;
                    return ksl_ssl_fail(s, KSL_E_NOT_SUPPORTED,
                                        "ksl: no application protocol negotiated where one is required");
                }
            }
            /* RFC 9849 sections 5 and 6.2.1: what the server sent in EncryptedExtensions for ECH, checked before the session counts as
               established */
            if (ksl_ech_check_done(s) != KSL_OK) {
                s->done = 0;
                return KSL_ERROR;
            }
            if (s->mode == KSL_MODE_QUIC) {
                /* RFC 9001 section 8.1: "QUIC clients MUST use error 0x0178 to terminate a connection when ALPN negotiation fails"; an
                   OpenSSL client accepts a server that answered without ALPN (the server side is refused in ksl_client_hello_cb) */
                const unsigned char *a;
                unsigned al;
                SSL_get0_alpn_selected(s->ssl, &a, &al);
                if (al == 0) {
                    s->last_alert = SSL_AD_NO_APPLICATION_PROTOCOL;
                    s->done = 0;
                    return ksl_ssl_fail(s, KSL_E_NOT_SUPPORTED,
                                        "ksl: no application protocol negotiated (RFC 9001 section 8.1)");
                }
                ksl_push_event(s, KSL_EV_HANDSHAKE_DONE, NULL, 0);
            }
            return KSL_OK;
        }
    } else {
        size_t n;
        unsigned char dummy[1];
        r = SSL_read_ex(s->ssl, dummy, 0, &n); /* post-handshake processing (QUIC pod) */
        if (r == 1)
            return KSL_OK;
    }
    switch (ksl_ssl_get_error(s, r)) {
    case SSL_ERROR_WANT_READ:
    case SSL_ERROR_WANT_WRITE:
        ERR_clear_error();
        return KSL_WANT_READ;
    case SSL_ERROR_WANT_RETRY_VERIFY:
        ERR_clear_error();
        return KSL_WANT_VERIFY;
    case SSL_ERROR_WANT_CLIENT_HELLO_CB:
        ERR_clear_error();
        return KSL_WANT_SNI;
    case SSL_ERROR_ZERO_RETURN:
        ERR_clear_error();
        return KSL_EOF;
    case SSL_ERROR_SYSCALL:
        if (!ERR_peek_error())
            return ksl_ssl_fail(s, KSL_E_TRUNCATED, "ksl: unexpected EOF"); /* fallthrough */
    default:
        if (s->ems_refused)
            return ksl_ssl_fail(s, KSL_E_EMS_REQUIRED, "ksl: TLS 1.2 without extended master secret rejected");
        if (s->pin_refused)
            return ksl_ssl_fail(s, KSL_E_PIN_MISMATCH, "ksl: no pin matches the certificate chain");
        s->fatal = 1;
        ksl_ssl_set_error(s, KSL_E_NOT_SUPPORTED, "ksl: handshake failed");
        ksl_ech_check_failed(
            s); /* after our ech_required: the ECH error RFC 9849 has the client report instead, if any */
        return KSL_ERROR;
    }
}

/* Whether a ServerHello (handshake header included) carries extended_master_secret (RFC 9846 appendix D). */
static int server_hello_has_ems(const uint8_t *m, size_t len) {
    size_t off = 4 + 2 + 32;
    if (len < off + 1)
        return 0;              /* header, legacy_version, random */
    off += 1 + m[off] + 2 + 1; /* session id, cipher suite, compression method */
    if (len < off + 2)
        return 0;
    size_t end = off + 2 + (((size_t)m[off] << 8) | m[off + 1]);
    if (end > len)
        return 0;
    for (off += 2; off + 4 <= end;) {
        unsigned type = ((unsigned)m[off] << 8) | m[off + 1];
        size_t l = ((size_t)m[off + 2] << 8) | m[off + 3];
        if (type == TLSEXT_TYPE_extended_master_secret)
            return 1;
        off += 4 + l;
    }
    return 0;
}
/* Whether the NewSessionTicket message m[0, len) (handshake header included) carries early_data. Layout (RFC 9846 section 4.7.1):
   lifetime(4) age_add(4) nonce<0..255> ticket<1..2^16-1> extensions<0..2^16-2>, each extension type(2) length(2) data. Every read
   stays inside len and inside the body length the header declares; an extension counts only when it lies whole inside the
   extensions block. A malformed message answers 0 (no early data) and is left to OpenSSL, which refuses it. */
int ksl_nst_has_early_data(const uint8_t *m, size_t len) {
    if (!m || len < 4 || m[0] != SSL3_MT_NEWSESSION_TICKET)
        return 0;
    size_t body = ((size_t)m[1] << 16) | ((size_t)m[2] << 8) | m[3], end = 4 + body, off = 4 + 8;
    if (end > len || off + 1 > end)
        return 0;
    off += 1 + (size_t)m[off]; /* nonce */
    if (off + 2 > end)
        return 0;
    off += 2 + (((size_t)m[off] << 8) | m[off + 1]); /* ticket */
    if (off + 2 > end)
        return 0;
    size_t ext_end = off + 2 + (((size_t)m[off] << 8) | m[off + 1]);
    if (ext_end > end)
        return 0;
    int found = 0;
    for (off += 2; off + 4 <= ext_end;) {
        size_t type = ((size_t)m[off] << 8) | m[off + 1], l = ((size_t)m[off + 2] << 8) | m[off + 3];
        if (off + 4 + l > ext_end)
            return 0;
        if (type == TLSEXT_TYPE_early_data)
            found = 1;
        off += 4 + l;
    }
    return off == ext_end && found;
}
/* A client's message callback during the handshake, called with each message before OpenSSL processes it. ServerHello:
   - notes whether it carried extended_master_secret, which ksl_cert_verify_cb needs before Finished (SSL_get_extms_support answers
     only after the handshake);
   - RFC 9846 section 4.2.3: "A client which receives a TLS 1.3 Server Hello with a legacy_version value not equal to 0x0303 MUST
     abort the handshake with a protocol_version alert". OpenSSL takes the version from supported_versions and ignores the field;
     ksl disables every version on the session here, so that OpenSSL's own version check, which runs next, aborts with
     protocol_version (a TLS 1.2 ServerHello's legacy_version is its version, which OpenSSL checks itself). */
void ksl_msg_cb(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl, void *arg) {
    ksl_ssl *s = arg;
    const uint8_t *m = buf;
    /* RFC 9846 section 5.5 counts records, not application data: every record written once the handshake is done counts toward
       the sending keys' limit (ksl_tcp.c), alerts and handshake messages included (a TLS 1.2 peer's HelloRequests draw one
       no_renegotiation alert each). OpenSSL 3.5 calls this with SSL3_RT_HEADER once per record it writes (tls_common.c,
       tls_post_encryption_processing_default), before the message callback of what the record carried. */
    if (s->mode == KSL_MODE_TCP && write_p) {
        /* the application keys are ours from the record after our ChangeCipherSpec (TLS 1.2; TLS 1.3's compatibility one changes
           nothing) or after our Finished (TLS 1.3): records count from there, not from the end of the handshake, which comes later
           (a TLS 1.2 side's own Finished, a TLS 1.3 server's tickets written in the same handshake call) */
        if (content_type == SSL3_RT_HEADER && (s->app_keys_out || s->done))
            s->records_sent++;
        else if (content_type == SSL3_RT_CHANGE_CIPHER_SPEC && SSL_version(ssl) < TLS1_3_VERSION)
            s->app_keys_out = 1;
        else if (content_type == SSL3_RT_HANDSHAKE && len >= 1 && m[0] == SSL3_MT_FINISHED &&
                 SSL_version(ssl) >= TLS1_3_VERSION)
            s->app_keys_out = 1;
    }
    /* RFC 9846 section 4.7.3: "sending implementations MUST NOT allow the epoch -- and hence the number of key updates -- to exceed
       2^48-1"; "If a sending implementation receives a KeyUpdate with request_update set to update_requested, it MUST NOT send its
       own KeyUpdate if that would cause it to exceed these limits and SHOULD instead ignore the update_requested flag. This may result
       in an eventual need to terminate the connection when the limits in Section 5.5 are reached." OpenSSL counts nothing and answers
       a request by itself. ksl counts the KeyUpdates it writes; once the last allowed one is written it sends no key update of its
       own any more (ksl_ssl_key_update, count_records), and the session goes on under those keys until their record limit, where
       ksl_tcp_write ends it. A request from the peer that would need one more is turned into update_not_requested here, before
       OpenSSL processes the message (this callback runs first, on the buffer OpenSSL then parses; a KeyUpdate is not part of the
       transcript): OpenSSL updates its receiving key and sends nothing. What the peer sends is never counted ("receiving
       implementations MUST NOT enforce this rule"). */
    /* RFC 9846 section 4.7.3: "implementations may receive an arbitrary number of messages between sending a KeyUpdate with
       request_update set to update_requested and receiving the peer's KeyUpdate, including unrelated KeyUpdates, because those
       messages may already be in flight". A KeyUpdate whose record had been fed in full before ours left was sent before the peer
       could see ours: it is not the subsequent one that ends the wait. OpenSSL reads exactly one record at a time (no read-ahead),
       so when this callback runs, what was fed and is not in the BIO pair any more ends with this message's record. */
    if (s->mode == KSL_MODE_TCP && content_type == SSL3_RT_HANDSHAKE && len >= 5 && m[0] == SSL3_MT_KEY_UPDATE) {
        uint64_t bound = s->key_update_limit ? s->key_update_limit : KSL_MAX_KEY_UPDATES;
        if (write_p) {
            if (m[4] == SSL_KEY_UPDATE_REQUESTED)
                s->update_requested_at = s->fed;
            if (++s->key_updates_sent >= bound)
                s->key_updates_exhausted = 1;
            /* the KeyUpdate's own record went out under the old keys (its header was counted just before this message
               callback, ssl3_do_write); every record from here on is under the new ones */
            s->records_sent = 0;
        } else {
            uint64_t record_end = s->fed - (uint64_t)BIO_ctrl_pending(SSL_get_rbio(ssl));
            if (record_end > s->update_requested_at)
                s->update_requested_pending = 0;
            if (m[4] == SSL_KEY_UPDATE_REQUESTED && s->key_updates_sent >= bound)
                ((uint8_t *)(uintptr_t)buf)[4] = SSL_KEY_UPDATE_NOT_REQUESTED;
        }
    }
    /* RFC 9113 section 9.2.1: "A deployment of HTTP/2 over TLS 1.2 MUST disable renegotiation. An endpoint MUST treat a TLS
       renegotiation as a connection error (Section 5.4.1) of type PROTOCOL_ERROR." OpenSSL refuses one itself (SSL_OP_NO_RENEGOTIATION:
       a no_renegotiation warning, tls_process_hello_req, tls_process_client_hello) and tells nobody; the session goes on. This
       callback sees the message before OpenSSL processes it: a HelloRequest to a client, a ClientHello to a server, on a TLS 1.2
       session whose handshake is done (s->done; a HelloRequest during a handshake is skipped by OpenSSL, RFC 5246 section 7.4.1.1,
       and asks for nothing). KSL_GET_RENEGOTIATION reports it; ksl_tcp_read stops at the read that refused it. */
    if (s->mode == KSL_MODE_TCP && !write_p && s->done && content_type == SSL3_RT_HANDSHAKE && len >= 1 &&
        SSL_version(ssl) < TLS1_3_VERSION &&
        m[0] == (s->owner->role == KSL_CLIENT ? SSL3_MT_HELLO_REQUEST : SSL3_MT_CLIENT_HELLO) &&
        s->renegotiations < UINT32_MAX)
        s->renegotiations++;
    /* RFC 9846 section 4.7.1: max_early_data_size is "the maximum amount of 0-RTT data that the client is allowed to send when using
       this ticket", so a ticket without early_data allows none. OpenSSL's client copies the session of the resumed ticket for each
       NewSessionTicket and sets max_early_data only from an extension present, so a ticket renewed without it kept the old
       ticket's value, and a QUIC client offered 0-RTT the server had withdrawn (RFC 9001 section 4.6.1: "To indicate that the
       server does not accept 0-RTT data, the early_data extension is omitted from the NewSessionTicket"). This callback sees each
       ticket before OpenSSL processes it and notes whether it carries the extension; new_session_cb then clears the value of a
       session from a ticket without it (ksl_nst_has_early_data). */
    if (!write_p && content_type == SSL3_RT_HANDSHAKE && len >= 1 && m[0] == SSL3_MT_NEWSESSION_TICKET &&
        s->owner->role == KSL_CLIENT)
        s->nst_early_data = ksl_nst_has_early_data(m, len);
    /* a HelloRetryRequest is a ServerHello whose random is the SHA-256 of "HelloRetryRequest" (RFC 9846 section 4.2.3) */
    static const uint8_t hrr_random[32] = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c,
                                           0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb,
                                           0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
    int server_hello = content_type == SSL3_RT_HANDSHAKE && len >= 38 && m[0] == SSL3_MT_SERVER_HELLO;
    int retry = server_hello && memcmp(m + 6, hrr_random, sizeof hrr_random) == 0;
    if (server_hello && !retry)
        s->server_hello = 1; /* either side's: what follows it is protected in TLS 1.3 (KSL_GET_HANDSHAKE_PLAINTEXT) */
    /* a retry to a QUIC client that offered 0-RTT: its second ClientHello offers none (KSL_SET_EARLY_DATA) */
    if (!write_p && retry && s->early_session && SSL_get_session(ssl) == s->early_session)
        (void)SSL_SESSION_set_max_early_data(s->early_session, 0);
    /* RFC 8879 section 4: the peer's certificate came as a CompressedCertificate; its algorithm (2 bytes after the 4-byte message
       header) is noted before OpenSSL processes it, and a message OpenSSL refuses ends the session (KSL_GET_CERT_COMPRESSION is
       not read on a failed one) */
    if (!write_p && content_type == SSL3_RT_HANDSHAKE && len >= 6 && m[0] == SSL3_MT_COMPRESSED_CERTIFICATE)
        s->peer_cert_comp = (uint16_t)((m[4] << 8) | m[5]);
    if (!write_p && content_type == SSL3_RT_HANDSHAKE && len >= 6 && m[0] == SSL3_MT_SERVER_HELLO &&
        s->owner->role == KSL_CLIENT) {
        s->server_hello_ems = server_hello_has_ems(m, len);
        if (((m[4] << 8) | m[5]) != TLS1_2_VERSION)
            SSL_set_options(ssl, SSL_OP_NO_TLSv1_2 | SSL_OP_NO_TLSv1_3);
    }
#ifdef KSL_TEST
    if (s->msg_observer)
        s->msg_observer(write_p, version, content_type, buf, len, ssl, s->msg_observer_arg);
#else
    (void)version;
    (void)ssl;
#endif
}

#ifdef KSL_TEST
/* Test hook: the OpenSSL object behind a session, for tests that need to shape the client (groups, message callbacks). */
SSL *ksl_ssl_raw_for_test(ksl_ssl *s) {
    return s->ssl;
}
/* Test hook: the KeyUpdate bound of ksl_msg_cb (KSL_MAX_KEY_UPDATES otherwise) */
void ksl_ssl_set_key_update_limit_for_test(ksl_ssl *s, uint64_t updates) {
    s->key_update_limit = updates;
}
/* Test hook: a message callback for tests, called for every message of the session after ksl's own (ksl_msg_cb) */
void ksl_ssl_msg_observer_for_test(ksl_ssl *s, void (*cb)(int, int, int, const void *, size_t, SSL *, void *),
                                   void *arg) {
    s->msg_observer = cb;
    s->msg_observer_arg = arg;
    SSL_set_msg_callback(s->ssl, ksl_msg_cb);
    SSL_set_msg_callback_arg(s->ssl, s);
}
#endif

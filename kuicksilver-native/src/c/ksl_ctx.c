/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* TLS contexts: identity, roots, ALPN, cipher profile, ticket keys, options; immutable after freeze. */
#include "ksl_internal.h"
#include <time.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <sys/stat.h>
#include <dirent.h>
#include <ctype.h>
#include <limits.h>
#ifndef OPENSSL_NO_COMP
#include <openssl/comp.h>
#endif

/* The TLS 1.2 profile (RFC 9325 sections 4.1-4.2, RFC 10015): ECDHE, an AEAD, nothing else. RFC 9325 section 4.2.1: "Clients SHOULD
   include TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 as the first proposal to any server", and a server "SHOULD prefer the stronger cipher
   suite" when a client offers AES-256: a client offers that suite first, a server takes its own order in TLS 1.2 (server_name_cb),
   the 256-bit suites first. ChaCha20-Poly1305 has a 256-bit key too; a client that puts it first (no AES hardware) keeps it. */
#define TLS12_PROFILE_CLIENT                                                                                           \
    "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-CHACHA20-POLY1305"
#define TLS12_PROFILE_SERVER                                                                                           \
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
#define TLS13_DEFAULT "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"

/* RFC 9113 section 9.2.2: "deployments of HTTP/2 that use TLS 1.2 MUST support TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
   [TLS-ECDHE] with the P-256 elliptic curve [RFC8422]". A TLS 1.2 handshake whose context cannot (its certificate has no
   rsaEncryption key, or P-256 is not among its groups) does not get h2; TLS 1.3 is unaffected. In TLS 1.2 OpenSSL selects
   ALPN after the version, the certificate (SNI) and the cipher suite (tls_post_process_client_hello), and calls this with the
   session's current context: an SNI override's, with its own groups. OpenSSL could hold one certificate per key type in a
   context (RSA and ECDSA side by side, the suite choosing between them); ksl holds one: ksl_ctx_set_identity_pkey refuses a
   second identity, so the key in use is the context's only one and an RSA certificate cannot sit unseen beside it. A resumed
   TLS 1.2 session gets the same answer: OpenSSL calls the ALPN callback on resumption too, with the same context. */
static int ctx_has_p256(const ksl_ctx *c);
static int h2_allowed(SSL *ssl, const ksl_ctx *c) {
    if (SSL_version(ssl) != TLS1_2_VERSION)
        return 1;
    EVP_PKEY *key = SSL_get_privatekey(ssl);
    return key && EVP_PKEY_get_base_id(key) == EVP_PKEY_RSA && ctx_has_p256(c);
}
/* SSL_select_next_proto in the server's order, h2 left out where h2_allowed says so; *out points into c->alpn, which lives as
   long as the context. */
static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                          unsigned int inlen, void *arg) {
    ksl_ctx *c = arg;
    int h2 = -1; /* not looked at yet: only a list with h2 needs h2_allowed */
    for (size_t i = 0; i < c->alpn_len; i += 1 + (size_t)c->alpn[i]) {
        const unsigned char *p = c->alpn + i + 1;
        unsigned char l = c->alpn[i];
        if (i + 1 + l > c->alpn_len)
            break;
        if (l == 2 && memcmp(p, "h2", 2) == 0) {
            if (h2 < 0)
                h2 = h2_allowed(ssl, c);
            if (!h2)
                continue;
        }
        for (unsigned int j = 0; j < inlen; j += 1u + in[j]) {
            if (j + 1u + in[j] > inlen)
                break; /* OpenSSL checked the list's framing (tls_parse_ctos_alpn); a short tail is ignored */
            if (in[j] == l && memcmp(in + j + 1, p, l) == 0) {
                *out = p;
                *outlen = l;
                return SSL_TLSEXT_ERR_OK;
            }
        }
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL; /* no_application_protocol (120) */
}
/* Records alerts for both modes: sent -> code, received -> code | 0x100 (ksl_ssl_last_error). Fatal ones and close_notify; in TLS
   1.3 also an error alert at level warning, since RFC 9846 section 6: error alerts "MUST be treated as error alerts when received
   regardless of the AlertLevel" (OpenSSL ends the connection on them; only user_canceled is not one). */
static void info_cb(const SSL *ssl, int where, int ret) {
    if (!(where & SSL_CB_ALERT))
        return;
    ksl_ssl *s = SSL_get_ex_data(ssl, 1);
    if (!s)
        return;
    int code = ret & 0xff;
    if ((ret >> 8) != SSL3_AL_FATAL && code != SSL_AD_CLOSE_NOTIFY &&
        (SSL_version(ssl) < TLS1_3_VERSION || code == SSL_AD_USER_CANCELLED))
        return;
    s->last_alert = (where & SSL_CB_READ) ? (code | 0x100) : code;
#if KSL_HAS_ECH
    /* the rejected-ECH path (RFC 9849 section 6.1.6) is ours, recorded for itself: a later alert must not hide it (ksl_ech_status) */
    if (!(where & SSL_CB_READ) && code == SSL_AD_ECH_REQUIRED)
        s->ech_required_sent = 1;
#endif
}
/* Moves a buffer of secrets into a larger one and zeroes the whole old block before the caller frees it: realloc would free
   (or leave behind) a copy of the TLS secrets uncleansed (threat model 3.7). */
void ksl_secret_move(void *dst, void *old, size_t used, size_t old_cap) {
    if (!old)
        return;
    memcpy(dst, old, used);
    OPENSSL_cleanse(old, old_cap);
}
static void keylog_cb(const SSL *ssl, const char *line) {
    ksl_ssl *s = SSL_get_ex_data(ssl, 1);
    if (!s || !s->owner->keylog)
        return;
    size_t l = strlen(line);
    /* the lines the caller has not drained are bounded (KSL_KEYLOG_MAX) */
    if (l + 2 > KSL_KEYLOG_MAX || s->keylog_len > KSL_KEYLOG_MAX - (l + 2))
        return;
    if (s->keylog_len + l + 2 > s->keylog_cap) {
        size_t nc = (s->keylog_len + l + 2) * 2;
        if (nc > KSL_KEYLOG_MAX)
            nc = KSL_KEYLOG_MAX;
        char *nb = malloc(nc);
        if (!nb)
            return;
        ksl_secret_move(nb, s->keylog, s->keylog_len, s->keylog_cap);
        free(s->keylog);
        s->keylog = nb;
        s->keylog_cap = nc;
    }
    memcpy(s->keylog + s->keylog_len, line, l);
    s->keylog_len += l;
    s->keylog[s->keylog_len++] = '\n';
    s->keylog[s->keylog_len] = 0;
}
/* RFC 9846 section 4.7.1 tickets: name16 | aes-256 key 32 | hmac-sha256 key 32; current key encrypts, all keys decrypt. */
static int ticket_cb(SSL *ssl, unsigned char key_name[16], unsigned char iv[EVP_MAX_IV_LENGTH], EVP_CIPHER_CTX *ectx,
                     EVP_MAC_CTX *hctx, int enc) {
    ksl_ssl *s = SSL_get_ex_data(ssl, 1);
    ksl_ctx *c = s->owner;
    const uint8_t *k = NULL;
    uint8_t gk[80];
    /* ksl_tcp_abort: the ticket is built up to its extensions, where abort_ext_add_cb fails it, so it never leaves: a key of its own,
       whatever the context issues otherwise */
    int aborting = enc && s->abort_alert;
    if (aborting) {
        if (RAND_bytes(gk, sizeof gk) != 1)
            return -1;
        k = gk;
    } else if (!c->ticket_keys && !c->ticket_rotate)
        return 0; /* an override context without keys: no ticket (TLS 1.3 sends none), none decrypts */
    /* KSL_OPT_NUM_TICKETS 0: tickets only from ksl_ssl_new_session_ticket (after Kotlin's pin verdict); 0 here makes TLS 1.3 send none, so a
       ticket can never precede the verdict, whatever count the SSL carries. TLS 1.2 issues its ticket inside the handshake, before any
       verdict: 0 sends an empty one, so no 1.2 session is resumable. SSL_OP_NO_TICKET would switch TLS 1.3 to stateful tickets, which
       need the server cache ksl keeps off. */
    if (enc && !aborting && c->num_tickets == 0 && (SSL_version(ssl) < TLS1_3_VERSION || !s->ticket_authorized))
        return 0;
    if (enc && !aborting && s->skip_ticket)
        return 0; /* ticket_gen_cb: the session's authentication window or leaf has no time left */
    /* the process's generated keys are looked up now (rotated when due): a context lives as long as its server configuration */
    int current = 0;
    if (!k && c->ticket_rotate) {
        int r = ksl_default_ticket_key(c->ticket_rotate, enc ? NULL : key_name, gk, &current);
        if (r <= 0) {
            OPENSSL_cleanse(gk, sizeof gk);
            return r;
        }
        k = gk;
    } else if (!k && enc)
        k = c->ticket_keys, current = 1;
    else if (!k) {
        for (size_t i = 0; i < c->ticket_key_count; i++)
            if (!memcmp(c->ticket_keys + i * 80, key_name, 16)) {
                k = c->ticket_keys + i * 80;
                current = i == 0;
                break;
            }
        if (!k)
            return 0;
    }
    int rc = enc ? 1 : (current ? 1 : 2); /* 2 = decrypted with a previous key: renew the ticket */
    if (enc) {
        memcpy(key_name, k, 16);
        if (RAND_bytes(iv, 16) != 1)
            rc = -1;
    }
    if (rc > 0 &&
        EVP_CipherInit_ex(ectx, ksl_cipher(KSL_CIPHER_AES_256_CBC, EVP_aes_256_cbc()), NULL, k + 16, iv, enc) != 1)
        rc = -1;
    if (rc > 0) {
        OSSL_PARAM p[3];
        p[0] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, (void *)(k + 48), 32);
        p[1] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0);
        p[2] = OSSL_PARAM_construct_end();
        if (EVP_MAC_CTX_set_params(hctx, p) != 1)
            rc = -1;
    }
    OPENSSL_cleanse(gk, sizeof gk);
    return rc;
}

/* Ticket app data: one flag byte (KSL_TICKET_AFTER_VERDICT: issued by ksl_ssl_new_session_ticket, after the pin verdict;
   KSL_TICKET_NAME_BOUND: the name tag follows; KSL_TICKET_AUTH_BOUND: the identity and authentication fields follow), the QUIC version
   of the issuing connection (4 bytes big-endian, the negotiated one; 0 for TLS over TCP), the server name tag (32 bytes,
   ksl_client_hello_cb), the SHA-256 of the server's leaf certificate, the time of the full handshake that authenticated the session
   and the leaf's notAfter (8 bytes each, big-endian epoch seconds), then the server's early context (0-RTT, ADR-0015). A ticket of
   another version than the one the client started this connection with is not resumed (RFC 9369 section 5: a full handshake, without
   0-RTT), nor is a ticket of another server name or without a name tag (RFC 6066 section 3: "MUST NOT accept the request to resume the
   session if the server_name extension contains a different name. Instead, it proceeds with a full handshake"); a resumed ticket whose
   early context differs keeps the resumption but gets no early data.
   RFC 9846 section 4.7.1 recommends limiting "the total lifetime of such keying material", taking "the lifetime of the peer's
   certificate" into account. Every resumption renews the ticket, and OpenSSL gives the renewed session a fresh time, so without a bound
   of our own a client reconnecting within the ticket lifetime resumes forever. So a ticket resumes only under the leaf certificate it
   was issued under (a reloaded identity means a full handshake), at most auth_timeout (7 days, BoringSSL's
   SSL_DEFAULT_SESSION_AUTH_TIMEOUT, ssl/ssl_session.cc) after the full handshake, and not past that leaf's notAfter; a renewed ticket
   keeps the original authentication time, and an authentication time up to 60 s ahead of our clock is accepted (another node that
   shares the ticket keys, its clock slightly ahead). The lifetime a ticket announces is cut to what is left of both bounds, and a
   connection with no time left gets no ticket. A session that authenticated the peer (a server's, with a client certificate) is
   bounded by that certificate as well, "the lifetime of the peer's certificate", and by "the likelihood of intervening
   revocation" as far as the context knows it: such a ticket ends with the client leaf's notAfter and with the earliest
   nextUpdate of the CRLs the context checks client certificates against (a full handshake past either fails; a resumption,
   which carries no Certificate, would not look), both when it is issued and when it is offered (peer_bound). The final early-data decision also needs the transport's verdict for this hello (its replay
   register). Both callbacks are the base (session) context's: OpenSSL keeps them across an SNI override, and they read the settings of
   the session's current owner and the certificate of the context in use. */
#define KSL_TICKET_AFTER_VERDICT 1
#define KSL_TICKET_NAME_BOUND 2
#define KSL_TICKET_AUTH_BOUND 4
#define KSL_TICKET_LEAF (5 + sizeof((ksl_ssl *)0)->sni_tag) /* offset of the leaf digest */
#define KSL_TICKET_HEAD (KSL_TICKET_LEAF + 32 + 8 + 8) /* flags, version, name tag, leaf digest, auth time, notAfter */
#define KSL_AUTH_TIMEOUT_DEFAULT (7 * 24 * 3600)
#define KSL_AUTH_CLOCK_SKEW 60 /* seconds an authentication time may lie ahead of our clock (another node's clock) */
#ifdef KSL_TEST
int64_t ksl_test_ticket_clock_skew = 0;
int64_t ksl_ticket_now(void) {
    return (int64_t)time(NULL) + ksl_test_ticket_clock_skew;
}
#else
int64_t ksl_ticket_now(void) {
    return (int64_t)time(NULL);
}
#endif
static void put64(uint8_t *p, int64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)v;
        v = (int64_t)((uint64_t)v >> 8);
    }
}
static int64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return (int64_t)v;
}
/* The SHA-256 of the leaf certificate this connection presents and its notAfter (epoch seconds), digested once when the identity
   was set (ksl_ctx_set_identity_pkey). The owner is the context whose certificate the session presents: the base context, or the
   SNI override that replaced it (ksl_ssl_sni_resume moves the ownership and SSL_set_SSL_CTX the certificate). 0 without one. */
static int leaf_of(const ksl_ssl *s, const uint8_t **digest, int64_t *not_after) {
    if (!s->owner->has_leaf)
        return 0;
    *digest = s->owner->leaf_sha256;
    *not_after = s->owner->leaf_not_after;
    return 1;
}
/* Until when (epoch seconds) a session of `s` that authenticated `peer` may be resumed on the peer's account: the peer leaf's
   notAfter, and the earliest nextUpdate of the owner's CRLs (crl_next_update, 0 for none). *until is left alone without a peer
   certificate. 0 when the certificate's notAfter cannot be read: the session is then not resumable. */
static int peer_bound(const ksl_ssl *s, X509 *peer, int64_t *until) {
    if (peer == NULL)
        return 1;
    int days = 0, secs = 0;
    if (ASN1_TIME_diff(&days, &secs, NULL, X509_get0_notAfter(peer)) != 1)
        return 0;
    int64_t na = (int64_t)time(NULL) + (int64_t)days * 86400 + secs;
    if (na < *until)
        *until = na;
    if (s->owner->has_crls && s->owner->crl_next_update != 0 && s->owner->crl_next_update < *until)
        *until = s->owner->crl_next_update;
    return 1;
}
static uint32_t ticket_version(const ksl_ssl *s, int issuing) {
    if (s->mode != KSL_MODE_QUIC)
        return 0;
    return issuing || !s->orig_version
               ? s->quic_version
               : s->orig_version; /* issued: the negotiated version; resumed: the original one */
}
static int ticket_gen_cb(SSL *ssl, void *arg) {
    (void)arg;
    ksl_ssl *s = SSL_get_ex_data(ssl, 1);
    SSL_SESSION *sess = SSL_get0_session(ssl);
    if (!s || !sess)
        return 0;
    if (s->abort_alert)
        return 1; /* ksl_tcp_abort: this ticket fails at its extensions (abort_ext_add_cb), which choose the alert */
    uint8_t data[KSL_TICKET_HEAD + sizeof s->early_ctx];
    uint32_t v = ticket_version(s, 1);
    int64_t not_after = 0;
    const uint8_t *leaf;
    s->skip_ticket = 0;
    /* no leaf (no identity): no ticket rather than a failed connection (ticket_cb then issues none) */
    if (!leaf_of(s, &leaf, &not_after)) {
        s->skip_ticket = 1;
        return 1;
    }
    /* a server's session that authenticated a client ends with that client's certificate too (peer_bound) */
    if (!peer_bound(s, s->owner->role == KSL_SERVER ? SSL_SESSION_get0_peer(sess) : NULL, &not_after)) {
        s->skip_ticket = 1;
        return 1;
    }
    int64_t now = ksl_ticket_now(), auth = SSL_session_reused(ssl) && s->auth_time ? s->auth_time : now;
    int64_t timeout = s->owner->auth_timeout > 0 ? s->owner->auth_timeout : KSL_AUTH_TIMEOUT_DEFAULT;
    /* the ticket's lifetime ends with the authentication window and the leaf (BoringSSL ssl_session.cc:208-209 clamps the same way):
       a client never keeps a ticket the server would refuse; none at all when no time is left */
    int64_t left = auth + timeout - now;
    if (not_after - now < left)
        left = not_after - now;
    if (left <= 0) {
        s->skip_ticket = 1;
        return 1;
    }
    if ((int64_t)SSL_SESSION_get_timeout(sess) > left)
        SSL_SESSION_set_timeout(sess, (long)left);
    data[0] = KSL_TICKET_NAME_BOUND | KSL_TICKET_AUTH_BOUND | (s->ticket_authorized ? KSL_TICKET_AFTER_VERDICT : 0);
    data[1] = (uint8_t)(v >> 24);
    data[2] = (uint8_t)(v >> 16);
    data[3] = (uint8_t)(v >> 8);
    data[4] = (uint8_t)v;
    memcpy(data + 5, s->sni_tag, sizeof s->sni_tag);
    memcpy(data + KSL_TICKET_LEAF, leaf, 32);
    /* a resumed session keeps the time of the full handshake it came from; a full handshake authenticates now */
    put64(data + KSL_TICKET_LEAF + 32, auth);
    put64(data + KSL_TICKET_LEAF + 40, not_after);
    memcpy(data + KSL_TICKET_HEAD, s->early_ctx, s->early_ctx_len);
    return SSL_SESSION_set1_ticket_appdata(sess, data, KSL_TICKET_HEAD + s->early_ctx_len);
}
static SSL_TICKET_RETURN ticket_dec_cb(SSL *ssl, SSL_SESSION *sess, const unsigned char *keyname, size_t keyname_len,
                                       SSL_TICKET_STATUS status, void *arg) {
    (void)keyname;
    (void)keyname_len;
    (void)arg;
    ksl_ssl *s = SSL_get_ex_data(ssl, 1);
    switch (status) {
    case SSL_TICKET_SUCCESS:
    case SSL_TICKET_SUCCESS_RENEW: {
        void *d = NULL;
        size_t l = 0;
        const uint8_t *p;
        if (SSL_SESSION_get0_ticket_appdata(sess, &d, &l) != 1 || l < 5 + sizeof s->sni_tag) {
            d = NULL;
            l = 0;
        }
        p = d;
        /* the client CA was replaced since this handshake took its context (ksl_ssl_set_client_ca): the session was authenticated
           under the one before, and holds only the client's leaf to check again, so a full handshake runs under both */
        if (s && s->client_ca != NULL) {
            s->early_ctx_match = 0;
            return SSL_TICKET_RETURN_IGNORE_RENEW;
        }
        /* a context that issues tickets only after the pin verdict (NUM_TICKETS 0) resumes only such tickets: a ticket from anywhere else
           (another configuration sharing keys and session context, an in-handshake ticket) proves no verdict, so a full handshake runs */
        if (s && s->owner->num_tickets == 0 && !(p && (p[0] & KSL_TICKET_AFTER_VERDICT)))
            return SSL_TICKET_RETURN_IGNORE;
        if (!s || !p)
            return SSL_TICKET_RETURN_IGNORE_RENEW;
        uint32_t v = ((uint32_t)p[1] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 8) | p[4];
        if (v != ticket_version(s, 0)) {
            s->early_ctx_match = 0;
            return SSL_TICKET_RETURN_IGNORE_RENEW;
        }
        /* RFC 6066 section 3: another server name (or a ticket from before names were bound) gets a full handshake and a new ticket */
        if (!(p[0] & KSL_TICKET_NAME_BOUND) || CRYPTO_memcmp(p + 5, s->sni_tag, sizeof s->sni_tag) != 0) {
            s->early_ctx_match = 0;
            return SSL_TICKET_RETURN_IGNORE_RENEW;
        }
        /* RFC 9846 section 4.7.1: the same leaf certificate, within auth_timeout of the full handshake and before the leaf's notAfter */
        const uint8_t *leaf;
        int64_t not_after = 0, now = ksl_ticket_now();
        if (!(p[0] & KSL_TICKET_AUTH_BOUND) || l < KSL_TICKET_HEAD || !leaf_of(s, &leaf, &not_after) ||
            CRYPTO_memcmp(p + KSL_TICKET_LEAF, leaf, 32) != 0) {
            s->early_ctx_match = 0;
            return SSL_TICKET_RETURN_IGNORE_RENEW;
        }
        int64_t auth = get64(p + KSL_TICKET_LEAF + 32), expires = get64(p + KSL_TICKET_LEAF + 40);
        int64_t timeout = s->owner->auth_timeout > 0 ? s->owner->auth_timeout : KSL_AUTH_TIMEOUT_DEFAULT;
        /* KSL_AUTH_CLOCK_SKEW: a ticket issued by another node sharing the ticket keys whose clock runs a little ahead */
        /* the client certificate the session authenticated, as it stands now: a ticket issued before the bound was part of
           `expires` (another node on an older build sharing the keys), or before the context's CRLs changed */
        if (!peer_bound(s, s->owner->role == KSL_SERVER ? SSL_SESSION_get0_peer(sess) : NULL, &expires)) {
            s->early_ctx_match = 0;
            return SSL_TICKET_RETURN_IGNORE_RENEW;
        }
        if (now + KSL_AUTH_CLOCK_SKEW < auth || now - auth > timeout || now > expires) {
            s->early_ctx_match = 0;
            return SSL_TICKET_RETURN_IGNORE_RENEW;
        }
        s->auth_time = auth;
        s->early_ctx_match = l > KSL_TICKET_HEAD && l - KSL_TICKET_HEAD == s->early_ctx_len &&
                             !memcmp(p + KSL_TICKET_HEAD, s->early_ctx, l - KSL_TICKET_HEAD);
        return SSL_TICKET_RETURN_USE_RENEW; /* client tickets are single-use: every resumption gets a fresh one */
    }
    case SSL_TICKET_EMPTY:
    case SSL_TICKET_NO_DECRYPT:
        return SSL_TICKET_RETURN_IGNORE_RENEW;
    default:
        return SSL_TICKET_RETURN_IGNORE;
    }
}
/* Runs once the ClientHello's extensions are parsed and the version is chosen, before the server's first flight is built.
   TLS 1.2 without extended master secret is refused here. RFC 7627 section 5.2: "If the server receives a ClientHello without the
   extension, it SHOULD abort the handshake if it does not wish to interoperate with legacy clients": ksl does not (local policy,
   which that SHOULD allows; the exporter and tls-exporter need EMS), and RFC 9325 section 3.5 requires TLS 1.2 implementations to
   support the extension (named extended_main_secret since RFC 9846 appendix D, which renames it and leaves RFC 7627's rules).
   failing now makes OpenSSL send handshake_failure, where the check after Finished (ksl_drive) could only drop the connection
   without an alert (RFC 9846 section 6.1, RFC 5246 section 7.2.2). OpenSSL ignores the client's extension under
   SSL_OP_NO_EXTENDED_MASTER_SECRET, so that option counts as its absence.
   RFC 6066 section 3: a server that used server_name "SHALL include an extension of type 'server_name' in the (extended) server
   hello" with empty data (TLS 1.3: in EncryptedExtensions). OpenSSL sends it only when this callback answers SSL_TLSEXT_ERR_OK, and
   itself leaves it out of a resumed TLS 1.2 ServerHello, as the RFC requires. The name is already chosen by then
   (ksl_client_hello_cb); OpenSSL reads this callback from the session's current context, so every server context carries it, an
   SNI override too. */
static int server_name_cb(SSL *ssl, int *al, void *arg) {
    (void)arg;
    ksl_ssl *s = SSL_get_ex_data(ssl, 1);
    /* the SNI decision's refusal that waited for the version (ksl_client_hello_cb) */
    if (s && s->sni_late_alert) {
        *al = s->sni_late_alert;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    if (s && s->mode == KSL_MODE_TCP && SSL_version(ssl) < TLS1_3_VERSION &&
        (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_extended_master_secret, NULL, NULL) != 1 ||
         (SSL_get_options(ssl) & SSL_OP_NO_EXTENDED_MASTER_SECRET))) {
        s->ems_refused = 1;
        *al = SSL_AD_HANDSHAKE_FAILURE;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    /* RFC 9325 section 4.2.1 (TLS12_PROFILE_SERVER): in TLS 1.2 the server's order decides, unless the client put ChaCha20-Poly1305
       first. The TLS 1.2 suite is chosen after this callback (tls_post_process_client_hello); a TLS 1.3 suite before it
       (tls_early_post_process_client_hello), so TLS 1.3 keeps the client's order, and the version check keeps the option off a
       TLS 1.3 session altogether. Set on the context instead, it would reorder TLS 1.3 too (tcp_tls12_server_suite_choice). */
    if (SSL_version(ssl) < TLS1_3_VERSION)
        SSL_set_options(ssl, SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_PRIORITIZE_CHACHA);
    return SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name) ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_NOACK;
}
/* An extension that is never sent: its callback runs while OpenSSL builds a TLS 1.2 client's ClientHello or a TLS 1.3 server's
   NewSessionTicket, before any of the message is written, and fails it with the alert ksl_tcp_abort asked for (a renegotiation
   ClientHello, a ticket started for the purpose). The type is from the Private Use range (RFC 9846 section 11: "Values with the first
   byte 255 (decimal) are reserved for Private Use"); OpenSSL refuses a server's answer to an extension the client did not send (RFC
   9846 section 4.3). A server registers it for the ClientHello too, without a parser: a client's own use of the type stays ignored
   there as any unknown extension is (without the context OpenSSL would refuse that ClientHello).
   A client registers it only on a context that allows TLS 1.2 (KSL_OPT_MIN_VERSION KSL_TLS1_2), the only one where it can matter: a
   renegotiation is TLS 1.2's. OpenSSL 4.1 cannot build an ECH ClientHello next to a custom extension whose callback declines to
   send it (bug A of ADR-0019: extensions_cust.c custom_ext_add marks it for the outer ClientHello, which then fails with
   internal_error), so a context that has it takes no ECH configuration (KSL_SET_ECH_CONFIG_LIST); ECH never needs TLS 1.2. */
#define KSL_ABORT_EXT_TYPE 0xff5a
static int abort_ext_add_cb(SSL *ssl, unsigned int type, const unsigned char **out, size_t *outlen, int *al,
                            void *arg) {
    (void)type;
    (void)out;
    (void)outlen;
    (void)arg;
    ksl_ssl *s = SSL_get_ex_data(ssl, 1);
    if (s && s->abort_alert) {
        *al = s->abort_alert;
        return -1;
    }
    return 0;
}
static int abort_ext_add_ex_cb(SSL *ssl, unsigned int type, unsigned int context, const unsigned char **out,
                               size_t *outlen, X509 *x, size_t chainidx, int *al, void *arg) {
    (void)context;
    (void)x;
    (void)chainidx;
    return abort_ext_add_cb(ssl, type, out, outlen, al, arg);
}
/* A TCP client keeps every NewSessionTicket until ksl_ssl_get1_session hands it out: a server sends several (RFC 9846 appendix C.4:
   "at least as many tickets as the number of connections that a client might use"), and two that arrive in one read would leave
   only the last one as the session's current one. At most KSL_CLIENT_TICKETS are kept, six as the RFC's example (the oldest goes
   first). */
static int new_session_cb(SSL *ssl, SSL_SESSION *sess) {
    ksl_ssl *s = SSL_get_ex_data(ssl, 1);
    /* a ticket without early_data allows no 0-RTT, whatever the session it renewed allowed (ksl_msg_cb) */
    if (s && !s->nst_early_data && SSL_version(ssl) >= TLS1_3_VERSION)
        SSL_SESSION_set_max_early_data(sess, 0);
    if (!s || s->mode != KSL_MODE_TCP || !SSL_SESSION_is_resumable(sess))
        return 0;
    if (s->new_sessions_n == KSL_CLIENT_TICKETS) {
        SSL_SESSION_free(s->new_sessions[0]);
        memmove(s->new_sessions, s->new_sessions + 1, (KSL_CLIENT_TICKETS - 1) * sizeof *s->new_sessions);
        s->new_sessions_n--;
    }
    s->new_sessions[s->new_sessions_n++] = sess;
    return 1; /* the reference is ours */
}
/* The last word on 0-RTT, called by OpenSSL once the suite is chosen, the ticket decrypted and ALPN selected (extensions.c,
   final_early_data). RFC 8446 section 4.2.10 (RFC 9846 section 4.3.10): the server "MUST verify that the following values are the
   same as those associated with the selected PSK: The TLS version number, The selected cipher suite, The selected ALPN protocol, if
   any". OpenSSL 3.5 checks the version (TLS 1.3 only) and the ALPN (statem_srvr.c, tls_handle_alpn: early_data_ok = 0), but of the
   suite only its hash: a resumption that picks another suite with the same hash (TLS_AES_128_GCM_SHA256 and
   TLS_CHACHA20_POLY1305_SHA256) would accept early data. OpenSSL 4.1 adds that comparison (ssl/statem/extensions_srvr.c:1584-1591,
   PR 32032); until then ksl makes it here: the pending cipher is the one selected for this handshake, the session's the one
   restored from the ticket. The transport's verdict (replay register) and the early context bound into the ticket come on top. */
static int allow_early_data_cb(SSL *ssl, void *arg) {
    (void)arg;
    ksl_ssl *s = SSL_get_ex_data(ssl, 1);
    const SSL_SESSION *sess = SSL_get0_session(ssl);
    const SSL_CIPHER *selected = SSL_get_pending_cipher(ssl), *psk = sess ? SSL_SESSION_get0_cipher(sess) : NULL;
    if (!selected || !psk || SSL_CIPHER_get_id(selected) != SSL_CIPHER_get_id(psk))
        return 0;
    return s && s->early_allow && s->early_ctx_match;
}
void ksl_ctx_enable_early_data(SSL_CTX *ctx) {
    /* OpenSSL's own anti-replay makes tickets stateful in the server cache ksl keeps off: with it every early data would be refused */
    SSL_CTX_set_options(ctx, SSL_OP_NO_ANTI_REPLAY);
    SSL_CTX_set_allow_early_data_cb(ctx, allow_early_data_cb, NULL);
}
static int frozen(ksl_ctx *c);
/* The key-exchange groups ksl takes (RFC 9846 section 4.3.7, the IANA TLS Supported Groups registry), in OpenSSL's spelling: the
   post-quantum hybrids of OpenSSL 3.5 and the elliptic curves of RFC 9846 section 9.1 and RFC 8422. Not taken: the finite-field
   groups (RFC 7919; slow, and ksl's TLS 1.2 profile is ECDHE only), the Brainpool and SM2 curves and pure ML-KEM, which no peer of
   the interop set offers by default. */
static const struct {
    const char *name;
    uint16_t id;
} group_table[KSL_GROUPS_MAX] = {
    {"X25519MLKEM768", 0x11ec}, {"SecP256r1MLKEM768", 0x11eb}, {"SecP384r1MLKEM1024", 0x11ed}, {"X25519", 0x001d},
    {"X448", 0x001e},           {"secp256r1", 0x0017},         {"secp384r1", 0x0018},          {"secp521r1", 0x0019},
};
/* Whether P-256 is among c's groups; OpenSSL's defaults, which have it, when ksl_ctx_set_groups never ran (h2_allowed). */
static int ctx_has_p256(const ksl_ctx *c) {
    if (c->group_count == 0)
        return 1;
    for (size_t k = 0; k < c->group_count; k++)
        if (group_table[c->group_idx[k]].id == 0x0017)
            return 1;
    return 0;
}
static int group_lookup(const char *name, size_t len) {
    for (int i = 0; i < KSL_GROUPS_MAX; i++)
        if (strlen(group_table[i].name) == len && OPENSSL_strncasecmp(group_table[i].name, name, len) == 0)
            return i;
    return -1;
}
int ksl_group_id_of_name(const char *name) {
    int i = name ? group_lookup(name, strlen(name)) : -1;
    return i < 0 ? 0 : group_table[i].id;
}
int ksl_append_group(char *buf, size_t cap, size_t *out, const char *a, const char *b, const char *name) {
    int w = snprintf(buf + *out, cap - *out, "%s%s%s", a, b, name);
    if (w < 0 || (size_t)w >= cap - *out) {
        buf[*out] = '\0';
        return 0;
    }
    *out += (size_t)w;
    return 1;
}
/* Parses and installs a group list (ksl_ctx_set_groups); KSL_ERROR with the context's error set, the context unchanged */
static int set_groups(ksl_ctx *c, const char *list) {
    char canon[KSL_GROUPS_LIST_MAX];
    uint8_t idx[KSL_GROUPS_MAX];
    size_t n = 0, shares = 0, out = 0;
    const char *why = NULL;
    if (!list || !*list)
        why = "ksl: the group list is empty";
    for (const char *p = list; !why;) {
        const char *end = strchr(p, ':');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        int share = len > 0 && *p == '*';
        int i = group_lookup(p + share, len - (size_t)share);
        if (i < 0)
            why = "ksl: an unknown key-exchange group, or an empty name (X25519MLKEM768, SecP256r1MLKEM768, "
                  "SecP384r1MLKEM1024, X25519, X448, secp256r1, secp384r1, secp521r1)";
        else if (memchr(idx, i, n))
            why = "ksl: a key-exchange group is listed twice (RFC 9846 section 4.3.7)";
        else if (share && c->role == KSL_SERVER)
            why = "ksl: a server sends no key share in a ClientHello: '*' is for clients";
        else if (share && ++shares > KSL_GROUP_SHARES_MAX)
            why = "ksl: at most 4 key shares";
        /* never short: the canonical list is as long as the one given, which ksl_ctx_set_groups bounded */
        if (!why && !ksl_append_group(canon, sizeof canon, &out, n ? ":" : "", share ? "*" : "", group_table[i].name))
            why = "ksl: the group list is too long";
        if (why)
            break;
        idx[n++] = (uint8_t)i;
        if (!end)
            break;
        p = end + 1;
    }
    if (why) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, why);
        return KSL_ERROR;
    }
    /* each group alone first, so a refusal names which one this OpenSSL lacks (a build without it, a provider that does not offer
       it); the list in effect is put back on every refusal */
    for (size_t k = 0; k < n; k++)
        if (SSL_CTX_set1_groups_list(c->ctx, group_table[idx[k]].name) != 1) {
            char m[160];
            snprintf(m, sizeof m, "ksl: key-exchange group %s is not available in this OpenSSL",
                     group_table[idx[k]].name);
            if (c->groups[0])
                (void)SSL_CTX_set1_groups_list(c->ctx, c->groups);
            ERR_clear_error();
            ksl_ctx_set_error(c, KSL_E_NOT_SUPPORTED, m);
            return KSL_ERROR;
        }
    if (SSL_CTX_set1_groups_list(c->ctx, canon) != 1) {
        if (c->groups[0])
            (void)SSL_CTX_set1_groups_list(c->ctx, c->groups);
        ERR_clear_error();
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: the group list was refused");
        return KSL_ERROR;
    }
    memcpy(c->groups, canon, out + 1);
    memcpy(c->group_idx, idx, n);
    c->group_count = n;
    return KSL_OK;
}
int ksl_ctx_set_groups(ksl_ctx *c, const char *list) {
    if (frozen(c))
        return KSL_ERROR;
    ERR_clear_error();
    if (list && strlen(list) >= KSL_GROUPS_LIST_MAX) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: the group list is too long");
        return KSL_ERROR;
    }
    return set_groups(c, list);
}
/* RFC 9846 section 4.3.8, KeyShareClientHello: client_shares<0..2^16-1> of KeyShareEntry { NamedGroup group;
   opaque key_exchange<1..2^16-1> }. The index in `o`'s list of the first group of that list the client sent a share for, -1 for none,
   -2 when the extension is malformed (OpenSSL answers it with decode_error when it parses it after ksl_client_hello_cb). */
int ksl_key_share_choice(const ksl_ctx *o, const uint8_t *p, size_t len) {
    if (len < 2 || (((size_t)p[0] << 8) | p[1]) != len - 2)
        return -2;
    int best = -1;
    for (size_t i = 2; i < len;) {
        if (len - i < 4)
            return -2;
        uint16_t g = (uint16_t)(p[i] << 8 | p[i + 1]);
        size_t l = ((size_t)p[i + 2] << 8) | p[i + 3];
        if (l == 0 || l > len - i - 4)
            return -2;
        for (size_t k = 0; k < o->group_count && (best < 0 || k < (size_t)best); k++)
            if (group_table[o->group_idx[k]].id == g) {
                best = (int)k;
                break;
            }
        i += 4 + l;
    }
    return best;
}
/* The server's choice by its own order (ksl_ctx_set_groups), as tuples of OpenSSL's group list for this ClientHello: OpenSSL takes a
   group of the first tuple that has one the client supports, within a tuple a share before a group without one (and the client's
   order, SSL_OP_CIPHER_SERVER_PREFERENCE being off in TLS 1.3, where it would reorder the cipher suites too:
   tcp_tls12_server_suite_choice). With `choice` the first of the list with a client share, the first tuple runs to it: no earlier
   group has a share, so that one is taken without a HelloRetryRequest. Without one, every group is its own tuple: the
   HelloRetryRequest asks for the first of the list the client supports (RFC 9846 section 4.2.1), not the client's first. The flat
   order stays the list's, which EncryptedExtensions carries (RFC 9846 section 4.3.7). */
int ksl_prefer_server_groups(const ksl_ctx *o, SSL *ssl, int choice) {
    char l[KSL_GROUPS_LIST_MAX];
    size_t out = 0;
    for (size_t k = 0; k < o->group_count; k++) {
        const char *sep = k == 0 ? "" : choice < 0 || (int)k == choice + 1 ? "/" : ":";
        /* never short: as long as the list set_groups made, with one separator less per share mark */
        if (!ksl_append_group(l, sizeof l, &out, sep, "", group_table[o->group_idx[k]].name))
            return 0;
    }
    return o->group_count == 0 || SSL_set1_groups_list(ssl, l) == 1;
}
/* SSL_new copies these settings from the SSL_CTX into the session, and SSL_set_SSL_CTX moves only the certificate and the session id
   context: an SNI override (ksl_client_hello_cb) applies the rest itself, so that every setting of the override is in effect (ticket
   count, version range, options, verify mode and parameters, suites, groups, early data). The ALPN select, ticket key, keylog and
   verify callbacks are read from the current or the session context and look up the session's owner.
   A QUIC session keeps what SSL_set_quic_tls_cbs made of it (ossl_quic_tls_configure): TLS 1.3 at least (RFC 9001 section 4.2:
   "An endpoint MUST terminate the connection if a version of TLS older than 1.3 is negotiated") and middlebox compatibility
   mode off (RFC 9001 section 8.4: "QUIC also provides no means to carry a change_cipher_spec record"; a server context keeps
   the mode on for TCP, and OpenSSL's QUIC record layer fails the handshake when a server under it writes one). Its
   max_early_data is not the context's either: SSL_set_quic_tls_early_data_enabled set 0xffffffff on the session
   (ksl_ssl_new). RFC 9001 section 4.6.1: "Servers MUST NOT send the early_data extension with a
   max_early_data_size field set to any value other than 0xffffffff", and "To indicate that the server does not accept 0-RTT
   data, the early_data extension is omitted from the NewSessionTicket": an override that accepts early data keeps the
   sentinel, one that does not (an override with client certificates) gets 0, so its tickets carry no early_data and its
   handshake accepts no 0-RTT (final_early_data refuses with max_early_data 0). */
int ksl_ctx_apply_to_ssl(ksl_ctx *o, SSL *ssl) {
    SSL_CTX *x = o->ctx;
    ksl_ssl *ks = SSL_get_ex_data(ssl, 1);
    int quic = ks && ks->mode == KSL_MODE_QUIC;
    ERR_clear_error();
    SSL_clear_options(ssl, SSL_get_options(ssl) & ~SSL_CTX_get_options(x));
    SSL_set_options(ssl, SSL_CTX_get_options(x));
    if (quic)
        SSL_clear_options(ssl, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
    long min = SSL_CTX_get_min_proto_version(x);
    if (quic && (min == 0 || min < TLS1_3_VERSION))
        min = TLS1_3_VERSION;
    if (SSL_set_min_proto_version(ssl, (int)min) != 1 ||
        SSL_set_max_proto_version(ssl, SSL_CTX_get_max_proto_version(x)) != 1)
        return 0;
    if (SSL_set_num_tickets(ssl, SSL_CTX_get_num_tickets(x)) != 1)
        return 0;
    SSL_set_verify(ssl, SSL_CTX_get_verify_mode(x), SSL_CTX_get_verify_callback(x));
    X509_VERIFY_PARAM *p = SSL_get0_param(ssl);
    uint32_t inh = X509_VERIFY_PARAM_get_inh_flags(p);
    X509_VERIFY_PARAM_set_inh_flags(p, X509_VP_FLAG_OVERWRITE | X509_VP_FLAG_RESET_FLAGS);
    int ok = X509_VERIFY_PARAM_inherit(p, SSL_CTX_get0_param(x)) == 1;
    X509_VERIFY_PARAM_set_inh_flags(p, inh);
    if (!ok || SSL_set_ciphersuites(ssl, o->suites13) != 1 || SSL_set_cipher_list(ssl, o->list12) != 1 ||
        SSL_set1_groups_list(ssl, o->groups) != 1)
        return 0;
    if (SSL_set_session_id_context(ssl, o->sid_ctx, (unsigned)o->sid_ctx_len) != 1)
        return 0;
    /* an override that asks for a client certificate: its CompressedCertificate is noted as under a base that asks (ksl_ssl_new) */
    if (ks && o->client_cert_mode != KSL_CLIENT_CERT_NONE) {
        SSL_set_msg_callback(ssl, ksl_msg_cb);
        SSL_set_msg_callback_arg(ssl, ks);
    }
    if (quic) {
        if (SSL_set_max_early_data(ssl, o->early_data ? 0xffffffffu : 0) != 1)
            return 0;
    } else if (SSL_set_max_early_data(ssl, SSL_CTX_get_max_early_data(x)) != 1 ||
               SSL_set_recv_max_early_data(ssl, SSL_CTX_get_recv_max_early_data(x)) != 1)
        return 0;
    SSL_set_allow_early_data_cb(ssl, o->early_data ? allow_early_data_cb : NULL, NULL);
    return 1;
}

/* TLS certificate compression (RFC 8879, KSL_OPT_CERT_COMPRESSION). On: the compress_certificate extension offers brotli, then zlib
   (a client in its ClientHello, a server in a CertificateRequest), a peer's CompressedCertificate in one of them is accepted, and a
   Certificate goes out compressed with the first algorithm of the peer's list that is also ours (RFC 8879 section 3; OpenSSL
   filters the peer's list by ours). Off: no extension, and a CompressedCertificate from the peer is an unexpected_message (OpenSSL
   reads one only after offering the extension). Only TLS 1.3 compresses; a TLS 1.2 handshake ignores the extension (section 3).
   The limits on what a peer sends are OpenSSL's certificate list bound (max_cert_list, 100 KiB): an uncompressed_length above it is
   refused with bad_certificate before anything is decompressed (section 5), the decompression output is capped at
   uncompressed_length, and any other length is bad_certificate too (section 4); the compressed message itself is held to the same
   bound. */
/* Whether this OpenSSL can compress with brotli: the bundled one ships brotli's decoder only on Android and iOS (ADR-0025), where
   the encoder's entry points fail. Probed once, by compressing a few bytes (on a full build this also makes the encoder compute
   its lazily built tables, which only a context about to compress needs). */
static CRYPTO_ONCE brotli_probe_once = CRYPTO_ONCE_STATIC_INIT;
static int brotli_compresses, brotli_probed, zlib_compresses;
#ifndef OPENSSL_NO_COMP
static int compresses(COMP_METHOD *m) {
    COMP_CTX *z = m ? COMP_CTX_new(m) : NULL;
    unsigned char in[32] = {0}, out[128];
    int ok = z != NULL && COMP_compress_block(z, out, (int)sizeof out, in, (int)sizeof in) > 0;
    COMP_CTX_free(z);
    return ok;
}
#endif
static void brotli_probe(void) {
#ifndef OPENSSL_NO_COMP
    brotli_compresses = brotli_probed = compresses(COMP_brotli_oneshot());
    zlib_compresses = compresses(COMP_zlib_oneshot());
#endif
    ERR_clear_error();
}
static int brotli_can_compress(void) {
    return CRYPTO_THREAD_run_once(&brotli_probe_once, brotli_probe) == 1 && brotli_compresses;
}
/* KSL_GET_CERT_COMPRESSORS: bit 0 zlib, bit 1 brotli compress here (a test's override of brotli included) */
int ksl_cert_compressors(void) {
    if (CRYPTO_THREAD_run_once(&brotli_probe_once, brotli_probe) != 1)
        return 0;
    return (zlib_compresses ? 1 : 0) | (brotli_compresses ? 2 : 0);
}
#ifdef KSL_TEST
/* Test hook: the probe's answer, as on a build with brotli's decoder only (0) or a full one (1); -1 restores what it found */
void ksl_brotli_compresses_for_test(int compresses) {
    CRYPTO_THREAD_run_once(&brotli_probe_once, brotli_probe);
    brotli_compresses = compresses < 0 ? brotli_probed : compresses;
}
#endif
/* A client compresses its certificate per handshake with the first algorithm of the server's list it shares, brotli from every
   peer that offers it first, and a failed compression ends the handshake (statem_clnt.c): where brotli cannot compress, a client
   with a certificate sends it uncompressed (OpenSSL has one list for what an endpoint decompresses and compresses; it still
   offers and decompresses brotli and zlib). */
static void client_tx_check(ksl_ctx *c) {
    if (c->role != KSL_CLIENT || !c->cert_compression || !c->has_leaf)
        return;
    if (!brotli_can_compress())
        SSL_CTX_set_options(c->ctx, SSL_OP_NO_TX_CERTIFICATE_COMPRESSION);
}
static int cert_compression_set(ksl_ctx *c, int on) {
    static int prefs[] = {TLSEXT_comp_cert_brotli, TLSEXT_comp_cert_zlib};
    const uint64_t both = SSL_OP_NO_RX_CERTIFICATE_COMPRESSION | SSL_OP_NO_TX_CERTIFICATE_COMPRESSION;
    if (on) {
        /* the count of algorithms, not bytes (ssl_set_cert_comp_pref; the manual page says bytes) */
        if (SSL_CTX_set1_cert_comp_preference(c->ctx, prefs, sizeof prefs / sizeof prefs[0]) != 1)
            return 0;
        SSL_CTX_clear_options(c->ctx, both);
    } else
        SSL_CTX_set_options(c->ctx, both);
    c->cert_compression = on;
    client_tx_check(c);
    return 1;
}
ksl_ctx *ksl_ctx_new(int role) {
    ksl_ctx *c = calloc(1, sizeof *c);
    if (!c)
        return NULL;
    c->role = role;
    c->verify_mode = KSL_VERIFY_OPENSSL;
    c->ctx = SSL_CTX_new_ex(NULL, NULL, TLS_method());
    if (!c->ctx) {
        free(c);
        return NULL;
    }
    SSL_CTX_set_min_proto_version(c->ctx, TLS1_3_VERSION);
    /* RFC 9852 section 4: "clients SHOULD specify just the minimum version they want" (OpenSSL offers the highest it has): a
       client context leaves the top open (0); a server keeps TLS 1.3 as its top. QUIC raises the floor to 1.3 per session. */
    if (role == KSL_SERVER)
        SSL_CTX_set_max_proto_version(c->ctx, TLS1_3_VERSION);
    SSL_CTX_set_options(c->ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
    /* an OpenSSL without any algorithm (a system one built without zlib and brotli) starts with it off; asking for it then is
       KSL_E_NOT_SUPPORTED (ksl_ctx_set_option) */
    if (!cert_compression_set(c, 1))
        cert_compression_set(c, 0);
    SSL_CTX_clear_options(c->ctx, SSL_OP_LEGACY_SERVER_CONNECT);
    /* RFC 9846 appendix A.1: "clients may send alerts that derive from post-ServerHello messages in the clear or with the early data
       keys. If clients need to send such alerts, they SHOULD first rekey to the handshake keys if possible." In middlebox
       compatibility mode (appendix E.4, optional; OpenSSL's default) an OpenSSL 3.5 client moves to its handshake key only right
       before its second flight (statem_clnt.c), so the alert for a refused certificate, name or pin, or a malformed server flight,
       went out in the clear while the server already read under that key (appendix A.2); a JDK server then failed on the record
       ("Insufficient buffer remaining for AEAD cipher fragment (2)") instead of reporting the alert. Without the mode the client
       takes its handshake key with the ServerHello and every later alert is protected. A client sends no compatibility session ID
       and no dummy change_cipher_spec then; QUIC has the mode off anyway (RFC 9001 section 8.4). A server keeps it: it MUST answer
       a client's non-empty session ID with change_cipher_spec (appendix E.4). */
    if (role == KSL_CLIENT)
        SSL_CTX_clear_options(c->ctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
    const char *list12 = role == KSL_SERVER ? TLS12_PROFILE_SERVER : TLS12_PROFILE_CLIENT;
    SSL_CTX_set_cipher_list(c->ctx, list12);
    SSL_CTX_set_ciphersuites(c->ctx, TLS13_DEFAULT);
    snprintf(c->list12, sizeof c->list12, "%s", list12);
    snprintf(c->suites13, sizeof c->suites13, "%s", TLS13_DEFAULT);
    /* One tuple of key-exchange groups: a server takes the client's X25519 key share instead of answering HelloRetryRequest for
       X25519MLKEM768 when the client supports it but sent no share for it (OpenSSL's default puts the hybrid alone in the first
       tuple; ngtcp2 and others ship X25519 shares only, and the extra round trip doubled handshake loss in interop). A client
       still sends shares for the hybrid and X25519 (the '*' marks), so a post-quantum server picks the hybrid in one flight. */
    if (set_groups(c, role == KSL_SERVER ? "X25519MLKEM768:X25519:secp256r1:X448:secp384r1:secp521r1"
                                         : "*X25519MLKEM768:*X25519:secp256r1:X448:secp384r1:secp521r1") != KSL_OK) {
        SSL_CTX_free(c->ctx);
        free(c);
        return NULL;
    }
    SSL_CTX_set_cert_verify_callback(c->ctx, ksl_cert_verify_cb, c);
    SSL_CTX_set_verify(c->ctx, role == KSL_CLIENT ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_num_tickets(c->ctx, 0);
    SSL_CTX_set_keylog_callback(c->ctx, keylog_cb);
    SSL_CTX_set_info_callback(c->ctx, info_cb);
    SSL_CTX_set_session_cache_mode(c->ctx, SSL_SESS_CACHE_OFF);
    /* a client is told of every ticket (new_session_cb) and stores none inside OpenSSL */
    if (role == KSL_CLIENT) {
        SSL_CTX_set_session_cache_mode(c->ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
        SSL_CTX_sess_set_new_cb(c->ctx, new_session_cb);
    }
    /* required by OpenSSL to resume a session whose handshake verified a client certificate */
    SSL_CTX_set_session_id_context(c->ctx, (const unsigned char *)"ksl", 3);
    memcpy(c->sid_ctx, "ksl", 3);
    c->sid_ctx_len = 3;
    /* every server stamps its tickets (the flag byte of ticket_gen_cb) and checks them on resumption */
    if (role == KSL_SERVER)
        SSL_CTX_set_session_ticket_cb(c->ctx, ticket_gen_cb, ticket_dec_cb, NULL);
    /* the ticket key callback too, keys or not: without it OpenSSL would fall back to random keys of its own for this SSL_CTX, so a
       context without keys would issue and accept tickets, and an SNI override's keys would be ignored under a keyless base context
       (OpenSSL takes the callback from the session context). ticket_cb without keys issues no ticket, which RFC 9846 section 4.7.1
       allows, and decrypts none: a full handshake. */
    if (role == KSL_SERVER)
        SSL_CTX_set_tlsext_ticket_key_evp_cb(c->ctx, ticket_cb);
    if (role == KSL_SERVER &&
        SSL_CTX_add_custom_ext(c->ctx, KSL_ABORT_EXT_TYPE, SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_NEW_SESSION_TICKET,
                               abort_ext_add_ex_cb, NULL, NULL, NULL, NULL) != 1) {
        SSL_CTX_free(c->ctx);
        free(c);
        return NULL;
    }
    if (role == KSL_SERVER)
        SSL_CTX_set_client_hello_cb(c->ctx, ksl_client_hello_cb,
                                    c); /* ALPN extension and policy checks, SNI pause (KSL_OPT_SNI_PAUSE) */
    if (role == KSL_SERVER)
        SSL_CTX_set_tlsext_servername_callback(c->ctx, server_name_cb);
    /* certificate status (ksl_ocsp.c): a client asks for it only with KSL_OPT_REVOCATION; a server staples what its session was
       given (KSL_SET_OCSP_RESPONSE) */
#ifndef OPENSSL_NO_OCSP
    SSL_CTX_set_tlsext_status_cb(c->ctx, ksl_ocsp_status_cb);
    if (role == KSL_SERVER)
        c->ocsp_lock = CRYPTO_THREAD_lock_new(); /* NULL: no verdict cache, every handshake checks the response */
#endif
#if KSL_HAS_ECH
    /* a server's ECH keys may be set (and rotated) from any thread at any time, also on a frozen context: the lock exists before
       the context is shared (made by the first ksl_ctx_set_ech_keys, it raced the others and ksl_ech_ssl_init). NULL: out of
       memory, no keys can be set (ksl_ctx_set_ech_keys answers KSL_E_NO_MEMORY) */
    if (role == KSL_SERVER)
        c->ech_lock = CRYPTO_THREAD_lock_new();
#endif
    ksl_live_add(KSL_LIVE_CTX, 1);
    return c;
}
void ksl_ctx_free(ksl_ctx *c) {
    if (!c)
        return;
    ksl_live_add(KSL_LIVE_CTX, -1);
    SSL_CTX_free(c->ctx);
    CRYPTO_THREAD_lock_free(c->ocsp_lock);
    ksl_ech_ctx_free(c);
    if (c->ticket_keys) {
        OPENSSL_cleanse(c->ticket_keys, c->ticket_key_count * 80);
        free(c->ticket_keys);
    }
    free(c->pins);
    free(c);
}
int ksl_ctx_register_abort_ext(ksl_ctx *c) {
    if (c->role != KSL_CLIENT || c->abort_ext)
        return 1;
    if (SSL_CTX_add_client_custom_ext(c->ctx, KSL_ABORT_EXT_TYPE, abort_ext_add_cb, NULL, NULL, NULL, NULL) != 1)
        return 0;
    c->abort_ext = 1;
    return 1;
}
static int frozen(ksl_ctx *c) {
    if (c->frozen) {
        ksl_ctx_set_error(c, KSL_E_CTX_FROZEN, "ksl: context is frozen");
        return 1;
    }
    return 0;
}

int ksl_ctx_set_pins(ksl_ctx *c, const uint8_t *pins, size_t len, int scope) {
    if (frozen(c))
        return KSL_ERROR;
    if (!pins || len == 0 || len % 32 != 0 || (scope != KSL_PINS_LEAF && scope != KSL_PINS_CHAIN)) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: pins are one or more SHA-256 digests, for the leaf or the chain");
        return KSL_ERROR;
    }
    uint8_t *copy = malloc(len);
    if (!copy) {
        ksl_ctx_set_error(c, KSL_E_NO_MEMORY, "ksl: out of memory");
        return KSL_ERROR;
    }
    memcpy(copy, pins, len);
    free(c->pins);
    c->pins = copy;
    c->pins_count = len / 32;
    c->pins_scope = scope;
    return KSL_OK;
}

int ksl_ctx_set_alpn(ksl_ctx *c, const uint8_t *wire, size_t len) {
    if (frozen(c))
        return KSL_ERROR;
    if (!wire || len == 0 || len > sizeof c->alpn) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: alpn list empty or too long");
        return KSL_ERROR;
    }
    memcpy(c->alpn, wire, len);
    c->alpn_len = len;
    if (c->role == KSL_CLIENT) {
        if (SSL_CTX_set_alpn_protos(c->ctx, wire, (unsigned)len) != 0) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: bad alpn list");
            return KSL_ERROR;
        }
    } else
        SSL_CTX_set_alpn_select_cb(c->ctx, alpn_select_cb, c);
    return KSL_OK;
}
int ksl_parse_chain(const uint8_t *framed, size_t len, STACK_OF(X509) * *out) {
    STACK_OF(X509) *sk = sk_X509_new_null();
    size_t off = 0;
    while (ksl_span_fits(off, 4, len)) {
        size_t l = ((size_t)framed[off] << 24) | ((size_t)framed[off + 1] << 16) | ((size_t)framed[off + 2] << 8) |
                   framed[off + 3];
        off += 4;
        if (!ksl_span_fits(off, l, len) || l > LONG_MAX)
            break; /* off != len below then refuses the framing */
        const unsigned char *p = framed + off;
        X509 *x = d2i_X509(NULL, &p, (long)l);
        /* an entry is one certificate and nothing after it */
        if (!x || p != framed + off + l || !sk_X509_push(sk, x)) {
            X509_free(x);
            sk_X509_pop_free(sk, X509_free);
            return 0;
        }
        off += l;
    }
    if (off != len) {
        sk_X509_pop_free(sk, X509_free);
        return 0;
    }
    *out = sk;
    return 1;
}
ksl_pkey *ksl_pkey_new(const uint8_t *der, size_t len) {
    if (!der || len == 0 || len > 0x7fffffff)
        return NULL;
    ERR_clear_error();
    const unsigned char *p = der;
    EVP_PKEY *k = d2i_AutoPrivateKey(NULL, &p, (long)len);
    if (k && p != der + len) {
        EVP_PKEY_free(k);
        k = NULL;
    } /* trailing bytes: not exactly one key */
    ERR_clear_error();
    if (k)
        ksl_live_add(KSL_LIVE_PKEY, 1);
    return (ksl_pkey *)k;
}
void ksl_pkey_free(ksl_pkey *k) {
    if (k)
        ksl_live_add(KSL_LIVE_PKEY, -1);
    EVP_PKEY_free((EVP_PKEY *)k);
} /* the key types free their private part with BN_clear_free / OPENSSL_clear_free */
int ksl_ctx_set_identity_pkey(ksl_ctx *c, const uint8_t *chain, size_t chain_len, ksl_pkey *key) {
    if (frozen(c))
        return KSL_ERROR;
    ERR_clear_error();
    if (!key) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: no private key");
        return KSL_ERROR;
    }
    /* one identity per context (h2_allowed relies on it): a second, of another key type, would sit beside the first in
       OpenSSL's per-type slots and be chosen by the suite, unseen by the checks made on the first */
    if (SSL_CTX_get0_certificate(c->ctx) != NULL) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: the context has an identity already (one per context)");
        return KSL_ERROR;
    }
    STACK_OF(X509) *sk = NULL;
    if (!ksl_parse_chain(chain, chain_len, &sk) || sk_X509_num(sk) == 0) {
        sk_X509_pop_free(sk, X509_free);
        ksl_ctx_set_error(
            c, KSL_E_BAD_ARG,
            "ksl: bad certificate chain: empty, an entry not exactly one DER certificate, or bad framing");
        return KSL_ERROR;
    }
    /* RFC 9325 section 4.5: "servers MUST authenticate using certificates with at least a 2048-bit modulus ... SHA-1 or MD5 MUST
       NOT be used". OpenSSL checks the keys when they are installed below (ssl_security_cert), not the signatures, so the configured
       chain goes through the same walk as a peer's first (a self-signed anchor's own signature exempt), before anything is
       installed: a refused identity never reaches the context. A client certificate is configured here too. */
    {
        int weak = ksl_chain_security(SSL_CTX_get_security_level(c->ctx), sk);
        if (weak != X509_V_OK) {
            sk_X509_pop_free(sk, X509_free);
            ksl_ctx_set_error(
                c, KSL_E_BAD_ARG,
                weak == X509_V_ERR_CA_MD_TOO_WEAK
                    ? "ksl: identity rejected: a certificate of the chain is signed with SHA-1 or MD5 (RFC 9325 section 4.5; at least SHA-256)"
                : weak == X509_V_ERR_CERT_CHAIN_TOO_LONG
                    ? "ksl: identity rejected: the chain is too long"
                    : "ksl: identity rejected: a key of the chain is under 112 security bits (RFC 9325 section 4.5: RSA 2048, curves 224)");
            return KSL_ERROR;
        }
    }
    /* SSL_CTX_use_PrivateKey takes its own reference to the EVP_PKEY: the caller's handle stays independent */
    int ok = SSL_CTX_use_certificate(c->ctx, sk_X509_value(sk, 0)) == 1 &&
             SSL_CTX_use_PrivateKey(c->ctx, (EVP_PKEY *)key) == 1 && SSL_CTX_check_private_key(c->ctx) == 1;
    for (int i = 1; ok && i < sk_X509_num(sk); i++)
        ok = SSL_CTX_add1_chain_cert(c->ctx, sk_X509_value(sk, i)) == 1;
    /* the leaf tickets are bound to (ticket_gen_cb), digested once here rather than per ticket */
    if (ok) {
        X509 *leaf = sk_X509_value(sk, 0);
        unsigned int dl = 0;
        int days = 0, secs = 0;
        ok = X509_digest(leaf, EVP_sha256(), c->leaf_sha256, &dl) == 1 && dl == 32 &&
             ASN1_TIME_diff(&days, &secs, NULL, X509_get0_notAfter(leaf)) == 1;
        c->leaf_not_after = (int64_t)time(NULL) + (int64_t)days * 86400 + secs;
        c->has_leaf = ok;
        if (ok)
            client_tx_check(c);
    }
    sk_X509_pop_free(sk, X509_free);
    if (!ok) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: identity rejected");
        return KSL_ERROR;
    }
    return KSL_OK;
}
int ksl_ctx_set_identity(ksl_ctx *c, const uint8_t *chain, size_t chain_len, const uint8_t *key_der, size_t key_len) {
    if (frozen(c))
        return KSL_ERROR;
    ksl_pkey *k = ksl_pkey_new(key_der, key_len);
    if (!k) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: identity rejected");
        return KSL_ERROR;
    }
    int r = ksl_ctx_set_identity_pkey(c, chain, chain_len, k);
    ksl_pkey_free(k);
    return r;
}
/* The system store for TrustConfig.Platform on Linux Native (docs/guide/tls.md, "Linux trust store"). The bundled OpenSSL has
   --openssldir=/nonexistent, so the store is located explicitly. SSL_CERT_FILE / SSL_CERT_DIR, when either is set, replace the
   distribution paths (as Go's crypto/x509 does), so a configured store never silently becomes another one. Otherwise the first
   bundle file that loads wins, then the first directory that yields certificates. The lists are Go's (crypto/x509
   root_linux.go), plus /usr/local/etc/openssl/cert.pem. X509_STORE_load_path accepts any string without looking and finds
   certificates only through subject-hash links (c_rehash), so a directory counts only when it holds such links or, like Go
   reads it, PEM files that load: in a distroless or scratch image, or a directory nobody ran c_rehash on, the failure is
   reported here, with the paths searched, instead of as an unknown issuer at every handshake. */
static const char *const default_files[] = {"/etc/ssl/certs/ca-certificates.crt",
                                            "/etc/pki/tls/certs/ca-bundle.crt",
                                            "/etc/ssl/ca-bundle.pem",
                                            "/etc/pki/tls/cacert.pem",
                                            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                                            "/etc/ssl/cert.pem",
                                            "/usr/local/etc/openssl/cert.pem",
                                            NULL};
static const char *const default_dirs[] = {"/etc/ssl/certs", "/etc/pki/tls/certs", NULL};
static const char *const *trust_files = default_files, *const *trust_dirs = default_dirs;
#ifdef KSL_TEST
void ksl_trust_paths_for_test(const char *const *files, const char *const *dirs) {
    trust_files = files ? files : default_files;
    trust_dirs = dirs ? dirs : default_dirs;
}
#endif
static int is_dir(const char *path) {
    struct stat sb;
    return stat(path, &sb) == 0 && S_ISDIR(sb.st_mode);
}
/* A c_rehash link name: 8 hex digits, '.', a decimal suffix (CRLs, ".r<n>", do not count) */
static int is_hash_name(const char *n) {
    for (int i = 0; i < 8; i++)
        if (!isxdigit((unsigned char)n[i]))
            return 0;
    if (n[8] != '.' || !isdigit((unsigned char)n[9]))
        return 0;
    for (const char *p = n + 10; *p; p++)
        if (!isdigit((unsigned char)*p))
            return 0;
    return 1;
}
/* A hashed directory is handed to OpenSSL's lookup; any other one is read like Go does: every regular file, the PEM ones load */
static int load_dir(X509_STORE *st, const char *dir) {
    if (!is_dir(dir))
        return 0;
    DIR *d = opendir(dir);
    if (!d)
        return 0;
    struct dirent *e;
    int hashed = 0, loaded = 0;
    while (!hashed && (e = readdir(d)) != NULL)
        hashed = is_hash_name(e->d_name);
    if (hashed) {
        closedir(d);
        return X509_STORE_load_path(st, dir) == 1;
    }
    rewinddir(d);
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.')
            continue;
        char path[4096];
        struct stat sb;
        if (snprintf(path, sizeof path, "%s/%s", dir, e->d_name) >= (int)sizeof path || stat(path, &sb) != 0 ||
            !S_ISREG(sb.st_mode))
            continue;
        if (X509_STORE_load_file(st, path) == 1)
            loaded = 1;
    }
    closedir(d);
    return loaded;
}
static void append(char *out, size_t cap, const char *text) {
    size_t n = strlen(out);
    if (n < cap)
        snprintf(out + n, cap - n, "%s", text);
}
void ksl_trust_paths(const char *const **files, const char *const **dirs) {
    *files = trust_files;
    *dirs = trust_dirs;
}
int ksl_load_system_roots(ksl_ctx *c, X509_STORE *st) {
    const char *ef = getenv("SSL_CERT_FILE"), *ed = getenv("SSL_CERT_DIR");
    int from_env = (ef && *ef) || (ed && *ed), loaded = 0;
    if (from_env) {
        if (ef && *ef && X509_STORE_load_file(st, ef) == 1)
            loaded = 1;
        if (ed && *ed && load_dir(st, ed))
            loaded = 1;
    } else {
        for (int i = 0; !loaded && trust_files[i]; i++)
            if (X509_STORE_load_file(st, trust_files[i]) == 1)
                loaded = 1;
        for (int i = 0; !loaded && trust_dirs[i]; i++)
            if (load_dir(st, trust_dirs[i]))
                loaded = 1;
    }
    ERR_clear_error();
    if (loaded)
        return KSL_OK;
    char m[KSL_MSG] = "ksl: no CA certificates for TrustConfig.Platform; searched ";
    if (from_env) {
        if (ef && *ef) {
            append(m, sizeof m, "SSL_CERT_FILE=");
            append(m, sizeof m, ef);
            append(m, sizeof m, ed && *ed ? ", " : "");
        }
        if (ed && *ed) {
            append(m, sizeof m, "SSL_CERT_DIR=");
            append(m, sizeof m, ed);
        }
        append(
            m, sizeof m,
            " (these replace the system paths); point them at a PEM bundle, or a directory of PEM files or c_rehash links");
    } else {
        for (int i = 0; trust_files[i]; i++) {
            append(m, sizeof m, trust_files[i]);
            append(m, sizeof m, ", ");
        }
        for (int i = 0; trust_dirs[i]; i++) {
            append(m, sizeof m, trust_dirs[i]);
            append(m, sizeof m, trust_dirs[i + 1] ? "/, " : "/");
        }
        append(m, sizeof m, "; install ca-certificates, set SSL_CERT_FILE or SSL_CERT_DIR, or use AnchoredCa");
    }
    ksl_ctx_set_error(c, KSL_E_BAD_ARG, m);
    return KSL_ERROR;
}
int ksl_ctx_set_roots(ksl_ctx *c, const uint8_t *roots, size_t roots_len) {
    if (frozen(c))
        return KSL_ERROR;
    ERR_clear_error();
    if (roots_len == 0)
        return ksl_ctx_use_system_store(c); /* parsed once, shared (ksl_trust_cache.c) */
    X509_STORE *st = ksl_ctx_private_store(c);
    if (!st) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: no certificate store");
        return KSL_ERROR;
    }
    STACK_OF(X509) *sk = NULL;
    if (!ksl_parse_chain(roots, roots_len, &sk)) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: bad roots: an entry not exactly one DER certificate, or bad framing");
        return KSL_ERROR;
    }
    int ok = 1;
    for (int i = 0; ok && i < sk_X509_num(sk); i++)
        ok = X509_STORE_add_cert(st, sk_X509_value(sk, i)) == 1;
    sk_X509_pop_free(sk, X509_free);
    /* AnchoredCa: every listed certificate is a trust anchor, also one that is not self-signed (an intermediate), as a JDK TrustAnchor,
       an Apple anchor certificate or Go's root pool; without PARTIAL_CHAIN OpenSSL accepts a chain only up to a self-signed root */
    if (ok)
        ok = X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(c->ctx), X509_V_FLAG_PARTIAL_CHAIN) == 1;
    if (!ok) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: root rejected");
        return KSL_ERROR;
    }
    c->own_roots = 1;
    return KSL_OK;
}
/* RFC 10015 sections 2-4: "Clients MUST NOT offer and servers MUST NOT select" non-ephemeral FFDH, FFDHE and RSA cipher suites in
   TLS 1.2 (and SHOULD NOT static ECDH); RFC 9325 section 4.1: no NULL encryption, no RC4, nothing below 112 bits. A TLS 1.2 list is
   held to the profile ksl ships (TLS12_PROFILE): every TLS 1.2 suite ECDHE, authenticated with RSA or ECDSA, with an AEAD of at
   least 128 bits; otherwise the whole list is refused. */
static int tls12_profile_only(SSL_CTX *ctx) {
    STACK_OF(SSL_CIPHER) *sk = SSL_CTX_get_ciphers(ctx);
    for (int i = 0; i < sk_SSL_CIPHER_num(sk); i++) {
        const SSL_CIPHER *ci = sk_SSL_CIPHER_value(sk, i);
        int kx = SSL_CIPHER_get_kx_nid(ci), auth = SSL_CIPHER_get_auth_nid(ci);
        if (kx == NID_kx_any)
            continue; /* a TLS 1.3 suite */
        if (kx != NID_kx_ecdhe || (auth != NID_auth_rsa && auth != NID_auth_ecdsa) || !SSL_CIPHER_is_aead(ci) ||
            SSL_CIPHER_get_bits(ci, NULL) < 128)
            return 0;
    }
    return 1;
}
int ksl_ctx_set_ciphers(ksl_ctx *c, const char *tls13_suites, const char *tls12_list) {
    if (frozen(c))
        return KSL_ERROR;
    ERR_clear_error();
    if (tls13_suites &&
        (strlen(tls13_suites) >= sizeof c->suites13 || SSL_CTX_set_ciphersuites(c->ctx, tls13_suites) != 1)) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: bad TLS 1.3 suites");
        return KSL_ERROR;
    }
    if (tls12_list) {
        /* OpenSSL replaces the context's list also when it then refuses it for matching no TLS 1.2 suite: the list before, which passed,
           comes back on every refusal */
        const char *why =
            strlen(tls12_list) >= sizeof c->list12 || SSL_CTX_set_cipher_list(c->ctx, tls12_list) != 1
                ? "ksl: bad TLS 1.2 list"
            : !tls12_profile_only(c->ctx)
                ? "ksl: a TLS 1.2 suite outside the profile (RFC 10015: ECDHE only; RFC 9325: an AEAD of 128 bits or more)"
                : NULL;
        if (why) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, why);
            (void)SSL_CTX_set_cipher_list(c->ctx, c->list12);
            if (tls13_suites)
                (void)SSL_CTX_set_ciphersuites(c->ctx, c->suites13);
            ERR_clear_error();
            return KSL_ERROR;
        }
    }
    if (tls13_suites)
        snprintf(c->suites13, sizeof c->suites13, "%s", tls13_suites);
    if (tls12_list)
        snprintf(c->list12, sizeof c->list12, "%s", tls12_list);
    return KSL_OK;
}
int ksl_ctx_set_ticket_keys(ksl_ctx *c, const uint8_t *keys, size_t n) {
    if (frozen(c))
        return KSL_ERROR;
    if (!keys || n == 0) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: no ticket keys");
        return KSL_ERROR;
    }
    if (!ksl_ticket_keys_usable(keys, n)) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: a ticket key holds a block of zeros, or two have one name");
        return KSL_ERROR;
    }
    uint8_t *copy = malloc(n * 80);
    if (!copy)
        return KSL_ERROR;
    memcpy(copy, keys, n * 80);
    if (c->ticket_keys) {
        OPENSSL_cleanse(c->ticket_keys, c->ticket_key_count * 80);
        free(c->ticket_keys);
    }
    c->ticket_keys = copy;
    c->ticket_key_count = n;
    c->ticket_rotate = 0;
    return KSL_OK; /* ticket_cb (installed by ksl_ctx_new) reads them */
}
/* Binds tickets to a server configuration: OpenSSL resumes a session only when its sid_ctx equals the SSL's, otherwise a full handshake
   runs. Kotlin derives it from the trust configuration, so a resumed session proves this configuration's verdict. */
int ksl_ctx_set_session_context(ksl_ctx *c, const uint8_t *sid_ctx, size_t len) {
    if (frozen(c))
        return KSL_ERROR;
    ERR_clear_error();
    if (!sid_ctx || len == 0 || len > SSL_MAX_SID_CTX_LENGTH ||
        SSL_CTX_set_session_id_context(c->ctx, sid_ctx, (unsigned)len) != 1) {
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: session context is 1..32 bytes");
        return KSL_ERROR;
    }
    memcpy(c->sid_ctx, sid_ctx, len);
    c->sid_ctx_len = len;
    return KSL_OK;
}
int ksl_ctx_set_option(ksl_ctx *c, int option, int value) {
    if (frozen(c))
        return KSL_ERROR;
    switch (option) {
    case KSL_OPT_VERIFY_MODE:
        if (value < KSL_VERIFY_NONE || value > KSL_VERIFY_OPENSSL) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: verify mode is 0..2");
            return KSL_ERROR;
        }
        if (c->role == KSL_SERVER && value == KSL_VERIFY_PAUSE) {
            ksl_ctx_set_error(c, KSL_E_SERVER_PAUSE_FORBIDDEN,
                              "ksl: verify pause is client-only (OpenSSL would accept silently)");
            return KSL_ERROR;
        }
        c->verify_mode = value;
        /* a client always verifies through ksl_cert_verify_cb, which accepts every chain under KSL_VERIFY_NONE: with SSL_VERIFY_NONE
           OpenSSL would ignore its refusal of a TLS 1.2 server without extended master secret (statem_clnt.c) */
        if (c->role == KSL_CLIENT)
            SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);
        return KSL_OK;
    case KSL_OPT_CLIENT_CERT:
        /* on a client this would rewrite SSL_CTX_set_verify and switch server verification off */
        if (c->role != KSL_SERVER || value < KSL_CLIENT_CERT_NONE || value > KSL_CLIENT_CERT_REQUIRED) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: client certificate mode is server-only (0..2)");
            return KSL_ERROR;
        }
        c->client_cert_mode = value;
        SSL_CTX_set_verify(c->ctx,
                           value == KSL_CLIENT_CERT_NONE       ? SSL_VERIFY_NONE
                           : value == KSL_CLIENT_CERT_OPTIONAL ? SSL_VERIFY_PEER
                                                               : SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                           NULL);
        return KSL_OK;
    /* RFC 9846 section 4.2.3, App. E.5: TLS 1.0 and 1.1 "MUST NOT be negotiated for any reason"; 0 (OpenSSL: no bound) would allow them */
    case KSL_OPT_MIN_VERSION:
    case KSL_OPT_MAX_VERSION:
        if (value != KSL_TLS1_2 && value != KSL_TLS1_3) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: versions are KSL_TLS1_2 or KSL_TLS1_3");
            return KSL_ERROR;
        }
        /* a client that may negotiate TLS 1.2 gets ksl_tcp_abort's extension (abort_ext_add_cb), kept if the bound rises again */
        if (option == KSL_OPT_MIN_VERSION && value == KSL_TLS1_2 && !ksl_ctx_register_abort_ext(c)) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: ClientHello extension refused");
            return KSL_ERROR;
        }
        return (option == KSL_OPT_MIN_VERSION ? SSL_CTX_set_min_proto_version(c->ctx, value)
                                              : SSL_CTX_set_max_proto_version(c->ctx, value)) == 1
                   ? KSL_OK
                   : KSL_ERROR;
    case KSL_OPT_NUM_TICKETS:
        c->num_tickets = (size_t)value;
        return SSL_CTX_set_num_tickets(c->ctx, (size_t)value) == 1 ? KSL_OK : KSL_ERROR;
    case KSL_OPT_KEYLOG:
        c->keylog = value != 0;
        return KSL_OK;
    case KSL_OPT_GENERIC_ALERTS:
        c->generic_alerts = value != 0;
        return KSL_OK;
    case KSL_OPT_TICKET_LIFETIME:
        return SSL_CTX_set_timeout(c->ctx, value) >= 0 ? KSL_OK : KSL_ERROR;
    case KSL_OPT_EARLY_DATA:
        if (c->role != KSL_SERVER) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: early data option is server-only");
            return KSL_ERROR;
        }
        c->early_data = value != 0;
        if (c->early_data)
            ksl_ctx_enable_early_data(c->ctx);
        return KSL_OK;
    case KSL_OPT_LEVEL_AFTER_PAUSE:
        if (c->role != KSL_CLIENT) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: level after pause is client-only");
            return KSL_ERROR;
        }
        c->level_after_pause = value != 0;
        return KSL_OK;
    case KSL_OPT_REVOCATION:
        if (c->role != KSL_CLIENT || value < KSL_REVOCATION_OFF || value > KSL_REVOCATION_REQUIRE_STAPLED) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: revocation is client-only (0..2)");
            return KSL_ERROR;
        }
#ifdef OPENSSL_NO_OCSP
        if (value != KSL_REVOCATION_OFF) {
            ksl_ctx_set_error(c, KSL_E_NOT_SUPPORTED, "ksl: built without OCSP (OpenSSL no-ocsp)");
            return KSL_ERROR;
        }
        return KSL_OK;
#else
        if (SSL_CTX_set_tlsext_status_type(c->ctx, value == KSL_REVOCATION_OFF ? -1 : TLSEXT_STATUSTYPE_ocsp) != 1) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: status_request type refused");
            return KSL_ERROR;
        }
        c->revocation = value;
        return KSL_OK;
#endif
    case KSL_OPT_SNI_PAUSE:
        if (c->role != KSL_SERVER) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: SNI pause is server-only");
            return KSL_ERROR;
        }
        c->sni_pause = value != 0;
        return KSL_OK;
    case KSL_OPT_ECH_GREASE:
        if (c->role != KSL_CLIENT) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: ECH GREASE is client-only");
            return KSL_ERROR;
        }
        c->ech_grease = value != 0;
        return KSL_OK;
    case KSL_OPT_ECH_ALPN_PAD:
        if (c->role != KSL_CLIENT || value < 0 || value > 4 + 2 + 0xffff) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: KSL_OPT_ECH_ALPN_PAD is a client's, 0 to 65541 octets");
            return KSL_ERROR;
        }
#if KSL_HAS_ECH
        if (SSL_CTX_ech_set_alpn_pad_target(c->ctx, (size_t)value) != 1) {
            ERR_clear_error();
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: OpenSSL refused the ALPN padding target");
            return KSL_ERROR;
        }
        return KSL_OK;
#else
        ksl_ctx_set_error(c, KSL_E_NOT_SUPPORTED, "ksl: this build has no ECH (OpenSSL 4 bundled only)");
        return KSL_ERROR;
#endif
    case KSL_OPT_CERT_COMPRESSION:
        if (value != 0 && value != 1) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: certificate compression is 0 or 1");
            return KSL_ERROR;
        }
        if (!cert_compression_set(c, value)) {
            ksl_ctx_set_error(c, KSL_E_NOT_SUPPORTED, "ksl: certificate compression is not available");
            return KSL_ERROR;
        }
        return KSL_OK;
    case KSL_OPT_ALPN_POLICY:
        if (c->role != KSL_SERVER || value < KSL_ALPN_POLICY_OPEN || value > KSL_ALPN_POLICY_REFUSE) {
            ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: ALPN policy is server-only (0..2)");
            return KSL_ERROR;
        }
        c->alpn_policy = value;
        return KSL_OK;
    default:
        ksl_ctx_set_error(c, KSL_E_BAD_ARG, "ksl: unknown option");
        return KSL_ERROR;
    }
}
int ksl_ctx_freeze(ksl_ctx *c) {
    ERR_clear_error();
    /* An OpenSSL server sends only a certificate chain compressed beforehand (statem_srvr.c, "Server can't compress on-demand"):
       the identity is final here, so it is compressed once per context, with each algorithm of the list, for every session under
       it (an SNI override's own chain with its own freeze; SSL_set_SSL_CTX carries it over). OpenSSL keeps an algorithm only where
       the output is smaller than the input, and returns 0 when none is: that chain then goes out as a plain Certificate (RFC 8879
       section 3 never obliges a sender to compress). A client compresses its certificate per handshake, as the server's
       CertificateRequest context is part of the message. */
    /* Where brotli cannot compress (Android and iOS, ADR-0025) the chain is compressed with zlib alone, which every client that
       offers both gets; OpenSSL would stop at brotli's failure without trying zlib. A failure of all of them is retried with zlib
       too. */
    if (!c->frozen && c->role == KSL_SERVER && c->cert_compression && c->has_leaf &&
        SSL_CTX_compress_certs(c->ctx, brotli_can_compress() ? 0 : TLSEXT_comp_cert_zlib) != 1) {
        ERR_clear_error();
        if (SSL_CTX_compress_certs(c->ctx, TLSEXT_comp_cert_zlib) != 1)
            ERR_clear_error();
    }
    c->frozen = 1;
    return KSL_OK;
}

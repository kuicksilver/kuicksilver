/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Certificate verification: OpenSSL verifier, client-side pause/resume (ADR-0012), the reference-identifier
 * matcher that runs on every path (ADR-0011), and the ClientHello pause for SNI selection. */
#include "ksl_internal.h"

static STACK_OF(X509) * capture_presented(X509_STORE_CTX *xctx) {
    STACK_OF(X509) *out = sk_X509_new_null();
    X509 *leaf = X509_STORE_CTX_get0_cert(xctx);
    if (leaf && X509_up_ref(leaf))
        sk_X509_push(out, leaf);
    STACK_OF(X509) *un = X509_STORE_CTX_get0_untrusted(xctx);
    for (int i = 0; un && i < sk_X509_num(un); i++) {
        X509 *x = sk_X509_value(un, i);
        if (X509_cmp(x, leaf) != 0 && X509_up_ref(x))
            sk_X509_push(out, x);
    }
    return out;
}
/* Whether the leaf matches the reference identifier: an IP literal (ip) or a DNS name (host, matched under the X509_CHECK_FLAG_*
   flags), the same matcher OpenSSL's own verifier applies (x509_vfy.c check_id). The one place that names OpenSSL's matching API:
   OpenSSL 4.1 deprecates X509_check_host and X509_check_ip_asc (CHANGES.md, PR 30403; a build with no-deprecated, as ours, has
   neither), so from 4.1 on, whatever the build's options, the identifier goes into a verification of the leaf alone, trusted as its own anchor (partial chain, no time
   check), whose callback lets every result but the name mismatch pass: X509_verify_cert then runs that same check_id, so the match
   is OpenSSL's on both. */
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
static int name_only_cb(int ok, X509_STORE_CTX *x) {
    int e = X509_STORE_CTX_get_error(x);
    return ok || (e != X509_V_ERR_HOSTNAME_MISMATCH && e != X509_V_ERR_IP_ADDRESS_MISMATCH);
}
#endif
int ksl_match_name(X509 *leaf, const char *host, const char *ip, unsigned flags) {
#if OPENSSL_VERSION_NUMBER < 0x40100000L
    if (ip)
        return X509_check_ip_asc(leaf, ip, 0) == 1;
    return host && X509_check_host(leaf, host, 0, flags, NULL) == 1;
#else
    if (!ip && !host)
        return 0;
    ERR_set_mark();
    X509_STORE *st = X509_STORE_new();
    X509_STORE_CTX *x = X509_STORE_CTX_new();
    int r = 0;
    if (st && x && X509_STORE_add_cert(st, leaf) == 1 && X509_STORE_CTX_init(x, st, leaf, NULL) == 1) {
        X509_VERIFY_PARAM *p = X509_STORE_CTX_get0_param(x);
        X509_VERIFY_PARAM_set_flags(p, X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_NO_CHECK_TIME);
        X509_VERIFY_PARAM_set_hostflags(p, flags);
        if ((ip ? X509_VERIFY_PARAM_set1_ip_asc(p, ip) : X509_VERIFY_PARAM_set1_host(p, host, 0)) == 1) {
            X509_STORE_CTX_set_verify_cb(x, name_only_cb);
            r = X509_verify_cert(x) == 1;
        }
    }
    X509_STORE_CTX_free(x);
    X509_STORE_free(st);
    ERR_pop_to_mark();
    return r;
#endif
}
/* Name and purpose checks that the platform verifier may have skipped (JDK/Android never check the name). */
static int ksl_match_leaf(ksl_ssl *s, X509 *leaf, int role_of_peer_is_server) {
    /* the verify name, or after an ECH rejection the public_name OpenSSL checks too (RFC 9849 section 6.1.7; ksl_ech.c) */
    if (role_of_peer_is_server &&
        !ksl_match_name(leaf, s->verify_ip ? NULL : ksl_verify_host(s), s->verify_ip, s->verify_flags))
        return X509_V_ERR_HOSTNAME_MISMATCH;
    if (X509_check_purpose(leaf, role_of_peer_is_server ? X509_PURPOSE_SSL_SERVER : X509_PURPOSE_SSL_CLIENT, 0) != 1)
        return X509_V_ERR_INVALID_PURPOSE;
    return X509_V_OK;
}
/* The X509 error whose libssl alert mapping (statem_lib.c x509table) yields the requested alert. */
static int alert_to_x509_error(int alert) {
    switch (alert) {
    case 40:
        return X509_V_ERR_APPLICATION_VERIFICATION; /* handshake_failure */
    case 43:
        return X509_V_ERR_INVALID_PURPOSE; /* unsupported_certificate */
    case 44:
        return X509_V_ERR_CERT_REVOKED;
    case 45:
        return X509_V_ERR_CERT_HAS_EXPIRED;
    case 46:
        return X509_V_OK; /* certificate_unknown: libssl's default for a failed callback without an error code */
    case 48:
        return X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
    case 80:
        return X509_V_ERR_UNSPECIFIED; /* internal_error: no verdict on the certificate (the handshake was given up) */
    default:
        return X509_V_ERR_CERT_REJECTED; /* bad_certificate (42) */
    }
}
/* OpenSSL's security level on a certificate chain as it was sent (or, for our own identity, configured): the checks
   X509_verify_cert runs on its own path (x509_vfy.c check_key_level, check_sig_level, check_auth_level; at the default level 2,
   112 bits), for the pause path, where the application decides (Custom, Tofu) or the platform did not say which path it built,
   and for ksl_ctx_set_identity_pkey, where OpenSSL checks only the keys (ssl_security_cert). Under TrustConfig.Platform the
   path the platform built is checked instead (built_path_level, KSL_OPT_LEVEL_AFTER_PAUSE).

   Which certificates: every one reachable from the leaf (index 0) through issuer edges that hold, an edge being a certificate
   whose name and key identifiers fit (X509_check_issued) AND whose key verifies the signature (X509_verify). Name matching
   alone would let a peer put a decoy before the real intermediate (same subject, no key identifiers, genuinely self-signed
   with a strong key) and end the walk there, so the weak intermediate behind it was never looked at. Each certificate is
   visited once; every issuer that verifies is followed, so cross-certificates (two certificates with one key) are all
   checked. This is stricter than OpenSSL, which checks only the path it builds and stops at the first certificate in its
   trust store (the owner's choice: a presented certificate above the application's anchor counts here); certificates on no
   verified path from the leaf are not looked at. Only X509_check_issued edges are followed: above a certificate whose AKID
   does not match its real issuer's SKID (a CA's misissuance) nothing is checked; a peer cannot make such a certificate, it
   would need the CA's key to sign it.

   What: every key needs the level's bits (the leaf's EE_KEY_TOO_SMALL, any other CA_KEY_TOO_SMALL), every signature too
   (CA_MD_TOO_WEAK: SHA-1 counts 63 bits, MD5 39) but the own signature of a certificate that is self-signed in fact,
   X509_self_signed(x, 1): its signature verifies under its own key (RFC 9846 section 4.5.1.3: MD5 MUST and SHA-1 SHOULD be
   refused with bad_certificate, except for "certificates that are self-signed or are trust anchors"; OpenSSL's EXFLAG_SS
   alone, v3_purp.c, compares only names, key identifiers and the signature's algorithm). Nothing is followed above such a
   certificate. libssl maps the three errors to bad_certificate (42), as on OpenSSL's path.

   Cost: X509_check_issued (names, cheap) for each visited certificate against the others, X509_verify only for those that
   pass it. At most 101 certificates are visited (OpenSSL's default verify depth, x509_vpm.c: 100 beyond the leaf) and at
   most 2n + 2 signatures verified for n certificates sent; a chain that needs more is refused with CERT_CHAIN_TOO_LONG
   (unknown_ca), the safe side: stopping instead would leave certificates unchecked, which is what a peer stuffing the
   chain with decoys of one subject would want, and a real chain needs one verification per certificate, two with
   cross-certificates. */
static int weak_chain(int x509_err) {
    ERR_clear_error();
    return x509_err;
}
int ksl_chain_security(int level, STACK_OF(X509) * chain) {
    static const int minbits[] = {80, 112, 128, 192, 256};
    int n = sk_X509_num(chain);
    if (level <= 0 || n <= 0)
        return X509_V_OK;
    if (level > 5)
        level = 5;
    int min = minbits[level - 1], head = 0, tail = 0, verifies = 0, budget = 2 * n + 2, err = X509_V_OK;
    unsigned char *seen = calloc((size_t)n, 1);
    int *queue = malloc((size_t)n * sizeof *queue);
    if (seen == NULL || queue == NULL) {
        free(seen);
        free(queue);
        return weak_chain(X509_V_ERR_OUT_OF_MEM);
    }
    seen[0] = 1;
    queue[tail++] = 0;
    while (err == X509_V_OK && head < tail) {
        if (head >= 101) {
            err = X509_V_ERR_CERT_CHAIN_TOO_LONG;
            break;
        }
        int idx = queue[head++];
        X509 *cur = sk_X509_value(chain, idx);
        EVP_PKEY *pk = X509_get0_pubkey(cur);
        if (pk == NULL || EVP_PKEY_get_security_bits(pk) < min) {
            err = idx == 0 ? X509_V_ERR_EE_KEY_TOO_SMALL : X509_V_ERR_CA_KEY_TOO_SMALL;
            break;
        }
        int self = X509_self_signed(cur, 1);
        ERR_clear_error(); /* 0 or -1 leave errors behind */
        if (self == 1)
            continue; /* its own signature verifies under its own key: an anchor */
        int bits = -1;
        if (!X509_get_signature_info(cur, NULL, NULL, &bits, NULL) || bits < min) {
            err = X509_V_ERR_CA_MD_TOO_WEAK;
            break;
        }
        for (int i = 0; i < n && err == X509_V_OK; i++) {
            X509 *x = sk_X509_value(chain, i);
            if (seen[i] || X509_check_issued(x, cur) != X509_V_OK)
                continue;
            if (++verifies > budget) {
                err = X509_V_ERR_CERT_CHAIN_TOO_LONG;
                break;
            }
            int v = X509_verify(cur, X509_get0_pubkey(x));
            ERR_clear_error();
            if (v == 1) {
                seen[i] = 1;
                queue[tail++] = i;
            }
        }
    }
    free(seen);
    free(queue);
    return weak_chain(err);
}
/* The level on a path a verifier built, leaf first and its trust anchor last (T.5b: TrustConfig.Platform, where the platform
   decides which of the certificates the peer sent it uses): x509_vfy.c check_auth_level, which X509_verify_cert runs on its own
   path after the leaf's key (EE_KEY_TOO_SMALL): every other key, the anchor's included (CA_KEY_TOO_SMALL), and every
   signature but the anchor's at index n - 1 (CA_MD_TOO_WEAK), whether or not the anchor is self-signed: a trust anchor begins
   the path (RFC 9846 section 4.5.1.3: SHA-1 and MD5 may be accepted for "certificates that are self-signed or are trust
   anchors"). The same minimum bits as ksl_chain_security; at most 101 certificates (OpenSSL's default verify depth).
   Invariant the caller keeps: the last certificate IS the trust anchor the verifier ended at (Android, SecTrust and Windows
   return it; the JDK path is rebuilt with its anchor appended). A path that may not end at its anchor (the platform did not
   say) must go through ksl_chain_security instead (built = 0), or the last certificate's signature would go unchecked. */
static int built_path_level(int level, STACK_OF(X509) * path) {
    static const int minbits[] = {80, 112, 128, 192, 256};
    int n = sk_X509_num(path);
    if (level <= 0 || n <= 0)
        return X509_V_OK;
    if (level > 5)
        level = 5;
    if (n > 101)
        return X509_V_ERR_CERT_CHAIN_TOO_LONG;
    int min = minbits[level - 1];
    for (int i = 0; i < n; i++) {
        X509 *x = sk_X509_value(path, i);
        EVP_PKEY *pk = X509_get0_pubkey(x);
        int bits = -1;
        if (pk == NULL || EVP_PKEY_get_security_bits(pk) < min)
            return weak_chain(i == 0 ? X509_V_ERR_EE_KEY_TOO_SMALL : X509_V_ERR_CA_KEY_TOO_SMALL);
        if (i < n - 1 && (!X509_get_signature_info(x, NULL, NULL, &bits, NULL) || bits < min))
            return weak_chain(X509_V_ERR_CA_MD_TOO_WEAK);
    }
    return X509_V_OK;
}
int ksl_chain_level(const uint8_t *chain, size_t chain_len, int built) {
    ERR_clear_error();
    STACK_OF(X509) *sk = NULL;
    if (chain == NULL || chain_len == 0 || !ksl_parse_chain(chain, chain_len, &sk) || sk_X509_num(sk) == 0) {
        sk_X509_pop_free(sk, X509_free);
        ERR_clear_error();
        return -1;
    }
    /* the compile-time default, which every ksl client context has: SSL_CTX_new starts at it (ssl_cert.c ssl_cert_new) and
       the Kotlin layer never passes @SECLEVEL; were a context ever lowered, this check would stay at the default, the safe side */
    int r =
        built ? built_path_level(OPENSSL_TLS_SECURITY_LEVEL, sk) : ksl_chain_security(OPENSSL_TLS_SECURITY_LEVEL, sk);
    sk_X509_pop_free(sk, X509_free);
    ERR_clear_error();
    return r;
}
static int fail_with(ksl_ssl *s, X509_STORE_CTX *xctx, int x509_err) {
    s->verify_err = x509_err;
    if (x509_err == X509_V_ERR_CERT_NOT_YET_VALID)
        x509_err = X509_V_ERR_CERT_HAS_EXPIRED; /* both map to certificate_expired (45), RFC 9846 section 6.2 */
    X509_STORE_CTX_set_error(xctx, s->owner->generic_alerts ? X509_V_ERR_APPLICATION_VERIFICATION : x509_err);
    return 0;
}
/* The pins of c (ksl_ctx_set_pins) against a chain a verification built, leaf first: 1 without pins, or when the SHA-256 of the
   SubjectPublicKeyInfo of the leaf, or under KSL_PINS_CHAIN of any certificate, is one of them. A certificate that cannot be
   digested matches nothing, and neither does no chain at all. */
static int pins_match(const ksl_ctx *c, STACK_OF(X509) * chain) {
    if (c->pins == NULL)
        return 1;
    int n = sk_X509_num(chain);
    if (n > 1 && c->pins_scope == KSL_PINS_LEAF)
        n = 1;
    for (int i = 0; i < n; i++) {
        uint8_t h[32];
        if (ksl_x509_spki_sha256(sk_X509_value(chain, i), h) != KSL_OK)
            continue;
        for (size_t k = 0; k < c->pins_count; k++)
            if (memcmp(h, c->pins + 32 * k, 32) == 0)
                return 1;
    }
    return 0;
}
/* bad_certificate (42), while OpenSSL can still send it: this side's handshake is not complete (the peer's is, when it is a TLS 1.3
   client, which has the server's Finished before it sends its certificate) */
static int fail_pins(ksl_ssl *s, X509_STORE_CTX *xctx) {
    s->pin_refused = 1;
    return fail_with(s, xctx, X509_V_ERR_CERT_REJECTED);
}
/* The certificate of a server that rejected this session's ECH is the public_name's, and the pins are the origin's: the handshake
   ends with ech_required whatever it is (RFC 9849 section 6.1.7), and the retry is held to them */
static int is_ech_rejection(ksl_ssl *s) {
    return s->ech_set && ksl_ech_status(s) != KSL_ECH_ACCEPTED;
}
static int verify_stack(ksl_ctx *c, STACK_OF(X509) * sk, const char *name, int64_t at, int *x509_err,
                        STACK_OF(X509) * *built);
/* ksl_ssl_set_client_ca: the chain passed under the session's context; it must pass under the current one too, pins included */
static int passes_client_ca(ksl_ssl *s, X509_STORE_CTX *xctx) {
    STACK_OF(X509) *built = NULL;
    int err = X509_V_OK;
    if (!verify_stack(s->client_ca, s->presented_chain, NULL, 0, &err, &built)) {
        sk_X509_pop_free(built, X509_free);
        return fail_with(s, xctx, err != X509_V_OK ? err : X509_V_ERR_UNSPECIFIED);
    }
    if (!pins_match(s->client_ca, built)) {
        sk_X509_pop_free(s->validated_chain, X509_free);
        s->validated_chain = built; /* the path no pin matched */
        return fail_pins(s, xctx);
    }
    sk_X509_pop_free(built, X509_free);
    return 1;
}
int ksl_cert_verify_cb(X509_STORE_CTX *xctx, void *arg) {
    (void)arg;
    SSL *ssl = X509_STORE_CTX_get_ex_data(xctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    ksl_ssl *s = SSL_get_ex_data(ssl, 1);
    /* the side comes from the SSL itself, not from the owner context: a context of the other role (an SNI override is refused one,
       ksl_ssl_sni_resume) never changes whose rules apply */
    int client = !SSL_is_server(ssl), peer_is_server = client;
    sk_X509_pop_free(s->presented_chain, X509_free);
    s->presented_chain = capture_presented(xctx);
    /* RFC 7627 section 5.2: "If a client receives a ServerHello without the extension, it SHOULD abort the handshake if it does not
       wish to interoperate with legacy servers" (ksl does not: local policy, which that SHOULD allows; RFC 9325 section 3.5 requires
       the extension's support). A TLS 1.2 server without extended master secret is refused here, the first callback after its
       ServerHello, so that OpenSSL sends handshake_failure (X509_V_ERR_APPLICATION_VERIFICATION) before our Finished (RFC 9846
       section 6.1); the check after the handshake (ksl_drive) could only drop the connection without an alert */
    if (client && s->mode == KSL_MODE_TCP && SSL_version(ssl) < TLS1_3_VERSION && !s->server_hello_ems) {
        s->ems_refused = 1;
        X509_STORE_CTX_set_error(xctx, X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
    if (client && s->verify_mode == KSL_VERIFY_NONE)
        return 1; /* no verification (tests); the client's SSL is SSL_VERIFY_PEER. The session's mode: a context switched after ksl_ssl_new does not change it */
    if (client && s->verify_mode == KSL_VERIFY_PAUSE) {
        /* statem_clnt.c: the pause happens only when the callback returns 1 AND retry_verify is set; 0 is a plain failure. */
        if (s->verify_pending == 0) {
            /* refused before the pause: the application (Custom, Tofu) is never asked about a chain below the security level. With
               KSL_OPT_LEVEL_AFTER_PAUSE (Platform) the caller holds the path the platform built to it instead (ksl_chain_level): a
               certificate the peer sent that the platform does not use (an extra cross-certificate) does not count, as on OpenSSL's path */
            int weak = s->owner->level_after_pause
                           ? X509_V_OK
                           : ksl_chain_security(SSL_get_security_level(ssl), s->presented_chain);
            if (weak != X509_V_OK) {
                s->verify_pending = 3;
                return fail_with(s, xctx, weak);
            }
            s->verify_pending = 1;
            (void)SSL_set_retry_verify(ssl);
            return 1;
        }
        if (s->verify_pending == 1) {
            (void)SSL_set_retry_verify(ssl);
            return 1;
        }
        s->verify_pending = 3;
        if (s->verify_decision) {
            int e = ksl_match_leaf(s, X509_STORE_CTX_get0_cert(xctx), 1);
            if (e == X509_V_OK)
                return 1;
            return fail_with(s, xctx, e);
        }
        /* a Kotlin-side rejection: the requested alert decides the wire error; verify_err keeps it for the caller */
        s->verify_err = alert_to_x509_error(s->verify_alert);
        X509_STORE_CTX_set_error(xctx, s->owner->generic_alerts ? X509_V_ERR_APPLICATION_VERIFICATION : s->verify_err);
        return 0;
    }
    /* OpenSSL verifier: trust store + purpose + name (the SSL object carries the verify params) */
    if (X509_verify_cert(xctx) != 1) {
        return fail_with(s, xctx, X509_STORE_CTX_get_error(xctx));
    }
    int e = ksl_match_leaf(s, X509_STORE_CTX_get0_cert(xctx), peer_is_server);
    if (e != X509_V_OK)
        return fail_with(s, xctx, e);
    sk_X509_pop_free(s->validated_chain, X509_free);
    s->validated_chain = X509_STORE_CTX_get1_chain(xctx);
    if (!is_ech_rejection(s) && !pins_match(s->owner, s->validated_chain))
        return fail_pins(s, xctx);
    return s->client_ca == NULL || passes_client_ca(s, xctx);
}
/* Every server's ClientHello: QUIC needs ALPN (RFC 9001 section 8.1: "endpoints MUST immediately close a connection ... with a
   no_application_protocol TLS alert (QUIC error code 0x0178)"); OpenSSL calls the ALPN select callback only when the extension is
   present, so a ClientHello without it is refused here, as OpenSSL's own QUIC stack and BoringSSL do. Then the pause for SNI selection
   (KSL_OPT_SNI_PAUSE): Kotlin reads ksl_ssl_client_hello and answers with ksl_ssl_sni_resume; the override is applied once (a second
   ClientHello after HelloRetryRequest keeps it). */
int ksl_client_hello_sni(SSL *ssl, const unsigned char **name, size_t *len) {
    const unsigned char *p;
    size_t l;
    *name = NULL;
    *len = 0;
    if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_server_name, &p, &l) == 1 && l >= 5 &&
        p[2] == 0) { /* list len(2) type(1) name len(2) name */
        size_t nl = ((size_t)p[3] << 8) | p[4];
        if (5 + nl <= l) {
            *name = p + 5;
            *len = nl;
            return 1;
        }
    }
    return 0; /* none; OpenSSL refuses a malformed extension itself (decode_error) */
}
/* The tag a ticket carries for its server name: SHA-256 of a presence byte and the host name in ASCII lower case (DNS names
   compare case-insensitively, RFC 4343 section 3) without one final dot (RFC 6066 section 3), the spelling the SNI selector is
   given (SniSelection.kt, clientHelloInfo), so that no name and every distinct name have distinct tags. */
static int sni_tag(SSL *ssl, uint8_t out[32]) {
    const unsigned char *name;
    size_t len;
    uint8_t has = (uint8_t)ksl_client_hello_sni(ssl, &name, &len);
    if (len > 1 && name[len - 1] == '.')
        len--;
    unsigned int ol = 0;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    int ok = m && EVP_DigestInit_ex(m, EVP_sha256(), NULL) == 1 && EVP_DigestUpdate(m, &has, 1) == 1;
    for (size_t i = 0; ok && i < len; i += 64) {
        uint8_t low[64];
        size_t k = len - i < sizeof low ? len - i : sizeof low;
        for (size_t j = 0; j < k; j++) {
            uint8_t ch = name[i + j];
            low[j] = ch >= 'A' && ch <= 'Z' ? (uint8_t)(ch + 32) : ch;
        }
        ok = EVP_DigestUpdate(m, low, k) == 1;
    }
    ok = ok && EVP_DigestFinal_ex(m, out, &ol) == 1 && ol == 32;
    EVP_MD_CTX_free(m);
    return ok;
}
/* The digest of what else a QUIC client may not change in a second ClientHello: its quic_transport_parameters (RFC 9001 section 8.2)
   with a presence byte, so that none and an empty extension differ, and its legacy_session_id, which the transport refuses itself
   when it is not empty (RFC 9001 section 8.4, PROTOCOL_VIOLATION, for which TLS has no alert). *has_tp: the extension is there. */
static int quic_tag(SSL *ssl, uint8_t out[32], int *has_tp) {
    const unsigned char *tp = NULL, *sid = NULL;
    size_t len = 0, sid_len = SSL_client_hello_get0_session_id(ssl, &sid);
    uint8_t head[2] = {SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_quic_transport_parameters, &tp, &len) == 1,
                       (uint8_t)sid_len}; /* at most 32 bytes */
    *has_tp = head[0];
    unsigned int ol = 0;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    int ok = m && EVP_DigestInit_ex(m, EVP_sha256(), NULL) == 1 && EVP_DigestUpdate(m, head, sizeof head) == 1 &&
             (sid_len == 0 || EVP_DigestUpdate(m, sid, sid_len) == 1) &&
             (len == 0 || EVP_DigestUpdate(m, tp, len) == 1) && EVP_DigestFinal_ex(m, out, &ol) == 1 && ol == 32;
    EVP_MD_CTX_free(m);
    return ok;
}
/* Takes the digests of this ClientHello's server name (sni_tag) and QUIC part (quic_tag): 0, or the alert that refuses it. RFC 9846
   section 4.2.2 (RFC 8446 section 4.1.2): after a HelloRetryRequest "the client MUST send the same ClientHello without modification,
   except" for a few listed changes, and these are not among them. OpenSSL compares none of it, and what the first ClientHello
   settled stays: the identity chosen for its name, the QUIC version chosen from its transport parameters (RFC 9368 section 2.3), the
   transport's limits. This callback runs again for the same ClientHello after a pause (`second` is 0); its digests are then the same.
   RFC 9001 section 8.2: "endpoints that receive ClientHello or EncryptedExtensions messages without the quic_transport_parameters
   extension MUST close the connection with an error of type 0x016d" (missing_extension). A HelloRetryRequest goes out before OpenSSL
   looks for the extension, so the second ClientHello is refused when it or the first lacks it; not the first one, whose TLS
   version is not chosen yet here: OpenSSL would send the alert as handshake_failure. */
static int take_hello_tags(SSL *ssl, ksl_ssl *s, int second) {
    uint8_t name[32], quic[32] = {0};
    int has_tp = 1;
    if (!sni_tag(ssl, name) || (s->mode == KSL_MODE_QUIC && !quic_tag(ssl, quic, &has_tp)))
        return SSL_AD_INTERNAL_ERROR;
    if (second && !(has_tp && s->hello_has_tp))
        return SSL_AD_MISSING_EXTENSION;
    if (s->hello_tagged && (memcmp(name, s->sni_tag, sizeof name) != 0 || memcmp(quic, s->quic_tag, sizeof quic) != 0))
        return SSL_AD_ILLEGAL_PARAMETER;
    memcpy(s->sni_tag, name, sizeof name);
    memcpy(s->quic_tag, quic, sizeof quic);
    s->hello_tagged = 1;
    s->hello_has_tp = has_tp;
    return 0;
}
/* RFC 7301 section 3.1: ProtocolName protocol_name_list<2..2^16-1>, each ProtocolName <1..2^8-1>; the list length is exact (OpenSSL's
   own check, tls_parse_ctos_alpn, which runs after this callback) */
static int alpn_ext_well_formed(const unsigned char *p, size_t l) {
    if (l < 2 || (((size_t)p[0] << 8) | p[1]) != l - 2 || l == 2)
        return 0;
    for (size_t i = 2; i < l;) {
        size_t n = p[i];
        if (n == 0 || n > l - i - 1)
            return 0;
        i += 1 + n;
    }
    return 1;
}
/* The server's group choice by its own order (ksl_prefer_server_groups) for this ClientHello, under the session's current context (the
   SNI override once applied): 0 when the list could not be applied (internal_error) */
static int prefer_groups(SSL *ssl, ksl_ssl *s) {
    const unsigned char *ks;
    size_t ks_len;
    if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_key_share, &ks, &ks_len) != 1)
        return 1; /* TLS 1.2, or OpenSSL refuses the ClientHello for the missing extension */
    int choice = ksl_key_share_choice(s->owner, ks, ks_len);
    return choice == -2 || ksl_prefer_server_groups(s->owner, ssl, choice);
}
/* KSL_OPT_ALPN_POLICY of the session's current context (the SNI override once applied), TLS over TCP only: nonzero and the alert
   set when this ClientHello is refused */
static int alpn_policy_refuses(SSL *ssl, ksl_ssl *s, int *al) {
    const unsigned char *ext;
    size_t ext_len;
    if (s->mode != KSL_MODE_TCP || s->owner->alpn_policy == KSL_ALPN_POLICY_OPEN)
        return 0;
    if (s->owner->alpn_policy == KSL_ALPN_POLICY_REFUSE ||
        SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_application_layer_protocol_negotiation, &ext, &ext_len) != 1) {
        *al = SSL_AD_NO_APPLICATION_PROTOCOL;
        return 1;
    }
    return 0;
}
int ksl_client_hello_cb(SSL *ssl, int *al, void *arg) {
    (void)arg;
    ksl_ssl *s = SSL_get_ex_data(ssl, 1);
    const unsigned char *ext;
    size_t ext_len;
    /* RFC 9846 section 4.2.2: "A server which receives a legacy_version value not equal to 0x0303 MUST abort the handshake with a
       protocol_version alert" (OpenSSL tolerates 0x0301 and 0x0302 next to supported_versions); a TLS 1.2 ClientHello carries
       0x0303 too (section 4.3.1, App. E.5) */
    if (SSL_client_hello_get0_legacy_version(ssl) != TLS1_2_VERSION) {
        *al = SSL_AD_PROTOCOL_VERSION;
        return SSL_CLIENT_HELLO_ERROR;
    }
    if (!ksl_ech_inner_versions_ok(ssl)) { /* RFC 9849 section 7.1 (ksl_ech.c) */
        *al = SSL_AD_ILLEGAL_PARAMETER;
        return SSL_CLIENT_HELLO_ERROR;
    }
    int has_alpn =
        SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_application_layer_protocol_negotiation, &ext, &ext_len) == 1;
    /* a malformed ALPN extension is decode_error, as OpenSSL would send it, before any decision that could answer it with another
       alert (the SNI pause, KSL_OPT_ALPN_POLICY) */
    if (has_alpn && !alpn_ext_well_formed(ext, ext_len)) {
        *al = SSL_AD_DECODE_ERROR;
        return SSL_CLIENT_HELLO_ERROR;
    }
    if (s->mode == KSL_MODE_QUIC && !has_alpn) {
        *al = SSL_AD_NO_APPLICATION_PROTOCOL;
        return SSL_CLIENT_HELLO_ERROR;
    }
    /* RFC 6066 section 3: a server "MUST NOT accept the request to resume the session if the server_name extension contains a
       different name". OpenSSL compares no name on a TLS 1.3 resumption, and virtual hosts of one server (SNI overrides with the
       same trust, hence the same session context, and the process-wide ticket keys) would accept each other's tickets: every
       ticket carries this tag (ticket_gen_cb), and a ticket of another name runs a full handshake (ticket_dec_cb). Taken from the
       ClientHello itself: OpenSSL decrypts the ticket before it parses server_name, so SSL_get_servername is not yet set then. */
    int first_done = !s->owner->sni_pause || s->sni_pending == 3; /* no pause (left) for the ClientHello at hand */
    int refused = take_hello_tags(ssl, s, s->hello_tagged && first_done);
    if (refused) {
        *al = refused;
        return SSL_CLIENT_HELLO_ERROR;
    }
    /* without a pause, or a second ClientHello after HelloRetryRequest (under the override chosen for the first) */
    if (first_done) {
        if (!prefer_groups(ssl, s)) {
            *al = SSL_AD_INTERNAL_ERROR;
            return SSL_CLIENT_HELLO_ERROR;
        }
        return alpn_policy_refuses(ssl, s, al) ? SSL_CLIENT_HELLO_ERROR : SSL_CLIENT_HELLO_SUCCESS;
    }
    if (s->sni_pending == 0) {
        s->sni_pending = 1;
        return SSL_CLIENT_HELLO_RETRY;
    }
    if (s->sni_pending == 1)
        return SSL_CLIENT_HELLO_RETRY;
    s->sni_pending = 3;
    /* RFC 9846 section 9.2: missing_extension (109) for a ClientHello without server_name. OpenSSL maps an alert sent before the
       version is chosen with the TLS 1.2 table, where missing_extension becomes handshake_failure (tls1_alert_code): it is sent
       from server_name_cb instead, which runs once the extensions are parsed and the version is chosen, before the server's
       first flight (a TLS 1.2 handshake still gets handshake_failure: TLS 1.2 has no missing_extension) */
    if (s->sni_decision_alert == SSL_AD_MISSING_EXTENSION) {
        s->sni_late_alert = SSL_AD_MISSING_EXTENSION;
        return SSL_CLIENT_HELLO_SUCCESS;
    }
    if (s->sni_decision_alert) {
        *al = s->sni_decision_alert;
        return SSL_CLIENT_HELLO_ERROR;
    }
    if (s->sni_override) {
        ksl_ctx *o = s->sni_override;
        if (!SSL_set_SSL_CTX(ssl, o->ctx) || !ksl_ctx_apply_to_ssl(o, ssl)) {
            *al = SSL_AD_INTERNAL_ERROR;
            return SSL_CLIENT_HELLO_ERROR;
        }
        /* ALPN: the override's SSL_CTX carries its own select callback (arg = o); the frozen base context, shared by other sessions, is never written */
        s->owner = o;
        s->verify_mode = o->verify_mode; /* ownership of the session's settings moves to the override context */
        SSL_set_ex_data(ssl, 1, s);
    }
    if (!prefer_groups(ssl, s)) {
        *al = SSL_AD_INTERNAL_ERROR;
        return SSL_CLIENT_HELLO_ERROR;
    }
    return alpn_policy_refuses(ssl, s, al) ? SSL_CLIENT_HELLO_ERROR : SSL_CLIENT_HELLO_SUCCESS;
}
/* A chain (leaf first) checked again outside its handshake, with c's trust store, time, name, purpose, security level and CRLs: 1
   when it passes. X509_STORE is safe to share between threads for verification. With `built`, the path X509_verify_cert built is
   handed out on success (the caller frees it). *x509_err is 0 for a failure that is no verdict (memory, an unusable name). */
static int verify_stack(ksl_ctx *c, STACK_OF(X509) * sk, const char *name, int64_t at, int *x509_err,
                        STACK_OF(X509) * *built) {
    X509_STORE_CTX *x = X509_STORE_CTX_new();
    int ok = 0, err = 0;
    if (x && X509_STORE_CTX_init(x, SSL_CTX_get_cert_store(c->ctx), sk_X509_value(sk, 0), sk) == 1 &&
        X509_STORE_CTX_set_default(x, c->role == KSL_CLIENT ? "ssl_server" : "ssl_client") == 1) {
        X509_VERIFY_PARAM *p = X509_STORE_CTX_get0_param(x);
        int named = 1;
        X509_VERIFY_PARAM_set1(
            p, SSL_CTX_get0_param(c->ctx)); /* the context's flags (PARTIAL_CHAIN for AnchoredCa) and depth */
        /* the security level, as a handshake sets it (ssl_cert.c ssl_verify_internal): weak keys and signatures on the path fail */
        X509_VERIFY_PARAM_set_auth_level(p, SSL_CTX_get_security_level(c->ctx));
        if (at > 0)
            X509_VERIFY_PARAM_set_time(p, (time_t)at);
        if (c->role == KSL_CLIENT) {
            X509_VERIFY_PARAM_set_hostflags(p,
                                            X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            if (X509_VERIFY_PARAM_set1_ip_asc(p, name) != 1) {
                ERR_clear_error();
                named = X509_VERIFY_PARAM_set1_host(p, name, 0) == 1;
            }
        }
        if (named) {
            ok = X509_verify_cert(x) == 1;
            err = ok ? X509_V_OK : X509_STORE_CTX_get_error(x);
            if (ok && built) {
                *built = X509_STORE_CTX_get1_chain(x);
                ok = *built != NULL;
            }
        }
    }
    X509_STORE_CTX_free(x);
    ERR_clear_error();
    *x509_err = ok ? X509_V_OK : err;
    return ok;
}
/* Resumption (ADR-0011): a resumed handshake carries no Certificate, so the chain cached from the full handshake is verified again
   with the current trust. */
static int verify_chain(ksl_ctx *c, const uint8_t *chain, size_t chain_len, const char *name, int64_t at, int *x509_err,
                        STACK_OF(X509) * *built) {
    ERR_clear_error();
    if (x509_err)
        *x509_err = 0;
    if (c->role == KSL_CLIENT && (!name || !*name))
        return KSL_ERROR; /* no error is written into the shared context: *x509_err says it all */
    STACK_OF(X509) *sk = NULL;
    if (!ksl_parse_chain(chain, chain_len, &sk) || sk_X509_num(sk) == 0) {
        sk_X509_pop_free(sk, X509_free);
        return KSL_ERROR;
    }
    int err = 0, ok = verify_stack(c, sk, name, at, &err, built);
    sk_X509_pop_free(sk, X509_free);
    if (ok)
        return KSL_OK;
    if (x509_err)
        *x509_err = err;
    return KSL_ERROR;
}
int ksl_ctx_verify_chain(ksl_ctx *c, const uint8_t *chain, size_t chain_len, const char *name, int64_t at,
                         int *x509_err) {
    return verify_chain(c, chain, chain_len, name, at, x509_err, NULL);
}
int ksl_ctx_verify_chain_path(ksl_ctx *c, const uint8_t *chain, size_t chain_len, const char *name, int64_t at,
                              int *x509_err, uint8_t *path, size_t cap, size_t *path_len) {
    if (path_len)
        *path_len = 0;
    STACK_OF(X509) *built = NULL;
    int r = verify_chain(c, chain, chain_len, name, at, x509_err, &built);
    if (r != KSL_OK)
        return r;
    size_t need = 0;
    int ok = 1;
    for (int i = 0; ok && i < sk_X509_num(built); i++) {
        int l = i2d_X509(sk_X509_value(built, i), NULL);
        ok = l > 0 && ksl_span_fits(need, 4 + (size_t)l, SIZE_MAX);
        if (ok)
            need += 4 + (size_t)l;
    }
    if (ok && path && cap >= need) {
        size_t off = 0;
        for (int i = 0; ok && i < sk_X509_num(built); i++) {
            unsigned char *q = path + off + 4;
            int l = i2d_X509(sk_X509_value(built, i), &q);
            ok = l > 0;
            if (ok) {
                path[off] = (uint8_t)(l >> 24);
                path[off + 1] = (uint8_t)(l >> 16);
                path[off + 2] = (uint8_t)(l >> 8);
                path[off + 3] = (uint8_t)l;
                off += 4 + (size_t)l;
            }
        }
    }
    sk_X509_pop_free(built, X509_free);
    ERR_clear_error();
    if (!ok)
        return KSL_ERROR; /* *x509_err stays 0: the path could not be encoded */
    if (path_len)
        *path_len = need;
    return KSL_OK;
}

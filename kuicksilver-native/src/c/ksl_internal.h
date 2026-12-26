/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Private structures shared by the ksl translation units. Not part of the ABI. */
#ifndef KSL_INTERNAL_H
#define KSL_INTERNAL_H
#include "ksl.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>

/* System-OpenSSL mode (KSL_SYSTEM_OPENSSL, Linux only): the newest OpenSSL major version a system libssl may have. The one switch of
 * the accepted range: the default is 3 (3.5 and newer 3.x), so a libssl.so.4 is refused with KSL_INIT_VERSION. 4.x is prepared
 * but not supported in 0.3.0; building with -DKSL_SYSTEM_OPENSSL_MAX_MAJOR=4 (tools/ci/system-openssl.sh reads
 * KSL_SYSTEM_OPENSSL_MAX_MAJOR) is how the range is opened once 4.x is supported. */
#define KSL_SYSTEM_OPENSSL_DEFAULT_MAX_MAJOR 3
/* Encrypted Client Hello (ksl_ech.c): with the bundled OpenSSL 4 only. A system libssl is not used for it: 3.x has no ECH, and a
   system 4.x would lack the patch ADR-0019 carries for ECH after a HelloRetryRequest. */
#if !defined(KSL_SYSTEM_OPENSSL) && OPENSSL_VERSION_MAJOR >= 4 && !defined(OPENSSL_NO_ECH)
#define KSL_HAS_ECH 1
#else
#define KSL_HAS_ECH 0
#endif
#ifndef KSL_SYSTEM_OPENSSL_MAX_MAJOR
#define KSL_SYSTEM_OPENSSL_MAX_MAJOR KSL_SYSTEM_OPENSSL_DEFAULT_MAX_MAJOR
#endif
/* Whether a libssl reporting OpenSSL_version_num() == num lies in the accepted range: at least 3.5.0, at most major max_major.
 * Always compiled, so the C tests cover the range without a system libssl. */
int ksl_system_openssl_version_ok(unsigned long num, unsigned max_major);

#define KSL_GROUPS_MAX 8        /* entries of ksl_group_table: a list names each at most once */
#define KSL_GROUPS_LIST_MAX 192 /* the longest list: every group of the table, each with '*' and ':' (fits with room) */
#define KSL_GROUP_SHARES_MAX 4  /* key shares a client sends (OpenSSL's OPENSSL_CLIENT_MAX_KEY_SHARES) */

#define KSL_EVQ 32
#define KSL_NLEVELS 4
#define KSL_QUIC_LEVEL_MAX (256u * 1024u) /* unread CRYPTO bytes ksl holds per level (ksl_quic_provide) */
#define KSL_MSG 512
/* clang-format off */
#define KSL_CLIENT_TICKETS 6 /* tickets a TCP client session keeps until they are handed out (ksl_ctx.c new_session_cb) */
/* clang-format on */

typedef struct {
    uint8_t *buf;
    size_t len, cap, consumed;
} ksl_inbuf;

struct ksl_ctx {
    SSL_CTX *ctx;
    int role, verify_mode, client_cert_mode, frozen, sni_pause, keylog, generic_alerts, early_data, level_after_pause;
    int revocation;  /* client: KSL_REVOCATION_* (ksl_ocsp.c) */
    int alpn_policy; /* server: KSL_ALPN_POLICY_*, TCP sessions (ksl_client_hello_cb, ksl_drive) */
    int has_crls;    /* ksl_ctx_set_crls added CRLs to the context's own store */
    int64_t
        crl_next_update; /* the earliest nextUpdate of those CRLs (epoch seconds), 0 when none has one (ksl_ctx.c peer_bound) */
    uint8_t *pins;     /* ksl_ctx_set_pins: SHA-256 digests of SubjectPublicKeyInfo, NULL for none */
    size_t pins_count; /* 32 bytes each */
    int pins_scope;    /* KSL_PINS_* */
    int ech_grease;    /* client: KSL_OPT_ECH_GREASE */
    int abort_ext; /* client: ksl_tcp_abort's ClientHello extension is registered (only on contexts that allow TLS 1.2) */
    /* server: the ECH keys new sessions copy (a reference), replaced whole under ech_lock (ksl_ctx_set_ech_keys) */
    ksl_ech_keys *ech_keys;
    CRYPTO_RWLOCK *ech_lock;
    int cert_compression; /* KSL_OPT_CERT_COMPRESSION: RFC 8879 offered and accepted (brotli, zlib); a server's chain compressed at freeze */
    /* server: the verdict on the last stapled response checked (ksl_ocsp.c server_status), shared by the sessions under the lock */
    CRYPTO_RWLOCK *ocsp_lock;
    uint8_t ocsp_hash[32];
    X509 *ocsp_leaf; /* compared, never dereferenced or owned */
    int64_t ocsp_from, ocsp_until;
    size_t num_tickets;
    uint8_t alpn[256];
    size_t alpn_len;
    /* settings SSL_new copies into each session, kept so an SNI override can apply them (ksl_ctx_apply_to_ssl) */
    char suites13[256], list12[512];
    /* the key-exchange groups (ksl_ctx_set_groups) as OpenSSL takes them: names of ksl_group_table, a client's key shares marked
       '*'; group_idx: the same groups in order, as indexes into the table (the server's choice, ksl_prefer_server_groups) */
    char groups[KSL_GROUPS_LIST_MAX];
    uint8_t group_idx[KSL_GROUPS_MAX];
    size_t group_count;
    uint8_t sid_ctx[32];
    size_t sid_ctx_len;
    uint8_t *ticket_keys;
    size_t ticket_key_count; /* 80-byte entries, first encrypts */
    uint32_t
        ticket_rotate; /* > 0: the process's generated keys, rotated at this period (ksl_tickets.c), instead of ticket_keys */
    int64_t auth_timeout; /* server: seconds a resumption chain may follow its full handshake (ksl_ctx.c) */
    uint8_t leaf_sha256[32];
    int64_t leaf_not_after;
    int has_leaf;     /* the identity's leaf, digested once when it is set (tickets bind it) */
    int shared_roots; /* the cert store is the process-wide system store: never modified */
    int own_roots;    /* ksl_ctx_set_roots installed certificates into the context's own store (CRLs may join them) */
    uint32_t last_err;
    char last_msg[KSL_MSG];
};

/* The key log lines a session keeps until its caller drains them: about 340 lines of a TLS 1.3 session (a handshake writes 5). A
   line that would pass the bound is not kept (keylog_cb): what is not drained must not grow with the key updates. */
#define KSL_KEYLOG_MAX (64u * 1024u)

struct ksl_ssl {
    ksl_ctx *owner;
    SSL *ssl;
    int mode, done, fatal, read_level, write_level;
    uint8_t *tp;
    size_t tp_len; /* must outlive the handshake: OpenSSL keeps the pointer */
    uint32_t quic_version;
    int hs_keys; /* version whose labels derive Handshake/1-RTT keys; set once Handshake keys exist */
    int client_hellos; /* QUIC client: ClientHellos written; a second one follows a HelloRetryRequest (ksl_quic.c cb_crypto_send) */
    uint32_t
        orig_version; /* server: the client's original version (0 until negotiated); labels of 0-RTT keys (RFC 9369 4.1) */
    ksl_inbuf in[KSL_NLEVELS], stash[KSL_NLEVELS]; /* stash receives bytes while a record is outstanding */
    int rcd_level; /* level of the record handed to OpenSSL and not yet released, or -1 */
    ksl_event q[KSL_EVQ];
    uint8_t *qbuf[KSL_EVQ];
    int qh, qt;
    uint8_t *last_popped;
    /* verification */
    int verify_mode; /* the owner's KSL_VERIFY_* when the session was made (or its SNI override's) */
    int verify_name_set;
    char *verify_host;
    char *verify_ip;
    unsigned verify_flags;
    int verify_pending, verify_decision, verify_alert;
    int ech_set;           /* client: KSL_SET_ECH_CONFIG_LIST took a list (ksl_ech.c) */
    int ech_required_sent; /* client: info_cb saw this session send ech_required (121): OpenSSL rejected-ECH path (ksl_ech.c) */
    int ech_grease_ready; /* client: the GREASE ECH suite of this handshake was picked (ksl_ech_before_handshake) */
#ifdef KSL_TEST
    /* test hooks (ksl_ech.c): what OpenSSL reports of the server's retry_configs and of a resumption, for the outcomes a real OpenSSL
       server cannot produce (an accepted ECH with retry_configs, malformed ones, a PSK after a rejection) */
    int test_ech_retry_set; /* 1: test_ech_retry is what SSL_ech_get1_retry_config gives (NULL: none); 2: it fails */
    const uint8_t *test_ech_retry;
    size_t test_ech_retry_len;
    int test_ech_reused;
#endif
    STACK_OF(X509) * presented_chain, *validated_chain;
    int pin_refused; /* ksl_cert_verify_cb refused the peer's certificate for its pins (KSL_E_PIN_MISMATCH) */
    /* server: the context whose roots, CRLs and pins the client's certificate must pass as well (ksl_ssl_set_client_ca), the
       caller's to keep; NULL for none */
    ksl_ctx *client_ca;
    /* client, pause path: the certificate the caller's verifier put above the leaf in the path it built (KSL_SET_ISSUER_CANDIDATE),
       the first issuer candidate of the staple check (ksl_ocsp.c); NULL for none */
    X509 *issuer_candidate;
    /* 0-RTT (server): context stamped into tickets, the transport's verdict, whether the resumed ticket's context matched */
    uint8_t early_ctx[64];
    size_t early_ctx_len;
    int early_allow, early_ctx_match;
    /* server: digest of the ClientHello's host name, bound into every ticket (RFC 6066 section 3, ksl_client_hello_cb) */
    uint8_t sni_tag[32];
    /* server, QUIC: digest of the ClientHello's transport parameters and session ID; hello_tagged: both digests were taken, and a second ClientHello
       (after a HelloRetryRequest) must have the same (ksl_verify.c take_hello_tags) */
    uint8_t quic_tag[32];
    int hello_tagged, hello_has_tp; /* hello_has_tp: that ClientHello had quic_transport_parameters (1 over TCP) */
    int tp_reported; /* the peer's transport parameters were reported (KSL_EV_TRANSPORT_PARAMS), and the version chosen from them */
    /* server: when the session being resumed was authenticated (its full handshake, epoch seconds), carried into renewed tickets */
    int64_t auth_time;
    int skip_ticket; /* server: ticket_gen_cb found no time left for a ticket; ticket_cb then issues none */
    /* server SNI pause; sni_late_alert: a refusal sent once the version is chosen (server_name_cb), for an alert TLS 1.3 alone has */
    int sni_pending, sni_decision_alert, sni_late_alert;
    ksl_ctx *sni_override;
    /* KSL_OPT_NUM_TICKETS 0: set by ksl_ssl_new_session_ticket, the only way such a session gets a ticket (after the pin verdict) */
    int ticket_authorized;
    /* TCP mode */
    BIO *net; /* our end of the bio pair */
    int abort_alert; /* ksl_tcp_abort: the next ticket (server) or ClientHello (client) fails with this alert (0: none asked) */
    uint8_t *pending_write;
    size_t
        pending_write_len; /* a copy of the bytes of the write ksl_tcp_write left pending in OpenSSL (WANT_WRITE), for ksl_tcp_abort */
    int pending_write_unkept; /* such a write is pending but its copy could not be made (malloc failed) */
    int close_notify_sent;    /* ksl_tcp_shutdown queued our close_notify: no message of ours follows it */
    int close_notify_owed;    /* the session ended here without an alert: ksl_tcp_shutdown still sends close_notify */
    SSL_SESSION *new_sessions[KSL_CLIENT_TICKETS];
    int new_sessions_n;           /* client: tickets not yet handed out by ksl_ssl_get1_session, oldest first */
    SSL_SESSION *offered_session; /* client: the session set by ksl_ssl_set_session (a reference), for own_alpn */
    SSL_SESSION *
        early_session; /* QUIC client with 0-RTT: this session's own copy of the offered one (OpenSSL's reference), whose
                                     max_early_data a HelloRetryRequest clears (ksl_msg_cb) */
    uint64_t key_updates_sent,
        key_update_limit; /* KeyUpdates written; the bound (RFC 9846 4.7.3), 0 = KSL_MAX_KEY_UPDATES */
    int key_updates_exhausted,
        update_requested_pending; /* the bound was reached: no more KeyUpdates of ours; our update_requested awaits the peer's KeyUpdate */
    uint64_t fed,
        update_requested_at; /* ciphertext bytes fed (ksl_tcp_feed); how many had been when our update_requested was written */
    int nst_early_data; /* client: the NewSessionTicket just read carried early_data (ksl_msg_cb), for new_session_cb */
    int server_hello_ems,
        ems_refused; /* client: the ServerHello carried extended_master_secret; the handshake was refused for its lack (RFC 7627 section 5.2) */
    int server_hello; /* a ServerHello that is no HelloRetryRequest was written or read (ksl_msg_cb): the handshake keys follow it */
    uint64_t records_sent,
        key_update_records; /* records written under the current key; the bound for a KeyUpdate (ksl_tcp_write) */
    int app_keys_out;       /* our application keys are in use (ksl_msg_cb): records count from here */
    int limit_due;          /* a read reached the record limit: the next call ends the session (ksl_tcp_read) */
    uint64_t record_limit;  /* records the current keys may protect (RFC 9846 5.5), per AEAD; 0 = not yet known */
    uint32_t
        renegotiations; /* TCP, TLS 1.2: renegotiations the peer attempted on the established session (ksl_msg_cb) */
    uint16_t peer_cert_comp; /* the algorithm of the peer's CompressedCertificate (RFC 8879), 0 for none (ksl_msg_cb) */
    /* keylog lines, at most KSL_KEYLOG_MAX bytes until they are drained (KSL_GET_KEYLOG) */
    char *keylog;
    size_t keylog_len, keylog_cap;
#ifdef KSL_TEST
    void (*msg_observer)(int, int, int, const void *, size_t, SSL *, void *);
    void *msg_observer_arg;
#endif
    /* certificate status (ksl_ocsp.c): a server's response to staple (KSL_SET_OCSP_RESPONSE); a client's verdict on the stapled
       response it accepted (KSL_OCSP_GOOD or KSL_OCSP_UNKNOWN, -1 none) and until when that response is fresh */
    uint8_t *ocsp_staple;
    size_t ocsp_staple_len;
    int ocsp_status;
    int64_t ocsp_until;
    /* errors */
    int verify_err; /* X509_V_ERR_* of the last local verification failure */
    uint32_t last_err;
    int last_alert;
    char last_msg[KSL_MSG];
};

/* Epoch seconds for the ticket checks (ksl_ctx.c); test builds can move it to age tickets without waiting. */
int64_t ksl_ticket_now(void);
#ifdef KSL_TEST
/* ksl_ocsp.c: the issuer presented_issuer picks for the leaf of [chain] (framed DER, leaf first) among [candidate] (framed, one
   certificate, may be NULL) and the chain: 0 for the candidate, i >= 1 for the chain's i-th certificate, -1 for none */
int ksl_test_presented_issuer(const uint8_t *chain, size_t chain_len, const uint8_t *candidate, size_t candidate_len);
/* ksl_ocsp.c: 1 when the staple [der] says nothing of the certificate (no_answer), else 0 */
int ksl_test_ocsp_no_answer(const uint8_t *der, size_t len);
#endif
#ifdef KSL_TEST
extern int64_t ksl_test_ticket_clock_skew;
extern int
    ksl_test_ech_store_fail; /* ksl_ech.c: the next ECHConfig checks fail as if OSSL_ECHSTORE_new ran out of memory */
#endif

struct ksl_key {
    int kind; /* 0 packet key; KSL_EKEY_TOKEN; KSL_EKEY_RESET (no cipher contexts, secret = HMAC key); KSL_EKEY_LB (key[16], lb_enc/lb_dec templates) */
    EVP_CIPHER_CTX *enc, *dec;
    EVP_CIPHER_CTX *hp_ctx;
    EVP_CIPHER_CTX *lb_enc, *lb_dec; /* KSL_EKEY_LB: expanded once, never used directly; ksl_key_ecb16 runs on a copy */
    int aead, hash;
    uint32_t version;
    uint8_t secret[48];
    size_t secret_len; /* kept for ksl_key_next; zeroed on free */
    uint8_t key[32], iv[12], hp[32];
    size_t key_len;
};

/* live-object counters (ksl_lib.c): which = KSL_LIVE_*, relaxed atomic add */
void ksl_live_add(int which, int delta);

/* error helpers (ksl_lib.c) */
uint32_t ksl_pack_openssl_error(unsigned long e);
void ksl_ctx_set_error(ksl_ctx *c, uint32_t fallback, const char *msg);
void ksl_ssl_set_error(ksl_ssl *s, uint32_t fallback, const char *msg);
int ksl_ssl_fail(ksl_ssl *s, uint32_t code, const char *msg); /* records, marks fatal, returns KSL_ERROR */
int ksl_ssl_get_error(ksl_ssl *s, int r); /* SSL_get_error; ZERO_RETURN for every close_notify (ksl_ssl.c) */

/* event queue (ksl_quic.c) */
ksl_event *ksl_push_event(ksl_ssl *s, int type, const uint8_t *copy_from, size_t len);
size_t ksl_quic_pending(const ksl_ssl *s, int level); /* CRYPTO bytes provided at level and not yet read by TLS */

/* Encrypted Client Hello (ksl_ech.c) */
int ksl_ech_set_config_list(ksl_ssl *s, const uint8_t *data, size_t len);
int ksl_ech_status(ksl_ssl *s);
int ksl_ech_retry_configs(ksl_ssl *s, uint8_t *out, size_t cap, size_t *len);
int ksl_ech_ssl_init(ksl_ssl *s); /* ksl_ssl_new: GREASE, a server's keys; 0 on failure */
void ksl_ech_before_handshake(
    ksl_ssl *s);                       /* ksl_drive, before the first ClientHello: the GREASE suite of this session */
int ksl_ech_check_done(ksl_ssl *s);    /* ksl_drive, a client handshake that completed: KSL_OK, or the session failed */
void ksl_ech_check_failed(ksl_ssl *s); /* ksl_drive, a client handshake that failed: the precise ECH error, if any */
int ksl_ech_inner_versions_ok(
    SSL *ssl); /* ksl_client_hello_cb: 0 when an accepted inner ClientHello offers TLS 1.2 or below */
void ksl_ech_ctx_free(ksl_ctx *c);
const char *
ksl_verify_host(ksl_ssl *s); /* the host name a server certificate is checked against now (NULL: an IP literal) */
/* Whether the leaf names the IP literal ip or the DNS name host (X509_CHECK_FLAG_* flags), as OpenSSL's verifier matches (ksl_verify.c) */
int ksl_match_name(X509 *leaf, const char *host, const char *ip, unsigned flags);
int ksl_ctx_register_abort_ext(ksl_ctx *c); /* ksl_ctx.c: once, when a client context allows TLS 1.2 */

/* verification (ksl_verify.c) */
int ksl_cert_verify_cb(X509_STORE_CTX *xctx, void *arg);
int ksl_chain_security(int level,
                       STACK_OF(X509) *
                           chain); /* ksl_verify.c: X509_V_OK or the X509 error of the first weak key or signature */
int ksl_client_hello_cb(SSL *ssl, int *al, void *arg);
int ksl_nst_has_early_data(const uint8_t *m, size_t len); /* ksl_ssl.c, also the fuzz harness's mode 0xfe */
int ksl_client_hello_sni(SSL *ssl, const unsigned char **name,
                         size_t *len); /* during the ClientHello: its host_name, if any */
/* RFC 9846 section 4.7.3: "sending implementations MUST NOT allow the epoch -- and hence the number of key updates -- to exceed 2^48-1" */
#define KSL_MAX_KEY_UPDATES ((UINT64_C(1) << 48) - 1)
int ksl_tcp_record_limit_near(ksl_ssl *s); /* ksl_tcp.c: KSL_GET_RECORD_LIMIT_NEAR */
int ksl_cert_compressors(void); /* ksl_ctx.c: bit 0 zlib, bit 1 brotli compress here (KSL_GET_CERT_COMPRESSORS) */
void ksl_msg_cb(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl,
                void *arg); /* a TCP client's handshake messages (ksl_ssl.c) */

/* certificate status (ksl_ocsp.c, not with OPENSSL_NO_OCSP): the status callback of every context (client: checks the stapled
   response; server: staples its own) */
#ifndef OPENSSL_NO_OCSP
int ksl_ocsp_status_cb(SSL *ssl, void *arg);
#endif
/* the system CA store (ksl_ctx.c, ksl_trust_cache.c) */
void ksl_trust_paths(const char *const **files, const char *const **dirs);
int ksl_load_system_roots(ksl_ctx *c, X509_STORE *st);
int ksl_ctx_use_system_store(ksl_ctx *c);
X509_STORE *ksl_ctx_private_store(ksl_ctx *c);

/* 0-RTT (ksl_ctx.c) */
void ksl_ctx_enable_early_data(SSL_CTX *ctx);
int ksl_ctx_apply_to_ssl(ksl_ctx *o, SSL *ssl);
/* key-exchange groups (ksl_ctx.c): the IANA code point of a group name of ksl's table (0 for none); the index in o's list of the first
   group a ClientHello key_share extension has a share for (-1 none, -2 malformed); the server's choice by o's order (ksl_client_hello_cb) */
int ksl_group_id_of_name(const char *name);
int ksl_key_share_choice(const ksl_ctx *o, const uint8_t *p, size_t len);
/* Appends a, b and name to buf (cap bytes, *out of them used, *out < cap) for a group list: 0 when they do not fit, and nothing
   appended. A truncated snprintf returns the length it would have written, so its result is checked before it moves *out:
   unchecked, the next call's size (cap - *out) would wrap and write past the buffer. */
int ksl_append_group(char *buf, size_t cap, size_t *out, const char *a, const char *b, const char *name);
int ksl_prefer_server_groups(const ksl_ctx *o, SSL *ssl, int choice);

/* the process's generated ticket keys (ksl_tickets.c): 1 found, 0 no such key, -1 failure */
int ksl_default_ticket_key(uint32_t rotate_seconds, const uint8_t *name, uint8_t out[80], int *current);

/* Fields one thread writes while another reads them without a lock (ksl_udp: the closed flag a shutdown sets under a blocked
   receiver, the counters ksl_udp_get(STATS) reads): C11 atomics through the GCC/Clang builtins (every toolchain ksl builds with). */
#define KSL_ALOAD(x) __atomic_load_n(&(x), __ATOMIC_ACQUIRE)
#define KSL_COUNT(x) ((void)__atomic_add_fetch(&(x), 1, __ATOMIC_RELAXED))
#define KSL_RELAXED(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)

/* keys (ksl_key.c) */
/* 1 when one of the 16-byte blocks of key[0..len) is all zeros: an array that was wiped, or filled in part, never a random key */
int ksl_zero_block(const uint8_t *key, size_t len);
/* n ticket keys of 80 bytes: none holds a block of zeros, and no two share the name a ticket finds its key by */
int ksl_ticket_keys_usable(const uint8_t *keys, size_t n);
ksl_key *ksl_key_from_secret(int aead, const uint8_t *secret, size_t slen, uint32_t version);
int ksl_aead_of_cipher(const SSL_CIPHER *c);

/* bounds: n bytes at off fit in a buffer of len (off <= len). Written so nothing can wrap: a 32-bit length field on a 32-bit size_t
   (armeabi-v7a) would wrap off + n past len. */
static inline int ksl_span_fits(size_t off, size_t n, size_t len) {
    return off <= len && n <= len - off;
}

/* shared crypto (ksl_crypto.c) */
int ksl_x509_spki_sha256(
    X509 *x, uint8_t out[32]); /* ksl_spki_sha256 of a parsed certificate: a pin is this digest, whoever compares it */
/* ciphers fetched once per process (ksl_crypto.c): the fetched one, or `legacy` when the fetch failed */
#define KSL_CIPHER_AES_128_GCM 0
#define KSL_CIPHER_AES_256_GCM 1
#define KSL_CIPHER_CHACHA20_POLY1305 2
#define KSL_CIPHER_AES_128_ECB 3
#define KSL_CIPHER_AES_256_ECB 4
#define KSL_CIPHER_CHACHA20 5
#define KSL_CIPHER_AES_256_CBC 6
#define KSL_CIPHER_COUNT 7
const EVP_CIPHER *ksl_cipher(int which, const EVP_CIPHER *legacy);
int ksl_hkdf_extract(int hash, const uint8_t *salt, size_t sl, const uint8_t *ikm, size_t il, uint8_t *out,
                     size_t olen);
/* (uint32 BE length || DER certificate)* into a new stack, leaf first: 0 when the framing does not cover len exactly or an entry is
   not exactly one DER certificate (RFC 5280 section 4.1: a Certificate is one SEQUENCE; bytes after it are no part of it) */
int ksl_parse_chain(const uint8_t *framed, size_t len, STACK_OF(X509) * *out);
/* a DER input the d2i functions can take whole: present, not empty, and its length a long (32 bits on Windows and armeabi-v7a, where
   a larger size_t would be cut to another length); the caller then checks the parse ended at der + len (nothing after the object) */
static inline int ksl_der_len_ok(const uint8_t *der, size_t len) {
    return der != NULL && len > 0 && len <= LONG_MAX;
}
#endif

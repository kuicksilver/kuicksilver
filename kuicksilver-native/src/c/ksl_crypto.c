/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* KslCrypto helpers over the OpenSSL EVP API: random bytes, SHA-2, HKDF, ECDSA P-256, Ed25519, SPKI hashing. */
#include "ksl_internal.h"
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>

static const char *digest_name(int hash) {
    return hash == KSL_HASH_SHA384 ? "SHA384" : "SHA256";
}

/* Algorithms fetched once per process. A legacy getter (EVP_aes_128_gcm()) or a name passed per call makes OpenSSL 3 fetch the
   implementation from the provider store on every use (a lock and a hash lookup, and for HKDF a second fetch of the digest by
   name): about a third of each packet key a connection derives (P.3, docs/benchmarks.md). A fetched algorithm is immutable and
   reference-counted, so the process keeps these for its life and shares them between threads; the HKDF templates are only ever
   duplicated (EVP_KDF_CTX_dup copies the digest by reference), never derived from. NULL when a fetch failed: the callers then
   take the per-call path, as before. */
static CRYPTO_ONCE fetch_once = CRYPTO_ONCE_STATIC_INIT;
static EVP_KDF_CTX *hkdf_tmpl[2]; /* SHA-256, SHA-384 */
static EVP_CIPHER *ciphers[KSL_CIPHER_COUNT];
static void fetch_all(void) {
    ERR_set_mark(); /* a failed fetch leaves only its own errors behind, and only those are cleared (the caller's queue stays) */
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    for (int i = 0; kdf && i < 2; i++) {
        EVP_KDF_CTX *t = EVP_KDF_CTX_new(kdf);
        OSSL_PARAM p[2];
        p[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)(i ? "SHA384" : "SHA256"), 0);
        p[1] = OSSL_PARAM_construct_end();
        if (t && EVP_KDF_CTX_set_params(t, p) == 1)
            hkdf_tmpl[i] = t;
        else
            EVP_KDF_CTX_free(t);
    }
    EVP_KDF_free(kdf);
    static const char *const names[KSL_CIPHER_COUNT] = {
        "AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "AES-128-ECB", "AES-256-ECB", "ChaCha20", "AES-256-CBC"};
    for (int i = 0; i < KSL_CIPHER_COUNT; i++)
        ciphers[i] = EVP_CIPHER_fetch(NULL, names[i], NULL);
    ERR_pop_to_mark();
}
const EVP_CIPHER *ksl_cipher(int which, const EVP_CIPHER *legacy) {
    if (!CRYPTO_THREAD_run_once(&fetch_once, fetch_all) || which < 0 || which >= KSL_CIPHER_COUNT || !ciphers[which])
        return legacy;
    return ciphers[which];
}

static int hkdf(int mode, int hash, const uint8_t *key, size_t klen, const uint8_t *salt, size_t slen,
                const uint8_t *info, size_t ilen, uint8_t *out, size_t olen) {
    EVP_KDF_CTX *tmpl = CRYPTO_THREAD_run_once(&fetch_once, fetch_all) ? hkdf_tmpl[hash == KSL_HASH_SHA384] : NULL,
                *kctx;
    OSSL_PARAM p[6];
    int i = 0;
    if (tmpl)
        kctx = EVP_KDF_CTX_dup(tmpl); /* the digest is set already */
    else {
        EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
        if (!kdf)
            return 0;
        kctx = EVP_KDF_CTX_new(kdf);
        EVP_KDF_free(kdf);
        p[i++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)digest_name(hash), 0);
    }
    if (!kctx)
        return 0;
    p[i++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    static const uint8_t empty = 0; /* OpenSSL reads a null key as "none set" and refuses; an empty one is a key */
    p[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)(key || klen ? key : &empty), klen);
    if (salt)
        p[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, slen);
    if (info)
        p[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, ilen);
    p[i] = OSSL_PARAM_construct_end();
    int ok = EVP_KDF_derive(kctx, out, olen, p) == 1;
    EVP_KDF_CTX_free(kctx);
    return ok;
}
int ksl_hkdf_extract(int hash, const uint8_t *salt, size_t sl, const uint8_t *ikm, size_t il, uint8_t *out,
                     size_t olen) {
    return hkdf(EVP_KDF_HKDF_MODE_EXTRACT_ONLY, hash, ikm, il, salt, sl, NULL, 0, out, olen) ? KSL_OK : KSL_ERROR;
}
/* RFC 9846 section 7.1: HkdfLabel = length(2) || "tls13 " + label || context */
int ksl_hkdf_expand_label(int hash, const uint8_t *secret, size_t slen, const char *label, const uint8_t *ctx,
                          size_t clen, uint8_t *out, size_t olen) {
    size_t ll = strlen(label);
    if (ll > 249 || clen > 255 || olen > 0xffff)
        return KSL_ERROR;
    uint8_t info[2 + 1 + 255 + 1 + 255];
    size_t n = 0;
    info[n++] = (uint8_t)(olen >> 8);
    info[n++] = (uint8_t)olen;
    info[n++] = (uint8_t)(6 + ll);
    memcpy(info + n, "tls13 ", 6);
    n += 6;
    memcpy(info + n, label, ll);
    n += ll;
    info[n++] = (uint8_t)clen;
    if (clen) {
        memcpy(info + n, ctx, clen);
        n += clen;
    }
    return hkdf(EVP_KDF_HKDF_MODE_EXPAND_ONLY, hash, secret, slen, NULL, 0, info, n, out, olen) ? KSL_OK : KSL_ERROR;
}
int ksl_rand(uint8_t *out, size_t len) {
    return RAND_bytes(out, (int)len) == 1 ? KSL_OK : KSL_ERROR;
}
int ksl_sha2(int bits, const uint8_t *in, size_t len, uint8_t *out) {
    const EVP_MD *md = bits == 256 ? EVP_sha256() : bits == 384 ? EVP_sha384() : NULL;
    if (!md)
        return KSL_ERROR;
    unsigned l;
    return EVP_Digest(in, len, out, &l, md, NULL) == 1 ? KSL_OK : KSL_ERROR;
}
static int alg_ok(int alg, EVP_PKEY *k) {
    int id = EVP_PKEY_get_id(k);
    if (alg == KSL_SIG_ED25519)
        return id == EVP_PKEY_ED25519;
    if (alg == KSL_SIG_ECDSA_P256) {
        if (id != EVP_PKEY_EC)
            return 0;
        char g[32];
        size_t gl;
        return EVP_PKEY_get_utf8_string_param(k, OSSL_PKEY_PARAM_GROUP_NAME, g, sizeof g, &gl) == 1 &&
               !strcmp(g, "prime256v1");
    }
    return 0;
}
int ksl_sign(int alg, const uint8_t *key_der, size_t klen, const uint8_t *msg, size_t mlen, uint8_t *sig,
             size_t *slen) {
    if (!ksl_der_len_ok(key_der, klen))
        return KSL_ERROR;
    const unsigned char *p = key_der;
    EVP_PKEY *k = d2i_AutoPrivateKey(NULL, &p, (long)klen);
    if (!k || p != key_der + klen || !alg_ok(alg, k)) { /* one key and nothing after it, as ksl_pkey_new */
        ERR_clear_error();
        EVP_PKEY_free(k);
        return KSL_ERROR;
    }
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    int ok = m && EVP_DigestSignInit(m, NULL, alg == KSL_SIG_ECDSA_P256 ? EVP_sha256() : NULL, NULL, k) == 1 &&
             EVP_DigestSign(m, sig, slen, msg, mlen) == 1;
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(k);
    ERR_clear_error();
    return ok ? KSL_OK : KSL_ERROR;
}
int ksl_verify(int alg, const uint8_t *pub_der, size_t plen, const uint8_t *msg, size_t mlen, const uint8_t *sig,
               size_t slen) {
    if (!ksl_der_len_ok(pub_der, plen))
        return KSL_ERROR;
    const unsigned char *p = pub_der;
    EVP_PKEY *k = d2i_PUBKEY(NULL, &p, (long)plen);
    if (!k || p != pub_der + plen || !alg_ok(alg, k)) { /* one SubjectPublicKeyInfo and nothing after it */
        ERR_clear_error();
        EVP_PKEY_free(k);
        return KSL_ERROR;
    }
    /* once the key parsed and the context is set up, every answer but 1 is a bad signature: EVP_DigestVerify answers -1 (not 0)
       for an ECDSA signature that is not a DER ECDSA-Sig-Value (RFC 9846 section 4.3.3), which comes from the peer, not from us */
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    int r = m && EVP_DigestVerifyInit(m, NULL, alg == KSL_SIG_ECDSA_P256 ? EVP_sha256() : NULL, NULL, k) == 1
                ? (EVP_DigestVerify(m, sig, slen, msg, mlen) == 1 ? 1 : 0)
                : KSL_ERROR;
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(k);
    ERR_clear_error();
    return r;
}
int ksl_x509_spki_sha256(X509 *x, uint8_t out[32]) {
    unsigned char *spki = NULL;
    int l = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(x), &spki);
    if (l <= 0)
        return KSL_ERROR;
    int rc = ksl_sha2(256, spki, (size_t)l, out);
    OPENSSL_free(spki);
    return rc;
}
int ksl_spki_sha256(const uint8_t *cert_der, size_t len, uint8_t out[32]) {
    if (!ksl_der_len_ok(cert_der, len))
        return KSL_ERROR;
    const unsigned char *p = cert_der;
    X509 *x = d2i_X509(NULL, &p, (long)len);
    if (!x || p != cert_der + len) { /* one certificate and nothing after it (RFC 5280 section 4.1) */
        X509_free(x);
        ERR_clear_error();
        return KSL_ERROR;
    }
    int rc = ksl_x509_spki_sha256(x, out);
    X509_free(x);
    return rc;
}
